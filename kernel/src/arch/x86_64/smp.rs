//! Starting the application processors (SMP proposal, step S1). The bootstrap CPU copies a
//! real-mode trampoline below 1 MiB, then sends each AP INIT and two STARTUP IPIs. The
//! trampoline climbs to long mode on a small page table of its own (an identity map of the
//! first 2 MiB plus the kernel half) and jumps to `ap_entry` on a fresh kernel stack, which
//! sets the CPU up like the bootstrap CPU and enters its own scheduler.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use x86_64::PhysAddr;
use x86_64::registers::control::{Cr0, Cr3, Cr4};
use x86_64::structures::paging::PageTable;

use crate::cpu::MAX_CPUS;
use crate::mm::paging::phys_to_virt;

core::arch::global_asm!(
    r#"
.section .text.ap_tramp, "ax"
.global ap_tramp_start
.global ap_tramp_end
.global ap_tramp_gdtr
.global ap_tramp_pm_ptr
.global ap_tramp_lm_ptr
.global ap_tramp_cr3
.global ap_tramp_stack
.global ap_tramp_entry
.global ap_tramp_cpu
.global ap_tramp_pm
.global ap_tramp_lm
.global ap_tramp_gdt
.code16
ap_tramp_start:
    cli
    cld
    mov %cs, %ax
    mov %ax, %ds
    xor %ebx, %ebx
    mov %cs, %bx
    shl $4, %ebx
    lgdtl (ap_tramp_gdtr - ap_tramp_start)
    mov %cr0, %eax
    or $1, %eax
    mov %eax, %cr0
    ljmpl *(ap_tramp_pm_ptr - ap_tramp_start)
.code32
ap_tramp_pm:
    mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    mov %cr4, %eax
    or $0x20, %eax
    mov %eax, %cr4
    mov (ap_tramp_cr3 - ap_tramp_start)(%ebx), %eax
    mov %eax, %cr3
    mov $0xC0000080, %ecx
    rdmsr
    or $0x900, %eax
    wrmsr
    mov %cr0, %eax
    or $0x80000000, %eax
    mov %eax, %cr0
    ljmpl *(ap_tramp_lm_ptr - ap_tramp_start)(%ebx)
.code64
ap_tramp_lm:
    mov %ebx, %ebx
    mov (ap_tramp_stack - ap_tramp_start)(%rbx), %rsp
    mov (ap_tramp_cpu - ap_tramp_start)(%rbx), %rdi
    mov (ap_tramp_entry - ap_tramp_start)(%rbx), %rax
    jmp *%rax
.balign 16
ap_tramp_gdt:
    .quad 0
    .quad 0x00CF9A000000FFFF
    .quad 0x00CF92000000FFFF
    .quad 0x00AF9A000000FFFF
ap_tramp_gdtr:
    .word 31
    .long 0
ap_tramp_pm_ptr:
    .long 0
    .word 0x08
ap_tramp_lm_ptr:
    .long 0
    .word 0x18
.balign 8
ap_tramp_cr3:
    .quad 0
ap_tramp_stack:
    .quad 0
ap_tramp_entry:
    .quad 0
ap_tramp_cpu:
    .quad 0
ap_tramp_end:
.text
"#,
    options(att_syntax)
);

unsafe extern "C" {
    static ap_tramp_start: u8;
    static ap_tramp_end: u8;
    static ap_tramp_gdt: u8;
    static ap_tramp_gdtr: u8;
    static ap_tramp_pm_ptr: u8;
    static ap_tramp_lm_ptr: u8;
    static ap_tramp_cr3: u8;
    static ap_tramp_stack: u8;
    static ap_tramp_entry: u8;
    static ap_tramp_cpu: u8;
    static ap_tramp_pm: u8;
    static ap_tramp_lm: u8;
}

/// Offset of a trampoline symbol from its start.
fn off(sym: *const u8) -> u64 {
    sym as u64 - (&raw const ap_tramp_start) as u64
}

/// Control registers the APs copy from the bootstrap CPU (SSE enables, WP, ...).
static BSP_CR0: AtomicU64 = AtomicU64::new(0);
static BSP_CR4: AtomicU64 = AtomicU64::new(0);
/// The kernel's own page table (the bootstrap CPU's at boot).
static KERNEL_CR3: AtomicU64 = AtomicU64::new(0);
/// Set by an AP once it is up.
static STARTED: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
/// Set by an AP as soon as it runs kernel code (no second STARTUP needed).
static ARRIVED: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
/// Set by an AP once its TSC offset is measured.
static SYNCED: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
/// The last AP's measured offset in microseconds (logged).
static TSC_OFFSET_US: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);

pub fn kernel_cr3() -> PhysAddr {
    PhysAddr::new(KERNEL_CR3.load(Ordering::Relaxed))
}

/// Remember the kernel page table (call on the bootstrap CPU before any process exists).
pub fn init_bsp() {
    KERNEL_CR3.store(Cr3::read().0.start_address().as_u64(), Ordering::Relaxed);
    BSP_CR0.store(Cr0::read_raw(), Ordering::Relaxed);
    // SMEP (the kernel never runs user pages) and UMIP (user mode cannot read the GDT,
    // IDT, LDT or task register: kernel addresses) where the CPU has them; every AP loads
    // the same CR4. SMAP waits for every kernel access to user memory to go through the
    // physical window (syscall buffers are still read in place under the space lock).
    // SAFETY: CPUID leaf 7 exists on every x86-64 CPU this kernel boots on (it is 0s
    // where unsupported).
    let leaf7 = unsafe { core::arch::x86_64::__cpuid_count(7, 0) };
    let mut cr4 = Cr4::read_raw();
    let (smep, umip) = (leaf7.ebx & 1 << 7 != 0, leaf7.ecx & 1 << 2 != 0);
    if smep {
        cr4 |= 1 << 20;
    }
    if umip {
        cr4 |= 1 << 11;
    }
    // SAFETY: only adds protections the CPU reports; the kernel neither executes user pages
    // nor runs SGDT/SIDT/SLDT/SMSW/STR in user mode.
    unsafe { Cr4::write_raw(cr4) };
    crate::kprintln!("cpu: SMEP {}, UMIP {}", if smep { "on" } else { "not offered" }, if umip { "on" } else { "not offered" });
    BSP_CR4.store(Cr4::read_raw(), Ordering::Relaxed);
    let (cr4, before) = limit_xsave();
    crate::kprintln!("cpu: CR4 {cr4:#x} (OSXSAVE {}), XCR0 {before:#x} -> {:#x}", cr4 >> 18 & 1, xsave_mask());
}

/// The state components threads' FPU state is saved with (`xsave64`): x87 and SSE, and
/// AVX where the CPU has it. 0: no XSAVE on this CPU, `fxsave64` is used.
static XSAVE_MASK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn xsave_mask() -> u64 {
    XSAVE_MASK.load(Ordering::Relaxed)
}

/// What the CPUs save of a thread's FPU state, set on every CPU alike. With XSAVE: x87, SSE
/// and AVX (the YMM upper halves), whatever the firmware left enabled; wider state
/// (AVX-512, AMX) stays off, so programs do not see it and nothing of it needs saving.
/// Linux programs use AVX wherever CPUID offers it (glibc's memcpy, numpy, ffmpeg, bun);
/// it was hidden while threads were saved with fxsave, which keeps only x87 and SSE.
/// Without XSAVE on the CPU: fxsave, as before. Returns (CR4, XCR0 as found).
pub fn limit_xsave() -> (u64, u64) {
    let mut cr4 = Cr4::read_raw();
    if core::arch::x86_64::__cpuid(1).ecx & 1 << 26 == 0 {
        return (cr4, 0);
    }
    let had = cr4 & 1 << 18 != 0;
    if !had {
        cr4 |= 1 << 18;
        // SAFETY: the CPU has XSAVE (CPUID above): OSXSAVE may be set.
        unsafe { Cr4::write_raw(cr4) };
    }
    let (mut lo, mut hi) = (0u32, 0u32);
    let offered = core::arch::x86_64::__cpuid_count(0xD, 0).eax as u64;
    let mut want = 3 | (offered & 4);
    // SAFETY: CR4.OSXSAVE is set, so XGETBV/XSETBV are defined; x87|SSE is always valid
    // and AVX is set only when CPUID leaf 0xD offers it.
    unsafe {
        if had {
            core::arch::asm!("xgetbv", in("ecx") 0u32, out("eax") lo, out("edx") hi, options(nomem, nostack));
        }
        core::arch::asm!("xsetbv", in("ecx") 0u32, in("eax") want as u32, in("edx") 0u32, options(nomem, nostack));
        // The image must fit a thread's area (832 bytes with AVX).
        if core::arch::x86_64::__cpuid_count(0xD, 0).ebx as usize > crate::obj::FPU_AREA {
            want = 3;
            core::arch::asm!("xsetbv", in("ecx") 0u32, in("eax") 3u32, in("edx") 0u32, options(nomem, nostack));
        }
    }
    XSAVE_MASK.store(want, Ordering::Relaxed);
    (cr4, (hi as u64) << 32 | lo as u64)
}

/// Start every other CPU the MADT lists. Returns the number of CPUs online.
pub fn start_aps(rsdp: Option<PhysAddr>) -> u32 {
    let ids = super::acpi::cpu_apic_ids(rsdp);
    let me = super::apic::bsp_id();
    crate::cpu::set_apic_id(0, me);
    let others: alloc::vec::Vec<u32> = ids.into_iter().filter(|&id| id != me).take(MAX_CPUS - 1).collect();
    if others.is_empty() {
        return 1;
    }
    let (Some(code), Some(l4), Some(l3), Some(l2)) = (
        crate::mm::frame::alloc_low(),
        crate::mm::frame::alloc_low(),
        crate::mm::frame::alloc_low(),
        crate::mm::frame::alloc_low(),
    ) else {
        crate::kprintln!("smp: no free memory below 1 MiB for the trampoline; one CPU");
        return 1;
    };
    // The trampoline's page table: the first 2 MiB identity-mapped, the kernel half shared.
    // SAFETY: freshly claimed frames, mapped through the physical window.
    unsafe {
        let t4 = &mut *phys_to_virt(l4).as_mut_ptr::<PageTable>();
        let t3 = &mut *phys_to_virt(l3).as_mut_ptr::<PageTable>();
        let t2 = &mut *phys_to_virt(l2).as_mut_ptr::<PageTable>();
        t4.zero();
        t3.zero();
        t2.zero();
        let kernel = &*phys_to_virt(kernel_cr3()).as_ptr::<PageTable>();
        for i in 256..512 {
            t4[i] = kernel[i].clone();
        }
        use x86_64::structures::paging::PageTableFlags as F;
        t4[0].set_addr(l3, F::PRESENT | F::WRITABLE);
        t3[0].set_addr(l2, F::PRESENT | F::WRITABLE);
        t2[0].set_addr(PhysAddr::new(0), F::PRESENT | F::WRITABLE | F::HUGE_PAGE);
    }
    // Copy the code and fill in its addresses.
    let base = code.as_u64();
    let len = off(&raw const ap_tramp_end) as usize;
    assert!(len <= 4096);
    let dst = phys_to_virt(code).as_mut_ptr::<u8>();
    // SAFETY: the trampoline is `len` bytes of the kernel image; the frame is ours.
    unsafe { core::ptr::copy_nonoverlapping(&raw const ap_tramp_start, dst, len) };
    let put32 = |sym: *const u8, v: u32| unsafe { dst.add(off(sym) as usize).cast::<u32>().write_unaligned(v) };
    let put64 = |sym: *const u8, v: u64| unsafe { dst.add(off(sym) as usize).cast::<u64>().write_unaligned(v) };
    // gdtr.base sits after its 2-byte limit.
    // SAFETY (all puts): inside the copied trampoline.
    unsafe { dst.add(off(&raw const ap_tramp_gdtr) as usize + 2).cast::<u32>().write_unaligned((base + off(&raw const ap_tramp_gdt)) as u32) };
    put32(&raw const ap_tramp_pm_ptr, (base + off(&raw const ap_tramp_pm)) as u32);
    put32(&raw const ap_tramp_lm_ptr, (base + off(&raw const ap_tramp_lm)) as u32);
    put64(&raw const ap_tramp_cr3, l4.as_u64());
    put64(&raw const ap_tramp_entry, ap_entry as *const () as u64);

    let mut online = 1;
    for (i, &apic_id) in others.iter().enumerate() {
        let cpu = i + 1;
        let stack = crate::obj::KernelStack::new(None).expect("AP boot stack");
        let top = stack.top().as_u64() & !0xF;
        core::mem::forget(stack); // the AP's boot stack, for good
        put64(&raw const ap_tramp_stack, top - 8);
        put64(&raw const ap_tramp_cpu, cpu as u64);
        crate::cpu::set_apic_id(cpu as u32, apic_id);
        super::apic::start_ap(
            apic_id,
            (base >> 12) as u8,
            || ARRIVED[cpu].load(Ordering::Acquire),
        );
        let until = super::tsc::uptime_us() + 1_000_000;
        while !ARRIVED[cpu].load(Ordering::Acquire) && super::tsc::uptime_us() < until {
            core::hint::spin_loop();
        }
        if ARRIVED[cpu].load(Ordering::Acquire) {
            // Answer its clock handshake, then let it finish starting.
            let until = super::tsc::uptime_us() + 1_000_000;
            super::tsc::sync_bsp(|| SYNCED[cpu].load(Ordering::Acquire) || super::tsc::uptime_us() > until);
            let until = super::tsc::uptime_us() + 1_000_000;
            while !STARTED[cpu].load(Ordering::Acquire) && super::tsc::uptime_us() < until {
                core::hint::spin_loop();
            }
        }
        if STARTED[cpu].load(Ordering::Acquire) {
            online += 1;
            crate::kprintln!("smp: CPU {cpu} up, clock offset {} us", TSC_OFFSET_US.load(Ordering::Relaxed));
        } else {
            crate::kprintln!("smp: CPU {cpu} (apic {apic_id}) did not start");
            break;
        }
    }
    online
}

/// First Rust code on an AP, on its boot stack, still on the trampoline's page table.
extern "C" fn ap_entry(cpu: u64) -> ! {
    ARRIVED[cpu as usize].store(true, Ordering::Release);
    // SAFETY: the kernel table maps everything the kernel uses; the control registers are
    // the bootstrap CPU's, which the kernel already runs with.
    unsafe {
        Cr3::write(
            x86_64::structures::paging::PhysFrame::containing_address(kernel_cr3()),
            x86_64::registers::control::Cr3Flags::empty(),
        );
        core::arch::asm!("mov cr4, {}", in(reg) BSP_CR4.load(Ordering::Relaxed));
        core::arch::asm!("mov cr0, {}", in(reg) BSP_CR0.load(Ordering::Relaxed));
    }
    let _ = limit_xsave();
    let tss = super::gdt::init_ap();
    super::percpu::init_ap(cpu as u32, tss);
    let off = super::tsc::sync_ap(cpu as u32);
    TSC_OFFSET_US.store(off / super::tsc::per_us().max(1) as i64, Ordering::Relaxed);
    SYNCED[cpu as usize].store(true, Ordering::Release);
    super::idt::init();
    super::syscall::init();
    super::apic::init_ap();
    crate::sched::init_ap();
    STARTED[cpu as usize].store(true, Ordering::Release);
    crate::cpu::mark_online(cpu as u32);
    crate::sched::start()
}
