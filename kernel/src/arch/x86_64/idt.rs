//! Interrupt descriptor table and the trap dispatcher.

use spin::Lazy;
use x86_64::VirtAddr;
use x86_64::structures::idt::InterruptDescriptorTable;

use super::apic;
use super::gdt::DOUBLE_FAULT_IST_INDEX;
use super::trap::{STUBS, TrapFrame};

/// First vector used for hardware interrupts (after the 32 CPU exceptions).
pub const IRQ_BASE: u8 = 32;
pub const VECTOR_TIMER: u8 = IRQ_BASE;
/// Vectors handed out to user-space drivers through `Interrupt` capabilities.
pub const VECTOR_USER_BASE: u8 = 48;
pub const VECTOR_USER_END: u8 = 0xF0;
/// Another CPU has work for this one (its inbox, a TLB flush).
pub const VECTOR_IPI: u8 = 0xF2;
pub const VECTOR_SPURIOUS: u8 = 0xFF;

static IDT: Lazy<InterruptDescriptorTable> = Lazy::new(|| {
    let mut idt = InterruptDescriptorTable::new();
    for (v, stub) in STUBS.iter().enumerate() {
        let addr = VirtAddr::new(*stub as usize as u64);
        // SAFETY: each stub is a valid interrupt entry that preserves the CPU-pushed frame
        // and returns with iretq.
        unsafe {
            let opts = match v {
                0 => idt.divide_error.set_handler_addr(addr),
                1 => idt.debug.set_handler_addr(addr),
                2 => idt.non_maskable_interrupt.set_handler_addr(addr),
                3 => idt.breakpoint.set_handler_addr(addr),
                4 => idt.overflow.set_handler_addr(addr),
                5 => idt.bound_range_exceeded.set_handler_addr(addr),
                6 => idt.invalid_opcode.set_handler_addr(addr),
                7 => idt.device_not_available.set_handler_addr(addr),
                8 => idt.double_fault.set_handler_addr(addr),
                10 => idt.invalid_tss.set_handler_addr(addr),
                11 => idt.segment_not_present.set_handler_addr(addr),
                12 => idt.stack_segment_fault.set_handler_addr(addr),
                13 => idt.general_protection_fault.set_handler_addr(addr),
                14 => idt.page_fault.set_handler_addr(addr),
                16 => idt.x87_floating_point.set_handler_addr(addr),
                17 => idt.alignment_check.set_handler_addr(addr),
                18 => idt.machine_check.set_handler_addr(addr),
                19 => idt.simd_floating_point.set_handler_addr(addr),
                20 => idt.virtualization.set_handler_addr(addr),
                21 => idt.cp_protection_exception.set_handler_addr(addr),
                28 => idt.hv_injection_exception.set_handler_addr(addr),
                29 => idt.vmm_communication_exception.set_handler_addr(addr),
                30 => idt.security_exception.set_handler_addr(addr),
                9 | 15 | 22..=27 | 31 => continue, // reserved
                v => idt[v as u8].set_handler_addr(addr),
            };
            if v == 8 {
                opts.set_stack_index(DOUBLE_FAULT_IST_INDEX);
            }
        }
    }
    idt
});

pub fn init() {
    IDT.load();
}

const EXCEPTION_NAMES: [&str; 32] = [
    "divide error",
    "debug",
    "NMI",
    "breakpoint",
    "overflow",
    "bound range exceeded",
    "invalid opcode",
    "device not available",
    "double fault",
    "coprocessor segment overrun",
    "invalid TSS",
    "segment not present",
    "stack segment fault",
    "general protection fault",
    "page fault",
    "reserved",
    "x87 floating point",
    "alignment check",
    "machine check",
    "SIMD floating point",
    "virtualization",
    "control protection",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "hypervisor injection",
    "VMM communication",
    "security",
    "reserved",
];

/// Called from the assembly entry for every vector with interrupts disabled. Returns the
/// frame to resume.
pub fn handle_trap(frame: &mut TrapFrame) -> *mut TrapFrame {
    crate::cpu::note_kernel_entry(0x100 | (frame.vector as u64 & 0xff));
    crate::cpu::flush_check();
    crate::sched::note_entry(frame);
    let vector = frame.vector as u8;
    match vector {
        0..=31 => handle_exception(frame),
        VECTOR_TIMER => {
            apic::on_timer_tick();
            crate::prof::sample(frame);
            super::serial::drain();
            crate::sched::on_tick();
            crate::timer::on_tick();
            if crate::cpu::current() == 0 {
                crate::futex::on_tick();
            }
            apic::end_of_interrupt();
        }
        VECTOR_USER_BASE..VECTOR_USER_END => {
            super::irq::on_user_irq(vector);
            apic::end_of_interrupt();
        }
        VECTOR_IPI => {
            // The inbox was drained on entry (`note_entry`).
            apic::end_of_interrupt();
        }
        VECTOR_SPURIOUS => {}
        v => {
            crate::kprintln!("unexpected interrupt vector {v}");
            apic::end_of_interrupt();
        }
    }
    if frame.vector >= 32 {
        crate::foreign::check_interrupt(frame);
        crate::fault::check_interrupt(frame);
    }
    crate::sched::finish(frame)
}

/// Per CPU: the last anonymous fault answered "run again" (address, error code) and how
/// many times in a row. One that keeps coming back is a page the kernel believes fixed
/// and the CPU does not: said on the console at 1024, 65536 and every 2^20 after.
static REPEAT: [core::sync::atomic::AtomicU64; 3 * crate::cpu::MAX_CPUS] = [const { core::sync::atomic::AtomicU64::new(0) }; 3 * crate::cpu::MAX_CPUS];

fn note_repeat(addr: u64, code: u64, p: &alloc::sync::Arc<crate::obj::Process>) {
    use core::sync::atomic::Ordering::Relaxed;
    let c = crate::cpu::current() as usize * 3;
    let n = if REPEAT[c].load(Relaxed) == addr && REPEAT[c + 1].load(Relaxed) == code {
        REPEAT[c + 2].fetch_add(1, Relaxed) + 1
    } else {
        REPEAT[c].store(addr, Relaxed);
        REPEAT[c + 1].store(code, Relaxed);
        REPEAT[c + 2].store(1, Relaxed);
        1
    };
    if n == 1024 || n == 65536 || (n > 65536 && n % (1 << 20) == 0) {
        let what = p.space.lock().describe_anon(addr);
        crate::kprintln!("anon: {}: fault at {addr:#x} code {code:#x} answered 'run again' {n} times: {what}", crate::sched::current_name());
    }
}

fn handle_exception(frame: &mut TrapFrame) {
    let name = EXCEPTION_NAMES[frame.vector as usize];
    if frame.vector == 3 {
        crate::kprintln!("breakpoint at {:#x}", frame.rip);
        return;
    }
    let cr2 = if frame.vector == 14 {
        Some(x86_64::registers::control::Cr2::read_raw())
    } else {
        None
    };
    // A not-present fault on an anonymous memory mapping is the kernel's own: it fills
    // the page and the access runs again (for foreign and native processes alike: linuxd
    // reaches a program's memory through mappings of the same objects). The kernel's own
    // touches of user memory (a syscall's buffer) come here too; none happens with the
    // faulting space's lock held.
    // A write to a present read-only page there is a copy-on-write fault (a page shared
    // with a clone since a fork): the kernel's too.
    let mut no_memory = false;
    if let Some(addr) = cr2
        && addr < crate::mm::addrspace::USER_END
        && let Some(cur) = crate::sched::current()
        && let Some(p) = cur.process.clone()
    {
        use crate::mm::addrspace::Fill;
        let write = frame.error_code & 2 != 0;
        let exec = frame.error_code & 0x10 != 0;
        let present = frame.error_code & 1 != 0;
        let outcome = if !present {
            p.space.lock().fill(addr, write, exec)
        } else if write && !exec {
            let (outcome, left, l4) = {
                let mut space = p.space.lock();
                let (o, left) = space.write_fault(addr);
                (o, left, space.l4().as_u64())
            };
            // The space's lock is let go: other CPUs are shot down, other mappings of
            // the page cleared, before the write runs again.
            if let Some(left) = left {
                left.finish(l4);
            }
            outcome
        } else {
            Fill::NotAnon
        };
        match outcome {
            Fill::Done => {
                note_repeat(addr, frame.error_code, &p);
                return;
            }
            Fill::NoMemory if frame.from_user() && cur.is_foreign() => {
                if crate::foreign::on_fault_as(&cur, frame, addr, prism_abi::foreign::FAULT_NO_MEMORY) {
                    return;
                }
            }
            Fill::NoMemory => no_memory = true,
            _ => {}
        }
    }
    if frame.from_user()
        && let Some(cur) = crate::sched::current()
        && cur.is_foreign()
        && crate::foreign::on_fault(&cur, frame, cr2.unwrap_or(0))
    {
        return;
    }
    // A native program with a fault handler takes its own fault (`crate::fault`).
    if frame.from_user()
        && let Some(cur) = crate::sched::current()
        && !cur.is_foreign()
        && crate::fault::deliver(&cur, frame, cr2.unwrap_or(0))
    {
        return;
    }
    // A native program's fault that could not be handed to its handler (K10): with the
    // thread killed alone the process lived on without it, holding what the thread had
    // locked. A program that named code for this (`FaultLast`) is sent there instead, on
    // no stack, and that code ends the whole process; procd sees it end without a word,
    // which is a death by SIGKILL to its parent and to the restart rules.
    if frame.from_user()
        && let Some(cur) = crate::sched::current()
        && !cur.is_foreign()
        && let Some(p) = cur.process.as_ref()
        && let last @ 1.. = p.fault_last.load(core::sync::atomic::Ordering::Relaxed)
        && !cur.fault_ended.swap(true, core::sync::atomic::Ordering::Relaxed)
    {
        // The page just below (or at) the stack pointer with no memory to fill it is a
        // stack that cannot grow; the handler's frame would have gone there too.
        let near_stack = cr2.is_some_and(|a| a.wrapping_add(8192) >= frame.rsp && a < frame.rsp.wrapping_add(4096));
        let why = if no_memory && near_stack {
            "out of memory growing a stack"
        } else if no_memory {
            "out of memory"
        } else if cur.in_fault.load(core::sync::atomic::Ordering::Relaxed) {
            "a fault inside its fault handler"
        } else {
            "the handler's frame could not be written on the thread's stack"
        };
        crate::kprintln!(
            "{}: {} at rip={:#x} rsp={:#x} err={:#x}{}; the fault cannot be handed to the program ({}): the process ends",
            crate::sched::current_name(),
            name,
            frame.rip,
            frame.rsp,
            frame.error_code,
            cr2.map(|a| alloc::format!(" addr={a:#x}")).unwrap_or_default(),
            why
        );
        frame.rip = last;
        frame.rflags &= !(0x400 | 0x100);
        return;
    }
    if frame.from_user() {
        let who = crate::sched::current_name();
        crate::kprintln!(
            "{}: {} at rip={:#x} rsp={:#x} err={:#x}{}; thread killed",
            who,
            name,
            frame.rip,
            frame.rsp,
            frame.error_code,
            cr2.map(|a| alloc::format!(" addr={a:#x}")).unwrap_or_default()
        );
        crate::sched::exit_current();
        return;
    }
    panic!(
        "kernel {} (vector {}) err={:#x}{}\n{:#x?}",
        name,
        frame.vector,
        frame.error_code,
        cr2.map(|a| alloc::format!(" addr={a:#x}")).unwrap_or_default(),
        frame
    );
}
