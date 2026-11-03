//! Per-CPU block, reachable through the GS base while in the kernel (`swapgs` on entry
//! from user mode). The assembly entry paths read fixed offsets, so the layout is fixed.
//! The bootstrap CPU's block is static; each AP's is allocated when it starts.

use alloc::boxed::Box;
use x86_64::VirtAddr;
use x86_64::registers::model_specific::{GsBase, KernelGsBase};
use x86_64::structures::tss::TaskStateSegment;

#[repr(C)]
#[allow(dead_code)] // fields are read by the assembly entry paths
pub struct PerCpu {
    /// [0] Pointer to this block (lets Rust code find it from GS).
    pub self_ptr: *const PerCpu,
    /// [8] Kernel stack top of the current thread: `syscall` entry switches to this.
    pub kernel_rsp: u64,
    /// [16] Scratch: user RSP saved on `syscall` entry.
    pub user_rsp: u64,
    /// [24] CPU index.
    pub cpu_id: u64,
    /// [32] Non-zero when threads leaving this CPU wait to be handed over; the exit path
    /// does that once it is off their stacks (`sched::after_switch`).
    pub moves_pending: u64,
    /// [40] This CPU's TSS.
    pub tss: *mut TaskStateSegment,
}

pub const PERCPU_KERNEL_RSP: usize = 8;
pub const PERCPU_USER_RSP: usize = 16;
pub const PERCPU_MOVES_PENDING: usize = 32;

static mut BSP: PerCpu = PerCpu {
    self_ptr: core::ptr::null(),
    kernel_rsp: 0,
    user_rsp: 0,
    cpu_id: 0,
    moves_pending: 0,
    tss: core::ptr::null_mut(),
};

fn install(p: *mut PerCpu) {
    // SAFETY: `p` is this CPU's block for good; GS is how the kernel finds it.
    unsafe {
        (*p).self_ptr = p;
        GsBase::write(VirtAddr::from_ptr(p));
        // User-mode GS base (swapped in on return to ring 3).
        KernelGsBase::write(VirtAddr::new(0));
    }
}

pub fn init_bsp() {
    let p = &raw mut BSP;
    // SAFETY: boot, one CPU; the TSS is the bootstrap CPU's.
    unsafe { (*p).tss = super::gdt::bsp_tss() };
    install(p);
}

/// Set up an AP's block, after its GDT is loaded (loading GS's null selector clears the
/// GS base).
pub fn init_ap(cpu: u32, tss: *mut TaskStateSegment) {
    let p = Box::leak(Box::new(PerCpu {
        self_ptr: core::ptr::null(),
        kernel_rsp: 0,
        user_rsp: 0,
        cpu_id: cpu as u64,
        moves_pending: 0,
        tss,
    }));
    install(p);
}

/// Whether this CPU's block is installed (GS points at it).
pub fn ready() -> bool {
    x86_64::registers::model_specific::GsBase::read().as_u64() != 0
}

/// This CPU's block.
#[inline]
pub fn get() -> &'static mut PerCpu {
    let p: *mut PerCpu;
    // SAFETY: GS points at this CPU's block whenever kernel code runs; only this CPU
    // touches it, with interrupts disabled.
    unsafe {
        core::arch::asm!("mov {}, gs:[0]", out(reg) p, options(nostack, readonly, preserves_flags));
        &mut *p
    }
}

pub fn set_kernel_stack(top: VirtAddr) {
    let me = get();
    me.kernel_rsp = top.as_u64();
    // SAFETY: this CPU's TSS; the CPU reads rsp0 only on a privilege-level change.
    unsafe { (*me.tss).privilege_stack_table[0] = top };
}
