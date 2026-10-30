//! Per-CPU block, reachable through the GS base while in the kernel (`swapgs` on entry
//! from user mode). The assembly entry paths read fixed offsets, so the layout is fixed.

use x86_64::VirtAddr;
use x86_64::registers::model_specific::{GsBase, KernelGsBase};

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
}

pub const PERCPU_KERNEL_RSP: usize = 8;
pub const PERCPU_USER_RSP: usize = 16;

static mut BSP: PerCpu = PerCpu {
    self_ptr: core::ptr::null(),
    kernel_rsp: 0,
    user_rsp: 0,
    cpu_id: 0,
};

pub fn init_bsp() {
    // SAFETY: single CPU during boot; BSP is only accessed through this module.
    unsafe {
        let p = &raw mut BSP;
        (*p).self_ptr = p;
        GsBase::write(VirtAddr::from_ptr(p));
        // User-mode GS base (swapped in on return to ring 3).
        KernelGsBase::write(VirtAddr::new(0));
    }
}

/// Current CPU's block.
#[inline]
pub fn get() -> &'static mut PerCpu {
    // SAFETY: single CPU; interrupts are disabled whenever the kernel runs, so there is
    // no concurrent access.
    unsafe { &mut *core::ptr::addr_of_mut!(BSP) }
}

pub fn set_kernel_stack(top: VirtAddr) {
    get().kernel_rsp = top.as_u64();
    super::gdt::set_kernel_stack(top);
}
