//! x86_64 architecture layer. Everything `unsafe` about the CPU lives under here.

pub mod apic;
pub mod gdt;
pub mod idt;
pub mod irq;
pub mod percpu;
pub mod serial;
pub mod syscall;
pub mod trap;
pub mod tsc;

use crate::boot::BootInfo;

/// Early CPU bring-up: segmentation, TSS, interrupt table, syscall MSRs, per-CPU block.
/// Interrupts stay disabled.
pub fn init_cpu(_info: &BootInfo) {
    gdt::init();
    idt::init();
    percpu::init_bsp();
    syscall::init();
    // Write-protect kernel pages from ring 0 too, so a stray write through a read-only
    // mapping faults instead of silently succeeding.
    // SAFETY: setting WP only tightens enforcement.
    unsafe {
        use x86_64::registers::control::{Cr0, Cr0Flags};
        Cr0::update(|f| f.insert(Cr0Flags::WRITE_PROTECT));
    }
    crate::kprintln!("cpu: gdt/tss/idt/syscall ready");
}

/// Interrupt controller and timer. Called after the heap exists. Interrupts are enabled
/// only when the scheduler enters the first thread.
pub fn init_interrupts(info: &BootInfo) {
    apic::init(info);
}

pub fn halt_loop() -> ! {
    loop {
        x86_64::instructions::hlt();
    }
}
