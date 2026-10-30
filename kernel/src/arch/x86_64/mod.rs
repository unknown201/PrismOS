//! x86_64 architecture layer. Everything `unsafe` about the CPU lives under here.

pub mod apic;
pub mod gdt;
pub mod idt;
pub mod serial;
pub mod trap;

use crate::boot::BootInfo;

/// Early CPU bring-up: segmentation, TSS, interrupt table. Interrupts stay disabled.
pub fn init_cpu(_info: &BootInfo) {
    gdt::init();
    idt::init();
    crate::kprintln!("cpu: gdt/tss/idt loaded");
}

/// Interrupt controller and timer. Called after the heap exists.
pub fn init_interrupts(info: &BootInfo) {
    apic::init(info);
    x86_64::instructions::interrupts::enable();
    crate::kprintln!("cpu: interrupts enabled");
}

pub fn halt_loop() -> ! {
    loop {
        x86_64::instructions::hlt();
    }
}
