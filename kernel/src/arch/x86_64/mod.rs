//! x86_64 architecture layer. Everything `unsafe` about the CPU lives under here.

pub mod acpi;
pub mod apic;
pub mod fw_cfg;
pub mod gdt;
pub mod idt;
pub mod irq;
pub mod pci;
pub mod percpu;
pub mod rtc;
pub mod serial;
pub mod smp;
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
    rtc::init();
}

/// Reset the machine: the PCI reset register, then the keyboard controller, then a
/// triple fault as the last resort.
pub fn reboot() -> ! {
    use x86_64::instructions::port::Port;
    // SAFETY: standard reset mechanisms; the machine is going away.
    unsafe {
        Port::<u8>::new(0xCF9).write(0x06);
        for _ in 0..100_000 {
            core::hint::spin_loop();
        }
        Port::<u8>::new(0x64).write(0xFE);
        for _ in 0..100_000 {
            core::hint::spin_loop();
        }
        x86_64::instructions::tables::lidt(&x86_64::structures::DescriptorTablePointer { limit: 0, base: x86_64::VirtAddr::new(0) });
        core::arch::asm!("int3", options(noreturn));
    }
}

pub fn halt_loop() -> ! {
    loop {
        x86_64::instructions::hlt();
    }
}
