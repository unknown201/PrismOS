//! PrismCore: the PrismOS microkernel.
//!
//! Boot flow (see spec Section 3.3): the UEFI bootloader hands us a `BootInfo`, we bring up
//! the CPU and memory, then build the root process from the ramdisk and never return.

#![no_std]
#![no_main]

extern crate alloc;

mod arch;
mod boot;
mod cap;
mod fault;
mod foreign;
mod futex;
mod vclock;
mod console;
mod cpu;
mod ipc;
mod log;
mod migrate;
mod mm;
mod obj;
mod panic;
mod prof;
mod root;
mod sched;
mod syscall;
mod timer;

use bootloader_api::config::{BootloaderConfig, Mapping};

/// Bootloader configuration. Mapping all physical memory lets the kernel touch any frame
/// through a fixed offset, which the frame allocator and page-table code rely on.
pub static BOOTLOADER_CONFIG: BootloaderConfig = {
    let mut config = BootloaderConfig::new_default();
    config.mappings.physical_memory = Some(Mapping::Dynamic);
    config.mappings.dynamic_range_start = Some(0xFFFF_8000_0000_0000);
    config.kernel_stack_size = 256 * 1024;
    config
};

bootloader_api::entry_point!(kernel_main, config = &BOOTLOADER_CONFIG);

/// True while `ProcResume` is waking frozen threads (lets `make_ready` accept them).
pub static MIGRATE_RESUMING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn migrate_resuming() -> bool {
    MIGRATE_RESUMING.load(core::sync::atomic::Ordering::Relaxed)
}

fn kernel_main(raw: &'static mut bootloader_api::BootInfo) -> ! {
    arch::x86_64::serial::init();
    let mut info = boot::BootInfo::from_bootloader(raw);
    if let Some(fb) = info.framebuffer {
        console::fb::init(fb);
    }

    kprintln!();
    kprintln!("PrismCore {} starting (build {})", env!("CARGO_PKG_VERSION"), option_env!("PRISM_BUILD").unwrap_or("dev"));
    kprintln!(
        "physical memory mapped at {:#x}, {} usable MiB, ramdisk {} KiB",
        info.phys_offset.as_u64(),
        info.usable_bytes() / (1024 * 1024),
        info.ramdisk.map(|r| r.len / 1024).unwrap_or(0)
    );

    arch::x86_64::init_cpu(&info);
    mm::init(&mut info);
    arch::x86_64::init_interrupts(&info);
    // The device memory drivers may map: every PCI memory BAR, sized before any program
    // runs and before the other CPUs start (review 3, H4 step 1).
    arch::x86_64::pci::init();
    sched::init();
    arch::x86_64::smp::init_bsp();
    let cpus = arch::x86_64::smp::start_aps(info.rsdp);
    kprintln!("smp: {cpus} CPU(s) online");

    let _root = root::create(&info);
    mm::frame::start_warming();
    kprintln!("kernel: entering scheduler");
    // From here on the framebuffer belongs to the console service.
    console::fb::set_enabled(false);
    sched::start();
}
