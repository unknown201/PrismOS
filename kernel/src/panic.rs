use core::panic::PanicInfo;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // Interrupts off so nothing re-enters the console while we print.
    x86_64::instructions::interrupts::disable();
    crate::arch::x86_64::serial::force_unlock();
    crate::console::fb::force_unlock();
    crate::console::fb::set_enabled(true);
    crate::kprintln!();
    crate::kprintln!("*** KERNEL PANIC ***");
    if let Some(loc) = info.location() {
        crate::kprintln!("at {}:{}:{}", loc.file(), loc.line(), loc.column());
    }
    crate::kprintln!("{}", info.message());
    // An allocation that failed: was the heap full, or only fragmented?
    if let Some((used, size)) = crate::mm::heap::try_stats() {
        crate::kprintln!("kernel heap: {} of {} KiB in use", used / 1024, size / 1024);
    }
    crate::arch::x86_64::serial::flush_sync();
    crate::arch::x86_64::halt_loop();
}
