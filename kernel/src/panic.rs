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
    crate::arch::x86_64::serial::flush_sync();
    crate::arch::x86_64::halt_loop();
}
