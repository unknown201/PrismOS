//! Kernel debug output: serial first (always), framebuffer when present.

use core::fmt::{self, Write};

pub fn _print(args: fmt::Arguments) {
    // Serial is the primary debug channel; it never blocks on a lock held by a dead CPU
    // because we use try-paths in panic.
    crate::arch::x86_64::serial::with_port(|p| {
        let _ = p.write_fmt(args);
    });
    crate::console::fb::with_console(|c| {
        let _ = c.write_fmt(args);
    });
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => { $crate::log::_print(format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! kprintln {
    () => { $crate::kprint!("\n") };
    ($($arg:tt)*) => {{ $crate::log::_print(format_args!($($arg)*)); $crate::kprint!("\n"); }};
}
