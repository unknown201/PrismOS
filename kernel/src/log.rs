//! Kernel debug output: serial first (always), framebuffer when present.

use core::fmt::{self, Write};

/// A line formatted on the stack before it goes to the serial ring in one piece (lines
/// from different CPUs stay whole); anything past the buffer is cut.
struct Line {
    buf: [u8; 1024],
    len: usize,
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

pub fn _print(args: fmt::Arguments) {
    // Serial is the primary debug channel: queued, never waited for (serial.rs).
    let mut line = Line { buf: [0; 1024], len: 0 };
    let _ = line.write_fmt(args);
    crate::arch::x86_64::serial::write(&line.buf[..line.len], false);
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
