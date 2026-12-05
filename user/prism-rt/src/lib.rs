//! PrismOS user runtime. Programs link this and declare `fn main(arg: u64)` through
//! `entry!`. Provides syscall wrappers, typed capability helpers, a heap, thread spawning,
//! IPC convenience and the panic handler.

#![no_std]

extern crate alloc;
#[doc(hidden)]
pub extern crate alloc as __alloc;

pub mod auth;
pub mod cap;
pub mod ipc;
pub mod mem;
pub mod small;
pub mod sys;
pub mod thread;

use core::fmt::{self, Write};

pub use prism_abi as abi;

/// Writes to the kernel debug log (serial). For bring-up and diagnostics; normal output
/// goes through the console service.
pub struct DebugLog;

impl Write for DebugLog {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        sys::debug_log(s);
        Ok(())
    }
}

/// Debug output reaches the kernel log in one piece per call, so lines printed by threads
/// on different CPUs never interleave mid-line.
#[macro_export]
macro_rules! dprint {
    ($($arg:tt)*) => {{ $crate::sys::debug_log(&$crate::__alloc::format!($($arg)*)); }};
}

#[macro_export]
macro_rules! dprintln {
    () => { $crate::sys::debug_log("\n") };
    ($($arg:tt)*) => {{
        let mut line = $crate::__alloc::format!($($arg)*);
        line.push('\n');
        $crate::sys::debug_log(&line);
    }};
}

/// Declare the program entry point. The kernel enters `_start(arg, ipc_page)`.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn _start(arg: u64, _ipc: u64) -> ! {
            $crate::__rt_start(arg, $main)
        }
    };
}

#[doc(hidden)]
pub fn __rt_start(arg: u64, main: fn(u64)) -> ! {
    mem::heap::init();
    main(arg);
    sys::thread_exit()
}

/// The current thread's block (header + IPC buffer), found through the FS base the kernel
/// set for this thread.
pub fn thread_block() -> &'static mut abi::ThreadBlock {
    let addr: u64;
    // SAFETY: FS base (GS base with the feature `tls`: FS is the C library's then) points
    // at this thread's block; its first word is its own address.
    unsafe {
        #[cfg(not(feature = "tls"))]
        core::arch::asm!("mov {}, fs:[0]", out(reg) addr, options(nostack, readonly, preserves_flags));
        #[cfg(feature = "tls")]
        core::arch::asm!("mov {}, gs:[0]", out(reg) addr, options(nostack, readonly, preserves_flags));
        &mut *(addr as *mut abi::ThreadBlock)
    }
}

/// The current thread's IPC buffer.
pub fn ipc_buffer() -> &'static mut abi::IpcBuffer {
    &mut thread_block().ipc
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    dprintln!("\n[user panic] {}", info);
    if thread::WHOLE.load(core::sync::atomic::Ordering::Relaxed) {
        thread::end_this_process()
    }
    sys::thread_exit()
}
