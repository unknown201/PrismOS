//! PrismOS user runtime. Programs link this and provide `fn main()` via the `entry!` macro.

#![no_std]

extern crate alloc;

pub mod sys;

use core::fmt::{self, Write};

pub use prism_abi as abi;

/// Writes to the kernel debug log (serial). Only for bring-up; real output goes through the
/// console service.
pub struct DebugLog;

impl Write for DebugLog {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        sys::debug_log(s);
        Ok(())
    }
}

#[macro_export]
macro_rules! dprint {
    ($($arg:tt)*) => {{ use core::fmt::Write; let _ = write!($crate::DebugLog, $($arg)*); }};
}

#[macro_export]
macro_rules! dprintln {
    () => { $crate::dprint!("\n") };
    ($($arg:tt)*) => {{ $crate::dprint!($($arg)*); $crate::dprint!("\n"); }};
}

/// Declare the program entry point.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn _start(arg: u64) -> ! {
            $crate::__rt_start(arg, $main)
        }
    };
}

#[doc(hidden)]
pub fn __rt_start(arg: u64, main: fn(u64)) -> ! {
    heap::init();
    main(arg);
    sys::thread_exit()
}

mod heap {
    use linked_list_allocator::LockedHeap;

    // Static bump arena for the first milestone; a real heap grows through MemAlloc later.
    const HEAP_SIZE: usize = 256 * 1024;
    #[repr(align(4096))]
    #[allow(dead_code)]
    struct Arena([u8; HEAP_SIZE]);
    static mut ARENA: Arena = Arena([0; HEAP_SIZE]);

    #[global_allocator]
    static HEAP: LockedHeap = LockedHeap::empty();

    pub fn init() {
        // SAFETY: ARENA is only handed to the allocator once, here, before main runs.
        unsafe { HEAP.lock().init(core::ptr::addr_of_mut!(ARENA) as *mut u8, HEAP_SIZE) };
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    dprintln!("user panic: {}", info);
    sys::thread_exit()
}
