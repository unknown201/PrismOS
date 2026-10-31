#![no_std]
#![no_main]

extern crate alloc;

#[allow(unused_imports)]
use prism_commands::{Console, cprint};

prism_rt::entry!(main);


fn main(_arg: u64) {
    let con = Console::new();
    #[allow(unused_variables)]
    let a = prism_commands::args();
    con.write("dereferencing 0x0...\r\n");
    // SAFETY: deliberately not safe; this is the test.
    unsafe { core::ptr::read_volatile(core::ptr::null::<u64>()) };
}
