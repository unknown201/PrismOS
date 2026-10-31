#![no_std]
#![no_main]

extern crate alloc;

#[allow(unused_imports)]
use prism_commands::{Console, cprint};
use prism_rt::sys;

prism_rt::entry!(main);


fn main(_arg: u64) {
    let con = Console::new();
    #[allow(unused_variables)]
    let a = prism_commands::args();
    let ms = sys::uptime_ms(); cprint!(&con, "{}.{:03} s\r\n", ms / 1000, ms % 1000);
}
