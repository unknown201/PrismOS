#![no_std]
#![no_main]

extern crate alloc;

use prism_commands::Console;

prism_rt::entry!(main);

fn main(_arg: u64) {
    let con = Console::new();
    prism_commands::move_process(&con, prism_commands::args());
}
