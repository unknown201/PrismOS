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
    con.write("panicking on purpose...
");
    panic!("panic requested by user");
}
