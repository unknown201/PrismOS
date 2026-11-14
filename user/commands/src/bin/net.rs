#![no_std]
#![no_main]

extern crate alloc;

#[allow(unused_imports)]
use prism_commands::{Console, cprint};

prism_rt::entry!(main);


fn main(_arg: u64) {
    let con = Console::new();
    let a = prism_commands::args();
    match a.split_whitespace().next() {
        Some("define" | "undefine" | "networks") => prism_commands::net_networks(&con, a),
        _ => prism_commands::net_info(&con),
    }
}
