#![no_std]
#![no_main]

extern crate alloc;

prism_rt::entry!(main);

fn main(_arg: u64) {
    prism_rt::dprintln!("init: hello from user space");
}
