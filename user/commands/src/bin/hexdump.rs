//! `hexdump [-s offset] [-n bytes] <file>: bytes in hex and text` (`prism_commands::files`; minimal-base proposal Section 5).
#![no_std]
#![no_main]

extern crate alloc;

prism_rt::entry!(main);

fn main(_arg: u64) {
    prism_commands::files::main_of("hexdump", prism_commands::files::hexdump);
}
