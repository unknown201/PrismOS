//! `ls [path...]: a folder's entries, or a file's line` (`prism_commands::files`; minimal-base proposal Section 5).
#![no_std]
#![no_main]

extern crate alloc;

prism_rt::entry!(main);

fn main(_arg: u64) {
    prism_commands::files::main_of("ls", prism_commands::files::ls);
}
