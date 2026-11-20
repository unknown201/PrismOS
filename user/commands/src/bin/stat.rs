//! `stat <target>: a node's size, digest, tags, owner, times` (`prism_commands::files`; minimal-base proposal Section 5).
#![no_std]
#![no_main]

extern crate alloc;

prism_rt::entry!(main);

fn main(_arg: u64) {
    prism_commands::files::main_of("stat", prism_commands::files::stat);
}
