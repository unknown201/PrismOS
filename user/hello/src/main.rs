//! `hello`: the Milestone 2 test program. Prints its node and arguments to the console it
//! was given (which may be a proxy to another node's console), then exits, or with
//! `--loop` prints a heartbeat every two seconds until it is killed.

#![no_std]
#![no_main]

extern crate alloc;

use prism_abi::console::WRITE;
use prism_abi::{PROGRAM_INFO_MAGIC, ProgramInfo, slots};
use prism_rt::{ipc, sys};

prism_rt::entry!(main);

fn say(s: &str) {
    // Keep each message well under the proxy limit (40 words).
    for chunk in s.as_bytes().chunks(240) {
        let _ = ipc::Message::new(WRITE).bytes(chunk).call(slots::ARG0);
    }
}

fn main(_arg: u64) {
    let info = ProgramInfo::current();
    assert_eq!(info.magic, PROGRAM_INFO_MAGIC);
    let node = info.node();
    let args = info.args();
    let looping = args.split_whitespace().any(|a| a == "--loop");
    let tag: alloc::string::String = args.split_whitespace().filter(|a| *a != "--loop").collect::<alloc::vec::Vec<_>>().join(" ");

    say(&alloc::format!("\r\nhello from {node}{}{}\r\n", if tag.is_empty() { "" } else { ": " }, tag));
    if !looping {
        return;
    }
    let ntf = ipc::notification_create().expect("timer notification");
    let mut n = 0u64;
    loop {
        let _ = ipc::timer_set(ntf, 2000, 1);
        let _ = ipc::wait(ntf);
        n += 1;
        say(&alloc::format!("[{node}{}{}] alive {n} ({} s)\r\n", if tag.is_empty() { "" } else { " " }, tag, sys::uptime_ms() / 1000));
    }
}
