#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use core::fmt::Write;

use prism_abi::{pkg, slots};
use prism_commands::{Console, Out, cprint};
use prism_rt::ipc;

prism_rt::entry!(main);

fn main(_arg: u64) {
    let con = Console::new();
    let a = prism_commands::args().trim();
    let sub = a.split_whitespace().next().unwrap_or("ls");
    if !matches!(sub, "ls" | "refs" | "verify") {
        cprint!(&con, "usage: cas ls | refs | verify\r\n");
        return;
    }
    match ipc::Message::new(pkg::CAS).bytes(sub.as_bytes()).call(slots::ARG4) {
        Ok(r) => {
            let mut b = [0u8; 936];
            let n = r.bytes_at(0, &mut b);
            let text = core::str::from_utf8(&b[..n]).unwrap_or("?");
            let mut o = Out(&con, String::new());
            if r.label() != 0 {
                let _ = write!(o, "cas {sub}: {text}\r\n");
                return;
            }
            for line in text.lines() {
                let _ = write!(o, "{line}\r\n");
            }
            if text.is_empty() {
                let _ = write!(o, "(empty)\r\n");
            }
        }
        Err(e) => cprint!(&con, "pkgd: {e:?}\r\n"),
    }
}
