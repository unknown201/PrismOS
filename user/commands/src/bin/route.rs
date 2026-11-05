#![no_std]
#![no_main]
extern crate alloc;
use alloc::{string::String, vec::Vec};
use prism_abi::{auth, slots};
use prism_commands::{Console, cprint};
use prism_rt::ipc;
prism_rt::entry!(main);
fn main(_: u64) {
    let con = Console::new();
    let args = prism_commands::args();
    let f: Vec<_> = args.split_whitespace().collect();
    let mut line = String::from(if args.is_empty() { "list" } else { args });
    if f.first() == Some(&"add") && f.len() >= 2 {
        line = alloc::format!("add\nhost = {}\n", f[1]);
        for pair in f[2..].chunks(2) {
            if pair.len() != 2 || !["--to", "--auth", "--allow", "--path", "--app", "--trust", "--expose", "--strip"].contains(&pair[0]) {
                cprint!(&con, "route: expected --field value\r\n");
                return;
            }
            line.push_str(&alloc::format!("{} = {}\n", &pair[0][2..], pair[1]));
        }
    }
    if line.len() > prism_abi::IPC_DATA_BYTES {
        cprint!(&con, "route: command too long\r\n");
        return;
    }
    match ipc::Message::new(auth::ROUTE).bytes(line.as_bytes()).call(slots::AUTH) {
        Ok(r) => {
            let mut b = [0; prism_abi::IPC_DATA_BYTES];
            let n = r.bytes_at(0, &mut b);
            for l in String::from_utf8_lossy(&b[..n]).lines() {
                cprint!(&con, "{l}\r\n");
            }
        }
        Err(e) => cprint!(&con, "route: authd: {e:?}\r\n"),
    }
}
