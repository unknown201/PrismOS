//! `web`: the web interface's address and access token (spec Section 5.8).
//!
//!   web                    where the interface is and whether a token is set
//!   web token <secret>     require this token (its BLAKE3 hash goes to /etc/web.token)
//!   web token off          open the interface to the LAN again
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;

use prism_abi::{CapSlot, net, slots};
use prism_commands::{Console, cprint};
use prism_rt::ipc;

prism_rt::entry!(main);

const NETD: CapSlot = slots::ARG1;
const STORE: CapSlot = slots::ARG6;
const TOKEN_FILE: &str = "/etc/web.token";

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&alloc::format!("{x:02x}"));
    }
    s
}


fn main(_arg: u64) {
    let con = Console::new();
    let args = prism_commands::args();
    let words: alloc::vec::Vec<&str> = args.split_whitespace().collect();
    match words.as_slice() {
        [] => {
            // The web interface is a workload with an address of its own (W2); without one it
            // is at the address of the node it runs on.
            let addr = match prism_commands::workload_ip("webd") {
                Some(ip) => ip,
                None => match ipc::Message::new(net::INFO).call(NETD) {
                    Ok(r) if r.label() == 0 => {
                        let v = r.word(1);
                        alloc::format!("{}.{}.{}.{}", (v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255)
                    }
                    _ => String::from("<node>"),
                },
            };
            let locked = prism_store::Store(STORE).resolve(TOKEN_FILE).is_ok();
            cprint!(&con, "web interface: https://{addr}/ (TLS, with the node's certificate) or http://{addr}:8080/\r\n");
            if locked {
                cprint!(&con, "access: token required (set with `web token <secret>`, `web token off` opens it)\r\n");
            } else {
                cprint!(&con, "access: open to the LAN; `web token <secret>` requires a login\r\n");
            }
        }
        ["token", "off"] => {
            let s = prism_store::Store(STORE);
            match s.node(TOKEN_FILE).and_then(|id| s.delete(id)) {
                Ok(()) => cprint!(&con, "token removed: the interface is open to the LAN\r\n"),
                Err(e) => cprint!(&con, "web: {}\r\n", e.msg),
            }
        }
        ["token", secret] => {
            let digest = hex(blake3::hash(secret.as_bytes()).as_bytes());
            // A node tagged `secret web-token sync`: durable the moment it is written.
            match prism_store::Store(STORE).write_path(TOKEN_FILE, &["secret", "web-token", "sync"], digest.as_bytes()) {
                Ok(_) => cprint!(&con, "token set: browsers must log in (the hash is in {TOKEN_FILE})\r\n"),
                Err(e) => cprint!(&con, "web: {}\r\n", e.msg),
            }
        }
        _ => cprint!(&con, "usage: web | web token <secret> | web token off\r\n"),
    }
}
