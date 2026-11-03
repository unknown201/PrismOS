//! `web`: the web interface's address and who may log in to it (spec Sections 5.8, 5.9).
//!
//!   web                    where the interface is and whether a login is required
//!   web token <secret>     the `admin` account's token (same as `user token admin <secret>`)
//!   web token off          admin cannot log in from a browser (the interface is open only
//!                          while no account has a token)
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;

use prism_abi::{CapSlot, auth, net, slots};
use prism_commands::{Console, cprint};
use prism_rt::ipc;

prism_rt::entry!(main);

const NETD: CapSlot = slots::ARG1;

fn text(r: &ipc::Reply) -> String {
    let mut b = [0u8; 400];
    let n = r.bytes_at(0, &mut b);
    String::from_utf8_lossy(&b[..n]).into_owned()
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
            let locked = ipc::Message::new(auth::LOCKED).call(slots::AUTH).map(|r| r.word(0) != 0).unwrap_or(false);
            cprint!(&con, "web interface: https://{addr}/ (TLS, with the node's certificate) or http://{addr}:8080/\r\n");
            if locked {
                cprint!(&con, "access: log in with an account (`user list`; `user token <name> <secret>` sets one)\r\n");
            } else {
                cprint!(&con, "access: open to the LAN until an account has a token (`web token <secret>` gives admin one)\r\n");
            }
        }
        ["token", secret] => {
            let line = alloc::format!("token admin {secret}");
            match ipc::Message::new(auth::USER).bytes(line.as_bytes()).call(slots::AUTH) {
                Ok(r) => cprint!(&con, "{}\r\n", text(&r).trim_end()),
                Err(e) => cprint!(&con, "authd: {e:?}\r\n"),
            }
        }
        _ => cprint!(&con, "usage: web | web token <secret>|off\r\n"),
    }
}
