//! `web`: where the web interface is (spec Sections 5.8, 5.9). People log in there with
//! passkeys; `cluster setup` gives the cluster its name and certificate, `user invite`
//! enrolls a person.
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
            let status = ipc::Message::new(auth::CLUSTER).bytes(b"status").call(slots::AUTH).map(|r| text(&r)).unwrap_or_default();
            let name = status.lines().find_map(|l| l.strip_prefix("name: ")).filter(|n| !n.starts_with('(')).map(String::from);
            match name {
                Some(n) => cprint!(&con, "web interface: https://{n}/ (at {addr}; http://{addr}:8080/ without TLS)\r\n"),
                None => cprint!(&con, "web interface: https://{addr}/ or http://{addr}:8080/; it has no name yet (`cluster setup`), so passkeys cannot be used\r\n"),
            }
            cprint!(&con, "access: passkeys only; `user invite <name>` enrolls a person, `user list` shows who has one\r\n");
        }
        ["token", ..] => cprint!(&con, "there are no tokens: people log in with passkeys (`user invite <name>`)\r\n"),
        _ => cprint!(&con, "usage: web\r\n"),
    }
}
