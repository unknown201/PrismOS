//! `cluster`: the cluster's name and certificate (setup proposal, step S2).
//!
//!   cluster                where things stand: the name, which certificate, an open setup
//!   cluster setup          (at a console) a one-time code for the setup page, and its address
//!   cluster name <name>    the name browsers and passkeys use (a DNS name, not an address)
//!   cluster local          the interface's certificate from the cluster's own CA
//!   cluster slots          the passkeys that unlock locked nodes (key slots, S4)
//!   cluster unslot <n>     remove one (removing the passkey removes its slot too)
//!
//! The setup page takes the name and the certificate (your own, such as certbot's files, or
//! a local one) and ends with an invite for admin's passkey. Everything but `cluster` alone
//! is the console's or an admin's.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;

use prism_abi::{auth, slots};
use prism_commands::{Console, cprint};
use prism_rt::ipc;

prism_rt::entry!(main);

fn text(r: &ipc::Reply) -> String {
    let mut b = [0u8; prism_abi::IPC_DATA_BYTES];
    let n = r.bytes_at(0, &mut b);
    String::from_utf8_lossy(&b[..n]).into_owned()
}

fn main(_arg: u64) {
    let con = Console::new();
    let args = prism_commands::args().trim();
    let line = if args.is_empty() { "status" } else { args };
    match ipc::Message::new(auth::CLUSTER).bytes(line.as_bytes()).call(slots::AUTH) {
        Ok(r) if r.label() == 0 && line == "setup" => {
            let code = text(&r);
            let addr = prism_commands::workload_ip("webd").unwrap_or_else(|| String::from("<the web interface's address>"));
            cprint!(&con, "setup code: {}   (ten minutes, five tries)\r\n", code.trim());
            cprint!(&con, "open http://{addr}:8080/setup (or https://{addr}/setup) on this network\r\n");
        }
        Ok(r) => {
            for l in text(&r).lines() {
                cprint!(&con, "{l}\r\n");
            }
            if r.label() != 0 && text(&r).is_empty() {
                cprint!(&con, "cluster: refused\r\n");
            }
        }
        Err(e) => cprint!(&con, "authd: {e:?}\r\n"),
    }
}
