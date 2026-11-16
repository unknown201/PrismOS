//! `cluster`: the cluster's name and certificate (setup proposal, step S2).
//!
//!   cluster                where things stand: the name, which certificate, an open setup
//!   cluster setup          (at a console) a one-time code for the setup page, and its address;
//!                          on a set-up cluster with a local CA, a code for the CA download page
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

/// The admin interface's host for a cluster name (as `prism_web::login::admin`).
fn admin_host(name: &str) -> String {
    match name.strip_suffix(".local") {
        Some(n) => alloc::format!("{n}-admin.local"),
        None => alloc::format!("admin.{name}"),
    }
}

/// The sign-in host for a cluster name (as `prism_web::login::signin`).
fn signin_host(name: &str) -> String {
    if name.ends_with(".local") { String::from(name) } else { alloc::format!("auth.{name}") }
}

fn main(_arg: u64) {
    let con = Console::new();
    let args = prism_commands::args().trim();
    let line = if args.is_empty() { "status" } else { args };
    match ipc::Message::new(auth::CLUSTER).bytes(line.as_bytes()).call(slots::AUTH) {
        Ok(r) if r.label() == 0 && line == "setup" => {
            let t = text(&r);
            let get = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)).map(str::trim);
            // webd is on the internal network (gateway proposal G1); the gate answers on the LAN.
            let gate = prism_commands::workload_ip("gate");
            let addr = gate.clone().unwrap_or_else(|| String::from("<the gate's address>"));
            if let Some(name) = get("name ") {
                // A named cluster with its certificate: the setup page is closed.
                let (admin, signin) = (admin_host(name), signin_host(name));
                cprint!(&con, "the cluster is already set up as {name} with its certificate, so there is no setup page\r\n");
                if let Some(code) = get("trust ") {
                    cprint!(&con, "trust code: {code}   (ten minutes, five tries)\r\n");
                    cprint!(&con, "open http://{addr}/ on this network to download the cluster's CA certificate\r\n");
                    if let Some(fp) = get("sha256 ") {
                        cprint!(&con, "the CA's SHA-256 fingerprint (the page shows it too):\r\n  {fp}\r\n");
                    }
                }
                cprint!(&con, "then open https://{admin}/ (with {admin} and {signin} pointing at {addr})\r\n");
                cprint!(&con, "change it here with `cluster name <name>` or `cluster local`; `user invite <name>` enrolls a passkey\r\n");
            } else {
                cprint!(&con, "setup code: {}   (ten minutes, five tries)\r\n", t.trim());
                cprint!(&con, "open http://{addr}/setup on this network\r\n");
            }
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
