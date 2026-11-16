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

/// The admin interface's host for a cluster name (as `prism_web::login::admin`).
fn admin_host(name: &str) -> String {
    match name.strip_suffix(".local") {
        Some(n) => alloc::format!("{n}-admin.local"),
        None => alloc::format!("admin.{name}"),
    }
}

/// The cluster's name and whether it has a certificate of its own, from authd's status.
fn named_with_certificate() -> Option<String> {
    let r = ipc::Message::new(auth::CLUSTER).bytes(b"status").call(slots::AUTH).ok()?;
    let t = text(&r);
    let name = t.lines().find_map(|l| l.strip_prefix("name: "))?.trim();
    let cert = t.lines().find_map(|l| l.strip_prefix("certificate: "))?;
    (!name.starts_with('(') && !cert.starts_with("the build's")).then(|| String::from(name))
}

fn main(_arg: u64) {
    let con = Console::new();
    let args = prism_commands::args().trim();
    let line = if args.is_empty() { "status" } else { args };
    // The gate serves the setup page on the LAN only until the cluster has a certificate for
    // its name; after that a code would open nothing.
    if line == "setup"
        && let Some(name) = named_with_certificate()
    {
        let admin = admin_host(&name);
        cprint!(&con, "the cluster is already set up as {name} with its certificate, so the gate no longer serves a setup page\r\n");
        cprint!(&con, "open https://{admin}/ (with {admin} pointing at the gate's address{})\r\n",
            prism_commands::workload_ip("gate").map(|a| alloc::format!(", {a}")).unwrap_or_default());
        cprint!(&con, "change it here with `cluster name <name>` or `cluster local`; `user invite <name>` enrolls a passkey\r\n");
        return;
    }
    match ipc::Message::new(auth::CLUSTER).bytes(line.as_bytes()).call(slots::AUTH) {
        Ok(r) if r.label() == 0 && line == "setup" => {
            let code = text(&r);
            // webd is on the internal network (gateway proposal G1); the gate serves the
            // setup page on the LAN.
            let addr = prism_commands::workload_ip("gate").unwrap_or_else(|| String::from("<the gate's address>"));
            cprint!(&con, "setup code: {}   (ten minutes, five tries)\r\n", code.trim());
            cprint!(&con, "open http://{addr}/setup on this network\r\n");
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
