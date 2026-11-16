//! `cluster`: the cluster's name and certificate (setup proposal, step S2).
//!
//!   cluster                where things stand: the name, which certificate, an open setup
//!   cluster setup          (at a console) a clean start of the cluster's web identity: asks
//!                          for the name, makes a new local CA and certificate, removes every
//!                          passkey, invite and session, and prints admin's invite and a code
//!                          for the CA download page; a blank node also gets a setup page code
//!   cluster trust          (at a console) a new code for the CA download page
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
use prism_commands::{Console, Input, cprint};
use prism_web::login;
use prism_rt::ipc;

prism_rt::entry!(main);

fn text(r: &ipc::Reply) -> String {
    let mut b = [0u8; prism_abi::IPC_DATA_BYTES];
    let n = r.bytes_at(0, &mut b);
    String::from_utf8_lossy(&b[..n]).into_owned()
}

fn call(line: &str) -> Result<String, String> {
    match ipc::Message::new(auth::CLUSTER).bytes(line.as_bytes()).call(slots::AUTH) {
        Ok(r) if r.label() == 0 => Ok(text(&r)),
        Ok(r) => Err(Some(text(&r)).filter(|t| !t.trim().is_empty()).unwrap_or_else(|| String::from("cluster: refused"))),
        Err(e) => Err(alloc::format!("authd: {e:?}")),
    }
}

fn get<'a>(t: &'a str, k: &str) -> Option<&'a str> {
    t.lines().find_map(|l| l.strip_prefix(k)).map(str::trim)
}

fn gate_addr() -> String {
    // webd is on the internal network (gateway proposal G1); the gate answers on the LAN.
    prism_commands::workload_ip("gate").unwrap_or_else(|| String::from("<the gate's address>"))
}

/// `cluster setup`: see the top of this file.
fn setup(con: &Console) {
    let pre = match call("setup") {
        Ok(t) => t,
        Err(e) => {
            for l in e.lines() {
                cprint!(con, "{l}\r\n");
            }
            return;
        }
    };
    let addr = gate_addr();
    let mut input = Input::new(con);
    if get(&pre, "name ").is_none() {
        let code = pre.trim();
        cprint!(con, "this cluster has no name yet.\r\n");
        cprint!(con, "either open http://{addr}/setup on this network with the setup code {code} (ten minutes, five tries),\r\n");
        cprint!(con, "or name it here: a local CA and its certificate are made, and admin gets an invite.\r\n");
    } else {
        let name = get(&pre, "name ").unwrap_or("");
        cprint!(con, "`cluster setup` starts the cluster's web identity again (it is {name} now).\r\n");
        cprint!(con, "it removes: the cluster's name, its certificate and local CA (a NEW CA is made, so every\r\n");
        cprint!(con, "  device must trust it again), every passkey (and its node key slot), every pending invite\r\n");
        cprint!(con, "  and every session (everyone signs in again; admin gets a new invite)\r\n");
        cprint!(con, "it keeps: workloads, the store and its data, accounts and policy, the cluster secret\r\n");
        match input.line(con, "type yes to continue: ") {
            Some(a) if a.trim() == "yes" => {}
            _ => {
                cprint!(con, "nothing changed\r\n");
                return;
            }
        }
    }
    let name = loop {
        let Some(typed) = input.line(con, "cluster name (for example yavos.lan): ") else {
            cprint!(con, "nothing changed\r\n");
            return;
        };
        if typed.trim().is_empty() {
            cprint!(con, "nothing changed\r\n");
            return;
        }
        match login::check_name(&typed) {
            Ok(n) => break n,
            Err(e) => cprint!(con, "{e}\r\n"),
        }
    };
    let t = match call(&alloc::format!("reset {name}")) {
        Ok(t) => t,
        Err(e) => {
            for l in e.lines() {
                cprint!(con, "{l}\r\n");
            }
            return;
        }
    };
    let (admin, signin) = (login::admin(&name), login::signin(&name));
    cprint!(con, "the cluster is {name}, with a new local CA\r\n");
    if let Some(r) = get(&t, "removed ") {
        let n: alloc::vec::Vec<&str> = r.split_whitespace().collect();
        if let [k, i, s] = n.as_slice() {
            cprint!(con, "removed {k} passkey(s), {i} invite(s), {s} session(s)\r\n");
        }
    }
    if let Some(fp) = get(&t, "sha256 ") {
        cprint!(con, "the CA's SHA-256 fingerprint (the download page shows it too):\r\n  {fp}\r\n");
    }
    if let Some(code) = get(&t, "trust ") {
        cprint!(con, "1. trust the CA: open http://{addr}/ on this network, type the trust code {code} (ten minutes, five tries)\r\n");
        cprint!(con, "   and install the certificate it gives\r\n");
    }
    cprint!(con, "2. name the hosts (DNS or a hosts file):\r\n  {addr} {admin} {signin}\r\n");
    if let Some(code) = get(&t, "invite ") {
        cprint!(con, "3. enroll admin's passkey (24 h, once): https://{signin}/#invite={code}\r\n");
    }
}

fn main(_arg: u64) {
    let con = Console::new();
    let args = prism_commands::args().trim();
    let line = if args.is_empty() { "status" } else { args };
    if line == "setup" {
        return setup(&con);
    }
    match ipc::Message::new(auth::CLUSTER).bytes(line.as_bytes()).call(slots::AUTH) {
        Ok(r) if r.label() == 0 && line == "trust" => {
            let t = text(&r);
            let addr = gate_addr();
            if let Some(code) = get(&t, "trust ") {
                cprint!(&con, "trust code: {code}   (ten minutes, five tries)\r\n");
                cprint!(&con, "open http://{addr}/ on this network to download the cluster's CA certificate\r\n");
            }
            if let Some(fp) = get(&t, "sha256 ") {
                cprint!(&con, "the CA's SHA-256 fingerprint (the page shows it too):\r\n  {fp}\r\n");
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
