//! `vlan-probe`: a test program for VLAN interfaces (VLAN proposal V2/V3, tools/test_vlan.py).
//!
//! `<tag> [second] [listen] [connect <ip>...]`:
//! - `second`: use the program's second network (`slots::NETWORK2`) instead of its first.
//! - `listen`: accept TCP on port 7 on its network and answer `pong`.
//! - `connect`: every two seconds try each address's port 7 and report on the serial
//!   console when what happens changes: `answered` (pong), `refused` (reset: the address is
//!   reachable, nothing listens) or `unreachable` (no answer in 3 s).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use prism_abi::{ProgramInfo, net, slots};
use prism_rt::{dprintln, ipc, sys};

prism_rt::entry!(main);

const PORT: u64 = 7;

fn pause(ntf: u32, ms: u64) {
    let _ = ipc::timer_set(ntf, ms, 1);
    let _ = ipc::wait(ntf);
}

fn parse_ipv4(s: &str) -> Option<u64> {
    let mut v = 0u64;
    let mut n = 0;
    for p in s.split('.') {
        v = (v << 8) | p.parse::<u8>().ok()? as u64;
        n += 1;
    }
    (n == 4).then_some(v)
}

/// The network every call goes to: the first, unless `second` was given.
static NETWORK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(slots::ARG1);

fn call(m: ipc::Message) -> Option<ipc::Reply> {
    m.call(NETWORK.load(core::sync::atomic::Ordering::Relaxed)).ok()
}

/// A listener on port 7 (retried until netd takes it).
fn open_listener(tag: &str, ntf: u32) -> u64 {
    let l = loop {
        if let Some(r) = call(ipc::Message::new(net::TCP_LISTEN).word(PORT).word(4))
            && r.label() == 0
        {
            break r.word(0);
        }
        pause(ntf, 200);
    };
    dprintln!("vlan-probe {tag}: listening on port {PORT}");
    l
}

/// Answer whoever connected (does not wait for anyone).
fn serve(l: Option<u64>, ntf: u32) {
    let Some(l) = l else { return };
    while let Some(r) = call(ipc::Message::new(net::TCP_ACCEPT).word(l))
        && r.label() == 0
    {
        let h = r.word(0);
        let _ = call(ipc::Message::new(net::TCP_SEND).word(h).bytes(b"pong"));
        pause(ntf, 200);
        let _ = call(ipc::Message::new(net::TCP_SHUTDOWN).word(h));
        pause(ntf, 100);
        let _ = call(ipc::Message::new(net::TCP_CLOSE).word(h));
    }
}

/// One attempt: "answered", "refused" or "unreachable".
fn try_once(ip: u64, l: Option<u64>, ntf: u32) -> &'static str {
    let Some(r) = call(ipc::Message::new(net::TCP_CONNECT).word(ip).word(PORT)) else { return "unreachable" };
    if r.label() != 0 {
        return "unreachable";
    }
    let h = r.word(0);
    let deadline = sys::uptime_ms() + 3000;
    let mut got = String::new();
    let result = loop {
        if sys::uptime_ms() > deadline {
            break "unreachable";
        }
        let Some(i) = call(ipc::Message::new(net::TCP_INFO).word(h)) else { break "unreachable" };
        let bits = i.word(0);
        if bits & net::READY_RECV != 0 {
            if let Some(d) = call(ipc::Message::new(net::TCP_RECV).word(h)) {
                let mut b = [0u8; 64];
                let n = d.bytes_at(1, &mut b);
                got.push_str(core::str::from_utf8(&b[..n]).unwrap_or(""));
            }
            if got.contains("pong") {
                break "answered";
            }
        }
        if bits & net::READY_ERROR != 0 {
            break "refused";
        }
        serve(l, ntf);
        pause(ntf, 50);
    };
    let _ = call(ipc::Message::new(net::TCP_CLOSE).word(h));
    result
}

fn main(_: u64) {
    let ntf = ipc::notification_create().expect("probe timer");
    let args = ProgramInfo::current().args();
    let words: Vec<&str> = args.split_whitespace().collect();
    let Some((tag, rest)) = words.split_first() else {
        dprintln!("vlan-probe: usage: <tag> [listen] [connect <ip>...]");
        return;
    };
    if rest.first() == Some(&"second") {
        NETWORK.store(slots::NETWORK2, core::sync::atomic::Ordering::Relaxed);
    }
    let l = rest.contains(&"listen").then(|| open_listener(tag, ntf));
    let targets: Vec<(&str, u64)> = rest
        .iter()
        .skip_while(|w| **w != "connect")
        .skip(1)
        .filter_map(|t| parse_ipv4(t).map(|ip| (*t, ip)))
        .collect();
    let mut last: Vec<&str> = alloc::vec![""; targets.len()];
    loop {
        for (i, (name, ip)) in targets.iter().enumerate() {
            let r = try_once(*ip, l, ntf);
            if r != last[i] {
                dprintln!("vlan-probe {tag}: {name} {r}");
                last[i] = r;
            }
        }
        for _ in 0..40 {
            serve(l, ntf);
            pause(ntf, 50);
        }
    }
}
