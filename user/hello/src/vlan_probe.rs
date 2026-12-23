//! `vlan-probe`: a test program for VLAN interfaces (VLAN proposal V2/V3, tools/test_vlan.py).
//!
//! `<tag> [second] [listen] [connect <ip>...]`:
//! - `second`: use the program's second network (`slots::NETWORK2`) instead of its first.
//! - `listen`: accept TCP on port 7 on its network and answer `pong`. A listener netd no
//!   longer has (netd restarted: its sockets went with it, the interface came back) is
//!   opened again, and the first few it serves after that are said (`served <ip> after
//!   listening again`, tools/test_vlan.py --netd-fault).
//! - `connect`: every two seconds try each address's port 7 and report on the serial
//!   console when what happens changes: `answered` (pong), `refused` (reset: the address is
//!   reachable, nothing listens) or `unreachable` (no answer in 3 s).
//! - `frames`: the first answer is read with TCP_RECV_FRAME, first through a read-only view
//!   of a frame (netd must refuse it: it cannot write there, review of 52a95b0), then
//!   through the frame itself, read-write; said once on the serial console.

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

/// The listener's handle (NONE: it does not listen).
static LISTENER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(NONE);
const NONE: u64 = u64::MAX;
/// Connections still to be said after listening again.
static TO_SAY: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Answer whoever connected (does not wait for anyone).
fn serve(tag: &str, ntf: u32) {
    use core::sync::atomic::Ordering::Relaxed;
    let l = LISTENER.load(Relaxed);
    if l == NONE {
        return;
    }
    loop {
        let Some(r) = call(ipc::Message::new(net::TCP_ACCEPT).word(l)) else { return };
        match r.label() {
            0 => {}
            2 => return,
            _ => {
                dprintln!("vlan-probe {tag}: its listener is gone (netd restarted?): listening again");
                LISTENER.store(open_listener(tag, ntf), Relaxed);
                TO_SAY.store(8, Relaxed);
                return;
            }
        }
        let h = r.word(0);
        if TO_SAY.load(Relaxed) > 0 {
            TO_SAY.fetch_sub(1, Relaxed);
            let ip = (r.word(1) as u32).to_be_bytes();
            dprintln!("vlan-probe {tag}: served {}.{}.{}.{} after listening again", ip[0], ip[1], ip[2], ip[3]);
        }
        let _ = call(ipc::Message::new(net::TCP_SEND).word(h).bytes(b"pong"));
        pause(ntf, 200);
        let _ = call(ipc::Message::new(net::TCP_SHUTDOWN).word(h));
        pause(ntf, 100);
        let _ = call(ipc::Message::new(net::TCP_CLOSE).word(h));
    }
}

/// One attempt: "answered", "refused" or "unreachable".
fn try_once(tag: &str, ip: u64, ntf: u32) -> &'static str {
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
        if bits & net::READY_RECV != 0 && FRAMES.swap(false, core::sync::atomic::Ordering::Relaxed) {
            let (said, n) = recv_frames(h);
            dprintln!("vlan-probe: frames: {said}");
            got.push_str(&n);
        }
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
        serve(tag, ntf);
        pause(ntf, 50);
    };
    let _ = call(ipc::Message::new(net::TCP_CLOSE).word(h));
    result
}

static FRAMES: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// `frames`: what a read-only view and then the frame itself got from TCP_RECV_FRAME, and
/// the bytes the second read.
fn recv_frames(h: u64) -> (String, String) {
    use prism_abi::Rights;
    use prism_rt::mem;
    let Ok((frame, va)) = mem::alloc_mapped(1) else { return (String::from("no frame"), String::new()) };
    let Ok(view) = mem::frame_sub(frame, 0, 1, Rights::READ | Rights::MAP) else { return (String::from("no view"), String::new()) };
    let ro = match call(ipc::Message::new(net::TCP_RECV_FRAME).word(h).word(64).word(0).cap(view)) {
        Some(r) if r.label() != 0 => String::from("a read-only view refused"),
        Some(r) => alloc::format!("a read-only view taken ({} bytes)", r.word(1)),
        None => String::from("netd did not answer a read-only view"),
    };
    let (rw, text) = match call(ipc::Message::new(net::TCP_RECV_FRAME).word(h).word(64).word(0).cap(frame)) {
        Some(r) if r.label() == 0 => {
            let n = (r.word(1) as usize).min(64);
            // SAFETY: the frame is mapped here, one page.
            let b = unsafe { core::slice::from_raw_parts(va as *const u8, n) };
            let t = String::from(core::str::from_utf8(b).unwrap_or(""));
            (alloc::format!("the frame read {n} bytes"), t)
        }
        Some(r) => (alloc::format!("the frame refused ({})", r.label()), String::new()),
        None => (String::from("netd did not answer the frame"), String::new()),
    };
    (alloc::format!("{ro}; {rw}"), text)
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
    FRAMES.store(rest.contains(&"frames"), core::sync::atomic::Ordering::Relaxed);
    if rest.contains(&"listen") {
        LISTENER.store(open_listener(tag, ntf), core::sync::atomic::Ordering::Relaxed);
    }
    // `many`: datagram sockets until netd refuses one, 520 at most (review 4, M10: a
    // workload network's sockets have a limit, 512, refused only with `strict = sockets`);
    // said, and all of them closed again.
    if rest.contains(&"many") {
        // (Its interface first: asked until netd answers.)
        pause(ntf, 2000);
        let mut held: Vec<u64> = Vec::new();
        let mut refused = None;
        while held.len() < 520 {
            match call(ipc::Message::new(net::UDP_OPEN).word(0).word(0)) {
                Some(r) if r.label() == 0 => held.push(r.word(0)),
                Some(r) => {
                    refused = Some(r.label());
                    break;
                }
                None => break,
            }
        }
        match refused {
            Some(e) => dprintln!("vlan-probe {tag}: many: {} sockets, the next was refused ({e})", held.len()),
            None => dprintln!("vlan-probe {tag}: many: {} sockets, none refused", held.len()),
        }
        for h in held {
            let _ = call(ipc::Message::new(net::UDP_CLOSE).word(h));
        }
        dprintln!("vlan-probe {tag}: many: closed");
    }
    let targets: Vec<(&str, u64)> = rest
        .iter()
        .skip_while(|w| **w != "connect")
        .skip(1)
        .filter_map(|t| parse_ipv4(t).map(|ip| (*t, ip)))
        .collect();
    let mut last: Vec<&str> = alloc::vec![""; targets.len()];
    loop {
        for (i, (name, ip)) in targets.iter().enumerate() {
            let r = try_once(tag, *ip, ntf);
            if r != last[i] {
                dprintln!("vlan-probe {tag}: {name} {r}");
                last[i] = r;
            }
        }
        for _ in 0..40 {
            serve(tag, ntf);
            pause(ntf, 50);
        }
    }
}
