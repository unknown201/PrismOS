//! `webd`: the web interface server (spec Section 5.8). It serves the `ui` package (a WASM
//! application and its loader) over HTTP on port 8080 and bridges one WebSocket per browser
//! tab to the OS: programs run through `procd` with a console that is a badged copy of this
//! service's endpoint, so their output streams back to the tab that started them, and the
//! tables of the interface are answered straight from `procd`, `fabricd`, `pkgd`, `init` and
//! `fsd`. The browser does the rendering; this service only relays.
//!
//! Two threads: the main thread is the console every web-started program writes to (its
//! endpoint, badge = the command id), the network thread owns the sockets.
#![no_std]
#![no_main]

extern crate alloc;

mod http;
mod ops;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, console, net, slots};
use prism_rt::{cap, dprintln, ipc, mem, sys, thread};
use spin::Mutex;

prism_rt::entry!(main);

pub const NETD: CapSlot = slots::ARG1;
pub const FABRIC: CapSlot = slots::ARG2;
pub const PROCD: CapSlot = slots::ARG3;
pub const PKGD: CapSlot = slots::ARG4;
pub const SVC: CapSlot = slots::ARG5;
pub const FSD: CapSlot = slots::ARG6;
const PORT: u64 = 8080;

/// Notification bits of the network thread.
const BIT_CONSOLE: u64 = 1 << 0;
const BIT_LISTEN: u64 = 1 << 1;
const BIT_TIMER: u64 = 1 << 2;
pub const BIT_EXIT: u64 = 1 << 3;
const CONN_BIT0: u32 = 8;
const MAX_CONNS: usize = 48;
/// A connection that sent nothing for this long and is not a WebSocket is dropped.
const IDLE_MS: u64 = 15_000;

/// A web-started program's console: the badge on its console cap is the command id the
/// browser chose, so its output finds its way back.
pub struct Session {
    pub id: u64,
    pub conn: usize,
    pub pid: u64,
    pub node: String,
    /// procd of the node the program runs on, when not ours (a proxy we own).
    pub procd: Option<CapSlot>,
    pub out: Vec<u8>,
    pub input: VecDeque<u8>,
    pub subs: Vec<CapSlot>,
    pub done: bool,
}

pub struct Shared {
    pub sessions: Vec<Session>,
    pub net_ntf: CapSlot,
    pub node: String,
}

pub static SHARED: Mutex<Shared> = Mutex::new(Shared { sessions: Vec::new(), net_ntf: 0, node: String::new() });

// --- the console side: programs talk to us like they talk to the console service --------------

fn main(_arg: u64) {
    let instance = sys::uptime_ms().max(1);
    let ntf = ipc::notification_create().expect("webd notification");
    SHARED.lock().net_ntf = ntf;
    thread::spawn(net_thread, ntf as u64).expect("network thread");

    let ep = slots::ARG0;
    let mut scratch = [0u8; console::MAX_BYTES];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        let reply = match msg.label() {
            console::WRITE => {
                let n = msg.bytes_at(0, &mut scratch);
                let badge = msg.badge();
                let mut sh = SHARED.lock();
                let i = sh.sessions.iter().position(|s| s.id == badge && !s.done).or_else(|| sh.sessions.iter().rposition(|s| !s.done));
                if let Some(i) = i {
                    sh.sessions[i].out.extend_from_slice(&scratch[..n]);
                }
                let ntf = sh.net_ntf;
                drop(sh);
                let _ = ipc::signal(ntf, BIT_CONSOLE);
                ipc::Message::new(0)
            }
            console::READ => {
                let badge = msg.badge();
                let mut sh = SHARED.lock();
                let mut n = 0;
                if let Some(s) = sh.sessions.iter_mut().find(|s| s.id == badge) {
                    n = s.input.len().min(console::MAX_BYTES - 8);
                    for (i, b) in s.input.drain(..n).enumerate() {
                        scratch[i] = b;
                    }
                }
                drop(sh);
                ipc::Message::new(0).word(instance).bytes(&scratch[..n])
            }
            console::SUBSCRIBE => {
                let badge = msg.badge();
                let r = ipc::notification_create().and_then(|n| cap::copy(0, n, 0, Rights::SEND).map(|mine| (n, mine)));
                match r {
                    Ok((n, mine)) => {
                        let mut sh = SHARED.lock();
                        if let Some(s) = sh.sessions.iter_mut().find(|s| s.id == badge) {
                            s.subs.push(mine);
                        }
                        drop(sh);
                        ipc::Message::new(0).cap(n)
                    }
                    Err(_) => ipc::Message::new(1),
                }
            }
            console::CLEAR => {
                let badge = msg.badge();
                let mut sh = SHARED.lock();
                if let Some(s) = sh.sessions.iter_mut().find(|s| s.id == badge) {
                    s.out.extend_from_slice(b"\x1b[2J");
                }
                let ntf = sh.net_ntf;
                drop(sh);
                let _ = ipc::signal(ntf, BIT_CONSOLE);
                ipc::Message::new(0)
            }
            _ => ipc::Message::new(1),
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}

// --- the network side -----------------------------------------------------------------------------

struct Conn {
    handle: u64,
    rx: Vec<u8>,
    tx: Vec<u8>,
    ws: bool,
    close_after_flush: bool,
    closed: bool,
    since: u64,
}

fn subscribe(handle: u64, bits: u64, ntf: CapSlot) {
    if let Ok(c) = cap::copy(0, ntf, 0, Rights::SEND) {
        let _ = ipc::Message::new(net::TCP_SUBSCRIBE).word(handle).word(bits).cap(c).call(NETD);
        let _ = cap::delete(c);
    }
}

fn listen(ntf: CapSlot) -> u64 {
    loop {
        if let Ok(r) = ipc::Message::new(net::TCP_LISTEN).word(PORT).word(8).call(NETD)
            && r.label() == 0
        {
            let h = r.word(0);
            subscribe(h, BIT_LISTEN, ntf);
            dprintln!("webd: listening on port {PORT}");
            return h;
        }
        // No address yet: netd is still waiting for DHCP.
        let _ = ipc::timer_set(ntf, 500, BIT_TIMER);
        let _ = ipc::wait(ntf);
    }
}

extern "C" fn net_thread(ntf: u64) -> ! {
    let ntf = ntf as CapSlot;
    let listener = listen(ntf);
    let mut conns: Vec<Option<Conn>> = (0..MAX_CONNS).map(|_| None).collect();
    let mut files: Vec<(String, Option<Vec<u8>>)> = Vec::new();
    let mut buf = [0u8; net::MAX_BYTES];
    loop {
        let _ = ipc::timer_set(ntf, 1000, BIT_TIMER);
        let bits = ipc::wait(ntf).unwrap_or(0);
        let now = sys::uptime_ms();

        // New connections.
        while let Ok(r) = ipc::Message::new(net::TCP_ACCEPT).word(listener).call(NETD) {
            if r.label() != 0 {
                break;
            }
            let handle = r.word(0);
            match conns.iter().position(|c| c.is_none()) {
                Some(i) => {
                    subscribe(handle, 1 << (CONN_BIT0 + i as u32), ntf);
                    conns[i] = Some(Conn { handle, rx: Vec::new(), tx: Vec::new(), ws: false, close_after_flush: false, closed: false, since: now });
                }
                None => {
                    let _ = ipc::Message::new(net::TCP_CLOSE).word(handle).call(NETD);
                }
            }
        }

        // Programs that finished (procd signalled, or once a second).
        if bits & (BIT_EXIT | BIT_TIMER) != 0 {
            ops::check_exits();
        }

        for (i, slot) in conns.iter_mut().enumerate() {
            let Some(c) = slot.as_mut() else { continue };
            // Receive everything waiting.
            let mut finished = false;
            loop {
                let Ok(r) = ipc::Message::new(net::TCP_RECV).word(c.handle).call(NETD) else {
                    c.closed = true;
                    break;
                };
                if r.label() != 0 {
                    c.closed = true;
                    break;
                }
                let n = r.bytes_at(1, &mut buf);
                if n > 0 {
                    c.rx.extend_from_slice(&buf[..n]);
                    c.since = now;
                }
                if r.word(0) == net::TCP_FINISHED {
                    finished = true;
                }
                if n == 0 {
                    break;
                }
            }
            // HTTP request or WebSocket frames.
            if !c.ws {
                if let Some((req, used)) = http::parse_request(&c.rx) {
                    if let (true, Some(key)) = (req.upgrade, req.ws_key) {
                        c.tx.extend_from_slice(&http::ws_accept(key));
                        c.ws = true;
                    } else {
                        let path = if req.path == "/" { "/index.html" } else { req.path };
                        let name = alloc::format!("ui{}", path.split('?').next().unwrap_or(path));
                        let body = cached_file(&mut files, &name);
                        let resp = match body {
                            Some(b) if req.method == "GET" => http::response("200 OK", http::content_type(path), b),
                            _ => http::response("404 Not Found", "text/plain", b"not found\n"),
                        };
                        c.tx.extend_from_slice(&resp);
                        c.close_after_flush = true;
                    }
                    c.rx.drain(..used);
                } else if c.rx.len() > 16384 || (now.saturating_sub(c.since) > IDLE_MS) {
                    c.closed = true;
                }
            }
            if c.ws {
                while let Some((f, used)) = http::ws_decode(&c.rx) {
                    c.rx.drain(..used);
                    match f.opcode {
                        http::OP_TEXT => {
                            let text = String::from_utf8_lossy(&f.payload).into_owned();
                            for (op, payload) in ops::handle(i, &text) {
                                c.tx.extend_from_slice(&http::ws_encode(op, &payload));
                            }
                        }
                        http::OP_PING => c.tx.extend_from_slice(&http::ws_encode(http::OP_PONG, &f.payload)),
                        http::OP_CLOSE => {
                            c.tx.extend_from_slice(&http::ws_encode(http::OP_CLOSE, &[]));
                            c.close_after_flush = true;
                        }
                        _ => {}
                    }
                }
                // Output of the programs this tab started, and the ones that finished.
                let mut sh = SHARED.lock();
                for s in sh.sessions.iter_mut().filter(|s| s.conn == i) {
                    if !s.out.is_empty() {
                        let mut payload = (s.id as u32).to_le_bytes().to_vec();
                        payload.extend_from_slice(&s.out);
                        s.out.clear();
                        c.tx.extend_from_slice(&http::ws_encode(http::OP_BINARY, &payload));
                    }
                    if s.done {
                        c.tx.extend_from_slice(&http::ws_encode(http::OP_TEXT, alloc::format!("{}\tdone\t", s.id).as_bytes()));
                    }
                }
                let gone: Vec<Session> = {
                    let (done, keep): (Vec<Session>, Vec<Session>) = sh.sessions.drain(..).partition(|s| s.done && s.conn == i);
                    sh.sessions = keep;
                    done
                };
                drop(sh);
                for s in gone {
                    ops::release(s);
                }
            }
            if finished && c.rx.is_empty() && !c.ws {
                c.close_after_flush = true;
            }
            if finished && c.ws {
                c.closed = true;
            }
            // Send what we can; the rest waits for READY_SEND.
            while !c.tx.is_empty() && !c.closed {
                let n = c.tx.len().min(900);
                match ipc::Message::new(net::TCP_SEND).word(c.handle).bytes(&c.tx[..n]).call(NETD) {
                    Ok(r) if r.label() == 0 => {
                        let q = r.word(0) as usize;
                        if q == 0 {
                            break;
                        }
                        c.tx.drain(..q);
                    }
                    _ => {
                        c.closed = true;
                    }
                }
            }
            if c.closed || (c.close_after_flush && c.tx.is_empty()) {
                let _ = ipc::Message::new(net::TCP_CLOSE).word(c.handle).call(NETD);
                let orphans: Vec<Session> = {
                    let mut sh = SHARED.lock();
                    let (mine, keep): (Vec<Session>, Vec<Session>) = sh.sessions.drain(..).partition(|s| s.conn == i);
                    sh.sessions = keep;
                    mine
                };
                for s in orphans {
                    ops::release(s);
                }
                *slot = None;
            }
        }
    }
}

/// A file of the `ui` package (an installed package wins over the ramdisk), cached.
fn cached_file<'a>(files: &'a mut Vec<(String, Option<Vec<u8>>)>, name: &str) -> Option<&'a [u8]> {
    if !files.iter().any(|(n, _)| n == name) {
        let data = ops::package_file(name).or_else(|| ramdisk_file(name));
        files.push((String::from(name), data));
    }
    files.iter().find(|(n, _)| n == name).and_then(|(_, d)| d.as_deref())
}

fn ramdisk_file(name: &str) -> Option<Vec<u8>> {
    let (_, frames) = mem::frame_info(slots::RAMDISK).ok()?;
    let va = mem::map_frame(slots::RAMDISK, frames, Rights::READ).ok()?;
    // SAFETY: frames pages mapped read-only.
    let rd = unsafe { core::slice::from_raw_parts(va as *const u8, (frames * 4096) as usize) };
    let data = prism_tar::Archive::new(rd).find(name).map(|e| e.data.to_vec());
    let _ = mem::unmap_from(0, va, frames);
    data
}
