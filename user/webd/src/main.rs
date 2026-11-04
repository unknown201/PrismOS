//! `webd`: the web interface server (spec Section 5.8). It serves the `ui` package (a WASM
//! application and its loader) over HTTP on port 8080 and bridges one WebSocket per browser
//! tab to the OS: programs run through `procd` with a console that is a badged copy of this
//! service's endpoint, so their output streams back to the tab that started them, and the
//! tables of the interface are answered straight from `procd`, `fabricd`, `pkgd`, `init` and
//! `fsd`. Files and store objects stream in and out through frames (`PUT`/`GET /file`,
//! `/object`). People log in with an account (`POST /login` with a name and a token; authd
//! issues a session and its secret becomes the cookie); everything a browser then asks for
//! runs with capabilities minted with that person's badge, so procd, pkgd and the store see
//! who it is, not webd. While no account has a token the interface is open, as the machine.
//! The browser does the rendering; this service only relays.
//!
//! Two threads: the main thread is the console every web-started program writes to (its
//! endpoint, badge = the command id), the network thread owns the sockets.
#![no_std]
#![no_main]

extern crate alloc;

mod entropy;
mod http;
mod ops;
mod tls;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, auth, console, net, slots};
use prism_rt::{cap, dprintln, ipc, mem, sys, thread};
use spin::Mutex;

prism_rt::entry!(main);

pub const NETD: CapSlot = slots::ARG1;
/// webd's own capabilities: the machine's (badge 0, with DERIVE for minting people's).
pub const OWN_FABRIC: CapSlot = slots::ARG2;
pub const OWN_PROCD: CapSlot = slots::ARG3;
pub const OWN_PKGD: CapSlot = slots::ARG4;
pub const OWN_SVC: CapSlot = slots::ARG5;
/// The store (`casd`).
pub const OWN_STORE: CapSlot = slots::ARG6;
pub const AUTHD: CapSlot = slots::AUTH;

/// What a request acts as: the services, minted with the person's badge (webd's own for the
/// machine, when no login is needed).
#[derive(Clone, Copy)]
pub struct Caps {
    pub badge: u64,
    pub procd: CapSlot,
    pub pkgd: CapSlot,
    pub svc: CapSlot,
    pub store: CapSlot,
    pub fabric: CapSlot,
}

const MACHINE: Caps = Caps { badge: 0, procd: OWN_PROCD, pkgd: OWN_PKGD, svc: OWN_SVC, store: OWN_STORE, fabric: OWN_FABRIC };

/// The request being handled acts as this (the network thread handles one connection at a
/// time and sets it first).
static CALLER: Mutex<(Caps, String)> = Mutex::new((MACHINE, String::new()));

pub fn c_procd() -> CapSlot {
    CALLER.lock().0.procd
}
pub fn c_pkgd() -> CapSlot {
    CALLER.lock().0.pkgd
}
pub fn c_svc() -> CapSlot {
    CALLER.lock().0.svc
}
pub fn c_store() -> CapSlot {
    CALLER.lock().0.store
}
pub fn c_fabric() -> CapSlot {
    CALLER.lock().0.fabric
}
pub fn caller_badge() -> u64 {
    CALLER.lock().0.badge
}

pub fn caller_name() -> String {
    let n = CALLER.lock().1.clone();
    if n.is_empty() { String::from("machine") } else { n }
}

fn set_caller(who: &Option<(Caps, String)>) {
    *CALLER.lock() = who.clone().unwrap_or((MACHINE, String::new()));
}

/// Signed-in browsers: (session secret, their capabilities, name, last confirmed ms).
static PEOPLE: Mutex<Vec<(String, Caps, String, u64)>> = Mutex::new(Vec::new());
/// Whether any account has a token (then every request needs a session), and when asked.
static LOCKED: Mutex<(bool, u64)> = Mutex::new((false, 0));
/// How long a session is trusted before authd is asked again (a `user kick` or a logout
/// elsewhere takes effect within this).
const RECHECK_MS: u64 = 10_000;

fn locked() -> bool {
    let now = sys::uptime_ms();
    {
        let l = LOCKED.lock();
        if l.1 != 0 && now < l.1 + 3000 {
            return l.0;
        }
    }
    // When authd cannot answer, err on the side of a login.
    let v = ipc::Message::new(auth::LOCKED).call(AUTHD).map(|r| r.word(0) != 0).unwrap_or(true);
    *LOCKED.lock() = (v, now);
    v
}

fn mint_caps(badge: u64) -> Option<Caps> {
    let m = |src: CapSlot| cap::mint(0, src, 0, Rights::SEND | Rights::GRANT, badge).ok();
    Some(Caps { badge, procd: m(OWN_PROCD)?, pkgd: m(OWN_PKGD)?, svc: m(OWN_SVC)?, store: m(OWN_STORE)?, fabric: m(OWN_FABRIC)? })
}

fn drop_caps(c: Caps) {
    for s in [c.procd, c.pkgd, c.svc, c.store, c.fabric] {
        let _ = cap::delete(s);
    }
}

/// Who a request with this cookie is: Some((caps, name)) when it may come in (the machine
/// itself while no account has a token), None when it must log in.
fn who_is(cookie: Option<&str>) -> Option<(Caps, String)> {
    if !locked() {
        return Some((MACHINE, String::new()));
    }
    let secret = cookie.filter(|c| !c.is_empty())?;
    let now = sys::uptime_ms();
    if let Some((_, caps, name, at)) = PEOPLE.lock().iter().find(|(s, _, _, _)| s == secret)
        && now < at + RECHECK_MS
    {
        return Some((*caps, name.clone()));
    }
    let r = ipc::Message::new(auth::SESSION).bytes(secret.as_bytes()).call(AUTHD).ok();
    let found = r.filter(|r| r.label() == 0).map(|r| {
        let mut b = [0u8; 64];
        let n = r.bytes_at(1, &mut b);
        (r.word(0), String::from_utf8_lossy(&b[..n]).into_owned())
    });
    let mut people = PEOPLE.lock();
    match found {
        Some((badge, name)) => {
            if let Some(e) = people.iter_mut().find(|(s, _, _, _)| s == secret) {
                e.3 = now;
                return Some((e.1, e.2.clone()));
            }
            let caps = mint_caps(badge)?;
            people.push((String::from(secret), caps, name.clone(), now));
            Some((caps, name))
        }
        None => {
            // Ended (logout, `user kick`, authd restarted): forget it.
            if let Some(i) = people.iter().position(|(s, _, _, _)| s == secret) {
                drop_caps(people.remove(i).1);
            }
            None
        }
    }
}
const PORT: u64 = 8080;
const TLS_PORT: u64 = 443;

/// Notification bits of the network thread.
const BIT_CONSOLE: u64 = 1 << 0;
const BIT_LISTEN: u64 = 1 << 1;
const BIT_TIMER: u64 = 1 << 2;
pub const BIT_EXIT: u64 = 1 << 3;
const CONN_BIT0: u32 = 8;
const MAX_CONNS: usize = 48;
/// A connection that sent nothing for this long and is not a WebSocket is dropped.
const IDLE_MS: u64 = 15_000;
/// Per-connection frame for streamed uploads, downloads and bulk sends.
const FRAME_BYTES: usize = 256 << 10;
const FRAME_PAGES: u64 = (FRAME_BYTES / 4096) as u64;
/// Keep this much of a download queued in the connection.
const TX_HIGH: usize = 512 << 10;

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
    /// A certificate was found and port 443 is open.
    pub https: bool,
}

pub static SHARED: Mutex<Shared> = Mutex::new(Shared { sessions: Vec::new(), net_ntf: 0, node: String::new(), https: false });

// --- the console side: programs talk to us like they talk to the console service --------------

fn main(_arg: u64) {
    let instance = sys::uptime_ms().max(1);
    let ntf = ipc::notification_create().expect("webd notification");
    SHARED.lock().net_ntf = ntf;
    thread::spawn(net_thread, ntf as u64).expect("network thread");

    let ep = slots::ARG0;
    let mut scratch = [0u8; console::MAX_BYTES];
    let mut msg = recv(ep);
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
        msg = match reply.reply_recv(ep) {
            Ok(m) => m,
            // Interrupted: we moved to another node (W3) and our endpoint is a new one.
            Err(e) => {
                dprintln!("webd: reply/receive: {e:?}");
                recv(ep)
            }
        };
    }
}

/// The next request; a receive interrupted by a move is simply tried again.
fn recv(ep: CapSlot) -> ipc::Reply {
    loop {
        if let Ok(m) = ipc::recv(ep) {
            return m;
        }
    }
}

// --- the network side -----------------------------------------------------------------------------

/// A file or store object on its way to the browser.
struct Download {
    ino: u64,
    off: u64,
    size: u64,
}

/// A request body on its way into a file or the store.
enum Upload {
    /// (node id, bytes written so far): a file at a path.
    File(u64, u64),
    /// (node id, bytes written so far): a tagged node; dropped if the upload fails.
    Object(u64, u64),
}

struct Conn {
    handle: u64,
    /// Application bytes in and out (decrypted when the connection is TLS).
    rx: Vec<u8>,
    tx: Vec<u8>,
    /// Encrypted bytes for the socket (TLS only; plain connections send `tx` directly).
    wire: Vec<u8>,
    tls: Option<tls::Tls>,
    ws: bool,
    close_after_flush: bool,
    closed: bool,
    since: u64,
    /// (cap, va): allocated when a transfer needs it.
    frame: Option<(CapSlot, u64)>,
    /// Bytes of the current upload sitting in the frame.
    filled: usize,
    download: Option<Download>,
    /// The upload and the body bytes still to come.
    upload: Option<(Upload, u64)>,
    /// Who this connection acts for (its cookie's session), once known.
    who: Option<(Caps, String)>,
}

impl Conn {
    fn new(handle: u64, now: u64, tls: Option<tls::Tls>) -> Conn {
        Conn { handle, rx: Vec::new(), tx: Vec::new(), wire: Vec::new(), tls, ws: false, close_after_flush: false, closed: false, since: now, frame: None, filled: 0, download: None, upload: None, who: None }
    }

    /// Bytes queued for the socket, whichever buffer holds them.
    fn queued(&self) -> usize {
        self.tx.len() + self.wire.len()
    }

    fn frame(&mut self) -> Option<(CapSlot, u64)> {
        if self.frame.is_none() {
            self.frame = mem::alloc_mapped(FRAME_PAGES).ok();
        }
        self.frame
    }

    fn respond(&mut self, status: &str, body: &str) {
        self.tx.extend_from_slice(&http::response(status, "text/plain; charset=utf-8", body.as_bytes()));
        self.close_after_flush = true;
    }

    fn remaining(&self) -> Option<u64> {
        self.upload.as_ref().map(|(_, r)| *r)
    }
}

fn subscribe(handle: u64, bits: u64, ntf: CapSlot) {
    if let Ok(c) = cap::copy(0, ntf, 0, Rights::SEND) {
        let _ = ipc::Message::new(net::TCP_SUBSCRIBE).word(handle).word(bits).cap(c).call(NETD);
        let _ = cap::delete(c);
    }
}

fn listen(ntf: CapSlot, port: u64) -> u64 {
    loop {
        if let Ok(r) = ipc::Message::new(net::TCP_LISTEN).word(port).word(8).call(NETD)
            && r.label() == 0
        {
            let h = r.word(0);
            subscribe(h, BIT_LISTEN, ntf);
            dprintln!("webd: listening on port {port}");
            return h;
        }
        // No address yet: netd is still waiting for DHCP.
        let _ = ipc::timer_set(ntf, 500, BIT_TIMER);
        let _ = ipc::wait(ntf);
    }
}

/// The TLS configuration from the certificate on the file system or in the ramdisk.
fn tls_config() -> Option<alloc::sync::Arc<rustls::ServerConfig>> {
    let cert = ops::read_file_small("/etc/web.crt").or_else(|| ramdisk_file("etc/web.crt"))?;
    let key = ops::read_file_small("/etc/web.key").or_else(|| ramdisk_file("etc/web.key"))?;
    match tls::config(cert, key) {
        Ok(c) => Some(c),
        Err(e) => {
            dprintln!("webd: no TLS: {e}");
            None
        }
    }
}

/// Accept everything waiting on a listener.
fn accept_all(listener: u64, tls_cfg: Option<&alloc::sync::Arc<rustls::ServerConfig>>, conns: &mut [Option<Conn>], ntf: CapSlot, now: u64) {
    while let Ok(r) = ipc::Message::new(net::TCP_ACCEPT).word(listener).call(NETD) {
        if r.label() != 0 {
            break;
        }
        let handle = r.word(0);
        let tls = match tls_cfg {
            Some(cfg) => match tls::Tls::new(cfg) {
                Ok(t) => Some(t),
                Err(e) => {
                    dprintln!("webd: {e}");
                    let _ = ipc::Message::new(net::TCP_CLOSE).word(handle).call(NETD);
                    continue;
                }
            },
            None => None,
        };
        match conns.iter().position(|c| c.is_none()) {
            Some(i) => {
                subscribe(handle, 1 << (CONN_BIT0 + i as u32), ntf);
                conns[i] = Some(Conn::new(handle, now, tls));
            }
            None => {
                let _ = ipc::Message::new(net::TCP_CLOSE).word(handle).call(NETD);
            }
        }
    }
}

extern "C" fn net_thread(ntf: u64) -> ! {
    let ntf = ntf as CapSlot;
    let mut listener = listen(ntf, PORT);
    let tls_cfg = tls_config();
    let mut tls_listener = tls_cfg.as_ref().map(|_| listen(ntf, TLS_PORT));
    if tls_listener.is_none() {
        dprintln!("webd: no certificate (cargo xtask cert); HTTPS is off");
    }
    SHARED.lock().https = tls_listener.is_some();
    let mut conns: Vec<Option<Conn>> = (0..MAX_CONNS).map(|_| None).collect();
    let mut files: Vec<(String, Option<Vec<u8>>)> = Vec::new();
    let mut buf = [0u8; net::MAX_BYTES];
    let mut busy = false;
    loop {
        let bits = if busy {
            // A transfer is in progress: look again at once, after giving others a turn.
            sys::yield_now();
            ipc::poll(ntf).unwrap_or(0)
        } else {
            let _ = ipc::timer_set(ntf, 1000, BIT_TIMER);
            match ipc::wait(ntf) {
                Ok(b) => b,
                Err(e) => {
                    // Interrupted: we moved (W3). Our connections came along (W5), but not
                    // netd's subscriptions: ask again.
                    dprintln!("webd: net wait: {e:?}; subscribing again");
                    subscribe(listener, BIT_LISTEN, ntf);
                    if let Some(l) = tls_listener {
                        subscribe(l, BIT_LISTEN, ntf);
                    }
                    for (i, c) in conns.iter().enumerate() {
                        if let Some(c) = c {
                            subscribe(c.handle, 1 << (CONN_BIT0 + i as u32), ntf);
                        }
                    }
                    BIT_TIMER
                }
            }
        };
        busy = false;
        let now = sys::uptime_ms();

        // After a move to another node (W3) our listeners and connections are gone with the
        // old node's netd: listen again on the interface that came with us.
        if bits & BIT_TIMER != 0 && !matches!(ipc::Message::new(net::TCP_INFO).word(listener).call(NETD), Ok(r) if r.label() == 0) {
            dprintln!("webd: listeners gone (moved?); listening again");
            for c in conns.iter_mut() {
                *c = None;
            }
            listener = listen(ntf, PORT);
            if tls_listener.is_some() {
                tls_listener = Some(listen(ntf, TLS_PORT));
            }
        }

        // New connections.
        accept_all(listener, None, &mut conns, ntf, now);
        if let Some(l) = tls_listener {
            accept_all(l, tls_cfg.as_ref(), &mut conns, ntf, now);
        }

        // Programs that finished (procd signalled, or once a second).
        if bits & (BIT_EXIT | BIT_TIMER) != 0 {
            ops::check_exits();
        }

        for (i, slot) in conns.iter_mut().enumerate() {
            let Some(c) = slot.as_mut() else { continue };
            // Everything done for this connection is done as its person.
            set_caller(&c.who);
            let mut finished = false;
            if c.tls.is_some() {
                // Encrypted bytes come in through the frame and out of rustls into rx.
                finished = receive_tls(c);
                if c.upload.is_some() && !c.rx.is_empty() {
                    let body = core::mem::take(&mut c.rx);
                    upload_bytes(c, &body);
                    busy = true;
                }
                if finished && c.upload.is_some() {
                    abandon(c);
                    c.respond("400 Bad Request", "upload ended early\n");
                }
            } else if c.upload.is_some() {
                // A body streams straight into the frame, then into the file or the store.
                finished = receive_upload(c);
                busy = true;
            } else {
                // Receive everything waiting.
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
            }
            // HTTP request or WebSocket frames.
            if !c.ws && c.upload.is_none() {
                if let Some((req, used)) = http::parse_request(&c.rx)
                    && !req.awaits_body(used, c.rx.len())
                {
                    handle_request(c, &req, used, &mut files);
                    let body: Vec<u8> = c.rx.drain(..).skip(used).collect();
                    if c.upload.is_some() {
                        // What arrived with the head is the first of the body.
                        if !body.is_empty() {
                            upload_bytes(c, &body);
                        }
                        if c.upload.is_some() && c.tls.is_none() {
                            finished = finished || receive_upload(c);
                        }
                        busy = true;
                    }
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
            // A download: keep the connection fed from the file.
            if c.download.is_some() && c.queued() < TX_HIGH {
                pump_download(c);
                busy = true;
            }
            if finished && c.rx.is_empty() && !c.ws && c.upload.is_none() {
                c.close_after_flush = true;
            }
            if finished && c.ws {
                c.closed = true;
            }
            flush(c, &mut busy);
            if c.closed || (c.close_after_flush && c.queued() == 0) {
                let _ = ipc::Message::new(net::TCP_CLOSE).word(c.handle).call(NETD);
                abandon(c);
                let orphans: Vec<Session> = {
                    let mut sh = SHARED.lock();
                    let (mine, keep): (Vec<Session>, Vec<Session>) = sh.sessions.drain(..).partition(|s| s.conn == i);
                    sh.sessions = keep;
                    mine
                };
                for s in orphans {
                    ops::release(s);
                }
                if let Some((cap, va)) = c.frame.take() {
                    let _ = mem::unmap_from(0, va, FRAME_PAGES);
                    let _ = cap::delete(cap);
                }
                *slot = None;
            }
        }
    }
}

/// Send what the socket takes; the rest waits for READY_SEND. Big runs go through the frame.
/// On a TLS connection the application bytes are encrypted into `wire` first.
fn flush(c: &mut Conn, busy: &mut bool) {
    if let Some(t) = c.tls.as_mut() {
        if c.close_after_flush && c.tx.is_empty() && !t.closed {
            t.close();
        }
        if (!c.tx.is_empty() || !t.closed && c.close_after_flush) && let Err(e) = t.pump(&mut c.rx, &mut c.tx, &mut c.wire) {
            dprintln!("webd: {e}");
            c.closed = true;
        }
    }
    let uses_wire = c.tls.is_some();
    loop {
        let buf = if uses_wire { &c.wire } else { &c.tx };
        if buf.is_empty() || c.closed {
            break;
        }
        let n = buf.len();
        let sent = if n > 900 && c.upload.is_none() && let Some((cap, va)) = c.frame {
            let n = n.min(FRAME_BYTES);
            // SAFETY: FRAME_PAGES writable pages mapped at va; n <= FRAME_BYTES.
            unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), va as *mut u8, n) };
            match ipc::Message::new(net::TCP_SEND_FRAME).word(c.handle).word(n as u64).word(0).cap(cap).call(NETD) {
                Ok(r) if r.label() == 0 => Some(r.word(0) as usize),
                _ => None,
            }
        } else {
            let n = n.min(900);
            match ipc::Message::new(net::TCP_SEND).word(c.handle).bytes(&buf[..n]).call(NETD) {
                Ok(r) if r.label() == 0 => Some(r.word(0) as usize),
                _ => None,
            }
        };
        match sent {
            Some(0) => break,
            Some(q) => {
                let b = if uses_wire { &mut c.wire } else { &mut c.tx };
                let q = q.min(b.len());
                b.drain(..q);
                if c.download.is_some() {
                    *busy = true;
                }
            }
            None => c.closed = true,
        }
    }
    if n_frame_wanted(c) {
        let _ = c.frame();
    }
}

/// A connection about to move a lot of data gets its frame before the first big send.
fn n_frame_wanted(c: &Conn) -> bool {
    c.frame.is_none() && (c.queued() > 900 || c.download.is_some())
}

/// Receive encrypted bytes through the frame and run rustls; true when the peer finished.
fn receive_tls(c: &mut Conn) -> bool {
    let mut finished = false;
    let frame = c.frame();
    let mut raw = Vec::new();
    let mut buf = [0u8; net::MAX_BYTES];
    loop {
        if let Some((cap, va)) = frame
            && c.upload.is_none()
        {
            let Ok(r) = ipc::Message::new(net::TCP_RECV_FRAME).word(c.handle).word(FRAME_BYTES as u64).word(0).cap(cap).call(NETD) else {
                c.closed = true;
                break;
            };
            if r.label() != 0 {
                c.closed = true;
                break;
            }
            let n = r.word(1) as usize;
            if r.word(0) == net::TCP_FINISHED {
                finished = true;
            }
            if n == 0 {
                break;
            }
            // SAFETY: FRAME_PAGES pages mapped at va, n bytes just written by netd.
            raw.extend_from_slice(unsafe { core::slice::from_raw_parts(va as *const u8, n) });
            if n < FRAME_BYTES {
                break;
            }
        } else {
            // The frame holds an upload in progress: small reads keep it intact.
            let Ok(r) = ipc::Message::new(net::TCP_RECV).word(c.handle).call(NETD) else {
                c.closed = true;
                break;
            };
            if r.label() != 0 {
                c.closed = true;
                break;
            }
            let n = r.bytes_at(1, &mut buf);
            if r.word(0) == net::TCP_FINISHED {
                finished = true;
            }
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
    }
    if let Some(t) = c.tls.as_mut() {
        if !raw.is_empty() {
            c.since = sys::uptime_ms();
            t.feed(&raw);
        }
        if let Err(e) = t.pump(&mut c.rx, &mut c.tx, &mut c.wire) {
            dprintln!("webd: {e}");
            c.closed = true;
        }
        if t.peer_closed {
            finished = true;
        }
    }
    finished
}

// --- passkeys (U4): webd carries the browser's WebAuthn messages; authd checks them ---------

/// The site (WebAuthn rpId) and origin of a request, from its Host header. WebAuthn takes
/// names, not addresses: a browser that came by IP address is told to use a name.
fn site(c: &Conn, req: &http::Request) -> Result<(String, String), String> {
    let host = req.host.clone().unwrap_or_default();
    let name = if host.starts_with('[') { host.split(']').next().unwrap_or("").trim_start_matches('[') } else { host.split(':').next().unwrap_or("") };
    if name.is_empty() || name.contains(':') || name.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(alloc::format!("passkeys need the interface's name, not an address: open https://<name>/ (this node's certificate names are in vm/cert-sans.txt), not {host}"));
    }
    let scheme = if c.tls.is_some() { "https" } else { "http" };
    Ok((name.to_ascii_lowercase(), alloc::format!("{scheme}://{host}")))
}

fn auth_text(r: &ipc::Reply, at: usize) -> String {
    let mut b = [0u8; 400];
    let n = r.bytes_at(at, &mut b);
    String::from_utf8_lossy(&b[..n]).into_owned()
}

/// `{"challenge", "rpId", "userId", "userName"}` for `navigator.credentials`: a login's, or
/// (`register`) the signed-in person's for a new passkey.
fn passkey_options(c: &mut Conn, req: &http::Request, register: bool) {
    c.close_after_flush = true;
    let (rp, _) = match site(c, req) {
        Ok(s) => s,
        Err(e) => return c.respond("400 Bad Request", &e),
    };
    let badge = if register {
        match &c.who {
            Some((caps, _)) if caps.badge != 0 => caps.badge,
            _ => return c.respond("401 Unauthorized", "log in first (with your token) to add a passkey"),
        }
    } else {
        0
    };
    match ipc::Message::new(auth::KEY_CHALLENGE).word(badge).call(AUTHD) {
        Ok(r) if r.label() == 0 => {
            let id = r.word(0);
            let mut b = [0u8; 160];
            let n = r.bytes_at(1, &mut b);
            if n < 32 {
                return c.respond("503 Service Unavailable", "authd gave no challenge");
            }
            let name = String::from_utf8_lossy(&b[32..n]).into_owned();
            let json = alloc::format!(
                "{{\"challenge\":\"{}\",\"rpId\":\"{rp}\",\"userId\":\"{}\",\"userName\":\"{}\"}}",
                http::b64url(&b[..32]),
                http::b64url(&id.to_be_bytes()),
                name.replace('"', "")
            );
            c.tx.extend_from_slice(&http::response("200 OK", "application/json", json.as_bytes()));
        }
        Ok(r) => c.respond("400 Bad Request", &auth_text(&r, 0)),
        Err(_) => c.respond("503 Service Unavailable", "authd is not answering"),
    }
}

/// Body lines: label, clientDataJSON, attestationObject (base64url).
fn passkey_register(c: &mut Conn, req: &http::Request, body: &str) {
    c.close_after_flush = true;
    let badge = match &c.who {
        Some((caps, _)) if caps.badge != 0 => caps.badge,
        _ => return c.respond("401 Unauthorized", "log in first (with your token) to add a passkey"),
    };
    let (rp, origin) = match site(c, req) {
        Ok(s) => s,
        Err(e) => return c.respond("400 Bad Request", &e),
    };
    let mut lines = body.lines();
    let label = lines.next().unwrap_or("").trim().replace('\0', "");
    let (Some(cdj), Some(att)) = (lines.next().and_then(http::unb64url), lines.next().and_then(http::unb64url)) else {
        return c.respond("400 Bad Request", "expected a label, clientDataJSON and attestationObject");
    };
    let mut b = alloc::format!("{rp}\0{origin}\0{label}\0").into_bytes();
    b.extend_from_slice(&(cdj.len() as u16).to_le_bytes());
    b.extend_from_slice(&cdj);
    b.extend_from_slice(&att);
    if b.len() > prism_abi::IPC_DATA_BYTES - 16 {
        return c.respond("400 Bad Request", "the passkey's registration is too large (ask for attestation \"none\")");
    }
    match ipc::Message::new(auth::KEY_REGISTER).word(badge).bytes(&b).call(AUTHD) {
        Ok(r) if r.label() == 0 => {
            let t = auth_text(&r, 0);
            c.tx.extend_from_slice(&http::response("200 OK", "text/plain", t.as_bytes()));
        }
        Ok(r) => c.respond("400 Bad Request", &auth_text(&r, 0)),
        Err(_) => c.respond("503 Service Unavailable", "authd is not answering"),
    }
}

/// Body lines: credential id, clientDataJSON, authenticatorData, signature (base64url).
fn passkey_login(c: &mut Conn, req: &http::Request, body: &str) {
    c.close_after_flush = true;
    let (rp, origin) = match site(c, req) {
        Ok(s) => s,
        Err(e) => return c.respond("400 Bad Request", &e),
    };
    let f: Vec<Vec<u8>> = body.lines().filter_map(http::unb64url).collect();
    let [id, cdj, ad, sig] = f.as_slice() else { return c.respond("400 Bad Request", "expected the credential id, clientDataJSON, authenticatorData and signature") };
    if id.len() > 255 {
        return c.respond("400 Bad Request", "credential id too long");
    }
    let mut b = alloc::format!("{rp}\0{origin}\0web\0").into_bytes();
    b.push(id.len() as u8);
    b.extend_from_slice(id);
    b.extend_from_slice(&(cdj.len() as u16).to_le_bytes());
    b.extend_from_slice(cdj);
    b.extend_from_slice(&(ad.len() as u16).to_le_bytes());
    b.extend_from_slice(ad);
    b.extend_from_slice(sig);
    if b.len() > prism_abi::IPC_DATA_BYTES - 8 {
        return c.respond("400 Bad Request", "the passkey's answer is too large");
    }
    match ipc::Message::new(auth::KEY_LOGIN).bytes(&b).call(AUTHD) {
        Ok(r) if r.label() == 0 => {
            let mut s = [0u8; 80];
            let n = r.bytes_at(1, &mut s);
            let secret = String::from_utf8_lossy(&s[..n]).into_owned();
            let secure = if c.tls.is_some() { "; Secure" } else { "" };
            let head = alloc::format!("HTTP/1.1 204 No Content\r\nSet-Cookie: prism={secret}; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000{secure}\r\nConnection: close\r\n\r\n");
            c.tx.extend_from_slice(head.as_bytes());
        }
        Ok(r) => c.respond("401 Unauthorized", &auth_text(&r, 0)),
        Err(_) => c.respond("503 Service Unavailable", "authd is not answering"),
    }
}

/// Answer a request head. Uploads and downloads set up the transfer; the loop streams.
fn handle_request(c: &mut Conn, req: &http::Request, body_start: usize, files: &mut Vec<(String, Option<Vec<u8>>)>) {
    let (path, query) = req.path.split_once('?').unwrap_or((req.path.as_str(), ""));
    c.who = who_is(req.cookie.as_deref());
    set_caller(&c.who);
    let authed = c.who.is_some();
    match (req.method.as_str(), path) {
        ("GET", "/auth") => {
            let state = if authed { "ok" } else { "locked" };
            let https = if SHARED.lock().https { "X-Prism-Https: 1\r\n" } else { "" };
            let user = alloc::format!("{https}X-Prism-User: {}\r\n", c.who.as_ref().map(|w| w.1.clone()).unwrap_or_default());
            c.tx.extend_from_slice(&http::response_with("200 OK", "text/plain", &user, state.as_bytes()));
            c.close_after_flush = true;
        }
        ("POST", "/login") => {
            // Body: `name\ntoken` (a bare token is the admin account's, as before accounts).
            let body = String::from_utf8_lossy(&c.rx[body_start..]).into_owned();
            let (name, token) = body.trim().split_once('\n').map(|(n, t)| (n.trim(), t.trim())).unwrap_or(("admin", body.trim()));
            let q = alloc::format!("{name}\n{token}\nweb");
            match ipc::Message::new(auth::LOGIN).bytes(q.as_bytes()).call(AUTHD) {
                Ok(r) if r.label() == 0 => {
                    let mut b = [0u8; 80];
                    let n = r.bytes_at(1, &mut b);
                    let secret = String::from_utf8_lossy(&b[..n]).into_owned();
                    let secure = if c.tls.is_some() { "; Secure" } else { "" };
                    let head = alloc::format!("HTTP/1.1 204 No Content\r\nSet-Cookie: prism={secret}; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000{secure}\r\nConnection: close\r\n\r\n");
                    c.tx.extend_from_slice(head.as_bytes());
                }
                Ok(r) => {
                    let mut b = [0u8; 120];
                    let n = r.bytes_at(0, &mut b);
                    let why = String::from_utf8_lossy(&b[..n]).into_owned();
                    c.tx.extend_from_slice(&http::response("401 Unauthorized", "text/plain", why.as_bytes()));
                }
                Err(_) => c.tx.extend_from_slice(&http::response("503 Service Unavailable", "text/plain", b"authd is not answering")),
            }
            c.close_after_flush = true;
        }
        ("POST", "/passkey/options") => passkey_options(c, req, http::query(query, "purpose") == "register"),
        ("POST", "/passkey/register") => {
            let body = String::from_utf8_lossy(&c.rx[body_start..]).into_owned();
            passkey_register(c, req, &body);
        }
        ("POST", "/passkey/login") => {
            let body = String::from_utf8_lossy(&c.rx[body_start..]).into_owned();
            passkey_login(c, req, &body);
        }
        ("POST", "/logout") => {
            if let Some((caps, _)) = &c.who
                && caps.badge != 0
            {
                let _ = ipc::Message::new(auth::LOGOUT).word(caps.badge).call(AUTHD);
                let mut people = PEOPLE.lock();
                if let Some(i) = people.iter().position(|e| e.1.badge == caps.badge) {
                    drop_caps(people.remove(i).1);
                }
            }
            c.who = None;
            c.tx.extend_from_slice(b"HTTP/1.1 204 No Content\r\nSet-Cookie: prism=; Path=/; HttpOnly; Max-Age=0\r\nConnection: close\r\n\r\n");
            c.close_after_flush = true;
        }
        _ if !authed => {
            if path == "/" || path.starts_with("/app.") {
                serve_static(c, path, files);
            } else {
                c.respond("401 Unauthorized", "unauthorized: log in first\n");
            }
        }
        ("GET", "/ws") => match req.ws_key.as_deref() {
            Some(key) if req.upgrade => {
                c.tx.extend_from_slice(&http::ws_accept(key));
                c.ws = true;
            }
            _ => c.respond("400 Bad Request", "expected a WebSocket upgrade\n"),
        },
        ("GET", "/file") | ("GET", "/object") => {
            let target = http::query(query, if path == "/file" { "path" } else { "id" });
            let opened = if path == "/file" { ops::open_file(&target) } else { ops::open_object(&target) };
            match opened {
                Ok((ino, size, name)) => {
                    let head = alloc::format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {size}\r\nContent-Disposition: attachment; filename=\"{}\"\r\nConnection: close\r\n\r\n",
                        name.replace('"', "")
                    );
                    c.tx.extend_from_slice(head.as_bytes());
                    if size > 0 {
                        c.download = Some(Download { ino, off: 0, size });
                    } else {
                        c.close_after_flush = true;
                    }
                }
                Err(e) => c.respond("404 Not Found", &alloc::format!("{e}\n")),
            }
        }
        ("PUT", "/file") | ("PUT", "/object") => {
            let Some(len) = req.content_length else {
                c.respond("411 Length Required", "Content-Length required\n");
                return;
            };
            let started = if path == "/file" {
                ops::create_file(&http::query(query, "path")).map(|ino| Upload::File(ino, 0))
            } else {
                ops::begin_object(&http::query(query, "name"), &http::query(query, "tags")).map(|id| Upload::Object(id, 0))
            };
            match started {
                Ok(u) => {
                    c.upload = Some((u, len));
                    c.filled = 0;
                    if len == 0 {
                        finish_upload(c);
                    }
                }
                Err(e) => c.respond("400 Bad Request", &alloc::format!("{e}\n")),
            }
        }
        ("GET", _) => serve_static(c, path, files),
        _ => c.respond("405 Method Not Allowed", "method not allowed\n"),
    }
}

fn serve_static(c: &mut Conn, path: &str, files: &mut Vec<(String, Option<Vec<u8>>)>) {
    let path = if path == "/" { "/index.html" } else { path };
    let name = alloc::format!("ui{path}");
    let resp = match cached_file(files, &name) {
        Some(b) => http::response("200 OK", http::content_type(path), b),
        None => http::response("404 Not Found", "text/plain", b"not found\n"),
    };
    c.tx.extend_from_slice(&resp);
    c.close_after_flush = true;
}

/// Receive the body of an upload straight into the frame; true when the peer finished.
fn receive_upload(c: &mut Conn) -> bool {
    let Some((cap, _)) = c.frame() else {
        c.respond("500 Internal Server Error", "no frame\n");
        c.upload = None;
        return false;
    };
    let mut finished = false;
    while let Some(remaining) = c.remaining() {
        let want = (FRAME_BYTES - c.filled).min(remaining as usize);
        if want == 0 {
            break;
        }
        let Ok(r) = ipc::Message::new(net::TCP_RECV_FRAME).word(c.handle).word(want as u64).word(c.filled as u64).cap(cap).call(NETD) else {
            c.closed = true;
            break;
        };
        if r.label() != 0 {
            c.closed = true;
            break;
        }
        let n = r.word(1) as usize;
        if r.word(0) == net::TCP_FINISHED {
            finished = true;
        }
        if n == 0 {
            break;
        }
        c.filled += n;
        if let Some((_, remaining)) = c.upload.as_mut() {
            *remaining -= n as u64;
        }
        if c.filled == FRAME_BYTES || c.remaining() == Some(0) {
            write_filled(c);
        }
        if c.remaining() == Some(0) {
            finish_upload(c);
            break;
        }
    }
    if finished && c.upload.is_some() {
        // The peer stopped short of its Content-Length.
        abandon(c);
        c.respond("400 Bad Request", "upload ended early\n");
    }
    finished
}

/// Body bytes that arrived together with the request head.
fn upload_bytes(c: &mut Conn, data: &[u8]) {
    let Some((_, va)) = c.frame() else { return };
    let mut off = 0;
    while off < data.len() && c.upload.is_some() {
        let n = (data.len() - off).min(FRAME_BYTES - c.filled);
        // SAFETY: FRAME_PAGES writable pages mapped at va; filled + n <= FRAME_BYTES.
        unsafe { core::ptr::copy_nonoverlapping(data[off..].as_ptr(), (va as usize + c.filled) as *mut u8, n) };
        c.filled += n;
        off += n;
        if let Some((_, remaining)) = c.upload.as_mut() {
            *remaining = remaining.saturating_sub(n as u64);
        }
        if c.filled == FRAME_BYTES || c.remaining() == Some(0) {
            write_filled(c);
        }
    }
    if c.remaining() == Some(0) {
        finish_upload(c);
    }
}

/// Hand the frame's contents to the file or the store.
fn write_filled(c: &mut Conn) {
    let Some((cap, _)) = c.frame else { return };
    let n = c.filled;
    c.filled = 0;
    if n == 0 {
        return;
    }
    let ok = match c.upload.as_mut() {
        Some((Upload::File(id, off) | Upload::Object(id, off), _)) => {
            let r = prism_store::Cluster::new(c_store(), c_fabric()).write_frame(prism_store::NODE | *id, *off, n, cap);
            *off += n as u64;
            r.is_ok()
        }
        None => true,
    };
    if !ok {
        abandon(c);
        c.respond("500 Internal Server Error", "write failed\n");
    }
}

fn finish_upload(c: &mut Conn) {
    match c.upload.take() {
        Some((Upload::File(id, written), _)) => {
            let _ = prism_store::Cluster::new(c_store(), c_fabric()).fsync(prism_store::NODE | id);
            c.respond("200 OK", &alloc::format!("{written} bytes written\n"));
        }
        Some((Upload::Object(id, written), _)) => {
            let digest = ops::digest_of(id);
            c.respond("200 OK", &alloc::format!("node #{id}: blake3:{digest} ({written} bytes)\n"));
        }
        None => {}
    }
}

/// Drop a transfer that will not complete (a half-written file stays; a store transfer is
/// aborted and leaves nothing).
fn abandon(c: &mut Conn) {
    if let Some((Upload::Object(id, _), _)) = c.upload.take() {
        ops::discard(id);
    }
    c.download = None;
}

/// Read the next piece of a download into the connection's queue.
fn pump_download(c: &mut Conn) {
    let Some((cap, va)) = c.frame() else {
        c.closed = true;
        return;
    };
    let Some(d) = c.download.as_mut() else { return };
    let want = ((d.size - d.off) as usize).min(FRAME_BYTES);
    let n = prism_store::Cluster::new(c_store(), c_fabric()).read_frame(prism_store::NODE | d.ino, d.off, want, cap, 0).unwrap_or(0);
    if n == 0 {
        // Short file or a read error: the browser sees a truncated download.
        c.download = None;
        c.close_after_flush = true;
        return;
    }
    // SAFETY: FRAME_PAGES pages mapped at va, n bytes just written by casd.
    c.tx.extend_from_slice(unsafe { core::slice::from_raw_parts(va as *const u8, n) });
    d.off += n as u64;
    if d.off >= d.size {
        c.download = None;
        c.close_after_flush = true;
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
