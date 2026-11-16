//! TLS gateway, signin origin and authenticated admin proxy.
#![no_std]
#![no_main]
extern crate alloc;
use alloc::{string::String, sync::Arc, vec::Vec};
use p256::ecdsa::SigningKey;
use prism_abi::{CapSlot, auth, net, procd, slots};
use prism_rt::{dprintln, ipc, sys};
use prism_store::Cluster;
use prism_web::{
    assertion, certs, entropy, http,
    proxy::{self, Body, Head},
    route::{self, Route},
    tls,
};

mod signin;
mod setup;
mod trust;
prism_rt::entry!(main);
const LAN: CapSlot = slots::ARG1;
const INTERNAL: CapSlot = slots::ARG7;
const MAX: usize = 32;
const PER_SOURCE: usize = 8;
const IDLE: u64 = 60_000;
const HEAD_TIMEOUT: u64 = 10_000;
/// A back end that has not accepted the connection by then gets a 504 (an internal
/// interface that does not admit the gate drops the SYN without a reset).
const CONNECT_TIMEOUT: u64 = 10_000;
fn store() -> Cluster {
    Cluster::new(slots::ARG6, slots::ARG2)
}
fn close(net: CapSlot, h: u64) {
    let _ = ipc::Message::new(net::TCP_CLOSE).word(h).call(net);
}
fn ip(v: u32) -> String {
    alloc::format!("{}.{}.{}.{}", v >> 24, (v >> 16) & 255, (v >> 8) & 255, v & 255)
}
fn private(v: u32) -> bool {
    v >> 24 == 10 || v >> 20 == 0xac1 || v >> 16 == 0xc0a8
}

fn routes() -> Result<Vec<Route>, String> {
    let s = store();
    let mut out = Vec::new();
    // A copy stands in only while its original's node is gone: a removed route stays removed.
    for id in s.records("route").map_err(|e| e.msg)? {
        if !s.stat(id).is_ok_and(|st| st.owner < auth::P_FIRST) {
            continue;
        }
        let bytes = s.read_all(id).map_err(|e| e.msg)?;
        out.push(Route::parse(core::str::from_utf8(&bytes).map_err(|_| "route encoding")?)?);
    }
    route::validate(&out)?;
    Ok(out)
}

fn key() -> Result<SigningKey, String> {
    let s = store();
    let owner = prism_rt::auth::whoami(slots::AUTH, 0).ok_or("gate principal unavailable")?.0;
    // The gate's own record or, while its node is gone, casd's copy of it: the machine owns
    // copies, and only casd makes `backup-copy` nodes. Without the copy a new key would
    // replace one that back ends already trust.
    let mut existing = None;
    for id in s.records("gate-signing-key").map_err(|e| e.msg)? {
        if s.stat(id).is_ok_and(|st| st.owner == owner || (st.has("backup-copy") && st.owner < auth::P_FIRST)) {
            existing = Some(SigningKey::from_slice(&s.read_all(id).map_err(|e| e.msg)?).map_err(|_| "invalid signing key")?);
            break;
        }
    }
    let signing = match existing {
        Some(k) => k,
        None => {
            let signing = loop {
                let mut b = [0; 32];
                entropy::fill(&mut b);
                if let Ok(k) = SigningKey::from_slice(&b) {
                    break k;
                }
            };
            s.local.put(&["gate", "gate-signing-key", "backup"], None, false, &signing.to_bytes()).map_err(|e| e.msg)?;
            signing
        }
    };
    let public = signing.verifying_key().to_encoded_point(false);
    let mut published = false;
    for id in s.find("gate-signing-public -backup-copy").map_err(|e| e.msg)? {
        if !s.stat(id).is_ok_and(|st| st.owner == owner) {
            continue;
        }
        if s.read_all(id).is_ok_and(|b| b == public.as_bytes()) {
            published = true;
        } else {
            // A key the gate no longer signs with: back ends must not keep trusting it.
            let _ = s.delete(id);
        }
    }
    if !published {
        s.local.put(&["gate", "gate-signing-public", "backup", "public"], None, false, public.as_bytes()).map_err(|e| e.msg)?;
    }
    Ok(signing)
}

fn destination(name: &str) -> Option<u32> {
    let r = ipc::Message::new(procd::WORKLOADS).call(slots::ARG3).ok()?;
    if r.label() != 0 {
        return None;
    }
    let mut b = [0; prism_abi::IPC_DATA_BYTES];
    let n = r.bytes_at(0, &mut b);
    for line in core::str::from_utf8(&b[..n]).ok()?.lines() {
        let f: Vec<_> = line.split('\t').collect();
        // A stopped workload keeps its address in the listing; nothing answers there.
        if f.first() != Some(&name) || f.get(1) != Some(&"running") {
            continue;
        }
        let address = f.get(5)?.split('/').next()?;
        let octets: Vec<u8> = address.split('.').map(str::parse).collect::<Result<_, _>>().ok()?;
        if octets.len() != 4 || octets[0..2] != [100, 64] {
            return None;
        }
        return Some(u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]));
    }
    None
}

struct Conn {
    h: u64,
    source: u32,
    admin: bool,
    tls: Option<tls::Tls>,
    rx: Vec<u8>,
    tx: Vec<u8>,
    wire: Vec<u8>,
    upstream: Option<u64>,
    /// When the back-end connection was opened, until it is established (0 after).
    connecting: u64,
    send: Vec<u8>,
    recv: Vec<u8>,
    request: Body,
    response: Option<Body>,
    method: String,
    upgrade: bool,
    websocket: bool,
    keep: bool,
    closing: bool,
    response_started: bool,
    since: u64,
    head_since: u64,
    upstream_eof: bool,
}
impl Conn {
    fn new(h: u64, source: u32, tls: Option<tls::Tls>, now: u64) -> Self {
        Self {
            h,
            source,
            admin: false,
            tls,
            rx: Vec::new(),
            tx: Vec::new(),
            wire: Vec::new(),
            upstream: None,
            connecting: 0,
            send: Vec::new(),
            recv: Vec::new(),
            request: Body::Length(0),
            response: None,
            method: String::new(),
            upgrade: false,
            websocket: false,
            keep: true,
            closing: false,
            response_started: false,
            since: now,
            head_since: now,
            upstream_eof: false,
        }
    }
    fn reply(&mut self, status: &str, body: &str) {
        if !self.response_started {
            self.tx.extend(http::response(status, "text/plain", body.as_bytes()));
        }
        self.closing = true;
        if let Some(h) = self.upstream.take() {
            close(INTERNAL, h);
        }
    }
}
impl Drop for Conn {
    fn drop(&mut self) {
        // netd retains a gracefully shut-down socket until queued data and FIN leave.
        if self.closing && self.tx.is_empty() && self.wire.is_empty() {
            let _ = ipc::Message::new(net::TCP_SHUTDOWN).word(self.h).call(LAN);
        }
        close(LAN, self.h);
        if let Some(h) = self.upstream {
            close(INTERNAL, h);
        }
    }
}

fn receive(endpoint: CapSlot, h: u64, into: &mut Vec<u8>, limit: usize) -> Result<(bool, bool), ()> {
    let room = limit.saturating_sub(into.len()).min(net::MAX_BYTES - 16);
    if room == 0 {
        return Ok((false, false));
    }
    let r = ipc::Message::new(net::TCP_RECV).word(h).word(room as u64).call(endpoint).map_err(|_| ())?;
    if r.label() != 0 {
        return Err(());
    }
    let mut b = [0; net::MAX_BYTES];
    let n = r.bytes_at(1, &mut b);
    into.extend_from_slice(&b[..n]);
    Ok((r.word(0) == net::TCP_FINISHED, n != 0))
}
fn send(endpoint: CapSlot, h: u64, bytes: &mut Vec<u8>) -> Result<bool, ()> {
    if bytes.is_empty() {
        return Ok(false);
    }
    let r = ipc::Message::new(net::TCP_SEND).word(h).bytes(&bytes[..bytes.len().min(net::MAX_BYTES - 16)]).call(endpoint).map_err(|_| ())?;
    if r.label() != 0 {
        return Err(());
    }
    let n = (r.word(0) as usize).min(bytes.len());
    bytes.drain(..n);
    Ok(n != 0)
}

fn start(c: &mut Conn, h: Head, base: &str, routes: &[Route], key: &SigningKey, names: &[String]) -> Result<(), &'static str> {
    let host = h.host()?;
    if c.tls.as_ref().and_then(tls::Tls::server_name).is_none_or(|sni| !sni.eq_ignore_ascii_case(&host)) {
        return Err("SNI and Host must agree");
    }
    if !certs::covers(names, &host) {
        return Err("certificate does not cover host");
    }
    let (method, target) = h.request();
    let signin = prism_web::login::signin(base);
    if host == signin && target == "/.well-known/jwks.json" && method == "GET" {
        c.tx.extend(http::response("200 OK", "application/json", assertion::jwks(key.verifying_key()).as_bytes()));
        c.closing = true;
        return Ok(());
    }
    if host == signin {
        if !signin::allow(c.source) { c.reply("429 Too Many Requests", "signin rate limit"); return Ok(()); }
        if !private(c.source) { c.reply("403 Forbidden", "cluster signin is LAN only"); return Ok(()); }
        let Body::Length(n) = h.body else { return Err("signin requires Content-Length"); };
        c.tx.extend(signin::handle(&h, &c.rx[..n as usize], base));
        c.rx.drain(..n as usize);
        c.closing = true;
        return Ok(());
    }
    c.admin = host == prism_web::login::admin(base);
    let admin = Route { host: "admin".into(), app: "admin".into(), path: "/".into(), workload: "webd".into(), port: 8080, auth: "prism".into(), allow: "prism:role:admin".into(), lan: true, strip: false, trust: String::new() };
    let Some(route) = (if c.admin { Some(&admin) } else { routes.iter().filter(|r| r.matches(&host, target, base)).max_by_key(|r| r.path.len()) }) else {
        c.reply("404 Not Found", "no route\n");
        return Ok(());
    };
    if route.lan && !private(c.source) {
        c.reply("403 Forbidden", "LAN only\n");
        return Ok(());
    }
    if !c.admin && route.auth != "public" {
        c.reply("503 Service Unavailable", "route authentication is not available yet\n");
        return Ok(());
    }
    let Some(addr) = destination(&route.workload) else {
        c.reply("503 Service Unavailable", "internal workload is unavailable\n");
        return Ok(());
    };
    let r = ipc::Message::new(net::TCP_CONNECT).word(addr as u64).word(route.port as u64).call(INTERNAL).map_err(|_| "connect")?;
    if r.label() != 0 {
        c.reply("502 Bad Gateway", "backend connection failed\n");
        return Ok(());
    }
    c.upstream = Some(r.word(0));
    c.connecting = sys::uptime_ms().max(1);
    let now = sys::wall_ms() / 1000;
    if now == 0 {
        return Err("clock unavailable");
    }
    let mut rewritten = String::from(target);
    if route.strip && route.path != "/" {
        rewritten = target[route.path.len()..].into();
        if !rewritten.starts_with('/') {
            rewritten.insert(0, '/');
        }
    }
    let audience = alloc::format!("https://{host}");
    let url = alloc::format!("{audience}{rewritten}");
    let mut nonce = [0; 16];
    entropy::fill(&mut nonce);
    let token = assertion::sign(key, &alloc::format!("https://{signin}"), &audience, method, &url, now, &nonce);
    let extra = alloc::format!("X-Forwarded-For: {}\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: {host}\r\nX-Prism-Assertion: {token}\r\n", ip(c.source));
    c.send = h.forwarded_client(&alloc::format!("{method} {rewritten} HTTP/1.1"), &extra, false, c.admin);
    c.method = method.into();
    c.request = h.body.clone();
    c.keep = !h.close;
    c.upgrade = h.upgrade;
    if let Some(expect) = h.header("expect") {
        if !expect.eq_ignore_ascii_case("100-continue") {
            return Err("unsupported expectation");
        }
        c.tx.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    Ok(())
}

fn pump(c: &mut Conn, base: &str, routes: &[Route], key: &SigningKey, names: &[String], now: u64) -> Result<bool, ()> {
    let mut active = false;
    if !c.closing && c.rx.len() < proxy::BUFFER_LIMIT {
        let (eof, read) = if let Some(t) = &mut c.tls {
            let mut b = Vec::new();
            let r = receive(LAN, c.h, &mut b, 4096)?;
            t.feed(&b);
            t.pump(&mut c.rx, &mut c.tx, &mut c.wire).map_err(|_| ())?;
            r
        } else {
            receive(LAN, c.h, &mut c.rx, proxy::HEAD_LIMIT)?
        };
        active |= read;
        if eof && !c.closing {
            return Err(());
        }
    }
    if !c.closing && c.upstream.is_none() && c.tx.len() + c.wire.len() < proxy::BUFFER_LIMIT {
        match proxy::parse(&c.rx, false, false) {
            Err(e) => c.reply("400 Bad Request", e),
            Ok(Some((h, n))) => {
                // Plain HTTP to a host that is not one of the cluster's (its LAN address): once
                // the cluster has a certificate, the page that hands out its local CA with a
                // console's trust code.
                let plain_host = h.host().unwrap_or_default();
                let registered = routes.iter().any(|r| r.hostname(base) == plain_host)
                    || plain_host == prism_web::login::signin(base)
                    || plain_host == prism_web::login::admin(base);
                let trust = c.tls.is_none() && !names.is_empty() && !registered && trust::path(h.request().1);
                if (c.tls.is_some() && h.host().ok().as_deref() == Some(prism_web::login::signin(base).as_str()))
                    || (c.tls.is_none() && names.is_empty() && h.request().1.starts_with("/setup"))
                    || trust {
                    match h.body {
                        Body::Length(size) if size <= 16 * 1024 => {
                            if c.rx.len() < n + size as usize {
                                if now.saturating_sub(c.head_since) > HEAD_TIMEOUT { c.reply("408 Request Timeout", "signin body timeout"); }
                                return Ok(active);
                            }
                        }
                        _ => { c.reply("413 Content Too Large", "signin body must have a bounded Content-Length"); return Ok(true); }
                    }
                }
                c.rx.drain(..n);
                if c.tls.is_none() && names.is_empty() && h.request().1.starts_with("/setup") {
                    let (method, path) = h.request();
                    let host = h.header("host").unwrap_or("");
                    let origin = alloc::format!("http://{host}");
                    if !private(c.source) || (method != "GET" && h.header("origin") != Some(origin.as_str())) {
                        c.reply("403 Forbidden", "setup requires the LAN origin");
                    } else if let Body::Length(size) = h.body {
                        c.tx.extend(setup::handle(method, path, &c.rx[..size as usize]));
                        c.closing = true;
                    }
                } else if trust {
                    let (method, path) = h.request();
                    let host = h.header("host").unwrap_or("");
                    let origin = alloc::format!("http://{host}");
                    if !private(c.source) || (method != "GET" && h.header("origin") != Some(origin.as_str())) {
                        c.reply("403 Forbidden", "the CA page requires the LAN origin");
                    } else if let Body::Length(size) = h.body {
                        c.tx.extend(trust::handle(method, path, &c.rx[..size as usize], base));
                        c.closing = true;
                    }
                } else if c.tls.is_none() {
                    // Only registered hostnames are eligible for a redirect.
                    let host = plain_host;
                    if registered {
                        let location = alloc::format!("Location: https://{host}{}\r\n", h.request().1);
                        c.tx.extend(http::response_with("308 Permanent Redirect", "text/plain", &location, b""));
                        c.closing = true;
                    } else {
                        c.reply("404 Not Found", "no route\n");
                    }
                } else if let Err(e) = start(c, h, base, routes, key, names) {
                    c.reply("400 Bad Request", e);
                }
            }
            _ if now.saturating_sub(c.head_since) > HEAD_TIMEOUT => {
                c.reply("408 Request Timeout", "header timeout\n");
            }
            _ => {}
        }
    }
    if let Some(h) = c.upstream
        && c.connecting != 0
    {
        match ipc::Message::new(net::TCP_INFO).word(h).call(INTERNAL) {
            Ok(r) if r.label() == 0 && r.word(0) & net::READY_ERROR != 0 => c.reply("502 Bad Gateway", "backend refused the connection\n"),
            Ok(r) if r.label() == 0 && r.word(0) & (net::READY_SEND | net::READY_RECV) != 0 => c.connecting = 0,
            Ok(r) if r.label() == 0 && now.saturating_sub(c.connecting) <= CONNECT_TIMEOUT => {}
            _ => c.reply("504 Gateway Timeout", "backend did not accept the connection\n"),
        }
    }
    if let Some(h) = c.upstream
        && c.connecting == 0
    {
        if c.websocket {
            let n = c.rx.len().min(proxy::BUFFER_LIMIT.saturating_sub(c.send.len()));
            c.send.extend(c.rx.drain(..n));
        } else if c.send.len() < proxy::BUFFER_LIMIT && !c.request.done() {
            let n = c.request.take(&c.rx[..c.rx.len().min(proxy::BUFFER_LIMIT - c.send.len())]).map_err(|_| ())?;
            c.send.extend(c.rx.drain(..n));
            active |= n > 0;
        }
        active |= send(INTERNAL, h, &mut c.send)?;
        if c.tx.len() + c.wire.len() < proxy::BUFFER_LIMIT {
            let (eof, read) = receive(INTERNAL, h, &mut c.recv, proxy::BUFFER_LIMIT)?;
            c.upstream_eof |= eof;
            active |= read;
        }
        if c.websocket {
            let n = c.recv.len().min(proxy::BUFFER_LIMIT.saturating_sub(c.tx.len() + c.wire.len()));
            c.tx.extend(c.recv.drain(..n));
            if c.upstream_eof && c.recv.is_empty() {
                c.closing = true;
            }
        } else {
            if c.response.is_none() {
                match proxy::parse(&c.recv, true, c.method == "HEAD") {
                    Err(_) => {
                        c.reply("502 Bad Gateway", "invalid backend response\n");
                    }
                    Ok(Some((mut response, n))) => {
                        c.recv.drain(..n);
                        let status = response.status();
                        if (status == 101 && (!c.upgrade || !response.upgrade)) || (status != 101 && response.upgrade) {
                            return Err(());
                        }
                        if status >= 200 || status == 101 {
                            c.keep &= !matches!(response.body, Body::Close) && c.request.done() && c.send.is_empty();
                            // Each upstream connection is disposable; the client can reuse its TLS connection.
                            response.close = !c.keep;
                            c.response = Some(response.body.clone());
                            c.response_started = true;
                            c.websocket = status == 101;
                        }
                        c.tx.extend(response.forwarded_client(&response.start, "", true, c.admin));
                    }
                    _ if c.upstream_eof => {
                        c.reply("502 Bad Gateway", "backend closed before headers\n");
                    }
                    _ => {}
                }
            }
            if !c.websocket
                && let Some(body) = &mut c.response
            {
                let room = proxy::BUFFER_LIMIT.saturating_sub(c.tx.len() + c.wire.len());
                let n = body.take(&c.recv[..c.recv.len().min(room)]).map_err(|_| ())?;
                c.tx.extend(c.recv.drain(..n));
                active |= n > 0;
                let done = body.done() || (matches!(body, Body::Close) && c.upstream_eof && c.recv.is_empty());
                if c.upstream_eof && c.recv.is_empty() && !done {
                    return Err(());
                }
                if done {
                    close(INTERNAL, h);
                    c.upstream = None;
                    c.send.clear();
                    c.recv.clear();
                    c.response = None;
                    c.closing = !c.keep;
                    c.response_started = false;
                    c.head_since = now;
                }
            }
        }
    }
    if let Some(t) = &mut c.tls {
        if c.closing && c.tx.is_empty() {
            t.close();
        }
        t.pump(&mut c.rx, &mut c.tx, &mut c.wire).map_err(|_| ())?;
        active |= send(LAN, c.h, &mut c.wire)?;
    } else {
        active |= send(LAN, c.h, &mut c.tx)?;
    }
    if active {
        c.since = now;
    }
    if now.saturating_sub(c.since) > IDLE && c.upstream.is_some() && !c.response_started && !c.closing {
        // A back end that never answered: say so, then close.
        c.reply("504 Gateway Timeout", "backend did not answer\n");
        c.since = now;
        return Ok(true);
    }
    if (c.closing && c.tx.is_empty() && c.wire.is_empty()) || now.saturating_sub(c.since) > IDLE {
        return Err(());
    }
    Ok(active)
}

fn listener(port: u64) -> Option<u64> {
    let r = ipc::Message::new(net::TCP_LISTEN).word(port).word(8).call(LAN).ok()?;
    (r.label() == 0).then(|| r.word(0))
}
fn main(_: u64) {
    prism_web::init(LAN, slots::ARG6, slots::ARG2);
    let ntf = ipc::notification_create().expect("gate timer");
    let signing = loop {
        match key() {
            Ok(k) => break k,
            Err(e) => dprintln!("gate: {e}"),
        }
        let _ = ipc::timer_set(ntf, 1000, 1);
        let _ = ipc::wait(ntf);
    };
    let mut cfg: Option<Arc<rustls::ServerConfig>> = None;
    let mut names = Vec::new();
    let mut base = String::new();
    let mut table = Vec::new();
    let (mut http_listener, mut https_listener) = (None, None);
    let mut refreshed = 0;
    let mut conns: Vec<Conn> = Vec::new();
    prism_web::acme::init(true);
    dprintln!("gate: proxy and signin starting; application authentication remains closed");
    loop {
        let now = sys::uptime_ms();
        if refreshed == 0 || now - refreshed >= 5000 {
            refreshed = now.max(1);
            base = certs::cluster_name().unwrap_or_default();
            table = match routes() {
                Ok(r) => r,
                Err(e) => {
                    dprintln!("gate: routes disabled: {e}");
                    Vec::new()
                }
            };
            cfg = None;
            names.clear();
            if let (Some(cert), Some(key)) = (certs::read_record("web-cert"), certs::read_record("web-key"))
                && let Ok((chain, key)) = certs::material(&cert, &key)
                && let Some((n, _)) = certs::cert_info(&chain[0])
                && certs::covers(&n, &base)
                && certs::covers(&n, &alloc::format!("*.{base}"))
            {
                names = n;
                cfg = tls::config(chain, key).ok();
            }
            // Rebinding also recovers after a workload restart or netd replacement.
            if http_listener.is_none() {
                http_listener = listener(80);
            }
            if cfg.is_some() && https_listener.is_none() {
                https_listener = listener(443);
            }
        }
        for (l, secure) in [(http_listener, false), (https_listener, true)] {
            let Some(l) = l else { continue };
            for _ in 0..8 {
                let Ok(r) = ipc::Message::new(net::TCP_ACCEPT).word(l).call(LAN) else { break };
                if r.label() != 0 {
                    break;
                }
                let (h, source) = (r.word(0), r.word(1) as u32);
                if conns.len() >= MAX || conns.iter().filter(|c| c.source == source).count() >= PER_SOURCE {
                    close(LAN, h);
                    continue;
                }
                let tls = if secure {
                    match cfg.as_ref().and_then(|c| tls::Tls::new(c).ok()) {
                        Some(t) => Some(t),
                        None => {
                            close(LAN, h);
                            continue;
                        }
                    }
                } else {
                    None
                };
                conns.push(Conn::new(h, source, tls, now));
            }
        }
        let mut busy = false;
        let mut i = 0;
        while i < conns.len() {
            match pump(&mut conns[i], &base, &table, &signing, &names, now) {
                Ok(active) => {
                    busy |= active;
                    i += 1
                }
                Err(()) => {
                    conns.swap_remove(i);
                }
            }
        }
        if busy {
            sys::yield_now();
        } else {
            let _ = ipc::timer_set(ntf, 10, 1);
            let _ = ipc::wait(ntf);
        }
    }
}
