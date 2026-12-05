//! `fabricd`: cluster membership, latency, name service and remote endpoints
//! (spec Section 3.5, ADR-012, ADR-014). Stages 2b and 2c.
//!
//! Wire protocol on UDP port 7700, little-endian, "PRSM" + type byte:
//!   HELLO   1  id:u64 boot:u64 uptime_ms:u64 name:lstr nsvc:u8 (svc:lstr)* free_mib:u64 cpus:u8 nfeat:u8 (feat:lstr)* cpu_pct:u8 runq:u8
//!   PING    2  id:u64 ts_us:u64                                               unicast per peer
//!   PONG    3  id:u64 ts_us:u64                                               echo of PING
//!   REQUEST 4  id:u64 req:u64 svc:lstr label:u64 len:u16 data:[u64; len]      proxy -> owner
//!   REPLY   5  id:u64 req:u64 status:u8 label:u64 len:u16 data:[u64; len]     owner -> proxy
//! `lstr` is a length byte followed by bytes. A peer is gone after 1500 ms without a HELLO.
//! With the cluster secret (`fabric::SET_KEY` from init) every datagram travels sealed
//! (`seal.rs`: `PRSE` + ChaCha20-Poly1305); a keyed node drops datagrams in the clear and
//! an unkeyed one drops sealed ones, so the two kinds never form one cluster. Nothing is
//! sent until init has said which it is: a node in setup mode stays silent until setup
//! gives it the cluster's secret.
//!
//! Threads: the fabric loop (timers + datagrams), one proxy thread per remote
//! (node, service) created on first lookup, a small pool of workers that execute inbound
//! REQUESTs against local services, and the server loop for `prism_abi::fabric`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use prism_abi::fabric::{self, MAX_NAME, MAX_PROXY_WORDS};
use prism_abi::net::{self, FABRIC_PORT};
use prism_abi::{CapSlot, Rights, auth, slots};
use prism_rt::{cap, dprintln, ipc, sys, thread};
use spin::Mutex;

prism_rt::entry!(main);

mod seal;

const NET: CapSlot = slots::ARG1;
/// Report datagrams dropped by the sealing at most this often.
const DROP_REPORT_MS: u64 = 30_000;
const BIT_TIMER: u64 = 1 << 0;
const BIT_DATAGRAM: u64 = 1 << 1;
const HELLO_MS: u64 = 250;
const GONE_MS: u64 = 1500;
const BROADCAST: u32 = 0xFFFF_FFFF;
const MAGIC: &[u8; 4] = b"PRSM";
const T_HELLO: u8 = 1;
const T_PING: u8 = 2;
const T_PONG: u8 = 3;
const T_REQUEST: u8 = 4;
const T_REPLY: u8 = 5;

const REQUEST_TRIES: u32 = 3;
const REQUEST_TIMEOUT_MS: u64 = 1000;
const WORKERS: usize = 2;
const REPLAY_CACHE: usize = 32;

#[derive(Clone)]
struct Peer {
    id: u64,
    boot: u64,
    ip: u32,
    name: String,
    uptime_ms: u64,
    last_seen: u64,
    rtt_us: Option<u64>,
    services: Vec<String>,
    free_mib: u64,
    cpus: u8,
    features: Vec<String>,
    cpu_pct: u8,
    runq: u8,
}

/// A reply received for a proxy's outstanding request.
struct ReplyMsg {
    req: u64,
    status: u8,
    label: u64,
    data: Vec<u64>,
}

/// One remote (node, service) pair, served by its own thread on its own endpoint.
struct Proxy {
    node_id: u64,
    service: String,
    /// Endpoint handed out to clients (we hold RECV, they get SEND copies).
    ep: CapSlot,
    /// Signalled by the fabric thread on reply (bit 1) or by a timer (bit 2).
    ntf: CapSlot,
    reply: Mutex<Option<ReplyMsg>>,
    outstanding: Mutex<u64>,
}

const PBIT_REPLY: u64 = 1 << 1;
const PBIT_TIMEOUT: u64 = 1 << 2;

struct InboundRequest {
    origin_id: u64,
    origin_ip: u32,
    req: u64,
    service: String,
    label: u64,
    data: Vec<u64>,
    /// Who asked on the sending node (their badge): the service here sees the same.
    badge: u64,
}

struct State {
    id: u64,
    boot: u64,
    name: String,
    ip: u32,
    peers: Vec<Peer>,
    /// Local services: name -> SEND cap to the real endpoint.
    registry: Vec<(String, CapSlot)>,
    /// Who registered each name (the badge of its REGISTER): only that badge, or init's
    /// (0), registers it again.
    registrants: Vec<(String, u64)>,
    proxies: Vec<Arc<Proxy>>,
    next_req: u64,
    work: VecDeque<InboundRequest>,
    /// Recent replies by (origin, req) so a retransmitted request is answered, not re-run.
    replay: VecDeque<(u64, u64, Vec<u8>)>,
    /// Requests queued or executing right now; a retransmission of one is dropped because
    /// its reply is on the way.
    inflight: Vec<(u64, u64)>,
    /// Feature tags this node advertises (`gpu`, `avx2`, ...), set by the operator for
    /// now and by device discovery later.
    features: Vec<String>,
    free_mib: u64,
    /// Local telemetry window: (last idle_us, last wall_us), latest CPU busy percent, runq.
    tele_last: (u64, u64),
    cpu_pct: u8,
    runq: u8,
}

static STATE: Mutex<State> = Mutex::new(State {
    id: 0,
    boot: 0,
    name: String::new(),
    ip: 0,
    peers: Vec::new(),
    registry: Vec::new(),
    registrants: Vec::new(),
    proxies: Vec::new(),
    next_req: 1,
    work: VecDeque::new(),
    replay: VecDeque::new(),
    inflight: Vec::new(),
    features: Vec::new(),
    free_mib: 0,
    tele_last: (0, 0),
    cpu_pct: 0,
    runq: 0,
});
static WORK_NTF: Mutex<CapSlot> = Mutex::new(0);
/// None until decided; Some(None) = no cluster key: this node is not set up and takes part
/// in no cluster (nothing sent, everything received dropped; Josh, 2026-11-21: "a node
/// without a key can only join the network in setup mode"); Some(Some) = sealed with the
/// cluster key. Its own lock: senders often hold STATE.
static CRYPTO: Mutex<Option<Option<seal::Sealer>>> = Mutex::new(None);
/// Datagrams a node without a cluster key dropped: (count, count last reported).
static KEYLESS_DROPPED: Mutex<(u64, u64)> = Mutex::new((0, 0));
/// What a program asking for another node is told on a node without a cluster key.
const NOT_SET_UP: &[u8] = b"this node is not set up (no cluster key): it reaches no other node until it has one";
/// (uptime at start, dropped count last reported, when).
static CRYPTO_INFO: Mutex<(u64, u64, u64)> = Mutex::new((0, 0, 0));

/// 8 random bytes from rdrand (when the CPU has it) and timing jitter, through BLAKE3.
fn random_u64() -> u64 {
    let mut h = blake3::Hasher::new();
    let has_rdrand = core::arch::x86_64::__cpuid(1).ecx & (1 << 30) != 0;
    for _ in 0..32 {
        // SAFETY: rdtsc has no preconditions.
        h.update(&unsafe { core::arch::x86_64::_rdtsc() }.to_le_bytes());
        if has_rdrand {
            // SAFETY: the CPUID check above says the CPU has RDRAND.
            h.update(&unsafe { rdrand() }.to_le_bytes());
        }
        sys::yield_now();
    }
    u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().unwrap())
}

#[target_feature(enable = "rdrand")]
unsafe fn rdrand() -> u64 {
    let mut v = 0u64;
    core::arch::x86_64::_rdrand64_step(&mut v);
    v
}

/// Decides the fabric's mode once: sealed with `secret`, or in the clear (empty).
fn set_key(secret: &[u8]) -> bool {
    // STATE before CRYPTO, never inside it: senders hold STATE and then take CRYPTO.
    let id = STATE.lock().id;
    let boot = if secret.is_empty() { 0 } else { random_u64() };
    let mut c = CRYPTO.lock();
    if matches!(*c, Some(Some(_))) {
        return false;
    }
    if secret.is_empty() {
        if c.is_none() {
            // Never in the clear: a datagram's badge would be whatever its sender wrote.
            dprintln!("fabric: no cluster key: this node is not set up; it sends nothing and accepts nothing from other nodes until it has one");
            *c = Some(None);
        }
        return true;
    }
    *c = Some(Some(seal::Sealer::new(secret, id, boot)));
    dprintln!("fabric: traffic encrypted (cluster key)");
    true
}

/// A received datagram as the fabric protocol sees it: opened when sealed, None when it
/// does not match this node's mode (or is forged, stale, a replay).
fn unseal(data: &[u8]) -> Option<Vec<u8>> {
    let mut c = CRYPTO.lock();
    match c.as_mut()? {
        Some(s) => s.open(data),
        None => {
            KEYLESS_DROPPED.lock().0 += 1;
            None
        }
    }
}

// --- wire helpers ----------------------------------------------------------------------------

struct Writer(Vec<u8>);

impl Writer {
    fn new(kind: u8, id: u64) -> Self {
        let mut v = Vec::with_capacity(96);
        v.extend_from_slice(MAGIC);
        v.push(kind);
        v.extend_from_slice(&id.to_le_bytes());
        Writer(v)
    }
    fn u8(&mut self, x: u8) {
        self.0.push(x);
    }
    fn u16(&mut self, x: u16) {
        self.0.extend_from_slice(&x.to_le_bytes());
    }
    fn u64(&mut self, x: u64) {
        self.0.extend_from_slice(&x.to_le_bytes());
    }
    fn lstr(&mut self, s: &str) {
        let b = &s.as_bytes()[..s.len().min(MAX_NAME)];
        self.0.push(b.len() as u8);
        self.0.extend_from_slice(b);
    }
    fn words(&mut self, w: &[u64]) {
        let n = w.len().min(MAX_PROXY_WORDS);
        self.u16(n as u16);
        for x in &w[..n] {
            self.u64(*x);
        }
    }
}

struct Reader<'a>(&'a [u8], usize);

impl Reader<'_> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.0.get(self.1)?;
        self.1 += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let s = self.0.get(self.1..self.1 + 2)?;
        self.1 += 2;
        Some(u16::from_le_bytes(s.try_into().unwrap()))
    }
    fn u64(&mut self) -> Option<u64> {
        let s = self.0.get(self.1..self.1 + 8)?;
        self.1 += 8;
        Some(u64::from_le_bytes(s.try_into().unwrap()))
    }
    fn lstr(&mut self) -> Option<String> {
        let n = self.u8()? as usize;
        let s = self.0.get(self.1..self.1 + n)?;
        self.1 += n;
        Some(String::from(core::str::from_utf8(s).ok()?))
    }
    fn words(&mut self) -> Option<Vec<u64>> {
        let n = (self.u16()? as usize).min(MAX_PROXY_WORDS);
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(self.u64()?);
        }
        Some(v)
    }
}

fn udp_send(ip: u32, payload: &[u8]) {
    let sealed = match CRYPTO.lock().as_mut() {
        // Not decided yet, or no cluster key: nothing goes on the wire.
        None | Some(None) => return,
        Some(Some(s)) => s.seal(payload),
    };
    let _ = ipc::Message::new(net::UDP_SEND)
        .word(ip as u64)
        .word(FABRIC_PORT as u64)
        .bytes(&sealed)
        .call(NET);
}

fn refresh_ip() -> u32 {
    ipc::Message::new(net::INFO).call(NET).map(|r| r.word(1) as u32).unwrap_or(0)
}

fn ipv4_str(ip: u32) -> String {
    let b = ip.to_be_bytes();
    alloc::format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

// --- membership ----------------------------------------------------------------------------------

fn send_hello(st: &State) {
    let mut w = Writer::new(T_HELLO, st.id);
    w.u64(st.boot);
    w.u64(sys::uptime_ms());
    w.lstr(&st.name);
    let n = st.registry.len().min(fabric::MAX_SERVICES_PER_NODE);
    w.u8(n as u8);
    for (name, _) in st.registry.iter().take(n) {
        w.lstr(name);
    }
    w.u64(st.free_mib);
    w.u8(1); // one CPU until SMP lands
    let nf = st.features.len().min(fabric::MAX_FEATURES);
    w.u8(nf as u8);
    for f in st.features.iter().take(nf) {
        w.lstr(f);
    }
    w.u8(st.cpu_pct);
    w.u8(st.runq);
    udp_send(BROADCAST, &w.0);
}

fn send_ping(st: &State, ip: u32) {
    let mut w = Writer::new(T_PING, st.id);
    w.u64(sys::uptime_us());
    udp_send(ip, &w.0);
}

fn handle_datagram(st: &mut State, src_ip: u32, data: &[u8]) {
    if data.len() < 13 || &data[..4] != MAGIC {
        return;
    }
    let kind = data[4];
    let mut r = Reader(data, 5);
    let Some(id) = r.u64() else { return };
    if id == st.id {
        return;
    }
    let now = sys::uptime_ms();
    match kind {
        T_HELLO => {
            let boot = r.u64().unwrap_or(0);
            let uptime = r.u64().unwrap_or(0);
            let name = r.lstr().unwrap_or_else(|| String::from("?"));
            let nsvc = r.u8().unwrap_or(0) as usize;
            let mut services = Vec::new();
            for _ in 0..nsvc.min(fabric::MAX_SERVICES_PER_NODE) {
                if let Some(s) = r.lstr() {
                    services.push(s);
                }
            }
            let free_mib = r.u64().unwrap_or(0);
            let cpus = r.u8().unwrap_or(1);
            let nfeat = r.u8().unwrap_or(0) as usize;
            let mut features = Vec::new();
            for _ in 0..nfeat.min(fabric::MAX_FEATURES) {
                if let Some(f) = r.lstr() {
                    features.push(f);
                }
            }
            let cpu_pct = r.u8().unwrap_or(0);
            let runq = r.u8().unwrap_or(0);
            match st.peers.iter_mut().find(|p| p.id == id) {
                Some(p) => {
                    if p.boot != boot {
                        dprintln!("fabric: node {} rebooted", p.name);
                        p.rtt_us = None;
                        p.boot = boot;
                    }
                    p.ip = src_ip;
                    p.name = name;
                    p.uptime_ms = uptime;
                    p.last_seen = now;
                    p.services = services;
                    p.free_mib = free_mib;
                    p.cpus = cpus;
                    p.features = features;
                    p.cpu_pct = cpu_pct;
                    p.runq = runq;
                }
                None => {
                    dprintln!("fabric: node {} joined from {} ({} services)", name, ipv4_str(src_ip), services.len());
                    st.peers.push(Peer {
                        id,
                        boot,
                        ip: src_ip,
                        name,
                        uptime_ms: uptime,
                        last_seen: now,
                        rtt_us: None,
                        services,
                        free_mib,
                        cpus,
                        features,
                        cpu_pct,
                        runq,
                    });
                    send_ping(st, src_ip);
                }
            }
        }
        T_PING => {
            let mut p = data.to_vec();
            p[4] = T_PONG;
            p[5..13].copy_from_slice(&st.id.to_le_bytes());
            udp_send(src_ip, &p);
        }
        T_PONG => {
            let Some(ts) = r.u64() else { return };
            let rtt = sys::uptime_us().saturating_sub(ts);
            if let Some(p) = st.peers.iter_mut().find(|p| p.id == id) {
                p.rtt_us = Some(match p.rtt_us {
                    Some(old) => (old * 3 + rtt) / 4,
                    None => rtt,
                });
            }
        }
        T_REQUEST => {
            let (Some(req), Some(service), Some(label), Some(data)) = (r.u64(), r.lstr(), r.u64(), r.words()) else {
                return;
            };
            // The caller's badge on the sending node (sealed with the cluster key like the
            // rest). A sender that says nothing is treated as a guest, never as the machine.
            let badge = r.u64().unwrap_or(auth::badge(auth::P_NODE, 0));
            // Retransmission of something we already answered: resend the cached reply.
            if let Some((_, _, bytes)) = st.replay.iter().find(|(o, q, _)| *o == id && *q == req) {
                udp_send(src_ip, bytes);
                return;
            }
            if st.inflight.contains(&(id, req)) {
                return; // still executing; the reply will go out when it finishes
            }
            st.inflight.push((id, req));
            st.work.push_back(InboundRequest {
                origin_id: id,
                origin_ip: src_ip,
                req,
                service,
                label,
                data,
                badge,
            });
            let _ = ipc::signal(*WORK_NTF.lock(), 1);
        }
        T_REPLY => {
            let (Some(req), Some(status), Some(label), Some(data)) = (r.u64(), r.u8(), r.u64(), r.words()) else {
                return;
            };
            if let Some(p) = st.proxies.iter().find(|p| p.node_id == id && *p.outstanding.lock() == req) {
                *p.reply.lock() = Some(ReplyMsg {
                    req,
                    status,
                    label,
                    data,
                });
                let _ = ipc::signal(p.ntf, PBIT_REPLY);
            }
        }
        _ => {}
    }
}

fn on_tick(st: &mut State) {
    let now = sys::uptime_ms();
    {
        let c = CRYPTO.lock();
        let mut info = CRYPTO_INFO.lock();
        match c.as_ref() {
            Some(Some(s)) if s.dropped > info.1 && now >= info.2 + DROP_REPORT_MS => {
                dprintln!("fabric: {} datagram(s) dropped so far (not sealed with this cluster's key, or replays)", s.dropped);
                *info = (info.0, s.dropped, now);
            }
            Some(None) => {
                let mut k = KEYLESS_DROPPED.lock();
                if k.0 > k.1 && now >= info.2 + DROP_REPORT_MS {
                    dprintln!("fabric: {} datagram(s) from other nodes ignored so far: this node is not set up (no cluster key)", k.0);
                    k.1 = k.0;
                    info.2 = now;
                }
            }
            _ => {}
        }
    }
    if st.ip == 0 {
        st.ip = refresh_ip();
        if st.ip == 0 {
            return;
        }
        dprintln!("fabric: {} is {} (id {:#x})", st.name, ipv4_str(st.ip), st.id);
    }
    let gone: Vec<String> = st
        .peers
        .iter()
        .filter(|p| now.saturating_sub(p.last_seen) > GONE_MS)
        .map(|p| p.name.clone())
        .collect();
    for n in &gone {
        dprintln!("fabric: node {n} left");
    }
    st.peers.retain(|p| now.saturating_sub(p.last_seen) <= GONE_MS);
    st.free_mib = prism_rt::mem::pool_remaining().unwrap_or(0) * 4 / 1024;
    // CPU busy percent over the last window, from the kernel's idle-time counter.
    let (idle_us, runq) = sys::sys_info();
    let wall_us = sys::uptime_us();
    let (last_idle, last_wall) = st.tele_last;
    if last_wall != 0 && wall_us > last_wall {
        let idle_d = idle_us.saturating_sub(last_idle);
        let wall_d = wall_us - last_wall;
        st.cpu_pct = (100 - (idle_d * 100 / wall_d).min(100)) as u8;
    }
    st.tele_last = (idle_us, wall_us);
    st.runq = runq.min(255) as u8;
    send_hello(st);
    let ips: Vec<u32> = st.peers.iter().map(|p| p.ip).collect();
    for ip in ips {
        send_ping(st, ip);
    }
}

extern "C" fn fabric_thread(ntf: u64) -> ! {
    let ntf = ntf as CapSlot;
    let mut buf = [0u8; net::MAX_BYTES];
    let _ = ipc::timer_set(ntf, HELLO_MS, BIT_TIMER);
    let mut ticks = 0u64;
    loop {
        let bits = ipc::wait(ntf).unwrap_or(0);
        if bits & BIT_DATAGRAM != 0 {
            while let Ok(r) = ipc::Message::new(net::UDP_RECV).call(NET) {
                let n = r.bytes_at(2, &mut buf);
                if n == 0 {
                    break;
                }
                let src_ip = r.word(0) as u32;
                let Some(inner) = unseal(&buf[..n]) else { continue };
                let mut st = STATE.lock();
                handle_datagram(&mut st, src_ip, &inner);
            }
        }
        if bits & BIT_TIMER != 0 {
            {
                let mut st = STATE.lock();
                on_tick(&mut st);
            }
            let _ = ipc::timer_set(ntf, HELLO_MS, BIT_TIMER);
            // netd keeps one subscriber, and a netd that crashed and was restarted keeps
            // none: subscribed again every few seconds (it replaces the one it has), so the
            // fabric hears datagrams again within that after a restart.
            ticks += 1;
            if ticks % RESUBSCRIBE_TICKS == 0 {
                subscribe(ntf);
            }
        }
    }
}

const RESUBSCRIBE_TICKS: u64 = 5000 / HELLO_MS;

/// Ask netd to signal BIT_DATAGRAM on `ntf` when a datagram for the fabric is queued.
fn subscribe(ntf: CapSlot) -> bool {
    let Ok(for_netd) = cap::copy(0, ntf, 0, Rights::SEND) else { return false };
    // The kernel gives netd a copy: this one is done with either way.
    let ok = matches!(ipc::Message::new(net::SUBSCRIBE).word(BIT_DATAGRAM).cap(for_netd).call(NET), Ok(r) if r.label() == 0);
    let _ = cap::delete(for_netd);
    ok
}

// --- workers: execute inbound requests against local services ----------------------------------

extern "C" fn worker_thread(ntf: u64) -> ! {
    let ntf = ntf as CapSlot;
    loop {
        let job = STATE.lock().work.pop_front();
        let Some(job) = job else {
            let _ = ipc::wait(ntf);
            continue;
        };
        let target = STATE
            .lock()
            .registry
            .iter()
            .find(|(n, _)| *n == job.service)
            .map(|(_, c)| *c);
        let (status, label, data): (u8, u64, Vec<u64>) = match target {
            None => (fabric::ERR_NO_SERVICE as u8, 0, Vec::new()),
            Some(ep) => {
                // Deliver it with the remote caller's badge, as if they had called here.
                let target = if job.badge == 0 { Some(ep) } else { cap::mint(0, ep, 0, Rights::SEND, job.badge).ok() };
                match target {
                    None => (fabric::ERR_CALL_FAILED as u8, 0, Vec::new()),
                    Some(t) => {
                        let mut m = ipc::Message::new(job.label);
                        for w in &job.data {
                            m = m.word(*w);
                        }
                        let out = match m.call(t) {
                            Ok(r) => {
                                let n = r.len().min(MAX_PROXY_WORDS);
                                (0, r.label(), (0..n).map(|i| r.word(i)).collect())
                            }
                            Err(_) => (fabric::ERR_CALL_FAILED as u8, 0, Vec::new()),
                        };
                        if t != ep {
                            let _ = cap::delete(t);
                        }
                        out
                    }
                }
            }
        };
        let my_id = STATE.lock().id;
        let mut w = Writer::new(T_REPLY, my_id);
        w.u64(job.req);
        w.u8(status);
        w.u64(label);
        w.words(&data);
        udp_send(job.origin_ip, &w.0);
        let mut st = STATE.lock();
        st.inflight.retain(|x| *x != (job.origin_id, job.req));
        st.replay.push_back((job.origin_id, job.req, w.0));
        while st.replay.len() > REPLAY_CACHE {
            st.replay.pop_front();
        }
    }
}

// --- proxies: forward local calls to a remote service ----------------------------------------------

extern "C" fn proxy_thread(arg: u64) -> ! {
    let proxy: Arc<Proxy> = {
        let st = STATE.lock();
        st.proxies[arg as usize].clone()
    };
    loop {
        let Ok(msg) = ipc::recv(proxy.ep) else { continue };
        let caller = msg.badge();
        let label = msg.label();
        let n = msg.len().min(MAX_PROXY_WORDS);
        let data: Vec<u64> = (0..n).map(|i| msg.word(i)).collect();

        // Resolve the owning node now; it may have moved or left.
        let (my_id, ip, req) = {
            let mut st = STATE.lock();
            let ip = st.peers.iter().find(|p| p.id == proxy.node_id).map(|p| p.ip);
            let req = st.next_req;
            st.next_req += 1;
            (st.id, ip, req)
        };
        let outcome = match ip {
            None => Err(fabric::ERR_NODE_GONE),
            Some(ip) => {
                let mut w = Writer::new(T_REQUEST, my_id);
                w.u64(req);
                w.lstr(&proxy.service);
                w.u64(label);
                w.words(&data);
                w.u64(caller);
                *proxy.outstanding.lock() = req;
                *proxy.reply.lock() = None;
                let mut result = Err(fabric::ERR_TIMEOUT);
                'tries: for _ in 0..REQUEST_TRIES {
                    udp_send(ip, &w.0);
                    let deadline = sys::uptime_ms() + REQUEST_TIMEOUT_MS;
                    let _ = ipc::timer_set(proxy.ntf, REQUEST_TIMEOUT_MS, PBIT_TIMEOUT);
                    loop {
                        let bits = ipc::wait(proxy.ntf).unwrap_or(0);
                        if bits & PBIT_REPLY != 0
                            && let Some(r) = proxy.reply.lock().take()
                            && r.req == req
                        {
                            result = Ok(r);
                            break 'tries;
                        }
                        // Only this try's timer counts: an earlier request's timer can fire
                        // during a later one (a migration streams thousands of requests).
                        if bits & PBIT_TIMEOUT != 0 {
                            let now = sys::uptime_ms();
                            if now >= deadline {
                                break; // retry
                            }
                            let _ = ipc::timer_set(proxy.ntf, deadline - now, PBIT_TIMEOUT);
                        }
                    }
                }
                *proxy.outstanding.lock() = 0;
                result
            }
        };
        let reply = match outcome {
            Ok(r) if r.status == 0 => {
                let mut m = ipc::Message::new(r.label);
                for w in &r.data {
                    m = m.word(*w);
                }
                m
            }
            Ok(r) => ipc::Message::new(fabric::PROXY_ERROR).word(r.status as u64),
            Err(code) => ipc::Message::new(fabric::PROXY_ERROR).word(code),
        };
        let _ = reply.reply();
    }
}

/// Find or create the proxy for (node, service); returns a SEND cap for the client, minted
/// with the client's badge (the proxy forwards it).
fn proxy_cap(node_id: u64, service: &str, badge: u64) -> Option<CapSlot> {
    let existing = {
        let st = STATE.lock();
        st.proxies.iter().find(|p| p.node_id == node_id && p.service == service).map(|p| p.ep)
    };
    let ep = match existing {
        Some(ep) => ep,
        None => {
            let ep = ipc::endpoint_create().ok()?;
            let ntf = ipc::notification_create().ok()?;
            let index = {
                let mut st = STATE.lock();
                st.proxies.push(Arc::new(Proxy {
                    node_id,
                    service: String::from(service),
                    ep,
                    ntf,
                    reply: Mutex::new(None),
                    outstanding: Mutex::new(0),
                }));
                st.proxies.len() - 1
            };
            thread::spawn(proxy_thread, index as u64).ok()?;
            ep
        }
    };
    cap::mint(0, ep, 0, Rights::SEND, badge).ok()
}

// --- server ------------------------------------------------------------------------------------

fn main(_arg: u64) {
    // `cargo xtask publish --break fabricd` builds this package to die at start, to show
    // the supervisor rolling back a bad service update.
    if option_env!("PRISM_BREAK") == Some("fabricd") {
        dprintln!("fabric: deliberately broken build; exiting");
        return;
    }
    let (mac, ip) = match ipc::Message::new(net::INFO).call(NET) {
        Ok(r) => (r.word(0), r.word(1) as u32),
        Err(e) => {
            dprintln!("fabric: netd unavailable ({e:?})");
            (0, 0)
        }
    };
    let m = mac.to_be_bytes();
    {
        let mut st = STATE.lock();
        st.id = mac;
        st.boot = sys::uptime_us() ^ mac.rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15;
        st.name = alloc::format!("prism-{:02x}{:02x}", m[6], m[7]);
        st.ip = ip;
    }

    CRYPTO_INFO.lock().0 = sys::uptime_ms();
    let ntf = ipc::notification_create().expect("fabric notification");
    if !subscribe(ntf) {
        dprintln!("fabric: subscribe to netd failed");
    }
    thread::spawn(fabric_thread, ntf as u64).expect("fabric thread");

    let work_ntf = ipc::notification_create().expect("work notification");
    *WORK_NTF.lock() = work_ntf;
    for _ in 0..WORKERS {
        thread::spawn(worker_thread, work_ntf as u64).expect("worker thread");
    }
    dprintln!("fabric: {} up", STATE.lock().name);
    serve(slots::ARG0);
}

fn parse_ipv4(s: &str) -> Option<u32> {
    let mut out = [0u8; 4];
    let mut n = 0;
    for part in s.trim().split('.') {
        if n == 4 {
            return None;
        }
        out[n] = part.parse().ok()?;
        n += 1;
    }
    (n == 4).then(|| u32::from_be_bytes(out))
}

fn serve(ep: CapSlot) -> ! {
    let mut scratch = [0u8; net::MAX_BYTES];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        // Who asks (procd mints every program's fabric capability with its owner's badge).
        let caller = msg.badge();
        // Naming the node, its features, its services and the cluster key are the machine's
        // (system, or someone at the console). fabricd never asks authd: authd calls the
        // fabric itself, so waiting on it here could deadlock.
        if matches!(msg.label(), fabric::SET_NAME | fabric::REGISTER | fabric::SET_KEY | fabric::FEATURE_ADD | fabric::FEATURE_DEL)
            && !(auth::is_machine(caller) && (caller == 0 || (msg.label() == fabric::REGISTER && fabric::may_register(caller)) || !matches!(msg.label(), fabric::REGISTER | fabric::SET_KEY)))
        {
            for &c in msg.caps() {
                let _ = cap::delete(c);
            }
            msg = ipc::Message::new(1).bytes(b"not allowed: the machine's (use the console)").reply_recv(ep).expect("reply_recv");
            continue;
        }
        let reply = match msg.label() {
            fabric::NODES | fabric::SELF => {
                let st = STATE.lock();
                let now = sys::uptime_ms();
                let only_self = msg.label() == fabric::SELF;
                let mut m = ipc::Message::new(0);
                let count = if only_self { 1 } else { 1 + st.peers.len().min(fabric::MAX_NODES - 1) };
                m = m.word(count as u64);
                let mut names: Vec<u8> = Vec::new();
                m = m
                    .word(st.id)
                    .word(st.ip as u64)
                    .word(0)
                    .word(now)
                    .word(0)
                    .word(st.free_mib)
                    .word(1)
                    .word(st.cpu_pct as u64)
                    .word(st.runq as u64);
                names.extend_from_slice(st.name.as_bytes());
                names.push(0);
                names.extend_from_slice(st.features.join(",").as_bytes());
                names.push(0);
                if !only_self {
                    for p in st.peers.iter().take(fabric::MAX_NODES - 1) {
                        m = m
                            .word(p.id)
                            .word(p.ip as u64)
                            .word(p.rtt_us.unwrap_or(u64::MAX))
                            .word(p.uptime_ms + now.saturating_sub(p.last_seen))
                            .word(now.saturating_sub(p.last_seen))
                            .word(p.free_mib)
                            .word(p.cpus as u64)
                            .word(p.cpu_pct as u64)
                            .word(p.runq as u64);
                        names.extend_from_slice(p.name.as_bytes());
                        names.push(0);
                        names.extend_from_slice(p.features.join(",").as_bytes());
                        names.push(0);
                    }
                }
                m.bytes(&names)
            }
            fabric::PING_INFO => {
                let n = msg.bytes_at(0, &mut scratch);
                let target = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim();
                let st = STATE.lock();
                let found = st.peers.iter().find(|p| p.name == target || parse_ipv4(target) == Some(p.ip));
                match found {
                    Some(p) => ipc::Message::new(0).word(p.rtt_us.unwrap_or(u64::MAX)).word(p.ip as u64),
                    None => ipc::Message::new(1),
                }
            }
            fabric::SET_NAME => {
                let n = msg.bytes_at(0, &mut scratch).min(MAX_NAME);
                match core::str::from_utf8(&scratch[..n]) {
                    Ok(name) if !name.trim().is_empty() => {
                        STATE.lock().name = String::from(name.trim());
                        ipc::Message::new(0)
                    }
                    _ => ipc::Message::new(1),
                }
            }
            fabric::REGISTER => {
                let n = msg.bytes_at(0, &mut scratch).min(MAX_NAME);
                let name = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim();
                match msg.caps().first() {
                    Some(&c) if !name.is_empty() => {
                        let mut st = STATE.lock();
                        let taken = st.registrants.iter().find(|(n, _)| n == name).is_some_and(|&(_, b)| b != caller && caller != 0);
                        if taken {
                            // Another service's name: its requests (and their callers' badges)
                            // stay with it.
                            let _ = cap::delete(c);
                            dprintln!("fabric: service {name}: refused, registered by another service");
                            ipc::Message::new(1).bytes(b"the name is registered by another service")
                        } else if st.registry.len() >= fabric::MAX_SERVICES_PER_NODE {
                            ipc::Message::new(1)
                        } else {
                            if let Some(i) = st.registry.iter().position(|(n, _)| n == name) {
                                let (_, old) = st.registry.remove(i);
                                let _ = cap::delete(old);
                            }
                            st.registry.push((String::from(name), c));
                            st.registrants.retain(|(n, _)| n != name);
                            st.registrants.push((String::from(name), caller));
                            dprintln!("fabric: service {name} registered");
                            ipc::Message::new(0)
                        }
                    }
                    _ => ipc::Message::new(1),
                }
            }
            fabric::LOOKUP => {
                let n = msg.bytes_at(0, &mut scratch);
                let query = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim();
                let (name, node) = match query.split_once('@') {
                    Some((n, h)) => (n, Some(h)),
                    None => (query, None),
                };
                let local = {
                    let st = STATE.lock();
                    let is_me = node.is_none_or(|h| h == st.name);
                    if is_me { st.registry.iter().find(|(n, _)| n == name).map(|(_, c)| *c) } else { None }
                };
                let result = match local {
                    // The service sees the caller's badge, never the registration's.
                    Some(c) if caller == 0 => cap::copy(0, c, 0, Rights::SEND).ok(),
                    Some(c) => cap::mint(0, c, 0, Rights::SEND, caller).ok(),
                    None => {
                        let owner = {
                            let st = STATE.lock();
                            st.peers
                                .iter()
                                .find(|p| node.is_none_or(|h| h == p.name) && p.services.iter().any(|s| s == name))
                                .map(|p| p.id)
                        };
                        owner.and_then(|id| proxy_cap(id, name, caller))
                    }
                };
                let keyless = matches!(*CRYPTO.lock(), Some(None));
                match result {
                    Some(c) => ipc::Message::new(0).cap(c),
                    // Not here, and no other node to ask: say why.
                    None if keyless => ipc::Message::new(1).bytes(NOT_SET_UP),
                    None => ipc::Message::new(1),
                }
            }
            fabric::SET_KEY => {
                let n = msg.bytes_at(0, &mut scratch);
                let secret = scratch[..n].to_vec();
                if set_key(&secret) { ipc::Message::new(0) } else { ipc::Message::new(1).bytes(b"the cluster key is already set") }
            }
            fabric::FEATURE_ADD | fabric::FEATURE_DEL => {
                let n = msg.bytes_at(0, &mut scratch).min(MAX_NAME);
                let tag = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim();
                let mut st = STATE.lock();
                if tag.is_empty() || tag.contains(',') {
                    ipc::Message::new(1)
                } else {
                    st.features.retain(|f| f != tag);
                    if msg.label() == fabric::FEATURE_ADD && st.features.len() < fabric::MAX_FEATURES {
                        st.features.push(String::from(tag));
                    }
                    ipc::Message::new(0)
                }
            }
            fabric::SERVICES => {
                let st = STATE.lock();
                let mut names: Vec<u8> = Vec::new();
                let mut count = 0u64;
                for (n, _) in &st.registry {
                    names.extend_from_slice(alloc::format!("{n}@{}", st.name).as_bytes());
                    names.push(0);
                    count += 1;
                }
                for p in &st.peers {
                    for s in &p.services {
                        names.extend_from_slice(alloc::format!("{s}@{}", p.name).as_bytes());
                        names.push(0);
                        count += 1;
                    }
                }
                ipc::Message::new(0).word(count).bytes(&names)
            }
            other => {
                dprintln!("fabric: unknown request {other}");
                ipc::Message::new(u64::MAX)
            }
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}
