//! `fabricd`: cluster membership and latency (spec Section 3.5, ADR-014). Stage 2b.
//!
//! Wire protocol on UDP port 7700, little-endian:
//!   HELLO  "PRSM" 1  id:u64 boot:u64 uptime_ms:u64 name_len:u8 name   (broadcast, 500 ms)
//!   PING   "PRSM" 2  id:u64 ts:u64                                    (unicast to each peer)
//!   PONG   "PRSM" 3  id:u64 ts:u64                                    (echo of PING)
//! A peer is gone after 1500 ms without a HELLO.
//!
//! Threads: the fabric loop (timers + datagrams on one notification) and the server loop
//! answering `prism_abi::fabric` requests from shells and, later, other services.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::fabric::{self, MAX_NAME};
use prism_abi::net::{self, FABRIC_PORT};
use prism_abi::{CapSlot, Rights, slots};
use prism_rt::{cap, dprintln, ipc, sys, thread};
use spin::Mutex;

prism_rt::entry!(main);

const NET: CapSlot = slots::ARG1;
const BIT_TIMER: u64 = 1 << 0;
const BIT_DATAGRAM: u64 = 1 << 1;
const HELLO_MS: u64 = 500;
const GONE_MS: u64 = 1500;
const BROADCAST: u32 = 0xFFFF_FFFF;
const MAGIC: &[u8; 4] = b"PRSM";
const T_HELLO: u8 = 1;
const T_PING: u8 = 2;
const T_PONG: u8 = 3;

#[derive(Clone)]
struct Peer {
    id: u64,
    boot: u64,
    ip: u32,
    name: String,
    uptime_ms: u64,
    last_seen: u64,
    /// Smoothed round trip in microseconds; None until the first PONG.
    rtt_us: Option<u64>,
}

struct State {
    id: u64,
    boot: u64,
    name: String,
    ip: u32,
    peers: Vec<Peer>,
}

static STATE: Mutex<State> = Mutex::new(State {
    id: 0,
    boot: 0,
    name: String::new(),
    ip: 0,
    peers: Vec::new(),
});

// --- wire helpers ----------------------------------------------------------------------------

fn put_u64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn get_u64(b: &[u8], off: usize) -> Option<u64> {
    b.get(off..off + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap()))
}

fn udp_send(ip: u32, payload: &[u8]) {
    let _ = ipc::Message::new(net::UDP_SEND)
        .word(ip as u64)
        .word(FABRIC_PORT as u64)
        .bytes(payload)
        .call(NET);
}

fn refresh_ip() -> u32 {
    ipc::Message::new(net::INFO)
        .call(NET)
        .map(|r| r.word(1) as u32)
        .unwrap_or(0)
}

fn ipv4_str(ip: u32) -> String {
    let b = ip.to_be_bytes();
    alloc::format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

// --- fabric loop -------------------------------------------------------------------------------

fn send_hello(st: &State) {
    let mut p = Vec::with_capacity(64);
    p.extend_from_slice(MAGIC);
    p.push(T_HELLO);
    put_u64(&mut p, st.id);
    put_u64(&mut p, st.boot);
    put_u64(&mut p, sys::uptime_ms());
    let name = st.name.as_bytes();
    p.push(name.len().min(MAX_NAME) as u8);
    p.extend_from_slice(&name[..name.len().min(MAX_NAME)]);
    udp_send(BROADCAST, &p);
}

fn send_ping(st: &State, ip: u32) {
    let mut p = Vec::with_capacity(24);
    p.extend_from_slice(MAGIC);
    p.push(T_PING);
    put_u64(&mut p, st.id);
    put_u64(&mut p, sys::uptime_ms() * 1000); // microseconds (1 ms resolution until a TSC clock exists)
    udp_send(ip, &p);
}

fn handle_datagram(st: &mut State, src_ip: u32, data: &[u8]) {
    if data.len() < 13 || &data[..4] != MAGIC {
        return;
    }
    let kind = data[4];
    let Some(id) = get_u64(data, 5) else { return };
    if id == st.id {
        return; // our own broadcast
    }
    let now = sys::uptime_ms();
    match kind {
        T_HELLO => {
            let boot = get_u64(data, 13).unwrap_or(0);
            let uptime = get_u64(data, 21).unwrap_or(0);
            let name_len = data.get(29).copied().unwrap_or(0) as usize;
            let name = data
                .get(30..30 + name_len)
                .and_then(|b| core::str::from_utf8(b).ok())
                .unwrap_or("?")
                .into();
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
                }
                None => {
                    dprintln!("fabric: node {} joined from {}", name, ipv4_str(src_ip));
                    st.peers.push(Peer {
                        id,
                        boot,
                        ip: src_ip,
                        name,
                        uptime_ms: uptime,
                        last_seen: now,
                        rtt_us: None,
                    });
                    // Measure right away rather than waiting for the next tick.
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
            let Some(ts) = get_u64(data, 13) else { return };
            let now_us = sys::uptime_ms() * 1000;
            let rtt = now_us.saturating_sub(ts);
            if let Some(p) = st.peers.iter_mut().find(|p| p.id == id) {
                p.rtt_us = Some(match p.rtt_us {
                    Some(old) => (old * 3 + rtt) / 4,
                    None => rtt,
                });
            }
        }
        _ => {}
    }
}

fn on_tick(st: &mut State) {
    let now = sys::uptime_ms();
    if st.ip == 0 {
        st.ip = refresh_ip();
        if st.ip == 0 {
            return; // no address yet; nothing to say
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
    loop {
        let bits = ipc::wait(ntf).unwrap_or(0);
        if bits & BIT_DATAGRAM != 0 {
            loop {
                let Ok(r) = ipc::Message::new(net::UDP_RECV).call(NET) else { break };
                let n = r.bytes_at(2, &mut buf);
                if n == 0 {
                    break;
                }
                let src_ip = r.word(0) as u32;
                let mut st = STATE.lock();
                handle_datagram(&mut st, src_ip, &buf[..n]);
            }
        }
        if bits & BIT_TIMER != 0 {
            {
                let mut st = STATE.lock();
                on_tick(&mut st);
            }
            let _ = ipc::timer_set(ntf, HELLO_MS, BIT_TIMER);
        }
    }
}

// --- server ------------------------------------------------------------------------------------

fn main(_arg: u64) {
    // Identity from the NIC.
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
        st.boot = sys::uptime_ms() ^ (mac.rotate_left(17)) ^ 0x9E37_79B9_7F4A_7C15;
        st.name = alloc::format!("prism-{:02x}{:02x}", m[6], m[7]);
        st.ip = ip;
    }

    // One notification for timers and datagrams; netd signals BIT_DATAGRAM on it.
    let ntf = ipc::notification_create().expect("fabric notification");
    let for_netd = cap::copy(0, ntf, 0, Rights::SEND).expect("copy");
    let r = ipc::Message::new(net::SUBSCRIBE).word(BIT_DATAGRAM).cap(for_netd).call(NET);
    if !matches!(r, Ok(ref x) if x.label() == 0) {
        dprintln!("fabric: subscribe to netd failed");
    }
    thread::spawn(fabric_thread, ntf as u64).expect("fabric thread");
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
        let reply = match msg.label() {
            fabric::NODES | fabric::SELF => {
                let st = STATE.lock();
                let now = sys::uptime_ms();
                let only_self = msg.label() == fabric::SELF;
                let mut m = ipc::Message::new(0);
                let count = if only_self { 1 } else { 1 + st.peers.len().min(fabric::MAX_NODES - 1) };
                m = m.word(count as u64);
                let mut names: Vec<u8> = Vec::new();
                m = m.word(st.id).word(st.ip as u64).word(0).word(now).word(0);
                names.extend_from_slice(st.name.as_bytes());
                names.push(0);
                if !only_self {
                    for p in st.peers.iter().take(fabric::MAX_NODES - 1) {
                        m = m
                            .word(p.id)
                            .word(p.ip as u64)
                            .word(p.rtt_us.unwrap_or(u64::MAX))
                            .word(p.uptime_ms + now.saturating_sub(p.last_seen))
                            .word(now.saturating_sub(p.last_seen));
                        names.extend_from_slice(p.name.as_bytes());
                        names.push(0);
                    }
                }
                m.bytes(&names)
            }
            fabric::PING_INFO => {
                let n = msg.bytes_at(0, &mut scratch);
                let target = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim();
                let st = STATE.lock();
                let found = st
                    .peers
                    .iter()
                    .find(|p| p.name == target || parse_ipv4(target) == Some(p.ip));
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
            other => {
                dprintln!("fabric: unknown request {other}");
                ipc::Message::new(u64::MAX)
            }
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}
