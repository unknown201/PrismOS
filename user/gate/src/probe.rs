//! Explicitly started diagnostic backend for G3 acceptance, behind gate-only admission.
#![no_std]
#![no_main]
extern crate alloc;
use alloc::{string::String, vec::Vec};
use p256::ecdsa::VerifyingKey;
use prism_abi::{net, slots};
use prism_rt::{dprintln, ipc, sys};
use prism_web::{assertion::VerifierCache, http, proxy};
prism_rt::entry!(main);
fn pause(ntf: u32) {
    let _ = ipc::timer_set(ntf, 5, 1);
    let _ = ipc::wait(ntf);
}
fn send(h: u64, mut data: &[u8], ntf: u32) -> Result<(), ()> {
    let deadline = sys::uptime_ms() + 30_000;
    while !data.is_empty() {
        let r = ipc::Message::new(net::TCP_SEND).word(h).bytes(&data[..data.len().min(net::MAX_BYTES - 16)]).call(slots::ARG1).map_err(|_| ())?;
        if r.label() != 0 || sys::uptime_ms() > deadline {
            return Err(());
        }
        let n = r.word(0) as usize;
        data = &data[n..];
        if n == 0 {
            pause(ntf);
        }
    }
    Ok(())
}
fn read(h: u64, buf: &mut Vec<u8>) -> Result<bool, ()> {
    let r = ipc::Message::new(net::TCP_RECV).word(h).call(slots::ARG1).map_err(|_| ())?;
    if r.label() != 0 {
        return Err(());
    }
    let mut b = [0; net::MAX_BYTES];
    let n = r.bytes_at(1, &mut b);
    buf.extend_from_slice(&b[..n]);
    Ok(r.word(0) == net::TCP_FINISHED)
}
fn serve(h: u64, ntf: u32, cache: &mut VerifierCache) -> Result<(), ()> {
    let mut buf = Vec::new();
    let started = sys::uptime_ms();
    let mut head = loop {
        if read(h, &mut buf)? {
            return Err(());
        }
        if let Some((head, n)) = proxy::parse(&buf, false, false).map_err(|_| ())? {
            buf.drain(..n);
            break head;
        }
        if sys::uptime_ms() - started > 10_000 {
            return Err(());
        }
        pause(ntf);
    };
    let peer = ipc::Message::new(net::TCP_PEER).word(h).call(slots::ARG1).map_err(|_| ())?;
    let principal = peer.word(0) as u32;
    let s = prism_store::Cluster::new(slots::ARG6, slots::ARG2);
    // Every key the attested gate published: while a node is away, a record of an older key
    // can still be there (the gate deletes it when it sees it).
    let keys: Vec<VerifyingKey> = s
        .find("gate-signing-public -backup-copy")
        .map_err(|_| ())?
        .into_iter()
        .filter_map(|id| {
            if !s.stat(id).is_ok_and(|st| st.owner == principal) {
                return None;
            }
            VerifyingKey::from_sec1_bytes(&s.read_all(id).ok()?).ok()
        })
        .collect();
    let host = head.host().map_err(|_| ())?;
    let (method, target) = head.request();
    let audience = alloc::format!("https://{host}");
    let base = host.split_once('.').ok_or(())?.1;
    let token = head.header("x-prism-assertion").ok_or(())?;
    let (issuer, url, now) = (alloc::format!("https://auth.{base}"), alloc::format!("{audience}{target}"), sys::wall_ms() / 1000);
    // A wrong key fails on the signature, before the replay cache records the token.
    let checked = keys.iter().any(|key| cache.verify(token, key, &issuer, &audience, method, &url, now).is_ok());
    if peer.label() != 0 || principal == 0 || !checked {
        send(h, &http::response("403 Forbidden", "text/plain", b"assertion refused"), ntf)?;
        return Ok(());
    }
    if head.upgrade {
        let k = head.header("sec-websocket-key").ok_or(())?;
        // The existing HTTP library provides the standard WebSocket accept hash.
        send(h, &http::ws_accept(k), ntf)?;
        let until = sys::uptime_ms() + 30_000;
        while sys::uptime_ms() < until {
            while let Some((f, n)) = http::ws_decode(&buf) {
                buf.drain(..n);
                send(h, &http::ws_encode(f.opcode, &f.payload), ntf)?;
                if f.opcode == http::OP_CLOSE {
                    return Ok(());
                }
            }
            if read(h, &mut buf)? {
                break;
            }
            pause(ntf);
        }
        return Ok(());
    }
    let target = String::from(target);
    let mut count = 0u64;
    while !head.body.done() {
        let n = head.body.take(&buf).map_err(|_| ())?;
        count += n as u64;
        buf.drain(..n);
        if n == 0 && read(h, &mut buf)? {
            return Err(());
        }
        if sys::uptime_ms() - started > 60_000 {
            return Err(());
        }
        pause(ntf);
    }
    if target == "/large" {
        send(h, b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n", ntf)?;
        for _ in 0..1024 {
            send(h, &[b'x'; 1024], ntf)?;
        }
    } else if target == "/chunked" {
        send(h, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n", ntf)?;
    } else {
        let b = alloc::format!("verified {host} {target} bytes={count}\n");
        send(h, &http::response("200 OK", "text/plain", b.as_bytes()), ntf)?;
    }
    Ok(())
}
fn main(_: u64) {
    let ntf = ipc::notification_create().expect("probe timer");
    let mut cache = VerifierCache::default();
    let listener = loop {
        if let Ok(r) = ipc::Message::new(net::TCP_LISTEN).word(8080).word(8).call(slots::ARG1)
            && r.label() == 0
        {
            break r.word(0);
        }
        pause(ntf);
    };
    dprintln!("gate-probe: internal 8080; verifying gateway assertions");
    loop {
        if let Ok(r) = ipc::Message::new(net::TCP_ACCEPT).word(listener).call(slots::ARG1)
            && r.label() == 0
        {
            let h = r.word(0);
            let _ = serve(h, ntf, &mut cache);
            let _ = ipc::Message::new(net::TCP_SHUTDOWN).word(h).call(slots::ARG1);
            // Let queued bytes and FIN leave before disposing of the socket.
            let _ = ipc::timer_set(ntf, 100, 1);
            let _ = ipc::wait(ntf);
            let _ = ipc::Message::new(net::TCP_CLOSE).word(h).call(slots::ARG1);
        } else {
            pause(ntf);
        }
    }
}
