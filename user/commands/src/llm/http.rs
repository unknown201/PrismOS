//! A streaming HTTP/1.0 GET over netd's TCP: the headers through ordinary receives, the
//! body straight into the caller's frames with `TCP_RECV_FRAME` (stage G5: model files of
//! a gigabyte do not fit a Vec).

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, net, slots};
use prism_rt::{cap, ipc, sys};

const NETD: CapSlot = slots::ARG1;
const BIT_TCP: u64 = 1;
const BIT_TIMEOUT: u64 = 2;
const TIMEOUT_MS: u64 = 30_000;

fn tcp_call(m: ipc::Message<'static>) -> Result<ipc::Reply, String> {
    m.call(NETD).map_err(|e| alloc::format!("netd: {e:?}"))
}

/// `http://a.b.c.d[:port]/path` -> (ip, port, host, path).
pub fn parse_url(url: &str) -> Result<(u32, u16, String, String), String> {
    let rest = url.strip_prefix("http://").ok_or("only http:// URLs")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| "bad port")?),
        None => (hostport, 80),
    };
    let mut ip = 0u32;
    let mut parts = 0;
    for p in host.split('.') {
        let v: u8 = p.parse().map_err(|_| alloc::format!("host {host} is not a dotted IPv4 address"))?;
        ip = (ip << 8) | v as u32;
        parts += 1;
    }
    if parts != 4 {
        return Err(alloc::format!("host {host} is not a dotted IPv4 address"));
    }
    Ok((ip, port, String::from(host), String::from(path)))
}

pub struct Stream {
    h: u64,
    ntf: CapSlot,
    /// Body bytes that arrived with the headers.
    pending: Vec<u8>,
    pub content_length: Option<u64>,
    pub received: u64,
    finished: bool,
}

impl Stream {
    /// Connect, send the request, read the headers.
    pub fn get(url: &str) -> Result<Stream, String> {
        let (ip, port, host, path) = parse_url(url)?;
        let ntf = ipc::notification_create().map_err(|e| alloc::format!("{e:?}"))?;
        let r = tcp_call(ipc::Message::new(net::TCP_CONNECT).word(ip as u64).word(port as u64))?;
        if r.label() != 0 {
            let _ = cap::delete(ntf);
            return Err(if r.label() == 2 { String::from("no network address yet") } else { alloc::format!("connect to {host}:{port} failed") });
        }
        let h = r.word(0);
        let mut s = Stream { h, ntf, pending: Vec::new(), content_length: None, received: 0, finished: false };
        let for_netd = cap::copy(0, ntf, 0, Rights::SEND).map_err(|e| alloc::format!("{e:?}"))?;
        let r = tcp_call(ipc::Message::new(net::TCP_SUBSCRIBE).word(h).word(BIT_TCP).cap(for_netd))?;
        if r.label() != 0 {
            return Err(String::from("subscribe failed"));
        }
        let request = alloc::format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: prismos-llm/0.1\r\nConnection: close\r\n\r\n");
        let req = request.as_bytes();
        let mut sent = 0;
        let deadline = sys::uptime_ms() + TIMEOUT_MS;
        while sent < req.len() {
            let r = tcp_call(ipc::Message::new(net::TCP_SEND).word(h).bytes(&req[sent..]))?;
            if r.label() != 0 {
                return Err(String::from("send failed"));
            }
            let n = r.word(0) as usize;
            if n == 0 {
                let _ = ipc::timer_set(ntf, 1000, BIT_TIMEOUT);
                let _ = ipc::wait(ntf);
                if sys::uptime_ms() > deadline {
                    return Err(String::from("timeout while sending"));
                }
            }
            sent += n;
        }
        // Headers.
        let mut head: Vec<u8> = Vec::new();
        let mut buf = [0u8; net::MAX_BYTES];
        let hdr_end = loop {
            if let Some(i) = find(&head, b"\r\n\r\n") {
                break i;
            }
            let r = tcp_call(ipc::Message::new(net::TCP_RECV).word(h))?;
            if r.label() != 0 {
                return Err(String::from("recv failed"));
            }
            let n = r.bytes_at(1, &mut buf);
            if n > 0 {
                head.extend_from_slice(&buf[..n]);
                continue;
            }
            if r.word(0) == net::TCP_FINISHED {
                return Err(String::from("connection closed before the headers ended"));
            }
            let _ = ipc::timer_set(ntf, 1000, BIT_TIMEOUT);
            let _ = ipc::wait(ntf);
            if sys::uptime_ms() > deadline {
                return Err(String::from("timeout waiting for the headers"));
            }
        };
        let text = core::str::from_utf8(&head[..hdr_end]).map_err(|_| "non-UTF-8 headers")?;
        let status: u32 = text.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        if status != 200 {
            return Err(alloc::format!("HTTP {status} for {path}"));
        }
        s.content_length = text.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse::<u64>().ok()));
        s.pending = head.split_off(hdr_end + 4);
        Ok(s)
    }

    /// Fill `frame` from byte `off` with up to `max` body bytes (`buf` is the frame's
    /// mapping, used for the bytes that came with the headers). Returns 0 at the end.
    pub fn read_into(&mut self, frame: CapSlot, buf: &mut [u8], off: usize, max: usize) -> Result<usize, String> {
        if !self.pending.is_empty() {
            let n = self.pending.len().min(max);
            buf[off..off + n].copy_from_slice(&self.pending[..n]);
            self.pending.drain(..n);
            self.received += n as u64;
            return Ok(n);
        }
        if self.finished {
            return Ok(0);
        }
        let deadline = sys::uptime_ms() + TIMEOUT_MS;
        loop {
            let r = tcp_call(ipc::Message::new(net::TCP_RECV_FRAME).word(self.h).word(max as u64).word(off as u64).cap(frame))?;
            if r.label() != 0 {
                return Err(String::from("recv failed"));
            }
            let n = r.word(1) as usize;
            if n > 0 {
                self.received += n as u64;
                return Ok(n);
            }
            if r.word(0) == net::TCP_FINISHED {
                self.finished = true;
                return Ok(0);
            }
            let _ = ipc::timer_set(self.ntf, 1000, BIT_TIMEOUT);
            let _ = ipc::wait(self.ntf);
            if sys::uptime_ms() > deadline {
                return Err(alloc::format!("timeout after {} bytes", self.received));
            }
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = tcp_call(ipc::Message::new(net::TCP_CLOSE).word(self.h));
        let _ = cap::delete(self.ntf);
    }
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}
