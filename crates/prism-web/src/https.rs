//! An HTTP(S) client for webd's own requests (ACME and a DNS provider's API, setup proposal
//! Section 10): names looked up through netd (`DNS_QUERY`), TCP through netd, TLS 1.3
//! through rustls with the pure-Rust provider, the server checked against the Mozilla root
//! list (`webpki-roots`) plus, for a test CA, one the owner trusts, and the machine's clock.
//! HTTP/1.1 with `Connection: close`; bodies by Content-Length, chunked, or to the close.
//! Blocking: it runs on the ACME thread, never on the thread that serves browsers.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, net};
use prism_rt::{cap, ipc, sys};
use rustls::client::UnbufferedClientConnection;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{ConnectionState, EncodeError, EncryptError, UnbufferedStatus};
use rustls::{ClientConfig, RootCertStore};

use crate::netd;

const TIMEOUT_MS: u64 = 30_000;

pub struct Response {
    pub status: u32,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// The machine's clock (the CMOS clock), which certificate checks need.
#[derive(Debug)]
struct WallClock;

impl TimeProvider for WallClock {
    fn current_time(&self) -> Option<UnixTime> {
        match sys::wall_ms() {
            0 => None,
            ms => Some(UnixTime::since_unix_epoch(core::time::Duration::from_millis(ms))),
        }
    }
}

fn client_config(extra_ca: Option<&[u8]>) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(der) = extra_ca {
        roots.add(CertificateDer::from(der.to_vec())).map_err(|e| alloc::format!("the extra CA certificate: {e}"))?;
    }
    let provider = Arc::new(rustls_rustcrypto::provider());
    let cfg = ClientConfig::builder_with_details(provider, Arc::new(WallClock))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| alloc::format!("tls: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn ipv4(s: &str) -> Option<u32> {
    let mut ip = 0u32;
    let mut n = 0;
    for p in s.split('.') {
        ip = (ip << 8) | p.parse::<u8>().ok()? as u32;
        n += 1;
    }
    (n == 4).then_some(ip)
}

fn sleep(ntf: CapSlot, ms: u64) {
    let _ = ipc::timer_set(ntf, ms, 1);
    let _ = ipc::wait(ntf);
}

/// A name's IPv4 address, through the DNS servers webd's network got from DHCP.
pub fn resolve(host: &str, ntf: CapSlot) -> Result<u32, String> {
    if let Some(ip) = ipv4(host) {
        return Ok(ip);
    }
    let r = ipc::Message::new(net::DNS_QUERY).bytes(host.as_bytes()).call(netd()).map_err(|e| alloc::format!("netd: {e:?}"))?;
    match r.label() {
        0 => {}
        2 => return Err(String::from("no DNS server is known (the network's DHCP gave none)")),
        _ => return Err(alloc::format!("cannot look {host} up")),
    }
    let id = r.word(0);
    let deadline = sys::uptime_ms() + 10_000;
    loop {
        let r = ipc::Message::new(net::DNS_RESULT).word(id).call(netd()).map_err(|e| alloc::format!("netd: {e:?}"))?;
        match r.label() {
            0 if r.word(0) > 0 => return Ok(r.word(1) as u32),
            0 | 1 => return Err(alloc::format!("{host}: no such name")),
            _ if sys::uptime_ms() > deadline => return Err(alloc::format!("{host}: the DNS server did not answer")),
            _ => sleep(ntf, 50),
        }
    }
}

/// (https?, host, port, path) of a URL.
fn parse_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(alloc::format!("not an http(s) URL: {url}"));
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| "bad port")?),
        None => (hostport, if tls { 443 } else { 80 }),
    };
    Ok((tls, String::from(host), port, String::from(path)))
}

/// One TCP connection through netd.
struct Tcp {
    h: u64,
    ntf: CapSlot,
}

impl Tcp {
    fn connect(ip: u32, port: u16, ntf: CapSlot) -> Result<Tcp, String> {
        let r = ipc::Message::new(net::TCP_CONNECT).word(ip as u64).word(port as u64).call(netd()).map_err(|e| alloc::format!("netd: {e:?}"))?;
        if r.label() != 0 {
            return Err(alloc::format!("cannot connect to {}.{}.{}.{}:{port}", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255));
        }
        let h = r.word(0);
        if let Ok(c) = cap::copy(0, ntf, 0, Rights::SEND) {
            let _ = ipc::Message::new(net::TCP_SUBSCRIBE).word(h).word(2).cap(c).call(netd());
        }
        Ok(Tcp { h, ntf })
    }

    /// Connects and waits until the connection is open; a SYN left unanswered for five
    /// seconds is given up and tried again from another port (three times).
    fn open(ip: u32, port: u16, ntf: CapSlot) -> Result<Tcp, String> {
        for attempt in 0..3 {
            let t = Tcp::connect(ip, port, ntf)?;
            let deadline = sys::uptime_ms() + 5000;
            loop {
                match ipc::Message::new(net::TCP_INFO).word(t.h).call(netd()) {
                    Ok(r) if r.label() == 0 && r.word(0) & net::READY_SEND != 0 => return Ok(t),
                    Ok(r) if r.label() == 0 && r.word(0) & net::READY_OPEN != 0 => {}
                    _ => break,
                }
                if sys::uptime_ms() > deadline {
                    break;
                }
                sleep(ntf, 20);
            }
            prism_rt::dprintln!("webd: https: no answer to connect #{} to {}.{}.{}.{}:{port}; again", attempt + 1, ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
        }
        Err(alloc::format!("{}.{}.{}.{}:{port} does not answer", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255))
    }

    /// Sends it all (waiting while the window is full).
    fn send(&self, mut data: &[u8], deadline: u64) -> Result<(), String> {
        while !data.is_empty() {
            let r = ipc::Message::new(net::TCP_SEND).word(self.h).bytes(&data[..data.len().min(net::MAX_BYTES - 16)]).call(netd()).map_err(|e| alloc::format!("netd: {e:?}"))?;
            if r.label() != 0 {
                return Err(String::from("the connection broke while sending"));
            }
            let n = r.word(0) as usize;
            if n == 0 {
                if sys::uptime_ms() > deadline {
                    return Err(alloc::format!("timeout while sending ({})", self.info()));
                }
                sleep(self.ntf, 20);
            }
            data = &data[n..];
        }
        Ok(())
    }

    /// The connection's state, for errors.
    fn info(&self) -> String {
        match ipc::Message::new(net::TCP_INFO).word(self.h).call(netd()) {
            Ok(r) if r.label() == 0 => alloc::format!("ready bits {:#x}, local port {}, can send {}", r.word(0), r.word(2), r.word(6)),
            _ => String::from("no such connection"),
        }
    }

    /// What has arrived (empty: nothing yet), and whether the peer finished.
    fn recv(&self) -> Result<(Vec<u8>, bool), String> {
        let r = ipc::Message::new(net::TCP_RECV).word(self.h).call(netd()).map_err(|e| alloc::format!("netd: {e:?}"))?;
        if r.label() != 0 {
            return Err(String::from("the connection broke"));
        }
        let mut b = alloc::vec![0u8; net::MAX_BYTES];
        let n = r.bytes_at(1, &mut b);
        b.truncate(n);
        Ok((b, r.word(0) == net::TCP_FINISHED))
    }
}

impl Drop for Tcp {
    fn drop(&mut self) {
        let _ = ipc::Message::new(net::TCP_CLOSE).word(self.h).call(netd());
    }
}

/// The client side of rustls's unbuffered state machine (as tls.rs for the server).
struct Client {
    conn: UnbufferedClientConnection,
    incoming: Vec<u8>,
    sent_request: bool,
    closed: bool,
}

impl Client {
    /// Runs the connection: decrypted bytes into `plain_in`, `request` encrypted once the
    /// handshake allows, TLS bytes for the socket into `wire_out`.
    fn pump(&mut self, request: &[u8], plain_in: &mut Vec<u8>, wire_out: &mut Vec<u8>) -> Result<(), String> {
        loop {
            let UnbufferedStatus { discard, state } = self.conn.process_tls_records(&mut self.incoming);
            let state = state.map_err(|e| alloc::format!("tls: {e}"))?;
            let mut stop = false;
            match state {
                ConnectionState::ReadTraffic(mut r) => {
                    while let Some(rec) = r.next_record() {
                        let rec = rec.map_err(|e| alloc::format!("tls record: {e}"))?;
                        plain_in.extend_from_slice(rec.payload);
                    }
                }
                ConnectionState::EncodeTlsData(mut e) => {
                    let mut buf = alloc::vec![0u8; 4096];
                    loop {
                        match e.encode(&mut buf) {
                            Ok(n) => {
                                wire_out.extend_from_slice(&buf[..n]);
                                break;
                            }
                            Err(EncodeError::InsufficientSize(s)) => buf.resize(s.required_size, 0),
                            Err(e) => return Err(alloc::format!("tls encode: {e}")),
                        }
                    }
                }
                ConnectionState::TransmitTlsData(t) => t.done(),
                ConnectionState::BlockedHandshake => stop = true,
                ConnectionState::WriteTraffic(mut w) => {
                    if !self.sent_request {
                        let mut buf = alloc::vec![0u8; request.len() + 1024];
                        for chunk in request.chunks(16 * 1024) {
                            loop {
                                match w.encrypt(chunk, &mut buf) {
                                    Ok(n) => {
                                        wire_out.extend_from_slice(&buf[..n]);
                                        break;
                                    }
                                    Err(EncryptError::InsufficientSize(s)) => buf.resize(s.required_size, 0),
                                    Err(e) => return Err(alloc::format!("tls encrypt: {e}")),
                                }
                            }
                        }
                        self.sent_request = true;
                    }
                    stop = true;
                }
                ConnectionState::PeerClosed | ConnectionState::Closed => {
                    self.closed = true;
                    stop = true;
                }
                _ => stop = true,
            }
            self.incoming.drain(..discard);
            if stop {
                return Ok(());
            }
        }
    }
}

/// Where a response ends: Some(body) once all of it is in `buf` (headers parsed into `r`).
fn complete(buf: &[u8], finished: bool) -> Option<Response> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':').map(|(k, v)| (String::from(k.trim()), String::from(v.trim())))).collect();
    let body = &buf[end + 4..];
    let h = |n: &str| headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.clone());
    let body = if h("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
        let mut out = Vec::new();
        let mut at = 0;
        loop {
            let line_end = body[at..].windows(2).position(|w| w == b"\r\n")? + at;
            let size = usize::from_str_radix(String::from_utf8_lossy(&body[at..line_end]).split(';').next()?.trim(), 16).ok()?;
            at = line_end + 2;
            if size == 0 {
                break out;
            }
            out.extend_from_slice(body.get(at..at + size)?);
            at += size + 2;
        }
    } else if let Some(len) = h("content-length").and_then(|v| v.parse::<usize>().ok()) {
        body.get(..len)?.to_vec()
    } else if finished || status == 204 || status == 304 {
        body.to_vec()
    } else {
        return None;
    };
    Some(Response { status, headers, body })
}

/// One request. `extra_ca`: the DER of a CA to trust besides the Mozilla roots.
pub fn request(method: &str, url: &str, headers: &[(&str, String)], body: &[u8], extra_ca: Option<&[u8]>) -> Result<Response, String> {
    let (tls, host, port, path) = parse_url(url)?;
    let ntf = ipc::notification_create().map_err(|e| alloc::format!("{e:?}"))?;
    let r = (|| {
        let ip = resolve(&host, ntf)?;
        // The port belongs in Host unless it is the scheme's (servers build URLs from it).
        let host_header = if port == if tls { 443 } else { 80 } { host.clone() } else { alloc::format!("{host}:{port}") };
        let mut req = alloc::format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: PrismOS-webd/0.1\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
        for (k, v) in headers {
            req.push_str(&alloc::format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        let mut req = req.into_bytes();
        req.extend_from_slice(body);
        let tcp = Tcp::open(ip, port, ntf)?;
        let deadline = sys::uptime_ms() + TIMEOUT_MS;
        let mut plain: Vec<u8> = Vec::new();
        let mut client = if tls {
            let name = ServerName::try_from(host.clone()).map_err(|_| alloc::format!("{host} is not a server name"))?;
            let conn = UnbufferedClientConnection::new(client_config(extra_ca)?, name).map_err(|e| alloc::format!("tls: {e}"))?;
            Some(Client { conn, incoming: Vec::new(), sent_request: false, closed: false })
        } else {
            tcp.send(&req, deadline)?;
            None
        };
        let mut finished = false;
        let mut got = 0usize;
        loop {
            if let Some(c) = client.as_mut() {
                let mut wire = Vec::new();
                c.pump(&req, &mut plain, &mut wire)?;
                tcp.send(&wire, deadline)?;
                finished |= c.closed;
            }
            if let Some(resp) = complete(&plain, finished) {
                return Ok(resp);
            }
            if finished {
                let sent = client.as_ref().is_some_and(|c| c.sent_request);
                let first = String::from_utf8_lossy(&plain[..plain.len().min(60)]).into_owned();
                return Err(alloc::format!("the server at {}.{}.{}.{} closed the connection before answering (request sent: {sent}, {got} bytes in, {} plain: {first:?})", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255, plain.len()));
            }
            let (data, fin) = tcp.recv()?;
            got += data.len();
            if !data.is_empty() {
                match client.as_mut() {
                    Some(c) => c.incoming.extend_from_slice(&data),
                    None => plain.extend_from_slice(&data),
                }
            }
            // Finished counts once everything that came before it was read.
            if fin && data.is_empty() {
                finished = client.is_none();
                if let Some(c) = client.as_mut() {
                    // Whatever is left is processed once more, then the close counts.
                    let mut wire = Vec::new();
                    c.pump(&req, &mut plain, &mut wire)?;
                    c.closed = true;
                    finished = true;
                }
            }
            if data.is_empty() && !finished {
                if sys::uptime_ms() > deadline {
                    let sent = client.as_ref().is_some_and(|c| c.sent_request);
                    return Err(alloc::format!("{host}: timeout (request sent: {sent}, {got} bytes in, {} plain; {})", plain.len(), tcp.info()));
                }
                sleep(ntf, 20);
            }
        }
    })();
    let _ = cap::delete(ntf);
    r
}
