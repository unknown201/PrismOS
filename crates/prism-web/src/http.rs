//! Just enough HTTP/1.1 and WebSocket (RFC 6455) for the web interface: static files and
//! one upgraded connection per browser tab.

use alloc::string::String;
use alloc::vec::Vec;

/// A parsed request head.
pub struct Request {
    pub method: String,
    pub path: String,
    pub upgrade: bool,
    pub ws_key: Option<String>,
    pub content_length: Option<u64>,
    /// The `prism` cookie's value, if any.
    pub cookie: Option<String>,
    /// The `Host` header: the name (and port) the browser used.
    pub host: Option<String>,
    pub origin: Option<String>,
    pub assertion: Option<String>,
    pub flow: Option<String>,
    /// The `Range` header, as sent (see `byte_range`).
    pub range: Option<String>,
}

impl Request {
    /// A small POST whose body has not all arrived yet (the head comes first).
    pub fn awaits_body(&self, head: usize, have: usize) -> bool {
        self.method == "POST" && self.content_length.is_some_and(|n| n <= 16 << 10 && have < head + n as usize)
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url without padding (WebAuthn's encoding).
pub fn b64url(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            out.push(B64[(n >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

/// base64url (or standard base64), padding optional.
pub fn unb64url(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for ch in s.trim().bytes() {
        let v = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Parse the head if it is complete; (request, bytes consumed).
pub fn parse_request(buf: &[u8]) -> Option<(Request, usize)> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = core::str::from_utf8(&buf[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, path) = (first.next()?, first.next()?);
    let mut upgrade = false;
    let mut ws_key = None;
    let mut content_length = None;
    let mut cookie = None;
    let mut host = None;
    let (mut origin, mut assertion, mut flow, mut range) = (None, None, None, None);
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket") {
            upgrade = true;
        } else if k.eq_ignore_ascii_case("sec-websocket-key") {
            ws_key = Some(v);
        } else if k.eq_ignore_ascii_case("host") {
            host = Some(String::from(v));
        } else if k.eq_ignore_ascii_case("origin") {
            if origin.is_some() { return None; }
            origin = Some(String::from(v));
        } else if k.eq_ignore_ascii_case("x-prism-assertion") {
            if assertion.is_some() { return None; }
            assertion = Some(String::from(v));
        } else if k.eq_ignore_ascii_case("range") {
            if range.is_some() { return None; }
            range = Some(String::from(v));
        } else if k.eq_ignore_ascii_case("content-length") {
            content_length = v.parse().ok();
        } else if k.eq_ignore_ascii_case("cookie") {
            if let Some(v) = crate::login::cookie(v, "__Host-prism_flow") { flow = Some(String::from(v)); }
            for part in v.split(';') {
                if let Some(val) = part.trim().strip_prefix("__Host-prism_admin=") {
                    if cookie.is_some() { return None; }
                    cookie = Some(val.trim());
                }
            }
        }
    }
    Some((Request { method: String::from(method), path: String::from(path), upgrade, ws_key: ws_key.map(String::from), content_length, cookie: cookie.map(String::from), host, origin, assertion, flow, range }, end))
}

/// The value of `key` in a query string, percent-decoded.
pub fn query(q: &str, key: &str) -> String {
    for part in q.split('&') {
        if let Some((k, v)) = part.split_once('=')
            && k == key
        {
            return percent_decode(v);
        }
    }
    String::new()
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let h = core::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
                match h {
                    Some(v) => {
                        out.push(v);
                        i += 3;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn response(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    response_with(status, content_type, "", body)
}

/// `extra` is zero or more complete header lines, each ending in CRLF.
pub fn response_with(status: &str, content_type: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut out = alloc::format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-cache\r\n{extra}Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

pub fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "application/javascript",
        Some("wasm") => "application/wasm",
        Some("css") => "text/css",
        Some("png") => "image/png",
        Some("bmp") => "image/bmp",
        Some("svg") => "image/svg+xml",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    }
}

// --- file content: byte ranges (RFC 9110 Section 14) and the response head --------------------

/// What a `Range` header asks of a body of `size` bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ByteRange {
    /// No range, a unit other than `bytes`, or several ranges: the whole body, 200.
    /// (Several ranges would need multipart/byteranges; RFC 9110 lets a server ignore the
    /// header instead, and browsers' media players only ever ask for one.)
    Full,
    /// Bytes `start..=end` (end clamped to the body), 206.
    Part(u64, u64),
    /// A malformed `bytes=` range, or one that starts at or past the end: 416.
    Unsatisfiable,
}

/// Interpret a `Range` header for a body of `size` bytes: `bytes=a-b`, `bytes=a-` (to the
/// end) and `bytes=-n` (the last n bytes).
pub fn byte_range(header: Option<&str>, size: u64) -> ByteRange {
    let Some(h) = header else { return ByteRange::Full };
    let Some((unit, spec)) = h.trim().split_once('=') else { return ByteRange::Unsatisfiable };
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return ByteRange::Full;
    }
    if spec.contains(',') {
        return ByteRange::Full;
    }
    let Some((a, b)) = spec.trim().split_once('-') else { return ByteRange::Unsatisfiable };
    let (a, b) = (a.trim(), b.trim());
    let num = |s: &str| if !s.is_empty() && s.len() <= 19 && s.bytes().all(|c| c.is_ascii_digit()) { s.parse::<u64>().ok() } else { None };
    match (a.is_empty(), b.is_empty()) {
        // bytes=-n: the last n bytes.
        (true, false) => match num(b) {
            Some(n) if n > 0 && size > 0 => ByteRange::Part(size.saturating_sub(n), size - 1),
            _ => ByteRange::Unsatisfiable,
        },
        // bytes=a-: from a to the end.
        (false, true) => match num(a) {
            Some(s) if s < size => ByteRange::Part(s, size - 1),
            _ => ByteRange::Unsatisfiable,
        },
        (false, false) => match (num(a), num(b)) {
            (Some(s), Some(e)) if s <= e && s < size => ByteRange::Part(s, e.min(size - 1)),
            _ => ByteRange::Unsatisfiable,
        },
        (true, true) => ByteRange::Unsatisfiable,
    }
}

/// A name fit for a `Content-Disposition` filename: printable ASCII without quotes or
/// backslashes (anything else becomes `_`), so no name can end the header or add one.
pub fn disposition_name(name: &str) -> String {
    let n: String = name.chars().map(|c| if (' '..='~').contains(&c) && c != '"' && c != '\\' { c } else { '_' }).collect();
    if n.trim().is_empty() { String::from("download") } else { n }
}

/// The head of a stored file's response: (head bytes, the bytes to send as (offset, end
/// exclusive); None when no body follows).
///
/// The Content-Type comes from the name (`prism_abi::media`). Only images, SVG, video and
/// audio may be shown inline (`inline` = the page asked to preview); everything else is an
/// attachment of type `application/octet-stream`. Every answer carries
/// `X-Content-Type-Options: nosniff` and a sandboxing Content-Security-Policy, so a stored
/// file opened on its own (an SVG with a script in it, say) never runs in the admin origin.
pub fn file_head(name: &str, size: u64, range: Option<&str>, inline: bool, head_only: bool) -> (Vec<u8>, Option<(u64, u64)>) {
    use prism_abi::media::{self, Kind};
    let kind = media::kind(name);
    let ctype = media::content_type(name);
    let inline = inline && kind != Kind::Other;
    let disposition = alloc::format!("{}; filename=\"{}\"", if inline { "inline" } else { "attachment" }, disposition_name(name));
    let common = "Accept-Ranges: bytes\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'; sandbox\r\nCache-Control: private, no-cache\r\n";
    let (status, length, extra, body) = match byte_range(range, size) {
        ByteRange::Full => ("200 OK", size, String::new(), (0, size)),
        ByteRange::Part(s, e) => ("206 Partial Content", e - s + 1, alloc::format!("Content-Range: bytes {s}-{e}/{size}\r\n"), (s, e + 1)),
        ByteRange::Unsatisfiable => {
            let head = alloc::format!("HTTP/1.1 416 Range Not Satisfiable\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nContent-Range: bytes */{size}\r\n{common}Connection: close\r\n\r\n");
            return (head.into_bytes(), None);
        }
    };
    let head = alloc::format!("HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {length}\r\n{extra}Content-Disposition: {disposition}\r\n{common}Connection: close\r\n\r\n");
    let body = if head_only || body.0 >= body.1 { None } else { Some(body) };
    (head.into_bytes(), body)
}

/// The 101 reply that upgrades a connection.
pub fn ws_accept(key: &str) -> Vec<u8> {
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = base64(&h.finish());
    alloc::format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").into_bytes()
}

/// One WebSocket frame from the client.
pub struct Frame {
    pub opcode: u8,
    pub payload: Vec<u8>,
}

/// Decode a complete frame at the start of `buf`: (frame, bytes consumed). None = need more.
pub fn ws_decode(buf: &[u8]) -> Option<(Frame, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let opcode = buf[0] & 0x0f;
    let masked = buf[1] & 0x80 != 0;
    let mut len = (buf[1] & 0x7f) as usize;
    let mut at = 2;
    if len == 126 {
        if buf.len() < 4 {
            return None;
        }
        len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        at = 4;
    } else if len == 127 {
        if buf.len() < 10 {
            return None;
        }
        len = u64::from_be_bytes(buf[2..10].try_into().unwrap()) as usize;
        at = 10;
    }
    let mask = if masked {
        if buf.len() < at + 4 {
            return None;
        }
        let m = [buf[at], buf[at + 1], buf[at + 2], buf[at + 3]];
        at += 4;
        Some(m)
    } else {
        None
    };
    if buf.len() < at + len {
        return None;
    }
    let mut payload = buf[at..at + len].to_vec();
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i % 4];
        }
    }
    Some((Frame { opcode, payload }, at + len))
}

/// Encode a server frame (never masked).
pub fn ws_encode(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x80 | opcode);
    match payload.len() {
        n if n < 126 => out.push(n as u8),
        n if n < 65536 => {
            out.push(126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

pub const OP_TEXT: u8 = 1;
pub const OP_BINARY: u8 = 2;
pub const OP_CLOSE: u8 = 8;
pub const OP_PING: u8 = 9;
pub const OP_PONG: u8 = 10;

// --- SHA-1 and base64 (the handshake needs them and nothing else does) -----------------------

pub struct Sha1 {
    h: [u32; 5],
    buf: Vec<u8>,
    len: u64,
}

impl Sha1 {
    pub fn new() -> Sha1 {
        Sha1 { h: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0], buf: Vec::new(), len: 0 }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.len += data.len() as u64;
        self.buf.extend_from_slice(data);
        while self.buf.len() >= 64 {
            let block: [u8; 64] = self.buf[..64].try_into().unwrap();
            self.block(&block);
            self.buf.drain(..64);
        }
    }

    fn block(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (h, v) in self.h.iter_mut().zip([a, b, c, d, e]) {
            *h = h.wrapping_add(v);
        }
    }

    pub fn finish(mut self) -> [u8; 20] {
        let bits = self.len * 8;
        let mut pad = alloc::vec![0x80u8];
        while (self.buf.len() + pad.len()) % 64 != 56 {
            pad.push(0);
        }
        pad.extend_from_slice(&bits.to_be_bytes());
        self.update(&pad);
        let mut out = [0u8; 20];
        for (i, h) in self.h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&h.to_be_bytes());
        }
        out
    }
}

pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        s.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    s
}

impl Default for Sha1 { fn default() -> Self { Self::new() } }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        let r = |h: &str, size| byte_range(Some(h), size);
        assert_eq!(byte_range(None, 1000), ByteRange::Full);
        assert_eq!(r("bytes=0-499", 1000), ByteRange::Part(0, 499));
        assert_eq!(r("bytes=500-1999", 1000), ByteRange::Part(500, 999), "end clamped");
        assert_eq!(r("bytes=100-", 1000), ByteRange::Part(100, 999));
        assert_eq!(r("bytes=-500", 1000), ByteRange::Part(500, 999));
        assert_eq!(r("bytes=-5000", 1000), ByteRange::Part(0, 999), "suffix longer than the body");
        assert_eq!(r(" Bytes = 0 - 0 ", 1000), ByteRange::Part(0, 0));
        assert_eq!(r("bytes=999-999", 1000), ByteRange::Part(999, 999));
        // Unsatisfiable or malformed: 416.
        for bad in ["bytes=1000-", "bytes=1000-1001", "bytes=5-2", "bytes=-0", "bytes=-", "bytes=x-1", "bytes=1-y", "bytes=0x10-", "bytes=+1-2", "bytes", "bytes=99999999999999999999-"] {
            assert_eq!(r(bad, 1000), ByteRange::Unsatisfiable, "{bad}");
        }
        assert_eq!(r("bytes=0-", 0), ByteRange::Unsatisfiable, "nothing to give");
        assert_eq!(r("bytes=-1", 0), ByteRange::Unsatisfiable);
        // Ignored: the whole body.
        assert_eq!(r("items=0-1", 1000), ByteRange::Full);
        assert_eq!(r("bytes=0-1,5-9", 1000), ByteRange::Full);
    }

    #[test]
    fn range_header_parsed() {
        let (req, _) = parse_request(b"GET /file?path=/a.mp4 HTTP/1.1\r\nHost: x\r\nRange: bytes=10-\r\n\r\n").unwrap();
        assert_eq!(req.range.as_deref(), Some("bytes=10-"));
        assert!(parse_request(b"GET / HTTP/1.1\r\nRange: bytes=1-\r\nRange: bytes=2-\r\n\r\n").is_none(), "two Range headers");
    }

    fn text(h: &[u8]) -> String {
        String::from_utf8(h.to_vec()).unwrap()
    }

    #[test]
    fn heads() {
        let (h, body) = file_head("clip.mp4", 1000, Some("bytes=100-"), true, false);
        let h = text(&h);
        assert!(h.starts_with("HTTP/1.1 206 Partial Content\r\n"), "{h}");
        assert!(h.contains("Content-Type: video/mp4\r\n") && h.contains("Content-Length: 900\r\n") && h.contains("Content-Range: bytes 100-999/1000\r\n"));
        assert!(h.contains("Accept-Ranges: bytes\r\n") && h.contains("X-Content-Type-Options: nosniff\r\n") && h.contains("Content-Disposition: inline;"));
        assert_eq!(body, Some((100, 1000)));

        let (h, body) = file_head("clip.mp4", 1000, None, false, false);
        let h = text(&h);
        assert!(h.starts_with("HTTP/1.1 200 OK\r\n") && h.contains("Content-Length: 1000\r\n") && !h.contains("Content-Range") && h.contains("Content-Disposition: attachment;"));
        assert_eq!(body, Some((0, 1000)));

        let (h, body) = file_head("clip.mp4", 1000, Some("bytes=2000-"), true, false);
        let h = text(&h);
        assert!(h.starts_with("HTTP/1.1 416 Range Not Satisfiable\r\n") && h.contains("Content-Range: bytes */1000\r\n"));
        assert_eq!(body, None);

        // SVG: its own type, sandboxed; HTML is never inline and never text/html.
        let h = text(&file_head("logo.svg", 10, None, true, false).0);
        assert!(h.contains("Content-Type: image/svg+xml\r\n") && h.contains("sandbox") && h.contains("nosniff"));
        let h = text(&file_head("page.html", 10, None, true, false).0);
        assert!(h.contains("Content-Type: application/octet-stream\r\n") && h.contains("Content-Disposition: attachment;") && h.contains("sandbox"));

        // A name cannot break out of its header.
        let h = text(&file_head("a\r\nSet-Cookie: x=1\".png", 1, None, true, false).0);
        assert!(!h.contains("\r\nSet-Cookie") && h.contains("filename=\"a__Set-Cookie: x=1_.png\""), "{h}");

        // HEAD and empty files: no body.
        assert_eq!(file_head("a.png", 10, None, true, true).1, None);
        assert_eq!(file_head("a.png", 0, None, true, false).1, None);
    }
}
