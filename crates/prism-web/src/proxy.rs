//! Strict HTTP/1.1 framing for the proxy. Never forward ambiguous framing or
//! connection-nominated headers. Body state consumes bounded slices, not whole uploads.
use alloc::{
    string::{String, ToString},
    vec::Vec,
};

pub const HEAD_LIMIT: usize = 16 * 1024;
pub const BUFFER_LIMIT: usize = 64 * 1024;
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Length(u64),
    Chunked(Chunk),
    Close,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Chunk {
    Size,
    Data(u64),
    CrLf,
    End,
    Done,
}
impl Body {
    pub fn done(&self) -> bool {
        matches!(self, Self::Length(0) | Self::Chunked(Chunk::Done))
    }
    pub fn take(&mut self, bytes: &[u8]) -> Result<usize, &'static str> {
        match self {
            Self::Length(n) => {
                let take = (*n).min(bytes.len() as u64) as usize;
                *n -= take as u64;
                Ok(take)
            }
            Self::Close => Ok(bytes.len()),
            Self::Chunked(state) => match state {
                Chunk::Size => {
                    let Some(n) = bytes.windows(2).position(|w| w == b"\r\n") else {
                        return if bytes.len() > 1024 { Err("chunk line too long") } else { Ok(0) };
                    };
                    let line = core::str::from_utf8(&bytes[..n]).map_err(|_| "chunk size")?;
                    // Extensions and trailers are deliberately unsupported; no unparsed metadata crosses the gate.
                    if line.is_empty() || line.len() > 16 || !line.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err("chunk size");
                    }
                    let size = u64::from_str_radix(line, 16).map_err(|_| "chunk size")?;
                    *state = if size == 0 { Chunk::End } else { Chunk::Data(size) };
                    Ok(n + 2)
                }
                Chunk::Data(n) => {
                    let take = (*n).min(bytes.len() as u64) as usize;
                    *n -= take as u64;
                    if *n == 0 {
                        *state = Chunk::CrLf;
                    }
                    Ok(take)
                }
                Chunk::CrLf | Chunk::End => {
                    if bytes.len() < 2 {
                        return Ok(0);
                    }
                    if &bytes[..2] != b"\r\n" {
                        return Err("chunk terminator/trailers");
                    }
                    *state = if matches!(state, Chunk::End) { Chunk::Done } else { Chunk::Size };
                    Ok(2)
                }
                Chunk::Done => Ok(0),
            },
        }
    }
}

pub struct Head {
    pub start: String,
    pub headers: Vec<(String, String)>,
    pub body: Body,
    pub close: bool,
    pub upgrade: bool,
}
impl Head {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    pub fn request(&self) -> (&str, &str) {
        let mut f = self.start.split(' ');
        (f.next().unwrap_or(""), f.next().unwrap_or(""))
    }
    pub fn status(&self) -> u16 {
        self.start.split(' ').nth(1).and_then(|n| n.parse().ok()).unwrap_or(0)
    }
    pub fn host(&self) -> Result<String, &'static str> {
        let h = self.header("host").ok_or("missing host")?;
        let h = h.strip_suffix(":443").unwrap_or(h).to_ascii_lowercase();
        if h.is_empty() || !h.split('.').all(crate::route::label) {
            return Err("invalid host");
        }
        Ok(h)
    }
    pub fn forwarded(&self, start: &str, extra: &str, response: bool) -> Vec<u8> {
        self.forwarded_client(start, extra, response, false)
    }
    pub fn forwarded_client(&self, start: &str, extra: &str, response: bool, admin: bool) -> Vec<u8> {
        let mut out = alloc::format!("{start}\r\n");
        let nominated: Vec<&str> = self.header("connection").unwrap_or("").split(',').map(str::trim).collect();
        for (k, v) in &self.headers {
            if ["connection", "proxy-connection", "keep-alive", "te", "trailer", "upgrade", "expect"].contains(&k.as_str())
                || nominated.iter().any(|n| n.eq_ignore_ascii_case(k))
            {
                continue;
            }
            if !response && (k.starts_with("x-forwarded-") || k.starts_with("x-prism-") || k == "forwarded" || k == "proxy-authorization") {
                continue;
            }
            if !response && k == "cookie" {
                let cookies: Vec<&str> =
                    v.split(';').map(str::trim).filter(|c| (!c.starts_with("__Host-prism_") || (admin && (c.starts_with("__Host-prism_admin=") || c.starts_with("__Host-prism_flow=")))) && !c.starts_with("__Secure-prism_gate=")).collect();
                if !cookies.is_empty() {
                    out.push_str(&alloc::format!("cookie: {}\r\n", cookies.join("; ")));
                }
                continue;
            }
            // A backend cannot set gateway-owned authentication cookies.
            if response && k == "set-cookie" && !(admin && (v.starts_with("__Host-prism_admin=") || v.starts_with("__Host-prism_flow="))) && (v.starts_with("__Host-prism_") || v.starts_with("__Secure-prism_gate=")) {
                continue;
            }
            out.push_str(&alloc::format!("{k}: {v}\r\n"));
        }
        if self.upgrade {
            out.push_str("Connection: Upgrade\r\nUpgrade: websocket\r\n");
        } else if !response || self.close || matches!(self.body, Body::Close) {
            out.push_str("Connection: close\r\n");
        }
        out.push_str(extra);
        out.push_str("\r\n");
        out.into_bytes()
    }
}

/// A request target as the gate matches and forwards it. Escapes of unreserved characters
/// are decoded (RFC 3986 6.2.2.2: `/%61dmin` is `/admin` to the gate and to the back end
/// alike); other escapes stay, in upper-case hex (`%20`, UTF-8). An encoded `/`, `\` or
/// NUL, a malformed escape and dot segments are refused: a back end that decoded them would
/// see another path than the one the route matched. The query is passed as it is.
pub fn normalize(target: &str) -> Option<String> {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let b = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'%' {
            out.push(b[i] as char);
            i += 1;
            continue;
        }
        let hex = b.get(i + 1..i + 3).filter(|h| h.iter().all(u8::is_ascii_hexdigit))?;
        let v = u8::from_str_radix(core::str::from_utf8(hex).ok()?, 16).ok()?;
        if v.is_ascii_alphanumeric() || b"-._~".contains(&v) {
            out.push(v as char);
        } else if v == b'/' || v == b'\\' || v == 0 {
            return None;
        } else {
            out.push_str(&alloc::format!("%{v:02X}"));
        }
        i += 3;
    }
    if !crate::route::request_path(&out) {
        return None;
    }
    Some(match query {
        Some(q) => alloc::format!("{out}?{q}"),
        None => out,
    })
}

pub fn parse(bytes: &[u8], response: bool, head_request: bool) -> Result<Option<(Head, usize)>, &'static str> {
    let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n").map(|n| n + 4) else {
        return if bytes.len() >= HEAD_LIMIT { Err("headers too large") } else { Ok(None) };
    };
    if end > HEAD_LIMIT {
        return Err("headers too large");
    }
    let text = core::str::from_utf8(&bytes[..end]).map_err(|_| "non UTF-8 header")?;
    let mut lines = text[..text.len() - 4].split("\r\n");
    let start = lines.next().ok_or("request line")?;
    let words: Vec<&str> = start.split(' ').collect();
    // An HTTP/1.0 back end (Python's http.server) is answered on as HTTP/1.1: the gate speaks
    // its own version to the client and frames the body itself.
    let http10 = response && words.first() == Some(&"HTTP/1.0");
    let start = if response {
        if words.len() < 3 || !(words[0] == "HTTP/1.1" || http10) || words[1].len() != 3 || words[1].parse::<u16>().is_err() {
            return Err("response line");
        }
        alloc::format!("HTTP/1.1 {}", &start[9..])
    } else {
        if words.len() != 3
            || words[2] != "HTTP/1.1"
            || words[0].is_empty()
            || !words[0].bytes().all(|c| c.is_ascii_uppercase())
            || words[1].bytes().any(|b| b <= 32 || b >= 127)
            || words[0] == "CONNECT"
        {
            return Err("request line/target");
        }
        alloc::format!("{} {} HTTP/1.1", words[0], normalize(words[1]).ok_or("request line/target")?)
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        let (k, v) = line.split_once(':').ok_or("invalid header")?;
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)) || v.bytes().any(|b| (b < 32 && b != 9) || b == 127)
        {
            return Err("invalid header");
        }
        let k = k.to_ascii_lowercase();
        if ["host", "content-length", "transfer-encoding", "connection", "upgrade", "expect", "origin", "cookie"].contains(&k.as_str()) && headers.iter().any(|(old, _)| old == &k)
        {
            return Err("duplicate framing header");
        }
        headers.push((k, v.trim().to_string()));
    }
    let get = |key| headers.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
    let cl = get("content-length");
    let te = get("transfer-encoding");
    if cl.is_some() && te.is_some() {
        return Err("ambiguous framing");
    }
    let conn = get("connection").unwrap_or("");
    if conn.split(',').any(|s| ["host", "content-length", "transfer-encoding"].iter().any(|k| s.trim().eq_ignore_ascii_case(k))) {
        return Err("connection hides framing");
    }
    // Only WebSocket upgrades are taken up. Others (`h2c`, or Apache's `Upgrade: h2,h2c` on
    // ordinary responses) are offers that can be declined: the header is hop-by-hop and goes
    // no further.
    let upgrade = get("upgrade").is_some_and(|s| s.eq_ignore_ascii_case("websocket"));
    if upgrade && !conn.split(',').any(|s| s.trim().eq_ignore_ascii_case("upgrade")) {
        return Err("upgrade without connection");
    }
    let has = |token: &str| conn.split(',').any(|s| s.trim().eq_ignore_ascii_case(token));
    let close = has("close") || (http10 && !has("keep-alive"));
    let body = if let Some(t) = te {
        if !t.eq_ignore_ascii_case("chunked") || http10 {
            return Err("unsupported transfer coding");
        }
        Body::Chunked(Chunk::Size)
    } else if let Some(n) = cl {
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
            return Err("content length");
        }
        Body::Length(n.parse().map_err(|_| "content length")?)
    } else if response {
        Body::Close
    } else {
        Body::Length(0)
    };
    let status = if response { words[1].parse::<u16>().unwrap_or(0) } else { 0 };
    let body = if response && (head_request || status < 200 || status == 204 || status == 304) { Body::Length(0) } else { body };
    if !response && get("host").is_none() {
        return Err("missing host");
    }
    if upgrade && !response && !body.done() {
        return Err("upgrade with body");
    }
    Ok(Some((Head { start, headers, body, close, upgrade }, end)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_smuggling() {
        for h in [
            "Content-Length: 1\r\nTransfer-Encoding: chunked",
            "Content-Length: 1\r\nContent-Length: 2",
            "Host: other",
            "Connection: content-length",
            "Transfer-Encoding: gzip, chunked",
        ] {
            assert!(parse(alloc::format!("POST / HTTP/1.1\r\nHost: app.test\r\n{h}\r\n\r\n").as_bytes(), false, false).is_err());
        }
    }
    #[test]
    fn chunk_boundaries_and_pipeline() {
        let data = b"3\r\nabc\r\n0\r\n\r\nGET / HTTP/1.1\r\n";
        let mut body = Body::Chunked(Chunk::Size);
        let mut used = 0;
        while !body.done() {
            used += body.take(&data[used..]).unwrap();
        }
        assert_eq!(&data[used..], b"GET / HTTP/1.1\r\n");
        assert_eq!(Body::Chunked(Chunk::Size).take(b"3\r").unwrap(), 0);
    }
    #[test]
    fn normalized_targets() {
        assert_eq!(normalize("/%61dmin/%7Eme%2D").as_deref(), Some("/admin/~me-"));
        assert_eq!(normalize("/a%20b/%c3%a9?q=%2F..").as_deref(), Some("/a%20b/%C3%A9?q=%2F.."));
        for bad in ["/admin%2Fx", "/a%5Cb", "/%2e%2e/admin", "/x/%2E", "/a%2", "/a%zz", "/a%+1", "/%00"] {
            assert_eq!(normalize(bad), None, "{bad}");
        }
        let (h, _) = parse(b"GET /%61pi/x HTTP/1.1\r\nHost: app.test\r\n\r\n", false, false).unwrap().unwrap();
        assert_eq!(h.request().1, "/api/x");
    }
    #[test]
    fn http10_and_declined_upgrades() {
        let (h, _) = parse(b"HTTP/1.0 200 OK\r\nServer: py\r\n\r\nbody", true, false).unwrap().unwrap();
        assert!(h.start == "HTTP/1.1 200 OK" && h.close && h.body == Body::Close);
        let (h, _) = parse(b"HTTP/1.1 200 OK\r\nUpgrade: h2,h2c\r\nConnection: Upgrade\r\nContent-Length: 0\r\n\r\n", true, false).unwrap().unwrap();
        assert!(!h.upgrade && !String::from_utf8(h.forwarded(&h.start, "", true)).unwrap().to_ascii_lowercase().contains("upgrade:"));
        assert!(parse(b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", true, false).is_err());
    }
    #[test]
    fn strip_untrusted_headers() {
        let (h, _) = parse(b"GET / HTTP/1.1\r\nHost: app.test\r\nX-Prism-Assertion: forged\r\nX-Forwarded-User: admin\r\nConnection: x-secret\r\nX-Secret: hidden\r\nCookie: __Host-prism_s=secret; app=ok\r\n\r\n", false, false).unwrap().unwrap();
        let out = String::from_utf8(h.forwarded(&h.start, "", false)).unwrap();
        assert!(!out.contains("forged") && !out.contains("admin") && !out.contains("hidden") && !out.contains("secret"));
        assert!(out.contains("app=ok"));
    }
    #[test]
    fn byte_ranges_pass_through() {
        // A media player's request keeps its Range header on the way to the back end ...
        let (h, _) = parse(b"GET /file?path=/a.mp4&inline=1 HTTP/1.1\r\nHost: admin.test\r\nRange: bytes=100-\r\n\r\n", false, false).unwrap().unwrap();
        let out = String::from_utf8(h.forwarded_client(&h.start, "", false, true)).unwrap();
        assert!(out.contains("range: bytes=100-\r\n"), "{out}");
        // ... and the partial answer comes back with its status, range and length.
        let resp = b"HTTP/1.1 206 Partial Content\r\nContent-Type: video/mp4\r\nContent-Length: 900\r\nContent-Range: bytes 100-999/1000\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n";
        let (h, n) = parse(resp, true, false).unwrap().unwrap();
        assert_eq!((h.status(), n, h.body.clone()), (206, resp.len(), Body::Length(900)));
        let out = String::from_utf8(h.forwarded_client(&h.start, "", true, true)).unwrap();
        assert!(out.starts_with("HTTP/1.1 206 Partial Content\r\n") && out.contains("content-range: bytes 100-999/1000\r\n") && out.contains("accept-ranges: bytes\r\n") && out.contains("content-length: 900\r\n"), "{out}");
        let (h, _) = parse(b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nContent-Range: bytes */1000\r\n\r\n", true, false).unwrap().unwrap();
        assert!(h.status() == 416 && h.body.done() && String::from_utf8(h.forwarded(&h.start, "", true)).unwrap().contains("content-range: bytes */1000"));
    }
    #[test]
    fn admin_cookies_are_not_application_cookies() {
        let (h, _) = parse(b"GET / HTTP/1.1\r\nHost: admin.test\r\nCookie: __Host-prism_admin=admin; __Host-prism_flow=flow; __Host-prism_signin=signin\r\n\r\n", false, false).unwrap().unwrap();
        let app = String::from_utf8(h.forwarded(&h.start, "", false)).unwrap();
        let admin = String::from_utf8(h.forwarded_client(&h.start, "", false, true)).unwrap();
        assert!(!app.contains("prism_"));
        assert!(admin.contains("prism_admin=admin") && admin.contains("prism_flow=flow") && !admin.contains("signin"));
        let (h, _) = parse(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nSet-Cookie: __Host-prism_admin=a\r\nSet-Cookie: __Host-prism_signin=s\r\n\r\n", true, false).unwrap().unwrap();
        assert!(!String::from_utf8(h.forwarded(&h.start, "", true)).unwrap().contains("prism_"));
        let admin = String::from_utf8(h.forwarded_client(&h.start, "", true, true)).unwrap();
        assert!(admin.contains("prism_admin=a") && !admin.contains("prism_signin"));
    }
}
