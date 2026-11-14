//! The RTSP conversation with a camera, as text and bytes: requests out, replies and
//! interleaved RTP in, the two authentication schemes cameras use, and the lines of a
//! session description (SDP) a recorder needs. No sockets here.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::Codec;

// --- MD5 (RFC 1321), for Digest authentication only ---------------------------------------

const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16,
    23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// floor(2^32 * abs(sin(i + 1))), as the RFC defines the table.
const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122,
    0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6,
    0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60,
    0xbebfbc70, 0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut state: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&(data.len() as u64 * 8).to_le_bytes());
    for block in message.chunks(64) {
        let m: Vec<u32> = block.chunks(4).map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]])).collect();
        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => (b & c | !b & d, i),
                1 => (d & b | !d & c, (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            (a, d, c) = (d, c, b);
            b = b.wrapping_add(sum.rotate_left(S[i]));
        }
        state = [state[0].wrapping_add(a), state[1].wrapping_add(b), state[2].wrapping_add(c), state[3].wrapping_add(d)];
    }
    let mut out = [0; 16];
    for (i, w) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn md5_hex(text: &str) -> String {
    hex(&md5(text.as_bytes()))
}

// --- Base64 ---------------------------------------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = u32::from(chunk[0]) << 16 | u32::from(*chunk.get(1).unwrap_or(&0)) << 8 | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// None: not Base64.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in text.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        acc = acc << 6 | B64.iter().position(|b| *b == c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

// --- The URL ----------------------------------------------------------------------------------

/// `rtsp://user:password@host[:port]/path` taken apart. `request` is the URL without the
/// credentials: what goes on the request line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub user: String,
    pub password: String,
    pub host: String,
    pub port: u16,
    pub request: String,
}

pub fn parse_url(url: &str) -> Option<Url> {
    let rest = url.strip_prefix("rtsp://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    // The password may hold '@' and ':': the host starts after the last '@', the user
    // ends at the first ':'.
    let (credentials, host_port) = match authority.rfind('@') {
        Some(i) => (&authority[..i], &authority[i + 1..]),
        None => ("", authority),
    };
    let (user, password) = credentials.split_once(':').unwrap_or((credentials, ""));
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (host_port, 554),
    };
    if host.is_empty() {
        return None;
    }
    Some(Url { user: user.to_string(), password: password.to_string(), host: host.to_string(), port, request: format!("rtsp://{host_port}{path}") })
}

// --- Authentication ---------------------------------------------------------------------------

/// What a `WWW-Authenticate` header asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Challenge {
    Basic,
    Digest { realm: String, nonce: String, opaque: Option<String>, qop_auth: bool },
}

/// The value of a `key="value"` (or `key=value`) parameter in a header.
fn parameter(header: &str, key: &str) -> Option<String> {
    let mut rest = header;
    while let Some(i) = rest.to_ascii_lowercase().find(&key.to_ascii_lowercase()) {
        let before_ok = i == 0 || matches!(rest.as_bytes()[i - 1], b' ' | b',' | b'\t');
        let after = &rest[i + key.len()..];
        if before_ok && let Some(value) = after.trim_start().strip_prefix('=') {
            let value = value.trim_start();
            return Some(match value.strip_prefix('"') {
                Some(quoted) => quoted.split('"').next()?.to_string(),
                None => value.split([',', ' ']).next()?.to_string(),
            });
        }
        rest = &rest[i + key.len()..];
    }
    None
}

/// Read a `WWW-Authenticate` value. Digest with an algorithm other than MD5 is not
/// answered (None).
pub fn parse_challenge(value: &str) -> Option<Challenge> {
    let value = value.trim();
    let scheme = value.split_whitespace().next()?.to_ascii_lowercase();
    match scheme.as_str() {
        "basic" => Some(Challenge::Basic),
        "digest" => {
            if parameter(value, "algorithm").is_some_and(|a| !a.eq_ignore_ascii_case("md5")) {
                return None;
            }
            Some(Challenge::Digest {
                realm: parameter(value, "realm")?,
                nonce: parameter(value, "nonce")?,
                opaque: parameter(value, "opaque"),
                qop_auth: parameter(value, "qop").is_some_and(|q| q.split(',').any(|x| x.trim() == "auth")),
            })
        }
        _ => None,
    }
}

/// The `Authorization` value answering `challenge` for one request. `count` numbers the
/// requests made with this nonce (from 1); `client_nonce` is any fresh text.
pub fn authorization(challenge: &Challenge, user: &str, password: &str, method: &str, uri: &str, count: u32, client_nonce: &str) -> String {
    match challenge {
        Challenge::Basic => format!("Basic {}", base64_encode(format!("{user}:{password}").as_bytes())),
        Challenge::Digest { realm, nonce, opaque, qop_auth } => {
            let ha1 = md5_hex(&format!("{user}:{realm}:{password}"));
            let ha2 = md5_hex(&format!("{method}:{uri}"));
            let mut out = format!("Digest username=\"{user}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", ");
            if *qop_auth {
                let nc = format!("{count:08x}");
                let response = md5_hex(&format!("{ha1}:{nonce}:{nc}:{client_nonce}:auth:{ha2}"));
                out.push_str(&format!("response=\"{response}\", qop=auth, nc={nc}, cnonce=\"{client_nonce}\""));
            } else {
                out.push_str(&format!("response=\"{}\"", md5_hex(&format!("{ha1}:{nonce}:{ha2}"))));
            }
            if let Some(o) = opaque {
                out.push_str(&format!(", opaque=\"{o}\""));
            }
            out
        }
    }
}

// --- Requests and what comes back -------------------------------------------------------------

/// A request as bytes: `METHOD uri RTSP/1.0`, `CSeq`, the headers given, an empty line.
pub fn request(method: &str, uri: &str, cseq: u32, headers: &[(&str, &str)]) -> Vec<u8> {
    let mut text = format!("{method} {uri} RTSP/1.0\r\nCSeq: {cseq}\r\nUser-Agent: PrismOS recorderd\r\n");
    for (name, value) in headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    text.push_str("\r\n");
    text.into_bytes()
}

/// A reply's status line and headers, and its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// A header's value, whatever the case of its name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// Every value of a header that may come several times (`WWW-Authenticate`).
    pub fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers.iter().filter(move |(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// One thing read from the connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    /// Interleaved binary data (`$`, channel, length): an RTP or RTCP packet.
    Data { channel: u8, payload: core::ops::Range<usize> },
    Response(Response),
    /// A request from the camera (some send OPTIONS or ANNOUNCE): nothing to do but skip it.
    Request,
}

/// The connection's bytes, in order. `Garbage`: what is at the front is neither RTSP text
/// nor interleaved data, and the connection cannot be read on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Garbage;

/// Take the next item from the front of `buffer`: Ok(None) when it is not all there yet,
/// else the item and how many bytes it used (`Data`'s range is within `buffer`).
pub fn next_item(buffer: &[u8]) -> Result<Option<(Item, usize)>, Garbage> {
    let Some(&first) = buffer.first() else { return Ok(None) };
    if first == b'$' {
        if buffer.len() < 4 {
            return Ok(None);
        }
        let n = u16::from_be_bytes([buffer[2], buffer[3]]) as usize;
        if buffer.len() < 4 + n {
            return Ok(None);
        }
        return Ok(Some((Item::Data { channel: buffer[1], payload: 4..4 + n }, 4 + n)));
    }
    if !first.is_ascii_alphabetic() {
        return Err(Garbage);
    }
    let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
        // Headers are short: this much without their end is not RTSP.
        return if buffer.len() > 16 << 10 { Err(Garbage) } else { Ok(None) };
    };
    let head = core::str::from_utf8(&buffer[..end]).map_err(|_| Garbage)?;
    let mut lines = head.split("\r\n");
    let start = lines.next().ok_or(Garbage)?;
    let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':')).map(|(n, v)| (n.trim().to_string(), v.trim().to_string())).collect();
    let length: usize = headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
    if length > 1 << 20 {
        return Err(Garbage);
    }
    let total = end + 4 + length;
    if buffer.len() < total {
        return Ok(None);
    }
    if let Some(rest) = start.strip_prefix("RTSP/1.0 ") {
        let status = rest.split_whitespace().next().and_then(|s| s.parse().ok()).ok_or(Garbage)?;
        return Ok(Some((Item::Response(Response { status, headers, body: buffer[end + 4..total].to_vec() }), total)));
    }
    Ok(Some((Item::Request, total)))
}

// --- The session description -------------------------------------------------------------------

/// The video track of an SDP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Video {
    pub codec: Codec,
    pub payload_type: u8,
    /// The track's `a=control` value: a URL, or a path below the session's.
    pub control: String,
    /// Parameter sets from the `fmtp` line (whole NAL units), when it gives any.
    pub parameter_sets: Vec<Vec<u8>>,
}

/// The first H.264 or H.265 video track of a session description.
/// The AAC track of a session description, when there is one this recorder can copy:
/// `MPEG4-GENERIC` in the high bit rate mode with its configuration given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Audio {
    pub payload_type: u8,
    pub control: String,
    pub track: crate::segment::AudioTrack,
    /// Bits of a frame's size and of its index in the payload's headers.
    pub size_bits: u8,
    pub index_bits: u8,
}

pub fn parse_sdp_audio(sdp: &str) -> Option<Audio> {
    fn finish(types: &[u8], map: Option<(u8, u32, u8)>, control: &str, fmtp: &str) -> Option<Audio> {
        let (payload_type, rate, channels) = map?;
        if !types.contains(&payload_type) {
            return None;
        }
        let value = |name: &str| fmtp.split(';').filter_map(|p| p.trim().split_once('=')).find(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim());
        if !value("mode").is_some_and(|m| m.eq_ignore_ascii_case("AAC-hbr")) {
            return None;
        }
        let hex = value("config")?;
        if hex.is_empty() || hex.len() % 2 != 0 || hex.len() > 64 {
            return None;
        }
        let config = (0..hex.len() / 2).map(|i| u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()).collect::<Option<Vec<u8>>>()?;
        let size_bits = value("sizelength").and_then(|v| v.parse().ok()).unwrap_or(13);
        let index_bits = value("indexlength").and_then(|v| v.parse().ok()).unwrap_or(3);
        let control = if control.is_empty() { String::from("*") } else { control.to_string() };
        Some(Audio { payload_type, control, track: crate::segment::AudioTrack { rate, channels, config }, size_bits, index_bits })
    }
    let mut found: Option<Audio> = None;
    let mut inside = false;
    let (mut types, mut map, mut control, mut fmtp): (Vec<u8>, Option<(u8, u32, u8)>, String, String) = (Vec::new(), None, String::new(), String::new());
    for line in sdp.lines().map(str::trim) {
        if let Some(media) = line.strip_prefix("m=") {
            if inside && found.is_none() {
                found = finish(&types, map, &control, &fmtp);
            }
            inside = media.starts_with("audio");
            types = media.split_whitespace().skip(3).filter_map(|p| p.parse().ok()).collect();
            (map, control, fmtp) = (None, String::new(), String::new());
        } else if !inside {
        } else if let Some(m) = line.strip_prefix("a=rtpmap:") {
            let Some((pt, name)) = m.split_once(' ') else { continue };
            let mut parts = name.trim().split('/');
            if parts.next().is_some_and(|n| n.eq_ignore_ascii_case("MPEG4-GENERIC")) {
                if let (Ok(pt), Some(Ok(rate))) = (pt.trim().parse::<u8>(), parts.next().map(str::parse::<u32>)) {
                    let channels = parts.next().and_then(|c| c.parse().ok()).unwrap_or(1);
                    if rate > 0 && map.is_none() {
                        map = Some((pt, rate, channels));
                    }
                }
            }
        } else if let Some(c) = line.strip_prefix("a=control:") {
            control = c.trim().to_string();
        } else if let Some(f) = line.strip_prefix("a=fmtp:") {
            fmtp = f.split_once(' ').map_or("", |(_, rest)| rest).to_string();
        }
    }
    if inside && found.is_none() {
        found = finish(&types, map, &control, &fmtp);
    }
    found
}

pub fn parse_sdp(sdp: &str) -> Option<Video> {
    // The lines of a media section come in any order: what was seen of the current one.
    struct Track {
        video: bool,
        payload_types: Vec<u8>,
        codec: Option<(Codec, u8)>,
        control: String,
        sets: Vec<Vec<u8>>,
    }
    fn finish(t: Track) -> Option<Video> {
        let (codec, payload_type) = t.codec?;
        let control = if t.control.is_empty() { String::from("*") } else { t.control };
        t.video.then_some(Video { codec, payload_type, control, parameter_sets: t.sets })
    }
    let mut track: Option<Track> = None;
    for line in sdp.lines().map(str::trim) {
        if let Some(media) = line.strip_prefix("m=") {
            if let Some(v) = track.take().and_then(finish) {
                return Some(v);
            }
            track = Some(Track {
                video: media.starts_with("video"),
                payload_types: media.split_whitespace().skip(3).filter_map(|p| p.parse().ok()).collect(),
                codec: None,
                control: String::new(),
                sets: Vec::new(),
            });
            continue;
        }
        // Lines before the first media section describe the session, not a track.
        let Some(t) = &mut track else { continue };
        if let Some(map) = line.strip_prefix("a=rtpmap:") {
            let Some((pt, name)) = map.split_once(' ') else { continue };
            let Ok(pt) = pt.trim().parse::<u8>() else { continue };
            let name = name.trim().to_ascii_uppercase();
            let codec = if name.starts_with("H264/") {
                Codec::H264
            } else if name.starts_with("H265/") || name.starts_with("HEVC/") {
                Codec::H265
            } else {
                continue;
            };
            if t.payload_types.contains(&pt) && t.codec.is_none() {
                t.codec = Some((codec, pt));
            }
        } else if let Some(control) = line.strip_prefix("a=control:") {
            t.control = control.trim().to_string();
        } else if let Some(fmtp) = line.strip_prefix("a=fmtp:") {
            // `96 key=value;key=value`: a value may hold commas (several sets) and `=`
            // (Base64 padding), so only the first `=` of each part divides.
            let parameters = fmtp.split_once(' ').map_or("", |(_, rest)| rest);
            t.sets = parameters
                .split(';')
                .filter_map(|part| part.trim().split_once('='))
                .filter(|(key, _)| matches!(key.trim().to_ascii_lowercase().as_str(), "sprop-vps" | "sprop-sps" | "sprop-pps" | "sprop-parameter-sets"))
                .flat_map(|(_, value)| value.split(',').filter_map(base64_decode).collect::<Vec<_>>())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    track.and_then(finish)
}

/// The URL for a track's SETUP: its control value when that is a URL, else below `base`
/// (the session's `Content-Base`, or the request URL).
pub fn track_url(base: &str, control: &str) -> String {
    if control.starts_with("rtsp://") {
        control.to_string()
    } else if control == "*" || control.is_empty() {
        base.to_string()
    } else {
        format!("{}/{}", base.trim_end_matches('/'), control.trim_start_matches('/'))
    }
}

/// The session id and its timeout in seconds from a `Session` header (`id;timeout=60`).
pub fn parse_session(value: &str) -> (String, u32) {
    let mut parts = value.split(';');
    let id = parts.next().unwrap_or("").trim().to_string();
    let timeout = parts.filter_map(|p| p.trim().strip_prefix("timeout=")).filter_map(|t| t.parse().ok()).next().unwrap_or(60);
    (id, timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_of_the_rfc() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex(&md5(b"12345678901234567890123456789012345678901234567890123456789012345678901234567890")), "57edf4a22be3c955ac49da2e2107b67a");
    }

    #[test]
    fn digest_of_rfc_2617() {
        let challenge = parse_challenge(r#"Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41""#).unwrap();
        let line = authorization(&challenge, "Mufasa", "Circle Of Life", "GET", "/dir/index.html", 1, "0a4f113b");
        assert!(line.contains(r#"response="6629fae49393a05397450978507c4ef1""#), "{line}");
        assert!(line.contains("nc=00000001") && line.contains(r#"opaque="5ccc069c403ebaf9f0171e9517f40e41""#));
        // Without qop (what the cameras ask): RFC 2069's form.
        let plain = Challenge::Digest { realm: "testrealm@host.com".into(), nonce: "dcd98b7102dd2f0e8b11d0f600bfb0c093".into(), opaque: None, qop_auth: false };
        assert!(authorization(&plain, "Mufasa", "Circle Of Life", "GET", "/dir/index.html", 1, "").contains(r#"response="670fd8c2df070c60b045671b8b24ff02""#));
        assert_eq!(parse_challenge("Digest realm=\"x\", nonce=\"y\", algorithm=SHA-256"), None);
        assert_eq!(parse_challenge("Basic realm=\"cam\""), Some(Challenge::Basic));
        assert_eq!(authorization(&Challenge::Basic, "Aladdin", "open sesame", "", "", 1, ""), "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
    }

    #[test]
    fn base64_both_ways() {
        for text in ["", "f", "fo", "foo", "foob", "fooba", "foobar"] {
            assert_eq!(base64_decode(&base64_encode(text.as_bytes())).unwrap(), text.as_bytes());
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_decode("Z0LAH9oBQBbsBEAAAAMAQAAADIPGDKg="), Some(vec![0x67, 0x42, 0xc0, 0x1f, 0xda, 0x01, 0x40, 0x16, 0xec, 0x04, 0x40, 0x00, 0x00, 0x03, 0x00, 0x40, 0x00, 0x00, 0x0c, 0x83, 0xc6, 0x0c, 0xa8]));
        assert_eq!(base64_decode("not base64!"), None);
    }

    #[test]
    fn urls_with_awkward_passwords() {
        let u = parse_url("rtsp://admin:p@ss:w0rd!?&@doorbell.lan/h264Preview_01_main").unwrap();
        assert_eq!((u.user.as_str(), u.password.as_str(), u.host.as_str(), u.port), ("admin", "p@ss:w0rd!?&", "doorbell.lan", 554));
        assert_eq!(u.request, "rtsp://doorbell.lan/h264Preview_01_main");
        let u = parse_url("rtsp://10.20.125.20:8554/cam/realmonitor?channel=1&subtype=0").unwrap();
        assert_eq!((u.user.as_str(), u.host.as_str(), u.port), ("", "10.20.125.20", 8554));
        assert_eq!(u.request, "rtsp://10.20.125.20:8554/cam/realmonitor?channel=1&subtype=0");
        assert!(parse_url("http://x/").is_none());
    }

    #[test]
    fn replies_and_packets_share_a_connection() {
        let mut stream = Vec::new();
        stream.extend_from_slice(b"RTSP/1.0 401 Unauthorized\r\nCSeq: 2\r\nWWW-Authenticate: Digest realm=\"cam\", nonce=\"abc\"\r\nwww-authenticate: Basic realm=\"cam\"\r\n\r\n");
        stream.extend_from_slice(b"$\x00\x00\x05hello");
        stream.extend_from_slice(b"RTSP/1.0 200 OK\r\nCSeq: 3\r\nContent-Length: 4\r\n\r\nv=0\n");
        stream.extend_from_slice(b"OPTIONS rtsp://x RTSP/1.0\r\nCSeq: 9\r\n\r\n");
        stream.extend_from_slice(b"$\x01\x00\x02ok");
        let mut at = 0;
        let mut seen = Vec::new();
        // Fed a few bytes at a time, as a socket delivers.
        let mut have = 0;
        while at < stream.len() {
            have = (have + 7).min(stream.len());
            while let Some((item, used)) = next_item(&stream[at..have]).unwrap() {
                seen.push(match item {
                    Item::Data { channel, payload } => format!("data {channel} {}", String::from_utf8_lossy(&stream[at..][payload])),
                    Item::Response(r) => format!("{} {} {}", r.status, r.headers_named("WWW-Authenticate").count(), String::from_utf8_lossy(&r.body).trim()),
                    Item::Request => "request".to_string(),
                });
                at += used;
            }
        }
        assert_eq!(seen, ["401 2 ", "data 0 hello", "200 0 v=0", "request", "data 1 ok"]);
        assert_eq!(next_item(b"\x00\x01\x02"), Err(Garbage));
    }

    #[test]
    fn session_descriptions() {
        // A Reolink's, shortened: audio after the video, a relative control.
        let sdp = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\na=control:*\r\nm=video 0 RTP/AVP 96\r\na=control:track1\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 packetization-mode=1;profile-level-id=640033;sprop-parameter-sets=Z2QAM6wVFKCgL/lQ,aO48sA==\r\nm=audio 0 RTP/AVP 97\r\na=rtpmap:97 MPEG4-GENERIC/16000\r\na=control:track2\r\n";
        let v = parse_sdp(sdp).unwrap();
        assert_eq!((v.codec, v.payload_type, v.control.as_str()), (Codec::H264, 96, "track1"));
        assert_eq!(v.parameter_sets.len(), 2);
        assert_eq!(v.parameter_sets[0][0] & 0x1f, 7);
        assert_eq!(v.parameter_sets[1][0] & 0x1f, 8);
        assert_eq!(track_url("rtsp://cam/h264Preview_01_main/", "track1"), "rtsp://cam/h264Preview_01_main/track1");
        assert_eq!(track_url("rtsp://cam/x", "rtsp://cam/x/trackID=0"), "rtsp://cam/x/trackID=0");
        let hevc = "m=audio 0 RTP/AVP 8\r\na=control:a\r\nm=video 0 RTP/AVP 98\r\na=rtpmap:98 H265/90000\r\na=fmtp:98 sprop-vps=QAEMAf//AWAAAAMAAAMAAAMAAAMAlqwJ; sprop-sps=QgEBAWAAAAMAAAMAAAMAAAMAlqADwIAQ5Y2uSTL0; sprop-pps=RAHA8vA8kA==\r\na=control:trackID=0\r\n";
        let v = parse_sdp(hevc).unwrap();
        assert_eq!((v.codec, v.payload_type, v.control.as_str(), v.parameter_sets.len()), (Codec::H265, 98, "trackID=0", 3));
        assert_eq!(v.parameter_sets[0][0] >> 1 & 0x3f, 32);
        assert_eq!(parse_sdp("m=audio 0 RTP/AVP 0\r\n"), None);
        // AAC needs its fmtp line; G.711 (payload type 8) is not AAC.
        assert_eq!(parse_sdp_audio(sdp), None);
        assert_eq!(parse_sdp_audio(hevc), None);
        let aac = "m=video 0 RTP/AVP 96\r\na=control:track1\r\nm=audio 0 RTP/AVP 97\r\na=rtpmap:97 MPEG4-GENERIC/16000\r\na=fmtp:97 streamtype=5;profile-level-id=1;mode=AAC-hbr;sizelength=13;indexlength=3;indexdeltalength=3;config=1408\r\na=control:track2\r\n";
        let a = parse_sdp_audio(aac).unwrap();
        assert_eq!((a.payload_type, a.control.as_str(), a.track.rate, a.track.channels, a.track.config.as_slice(), a.size_bits, a.index_bits), (97, "track2", 16000, 1, &[0x14, 0x08][..], 13, 3));
        assert_eq!(parse_session("1234ABCD;timeout=30"), ("1234ABCD".to_string(), 30));
        assert_eq!(parse_session(" 77 "), ("77".to_string(), 60));
    }
}
