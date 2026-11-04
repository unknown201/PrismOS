//! Just enough JSON for ACME and a DNS provider's API: a value tree from text, and escaping
//! for the requests built with `format!`.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// Kept as written (ids and counts only).
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    /// A string field.
    pub fn s(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Json::str)
    }

    pub fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            _ => &[],
        }
    }
}

/// A string as a JSON string literal.
pub fn esc(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&alloc::format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

pub fn parse(text: &str) -> Option<Json> {
    let b = text.as_bytes();
    let mut at = 0;
    let v = value(b, &mut at, 0)?;
    ws(b, &mut at);
    (at == b.len()).then_some(v)
}

fn ws(b: &[u8], at: &mut usize) {
    while *at < b.len() && matches!(b[*at], b' ' | b'\t' | b'\n' | b'\r') {
        *at += 1;
    }
}

fn value(b: &[u8], at: &mut usize, depth: u32) -> Option<Json> {
    if depth > 32 {
        return None;
    }
    ws(b, at);
    match *b.get(*at)? {
        b'{' => {
            *at += 1;
            let mut m = Vec::new();
            ws(b, at);
            if b.get(*at) == Some(&b'}') {
                *at += 1;
                return Some(Json::Obj(m));
            }
            loop {
                ws(b, at);
                let Json::Str(k) = string(b, at)? else { return None };
                ws(b, at);
                (b.get(*at) == Some(&b':')).then_some(())?;
                *at += 1;
                let v = value(b, at, depth + 1)?;
                m.push((k, v));
                ws(b, at);
                match b.get(*at)? {
                    b',' => *at += 1,
                    b'}' => {
                        *at += 1;
                        return Some(Json::Obj(m));
                    }
                    _ => return None,
                }
            }
        }
        b'[' => {
            *at += 1;
            let mut a = Vec::new();
            ws(b, at);
            if b.get(*at) == Some(&b']') {
                *at += 1;
                return Some(Json::Arr(a));
            }
            loop {
                a.push(value(b, at, depth + 1)?);
                ws(b, at);
                match b.get(*at)? {
                    b',' => *at += 1,
                    b']' => {
                        *at += 1;
                        return Some(Json::Arr(a));
                    }
                    _ => return None,
                }
            }
        }
        b'"' => string(b, at),
        b't' if b[*at..].starts_with(b"true") => {
            *at += 4;
            Some(Json::Bool(true))
        }
        b'f' if b[*at..].starts_with(b"false") => {
            *at += 5;
            Some(Json::Bool(false))
        }
        b'n' if b[*at..].starts_with(b"null") => {
            *at += 4;
            Some(Json::Null)
        }
        c if c == b'-' || c.is_ascii_digit() => {
            let start = *at;
            while *at < b.len() && matches!(b[*at], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') {
                *at += 1;
            }
            Some(Json::Num(String::from_utf8_lossy(&b[start..*at]).into_owned()))
        }
        _ => None,
    }
}

fn string(b: &[u8], at: &mut usize) -> Option<Json> {
    (b.get(*at) == Some(&b'"')).then_some(())?;
    *at += 1;
    let mut out: Vec<u8> = Vec::new();
    loop {
        let c = *b.get(*at)?;
        *at += 1;
        match c {
            b'"' => return Some(Json::Str(String::from_utf8_lossy(&out).into_owned())),
            b'\\' => {
                let e = *b.get(*at)?;
                *at += 1;
                match e {
                    b'n' => out.push(b'\n'),
                    b't' => out.push(b'\t'),
                    b'r' => out.push(b'\r'),
                    b'b' => out.push(8),
                    b'f' => out.push(12),
                    b'u' => {
                        let hex = core::str::from_utf8(b.get(*at..*at + 4)?).ok()?;
                        *at += 4;
                        let ch = char::from_u32(u32::from_str_radix(hex, 16).ok()?).unwrap_or('?');
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    other => out.push(other),
                }
            }
            c => out.push(c),
        }
    }
}
