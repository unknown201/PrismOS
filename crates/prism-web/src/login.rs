//! Fixed first-party origins and the S256 authorization-code binding.
use alloc::string::String;
use sha2::{Digest, Sha256};

/// A cluster name as typed, checked and lowercased: a DNS name of two or more labels
/// (`yavos.lan`, `prism.local`). One word such as `yavos` is refused: the certificate holds
/// `*.<name>`, and browsers refuse a wildcard directly under a one-word name. Err: why, for
/// a person to read.
pub fn check_name(typed: &str) -> Result<String, &'static str> {
    let n = typed.trim().trim_end_matches('.').to_ascii_lowercase();
    if n.is_empty() {
        return Err("type a name such as yavos.lan");
    }
    if n.len() > 253 {
        return Err("a name is at most 253 characters");
    }
    if n.contains(':') || n.parse::<core::net::Ipv4Addr>().is_ok() {
        return Err("a name, not an address: such as yavos.lan");
    }
    let labels: alloc::vec::Vec<&str> = n.split('.').collect();
    if labels.len() < 2 {
        return Err("two or more labels, such as yavos.lan (browsers refuse a wildcard certificate under a one-word name)");
    }
    for l in &labels {
        if l.is_empty() {
            return Err("an empty label (two dots in a row, or a leading dot)");
        }
        if l.len() > 63 {
            return Err("a label is at most 63 characters");
        }
        if !l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err("only letters, digits, - and dots");
        }
        if l.starts_with('-') || l.ends_with('-') {
            return Err("a label cannot start or end with -");
        }
    }
    if labels.last().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        return Err("the last label cannot be all digits");
    }
    Ok(n)
}

pub fn signin(base: &str) -> String {
    if base.ends_with(".local") { base.into() } else { alloc::format!("auth.{base}") }
}
pub fn admin(base: &str) -> String {
    match base.strip_suffix(".local") {
        Some(n) => alloc::format!("{n}-admin.local"),
        None => alloc::format!("admin.{base}"),
    }
}
pub fn callback(base: &str) -> String {
    alloc::format!("https://{}/.prism/callback", admin(base))
}
pub fn challenge(verifier: &str) -> String {
    crate::http::b64url(&Sha256::digest(verifier.as_bytes()))
}
pub fn token(s: &str) -> bool {
    (43..=128).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
}
pub fn cookie<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    let mut values = header.split(';').filter_map(|p| p.trim().split_once('=')).filter(|(k, _)| *k == name).map(|(_, v)| v);
    let value = values.next()?;
    if values.next().is_some() { None } else { Some(value) }
}
pub fn set_cookie(name: &str, value: &str, seconds: u64) -> String {
    alloc::format!("Set-Cookie: __Host-prism_{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={seconds}\r\n")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn origins_and_pkce() {
        assert_eq!(signin("example.com"), "auth.example.com");
        assert_eq!(admin("prism.local"), "prism-admin.local");
        assert_eq!(signin("prism.local"), "prism.local");
        assert_eq!(challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assert_eq!(cookie("x=1; __Host-prism_admin=a; __Host-prism_admin=b", "__Host-prism_admin"), None);
    }

    #[test]
    fn cluster_names() {
        assert_eq!(check_name(" Yavos.LAN "), Ok("yavos.lan".into()));
        assert_eq!(check_name("prism.local"), Ok("prism.local".into()));
        assert_eq!(check_name("a-b.c-d.example"), Ok("a-b.c-d.example".into()));
        assert_eq!(check_name("yavos.lan."), Ok("yavos.lan".into()));
        for bad in ["", "yavos", "local", "10.0.0.5", "fe80::1", "yavos..lan", ".yavos.lan", "-a.lan", "a-.lan", "a_b.lan", "a b.lan", "yavos.123"] {
            assert!(check_name(bad).is_err(), "{bad} accepted");
        }
        assert!(check_name(&alloc::format!("{}.lan", "a".repeat(63))).is_ok());
        assert!(check_name(&alloc::format!("{}.lan", "a".repeat(64))).is_err());
        let long = alloc::format!("{0}.{0}.{0}.{0}.lan", "a".repeat(62));
        assert!(long.len() > 253 && check_name(&long).is_err());
    }
}
