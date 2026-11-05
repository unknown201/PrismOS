//! Fixed first-party origins and the S256 authorization-code binding.
use alloc::string::String;
use sha2::{Digest, Sha256};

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
}
