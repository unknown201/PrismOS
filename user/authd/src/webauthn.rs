//! Passkeys (WebAuthn, user access U4): the checks authd makes itself, so that webd, which
//! only carries the browser's messages, cannot log anyone in on its own. ES256 (ECDSA P-256
//! with SHA-256) only: every passkey provider offers it.
//!
//! A registration (`navigator.credentials.create`) is checked for the challenge authd
//! issued to that session, the origin and site (`rpId`), user presence, and a P-256 public
//! key; attestation is not asked for (`none`), so the authenticator's make is not checked.
//! A login (`navigator.credentials.get`) is checked for a login challenge, the origin and
//! site, user presence and the signature over `authenticatorData || SHA-256(clientDataJSON)`.

use alloc::string::String;
use alloc::vec::Vec;

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::{EncodedPoint, FieldBytes};
use sha2::{Digest, Sha256};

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

/// A string field of a flat JSON object (clientDataJSON), with `\"` and `\\` unescaped.
fn json_str(json: &str, key: &str) -> Option<String> {
    let pat = alloc::format!("\"{key}\"");
    let at = json.find(&pat)? + pat.len();
    let rest = json[at..].trim_start().strip_prefix(':')?.trim_start().strip_prefix('"')?;
    let mut out = String::new();
    let mut esc = false;
    for c in rest.chars() {
        match (esc, c) {
            (true, c) => {
                out.push(c);
                esc = false;
            }
            (false, '\\') => esc = true,
            (false, '"') => return Some(out),
            (false, c) => out.push(c),
        }
    }
    None
}

/// What the browser says it signed: `type`, the challenge and the page's origin.
pub struct Client {
    pub kind: String,
    pub challenge: Vec<u8>,
    pub origin: String,
}

pub fn client(cdj: &[u8]) -> Result<Client, String> {
    let json = core::str::from_utf8(cdj).map_err(|_| String::from("client data is not text"))?;
    let kind = json_str(json, "type").ok_or("client data has no type")?;
    let challenge = json_str(json, "challenge").and_then(|c| unb64url(&c)).ok_or("client data has no challenge")?;
    let origin = json_str(json, "origin").ok_or("client data has no origin")?;
    if json.contains("\"crossOrigin\":true") {
        return Err(String::from("a cross-origin request"));
    }
    Ok(Client { kind, challenge, origin })
}

fn check_client(c: &Client, kind: &str, origin: &str) -> Result<(), String> {
    if c.kind != kind {
        return Err(alloc::format!("client data is a {}, not a {kind}", c.kind));
    }
    if c.origin != origin {
        return Err(alloc::format!("signed for {}, not {origin}", c.origin));
    }
    Ok(())
}

/// authenticatorData's head: the site hash, the flags (UP must be set) and the counter.
fn header(ad: &[u8], rp_id: &str) -> Result<(u8, u32), String> {
    if ad.len() < 37 {
        return Err(String::from("authenticator data too short"));
    }
    if ad[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        return Err(alloc::format!("a passkey for another site than {rp_id}"));
    }
    let flags = ad[32];
    if flags & 0x01 == 0 {
        return Err(String::from("nobody was present at the authenticator"));
    }
    Ok((flags, u32::from_be_bytes([ad[33], ad[34], ad[35], ad[36]])))
}

// --- a small CBOR reader (attestation objects and COSE keys: definite lengths only) ---------

#[derive(Debug)]
enum Cbor<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    /// Read past (attestation statements); nothing here needs its items.
    Array,
    Map(Vec<(Cbor<'a>, Cbor<'a>)>),
    Simple,
}

fn cbor(b: &[u8], depth: u32) -> Result<(Cbor<'_>, usize), String> {
    let bad = || String::from("malformed CBOR");
    if depth > 8 {
        return Err(bad());
    }
    let first = *b.first().ok_or_else(bad)?;
    let (major, info) = (first >> 5, first & 31);
    let (arg, mut at) = match info {
        0..=23 => (info as u64, 1),
        24 => (*b.get(1).ok_or_else(bad)? as u64, 2),
        25 => (u16::from_be_bytes(b.get(1..3).ok_or_else(bad)?.try_into().unwrap()) as u64, 3),
        26 => (u32::from_be_bytes(b.get(1..5).ok_or_else(bad)?.try_into().unwrap()) as u64, 5),
        27 => (u64::from_be_bytes(b.get(1..9).ok_or_else(bad)?.try_into().unwrap()), 9),
        _ => return Err(bad()),
    };
    let take = |at: usize, n: u64| -> Result<&[u8], String> {
        let end = at.checked_add(n as usize).ok_or_else(bad)?;
        b.get(at..end).ok_or_else(bad)
    };
    let v = match major {
        0 => Cbor::Int(arg as i64),
        1 => Cbor::Int(-1 - arg as i64),
        2 => {
            let s = take(at, arg)?;
            at += s.len();
            Cbor::Bytes(s)
        }
        3 => {
            let s = take(at, arg)?;
            at += s.len();
            Cbor::Text(core::str::from_utf8(s).map_err(|_| bad())?)
        }
        4 => {
            for _ in 0..arg.min(64) {
                let (_, n) = cbor(&b[at..], depth + 1)?;
                at += n;
            }
            Cbor::Array
        }
        5 => {
            let mut items = Vec::new();
            for _ in 0..arg.min(64) {
                let (k, n) = cbor(&b[at..], depth + 1)?;
                at += n;
                let (v, n) = cbor(&b[at..], depth + 1)?;
                at += n;
                items.push((k, v));
            }
            Cbor::Map(items)
        }
        6 => {
            let (v, n) = cbor(&b[at..], depth + 1)?;
            at += n;
            return Ok((v, at));
        }
        _ => Cbor::Simple,
    };
    Ok((v, at))
}

fn map_get<'a, 'b>(m: &'b [(Cbor<'a>, Cbor<'a>)], key: &Cbor<'_>) -> Option<&'b Cbor<'a>> {
    m.iter().find_map(|(k, v)| match (k, key) {
        (Cbor::Int(a), Cbor::Int(b)) if a == b => Some(v),
        (Cbor::Text(a), Cbor::Text(b)) if a == b => Some(v),
        _ => None,
    })
}

/// A new passkey: its id, its public key (x then y), the counter, whether the person was
/// verified (PIN, fingerprint, face).
pub struct Credential {
    pub id: Vec<u8>,
    pub key: [u8; 64],
    pub count: u32,
    pub verified: bool,
}

/// Checks a registration; `challenge` is the one issued to the session.
pub fn register(challenge: &[u8], rp_id: &str, origin: &str, cdj: &[u8], attestation: &[u8]) -> Result<Credential, String> {
    let c = client(cdj)?;
    check_client(&c, "webauthn.create", origin)?;
    if c.challenge != challenge {
        return Err(String::from("not the challenge this session was given"));
    }
    let (top, _) = cbor(attestation, 0)?;
    let Cbor::Map(top) = top else { return Err(String::from("the attestation is not a map")) };
    let Some(Cbor::Bytes(ad)) = map_get(&top, &Cbor::Text("authData")) else { return Err(String::from("no authenticator data")) };
    let (flags, count) = header(ad, rp_id)?;
    if flags & 0x40 == 0 {
        return Err(String::from("no credential in the response"));
    }
    // aaguid (16), credential id length (2), the id, then the COSE key.
    let rest = &ad[37..];
    if rest.len() < 18 {
        return Err(String::from("credential data too short"));
    }
    let len = u16::from_be_bytes([rest[16], rest[17]]) as usize;
    let id = rest.get(18..18 + len).ok_or("credential id cut short")?.to_vec();
    if id.is_empty() || id.len() > 255 {
        return Err(String::from("credential id length"));
    }
    let (cose, _) = cbor(&rest[18 + len..], 0)?;
    let Cbor::Map(cose) = cose else { return Err(String::from("the public key is not a COSE key")) };
    let int = |k: i64| match map_get(&cose, &Cbor::Int(k)) {
        Some(Cbor::Int(v)) => Some(*v),
        _ => None,
    };
    if int(1) != Some(2) || int(3) != Some(-7) || int(-1) != Some(1) {
        return Err(String::from("only ES256 (P-256) passkeys are taken"));
    }
    let (Some(Cbor::Bytes(x)), Some(Cbor::Bytes(y))) = (map_get(&cose, &Cbor::Int(-2)), map_get(&cose, &Cbor::Int(-3))) else {
        return Err(String::from("the public key has no coordinates"));
    };
    if x.len() != 32 || y.len() != 32 {
        return Err(String::from("the public key's coordinates are not 32 bytes"));
    }
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(x);
    key[32..].copy_from_slice(y);
    verifying_key(&key)?;
    Ok(Credential { id, key, count, verified: flags & 0x04 != 0 })
}

fn verifying_key(key: &[u8; 64]) -> Result<VerifyingKey, String> {
    let point = EncodedPoint::from_affine_coordinates(FieldBytes::from_slice(&key[..32]), FieldBytes::from_slice(&key[32..]), false);
    VerifyingKey::from_encoded_point(&point).map_err(|_| String::from("the public key is not a P-256 point"))
}

/// Checks a login against a stored key. Returns (counter, verified).
pub fn login(challenge: &[u8], rp_id: &str, origin: &str, cdj: &[u8], ad: &[u8], sig: &[u8], key: &[u8; 64]) -> Result<(u32, bool), String> {
    let c = client(cdj)?;
    check_client(&c, "webauthn.get", origin)?;
    if c.challenge != challenge {
        return Err(String::from("not the challenge that was issued"));
    }
    let (flags, count) = header(ad, rp_id)?;
    let sig = Signature::from_der(sig).map_err(|_| String::from("the signature is not DER"))?;
    let mut msg = ad.to_vec();
    msg.extend_from_slice(&Sha256::digest(cdj));
    verifying_key(key)?.verify(&msg, &sig).map_err(|_| String::from("the signature does not match the passkey"))?;
    Ok((count, flags & 0x04 != 0))
}
