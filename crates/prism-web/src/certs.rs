//! The cluster's name and the certificate the interface serves (setup proposal S2).
//!
//! Both are machine records in the store, found by tag (originals first, a replica when the
//! original's node is gone): `cluster-config` (`name = ...`), `web-cert` (the chain, PEM)
//! and `web-key` (its key, PEM: PKCS#8, SEC1 or PKCS#1, as certbot and the local CA write
//! them). The net thread looks every ten seconds and serves a new certificate as soon as
//! one is stored; the build's certificate (ramdisk `etc/web.*`) is the fallback until then.
//!
//! An uploaded certificate is checked before it is stored: the key must match the leaf
//! (rustls refuses a mismatch when it builds the configuration), the leaf must name the
//! cluster (exactly, or by a wildcard one label deep), and its expiry is reported.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use prism_store::Cluster;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};

use crate::http::unb64url;


fn machine() -> Cluster {
    Cluster::new(crate::context::store(), crate::context::fabric())
}

/// A machine record by tag: the original, else a copy standing in for it.
pub fn record(tag: &str) -> Option<u64> {
    let m = machine();
    let mut ids = m.find(&alloc::format!("{tag} -backup-copy")).unwrap_or_default();
    ids.extend(m.find(&alloc::format!("{tag} backup-copy")).unwrap_or_default());
    let gate = if matches!(tag, "web-cert" | "web-key" | "acme-config") { gate_owner() } else { None };
    ids.into_iter().find(|&id| m.stat(id).is_ok_and(|s| s.owner < prism_abi::auth::P_FIRST || Some(s.owner) == gate))
}

/// Only the actual gate's capability/registered service id is a certificate authority.
fn gate_owner() -> Option<u32> {
    use prism_abi::{auth, slots};
    use prism_rt::ipc;
    let me = prism_rt::auth::whoami(slots::AUTH, 0)?;
    if me.1 == "gate" { return Some(me.0); }
    let r = ipc::Message::new(auth::SERVICE).bytes(b"gate").call(slots::AUTH).ok()?;
    (r.label() == 0).then(|| auth::principal_of(r.word(0)))
}

pub fn read_record(tag: &str) -> Option<String> {
    let id = record(tag)?;
    machine().read_all(id).ok().map(|d| String::from_utf8_lossy(&d).into_owned())
}

/// Rewrites a record, or makes it here (tagged `tag backup`).
pub fn write_record(tag: &str, data: &[u8]) -> Result<(), String> {
    let m = machine();
    if let Some(id) = record(tag) {
        let (h, _) = m.open(id, prism_abi::store::OPEN_WRITE | prism_abi::store::OPEN_TRUNC).map_err(|e| e.msg)?;
        let w = m.write(h, 0, data);
        let c = m.close(h);
        return w.and(c).map(|_| ()).map_err(|e| e.msg);
    }
    m.local.put(&[tag, "backup"], None, false, data).map(|_| ()).map_err(|e| e.msg)
}

/// The cluster's name, when it has one.
pub fn cluster_name() -> Option<String> {
    let text = read_record("cluster-config")?;
    text.lines().find_map(|l| l.split_once('=').filter(|(k, _)| k.trim() == "name").map(|(_, v)| String::from(v.trim()))).filter(|n| !n.is_empty())
}

/// Every PEM block: (label, DER).
pub fn pem_blocks(text: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("-----BEGIN ") {
        let after = &rest[at + 11..];
        let Some(end_label) = after.find("-----") else { break };
        let label = String::from(&after[..end_label]);
        let body_start = &after[end_label + 5..];
        let Some(end) = body_start.find("-----END") else { break };
        let body: String = body_start[..end].chars().filter(|c| !c.is_whitespace()).collect();
        if let Some(der) = unb64url(&body) {
            out.push((label, der));
        }
        rest = &body_start[end + 8..];
    }
    out
}

/// A certificate chain and its key, from PEM text.
pub fn material(cert_text: &str, key_text: &str) -> Result<(Vec<Vec<u8>>, PrivateKeyDer<'static>), String> {
    let chain: Vec<Vec<u8>> = pem_blocks(cert_text).into_iter().filter(|(l, _)| l == "CERTIFICATE").map(|(_, d)| d).collect();
    if chain.is_empty() {
        return Err(String::from("no certificate in the chain file (certbot's fullchain.pem)"));
    }
    let key = pem_blocks(key_text)
        .into_iter()
        .find_map(|(l, d)| match l.as_str() {
            "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(d))),
            "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(d))),
            "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(d))),
            _ => None,
        })
        .ok_or("no private key in the key file (certbot's privkey.pem)")?;
    Ok((chain, key))
}

/// The configuration for what is stored, and a fingerprint of it (to see a change).
pub fn current() -> Option<(Arc<rustls::ServerConfig>, [u8; 32])> {
    let cert = read_record("web-cert")?;
    let key = read_record("web-key")?;
    let print = *blake3::hash(alloc::format!("{cert}{key}").as_bytes()).as_bytes();
    let (chain, key) = material(&cert, &key).ok()?;
    let cfg = crate::tls::config(chain, key).ok()?;
    Some((cfg, print))
}

// --- reading a certificate (only what the checks need) -----------------------------------------

/// (tag, content, rest) of one DER element.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let (len, at) = match *b.get(1)? {
        n if n < 0x80 => (n as usize, 2usize),
        0x81 => (*b.get(2)? as usize, 3),
        0x82 => (((*b.get(2)? as usize) << 8) | *b.get(3)? as usize, 4),
        0x83 => (((*b.get(2)? as usize) << 16) | ((*b.get(3)? as usize) << 8) | *b.get(4)? as usize, 5),
        _ => return None,
    };
    let end = at.checked_add(len)?;
    Some((tag, b.get(at..end)?, &b[end..]))
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// UTCTime or GeneralizedTime to Unix seconds.
fn when(tag: u8, t: &[u8]) -> Option<u64> {
    let s = core::str::from_utf8(t).ok()?;
    let (y, rest) = if tag == 0x17 {
        let yy: i64 = s.get(..2)?.parse().ok()?;
        (if yy < 50 { 2000 + yy } else { 1900 + yy }, s.get(2..)?)
    } else {
        (s.get(..4)?.parse().ok()?, s.get(4..)?)
    };
    let n = |i: usize| -> Option<i64> { rest.get(i..i + 2)?.parse().ok() };
    let days = days_from_civil(y, n(0)?, n(2)?);
    Some((days * 86400 + n(4)? * 3600 + n(6)? * 60 + n(8)?).max(0) as u64)
}

/// The names a certificate is for (its SAN DNS names) and when it expires (Unix seconds).
pub fn cert_info(der: &[u8]) -> Option<(Vec<String>, u64)> {
    let (_, cert, _) = tlv(der)?;
    let (_, tbs, _) = tlv(cert)?;
    let mut rest = tbs;
    // [0] version, then serial, signature algorithm, issuer.
    let (tag, _, r) = tlv(rest)?;
    rest = if tag == 0xa0 { tlv(r)?.2 } else { r };
    rest = tlv(rest)?.2;
    rest = tlv(rest)?.2;
    let (_, validity, r) = tlv(rest)?;
    let (_, _, after_nb) = tlv(validity)?;
    let (na_tag, na, _) = tlv(after_nb)?;
    let not_after = when(na_tag, na)?;
    // subject, SPKI, then the optional fields up to [3] extensions.
    rest = tlv(r)?.2;
    rest = tlv(rest)?.2;
    let mut names = Vec::new();
    while let Some((tag, content, r)) = tlv(rest) {
        rest = r;
        if tag != 0xa3 {
            continue;
        }
        let (_, mut exts, _) = tlv(content)?;
        while let Some((_, ext, r)) = tlv(exts) {
            exts = r;
            let (_, id, mut v) = tlv(ext)?;
            if id != [0x55, 0x1d, 0x11] {
                continue;
            }
            if let Some((0x01, _, r)) = tlv(v) {
                v = r;
            }
            let (_, octets, _) = tlv(v)?;
            let (_, mut general, _) = tlv(octets)?;
            while let Some((t, n, r)) = tlv(general) {
                general = r;
                if t == 0x82 {
                    names.push(String::from_utf8_lossy(n).to_ascii_lowercase());
                }
            }
        }
    }
    Some((names, not_after))
}

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

fn strip0(b: &[u8]) -> Vec<u8> {
    let i = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    b[i..].to_vec()
}

/// The RSA public key (n, e) inside a PKCS#1 or PKCS#8 private key, when it is RSA.
fn rsa_of_key(der: &[u8], pkcs8: bool) -> Option<(Vec<u8>, Vec<u8>)> {
    let (_, seq, _) = tlv(der)?;
    let inner = if pkcs8 {
        let (_, _, r) = tlv(seq)?;
        let (_, alg, r) = tlv(r)?;
        if tlv(alg)?.1 != OID_RSA {
            return None;
        }
        tlv(tlv(r)?.1)?.1
    } else {
        seq
    };
    let (_, _, r) = tlv(inner)?;
    let (_, n, r) = tlv(r)?;
    let (_, e, _) = tlv(r)?;
    Some((strip0(n), strip0(e)))
}

/// The RSA public key (n, e) of a certificate, when it is RSA.
fn rsa_of_cert(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (_, cert, _) = tlv(der)?;
    let (_, tbs, _) = tlv(cert)?;
    let (tag, _, r) = tlv(tbs)?;
    let mut rest = if tag == 0xa0 { tlv(r)?.2 } else { r };
    // (the serial is behind us) signature algorithm, issuer, validity, subject
    for _ in 0..4 {
        rest = tlv(rest)?.2;
    }
    let (_, spki, _) = tlv(rest)?;
    let (_, alg, r) = tlv(spki)?;
    if tlv(alg)?.1 != OID_RSA {
        return None;
    }
    let (_, bits, _) = tlv(r)?;
    let (_, key, _) = tlv(bits.get(1..)?)?;
    let (_, n, r) = tlv(key)?;
    let (_, e, _) = tlv(r)?;
    Some((strip0(n), strip0(e)))
}

/// Whether the key belongs to the leaf. rustls compares ECDSA keys itself when it builds the
/// configuration; this provider's RSA keys do not tell their public half, so those (and a
/// key of another kind than the certificate's) are compared here.
pub fn key_matches(leaf: &[u8], key: &PrivateKeyDer<'_>) -> Result<(), String> {
    let mine = match key {
        PrivateKeyDer::Pkcs1(k) => rsa_of_key(k.secret_pkcs1_der(), false),
        PrivateKeyDer::Pkcs8(k) => rsa_of_key(k.secret_pkcs8_der(), true),
        _ => None,
    };
    match (mine, rsa_of_cert(leaf)) {
        (Some(a), Some(b)) if a == b => Ok(()),
        (None, None) => Ok(()),
        (Some(_), Some(_)) => Err(String::from("the key does not belong to the certificate")),
        _ => Err(String::from("the key and the certificate are of different kinds (RSA and ECDSA)")),
    }
}

/// Whether a certificate's names cover `name` (a wildcard covers one label).
pub fn covers(names: &[String], name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    names.iter().any(|n| *n == name || n.strip_prefix("*.").is_some_and(|base| name.split_once('.').is_some_and(|(first, rest)| !first.is_empty() && rest == base)))
}
