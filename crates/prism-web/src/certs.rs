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
use crate::x509::tlv;
pub use crate::x509::{cert_info, covers};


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

