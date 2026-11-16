//! The cluster's name and certificate (setup proposal, step S2).
//!
//! The name is the one site browsers know the cluster by (the WebAuthn rpId): passkeys work
//! only under it. The certificate the web interface serves under that name is either the
//! owner's (imported through the setup page: a certbot chain and key, checked by webd) or
//! made here by a **local CA**: a P-256 key and a self-signed CA certificate made once,
//! which then signs the interface's certificate. Each device trusts that CA once
//! (`/ca.crt`).
//!
//! Records, all store nodes the machine owns, replicated (`backup`):
//! - `cluster-config`: `name = ...`, `mode = own|local`;
//! - `cluster-ca` (also `public`: anyone may download it): the CA certificate, PEM;
//! - `cluster-ca-key`: its key (SEC1 PEM), invisible to people, encrypted with the pool;
//! - `web-cert`, `web-key`: what webd serves (the chain and its key, PEM).
//!
//! The certificates are built here with a few lines of DER (the X.509 builder crates need
//! std): version 3, a random serial, ECDSA with SHA-256, a CN, validity, the SPKI, and the
//! extensions browsers check (basic constraints, key usage, extended key usage, SAN).

use alloc::string::String;
use alloc::vec::Vec;

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};

// --- DER --------------------------------------------------------------------------------------

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![tag];
    match body.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend_from_slice(&[0x81, n as u8]),
        n => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, &parts.concat())
}

fn oid(content: &[u8]) -> Vec<u8> {
    tlv(0x06, content)
}

/// A non-negative INTEGER from big-endian bytes.
fn int(b: &[u8]) -> Vec<u8> {
    let mut b = b;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    let mut v = Vec::new();
    if b[0] & 0x80 != 0 {
        v.push(0);
    }
    v.extend_from_slice(b);
    tlv(0x02, &v)
}

fn bits(b: &[u8]) -> Vec<u8> {
    let mut v = alloc::vec![0u8];
    v.extend_from_slice(b);
    tlv(0x03, &v)
}

const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_SKI: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_AKI: &[u8] = &[0x55, 0x1d, 0x23];

/// A key identifier: the first 20 bytes of SHA-256 over the public key.
fn key_id(key: &SigningKey) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(key.verifying_key().to_encoded_point(false).as_bytes())[..20].to_vec()
}

fn name(cn: &str) -> Vec<u8> {
    seq(&[&set(&[&seq(&[&oid(OID_CN), &tlv(0x0c, cn.as_bytes())])])])
}

/// Days since 1970-01-01 to (year, month, day).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + (m <= 2) as i64, m, d)
}

/// UTCTime before 2050, GeneralizedTime after (RFC 5280).
fn time(ms: u64) -> Vec<u8> {
    let s = ms / 1000;
    let (y, mo, d) = civil((s / 86400) as i64);
    let (h, mi, se) = ((s % 86400) / 3600, (s % 3600) / 60, s % 60);
    if y < 2050 {
        tlv(0x17, alloc::format!("{:02}{mo:02}{d:02}{h:02}{mi:02}{se:02}Z", y % 100).as_bytes())
    } else {
        tlv(0x18, alloc::format!("{y:04}{mo:02}{d:02}{h:02}{mi:02}{se:02}Z").as_bytes())
    }
}

fn spki(key: &SigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_encoded_point(false);
    seq(&[&seq(&[&oid(OID_EC_PUBLIC_KEY), &oid(OID_P256)]), &bits(point.as_bytes())])
}

fn ext(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    if critical { seq(&[&oid(id), &tlv(0x01, &[0xff]), &tlv(0x04, value)]) } else { seq(&[&oid(id), &tlv(0x04, value)]) }
}

const DAY_MS: u64 = 86_400_000;

/// A certificate for `subject`, signed by `issuer_key` in the name `issuer`.
/// `issuer`: (its Name, DER, as the issuer's own certificate has it, and its key);
/// `validity`: (now, days).
fn certificate(serial: &[u8; 16], issuer: (&[u8], &SigningKey), subject: &str, key: &SigningKey, validity: (u64, u64), extensions: &[Vec<u8>]) -> Vec<u8> {
    let ((issuer, issuer_key), (now, days)) = (issuer, validity);
    let mut serial = *serial;
    serial[0] &= 0x7f;
    let alg = seq(&[&oid(OID_ECDSA_SHA256)]);
    let exts: Vec<&[u8]> = extensions.iter().map(|e| e.as_slice()).collect();
    let tbs = seq(&[
        &tlv(0xa0, &int(&[2])),
        &int(&serial),
        &alg,
        issuer,
        &seq(&[&time(now.saturating_sub(DAY_MS)), &time(now + days * DAY_MS)]),
        &name(subject),
        &spki(key),
        &tlv(0xa3, &seq(&exts)),
    ]);
    let sig: Signature = issuer_key.sign(&tbs);
    seq(&[&tbs, &alg, &bits(sig.to_der().as_bytes())])
}

/// A CA certificate (ten years) for the cluster `cluster`.
pub fn ca_certificate(serial: &[u8; 16], key: &SigningKey, cluster: &str, now: u64) -> Vec<u8> {
    let cn = alloc::format!("PrismOS cluster CA ({cluster})");
    let exts = [
        ext(OID_BASIC_CONSTRAINTS, true, &seq(&[&tlv(0x01, &[0xff])])),
        // keyCertSign, cRLSign, digitalSignature.
        ext(OID_KEY_USAGE, true, &tlv(0x03, &[0x01, 0x86])),
        ext(OID_SKI, false, &tlv(0x04, &key_id(key))),
    ];
    certificate(serial, (&name(&cn), key), &cn, key, (now, 3650), &exts)
}

/// The names the interface's certificate carries for the cluster `cluster`: the name, the
/// names under it, and the admin and sign-in hosts by name (Chrome and Edge do not accept a
/// wildcard directly under a TLD they do not know, such as `*.yavos`; the gate still wants
/// the wildcard, `certs::covers(names, "*.<name>")`).
pub fn server_names(cluster: &str) -> Vec<String> {
    let mut out = alloc::vec![String::from(cluster), alloc::format!("*.{cluster}")];
    for n in [prism_web::login::admin(cluster), prism_web::login::signin(cluster)] {
        if !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

/// The interface's certificate for `cluster` (and the names under it), signed by the CA
/// (`ca_cert`: its certificate, DER). The issuer is the CA certificate's own subject, so
/// a CA made under an earlier name keeps signing after a rename. None when `ca_cert` is
/// not a certificate.
pub fn server_certificate(serial: &[u8; 16], ca_key: &SigningKey, ca_cert: &[u8], cluster: &str, key: &SigningKey, now: u64) -> Option<Vec<u8>> {
    let issuer = subject_of(ca_cert)?;
    let names: Vec<Vec<u8>> = server_names(cluster).iter().map(|n| tlv(0x82, n.as_bytes())).collect();
    let san = tlv(0x30, &names.concat());
    let exts = [
        ext(OID_BASIC_CONSTRAINTS, false, &seq(&[])),
        // digitalSignature.
        ext(OID_KEY_USAGE, true, &tlv(0x03, &[0x07, 0x80])),
        ext(OID_EXT_KEY_USAGE, false, &seq(&[&oid(OID_SERVER_AUTH)])),
        ext(OID_SAN, false, &san),
        ext(OID_SKI, false, &tlv(0x04, &key_id(key))),
        ext(OID_AKI, false, &seq(&[&tlv(0x80, &key_id(ca_key))])),
    ];
    Some(certificate(serial, (issuer, ca_key), cluster, key, (now, 397), &exts))
}

/// One DER item: (tag, content, the rest after it).
fn item(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&l, mut b) = b.split_first()?;
    let len = match l {
        n if n < 0x80 => n as usize,
        0x81 => { let (&n, r) = b.split_first()?; b = r; n as usize }
        0x82 => { let n = (*b.first()? as usize) << 8 | *b.get(1)? as usize; b = &b[2..]; n }
        _ => return None,
    };
    (b.len() >= len).then(|| (tag, &b[..len], &b[len..]))
}

/// A certificate's subject Name, DER (tag and length included).
fn subject_of(cert: &[u8]) -> Option<&[u8]> {
    let (_, cert, _) = item(cert)?;
    let (_, tbs, _) = item(cert)?;
    // [0] version, serial, signature algorithm, issuer, validity, then the subject.
    let mut rest = tbs;
    for _ in 0..5 {
        rest = item(rest)?.2;
    }
    let (_, _, after) = item(rest)?;
    Some(&rest[..rest.len() - after.len()])
}

/// An existing local CA from its records (the key's SEC1 PEM, the certificate's PEM): the
/// key and the certificate's DER, when both parse and the certificate is the key's.
pub fn existing_ca(key_pem: &str, cert_pem: &str) -> Result<(SigningKey, Vec<u8>), &'static str> {
    let key = unpem(key_pem, "EC PRIVATE KEY").and_then(|d| from_sec1(&d)).ok_or("the cluster CA's key record does not parse")?;
    let der = unpem(cert_pem, "CERTIFICATE").filter(|d| subject_of(d).is_some()).ok_or("the cluster CA's certificate record does not parse")?;
    let pk = spki(&key);
    if !der.windows(pk.len()).any(|w| w == pk.as_slice()) {
        return Err("the cluster CA's certificate is not its key's");
    }
    Ok((key, der))
}

/// A key's SEC1 DER (`EC PRIVATE KEY`).
pub fn sec1(key: &SigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_encoded_point(false);
    seq(&[&int(&[1]), &tlv(0x04, &key.to_bytes()), &tlv(0xa0, &oid(OID_P256)), &tlv(0xa1, &bits(point.as_bytes()))])
}

/// A SEC1 key back (the CA's, to sign a new interface certificate).
pub fn from_sec1(der: &[u8]) -> Option<SigningKey> {
    // SEQUENCE { INTEGER 1, OCTET STRING (32) d, ... }: the scalar follows `02 01 01 04 20`.
    let at = der.windows(5).position(|w| w == [0x02, 0x01, 0x01, 0x04, 0x20])? + 5;
    SigningKey::from_bytes(p256::FieldBytes::from_slice(der.get(at..at + 32)?)).ok()
}

/// A P-256 key from 32 random bytes (another draw in the rare case they are not a scalar).
pub fn key_from(mut random: impl FnMut() -> [u8; 32]) -> SigningKey {
    loop {
        if let Ok(k) = SigningKey::from_bytes(p256::FieldBytes::from_slice(&random())) {
            return k;
        }
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn pem(label: &str, der: &[u8]) -> String {
    let mut b = String::new();
    for c in der.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            b.push(if i <= c.len() { B64[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    let mut out = alloc::format!("-----BEGIN {label}-----\n");
    for line in b.as_bytes().chunks(64) {
        out.push_str(core::str::from_utf8(line).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&alloc::format!("-----END {label}-----\n"));
    out
}

/// The DER inside the first PEM block with `label`.
pub fn unpem(text: &str, label: &str) -> Option<Vec<u8>> {
    let begin = alloc::format!("-----BEGIN {label}-----");
    let at = text.find(&begin)? + begin.len();
    let end = text[at..].find("-----END")? + at;
    let body: String = text[at..end].chars().filter(|c| !c.is_whitespace()).collect();
    crate::webauthn::unb64url(&body)
}

/// Whether a name can be the cluster's (a DNS name: letters, digits, `-`, dots; no address).
pub fn valid_name(n: &str) -> bool {
    n.len() <= 200
        && n.contains(|c: char| c.is_ascii_alphabetic())
        && !n.starts_with('.')
        && !n.ends_with('.')
        && n.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

// Host tests: authd is a `test = false` binary for x86_64-unknown-none, so these run from a
// host crate that includes this file (`#[path]`) with a `webauthn::unb64url` beside it.
#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;

    fn key(b: u8) -> SigningKey {
        key_from(|| [b; 32])
    }

    /// (tbs, signature) of a certificate.
    fn signed(cert: &[u8]) -> (&[u8], Signature) {
        let (_, body, _) = item(cert).unwrap();
        let (_, _, after_tbs) = item(body).unwrap();
        let tbs = &body[..body.len() - after_tbs.len()];
        let (_, _, sig) = item(after_tbs).unwrap();
        let (_, bits, _) = item(sig).unwrap();
        (tbs, Signature::from_der(&bits[1..]).unwrap())
    }

    #[test]
    fn a_rename_keeps_the_ca_and_names_admin_and_auth() {
        let ca_key = key(7);
        let ca_der = ca_certificate(&[1; 16], &ca_key, "yavos", 1_763_000_000_000);
        let (key_pem, ca_pem) = (pem("EC PRIVATE KEY", &sec1(&ca_key)), pem("CERTIFICATE", &ca_der));

        // `cluster name yavos.lan`: the stored CA comes back as it is.
        let (k, der) = existing_ca(&key_pem, &ca_pem).unwrap();
        assert_eq!(der, ca_der);
        assert_eq!(pem("CERTIFICATE", &der), ca_pem);
        assert_eq!(k.to_bytes(), ca_key.to_bytes());

        let leaf = server_certificate(&[2; 16], &k, &der, "yavos.lan", &key(9), 1_763_000_000_000).unwrap();
        // Issued in the CA's own name (still "yavos"), and signed by its key.
        let (_, body, _) = item(&leaf).unwrap();
        let (_, tbs, _) = item(body).unwrap();
        let mut rest = tbs;
        for _ in 0..3 {
            rest = item(rest).unwrap().2;
        }
        let (_, _, after) = item(rest).unwrap();
        assert_eq!(&rest[..rest.len() - after.len()], subject_of(&ca_der).unwrap());
        let (tbs, sig) = signed(&leaf);
        assert!(ca_key.verifying_key().verify(tbs, &sig).is_ok());

        let (names, _) = prism_web::x509::cert_info(&leaf).unwrap();
        for n in ["yavos.lan", "*.yavos.lan", "admin.yavos.lan", "auth.yavos.lan"] {
            assert!(names.iter().any(|x| x == n), "{n} missing from {names:?}");
        }
        // What the gate, webd and the setup page check.
        assert!(prism_web::x509::covers(&names, "yavos.lan"));
        assert!(prism_web::x509::covers(&names, "*.yavos.lan"));
    }

    #[test]
    fn local_names_use_their_mdns_forms() {
        assert_eq!(server_names("prism.local"), ["prism.local", "*.prism.local", "prism-admin.local"]);
    }

    #[test]
    fn a_ca_that_is_not_its_key_is_refused() {
        let ca_der = ca_certificate(&[1; 16], &key(7), "yavos", 1_763_000_000_000);
        let r = existing_ca(&pem("EC PRIVATE KEY", &sec1(&key(8))), &pem("CERTIFICATE", &ca_der));
        assert!(r.is_err());
        assert!(existing_ca("", &pem("CERTIFICATE", &ca_der)).is_err());
    }
}
