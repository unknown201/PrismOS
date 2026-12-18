//! Share passwords on a machine no hypervisor hands them to (single-guest roadmap, Section
//! 6.2). A guest gets `opt/prism/share-credentials` from its host. On the metal the console
//! gives them (`svc host credential <server/share> <user> <password>`), and they are kept
//! in the host record encrypted under the cluster secret: readable by this node once its
//! store is unlocked, and by nothing that only has the disk.
//!
//! They are not kept as a file of the store: the store's system files are readable by
//! everyone and everything else by its admins, and a share's password is neither's.
//!
//! The line is `<salt><ciphertext><tag>` in hex: ChaCha20-Poly1305 with a zero nonce under
//! `BLAKE3-derive_key(CONTEXT, cluster secret || salt)`, the salt new at every write, so no
//! key seals two messages.

use alloc::string::String;
use alloc::vec::Vec;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};

/// The host record's line (one of init's own: not a setting).
pub const LINE: &str = "share-credentials";
const CONTEXT: &str = "PrismOS share credentials v1";
const SALT: usize = 16;
const TAG: usize = 16;

fn key(secret: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut material = secret.to_vec();
    material.extend_from_slice(salt);
    blake3::derive_key(CONTEXT, &material)
}

/// A salt nobody can predict: the CPU's random numbers where it has them, and the time to
/// the microsecond of several calls, through BLAKE3.
fn salt() -> [u8; SALT] {
    let mut h = blake3::Hasher::new();
    for _ in 0..8 {
        h.update(&prism_rt::sys::uptime_us().to_le_bytes());
        if core::arch::x86_64::__cpuid(1).ecx & 1 << 30 != 0 {
            let mut v = 0u64;
            // SAFETY: cpuid says rdrand exists.
            if unsafe { core::arch::x86_64::_rdrand64_step(&mut v) } == 1 {
                h.update(&v.to_le_bytes());
            }
        }
        prism_rt::sys::yield_now();
    }
    h.finalize().as_bytes()[..SALT].try_into().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| alloc::format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len() / 2).map(|i| u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()).collect()
}

/// The credentials kept here (`server/share user password` lines), if there are any and
/// `secret` is the cluster secret they were written under.
pub fn load(secret: &[u8]) -> Option<String> {
    let line = crate::host::internal(LINE)?;
    let Some(mut bytes) = unhex(&line).filter(|b| b.len() >= SALT + TAG) else {
        prism_rt::dprintln!("init: the host record's share credentials are not readable");
        return None;
    };
    let tag = bytes.split_off(bytes.len() - TAG);
    let mut text = bytes.split_off(SALT);
    let cipher = ChaCha20Poly1305::new((&key(secret, &bytes)).into());
    if secret.is_empty() || cipher.decrypt_in_place_detached(Nonce::from_slice(&[0; 12]), b"", &mut text, Tag::from_slice(&tag)).is_err() {
        prism_rt::dprintln!("init: the host record's share credentials were written under another cluster secret: not used (give them again at the console)");
        return None;
    }
    String::from_utf8(text).ok()
}

fn store(secret: &[u8], text: &str) -> Result<(), String> {
    if text.is_empty() {
        return crate::host::set_internal(LINE, None);
    }
    let salt = salt();
    let mut out = text.as_bytes().to_vec();
    let tag = ChaCha20Poly1305::new((&key(secret, &salt)).into())
        .encrypt_in_place_detached(Nonce::from_slice(&[0; 12]), b"", &mut out)
        .map_err(|_| String::from("the credentials could not be encrypted"))?;
    let mut line = hex(&salt);
    line.push_str(&hex(&out));
    line.push_str(&hex(&tag));
    crate::host::set_internal(LINE, Some(&line))
}

/// The console's `svc host credentials` (which shares have one: never a password) and
/// `svc host credential <server/share> [<user> <password>]` (set, or remove).
pub fn request(words: &[&str], rest_after_target: &str, secret: &[u8]) -> Result<String, String> {
    if secret.is_empty() {
        return Err(String::from("this node has no cluster secret to keep passwords under (an unencrypted pool)"));
    }
    let kept = load(secret).unwrap_or_default();
    let mut lines: Vec<&str> = kept.lines().filter(|l| !l.trim().is_empty()).collect();
    match words {
        ["credentials"] => {
            if lines.is_empty() {
                return Ok(String::from("no share credentials are kept on this machine"));
            }
            Ok(lines.iter().map(|l| {
                let mut f = l.splitn(3, ' ');
                alloc::format!("{} as {}\n", f.next().unwrap_or(""), f.next().unwrap_or(""))
            }).collect())
        }
        ["credential", target, ..] => {
            if !target.bytes().all(|b| (0x21..0x7F).contains(&b)) || !rest_after_target.bytes().all(|b| (0x20..0x7F).contains(&b)) {
                return Err(String::from("a credential is printable ASCII on one line"));
            }
            let before = lines.len();
            lines.retain(|l| l.split(' ').next() != Some(*target));
            let login = rest_after_target.trim();
            let new;
            let said = if login.is_empty() {
                if lines.len() == before {
                    return Err(alloc::format!("no credential is kept for {target}"));
                }
                alloc::format!("{target}: its credential is removed; in effect at the next start")
            } else {
                let Some((user, password)) = login.split_once(' ').filter(|(_, p)| !p.trim().is_empty()) else {
                    return Err(String::from("usage: svc host credential <server/share> <user> <password>"));
                };
                new = alloc::format!("{target} {user} {}", password.trim());
                lines.push(&new);
                alloc::format!("{target}: kept for {user}, encrypted under the cluster secret; in effect at the next start")
            };
            store(secret, &lines.join("\n"))?;
            Ok(said)
        }
        _ => Err(String::from("usage: svc host credentials | svc host credential <server/share> [<user> <password>]")),
    }
}
