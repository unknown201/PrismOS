//! NTLMv2 ([MS-NLMP]) for SESSION_SETUP: MD4 for the NT hash, HMAC-MD5 for the
//! responses. Enough for a password logon (or an unknown user the server maps to its
//! guest account); no session key export, so sessions stay unsigned.

use alloc::vec::Vec;

use crate::{get_u16, get_u32, put_u16, put_u32, put_u64, utf16};

pub const NTLMSSP: &[u8; 8] = b"NTLMSSP\0";
pub const UNICODE: u32 = 0x0000_0001;
pub const REQUEST_TARGET: u32 = 0x0000_0004;
pub const NTLM: u32 = 0x0000_0200;
pub const ANONYMOUS: u32 = 0x0000_0800;
pub const ALWAYS_SIGN: u32 = 0x0000_8000;
pub const TARGET_INFO: u32 = 0x0080_0000;
pub const EXTENDED_SESSION_SECURITY: u32 = 0x0008_0000;
pub const KEY_128: u32 = 0x2000_0000;
pub const KEY_56: u32 = 0x8000_0000;

const FLAGS: u32 = UNICODE | REQUEST_TARGET | NTLM | ALWAYS_SIGN | EXTENDED_SESSION_SECURITY | TARGET_INFO | KEY_128 | KEY_56;

fn field(out: &mut Vec<u8>, len: usize, offset: usize) {
    put_u16(out, len as u16);
    put_u16(out, len as u16);
    put_u32(out, offset as u32);
}

/// NEGOTIATE (type 1).
pub fn negotiate() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(NTLMSSP);
    put_u32(&mut out, 1);
    put_u32(&mut out, FLAGS);
    field(&mut out, 0, 32);
    field(&mut out, 0, 32);
    out
}

/// What the CHALLENGE (type 2) carries.
pub struct Challenge<'a> {
    pub server_challenge: [u8; 8],
    pub target_info: &'a [u8],
    pub flags: u32,
}

pub fn parse_challenge(token: &[u8]) -> Option<Challenge<'_>> {
    if token.len() < 48 || &token[..8] != NTLMSSP || get_u32(token, 8)? != 2 {
        return None;
    }
    let mut server_challenge = [0u8; 8];
    server_challenge.copy_from_slice(&token[24..32]);
    let len = get_u16(token, 40)? as usize;
    let off = get_u32(token, 44)? as usize;
    let target_info = token.get(off..off + len).unwrap_or(&[]);
    Some(Challenge { server_challenge, target_info, flags: get_u32(token, 20)? })
}

/// AUTHENTICATE (type 3). `password` empty is fine for a guest logon.
pub fn authenticate(c: &Challenge, user: &str, domain: &str, password: &str, workstation: &str, client_challenge: [u8; 8], time: u64) -> Vec<u8> {
    let (nt_resp, lm_resp) = responses(c, user, domain, password, client_challenge, time);
    let (user16, domain16, ws16) = (utf16(user), utf16(domain), utf16(workstation));
    let mut out = Vec::new();
    out.extend_from_slice(NTLMSSP);
    put_u32(&mut out, 3);
    let base = 64;
    let lm_off = base;
    let nt_off = lm_off + lm_resp.len();
    let domain_off = nt_off + nt_resp.len();
    let user_off = domain_off + domain16.len();
    let ws_off = user_off + user16.len();
    let key_off = ws_off + ws16.len();
    field(&mut out, lm_resp.len(), lm_off);
    field(&mut out, nt_resp.len(), nt_off);
    field(&mut out, domain16.len(), domain_off);
    field(&mut out, user16.len(), user_off);
    field(&mut out, ws16.len(), ws_off);
    field(&mut out, 0, key_off);
    put_u32(&mut out, FLAGS | if user.is_empty() { ANONYMOUS } else { 0 });
    debug_assert_eq!(out.len(), base);
    out.extend_from_slice(&lm_resp);
    out.extend_from_slice(&nt_resp);
    out.extend_from_slice(&domain16);
    out.extend_from_slice(&user16);
    out.extend_from_slice(&ws16);
    out
}

/// (NtChallengeResponse, LmChallengeResponse) of NTLMv2 ([MS-NLMP] 3.3.2).
pub fn responses(c: &Challenge, user: &str, domain: &str, password: &str, client_challenge: [u8; 8], time: u64) -> (Vec<u8>, Vec<u8>) {
    if user.is_empty() {
        // Anonymous: no NT response and a one-byte LM response, as Windows sends.
        return (Vec::new(), alloc::vec![0]);
    }
    let nt_hash = md4(&utf16(password));
    let mut ident = utf16(&user.to_uppercase());
    ident.extend_from_slice(&utf16(domain));
    let key = hmac_md5(&nt_hash, &ident);
    // The blob: version, time, client challenge, the server's target info.
    let mut blob = Vec::new();
    blob.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0]);
    put_u64(&mut blob, time);
    blob.extend_from_slice(&client_challenge);
    put_u32(&mut blob, 0);
    blob.extend_from_slice(c.target_info);
    put_u32(&mut blob, 0);
    let mut m = Vec::with_capacity(8 + blob.len());
    m.extend_from_slice(&c.server_challenge);
    m.extend_from_slice(&blob);
    let proof = hmac_md5(&key, &m);
    let mut nt = Vec::with_capacity(16 + blob.len());
    nt.extend_from_slice(&proof);
    nt.extend_from_slice(&blob);
    let mut lm_m = [0u8; 16];
    lm_m[..8].copy_from_slice(&c.server_challenge);
    lm_m[8..].copy_from_slice(&client_challenge);
    let mut lm = hmac_md5(&key, &lm_m).to_vec();
    lm.extend_from_slice(&client_challenge);
    (nt, lm)
}

pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..16].copy_from_slice(&md5(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let ih = md5(&inner);
    let mut outer = Vec::with_capacity(80);
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&ih);
    md5(&outer)
}

fn pad(data: &[u8]) -> Vec<u8> {
    let mut m = data.to_vec();
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&((data.len() as u64) * 8).to_le_bytes());
    m
}

fn words(block: &[u8]) -> [u32; 16] {
    let mut x = [0u32; 16];
    for (i, w) in x.iter_mut().enumerate() {
        *w = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
    }
    x
}

fn digest(state: [u32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, s) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&s.to_le_bytes());
    }
    out
}

/// MD4 (RFC 1320): the NT hash of a password.
pub fn md4(data: &[u8]) -> [u8; 16] {
    let mut s: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    for block in pad(data).chunks_exact(64) {
        let x = words(block);
        let [mut a, mut b, mut c, mut d] = s;
        let f = |x: u32, y: u32, z: u32| (x & y) | (!x & z);
        let g = |x: u32, y: u32, z: u32| (x & y) | (x & z) | (y & z);
        let h = |x: u32, y: u32, z: u32| x ^ y ^ z;
        for &i in &[0usize, 4, 8, 12] {
            a = a.wrapping_add(f(b, c, d)).wrapping_add(x[i]).rotate_left(3);
            d = d.wrapping_add(f(a, b, c)).wrapping_add(x[i + 1]).rotate_left(7);
            c = c.wrapping_add(f(d, a, b)).wrapping_add(x[i + 2]).rotate_left(11);
            b = b.wrapping_add(f(c, d, a)).wrapping_add(x[i + 3]).rotate_left(19);
        }
        for &i in &[0usize, 1, 2, 3] {
            a = a.wrapping_add(g(b, c, d)).wrapping_add(x[i]).wrapping_add(0x5a82_7999).rotate_left(3);
            d = d.wrapping_add(g(a, b, c)).wrapping_add(x[i + 4]).wrapping_add(0x5a82_7999).rotate_left(5);
            c = c.wrapping_add(g(d, a, b)).wrapping_add(x[i + 8]).wrapping_add(0x5a82_7999).rotate_left(9);
            b = b.wrapping_add(g(c, d, a)).wrapping_add(x[i + 12]).wrapping_add(0x5a82_7999).rotate_left(13);
        }
        for &i in &[0usize, 2, 1, 3] {
            a = a.wrapping_add(h(b, c, d)).wrapping_add(x[i]).wrapping_add(0x6ed9_eba1).rotate_left(3);
            d = d.wrapping_add(h(a, b, c)).wrapping_add(x[i + 8]).wrapping_add(0x6ed9_eba1).rotate_left(9);
            c = c.wrapping_add(h(d, a, b)).wrapping_add(x[i + 4]).wrapping_add(0x6ed9_eba1).rotate_left(11);
            b = b.wrapping_add(h(c, d, a)).wrapping_add(x[i + 12]).wrapping_add(0x6ed9_eba1).rotate_left(15);
        }
        s = [s[0].wrapping_add(a), s[1].wrapping_add(b), s[2].wrapping_add(c), s[3].wrapping_add(d)];
    }
    digest(s)
}

/// MD5 (RFC 1321).
pub fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122,
        0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6,
        0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60,
        0xbebfbc70, 0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    let mut s: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    for block in pad(data).chunks_exact(64) {
        let m = words(block);
        let [mut a, mut b, mut c, mut d] = s;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        s = [s[0].wrapping_add(a), s[1].wrapping_add(b), s[2].wrapping_add(c), s[3].wrapping_add(d)];
    }
    digest(s)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn hex(b: &[u8]) -> std::string::String {
        b.iter().map(|x| std::format!("{x:02x}")).collect()
    }

    #[test]
    fn md4_vectors() {
        assert_eq!(hex(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex(&md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(hex(&md4(&utf16("Password"))), "a4f49c406510bdcab6824ee7c30fd852");
    }

    #[test]
    fn md5_vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"The quick brown fox jumps over the lazy dog")), "9e107d9d372bb6826bd81d3542a419d6");
        assert_eq!(hex(&hmac_md5(b"key", b"The quick brown fox jumps over the lazy dog")), "80070713463e7749b90c2dc24911e275");
    }

    #[test]
    fn ntlmv2_proof_matches_ms_nlmp() {
        // [MS-NLMP] 4.2.4: User/Domain/Password, server challenge 01..ef, client aa*8, time 0,
        // target info = NetBIOS server "Server" and domain "Domain".
        let mut target_info = Vec::new();
        for (id, name) in [(2u16, "Domain"), (1u16, "Server")] {
            let n = utf16(name);
            put_u16(&mut target_info, id);
            put_u16(&mut target_info, n.len() as u16);
            target_info.extend_from_slice(&n);
        }
        put_u32(&mut target_info, 0);
        let c = Challenge { server_challenge: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef], target_info: &target_info, flags: 0 };
        let (nt, lm) = responses(&c, "User", "Domain", "Password", [0xaa; 8], 0);
        assert_eq!(hex(&nt[..16]), "68cd0ab851e51c96aabc927bebef6a1c");
        assert_eq!(hex(&lm[..16]), "86c35097ac9cec102554764a57cccc19");
        let token = authenticate(&c, "User", "Domain", "Password", "COMPUTER", [0xaa; 8], 0);
        assert_eq!(&token[..8], NTLMSSP);
        assert_eq!(get_u32(&token, 8), Some(3));
        let nt_len = get_u16(&token, 20).unwrap() as usize;
        let nt_off = get_u32(&token, 24).unwrap() as usize;
        assert_eq!(&token[nt_off..nt_off + nt_len], &nt[..]);
    }
}
