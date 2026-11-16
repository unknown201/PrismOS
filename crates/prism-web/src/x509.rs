//! Reading certificates: only what the checks need (no runtime, so host tests and authd use
//! it too; `certs` re-exports it).

use alloc::string::String;
use alloc::vec::Vec;

// --- reading a certificate (only what the checks need) -----------------------------------------

/// (tag, content, rest) of one DER element.
pub(crate) fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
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

/// Whether a certificate's names cover `name` (a wildcard covers one label).
pub fn covers(names: &[String], name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    names.iter().any(|n| *n == name || n.strip_prefix("*.").is_some_and(|base| name.split_once('.').is_some_and(|(first, rest)| !first.is_empty() && rest == base)))
}
