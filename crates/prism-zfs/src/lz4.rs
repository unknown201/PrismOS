//! LZ4 as ZFS stores it: a 4-byte big-endian length of the compressed stream, then one raw
//! LZ4 block (no frame). The decompressed size is the block's logical size, known from its
//! block pointer.

use alloc::vec::Vec;

use crate::{Error, Result};

/// Decompress a ZFS lz4 block of physical bytes `src` into exactly `lsize` bytes.
pub fn decompress(src: &[u8], lsize: usize) -> Result<Vec<u8>> {
    if src.len() < 4 {
        return Err(Error::Corrupt("lz4: no length"));
    }
    let len = u32::from_be_bytes(src[0..4].try_into().unwrap()) as usize;
    let src = src.get(4..4 + len).ok_or(Error::Corrupt("lz4: length beyond the block"))?;
    let mut out: Vec<u8> = Vec::with_capacity(lsize);
    let mut at = 0;
    // A length that continues in following bytes while they are 255.
    let extend = |at: &mut usize, mut n: usize| -> Result<usize> {
        if n == 15 {
            loop {
                let b = *src.get(*at).ok_or(Error::Corrupt("lz4: truncated length"))?;
                *at += 1;
                n += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        Ok(n)
    };
    while at < src.len() {
        let token = src[at];
        at += 1;
        let literals = extend(&mut at, (token >> 4) as usize)?;
        let lit = src.get(at..at + literals).ok_or(Error::Corrupt("lz4: literals beyond the stream"))?;
        if out.len() + literals > lsize {
            return Err(Error::Corrupt("lz4: more than the block's logical size"));
        }
        out.extend_from_slice(lit);
        at += literals;
        // The last sequence is literals only.
        if at >= src.len() {
            break;
        }
        let offset = u16::from_le_bytes(src.get(at..at + 2).ok_or(Error::Corrupt("lz4: truncated offset"))?.try_into().unwrap()) as usize;
        at += 2;
        let matched = extend(&mut at, (token & 15) as usize)? + 4;
        if offset == 0 || offset > out.len() {
            return Err(Error::Corrupt("lz4: a match before the start"));
        }
        if out.len() + matched > lsize {
            return Err(Error::Corrupt("lz4: more than the block's logical size"));
        }
        // Byte by byte: a match may overlap what it produces.
        let from = out.len() - offset;
        for i in 0..matched {
            out.push(out[from + i]);
        }
    }
    if out.len() != lsize {
        return Err(Error::Corrupt("lz4: less than the block's logical size"));
    }
    Ok(out)
}

/// Compress `src` as a ZFS lz4 block (the length prefix, then one raw LZ4 block), if the
/// result is at most `limit` bytes; None when it is not (the block is then stored as is).
///
/// A greedy single-pass matcher over a hash table of 4-byte sequences. The stream obeys
/// the format's end rules (the last five bytes are literals, the last match starts at
/// least twelve bytes before the end), so any LZ4 decoder reads it.
pub fn compress(src: &[u8], limit: usize) -> Option<Vec<u8>> {
    const HASH_BITS: u32 = 13;
    const MIN_MATCH: usize = 4;
    let mut out: Vec<u8> = Vec::with_capacity(limit.min(src.len()) + 16);
    out.extend_from_slice(&[0; 4]);
    let mut table = [0u32; 1 << HASH_BITS]; // position + 1 of the last sequence with this hash
    let word = |at: usize| u32::from_le_bytes([src[at], src[at + 1], src[at + 2], src[at + 3]]);
    let hash = |w: u32| (w.wrapping_mul(2654435761) >> (32 - HASH_BITS)) as usize;
    let length = |out: &mut Vec<u8>, mut n: usize| {
        while n >= 255 {
            out.push(255);
            n -= 255;
        }
        out.push(n as u8);
    };
    let sequence = |out: &mut Vec<u8>, literals: &[u8], matched: Option<(usize, usize)>| {
        let lit = literals.len();
        let ml = matched.map_or(0, |m| m.1 - MIN_MATCH);
        out.push((lit.min(15) as u8) << 4 | ml.min(15) as u8);
        if lit >= 15 {
            length(out, lit - 15);
        }
        out.extend_from_slice(literals);
        if let Some((offset, _)) = matched {
            out.extend_from_slice(&(offset as u16).to_le_bytes());
            if ml >= 15 {
                length(out, ml - 15);
            }
        }
    };
    let (mut at, mut anchor) = (0usize, 0usize);
    // Matches may start only before the last 12 bytes and must end before the last 5.
    let match_limit = src.len().saturating_sub(12);
    let end_limit = src.len().saturating_sub(5);
    while at < match_limit {
        let w = word(at);
        let h = hash(w);
        let candidate = table[h] as usize;
        table[h] = at as u32 + 1;
        if candidate == 0 || at - (candidate - 1) > 0xFFFF || word(candidate - 1) != w {
            at += 1;
            continue;
        }
        let from = candidate - 1;
        let mut len = MIN_MATCH;
        while at + len < end_limit && src[from + len] == src[at + len] {
            len += 1;
        }
        sequence(&mut out, &src[anchor..at], Some((at - from, len)));
        at += len;
        anchor = at;
        if out.len() > limit {
            return None;
        }
    }
    sequence(&mut out, &src[anchor..], None);
    if out.len() > limit {
        return None;
    }
    let stream = out.len() as u32 - 4;
    out[0..4].copy_from_slice(&stream.to_be_bytes());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn block(stream: &[u8]) -> Vec<u8> {
        let mut b = (stream.len() as u32).to_be_bytes().to_vec();
        b.extend_from_slice(stream);
        b.extend_from_slice(&[0; 7]); // a block is padded to its allocation
        b
    }

    #[test]
    fn literals_only() {
        assert_eq!(decompress(&block(&[0x50, b'h', b'e', b'l', b'l', b'o']), 5).unwrap(), b"hello");
    }

    #[test]
    fn overlapping_match_and_long_lengths() {
        // One literal 'a', then a match of 4 + 15 + 255 + 6 = 280 at offset 1, then "end".
        let stream = [0x1F, b'a', 1, 0, 255, 6, 0x30, b'e', b'n', b'd'];
        let out = decompress(&block(&stream), 284).unwrap();
        assert_eq!(&out[..281], vec![b'a'; 281].as_slice());
        assert_eq!(&out[281..], b"end");
    }

    #[test]
    fn refuses_what_does_not_fit() {
        assert!(decompress(&block(&[0x50, b'h', b'e', b'l', b'l', b'o']), 4).is_err());
        assert!(decompress(&block(&[0x50, b'h', b'e', b'l', b'l', b'o']), 6).is_err());
        assert!(decompress(&block(&[0x10, b'a', 9, 0]), 16).is_err());
        assert!(decompress(&[0, 0, 1], 1).is_err());
        assert!(decompress(&[0, 0, 0, 9, 1], 1).is_err());
    }
    #[test]
    fn compress_round_trips() {
        // Repetitive, mixed, incompressible-looking and tiny inputs.
        let mut mixed = Vec::new();
        let mut x = 12345u32;
        for i in 0..40_000u32 {
            x = x.wrapping_mul(1103515245).wrapping_add(12345);
            mixed.push(if i % 97 < 60 { (i % 13) as u8 } else { (x >> 16) as u8 });
        }
        let cases: Vec<Vec<u8>> = vec![vec![7u8; 131072], mixed, b"abcabcabcabcabcabcabcabcabcabcabcabc".to_vec(), (0..=255u8).cycle().take(4096).collect(), vec![1, 2, 3], Vec::new(), vec![0u8; 13]];
        for case in cases {
            let packed = compress(&case, case.len() + case.len() / 255 + 32).expect("fits a generous limit");
            assert_eq!(decompress(&packed, case.len()).unwrap(), case);
        }
        // Zeros compress far below the limit; noise does not fit a tight one.
        assert!(compress(&vec![0u8; 131072], 4096).unwrap().len() < 1024);
        let mut noise = Vec::new();
        let mut x = 99u32;
        for _ in 0..4096 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            noise.push(x as u8);
        }
        assert!(compress(&noise, 3584).is_none());
    }
}
