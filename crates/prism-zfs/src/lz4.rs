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
}
