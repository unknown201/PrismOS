//! The fletcher-4 checksum (ZFS's default for data and metadata) over little-endian
//! 32-bit words: four running 64-bit sums.

/// fletcher-4 of `data` (a multiple of 4 bytes; a trailing fragment is ignored, as ZFS
/// only ever sums whole blocks).
pub fn fletcher4(data: &[u8]) -> [u64; 4] {
    let (mut a, mut b, mut c, mut d) = (0u64, 0u64, 0u64, 0u64);
    for w in data.chunks_exact(4) {
        a = a.wrapping_add(u32::from_le_bytes(w.try_into().unwrap()) as u64);
        b = b.wrapping_add(a);
        c = c.wrapping_add(b);
        d = d.wrapping_add(c);
    }
    [a, b, c, d]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums() {
        assert_eq!(fletcher4(&[]), [0, 0, 0, 0]);
        // Words 1, 2, 3: a = 6; b = 1 + 3 + 6; c = 1 + 4 + 10; d = 1 + 5 + 15.
        let mut data = [0u8; 12];
        for (i, w) in data.chunks_exact_mut(4).enumerate() {
            w.copy_from_slice(&(i as u32 + 1).to_le_bytes());
        }
        assert_eq!(fletcher4(&data), [6, 10, 15, 21]);
        // The sums are 64 bits wide: they do not wrap at 32.
        let ones = [0xFFu8; 8];
        assert_eq!(fletcher4(&ones), [0x1_FFFF_FFFE, 0x2_FFFF_FFFD, 0x3_FFFF_FFFC, 0x4_FFFF_FFFB]);
    }
}
