//! FastCDC content-defined chunking (Xia et al., USENIX ATC 2016) with normalized chunking:
//! a stricter mask before the average size and a looser one after it, so chunk sizes
//! cluster around the average. The gear table is part of the on-disk format: changing it
//! changes every chunk boundary and defeats deduplication against existing data.

use crate::layout::ChunkProfile;

const fn gear() -> [u64; 256] {
    // splitmix64 from a fixed seed.
    let mut t = [0u64; 256];
    let mut x: u64 = 0x5052_4953_4d43_4446; // "PRISMCDF"
    let mut i = 0;
    while i < 256 {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        t[i] = z ^ (z >> 31);
        i += 1;
    }
    t
}

static GEAR: [u64; 256] = gear();

/// `n` one bits in the high part of the word: the gear hash's high bits depend on the
/// most recent ~64 bytes.
fn mask(n: u32) -> u64 {
    if n == 0 { 0 } else { !0u64 << (64 - n) }
}

/// Length of the chunk starting at `data[0]`. With `eof` false, `None` means more bytes are
/// needed to decide (the data ran out before a cut or the maximum).
pub fn cut(p: &ChunkProfile, data: &[u8], eof: bool) -> Option<usize> {
    let (min, avg, max) = (p.min as usize, p.avg as usize, p.max as usize);
    if min == max {
        // Fixed pages (a database file): every chunk exactly `max`, but the file's last.
        return if data.len() >= max { Some(max) } else if eof { Some(data.len()) } else { None };
    }
    if data.len() <= min {
        return if eof { Some(data.len()) } else { None };
    }
    let bits = avg.trailing_zeros();
    let (strict, loose) = (mask(bits + 1), mask(bits - 1));
    let end = data.len().min(max);
    let normal = avg.min(end);
    let mut fp: u64 = 0;
    let mut i = min;
    while i < normal {
        fp = (fp << 1).wrapping_add(GEAR[data[i] as usize]);
        if fp & strict == 0 {
            return Some(i + 1);
        }
        i += 1;
    }
    while i < end {
        fp = (fp << 1).wrapping_add(GEAR[data[i] as usize]);
        if fp & loose == 0 {
            return Some(i + 1);
        }
        i += 1;
    }
    if end == max || eof { Some(end) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn noise(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    fn chunks(p: &ChunkProfile, data: &[u8]) -> Vec<usize> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < data.len() {
            let n = cut(p, &data[at..], true).unwrap();
            out.push(n);
            at += n;
        }
        out
    }

    #[test]
    fn sizes_cluster_and_respect_bounds() {
        let p = ChunkProfile::from_avg(64 << 10).unwrap();
        let data = noise(16 << 20, 7);
        let c = chunks(&p, &data);
        assert!(c[..c.len() - 1].iter().all(|&n| n >= p.min as usize && n <= p.max as usize));
        let avg = data.len() / c.len();
        assert!(avg > 40 << 10 && avg < 110 << 10, "average {avg}");
    }

    #[test]
    fn an_insert_only_changes_nearby_chunks() {
        let p = ChunkProfile::from_avg(16 << 10).unwrap();
        let a = noise(2 << 20, 9);
        let mut b = a.clone();
        b.splice(1 << 20..1 << 20, noise(100, 3));
        let (ca, cb) = (chunks(&p, &a), chunks(&p, &b));
        let ends = |c: &[usize]| {
            let mut e = Vec::new();
            let mut s = 0;
            for &n in c {
                s += n;
                e.push(s);
            }
            e
        };
        let (ea, eb) = (ends(&ca), ends(&cb));
        let shared_before = ea.iter().filter(|e| eb.contains(e) && **e < 1 << 20).count();
        let shared_after = ea.iter().filter(|e| **e > (1 << 20) + p.max as usize && eb.contains(&(**e + 100))).count();
        let before = ea.iter().filter(|e| **e < 1 << 20).count();
        assert!(shared_before + 1 >= before);
        assert!(shared_after * 10 >= (ea.len() - before) * 9, "boundaries resynchronise after the edit");
    }

    #[test]
    fn needs_more_until_decided() {
        let p = ChunkProfile::from_avg(16 << 10).unwrap();
        let data = noise(1000, 1);
        assert_eq!(cut(&p, &data, false), None);
        assert_eq!(cut(&p, &data, true), Some(1000));
        let zeros = alloc::vec![0u8; p.max as usize + 10];
        assert_eq!(cut(&p, &zeros, false), Some(p.max as usize));
    }
}
