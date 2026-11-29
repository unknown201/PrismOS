//! Space maps: the log of allocations and frees from which a metaslab's free space is
//! rebuilt, and the set of ranges it is replayed into.
//!
//! A space map is an object whose data is 64-bit entries, appended in transaction-group
//! order; its bonus area (`Header`) says how many bytes of entries are valid, the net
//! bytes allocated, and (feature `spacemap_histogram`) how many free runs of each
//! power-of-two size there are. Entries come in three forms:
//!
//! * one word: a run of up to 2^15 units at an offset below 2^47 units;
//! * two words (feature `spacemap_v2`): longer runs, larger offsets, and optionally the
//!   vdev the run is on (log space maps cover every vdev of the pool);
//! * debug words, which say which transaction group and pass the following entries are
//!   from, and pad a block so that a two-word entry never straddles two blocks.
//!
//! Offsets are in units of `1 << shift` bytes from the start of what the map covers.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::{Error, Result, le64};

/// The header's size in a dnode's bonus area, with the histogram.
pub const HEADER_BYTES: usize = 320;
pub const HISTOGRAM_BUCKETS: usize = 32;
const RUN_MAX_1: u64 = 1 << 15;
const OFFSET_MAX_1: u64 = (1 << 47) - 1;
const RUN_MAX_2: u64 = 1 << 36;
const NO_VDEV: u64 = (1 << 24) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub alloc: bool,
    /// The vdev, in a map that covers several (a log space map).
    pub vdev: Option<u64>,
    /// Bytes from the start of what the map covers, and the run's length in bytes.
    pub offset: u64,
    pub run: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub object: u64,
    /// Bytes of valid entries in the object.
    pub length: u64,
    /// Net bytes allocated (allocations minus frees) over the whole log.
    pub alloc: i64,
    /// Free runs by size: bucket `i` counts runs of `2^(i + shift)` bytes and up to twice
    /// that. Absent in the short header of old pools.
    pub histogram: Option<[u64; HISTOGRAM_BUCKETS]>,
}

impl Header {
    pub fn parse(bonus: &[u8]) -> Result<Header> {
        if bonus.len() < 24 {
            return Err(Error::Corrupt("space map: short header"));
        }
        let histogram = (bonus.len() >= HEADER_BYTES).then(|| core::array::from_fn(|i| le64(bonus, 64 + i * 8)));
        Ok(Header { object: le64(bonus, 0), length: le64(bonus, 8), alloc: le64(bonus, 16) as i64, histogram })
    }

    /// The header as a bonus area of `HEADER_BYTES`.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = alloc::vec![0u8; HEADER_BYTES];
        b[0..8].copy_from_slice(&self.object.to_le_bytes());
        b[8..16].copy_from_slice(&self.length.to_le_bytes());
        b[16..24].copy_from_slice(&self.alloc.to_le_bytes());
        for (i, h) in self.histogram.unwrap_or([0; HISTOGRAM_BUCKETS]).iter().enumerate() {
            b[64 + i * 8..72 + i * 8].copy_from_slice(&h.to_le_bytes());
        }
        b
    }
}

/// The entries in `raw` (whole words of a space map's data), debug words skipped.
pub fn decode(raw: &[u8], shift: u32) -> Result<Vec<Entry>> {
    if raw.len() % 8 != 0 {
        return Err(Error::Corrupt("space map: not whole words"));
    }
    let mut out = Vec::new();
    let mut at = 0;
    while at < raw.len() {
        let w = le64(raw, at);
        at += 8;
        match w >> 62 {
            2 => {} // debug or padding
            3 => {
                if at >= raw.len() {
                    return Err(Error::Corrupt("space map: half a two-word entry"));
                }
                let w2 = le64(raw, at);
                at += 8;
                let vdev = w & NO_VDEV;
                out.push(Entry { alloc: w2 >> 63 == 0, vdev: (vdev != NO_VDEV).then_some(vdev), offset: (w2 & !(1 << 63)) << shift, run: ((w >> 24 & (RUN_MAX_2 - 1)) + 1) << shift });
            }
            _ => out.push(Entry { alloc: w >> 15 & 1 == 0, vdev: None, offset: (w >> 16 & OFFSET_MAX_1) << shift, run: ((w & (RUN_MAX_1 - 1)) + 1) << shift }),
        }
    }
    Ok(out)
}

/// What a batch of entries is from, as the debug word in front of it records.
#[derive(Debug, Clone, Copy)]
pub struct Batch {
    pub alloc: bool,
    pub txg: u64,
    pub pass: u64,
}

/// Append to `data` (a space map's entries so far, in blocks of `block` bytes) a debug
/// word for `batch` and then `runs` (offset, length in bytes; whole units), all of the
/// batch's kind. `two_words` says whether the pool allows two-word entries
/// (`spacemap_v2`); without it long runs are cut into one-word pieces and an offset that
/// does not fit is an error.
pub fn append(data: &mut Vec<u8>, block: usize, shift: u32, two_words: bool, batch: Batch, vdev: Option<u64>, runs: &[(u64, u64)]) -> Result<()> {
    let kind = if batch.alloc { 0u64 } else { 1 };
    data.extend_from_slice(&(2u64 << 62 | kind << 60 | (batch.pass & 0x3FF) << 50 | (batch.txg & ((1 << 50) - 1))).to_le_bytes());
    for &(offset, run) in runs {
        let unit = (1u64 << shift) - 1;
        if run == 0 || offset & unit != 0 || run & unit != 0 {
            return Err(Error::Corrupt("space map: a run that is not whole units"));
        }
        let (mut offset, mut run) = (offset >> shift, run >> shift);
        while run > 0 {
            let fits_one = vdev.is_none() && offset <= OFFSET_MAX_1 && (run <= RUN_MAX_1 || !two_words);
            if fits_one {
                let piece = run.min(RUN_MAX_1);
                data.extend_from_slice(&(offset << 16 | kind << 15 | (piece - 1)).to_le_bytes());
                offset += piece;
                run -= piece;
            } else if two_words {
                if data.len() % block == block - 8 {
                    data.extend_from_slice(&(2u64 << 62).to_le_bytes()); // padding
                }
                let piece = run.min(RUN_MAX_2);
                data.extend_from_slice(&(3u64 << 62 | (piece - 1) << 24 | vdev.unwrap_or(NO_VDEV)).to_le_bytes());
                data.extend_from_slice(&(kind << 63 | offset).to_le_bytes());
                offset += piece;
                run -= piece;
            } else {
                return Err(Error::Unsupported("a space map entry that needs spacemap_v2".into()));
            }
        }
    }
    Ok(())
}

/// A set of byte ranges, kept merged: a metaslab's free space, or what a transaction
/// group allocated or freed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ranges {
    /// start -> end (exclusive); no two touch or overlap.
    map: BTreeMap<u64, u64>,
    bytes: u64,
}

impl Ranges {
    pub fn new() -> Ranges {
        Ranges::default()
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.map.iter().map(|(s, e)| (*s, *e - *s))
    }

    /// Whether every byte of the run is in the set.
    pub fn contains(&self, start: u64, len: u64) -> bool {
        self.map.range(..=start).next_back().is_some_and(|(_, e)| *e >= start + len)
    }

    /// Whether any byte of the run is in the set.
    pub fn overlaps(&self, start: u64, len: u64) -> bool {
        self.map.range(..start + len).next_back().is_some_and(|(_, e)| *e > start)
    }

    /// Add a run none of whose bytes are in the set (anything else is a double free or a
    /// double allocation in whatever is being replayed).
    pub fn add(&mut self, start: u64, len: u64) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        if self.overlaps(start, len) {
            return Err(Error::Corrupt("space map: a range is recorded twice"));
        }
        let (mut s, mut e) = (start, start + len);
        if let Some((ps, pe)) = self.map.range(..start).next_back().map(|(a, b)| (*a, *b)) {
            if pe == start {
                self.map.remove(&ps);
                s = ps;
            }
        }
        if let Some(ne) = self.map.remove(&e) {
            e = ne;
        }
        self.map.insert(s, e);
        self.bytes += len;
        Ok(())
    }

    /// Remove a run all of whose bytes are in the set.
    pub fn remove(&mut self, start: u64, len: u64) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let Some((s, e)) = self.map.range(..=start).next_back().map(|(a, b)| (*a, *b)) else { return Err(Error::Corrupt("space map: a range is taken that is not there")) };
        if e < start + len {
            return Err(Error::Corrupt("space map: a range is taken that is not there"));
        }
        self.map.remove(&s);
        if s < start {
            self.map.insert(s, start);
        }
        if start + len < e {
            self.map.insert(start + len, e);
        }
        self.bytes -= len;
        Ok(())
    }

    /// The lowest run of at least `len` bytes whose start is a multiple of `align`.
    pub fn first_fit(&self, len: u64, align: u64) -> Option<u64> {
        self.map.iter().find_map(|(s, e)| {
            let at = s.next_multiple_of(align);
            (at + len <= *e).then_some(at)
        })
    }

    /// The histogram a space map header keeps of this set as free space.
    pub fn histogram(&self, shift: u32) -> [u64; HISTOGRAM_BUCKETS] {
        let mut h = [0u64; HISTOGRAM_BUCKETS];
        for (_, len) in self.iter() {
            let bit = 63 - len.leading_zeros();
            let bucket = bit.saturating_sub(shift) as usize;
            if bucket < HISTOGRAM_BUCKETS {
                h[bucket] += 1;
            } else {
                // Larger runs count as that many runs of the last bucket's size.
                h[HISTOGRAM_BUCKETS - 1] += 1 << (bucket - (HISTOGRAM_BUCKETS - 1));
            }
        }
        h
    }
}

/// Replay a metaslab's entries (offsets relative to the metaslab) into its free space:
/// everything is free until an entry says otherwise.
pub fn replay_free(entries: &[Entry], size: u64) -> Result<Ranges> {
    let mut free = Ranges::new();
    free.add(0, size)?;
    for e in entries {
        if e.offset.checked_add(e.run).is_none_or(|end| end > size) {
            return Err(Error::Corrupt("space map: a range beyond the metaslab"));
        }
        if e.alloc { free.remove(e.offset, e.run)? } else { free.add(e.offset, e.run)? }
    }
    Ok(free)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_round_trip_in_both_forms() {
        let mut data = Vec::new();
        let batch = Batch { alloc: true, txg: 900, pass: 1 };
        // A short run (one word), a run of 2^15 units + 1 (two words), a far offset.
        let runs = [(0x4000, 0x2000), (0x10_0000, (RUN_MAX_1 + 1) << 12), (1 << 60, 0x1000)];
        append(&mut data, 4096, 12, true, batch, None, &runs).unwrap();
        append(&mut data, 4096, 12, true, Batch { alloc: false, txg: 901, pass: 1 }, None, &[(0x4000, 0x1000)]).unwrap();
        assert_eq!(data.len(), 8 + 8 + 16 + 16 + 8 + 8);
        let entries = decode(&data, 12).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0], Entry { alloc: true, vdev: None, offset: 0x4000, run: 0x2000 });
        assert_eq!(entries[1], Entry { alloc: true, vdev: None, offset: 0x10_0000, run: (RUN_MAX_1 + 1) << 12 });
        assert_eq!(entries[2], Entry { alloc: true, vdev: None, offset: 1 << 60, run: 0x1000 });
        assert_eq!(entries[3], Entry { alloc: false, vdev: None, offset: 0x4000, run: 0x1000 });
        // The first word is the debug word OpenZFS's zdb prints: prefix 2, ALLOC, pass 1, txg.
        assert_eq!(le64(&data, 0), 2 << 62 | 1 << 50 | 900);
        // One-word encoding, checked against the layout by hand: offset 4, ALLOC, run 2.
        assert_eq!(le64(&data, 8), 4 << 16 | 1);
    }

    #[test]
    fn without_two_words_long_runs_are_cut() {
        let mut data = Vec::new();
        append(&mut data, 4096, 9, false, Batch { alloc: false, txg: 5, pass: 1 }, None, &[(0, (RUN_MAX_1 * 2 + 3) << 9)]).unwrap();
        let entries = decode(&data, 9).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries.iter().map(|e| e.run).sum::<u64>(), (RUN_MAX_1 * 2 + 3) << 9);
        assert!(entries.iter().all(|e| !e.alloc));
        assert!(append(&mut data, 4096, 9, false, Batch { alloc: true, txg: 5, pass: 1 }, Some(1), &[(0, 512)]).is_err());
    }

    #[test]
    fn a_two_word_entry_never_straddles_a_block() {
        // 62 bytes of block left after the debug word: fill to one word before the end.
        let mut data = alloc::vec![0u8; 64 - 16];
        for w in data.chunks_exact_mut(8) {
            w.copy_from_slice(&(2u64 << 62).to_le_bytes());
        }
        append(&mut data, 64, 9, true, Batch { alloc: true, txg: 1, pass: 1 }, Some(1), &[(512, 1024)]).unwrap();
        // The debug word took the 7th slot, padding the 8th, the entry starts the next block.
        assert_eq!(data.len(), 64 + 16);
        assert_eq!(le64(&data, 56), 2 << 62);
        assert_eq!(decode(&data, 9).unwrap(), [Entry { alloc: true, vdev: Some(1), offset: 512, run: 1024 }]);
    }

    #[test]
    fn ranges_merge_split_and_refuse_nonsense() {
        let mut r = Ranges::new();
        r.add(100, 50).unwrap();
        r.add(200, 50).unwrap();
        r.add(150, 50).unwrap(); // joins both
        assert_eq!(r.iter().collect::<Vec<_>>(), [(100, 150)]);
        assert_eq!(r.bytes(), 150);
        assert!(r.add(240, 20).is_err());
        r.remove(120, 10).unwrap();
        assert_eq!(r.iter().collect::<Vec<_>>(), [(100, 20), (130, 120)]);
        assert!(r.remove(115, 10).is_err());
        assert!(r.remove(0, 10).is_err());
        assert!(r.contains(130, 120) && !r.contains(110, 15) && r.overlaps(110, 15) && !r.overlaps(120, 10));
        assert_eq!(r.first_fit(20, 1), Some(100));
        assert_eq!(r.first_fit(21, 1), Some(130));
        assert_eq!(r.first_fit(16, 64), Some(192));
        assert_eq!(r.first_fit(200, 1), None);
        r.remove(100, 20).unwrap();
        r.remove(130, 120).unwrap();
        assert!(r.is_empty() && r.bytes() == 0);
    }

    #[test]
    fn replay_and_histogram() {
        let e = |alloc, offset, run| Entry { alloc, vdev: None, offset, run };
        let free = replay_free(&[e(true, 0, 0x3000), e(true, 0x8000, 0x1000), e(false, 0x1000, 0x1000)], 0x10000).unwrap();
        assert_eq!(free.iter().collect::<Vec<_>>(), [(0x1000, 0x1000), (0x3000, 0x5000), (0x9000, 0x7000)]);
        // Runs of 1, 5 and 7 units of 4K: buckets 0, 2, 2.
        let h = free.histogram(12);
        assert_eq!((h[0], h[1], h[2]), (1, 0, 2));
        // Freeing what is free, allocating what is taken, or leaving the metaslab: corrupt.
        assert!(replay_free(&[e(false, 0, 0x1000)], 0x10000).is_err());
        assert!(replay_free(&[e(true, 0, 0x1000), e(true, 0, 0x1000)], 0x10000).is_err());
        assert!(replay_free(&[e(true, 0xF000, 0x2000)], 0x10000).is_err());
        let h = Header { object: 77, length: 4096, alloc: -8192, histogram: Some(h) };
        assert_eq!(Header::parse(&h.encode()).unwrap(), h);
    }
}
