//! Where things are on the two devices, and the superblock / data header formats.
//!
//! Metadata device (4 KiB blocks):
//!
//! ```text
//! 0          superblock A
//! 1          superblock B
//! 2..        intent log (ILOG blocks)
//! then       bitmap region A, bitmap region B (one bit per page)
//! then       pages: B+tree nodes
//! ```
//!
//! Data device: block 0 is the header, segments follow from block 1.

use alloc::vec;
use alloc::vec::Vec;

use crate::codec::{Dec, Enc, crc32c, get_u32, put_u32};
use crate::pages::PageAlloc;
use crate::{BLOCK, Error, Result};

pub const META_MAGIC: &[u8; 8] = b"PRSMMET1";
pub const DATA_MAGIC: &[u8; 8] = b"PRSMDAT1";
pub const VERSION: u32 = 1;

/// Superblock flag: chunk payloads are encrypted (proposal Section 10.4; not yet used).
pub const FLAG_ENCRYPTED: u32 = 1;

/// Counters kept in the superblock: the next id of each kind.
pub const CTR_NODE: usize = 0;
pub const CTR_OBJECT: usize = 1;
pub const CTR_CHUNK: usize = 2;
pub const CTR_TAG: usize = 3;
pub const CTR_SET: usize = 4;
pub const CTR_FOLDER: usize = 5;
pub const CTR_ATTR: usize = 6;
pub const CTR_HISTORY: usize = 7;
/// Snapshot ids share the history counter (both only need to be unique).
pub const CTR_SNAPSHOT: usize = CTR_HISTORY;
pub const COUNTERS: usize = 8;

/// The chunker's sizes for one profile (bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkProfile {
    pub min: u32,
    pub avg: u32,
    pub max: u32,
}

impl ChunkProfile {
    /// A profile from its average: min a quarter, max four times (proposal Section 4).
    pub fn from_avg(avg: u32) -> Result<ChunkProfile> {
        if !avg.is_power_of_two() || !(16 << 10..=4 << 20).contains(&avg) {
            return Err(Error::Invalid("chunk size (a power of two from 16k to 4m)"));
        }
        Ok(ChunkProfile { min: avg / 4, avg, max: avg * 4 })
    }

    pub const DEFAULT: ChunkProfile = ChunkProfile { min: 128 << 10, avg: 512 << 10, max: 2 << 20 };
}

/// Where each region of the metadata device is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetaLayout {
    pub ilog_first: u64,
    pub ilog_blocks: u64,
    pub bitmap: [u64; 2],
    pub bitmap_blocks: u64,
    pub pages_first: u64,
    pub pages_count: u64,
}

impl MetaLayout {
    pub fn for_blocks(blocks: u64) -> Result<MetaLayout> {
        if blocks < 512 {
            return Err(Error::Invalid("metadata device too small (2 MiB minimum)"));
        }
        let ilog_blocks = (blocks / 64).clamp(64, 16384);
        let ilog_first = 2;
        let rest = blocks - ilog_first - ilog_blocks;
        // Two bitmap regions of b blocks each cover the pages left after them.
        let mut b = PageAlloc::bitmap_blocks(rest);
        while PageAlloc::bitmap_blocks(rest - 2 * b) < b {
            b -= 1;
        }
        let pages_first = ilog_first + ilog_blocks + 2 * b;
        Ok(MetaLayout {
            ilog_first,
            ilog_blocks,
            bitmap: [ilog_first + ilog_blocks, ilog_first + ilog_blocks + b],
            bitmap_blocks: b,
            pages_first,
            pages_count: blocks - pages_first,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superblock {
    pub flags: u32,
    pub pool_id: [u8; 16],
    pub generation: u64,
    pub root: u64,
    pub layout: MetaLayout,
    pub ctr: [u64; COUNTERS],
    pub seg_blocks: u64,
    pub seg_count: u64,
    pub open_seg: u64,
    pub open_off: u64,
    pub profile: ChunkProfile,
    pub time: u64,
    /// The pool key sealed under the operator's key (all zero until encryption is on).
    pub sealed_key: [u8; 96],
}

const SB_SUM: usize = BLOCK - 32;

impl Superblock {
    pub fn encode(&self) -> Vec<u8> {
        let l = &self.layout;
        let mut e = Enc::new()
            .raw(META_MAGIC)
            .u32(VERSION)
            .u32(self.flags)
            .raw(&self.pool_id)
            .u64(self.generation)
            .u64(self.root)
            .u64(l.ilog_first)
            .u64(l.ilog_blocks)
            .u64(l.bitmap[0])
            .u64(l.bitmap[1])
            .u64(l.bitmap_blocks)
            .u64(l.pages_first)
            .u64(l.pages_count);
        for c in self.ctr {
            e = e.u64(c);
        }
        let mut b = e
            .u64(self.seg_blocks)
            .u64(self.seg_count)
            .u64(self.open_seg)
            .u64(self.open_off)
            .u32(self.profile.min)
            .u32(self.profile.avg)
            .u32(self.profile.max)
            .u64(self.time)
            .raw(&self.sealed_key)
            .done();
        b.resize(BLOCK, 0);
        let sum = blake3::hash(&b[..SB_SUM]);
        b[SB_SUM..].copy_from_slice(sum.as_bytes());
        b
    }

    /// `None` for a block that is not a valid superblock (never written, torn, foreign).
    pub fn decode(b: &[u8]) -> Option<Superblock> {
        if &b[..8] != META_MAGIC || blake3::hash(&b[..SB_SUM]).as_bytes() != &b[SB_SUM..BLOCK] {
            return None;
        }
        let mut d = Dec::new(&b[8..SB_SUM]);
        let f = |d: &mut Dec| -> Result<Superblock> {
            if d.u32()? != VERSION {
                return Err(Error::Corrupt("superblock version"));
            }
            let flags = d.u32()?;
            let pool_id = d.take(16)?.try_into().unwrap();
            let generation = d.u64()?;
            let root = d.u64()?;
            let layout = MetaLayout {
                ilog_first: d.u64()?,
                ilog_blocks: d.u64()?,
                bitmap: [d.u64()?, d.u64()?],
                bitmap_blocks: d.u64()?,
                pages_first: d.u64()?,
                pages_count: d.u64()?,
            };
            let mut ctr = [0; COUNTERS];
            for c in ctr.iter_mut() {
                *c = d.u64()?;
            }
            Ok(Superblock {
                flags,
                pool_id,
                generation,
                root,
                layout,
                ctr,
                seg_blocks: d.u64()?,
                seg_count: d.u64()?,
                open_seg: d.u64()?,
                open_off: d.u64()?,
                profile: ChunkProfile { min: d.u32()?, avg: d.u32()?, max: d.u32()? },
                time: d.u64()?,
                sealed_key: d.take(96)?.try_into().unwrap(),
            })
        };
        f(&mut d).ok()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataHeader {
    pub pool_id: [u8; 16],
    pub seg_blocks: u64,
    pub seg_count: u64,
    pub profile: ChunkProfile,
    pub created: u64,
}

impl DataHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Enc::new()
            .raw(DATA_MAGIC)
            .u32(VERSION)
            .raw(&self.pool_id)
            .u64(self.seg_blocks)
            .u64(self.seg_count)
            .u32(self.profile.min)
            .u32(self.profile.avg)
            .u32(self.profile.max)
            .u64(self.created)
            .done();
        b.resize(BLOCK, 0);
        let crc = crc32c(&b[..BLOCK - 4]);
        put_u32(&mut b, BLOCK - 4, crc);
        b
    }

    pub fn decode(b: &[u8]) -> Result<DataHeader> {
        if &b[..8] != DATA_MAGIC {
            return Err(Error::Corrupt("data header (not a CasFS data partition)"));
        }
        if get_u32(b, BLOCK - 4) != crc32c(&b[..BLOCK - 4]) {
            return Err(Error::Corrupt("data header checksum"));
        }
        let mut d = Dec::new(&b[8..]);
        if d.u32()? != VERSION {
            return Err(Error::Corrupt("data header version"));
        }
        Ok(DataHeader {
            pool_id: d.take(16)?.try_into().unwrap(),
            seg_blocks: d.u64()?,
            seg_count: d.u64()?,
            profile: ChunkProfile { min: d.u32()?, avg: d.u32()?, max: d.u32()? },
            created: d.u64()?,
        })
    }
}

pub fn zero_block() -> Vec<u8> {
    vec![0; BLOCK]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_fit() {
        for blocks in [512u64, 4096, 65536, 1 << 20, 5 << 20] {
            let l = MetaLayout::for_blocks(blocks).unwrap();
            assert!(PageAlloc::bitmap_blocks(l.pages_count) <= l.bitmap_blocks);
            assert_eq!(l.pages_first + l.pages_count, blocks);
        }
    }

    #[test]
    fn superblock_round_trip_and_damage() {
        let sb = Superblock {
            flags: 0,
            pool_id: [3; 16],
            generation: 9,
            root: 1234,
            layout: MetaLayout::for_blocks(65536).unwrap(),
            ctr: [1, 2, 3, 4, 5, 6, 7, 8],
            seg_blocks: 8192,
            seg_count: 10,
            open_seg: 2,
            open_off: 77,
            profile: ChunkProfile::DEFAULT,
            time: 42,
            sealed_key: [0; 96],
        };
        let mut b = sb.encode();
        assert_eq!(Superblock::decode(&b).unwrap(), sb);
        b[100] ^= 1;
        assert!(Superblock::decode(&b).is_none());
    }
}
