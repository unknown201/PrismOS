//! The intent log, as far as a writer that never writes one must know it: whether a
//! dataset has log records that OpenZFS would replay at its next mount.
//!
//! A dataset's object set holds a header with a pointer to the first block of a chain.
//! Each block starts with a small header (`zil_chain_t`: the pointer to the next block,
//! how many bytes are used, and the block's own checksum, salted with the checksum words
//! of the pointer that names it). OpenZFS ends a chain by pointing at a block that does
//! not verify: after a clean unmount the header usually still names one allocated block,
//! under a fresh salt, so the chain is empty although the pointer is not a hole.

use alloc::vec;

use crate::blkptr::{BlkPtr, Kind};
use crate::{DATA_START, Disks, Error, Result, fletcher, le64};

/// The checksum kind of log blocks with the header in front (`ZIO_CHECKSUM_ZILOG2`).
const CHECKSUM_ZILOG2: u8 = 9;
const CHAIN_HEADER: usize = 184;
const TAIL_MAGIC: u64 = 0x0210_da7a_b10c_7a11;

/// Whether the chain starting at `first` has no block at all (nothing to replay).
/// A chain with a first block that verifies is reported as not empty, whether or not its
/// records were replayed already: the caller refuses, it does not guess.
pub fn is_empty(disks: &mut dyn Disks, first: &BlkPtr) -> Result<bool> {
    let Kind::Stored(dvas) = &first.kind else { return Ok(first.is_hole()) };
    if first.checksum_kind != CHECKSUM_ZILOG2 {
        return Err(Error::Unsupported("an intent log in the old block format".into()));
    }
    let dva = dvas.first().ok_or(Error::Corrupt("intent log: a pointer without a copy"))?;
    if first.psize < 4096 || dva.gang {
        return Err(Error::Unsupported("an intent log block that is tiny or ganged".into()));
    }
    let mut block = vec![0u8; first.psize];
    disks.read(dva.vdev, DATA_START + dva.offset, &mut block)?;
    let used = le64(&block, 136) as usize;
    if le64(&block, 144) != TAIL_MAGIC || used < CHAIN_HEADER || used > block.len() {
        return Ok(true);
    }
    // The checksum covers the used part rounded up to 4K, with the checksum's own place
    // holding the pointer's words.
    let stored: [u64; 4] = core::array::from_fn(|i| le64(&block, 152 + i * 8));
    for (i, w) in first.checksum.iter().enumerate() {
        block[152 + i * 8..160 + i * 8].copy_from_slice(&w.to_le_bytes());
    }
    let covered = used.next_multiple_of(4096).min(block.len());
    Ok(fletcher::fletcher4(&block[..covered]) != stored)
}
