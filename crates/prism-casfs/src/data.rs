//! The data device: content-addressed chunks appended into segments.
//!
//! ```text
//! chunk = header (32 bytes) + payload, padded to whole 4 KiB blocks
//! header: chunk id prefix [16], stored length u32, raw length u32, flags u32, crc32c u32
//! ```
//!
//! The header makes the device self-describing (a recovery tool can find every chunk),
//! but names, owners and tags live only on the metadata device.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use crate::codec::{crc32c, get_u32, put_u32};
use crate::dev::BlockDev;
use crate::{BLOCK, Error, Result};

pub const HEADER: usize = 32;
/// Chunk flag: the payload is compressed (reserved).
pub const CHUNK_COMPRESSED: u32 = 1;
/// Chunk flag: the payload is encrypted (reserved, proposal Section 10.4).
pub const CHUNK_ENCRYPTED: u32 = 2;

pub fn chunk_blocks(len: usize) -> u64 {
    (HEADER + len).div_ceil(BLOCK) as u64
}

pub struct Data {
    pub dev: Box<dyn BlockDev>,
    pub seg_blocks: u64,
    pub seg_count: u64,
}

impl Data {
    /// Device block of `off` blocks into segment `seg`.
    pub fn block(&self, seg: u64, off: u64) -> u64 {
        1 + seg * self.seg_blocks + off
    }

    pub fn segments_for(dev_blocks: u64, seg_blocks: u64) -> u64 {
        dev_blocks.saturating_sub(1) / seg_blocks
    }

    pub fn write_chunk(&mut self, block: u64, id: &[u8; 32], raw: &[u8]) -> Result<()> {
        let mut b = vec![0u8; chunk_blocks(raw.len()) as usize * BLOCK];
        b[..16].copy_from_slice(&id[..16]);
        put_u32(&mut b, 16, raw.len() as u32);
        put_u32(&mut b, 20, raw.len() as u32);
        put_u32(&mut b, 24, 0);
        let crc = crc32c(&b[..28]);
        put_u32(&mut b, 28, crc);
        b[HEADER..HEADER + raw.len()].copy_from_slice(raw);
        self.dev.write(block, &b)
    }

    /// Reads a chunk back; with `verify` the payload is re-hashed against `id`.
    pub fn read_chunk(&mut self, block: u64, len: usize, id: &[u8; 32], verify: bool) -> Result<Vec<u8>> {
        let mut b = vec![0u8; chunk_blocks(len) as usize * BLOCK];
        self.dev.read(block, &mut b)?;
        if get_u32(&b, 28) != crc32c(&b[..28]) || b[..16] != id[..16] || get_u32(&b, 20) as usize != len {
            return Err(Error::Corrupt("chunk header"));
        }
        let flags = get_u32(&b, 24);
        if flags & (CHUNK_COMPRESSED | CHUNK_ENCRYPTED) != 0 {
            return Err(Error::Corrupt("chunk flags not supported yet"));
        }
        b.drain(..HEADER);
        b.truncate(len);
        if verify && blake3::hash(&b).as_bytes() != id {
            return Err(Error::Corrupt("chunk content (digest mismatch)"));
        }
        Ok(b)
    }
}
