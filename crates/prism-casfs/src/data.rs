//! The data device: content-addressed chunks appended into segments.
//!
//! ```text
//! chunk = header (32 bytes) + payload, padded to whole 4 KiB blocks
//! header: id prefix [16], stored length u32, raw length u32, flags u32, crc32c u32
//! ```
//!
//! The id is the content's BLAKE3, or a keyed id when the pool is encrypted (then the
//! payload is ciphertext with its tag). The header makes the device self-describing (a
//! recovery tool can find every chunk), but names, owners and tags live only on the
//! metadata device.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use crate::codec::{crc32c, get_u32, put_u32};
use crate::dev::BlockDev;
use crate::{BLOCK, Error, Result};

pub const HEADER: usize = 32;
/// Chunk flag: the payload is compressed (reserved).
pub const CHUNK_COMPRESSED: u32 = 1;
/// Chunk flag: the payload is encrypted (`crypt.rs`).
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

    /// Writes a chunk: its header id, the bytes as stored (encrypted or not), the content
    /// length and flags.
    pub fn write_chunk(&mut self, block: u64, id: &[u8; 32], stored: &[u8], raw_len: usize, flags: u32) -> Result<()> {
        let mut b = vec![0u8; chunk_blocks(stored.len()) as usize * BLOCK];
        b[..16].copy_from_slice(&id[..16]);
        put_u32(&mut b, 16, stored.len() as u32);
        put_u32(&mut b, 20, raw_len as u32);
        put_u32(&mut b, 24, flags);
        let crc = crc32c(&b[..28]);
        put_u32(&mut b, 28, crc);
        b[HEADER..HEADER + stored.len()].copy_from_slice(stored);
        self.dev.write(block, &b)
    }

    /// Moves `blocks` blocks verbatim (the cleaner: a chunk's bytes do not depend on where
    /// it is stored, encrypted or not).
    pub fn copy_blocks(&mut self, from: u64, to: u64, blocks: u64) -> Result<()> {
        let mut b = vec![0u8; blocks as usize * BLOCK];
        self.dev.read(from, &mut b)?;
        self.dev.write(to, &b)
    }

    /// Reads a chunk's stored bytes back, checking its header against `id` and the length.
    pub fn read_chunk(&mut self, block: u64, stored_len: usize, id: &[u8; 32]) -> Result<Vec<u8>> {
        let mut b = vec![0u8; chunk_blocks(stored_len) as usize * BLOCK];
        self.dev.read(block, &mut b)?;
        if get_u32(&b, 28) != crc32c(&b[..28]) || b[..16] != id[..16] || get_u32(&b, 16) as usize != stored_len {
            return Err(Error::Corrupt("chunk header"));
        }
        if get_u32(&b, 24) & CHUNK_COMPRESSED != 0 {
            return Err(Error::Corrupt("compressed chunks are not supported yet"));
        }
        b.drain(..HEADER);
        b.truncate(stored_len);
        Ok(b)
    }
}
