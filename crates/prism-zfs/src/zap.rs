//! ZAP objects: ZFS's name-to-value tables (directories, the pool's object directory,
//! dataset children, attribute registries). Two forms: a micro ZAP is one block of fixed
//! 64-byte entries each holding one number; a fat ZAP is a header block and leaf blocks of
//! chained 24-byte chunks.
//!
//! Every entry is read (`entries`); a lookup scans them. A reader that serves directory
//! listings needs the whole table anyway, and it keeps this free of ZFS's hash function.

use alloc::string::String;
use alloc::vec::Vec;

use crate::dmu::Dnode;
use crate::{Disks, Error, Result, le64};

const BLOCK_MICRO: u64 = 1 << 63 | 3;
const BLOCK_HEADER: u64 = 1 << 63 | 1;
const BLOCK_LEAF: u64 = 1 << 63;
const LEAF_MAGIC: u32 = 0x2AB1_EAF;
const CHUNK_ENTRY: u8 = 252;
const CHUNK_END: u16 = 0xFFFF;

/// An entry: its name, and its value as integers of `width` bytes each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub width: u8,
    pub values: Vec<u64>,
    /// In a fat ZAP: the name's hash as the leaf records it. Entries whose hashes are
    /// equal are told apart by `cd`.
    pub hash: u64,
    pub cd: u32,
}

/// ZFS's name hash: CRC-64 (the ECMA polynomial, reflected) started from the object's
/// salt, of which the top 28 bits are kept.
pub fn hash(salt: u64, name: &[u8]) -> u64 {
    let mut h = salt;
    for &c in name {
        let mut t = (h ^ c as u64) & 0xFF;
        for _ in 0..8 {
            t = (t >> 1) ^ (0u64.wrapping_sub(t & 1) & 0xC96C_5795_D787_0F42);
        }
        h = (h >> 8) ^ t;
    }
    h & !((1u64 << (64 - 28)) - 1)
}

/// The salt of a ZAP object (it seeds `hash`), from its first block.
pub fn salt(first_block: &[u8]) -> Result<u64> {
    match le64(first_block, 0) {
        BLOCK_MICRO => Ok(le64(first_block, 8)),
        BLOCK_HEADER => Ok(le64(first_block, 80)),
        _ => Err(Error::Corrupt("zap: not a ZAP object")),
    }
}

impl Entry {
    /// The first (usually the only) number of the value.
    pub fn number(&self) -> u64 {
        self.values.first().copied().unwrap_or(0)
    }
}

/// Longest name a micro ZAP entry holds (50 bytes with its NUL).
pub const MICRO_NAME_MAX: usize = 49;

fn micro_name(entry: &[u8]) -> &[u8] {
    let end = entry[14..64].iter().position(|&b| b == 0).unwrap_or(50);
    &entry[14..14 + end]
}

/// Add `name` = `value` to a micro ZAP's block. False: the block is full (the caller
/// grows it, or converts the object). A name already there is an error.
pub fn micro_add(block: &mut [u8], name: &str, value: u64) -> Result<bool> {
    if le64(block, 0) != BLOCK_MICRO {
        return Err(Error::Corrupt("zap: not a micro ZAP"));
    }
    if name.is_empty() || name.len() > MICRO_NAME_MAX || name.as_bytes().contains(&0) {
        return Err(Error::Unsupported("a name too long for a micro ZAP".into()));
    }
    let salt = le64(block, 8);
    let h = hash(salt, name.as_bytes());
    // Entries with the same hash are told apart by a number: take the lowest unused.
    let (mut free, mut taken) = (None, Vec::new());
    for (i, e) in block[64..].chunks_exact(64).enumerate() {
        if e[14] == 0 {
            free = free.or(Some(i));
            continue;
        }
        if micro_name(e) == name.as_bytes() {
            return Err(Error::Io(alloc::format!("{name:?} exists already")));
        }
        if hash(salt, micro_name(e)) == h {
            taken.push(u32::from_le_bytes(e[8..12].try_into().unwrap()));
        }
    }
    let Some(slot) = free else { return Ok(false) };
    let cd = (0u32..).find(|c| !taken.contains(c)).unwrap();
    let e = &mut block[64 + slot * 64..128 + slot * 64];
    e.fill(0);
    e[0..8].copy_from_slice(&value.to_le_bytes());
    e[8..12].copy_from_slice(&cd.to_le_bytes());
    e[14..14 + name.len()].copy_from_slice(name.as_bytes());
    Ok(true)
}

/// The value of `name` in a micro ZAP's block.
pub fn micro_get(block: &[u8], name: &str) -> Option<u64> {
    block[64..].chunks_exact(64).find(|e| e[14] != 0 && micro_name(e) == name.as_bytes()).map(|e| le64(e, 0))
}

/// Set the value of `name` in a micro ZAP's block; false if it has no such entry.
pub fn micro_set(block: &mut [u8], name: &str, value: u64) -> bool {
    for e in block[64..].chunks_exact_mut(64) {
        if e[14] != 0 && micro_name(e) == name.as_bytes() {
            e[0..8].copy_from_slice(&value.to_le_bytes());
            return true;
        }
    }
    false
}

/// Remove `name` from a micro ZAP's block; false if it has no such entry.
pub fn micro_remove(block: &mut [u8], name: &str) -> bool {
    for e in block[64..].chunks_exact_mut(64) {
        if e[14] != 0 && micro_name(e) == name.as_bytes() {
            e.fill(0);
            return true;
        }
    }
    false
}

/// Whether a ZAP object's first block is a micro ZAP's.
pub fn is_micro(first_block: &[u8]) -> bool {
    le64(first_block, 0) == BLOCK_MICRO
}

/// Bytes of a chunk chain in a leaf: `len` bytes starting at chunk `first`.
fn chain(leaf: &[u8], chunks_at: usize, count: usize, first: u16, len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    let mut next = first;
    while out.len() < len {
        if next == CHUNK_END || next as usize >= count {
            return Err(Error::Corrupt("zap: a chunk chain ends early"));
        }
        let c = &leaf[chunks_at + next as usize * 24..chunks_at + next as usize * 24 + 24];
        let take = (len - out.len()).min(21);
        out.extend_from_slice(&c[1..1 + take]);
        next = u16::from_le_bytes([c[22], c[23]]);
    }
    Ok(out)
}

fn leaf_entries(leaf: &[u8], out: &mut Vec<Entry>) -> Result<()> {
    // After the 48-byte header: a hash table of 2-byte chunk numbers, then the chunks.
    let hash_entries = leaf.len() >> 5;
    let chunks_at = 48 + hash_entries * 2;
    let count = (leaf.len() - chunks_at) / 24;
    for i in 0..count {
        let c = &leaf[chunks_at + i * 24..chunks_at + i * 24 + 24];
        if c[0] != CHUNK_ENTRY {
            continue;
        }
        let width = c[1];
        let (name_chunk, name_len) = (u16::from_le_bytes([c[4], c[5]]), u16::from_le_bytes([c[6], c[7]]) as usize);
        let (value_chunk, value_count) = (u16::from_le_bytes([c[8], c[9]]), u16::from_le_bytes([c[10], c[11]]) as usize);
        if !matches!(width, 1 | 2 | 4 | 8) || name_len == 0 {
            return Err(Error::Corrupt("zap: an impossible entry"));
        }
        let mut name = chain(leaf, chunks_at, count, name_chunk, name_len)?;
        name.pop(); // the terminating NUL
        let raw = chain(leaf, chunks_at, count, value_chunk, value_count * width as usize)?;
        // Values are stored big-endian whatever the pool's byte order.
        let values = raw.chunks_exact(width as usize).map(|v| v.iter().fold(0u64, |n, b| n << 8 | *b as u64)).collect();
        out.push(Entry { name: String::from_utf8_lossy(&name).into_owned(), width, values, hash: le64(c, 16), cd: u32::from_le_bytes(c[12..16].try_into().unwrap()) });
    }
    Ok(())
}

/// Every entry of the ZAP object `dnode`.
pub fn entries(disks: &mut dyn Disks, dnode: &Dnode) -> Result<Vec<Entry>> {
    entries_from(dnode.max_block, &mut |id| dnode.block(disks, id))
}

/// Every entry of a ZAP object given its highest block number and a way to get a block.
/// The most blocks a table is walked through: at 16 KiB a block, a table of 16 GiB, more
/// than a folder of a hundred million names. An object that claims more blocks (the
/// number is the disk's word) is refused, not walked.
pub const MAX_BLOCKS: u64 = 1 << 20;

#[cfg(test)]
mod bound_tests {
    use super::*;

    /// A table object that claims every block there could be is refused before any is
    /// read (it used to be walked block by block).
    #[test]
    fn a_table_of_too_many_blocks_is_not_walked() {
        let mut header = alloc::vec![0u8; 16384];
        header[..8].copy_from_slice(&BLOCK_HEADER.to_le_bytes());
        let mut read = 0u64;
        let got = entries_from(u64::MAX, &mut |id| {
            read += 1;
            assert!(id == 0, "block {id} was read");
            Ok(header.clone())
        });
        assert!(matches!(got, Err(Error::Unsupported(_))) && read == 1);
        assert!(crate::fatzap::number_keys(u64::MAX, &mut |_| Err(Error::Io("read".into()))).is_err());
    }
}

pub(crate) fn bounded(max_block: u64) -> Result<u64> {
    if max_block > MAX_BLOCKS {
        return Err(Error::Unsupported("a table of more blocks than are walked".into()));
    }
    Ok(max_block)
}

pub fn entries_from(max_block: u64, block: &mut dyn FnMut(u64) -> Result<Vec<u8>>) -> Result<Vec<Entry>> {
    let first = block(0)?;
    let mut out = Vec::new();
    match le64(&first, 0) {
        BLOCK_MICRO => {
            for e in first[64..].chunks_exact(64) {
                if e[14] == 0 {
                    continue;
                }
                let end = e[14..64].iter().position(|&b| b == 0).unwrap_or(50);
                out.push(Entry { name: String::from_utf8_lossy(&e[14..14 + end]).into_owned(), width: 8, values: alloc::vec![le64(e, 0)], hash: 0, cd: u32::from_le_bytes(e[8..12].try_into().unwrap()) });
            }
        }
        BLOCK_HEADER => {
            // Every other block is a leaf or part of the pointer table; leaves say so.
            for id in 1..=bounded(max_block)? {
                let block = block(id)?;
                if le64(&block, 0) == BLOCK_LEAF && u32::from_le_bytes(block[24..28].try_into().unwrap()) == LEAF_MAGIC {
                    leaf_entries(&block, &mut out)?;
                }
            }
        }
        _ => return Err(Error::Corrupt("zap: not a ZAP object")),
    }
    Ok(out)
}

/// The entry called `name`, if the object has one.
pub fn lookup(disks: &mut dyn Disks, dnode: &Dnode, name: &str) -> Result<Option<Entry>> {
    Ok(entries(disks, dnode)?.into_iter().find(|e| e.name == name))
}
