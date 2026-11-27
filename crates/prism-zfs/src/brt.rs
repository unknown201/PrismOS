//! The block reference table (feature `block_cloning`): which blocks more than one file
//! shares, because one was copied by reference (`cp --reflink`, `copy_file_range`).
//!
//! Per vdev the MOS has an object named `com.fudosecurity:brt:vdev:<n>`. Its bonus area
//! names a table (a ZAP whose keys are 64-bit numbers) from a block's byte offset on the
//! vdev to the number of references it has *beyond the first*; its data counts the
//! entries (shared blocks) per stretch of the vdev, so that most lookups need no table. A block
//! with an entry is not freed when a file lets go of it: the entry's count goes down, and
//! only a block without an entry is really freed.

use alloc::collections::BTreeMap;
use alloc::format;

use crate::fatzap;
use crate::pool::Pool;
use crate::{Disks, Error, Result, le64};

/// A vdev's table: where it is, and (once read) its entries.
#[derive(Debug, Clone)]
pub struct Table {
    /// The object with the per-stretch counts, the bytes of vdev each count covers, and
    /// the object holding the entries.
    pub counts: u64,
    pub stretch: u64,
    pub entries: u64,
    /// What the table's header says: how many blocks are shared, their bytes, and the
    /// bytes sharing saves (a block's bytes once per reference beyond the first).
    pub total: u64,
    pub used_bytes: u64,
    pub saved_bytes: u64,
    /// offset -> references beyond the first; read on first need.
    pub loaded: Option<BTreeMap<u64, u64>>,
}

impl Table {
    /// The table of `vdev`, if the pool has one with anything in it.
    pub fn open(pool: &Pool, disks: &mut dyn Disks, vdev: u64) -> Result<Option<Table>> {
        let Some(entry) = pool.table(disks, 1)?.into_iter().find(|e| e.name == format!("com.fudosecurity:brt:vdev:{vdev}")) else { return Ok(None) };
        let bonus = pool.mos_object(disks, entry.number())?.bonus;
        if bonus.len() < 40 || le64(&bonus, 32) == 0 {
            return Err(Error::Corrupt("block reference table: short"));
        }
        // (entries table, size, byte order, total count, bytes per stretch, ...)
        if le64(&bonus, 24) == 0 || le64(&bonus, 0) == 0 {
            return Ok(None);
        }
        let word = |at: usize| bonus.get(at..at + 8).map_or(0, |b| le64(b, 0));
        Ok(Some(Table { counts: entry.number(), stretch: le64(&bonus, 32), entries: le64(&bonus, 0), total: word(24), used_bytes: word(40), saved_bytes: word(48), loaded: None }))
    }

    /// Every entry: offset -> references beyond the first.
    pub fn all(&mut self, pool: &Pool, disks: &mut dyn Disks) -> Result<&BTreeMap<u64, u64>> {
        if self.loaded.is_none() {
            let dnode = pool.mos_object(disks, self.entries)?;
            let pairs = fatzap::number_keys(dnode.max_block, &mut |id| dnode.block(disks, id))?;
            self.loaded = Some(pairs.into_iter().collect());
        }
        Ok(self.loaded.as_ref().unwrap())
    }

    /// How many references beyond the first the block at `offset` has (0: it is not
    /// shared, freeing it frees it).
    pub fn extra_references(&mut self, pool: &Pool, disks: &mut dyn Disks, offset: u64) -> Result<u64> {
        if self.loaded.is_none() {
            // The count for the block's stretch says whether to look at all.
            let counts = pool.mos_object(disks, self.counts)?;
            let at = offset / self.stretch * 2;
            if at + 2 > (counts.max_block + 1) * counts.block_size as u64 || counts.read(disks, at, 2)? == [0, 0] {
                return Ok(0);
            }
        }
        Ok(self.all(pool, disks)?.get(&offset).copied().unwrap_or(0))
    }
}
