//! Objects: a dnode describes one (its block pointers, its sizes, its bonus area), an
//! object set is an array of dnodes that is itself an object (the meta dnode).

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::blkptr::{self, BlkPtr};
use crate::{Disks, Error, Result, le64};

pub const DNODE_BYTES: usize = 512;

// Object types this reader meets (dmu_object_type).
pub const OT_DSL_DIR: u8 = 12;
pub const OT_DSL_DATASET: u8 = 16;
pub const OT_ZNODE: u8 = 17;
pub const OT_PLAIN_FILE: u8 = 19;
pub const OT_DIRECTORY: u8 = 20;
pub const OT_SA: u8 = 44;

#[derive(Debug, Clone)]
pub struct Dnode {
    pub object_type: u8,
    pub bonus_type: u8,
    /// log2 of an indirect block's size.
    indirect_shift: u8,
    levels: u8,
    /// Bytes per data block.
    pub block_size: usize,
    /// The highest block number the object has.
    pub max_block: u64,
    pointers: Vec<BlkPtr>,
    pub bonus: Vec<u8>,
}

impl Dnode {
    /// Decode a dnode (its 512 bytes). An unallocated slot (type 0) is None.
    pub fn parse(b: &[u8]) -> Result<Option<Dnode>> {
        if b.len() < DNODE_BYTES {
            return Err(Error::Corrupt("dnode: short"));
        }
        if b[0] == 0 {
            return Ok(None);
        }
        let (indirect_shift, levels, count) = (b[1], b[2], b[3] as usize);
        if b[12] != 0 {
            return Err(Error::Unsupported("a dnode larger than 512 bytes (large_dnode)".into()));
        }
        if count == 0 || count > 3 || levels == 0 || !(10..=17).contains(&indirect_shift) {
            return Err(Error::Corrupt("dnode: impossible shape"));
        }
        let block_size = u16::from_le_bytes([b[8], b[9]]) as usize * 512;
        let bonus_len = u16::from_le_bytes([b[10], b[11]]) as usize;
        let bonus_at = 64 + count * blkptr::SIZE;
        let bonus = b.get(bonus_at..bonus_at + bonus_len).ok_or(Error::Corrupt("dnode: bonus beyond the dnode"))?.to_vec();
        let mut pointers = Vec::with_capacity(count);
        for i in 0..count {
            pointers.push(BlkPtr::parse(&b[64 + i * blkptr::SIZE..])?);
        }
        Ok(Some(Dnode { object_type: b[0], bonus_type: b[4], indirect_shift, levels, block_size, max_block: le64(b, 16), pointers, bonus }))
    }

    /// Data block `id` of the object (`block_size` bytes; zeros where nothing was written).
    pub fn block(&self, disks: &mut dyn Disks, id: u64) -> Result<Vec<u8>> {
        if self.block_size == 0 {
            return Err(Error::Corrupt("dnode: no block size"));
        }
        // Pointers per indirect block, as a shift.
        let shift = (self.indirect_shift - 7) as u32;
        let top = (self.levels as u32 - 1) * shift;
        let index = if top >= 64 { 0 } else { id >> top };
        let Some(mut bp) = self.pointers.get(index as usize).cloned() else { return Ok(vec![0; self.block_size]) };
        for level in (0..self.levels as u32 - 1).rev() {
            if bp.is_hole() {
                return Ok(vec![0; self.block_size]);
            }
            let indirect = bp.read(disks)?;
            let at = ((id >> (level * shift)) & ((1u64 << shift) - 1)) as usize * blkptr::SIZE;
            bp = BlkPtr::parse(indirect.get(at..at + blkptr::SIZE).ok_or(Error::Corrupt("indirect block: short"))?)?;
        }
        if bp.is_hole() {
            return Ok(vec![0; self.block_size]);
        }
        let mut data = bp.read(disks)?;
        // A block may be stored shorter than the object's block size (its tail is zeros).
        data.resize(self.block_size, 0);
        Ok(data)
    }

    /// `len` bytes of the object's contents from byte `offset`.
    pub fn read(&self, disks: &mut dyn Disks, offset: u64, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut at = offset;
        while out.len() < len {
            let block = self.block(disks, at / self.block_size as u64)?;
            let within = (at % self.block_size as u64) as usize;
            let take = (self.block_size - within).min(len - out.len());
            out.extend_from_slice(&block[within..within + take]);
            at += take as u64;
        }
        Ok(out)
    }
}

/// An object set: the pool's meta object set, or a dataset's.
#[derive(Debug, Clone)]
pub struct ObjSet {
    meta: Dnode,
    /// 1: the pool's meta object set, 2: a file system (ZPL), 3: a volume.
    pub kind: u64,
}

impl ObjSet {
    /// The object set a block pointer (an uberblock's root, or a dataset's) names.
    pub fn open(disks: &mut dyn Disks, bp: &BlkPtr) -> Result<ObjSet> {
        let block = bp.read(disks)?;
        if block.len() < 1024 {
            return Err(Error::Corrupt("object set: short"));
        }
        let meta = Dnode::parse(&block)?.ok_or(Error::Corrupt("object set: no meta dnode"))?;
        Ok(ObjSet { meta, kind: le64(&block, 704) })
    }

    /// Object `id` of the set.
    pub fn object(&self, disks: &mut dyn Disks, id: u64) -> Result<Dnode> {
        let raw = self.meta.read(disks, id * DNODE_BYTES as u64, DNODE_BYTES)?;
        Dnode::parse(&raw)?.ok_or(Error::Io(format!("object {id} does not exist")))
    }
}
