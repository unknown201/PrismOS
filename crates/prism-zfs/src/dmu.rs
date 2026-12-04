//! Objects: a dnode describes one (its block pointers, its sizes, its bonus area), an
//! object set is an array of dnodes that is itself an object (the meta dnode).

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::blkptr::{self, BlkPtr};
use crate::{Disks, Error, Result, le64};

pub const DNODE_BYTES: usize = 512;
/// Bytes of a dnode before its block pointers.
const DNODE_HEADER: usize = 64;
/// Dnode flag: `used` counts bytes (not 512-byte sectors).
const FLAG_USED_BYTES: u8 = 1;
const FLAG_SPILL: u8 = 4;

// Object types this crate meets (dmu_object_type).
pub const OT_OBJECT_DIRECTORY: u8 = 1;
pub const OT_SPACE_MAP_HEADER: u8 = 7;
pub const OT_SPACE_MAP: u8 = 8;
pub const OT_DNODE: u8 = 10;
pub const OT_OBJSET: u8 = 11;
pub const OT_DSL_DIR: u8 = 12;
pub const OT_DSL_DATASET: u8 = 16;
pub const OT_ZNODE: u8 = 17;
pub const OT_PLAIN_FILE: u8 = 19;
pub const OT_DIRECTORY: u8 = 20;
pub const OT_MASTER_NODE: u8 = 21;
pub const OT_ZVOL: u8 = 23;
pub const OT_SA: u8 = 44;

#[derive(Debug, Clone)]
pub struct Dnode {
    /// The dnode as it is on disk; `encode` brings it up to date with the fields below.
    raw: [u8; DNODE_BYTES],
    pub object_type: u8,
    pub bonus_type: u8,
    /// log2 of an indirect block's size.
    pub(crate) indirect_shift: u8,
    pub(crate) levels: u8,
    /// Bytes per data block.
    pub block_size: usize,
    /// The highest block number the object has.
    pub max_block: u64,
    /// Bytes on disk of all the object's blocks, every copy counted.
    pub used: u64,
    pub(crate) pointers: Vec<BlkPtr>,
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
        if count == 0 || count > 3 || levels == 0 || levels > MAX_LEVELS || !(10..=17).contains(&indirect_shift) {
            return Err(Error::Corrupt("dnode: impossible shape"));
        }
        let block_size = u16::from_le_bytes([b[8], b[9]]) as usize * 512;
        // (Sizes are divided by; the largest record OpenZFS writes is 16 MiB.)
        if block_size == 0 || block_size > 16 << 20 {
            return Err(Error::Corrupt("dnode: impossible block size"));
        }
        let bonus_len = u16::from_le_bytes([b[10], b[11]]) as usize;
        let bonus_at = DNODE_HEADER + count * blkptr::SIZE;
        let bonus = b.get(bonus_at..bonus_at + bonus_len).ok_or(Error::Corrupt("dnode: bonus beyond the dnode"))?.to_vec();
        let mut pointers = Vec::with_capacity(count);
        for i in 0..count {
            pointers.push(BlkPtr::parse(&b[DNODE_HEADER + i * blkptr::SIZE..])?);
        }
        let used = if b[7] & FLAG_USED_BYTES != 0 { le64(b, 24) } else { le64(b, 24) * 512 };
        Ok(Some(Dnode { raw: b[..DNODE_BYTES].try_into().unwrap(), object_type: b[0], bonus_type: b[4], indirect_shift, levels, block_size, max_block: le64(b, 16), used, pointers, bonus }))
    }

    /// A new, empty object: one hole of `block_size` bytes, a bonus area of `bonus` (type
    /// `bonus_type`), `pointers` block pointers (1 to 3; the bonus must fit behind them).
    pub fn new(object_type: u8, block_size: usize, bonus_type: u8, bonus: Vec<u8>, pointers: usize) -> Result<Dnode> {
        if !(1..=3).contains(&pointers) || DNODE_HEADER + pointers * blkptr::SIZE + bonus.len() > DNODE_BYTES || block_size == 0 || block_size % 512 != 0 || block_size > 1 << 17 {
            return Err(Error::Corrupt("dnode: an impossible new object"));
        }
        let mut raw = [0u8; DNODE_BYTES];
        raw[0] = object_type;
        raw[1] = 17; // 128K indirect blocks, as OpenZFS makes them
        raw[3] = pointers as u8;
        raw[4] = bonus_type;
        raw[7] = FLAG_USED_BYTES;
        Ok(Dnode { raw, object_type, bonus_type, indirect_shift: 17, levels: 1, block_size, max_block: 0, used: 0, pointers: vec![BlkPtr::hole(block_size, object_type, 0, 0); pointers], bonus })
    }

    /// The dnode's 512 bytes with its current fields.
    pub fn encode(&self) -> Result<[u8; DNODE_BYTES]> {
        let mut b = self.raw;
        let count = self.pointers.len();
        let bonus_at = DNODE_HEADER + count * blkptr::SIZE;
        // A spill pointer, if the dnode has one, sits in its last 128 bytes.
        let room = DNODE_BYTES - bonus_at - if b[7] & FLAG_SPILL != 0 { blkptr::SIZE } else { 0 };
        if self.bonus.len() > room || self.block_size % 512 != 0 || self.block_size / 512 > 0xFFFF {
            return Err(Error::Corrupt("dnode: does not fit its 512 bytes"));
        }
        b[0] = self.object_type;
        b[1] = self.indirect_shift;
        b[2] = self.levels;
        b[3] = count as u8;
        b[4] = self.bonus_type;
        b[8..10].copy_from_slice(&((self.block_size / 512) as u16).to_le_bytes());
        b[10..12].copy_from_slice(&(self.bonus.len() as u16).to_le_bytes());
        b[16..24].copy_from_slice(&self.max_block.to_le_bytes());
        b[7] |= FLAG_USED_BYTES;
        b[24..32].copy_from_slice(&self.used.to_le_bytes());
        for (i, p) in self.pointers.iter().enumerate() {
            b[DNODE_HEADER + i * blkptr::SIZE..DNODE_HEADER + (i + 1) * blkptr::SIZE].copy_from_slice(&p.encode()?);
        }
        b[bonus_at..bonus_at + room].fill(0);
        b[bonus_at..bonus_at + self.bonus.len()].copy_from_slice(&self.bonus);
        Ok(b)
    }

    /// Whether the dnode has a spill block (attributes that did not fit the bonus area).
    pub fn has_spill(&self) -> bool {
        self.raw[7] & FLAG_SPILL != 0
    }

    /// The pointer to the dnode's spill block, if it has one: the dnode's last 128 bytes.
    pub fn spill(&self) -> Result<Option<BlkPtr>> {
        if !self.has_spill() {
            return Ok(None);
        }
        BlkPtr::parse(&self.raw[DNODE_BYTES - blkptr::SIZE..]).map(Some)
    }

    /// Give the dnode a spill block, or take it away. With one, the bonus area is 128
    /// bytes shorter.
    pub(crate) fn set_spill(&mut self, bp: Option<&BlkPtr>) -> Result<()> {
        match bp {
            Some(bp) => {
                self.raw[7] |= FLAG_SPILL;
                self.raw[DNODE_BYTES - blkptr::SIZE..].copy_from_slice(&bp.encode()?);
            }
            None => {
                self.raw[7] &= !FLAG_SPILL;
                self.raw[DNODE_BYTES - blkptr::SIZE..].fill(0);
            }
        }
        Ok(())
    }

    /// Dnode flag bits (accounting marks among them).
    pub fn flags(&self) -> u8 {
        self.raw[7]
    }

    pub(crate) fn set_flags(&mut self, flags: u8) {
        self.raw[7] = flags;
    }

    /// Bytes of a block at `level` (0: data).
    pub(crate) fn size_at(&self, level: u8) -> usize {
        if level == 0 { self.block_size } else { 1 << self.indirect_shift }
    }

    /// Pointers per indirect block, as a shift.
    pub(crate) fn fanout_shift(&self) -> u32 {
        (self.indirect_shift - 7) as u32
    }

    /// The pointer to block `id` at `level`, as the tree on disk has it (a hole where the
    /// tree has nothing).
    pub fn pointer(&self, disks: &mut dyn Disks, level: u8, id: u64) -> Result<BlkPtr> {
        if level >= self.levels {
            return Err(Error::Corrupt("dnode: no such level"));
        }
        let shift = self.fanout_shift();
        let hole = || BlkPtr::hole(self.size_at(level), self.object_type, level, 0);
        let span = (self.levels - 1 - level) as u32 * shift;
        let index = if span >= 64 { if id == 0 { 0 } else { u64::MAX } } else { id >> span };
        let Some(mut bp) = usize::try_from(index).ok().and_then(|i| self.pointers.get(i)).cloned() else { return Ok(hole()) };
        for at in (level..self.levels - 1).rev() {
            if bp.is_hole() {
                return Ok(hole());
            }
            let indirect = bp.read(disks)?;
            let slot = (id.checked_shr((at - level) as u32 * shift).unwrap_or(0) & ((1u64 << shift) - 1)) as usize * blkptr::SIZE;
            bp = BlkPtr::parse(indirect.get(slot..slot + blkptr::SIZE).ok_or(Error::Corrupt("indirect block: short"))?)?;
        }
        Ok(bp)
    }

    /// Data block `id` of the object (`block_size` bytes; zeros where nothing was written).
    pub fn block(&self, disks: &mut dyn Disks, id: u64) -> Result<Vec<u8>> {
        if self.block_size == 0 {
            return Err(Error::Corrupt("dnode: no block size"));
        }
        let bp = self.pointer(disks, 0, id)?;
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

/// More levels of indirect blocks than an object of 2^64 bytes needs with the smallest
/// blocks (OpenZFS's own limit is of this order).
const MAX_LEVELS: u8 = 9;

/// An object set: the pool's meta object set, or a dataset's.
#[derive(Debug, Clone)]
pub struct ObjSet {
    pub(crate) meta: Dnode,
    /// 1: the pool's meta object set, 2: a file system (ZPL), 3: a volume.
    pub kind: u64,
    /// The object set's own block (1, 2 or 4 KiB: the meta dnode, the intent log header,
    /// and in the longer forms the accounting objects).
    pub(crate) phys: Vec<u8>,
    /// The pointer it was read through.
    pub(crate) root: BlkPtr,
}

impl ObjSet {
    /// The object set a block pointer (an uberblock's root, or a dataset's) names.
    pub fn open(disks: &mut dyn Disks, bp: &BlkPtr) -> Result<ObjSet> {
        let block = bp.read(disks)?;
        if block.len() < 1024 {
            return Err(Error::Corrupt("object set: short"));
        }
        let meta = Dnode::parse(&block)?.ok_or(Error::Corrupt("object set: no meta dnode"))?;
        Ok(ObjSet { meta, kind: le64(&block, 704), phys: block, root: bp.clone() })
    }

    /// Object `id` of the set.
    pub fn object(&self, disks: &mut dyn Disks, id: u64) -> Result<Dnode> {
        let at = id.checked_mul(DNODE_BYTES as u64).ok_or(Error::Corrupt("an object number beyond any object set"))?;
        let raw = self.meta.read(disks, at, DNODE_BYTES)?;
        Dnode::parse(&raw)?.ok_or(Error::Io(format!("object {id} does not exist")))
    }

    /// The dataset's intent log header as it is in the object set (`zil_header_t`).
    pub fn intent_log_header(&self) -> &[u8] {
        &self.phys[DNODE_BYTES..DNODE_BYTES + crate::zil::HEADER_BYTES]
    }

    /// The first block of the dataset's intent log, from the header in the object set: a
    /// hole unless synchronous writes are waiting to be replayed (or were never claimed).
    pub fn intent_log(&self) -> Result<BlkPtr> {
        // zil_header: claim txg, replay sequence, then the log's block pointer.
        BlkPtr::parse(&self.phys[DNODE_BYTES + 16..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_dnode_encodes_and_parses_back() {
        let bonus = vec![7u8; 168];
        let mut d = Dnode::new(OT_PLAIN_FILE, 4096, OT_SA, bonus.clone(), 1).unwrap();
        d.max_block = 5;
        d.used = 12345 * 512;
        let raw = d.encode().unwrap();
        let back = Dnode::parse(&raw).unwrap().unwrap();
        assert_eq!((back.object_type, back.bonus_type, back.block_size, back.max_block, back.used, back.levels), (OT_PLAIN_FILE, OT_SA, 4096, 5, 12345 * 512, 1));
        assert_eq!(back.bonus, bonus);
        assert_eq!(back.encode().unwrap(), raw);
        assert!(back.pointers[0].is_hole());
        // A bonus that does not fit behind three pointers is refused.
        assert!(Dnode::new(OT_SPACE_MAP, 4096, OT_SPACE_MAP_HEADER, vec![0; 320], 1).is_ok());
        assert!(Dnode::new(OT_SPACE_MAP, 4096, OT_SPACE_MAP_HEADER, vec![0; 320], 3).is_err());
        // An empty slot is no object.
        assert!(Dnode::parse(&[0u8; 512]).unwrap().is_none());
    }

    /// Shapes no object has are refused where the dnode is read (a block size of zero
    /// would be divided by; levels beyond any tree would be shifted by).
    #[test]
    fn a_dnode_of_an_impossible_shape_is_refused() {
        let raw = Dnode::new(OT_PLAIN_FILE, 4096, OT_SA, vec![7u8; 168], 1).unwrap().encode().unwrap();
        let with = |at: usize, bytes: &[u8]| {
            let mut b = raw.to_vec();
            b[at..at + bytes.len()].copy_from_slice(bytes);
            Dnode::parse(&b)
        };
        assert!(with(8, &[0, 0]).is_err(), "block size 0");
        assert!(with(8, &[0x01, 0x80]).is_err(), "block size beyond 16 MiB");
        assert!(with(2, &[10]).is_err(), "ten levels");
        assert!(with(2, &[0]).is_err(), "no level");
        assert!(with(2, &[9]).is_ok());
        // The deepest tree there is: reading any block of it shifts by no more than 63.
        let deep = with(2, &[9]).unwrap().unwrap();
        struct None;
        impl crate::Disks for None {
            fn read(&mut self, _: u64, _: u64, _: &mut [u8]) -> Result<()> {
                Err(Error::Io("no disk".into()))
            }
        }
        assert!(deep.pointer(&mut None, 0, u64::MAX).unwrap().is_hole());
        assert_eq!(deep.read(&mut None, 1 << 40, 16).unwrap(), vec![0u8; 16]);
    }
}
