//! The write path's core: objects whose blocks are changed in memory and written out
//! copy-on-write, object sets of such objects, and the writer that commits a transaction
//! group (space maps, the meta object set, the uberblock).
//!
//! Nothing here overwrites a block the pool's current uberblock can reach: new blocks go
//! to space the space maps call free, and the uberblock written last is the commit.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::allocator::Allocator;
use crate::blkptr::{self, BlkPtr, Kind};
use crate::dmu::{self, DNODE_BYTES, Dnode, ObjSet};
use crate::label::{self, Uberblock};
use crate::pool::Pool;
use crate::spacemap::{self, Batch, Header};
use crate::space::LogMap;
use crate::{DATA_START, Disks, DisksMut, Error, Result, fatzap, fletcher, le64, lz4, zap};

/// Space charged for blocks born, less blocks freed: bytes on disk (every copy), stored
/// bytes, and "uncompressed" bytes as OpenZFS counts them (logical for file data, stored
/// for metadata).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub used: i64,
    pub compressed: i64,
    pub uncompressed: i64,
}

impl Usage {
    fn count(&mut self, bp: &BlkPtr, sign: i64) {
        match bp.kind {
            Kind::Stored(_) => {
                self.used += sign * bp.asize() as i64;
                self.compressed += sign * bp.psize as i64;
                self.uncompressed += sign * bp.accounted_logical() as i64;
            }
            // Data kept in the pointer itself takes no space but counts as logical bytes.
            Kind::Embedded(_) if !bp.is_metadata() => self.uncompressed += sign * bp.lsize as i64,
            _ => {}
        }
    }
}

/// What writing blocks needs: the disks, the allocator, the transaction group, and how
/// blocks of the object set at hand are stored.
pub(crate) struct Sync<'a> {
    pub disks: &'a mut dyn DisksMut,
    pub pool: &'a Pool,
    pub alloc: &'a mut Allocator,
    pub txg: u64,
    /// The meta object set: three copies of everything.
    pub mos: bool,
    /// Whether lz4 may be used at all, and for file data.
    pub lz4: bool,
    pub compress_data: bool,
    /// Store everything as it is (late passes of a commit, so sizes stop changing).
    pub raw: bool,
    /// Blocks born in this transaction group or earlier are held by a snapshot of the
    /// dataset at hand: they cannot be freed here (0: nothing is held).
    pub held_until: u64,
    /// Per vdev, the pool's table of blocks that files share, if it has any
    /// (`block_cloning`).
    pub clones: &'a mut [Option<crate::brt::Table>],
    /// Shared blocks a file let go of here: (vdev, offset, bytes, references beyond the
    /// first that are left). The commit takes them out of the pool's table.
    pub unshared: &'a mut Vec<(u64, u64, u64, u64)>,
    pub usage: Usage,
}

impl Sync<'_> {
    /// A block is no longer referenced: give its space back.
    pub fn kill(&mut self, bp: &BlkPtr) -> Result<()> {
        let Kind::Stored(dvas) = &bp.kind else {
            self.usage.count(bp, -1);
            return Ok(());
        };
        if bp.dedup {
            return Err(Error::Unsupported("freeing a deduplicated block".into()));
        }
        if bp.birth <= self.held_until {
            return Err(Error::Unsupported("freeing a block that a snapshot holds (deadlists are not built)".into()));
        }
        for dva in dvas {
            // A block that other files share (a clone) is un-referenced, not freed:
            // that is not built, so such a free is refused.
            // A block that other files share is not freed: it has one reference less.
            if let Some(Some(table)) = self.clones.get_mut(dva.vdev as usize) {
                let extra = table.extra_references(self.pool, &mut *self.disks, dva.offset)?;
                if extra > 0 {
                    let entries = table.loaded.as_mut().ok_or(Error::Corrupt("the table of shared blocks is not loaded"))?;
                    if extra == 1 && entries.len() == 1 {
                        return Err(Error::Unsupported("letting go of the last shared block of a vdev (removing its table is not built)".into()));
                    }
                    if extra == 1 {
                        entries.remove(&dva.offset);
                    } else {
                        entries.insert(dva.offset, extra - 1);
                    }
                    self.unshared.push((dva.vdev, dva.offset, dva.asize, extra - 1));
                    continue;
                }
            }
            self.alloc.free(self.pool, &mut *self.disks, dva, bp.birth == self.txg)?;
        }
        self.usage.count(bp, -1);
        Ok(())
    }

    /// Store `data` as the new contents of the block `old` points to, and return its new
    /// pointer. A block already written in this transaction group is rewritten in place
    /// when its stored size allows; anything older is left untouched and freed.
    pub fn write_block(&mut self, old: &BlkPtr, data: &[u8], object_type: u8, level: u8, fill: u64, metadata: bool) -> Result<BlkPtr> {
        let lsize = data.len();
        if lsize == 0 || lsize % 512 != 0 {
            return Err(Error::Corrupt("a block that is not whole sectors"));
        }
        if object_type != dmu::OT_OBJSET && data.iter().all(|b| *b == 0) {
            if old.is_hole() {
                return Ok(old.clone());
            }
            self.kill(old)?;
            return Ok(BlkPtr::hole(lsize, object_type, level, self.txg));
        }
        let sector = self.alloc.sector() as usize;
        // Compressed only if that saves an eighth, as OpenZFS decides; stored sizes are
        // whole sectors of the pool.
        let limit = (lsize - (lsize >> 3)) / sector * sector;
        let packed = if !self.raw && self.lz4 && (metadata || self.compress_data) && limit >= sector { lz4::compress(data, limit) } else { None };
        let (compression, mut physical) = match packed {
            Some(p) => (blkptr::COMPRESS_LZ4, p),
            None => (blkptr::COMPRESS_OFF, data.to_vec()),
        };
        if compression == blkptr::COMPRESS_LZ4 {
            physical.resize(physical.len().next_multiple_of(sector), 0);
        }
        let psize = physical.len();
        let checksum = fletcher::fletcher4(&physical);
        physical.resize(psize.next_multiple_of(sector), 0);
        let asize = physical.len() as u64;
        let copies = if self.mos { 3 } else if metadata { 2 } else { 1 };
        let reuse = match &old.kind {
            Kind::Stored(dvas) if old.birth == self.txg && dvas.len() == copies && dvas.iter().all(|d| d.asize == asize && !d.gang) => Some(dvas.clone()),
            _ => None,
        };
        let dvas = match reuse {
            Some(dvas) => {
                self.usage.count(old, -1);
                dvas
            }
            None => {
                self.kill(old)?;
                let mut dvas: Vec<blkptr::Dva> = Vec::new();
                for _ in 0..copies {
                    let avoid: Vec<u64> = dvas.iter().map(|d| d.vdev).collect();
                    dvas.push(self.alloc.alloc(self.pool, &mut *self.disks, asize, &avoid)?);
                }
                dvas
            }
        };
        for dva in &dvas {
            self.disks.write(dva.vdev, DATA_START + dva.offset, &physical)?;
        }
        let bp = BlkPtr { kind: Kind::Stored(dvas), lsize, psize, compression, checksum_kind: blkptr::CHECKSUM_FLETCHER4, object_type, level, birth: self.txg, fill, checksum, dedup: false };
        self.usage.count(&bp, 1);
        Ok(bp)
    }
}

struct Block {
    data: Vec<u8>,
    dirty: bool,
}

/// An object being read and changed: its dnode and the blocks touched so far, by
/// (level, block number). Blocks stay here for the whole transaction group, so a block
/// written out early can be changed again.
pub(crate) struct Object {
    pub dnode: Dnode,
    blocks: BTreeMap<(u8, u64), Block>,
    /// Blocks cut out of the tree (by `truncate`): freed when the object is next synced.
    doomed: Vec<BlkPtr>,
    /// A change to the spill block (attributes that do not fit the dnode): its new
    /// contents, or None for "no spill block any more".
    spill: Option<Option<Vec<u8>>>,
}

impl Object {
    pub fn open(dnode: Dnode) -> Object {
        Object { dnode, blocks: BTreeMap::new(), doomed: Vec::new(), spill: None }
    }

    /// The spill block's contents as changed so far (None: the object has none).
    pub fn read_spill(&mut self, disks: &mut dyn Disks) -> Result<Option<Vec<u8>>> {
        match (&self.spill, self.dnode.spill()?) {
            (Some(changed), _) => Ok(changed.clone()),
            (None, Some(bp)) => bp.read(disks).map(Some),
            (None, None) => Ok(None),
        }
    }

    /// Whether the object has a spill block, as changed so far.
    pub fn has_spill(&self) -> bool {
        match &self.spill {
            Some(changed) => changed.is_some(),
            None => self.dnode.has_spill(),
        }
    }

    /// Replace the spill block (whole 512-byte sectors), or remove it.
    pub fn set_spill(&mut self, data: Option<Vec<u8>>) {
        self.spill = Some(data);
    }

    /// Put `bp` where the tree points to block `id` of `level`.
    fn set_bp(&mut self, disks: &mut dyn Disks, level: u8, id: u64, bp: BlkPtr) -> Result<()> {
        if level + 1 >= self.dnode.levels {
            *self.dnode.pointers.get_mut(id as usize).ok_or(Error::Corrupt("a block beyond its object's tree"))? = bp;
            return Ok(());
        }
        let raw = bp.encode()?;
        let shift = self.dnode.fanout_shift();
        let slot = (id & ((1 << shift) - 1)) as usize * blkptr::SIZE;
        let parent = self.load(disks, level + 1, id >> shift)?;
        if parent.data[slot..slot + blkptr::SIZE] != raw {
            parent.data[slot..slot + blkptr::SIZE].copy_from_slice(&raw);
            parent.dirty = true;
        }
        Ok(())
    }

    /// Mark a block and everything below it as to be freed. `bp` is None for a block
    /// that exists only in memory (a new top level not written yet): its children may
    /// well be on disk.
    fn doom(&mut self, disks: &mut dyn Disks, level: u8, id: u64, bp: Option<&BlkPtr>) -> Result<()> {
        if level > 0 {
            // What is in memory is the tree's truth (an earlier cut may have emptied
            // slots whose blocks are doomed already).
            let data = match (self.blocks.remove(&(level, id)), bp) {
                (Some(block), _) => block.data,
                (None, Some(bp)) => bp.read(disks)?,
                (None, None) => Vec::new(),
            };
            let shift = self.dnode.fanout_shift();
            for (i, raw) in data.chunks_exact(blkptr::SIZE).enumerate() {
                let child = BlkPtr::parse(raw)?;
                if !child.is_hole() {
                    self.doom(disks, level - 1, (id << shift) + i as u64, Some(&child))?;
                }
            }
        }
        self.blocks.remove(&(level, id));
        self.doomed.extend(bp.cloned());
        Ok(())
    }

    fn prune(&mut self, disks: &mut dyn Disks, level: u8, id: u64, keep: u64, txg: u64) -> Result<()> {
        // Data blocks under this one: [start, end).
        let span = level as u32 * self.dnode.fanout_shift();
        let start = if span >= 64 { if id == 0 { 0 } else { u64::MAX } } else { id.checked_mul(1 << span).unwrap_or(u64::MAX) };
        let end = if span >= 64 { u64::MAX } else { start.saturating_add(1 << span) };
        if end <= keep {
            return Ok(());
        }
        let bp = self.bp(disks, level, id)?;
        if start >= keep {
            if !bp.is_hole() {
                self.doom(disks, level, id, Some(&bp))?;
                let hole = BlkPtr::hole(self.dnode.size_at(level), self.dnode.object_type, level, txg);
                self.set_bp(disks, level, id, hole)?;
            } else if level > 0 && self.blocks.contains_key(&(level, id)) {
                self.doom(disks, level, id, None)?;
            }
            // Whatever was cached below is gone with it.
            let shift = self.dnode.fanout_shift();
            self.blocks.retain(|(l, i), _| !(*l <= level && (level - *l) as u32 * shift < 64 && *i >> ((level - *l) as u32 * shift) == id));
            return Ok(());
        }
        if bp.is_hole() && !self.blocks.contains_key(&(level, id)) {
            return Ok(());
        }
        let shift = self.dnode.fanout_shift();
        for child in 0..1u64 << shift {
            self.prune(disks, level - 1, (id << shift) + child, keep, txg)?;
        }
        Ok(())
    }

    /// Cut the object down to its first `keep` data blocks: the rest become holes (born
    /// in `txg`) and their space is freed at the next sync.
    pub fn truncate(&mut self, disks: &mut dyn Disks, keep: u64, txg: u64) -> Result<()> {
        let top = self.dnode.levels - 1;
        for i in 0..self.dnode.pointers.len() as u64 {
            self.prune(disks, top, i, keep, txg)?;
        }
        self.dnode.max_block = self.dnode.max_block.min(keep.saturating_sub(1));
        Ok(())
    }

    /// The pointer to a block, as things stand in memory.
    fn bp(&mut self, disks: &mut dyn Disks, level: u8, id: u64) -> Result<BlkPtr> {
        if level + 1 >= self.dnode.levels {
            let hole = BlkPtr::hole(self.dnode.size_at(level), self.dnode.object_type, level, 0);
            return Ok(usize::try_from(id).ok().and_then(|i| self.dnode.pointers.get(i)).cloned().unwrap_or(hole));
        }
        let shift = self.dnode.fanout_shift();
        let slot = (id & ((1 << shift) - 1)) as usize * blkptr::SIZE;
        let parent = self.load(disks, level + 1, id >> shift)?;
        BlkPtr::parse(&parent.data[slot..slot + blkptr::SIZE])
    }

    fn load(&mut self, disks: &mut dyn Disks, level: u8, id: u64) -> Result<&mut Block> {
        if !self.blocks.contains_key(&(level, id)) {
            let bp = self.bp(disks, level, id)?;
            let size = self.dnode.size_at(level);
            let mut data = if bp.is_hole() { Vec::new() } else { bp.read(disks)? };
            data.resize(size, 0);
            self.blocks.insert((level, id), Block { data, dirty: false });
        }
        Ok(self.blocks.get_mut(&(level, id)).unwrap())
    }

    /// Add a level: the dnode's pointers move into a new indirect block.
    fn grow(&mut self) -> Result<()> {
        let level = self.dnode.levels;
        let mut data = vec![0u8; 1 << self.dnode.indirect_shift];
        for (i, p) in self.dnode.pointers.iter_mut().enumerate() {
            data[i * blkptr::SIZE..(i + 1) * blkptr::SIZE].copy_from_slice(&p.encode()?);
            *p = BlkPtr::hole(data.len(), self.dnode.object_type, level, 0);
        }
        self.blocks.insert((level, 0), Block { data, dirty: true });
        self.dnode.levels += 1;
        Ok(())
    }

    /// Make the tree tall enough for data block `id`.
    fn reach(&mut self, id: u64) -> Result<()> {
        loop {
            let span = (self.dnode.levels as u32 - 1) * self.dnode.fanout_shift();
            if span >= 64 || id >> span < self.dnode.pointers.len() as u64 {
                return Ok(());
            }
            self.grow()?;
        }
    }

    /// Change the size of the object's one data block (only an object of one block can).
    pub fn set_block_size(&mut self, disks: &mut dyn Disks, size: usize) -> Result<()> {
        if self.dnode.max_block != 0 || self.dnode.levels != 1 || size % 512 != 0 {
            return Err(Error::Corrupt("only a one-block object changes its block size"));
        }
        let block = self.load(disks, 0, 0)?;
        block.data.resize(size, 0);
        block.dirty = true;
        self.dnode.block_size = size;
        Ok(())
    }

    /// `len` bytes of the object's contents from `offset`, as changed so far.
    pub fn read(&mut self, disks: &mut dyn Disks, offset: u64, len: usize) -> Result<Vec<u8>> {
        let size = self.dnode.block_size as u64;
        let mut out = Vec::with_capacity(len);
        let mut at = offset;
        while out.len() < len {
            let within = (at % size) as usize;
            let take = (size as usize - within).min(len - out.len());
            out.extend_from_slice(&self.load(disks, 0, at / size)?.data[within..within + take]);
            at += take as u64;
        }
        Ok(out)
    }

    /// Change `data.len()` bytes of the object's contents at `offset`. The object grows
    /// (in whole blocks) to hold them.
    pub fn write(&mut self, disks: &mut dyn Disks, offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let size = self.dnode.block_size as u64;
        let last = (offset + data.len() as u64 - 1) / size;
        self.reach(last)?;
        let (mut at, mut done) = (offset, 0);
        while done < data.len() {
            let within = (at % size) as usize;
            let take = (size as usize - within).min(data.len() - done);
            let piece = &data[done..done + take];
            let id = at / size;
            if take == size as usize && !self.blocks.contains_key(&(0, id)) {
                // A whole block: what was there need not be read.
                self.blocks.insert((0, id), Block { data: piece.to_vec(), dirty: true });
            } else {
                let block = self.load(disks, 0, id)?;
                if &block.data[within..within + take] != piece {
                    block.data[within..within + take].copy_from_slice(piece);
                    block.dirty = true;
                }
            }
            at += take as u64;
            done += take;
        }
        self.dnode.max_block = self.dnode.max_block.max(last);
        Ok(())
    }

    /// Write every changed block, lowest level first; the dnode then points at the new
    /// tree and counts its space.
    pub fn sync(&mut self, ctx: &mut Sync) -> Result<()> {
        for bp in core::mem::take(&mut self.doomed) {
            ctx.kill(&bp)?;
            self.dnode.used = self.dnode.used.saturating_sub(bp.asize());
        }
        if let Some(change) = self.spill.take() {
            let old = self.dnode.spill()?;
            match change {
                Some(data) => {
                    let previous = old.unwrap_or(BlkPtr::hole(data.len(), dmu::OT_SA, 0, 0));
                    let bp = ctx.write_block(&previous, &data, dmu::OT_SA, 0, 1, true)?;
                    self.dnode.used = (self.dnode.used + bp.asize()).saturating_sub(previous.asize());
                    self.dnode.set_spill(Some(&bp))?;
                }
                None => {
                    if let Some(old) = old {
                        ctx.kill(&old)?;
                        self.dnode.used = self.dnode.used.saturating_sub(old.asize());
                    }
                    self.dnode.set_spill(None)?;
                }
            }
        }
        self.write_dirty(ctx, self.dnode.levels)
    }

    /// Write the object's changed data blocks now (their pointers go into the indirect
    /// blocks in memory), and forget the data blocks that are on disk: a large file is
    /// written as it arrives, not held until the commit. What is written lies in free
    /// space and is part of the pool only once the transaction group commits.
    pub fn flush_data(&mut self, ctx: &mut Sync) -> Result<()> {
        self.write_dirty(ctx, 1)?;
        self.blocks.retain(|key, block| key.0 > 0 || block.dirty);
        Ok(())
    }

    /// Forget the data blocks that are only a copy of what is on disk (after a read).
    pub fn forget_clean_data(&mut self) {
        self.blocks.retain(|key, block| key.0 > 0 || block.dirty);
    }

    /// Bytes of the object's blocks held in memory.
    pub fn cached_bytes(&self) -> usize {
        self.blocks.values().map(|b| b.data.len()).sum()
    }

    /// Write the changed blocks of the levels below `levels`, lowest level first.
    fn write_dirty(&mut self, ctx: &mut Sync, levels: u8) -> Result<()> {
        let object_type = self.dnode.object_type;
        let metadata_object = !matches!(object_type, dmu::OT_PLAIN_FILE | dmu::OT_ZVOL);
        for level in 0..levels {
            let ids: Vec<u64> = self.blocks.range((level, 0)..=(level, u64::MAX)).filter(|(_, b)| b.dirty).map(|(k, _)| k.1).collect();
            for id in ids {
                let old = self.bp(&mut *ctx.disks, level, id)?;
                let block = self.blocks.get_mut(&(level, id)).unwrap();
                block.dirty = false;
                let fill = if level > 0 {
                    let mut fill = 0;
                    for raw in block.data.chunks_exact(blkptr::SIZE) {
                        let child = BlkPtr::parse(raw)?;
                        if !child.is_hole() {
                            fill += child.fill;
                        }
                    }
                    fill
                } else if object_type == dmu::OT_DNODE {
                    block.data.chunks_exact(DNODE_BYTES).filter(|d| d[0] != 0).count() as u64
                } else {
                    1
                };
                let new = ctx.write_block(&old, &block.data, object_type, level, fill, level > 0 || metadata_object)?;
                self.dnode.used = (self.dnode.used + new.asize()).saturating_sub(old.asize());
                self.set_bp(&mut *ctx.disks, level, id, new)?;
            }
        }
        Ok(())
    }
}

/// An object set being changed: its objects by number, written through its meta dnode
/// into a new object-set block.
pub(crate) struct Set {
    phys: Vec<u8>,
    phys_dirty: bool,
    pub root: BlkPtr,
    meta: Object,
    objects: BTreeMap<u64, Object>,
    /// A dataset's accounting objects (space and objects per user, group, project):
    /// their dnodes are in the object-set block itself, after the first kilobyte.
    specials: [Option<Object>; 3],
    /// Objects to free at the next sync.
    deleted: Vec<u64>,
    /// Where the search for a free object number goes on.
    next_free: u64,
}

impl Set {
    pub fn open(os: &ObjSet) -> Set {
        let special = |i: usize| os.phys.get(1024 + i * DNODE_BYTES..1536 + i * DNODE_BYTES).and_then(|raw| Dnode::parse(raw).ok().flatten()).map(Object::open);
        Set { phys: os.phys.clone(), phys_dirty: false, root: os.root.clone(), meta: Object::open(os.meta.clone()), objects: BTreeMap::new(), specials: [special(0), special(1), special(2)], deleted: Vec::new(), next_free: 1 }
    }

    pub fn special(&mut self, which: usize) -> Option<&mut Object> {
        self.specials.get_mut(which).and_then(|s| s.as_mut())
    }

    /// Write the changed contents of files now and drop them from memory (see
    /// `Object::flush_data`).
    pub fn flush_file_data(&mut self, ctx: &mut Sync) -> Result<()> {
        self.objects.values_mut().filter(|o| o.dnode.object_type == dmu::OT_PLAIN_FILE).try_for_each(|o| o.flush_data(ctx))
    }

    /// Bytes of blocks held in memory for this object set.
    pub fn cached_bytes(&self) -> usize {
        self.objects.values().map(|o| o.cached_bytes()).sum::<usize>() + self.meta.cached_bytes()
    }

    /// Give `dnode` the object number `id`, which must be free (replaying a log, the
    /// number is the one the log's later records use).
    pub fn create_at(&mut self, disks: &mut dyn Disks, id: u64, dnode: Dnode) -> Result<()> {
        if id == 0 || self.objects.contains_key(&id) || self.meta.read(disks, id * DNODE_BYTES as u64, 1)?[0] != 0 {
            return Err(Error::Corrupt("an object number that is to be created is in use"));
        }
        self.objects.insert(id, Object::open(dnode));
        Ok(())
    }

    /// Empty the dataset's intent log header: there is nothing to replay (any more).
    pub fn clear_intent_log(&mut self) {
        self.phys[DNODE_BYTES..DNODE_BYTES + crate::zil::HEADER_BYTES].fill(0);
        self.phys_dirty = true;
    }

    /// Free object `id`: its blocks and its number (at the next sync).
    pub fn delete(&mut self, disks: &mut dyn Disks, id: u64, txg: u64) -> Result<()> {
        let object = self.object(disks, id)?;
        object.truncate(disks, 0, txg)?;
        object.set_spill(None);
        self.deleted.push(id);
        Ok(())
    }

    /// Write the changed data of every object (their dnodes then say what they use), and
    /// free the deleted ones.
    pub fn sync_objects(&mut self, ctx: &mut Sync) -> Result<()> {
        for id in core::mem::take(&mut self.deleted) {
            let mut object = self.objects.remove(&id).ok_or(Error::Corrupt("a deleted object that was not open"))?;
            object.sync(ctx)?;
            if object.dnode.pointers.iter().any(|p| !p.is_hole()) {
                return Err(Error::Corrupt("a deleted object still has blocks"));
            }
            self.meta.write(&mut *ctx.disks, id * DNODE_BYTES as u64, &[0u8; DNODE_BYTES])?;
        }
        self.objects.values_mut().try_for_each(|o| o.sync(ctx))
    }

    /// Make the next sync write the object-set block even if nothing in it changed.
    pub fn touch(&mut self) {
        self.phys_dirty = true;
    }

    pub fn object(&mut self, disks: &mut dyn Disks, id: u64) -> Result<&mut Object> {
        if !self.objects.contains_key(&id) {
            let raw = self.meta.read(disks, id * DNODE_BYTES as u64, DNODE_BYTES)?;
            let dnode = Dnode::parse(&raw)?.ok_or(Error::Io(format!("object {id} does not exist")))?;
            self.objects.insert(id, Object::open(dnode));
        }
        Ok(self.objects.get_mut(&id).unwrap())
    }

    /// Give `dnode` a free object number: the lowest at or after the last one given
    /// (numbers freed below it are found again when the dataset is next opened).
    pub fn create(&mut self, disks: &mut dyn Disks, dnode: Dnode) -> Result<u64> {
        // What one indirect block of the object table covers, in object numbers. Where
        // the table says every one of them is in use (the pointer's fill count, as it is
        // on disk: numbers freed since are free only after the next commit), the whole
        // run is passed at once: a dataset of millions of files is not read through
        // dnode by dnode to find the first free number.
        let per_block = (self.meta.dnode.block_size / DNODE_BYTES) as u64;
        let run = per_block << self.meta.dnode.fanout_shift();
        let mut id = self.next_free.max(1);
        let (mut asked, mut block) = (u64::MAX, u64::MAX);
        while id < 1 << 47 {
            if self.meta.dnode.levels > 1 && id / run != asked && id / per_block <= self.meta.dnode.max_block {
                asked = id / run;
                let pointer = self.meta.dnode.pointer(disks, 1, asked)?;
                if !pointer.is_hole() && pointer.fill >= run {
                    id = (asked + 1) * run;
                    continue;
                }
            }
            // The same of one block of the table: a full one is passed by its pointer
            // (in the indirect block just read), not read. A dataset whose every run has
            // a free number or two somewhere is otherwise read block by block.
            if id / per_block != block && id / per_block <= self.meta.dnode.max_block {
                block = id / per_block;
                let pointer = self.meta.dnode.pointer(disks, 0, block)?;
                if !pointer.is_hole() && pointer.fill >= per_block {
                    id = (block + 1) * per_block;
                    continue;
                }
            }
            // Beyond the last dnode block everything reads as zeros: free.
            if !self.objects.contains_key(&id) && self.meta.read(disks, id * DNODE_BYTES as u64, 1)?[0] == 0 {
                self.objects.insert(id, Object::open(dnode));
                self.next_free = id + 1;
                return Ok(id);
            }
            id += 1;
        }
        Err(Error::Corrupt("object set: no free object number"))
    }

    /// The set as it is on disk after a commit, looking for free object numbers from
    /// where this one had come to (from the start again, every new file after a commit
    /// passed over every object of the dataset).
    pub fn reopened(&self, os: &ObjSet) -> Set {
        let mut set = Set::open(os);
        set.next_free = self.next_free;
        set
    }

    /// Write everything changed and return the pointer to the new object-set block (the
    /// old pointer if nothing changed).
    pub fn sync(&mut self, ctx: &mut Sync) -> Result<BlkPtr> {
        for (id, object) in self.objects.iter_mut() {
            object.sync(ctx)?;
            self.meta.write(&mut *ctx.disks, id * DNODE_BYTES as u64, &object.dnode.encode()?)?;
        }
        for (i, special) in self.specials.iter_mut().enumerate() {
            if let Some(object) = special {
                object.sync(ctx)?;
                let raw = object.dnode.encode()?;
                let at = 1024 + i * DNODE_BYTES;
                if self.phys[at..at + DNODE_BYTES] != raw {
                    self.phys[at..at + DNODE_BYTES].copy_from_slice(&raw);
                    self.phys_dirty = true;
                }
            }
        }
        self.meta.sync(ctx)?;
        let meta = self.meta.dnode.encode()?;
        if self.phys[..DNODE_BYTES] != meta {
            self.phys[..DNODE_BYTES].copy_from_slice(&meta);
            self.phys_dirty = true;
        }
        if self.phys_dirty {
            let fill = self.meta.dnode.pointers.iter().filter(|p| !p.is_hole()).map(|p| p.fill).sum();
            self.root = ctx.write_block(&self.root.clone(), &self.phys, dmu::OT_OBJSET, 0, fill, true)?;
            self.phys_dirty = false;
        }
        Ok(self.root.clone())
    }
}

/// Features that may be active "for write" on a pool we write, because the write path
/// maintains what they stand for (design doc, Section 7).
const WRITABLE: [&str; 9] = [
    "com.delphix:empty_bpobj",
    "com.delphix:spacemap_histogram",
    "com.delphix:enabled_txg",
    "org.zfsonlinux:userobj_accounting",
    "org.zfsonlinux:project_quota",
    "com.delphix:spacemap_v2",
    "com.delphix:log_spacemap",
    "org.openzfs:zilsaxattr",
    "com.fudosecurity:block_cloning",
];

// dsl_dir_phys, in a dataset directory's bonus area.
const DIR_USED: usize = 40;
const DIR_RESERVED: usize = 72;
const DIR_FLAGS: usize = 96;
const DIR_BREAKDOWN: usize = 104;
const BREAKDOWN_HEAD: usize = 0;
const BREAKDOWN_CHILD: usize = 2;

/// How a pool we have open names its holder in its labels: OpenZFS refuses to import a
/// pool that is in use by a host with another id unless it is forced to.
/// These two are what a writer with no machine of its own uses (the tools and tests of
/// this crate); a PrismOS machine names itself (`Host::of_node`).
pub const HOST_ID: u64 = 0x5072_6973;
pub const HOST_NAME: &str = "prismos";

/// Who holds a pool that is open for writing, as its labels say it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    /// 32 bits and never zero (OpenZFS checks no holder against a host id of zero).
    pub id: u64,
    pub name: String,
}

impl Default for Host {
    fn default() -> Host {
        Host { id: HOST_ID, name: HOST_NAME.into() }
    }
}

impl Host {
    /// A machine by its node name: its own id, so that a pool another PrismOS machine
    /// holds, or left in use, is not taken for this machine's own unfinished business
    /// (with one id for all of them, each would open the other's pool as its own).
    pub fn of_node(node: &str) -> Host {
        if node.is_empty() {
            return Host::default();
        }
        // FNV-1a, 32 bits: the id tells machines apart, it keeps nobody out.
        let hash = node.bytes().fold(0x811c_9dc5u32, |h, b| (h ^ b as u32).wrapping_mul(0x0100_0193));
        Host { id: hash.max(1) as u64, name: node.into() }
    }

    /// Is a label that says "in use" this host's own?
    fn holds(&self, l: &label::Label) -> bool {
        l.state == label::STATE_ACTIVE && l.hostid == self.id && l.hostname == self.name
    }
}

/// A pool open for writing.
pub struct Writer {
    pub pool: Pool,
    /// Who the labels say holds the pool while it is open here.
    pub host: Host,
    /// The transaction group being collected (the pool's last one plus one).
    pub txg: u64,
    pub(crate) alloc: Allocator,
    pub(crate) mos: Set,
    usage: Usage,
    pub(crate) lz4: bool,
    pub(crate) filesystems: Vec<crate::zpl::OpenFs>,
    /// Intent logs still to replay: the dataset, its log, and the copies of the log's
    /// blocks that the space maps have allocated (to free once it is replayed).
    pub(crate) logs: Vec<(String, crate::zil::Log, Vec<blkptr::Dva>)>,
    pub(crate) clones: Vec<Option<crate::brt::Table>>,
    pub(crate) unshared: Vec<(u64, u64, u64, u64)>,
    two_word_entries: bool,
    /// The pool's table of log space maps, when it uses them.
    log_zap: Option<u64>,
    /// The table of features needed to write the pool, with their reference counts.
    features_for_write: u64,
    /// The `$MOS` and root dataset directories: space of the meta object set is charged
    /// to the first and, as a child's, to the second.
    mos_dir: u64,
    root_dir: u64,
}

/// Space map entries for `pending` (allocation?, offset, length; in order) as they are
/// appended to a map whose last block already holds `used` bytes: the bytes, and the net
/// bytes allocated.
fn map_tail(used: usize, block: usize, shift: u32, two_words: bool, txg: u64, pending: &[(bool, u64, u64)]) -> Result<(Vec<u8>, i64)> {
    let mut tail = vec![0u8; used];
    let mut net = 0i64;
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut kind = None;
    for (alloc, start, len) in pending.iter().copied().chain([(false, 0, 0)]) {
        if (kind != Some(alloc) || len == 0) && !runs.is_empty() {
            spacemap::append(&mut tail, block, shift, two_words, Batch { alloc: kind.unwrap(), txg, pass: 1 }, None, &runs)?;
            runs.clear();
        }
        if len != 0 {
            kind = Some(alloc);
            runs.push((start, len));
            net += if alloc { len as i64 } else { -(len as i64) };
        }
    }
    tail.drain(..used);
    Ok((tail, net))
}

/// What a commit has made so far (its passes repeat the space bookkeeping).
#[derive(Default)]
struct Commit {
    /// Metaslab space maps written or made: (vdev, metaslab) -> (object, header).
    maps: BTreeMap<(u64, u64), (u64, Header)>,
    /// The group's log space map: its object and the bytes of entries written.
    log: Option<(u64, usize)>,
    log_entries: Vec<spacemap::Entry>,
    /// Metaslabs whose waiting log entries were folded into their own maps, and the
    /// transaction groups of the logs that nothing needs any more and were removed.
    flushed: Vec<(u64, u64)>,
    retired: Vec<u64>,
}

/// An object's blocks, as a fat ZAP's code wants them.
pub(crate) struct ObjectBlocks<'a> {
    pub object: &'a mut Object,
    pub disks: &'a mut dyn Disks,
}

impl fatzap::Blocks for ObjectBlocks<'_> {
    fn get(&mut self, id: u64) -> Result<Vec<u8>> {
        let size = self.object.dnode.block_size;
        self.object.read(self.disks, id * size as u64, size)
    }
    fn put(&mut self, id: u64, data: &[u8]) -> Result<()> {
        let size = self.object.dnode.block_size;
        if data.len() != size {
            return Err(Error::Corrupt("zap: a block of the wrong size"));
        }
        self.object.write(self.disks, id * size as u64, data)
    }
}

/// The number `name` has in a table object (a folder, or any table of numbers).
pub(crate) fn zap_get(object: &mut Object, disks: &mut dyn Disks, name: &str) -> Result<Option<u64>> {
    let size = object.dnode.block_size;
    let first = object.read(disks, 0, size)?;
    if zap::is_micro(&first) {
        return Ok(zap::micro_get(&first, name));
    }
    fatzap::lookup(&mut ObjectBlocks { object, disks }, name)
}

/// Add `name` = `value` to a table object. A micro ZAP holds names up to 49 bytes in
/// one block that grows by 512 bytes up to 128K; beyond either it becomes a fat ZAP
/// (16K blocks), as OpenZFS makes it.
pub(crate) fn zap_add(object: &mut Object, disks: &mut dyn Disks, name: &str, value: u64) -> Result<()> {
    let size = object.dnode.block_size;
    let mut block = object.read(disks, 0, size)?;
    if zap::is_micro(&block) && name.len() <= zap::MICRO_NAME_MAX {
        if !zap::micro_add(&mut block, name, value)? && size + 512 <= 1 << 17 {
            object.set_block_size(disks, size + 512)?;
            block.resize(size + 512, 0);
            if !zap::micro_add(&mut block, name, value)? {
                return Err(Error::Corrupt("zap: no room after growing"));
            }
        }
        if zap::micro_get(&block, name).is_some() {
            return object.write(disks, 0, &block);
        }
    }
    if zap::is_micro(&block) {
        object.set_block_size(disks, fatzap::DEFAULT_BLOCK)?;
        fatzap::upgrade(&block, fatzap::DEFAULT_BLOCK, &mut ObjectBlocks { object: &mut *object, disks: &mut *disks })?;
    }
    fatzap::add(&mut ObjectBlocks { object, disks }, name, value)
}

/// Add `name` with a value of several integers of `width` bytes (given big-endian) to a
/// table object. Only a fat ZAP holds such values: a micro ZAP is converted first.
pub(crate) fn zap_add_array(object: &mut Object, disks: &mut dyn Disks, name: &str, width: u8, value: &[u8]) -> Result<()> {
    let size = object.dnode.block_size;
    let block = object.read(disks, 0, size)?;
    if zap::is_micro(&block) {
        object.set_block_size(disks, fatzap::DEFAULT_BLOCK)?;
        fatzap::upgrade(&block, fatzap::DEFAULT_BLOCK, &mut ObjectBlocks { object: &mut *object, disks: &mut *disks })?;
    }
    fatzap::add_value(&mut ObjectBlocks { object, disks }, name, width, value)
}

/// Remove `name` from a table object; false if it has no such entry.
pub(crate) fn zap_remove(object: &mut Object, disks: &mut dyn Disks, name: &str) -> Result<bool> {
    let size = object.dnode.block_size;
    let mut block = object.read(disks, 0, size)?;
    if zap::is_micro(&block) {
        let found = zap::micro_remove(&mut block, name);
        object.write(disks, 0, &block)?;
        return Ok(found);
    }
    fatzap::remove(&mut ObjectBlocks { object, disks }, name)
}

/// Add `delta` to the number `name` has in a table object.
pub(crate) fn zap_change(object: &mut Object, disks: &mut dyn Disks, name: &str, delta: i64) -> Result<()> {
    let size = object.dnode.block_size;
    let mut block = object.read(disks, 0, size)?;
    if !zap::is_micro(&block) {
        return Err(Error::Unsupported("changing a number in a fat ZAP".into()));
    }
    let old = zap::micro_get(&block, name).ok_or(Error::Corrupt("a table lacks an entry it must have"))?;
    zap::micro_set(&mut block, name, old.checked_add_signed(delta).ok_or(Error::Corrupt("a count below zero"))?);
    object.write(disks, 0, &block)
}

/// Everything about the pool as a whole that keeps it from being opened for writing
/// (empty: nothing does). Only reads.
pub fn pool_obstacles(pool: &Pool, disks: &mut dyn Disks) -> Result<Vec<String>> {
    obstacles(pool, disks, false, &Host::default())
}

/// As `pool_obstacles`; `crashed` leaves out what only says that the pool's machine
/// stopped without exporting it (labels still in use, intent logs to replay).
fn obstacles(pool: &Pool, disks: &mut dyn Disks, crashed: bool, host: &Host) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for l in &pool.labels {
        // In use by us is our own unfinished business (we stopped without exporting;
        // we leave no intent logs): it is ours to open again.
        let ours = host.holds(l);
        if l.state != label::STATE_EXPORTED && !ours && !(crashed && l.state == label::STATE_ACTIVE) {
            out.push(format!("vdev {}: the pool is not exported (in use by host {:?}, or not shut down cleanly)", l.vdev_id, l.hostname));
        }
        if let Some(special) = l.special {
            out.push(format!("vdev {}: {special}", l.vdev_id));
        }
        if l.ashift != pool.labels[0].ashift || !(9..=13).contains(&l.ashift) {
            out.push(format!("vdev {}: vdevs with different or unusual sector sizes", l.vdev_id));
        }
    }
    let (_, write) = pool.active_features(disks)?;
    for f in write.iter().filter(|f| !WRITABLE.contains(&f.as_str())) {
        out.push(format!("feature {f} is in use"));
    }
    let directory = pool.table(disks, 1)?;
    let entry = |name: &str| directory.iter().find(|e| e.name == name);
    if entry("com.delphix:zpool_checkpoint").is_some() {
        out.push("the pool has a checkpoint".into());
    }
    if entry("scan").is_some_and(|e| e.values.get(1) == Some(&1)) {
        out.push("a scrub or resilver is in progress".into());
    }
    for (name, _, dataset) in pool.head_datasets(disks)? {
        let log = pool.dataset_objset(disks, dataset)?.intent_log()?;
        if !crashed && !crate::zil::is_empty(disks, &log)? {
            out.push(format!("dataset {name:?} has an intent log to replay"));
        }
    }
    Ok(out)
}

fn why(what: &str) -> Error {
    Error::Unsupported(format!("not opened for writing: {what}"))
}

impl Writer {
    /// Open the pool on `disks` for writing, or say why not. Nothing is written here.
    pub fn open(disks: &mut dyn DisksMut) -> Result<Writer> {
        Writer::open_as(disks, false, Host::default())
    }

    /// As `open`, by a machine that names itself in the pool's labels: only a pool that
    /// this same machine left in use is opened again without being exported first.
    pub fn open_by(disks: &mut dyn DisksMut, host: Host) -> Result<Writer> {
        Writer::open_as(disks, false, host)
    }

    /// Open a pool that was not exported: one whose machine stopped, with (perhaps)
    /// intent logs to replay. The caller vouches that no other system has the pool
    /// imported now: nothing on disk can tell. Until `replay_logs` has run, no dataset
    /// can be opened; the labels are left as they are (the pool still names the host
    /// that had it).
    pub fn open_crashed(disks: &mut dyn DisksMut) -> Result<Writer> {
        Writer::open_as(disks, true, Host::default())
    }

    /// As `open_crashed`, by a machine that names itself in the pool's labels.
    pub fn open_crashed_by(disks: &mut dyn DisksMut, host: Host) -> Result<Writer> {
        Writer::open_as(disks, true, host)
    }

    fn open_as(disks: &mut dyn DisksMut, crashed: bool, host: Host) -> Result<Writer> {
        let pool = Pool::open(&mut *disks)?;
        if let Some(obstacle) = obstacles(&pool, &mut *disks, crashed, &host)?.first() {
            return Err(why(obstacle));
        }
        let (read, write) = pool.active_features(&mut *disks)?;
        let directory = pool.table(&mut *disks, 1)?;
        let entry = |name: &str| directory.iter().find(|e| e.name == name);
        let root = entry("root_dataset").ok_or(Error::Corrupt("the pool has no root dataset"))?.number();
        let root_bonus = pool.mos_object(&mut *disks, root)?.bonus;
        let children = le64(root_bonus.get(32..40).ok_or(Error::Corrupt("dataset directory: short"))?, 0);
        let mos_dir = pool.table(&mut *disks, children)?.into_iter().find(|e| e.name == "$MOS").ok_or(Error::Corrupt("the pool has no $MOS directory"))?.number();
        let mos_bonus = pool.mos_object(&mut *disks, mos_dir)?.bonus;
        if root_bonus.len() < 144 || mos_bonus.len() < 144 {
            return Err(Error::Corrupt("dataset directory: short"));
        }
        if le64(&root_bonus, DIR_RESERVED) != 0 {
            return Err(why("the root dataset has a reservation"));
        }
        // The block reference tables: one object per vdev whose bonus area starts with
        // (entries table, size, byte order, total count, range size).
        let mut clones = Vec::new();
        for vdev in 0..pool.labels.len() {
            clones.push(crate::brt::Table::open(&pool, &mut *disks, vdev as u64)?);
        }
        let mut alloc = Allocator::new(&pool, &mut *disks)?;
        // The logs to replay, with their blocks held: the space maps may call them free.
        let mut logs = Vec::new();
        if crashed {
            for (name, _, dataset) in pool.head_datasets(&mut *disks)? {
                let os = pool.dataset_objset(&mut *disks, dataset)?;
                let log = crate::zil::read(&mut *disks, os.intent_log_header(), pool.txg)?;
                if log.blocks.is_empty() {
                    continue;
                }
                let mut allocated = Vec::new();
                for bp in &log.blocks {
                    if let Kind::Stored(dvas) = &bp.kind {
                        for dva in dvas {
                            if alloc.reserve(&pool, &mut *disks, dva)? {
                                allocated.push(*dva);
                            }
                        }
                    }
                }
                logs.push((name, log, allocated));
            }
        }
        let mos = Set::open(&pool.mos);
        let mut writer = Writer {
            host,
            txg: pool.txg + 1,
            alloc,
            mos,
            usage: Usage::default(),
            lz4: read.iter().any(|f| f == "org.illumos:lz4_compress"),
            two_word_entries: write.iter().any(|f| f == "com.delphix:spacemap_v2"),
            features_for_write: entry("features_for_write").ok_or(Error::Corrupt("the pool has no feature table"))?.number(),
            log_zap: match write.iter().any(|f| f == "com.delphix:log_spacemap") {
                true => Some(entry("com.delphix:log_spacemap_zap").ok_or(Error::Corrupt("log space maps in use, but the pool has no table of them"))?.number()),
                false => None,
            },
            filesystems: Vec::new(),
            logs,
            clones,
            unshared: Vec::new(),
            mos_dir,
            root_dir: root,
            pool,
        };
        // From here on the pool is ours: its labels say so before anything else is
        // written.
        writer.mark(disks, label::STATE_ACTIVE)?;
        Ok(writer)
    }

    /// Write the pool's state and its holder into every label of every disk: the first
    /// and third label of each, a flush, then the second and fourth (as OpenZFS orders
    /// label writes: a crash leaves one of each pair whole).
    fn mark(&mut self, disks: &mut dyn DisksMut, state: u64) -> Result<()> {
        use label::{CONFIG_AT, CONFIG_BYTES, NewValue};
        let edits = [("state", NewValue::Number(state)), ("txg", NewValue::Number(self.pool.txg)), ("hostid", NewValue::Number(self.host.id)), ("hostname", NewValue::Text(&self.host.name))];
        for pair in [[0usize, 2], [1, 3]] {
            for vdev in 0..self.pool.labels.len() as u64 {
                let offsets = label::label_offsets(disks.size(vdev)?);
                // The configuration as any whole label of this disk has it.
                let mut current = None;
                for at in offsets {
                    let mut region = vec![0u8; CONFIG_BYTES];
                    disks.read(vdev, at + CONFIG_AT as u64, &mut region)?;
                    if label::tail_verifies(&region, at + CONFIG_AT as u64) {
                        current = Some(region);
                        break;
                    }
                }
                let current = current.ok_or(Error::Corrupt("label: no whole label on a disk"))?;
                for l in pair {
                    let at = offsets[l] + CONFIG_AT as u64;
                    let mut region = label::edit_config(&current, &edits)?;
                    label::tail_seal(&mut region, at);
                    disks.write(vdev, at, &region)?;
                }
            }
            disks.flush()?;
        }
        for l in self.pool.labels.iter_mut() {
            (l.state, l.hostid, l.hostname) = (state, self.host.id, self.host.name.clone());
        }
        Ok(())
    }

    /// Commit what is open and hand the pool back: its labels say "exported", and any
    /// system may import it. (A writer that is dropped without this leaves the pool
    /// marked as ours; we open it again, OpenZFS only when forced.)
    pub fn export(mut self, disks: &mut dyn DisksMut, timestamp: u64) -> Result<()> {
        self.commit(&mut *disks, timestamp)?;
        self.mark(disks, label::STATE_EXPORTED)
    }

    /// Make the next commit write a new meta object set even if nothing changed (the
    /// smallest real transaction group: for tests of the commit itself).
    pub fn touch(&mut self) {
        self.mos.touch();
    }

    /// Take `bytes` of space and reference it from nothing: a leak, for testing that a
    /// checker finds one.
    #[doc(hidden)]
    pub fn leak_for_test(&mut self, disks: &mut dyn DisksMut, bytes: u64) -> Result<()> {
        self.alloc.alloc(&self.pool, &mut *disks, bytes, &[]).map(|_| ())
    }

    /// Record what this transaction group allocated and freed in the space maps of the
    /// metaslabs concerned. Idempotent: every call rebuilds the group's entries from the
    /// maps as they were at the last commit.
    /// A new, empty space map object with blocks of `block` bytes. Feature
    /// `spacemap_histogram` counts the space maps that have a histogram: ours do.
    fn new_space_map(&mut self, disks: &mut dyn DisksMut, block: usize) -> Result<u64> {
        let dnode = Dnode::new(dmu::OT_SPACE_MAP, block, dmu::OT_SPACE_MAP_HEADER, vec![0; spacemap::HEADER_BYTES], 1)?;
        let object = self.mos.create(&mut *disks, dnode)?;
        let features = self.features_for_write;
        zap_change(self.mos.object(&mut *disks, features)?, &mut *disks, "com.delphix:spacemap_histogram", 1)?;
        Ok(object)
    }

    fn log_space(&mut self, disks: &mut dyn DisksMut, state: &mut Commit) -> Result<()> {
        match self.log_zap {
            Some(zap) => self.log_space_in_a_log(disks, state, zap),
            None => self.log_space_in_maps(disks, &mut state.maps),
        }
    }

    /// Keep the log space maps from piling up, as OpenZFS does in every transaction
    /// group: fold what the logs hold for the metaslab that has waited longest into its
    /// own map ("flush" it: its map is then complete up to this group), and remove the
    /// logs older than every metaslab's mark, which nothing reads any more.
    fn tend_logs(&mut self, disks: &mut dyn DisksMut, state: &mut Commit, zap: u64) -> Result<()> {
        // Every metaslab's mark: the group its own map is complete up to (0: never used).
        let mut marks: Vec<(u64, u64, u64)> = Vec::new();
        for vdev in 0..self.pool.labels.len() as u64 {
            let Some(object) = self.pool.unflushed_object(&mut *disks, vdev)? else { continue };
            let dnode = self.pool.mos_object(&mut *disks, object)?;
            let count = self.pool.metaslab_count(vdev)?.min((dnode.max_block + 1) * dnode.block_size as u64 / 8);
            let raw = dnode.read(&mut *disks, 0, count as usize * 8)?;
            marks.extend((0..count).map(|id| (le64(&raw, id as usize * 8), vdev, id)).filter(|m| m.0 != 0));
        }
        let Some(&(oldest, vdev, id)) = marks.iter().min() else { return Ok(()) };
        if oldest >= self.txg {
            return Err(Error::Corrupt("a metaslab is marked complete beyond the pool's last transaction group"));
        }
        let ashift = self.pool.labels[vdev as usize].ashift;
        let loaded = self.alloc.metaslab(&self.pool, &mut *disks, vdev, id)?;
        let (object, base) = match (loaded.ms.map_object, &loaded.ms.header) {
            (object, Some(header)) if object != 0 => (object, header.clone()),
            _ => return Err(Error::Corrupt("a metaslab is marked but has no space map")),
        };
        let pending: Vec<(bool, u64, u64)> = loaded.ms.unflushed.iter().map(|e| (e.alloc, e.offset, e.run)).collect();
        let mut free = loaded.ms.free.clone();
        for (start, len) in loaded.held.iter().chain(loaded.freed.iter()).chain(loaded.allocated.iter()) {
            free.add(start, len)?;
        }
        let map = self.mos.object(&mut *disks, object)?;
        let block = map.dnode.block_size;
        let (tail, net) = map_tail(base.length as usize % block, block, ashift, self.two_word_entries, self.txg, &pending)?;
        map.write(&mut *disks, base.length, &tail)?;
        let header = Header { object, length: base.length + tail.len() as u64, alloc: base.alloc + net, histogram: base.histogram.map(|_| free.histogram(ashift)) };
        let mut bonus = header.encode();
        if base.histogram.is_none() {
            bonus.truncate(map.dnode.bonus.len().max(24));
        }
        map.dnode.bonus = bonus;
        let unflushed = self.pool.unflushed_object(&mut *disks, vdev)?.ok_or(Error::Corrupt("a vdev stopped tracking its metaslabs"))?;
        self.mos.object(&mut *disks, unflushed)?.write(&mut *disks, id * 8, &self.txg.to_le_bytes())?;
        state.maps.insert((vdev, id), (object, header));
        state.flushed.push((vdev, id));
        // Logs older than the oldest mark that is left are read by nothing.
        let needed = marks.iter().filter(|m| (m.1, m.2) != (vdev, id)).map(|m| m.0).min().unwrap_or(self.txg);
        let old: Vec<(u64, u64)> = self.alloc.logs().iter().filter(|l| l.txg < needed).map(|l| (l.txg, l.object)).collect();
        for (txg, object) in old {
            let has_histogram = self.pool.mos_object(&mut *disks, object)?.bonus.len() >= spacemap::HEADER_BYTES;
            self.mos.delete(&mut *disks, object, self.txg)?;
            if !zap_remove(self.mos.object(&mut *disks, zap)?, &mut *disks, &format!("{txg:x}"))? {
                return Err(Error::Corrupt("a log space map that is not in the pool's table of them"));
            }
            if has_histogram {
                let features = self.features_for_write;
                zap_change(self.mos.object(&mut *disks, features)?, &mut *disks, "com.delphix:spacemap_histogram", -1)?;
            }
            state.retired.push(txg);
        }
        Ok(())
    }

    /// With log space maps (`log_spacemap` in use), as OpenZFS does it: the group's
    /// allocations and frees on every vdev go into one new space map object, entered
    /// under the group's number in the pool's table of logs; the metaslabs' own maps are
    /// not touched. OpenZFS requires that table to have a log for every group a metaslab
    /// names as the one its own map is complete up to, so a metaslab used for the first
    /// time gets its (empty) map and that mark in the same group.
    fn log_space_in_a_log(&mut self, disks: &mut dyn DisksMut, state: &mut Commit, zap: u64) -> Result<()> {
        if !self.two_word_entries {
            return Err(Error::Unsupported("log space maps without spacemap_v2".into()));
        }
        let fresh: Vec<(u64, u64, u64)> = self.alloc.loaded().filter(|(_, _, l)| l.touched() && l.ms.unflushed_txg == 0).map(|(v, id, l)| (v, id, l.ms.map_object)).collect();
        for (vdev, id, map_object) in fresh {
            if state.maps.contains_key(&(vdev, id)) {
                continue;
            }
            let object = if map_object == 0 {
                let object = self.new_space_map(&mut *disks, 1 << 17)?;
                let header = Header { object, length: 0, alloc: 0, histogram: Some([0; spacemap::HISTOGRAM_BUCKETS]) };
                self.mos.object(&mut *disks, object)?.dnode.bonus = header.encode();
                let array = self.pool.labels[vdev as usize].metaslab_array;
                self.mos.object(&mut *disks, array)?.write(&mut *disks, id * 8, &object.to_le_bytes())?;
                state.maps.insert((vdev, id), (object, header));
                object
            } else {
                map_object
            };
            let _ = object;
            let unflushed = self.pool.unflushed_object(&mut *disks, vdev)?.ok_or(Error::Corrupt("log space maps in use, but a vdev does not track its metaslabs"))?;
            self.mos.object(&mut *disks, unflushed)?.write(&mut *disks, id * 8, &self.txg.to_le_bytes())?;
        }
        let object = match state.log {
            Some((object, _)) => object,
            None => {
                let object = self.new_space_map(&mut *disks, 1 << 17)?;
                zap_add(self.mos.object(&mut *disks, zap)?, &mut *disks, &format!("{:x}", self.txg), object)?;
                state.log = Some((object, 0));
                object
            }
        };
        let (mut data, mut net) = (Vec::new(), 0i64);
        for vdev in 0..self.pool.labels.len() as u64 {
            for alloc in [true, false] {
                let runs: Vec<(u64, u64)> = self.alloc.loaded().filter(|(v, _, _)| *v == vdev).flat_map(|(_, _, l)| if alloc { &l.allocated } else { &l.freed }.iter().map(|(s, len)| (l.ms.start + s, len))).collect();
                if !runs.is_empty() {
                    net += runs.iter().map(|r| r.1 as i64).sum::<i64>() * if alloc { 1 } else { -1 };
                    spacemap::append(&mut data, 1 << 17, 9, true, Batch { alloc, txg: self.txg, pass: 1 }, Some(vdev), &runs)?;
                }
            }
        }
        let header = Header { object, length: data.len() as u64, alloc: net, histogram: Some([0; spacemap::HISTOGRAM_BUCKETS]) };
        let earlier = state.log.map_or(0, |l| l.1);
        let map = self.mos.object(&mut *disks, object)?;
        map.write(&mut *disks, 0, &data)?;
        if earlier > data.len() {
            map.write(&mut *disks, data.len() as u64, &vec![0u8; earlier - data.len()])?;
        }
        map.dnode.bonus = header.encode();
        state.log = Some((object, data.len()));
        state.log_entries = spacemap::decode(&data, 9)?;
        Ok(())
    }

    /// Without log space maps: each metaslab's own map gets the group's entries.
    fn log_space_in_maps(&mut self, disks: &mut dyn DisksMut, flushed: &mut BTreeMap<(u64, u64), (u64, Header)>) -> Result<()> {
        let touched: Vec<(u64, u64)> = self.alloc.loaded().filter(|(_, _, l)| l.touched() || flushed.contains_key(&(l.ms.vdev, l.ms.id))).map(|(v, id, _)| (v, id)).collect();
        for (vdev, id) in touched {
            let ashift = self.pool.labels[vdev as usize].ashift;
            let array = self.pool.labels[vdev as usize].metaslab_array;
            let loaded = self.alloc.loaded().find(|(v, i, _)| (*v, *i) == (vdev, id)).unwrap().2;
            // The map object: the metaslab's own, the one made for it earlier in this
            // commit, or a new one.
            let object = match (loaded.ms.map_object, flushed.get(&(vdev, id))) {
                (0, Some((object, _))) => *object,
                (0, None) => {
                    let object = self.new_space_map(&mut *disks, 1 << 14)?;
                    self.mos.object(&mut *disks, array)?.write(&mut *disks, id * 8, &object.to_le_bytes())?;
                    object
                }
                (object, _) => object,
            };
            let loaded = self.alloc.loaded().find(|(v, i, _)| (*v, *i) == (vdev, id)).unwrap().2;
            let base = loaded.ms.header.clone().unwrap_or(Header { object, length: 0, alloc: 0, histogram: Some([0; spacemap::HISTOGRAM_BUCKETS]) });
            let block = self.mos.object(&mut *disks, object)?.dnode.block_size;
            // The tail: what waited in log space maps for this metaslab (in its order),
            // then this group's allocations and frees.
            let pending: Vec<(bool, u64, u64)> = loaded.ms.unflushed.iter().map(|e| (e.alloc, e.offset, e.run)).chain(loaded.allocated.iter().map(|(s, l)| (true, s, l))).chain(loaded.freed.iter().map(|(s, l)| (false, s, l))).collect();
            let (tail, net) = map_tail(base.length as usize % block, block, ashift, self.two_word_entries, self.txg, &pending)?;
            // The histogram is of the space that is free once this group is on disk.
            let mut free = loaded.ms.free.clone();
            for (start, len) in loaded.held.iter().chain(loaded.freed.iter()) {
                free.add(start, len)?;
            }
            let header = Header { object, length: base.length + tail.len() as u64, alloc: base.alloc + net, histogram: base.histogram.map(|_| free.histogram(ashift)) };
            let map = self.mos.object(&mut *disks, object)?;
            map.write(&mut *disks, base.length, &tail)?;
            // An earlier pass of this commit may have written a longer tail.
            if let Some((_, earlier)) = flushed.get(&(vdev, id)) {
                if earlier.length > header.length {
                    map.write(&mut *disks, header.length, &vec![0u8; (earlier.length - header.length) as usize])?;
                }
            }
            // A pool older than the histogram keeps its short header.
            let mut bonus = header.encode();
            if base.histogram.is_none() {
                bonus.truncate(map.dnode.bonus.len().max(24));
            }
            map.dnode.bonus = bonus;
            flushed.insert((vdev, id), (object, header));
        }
        Ok(())
    }

    /// Take the shared blocks that files let go of in this transaction group out of the
    /// pool's table: the entry's count (or the entry), the count of its stretch of the
    /// vdev, and the table's totals.
    fn settle_unshared(&mut self, disks: &mut dyn DisksMut) -> Result<()> {
        for (vdev, offset, bytes, left) in core::mem::take(&mut self.unshared) {
            let table = self.clones[vdev as usize].as_ref().ok_or(Error::Corrupt("a shared block on a vdev without a table"))?;
            let (counts, entries, stretch) = (table.counts, table.entries, table.stretch);
            let object = self.mos.object(&mut *disks, entries)?;
            let max = object.dnode.max_block;
            fatzap::number_key_set(&mut ObjectBlocks { object, disks: &mut *disks }, max, offset, (left > 0).then_some(left))?;
            let object = self.mos.object(&mut *disks, counts)?;
            let gone = (left == 0) as u64;
            // The reference's bytes are no longer saved; and with the last reference
            // beyond the first gone, the block is no longer a shared one: one entry less
            // in its stretch of the vdev and in all, its bytes no longer shared.
            if gone == 1 {
                let at = offset / stretch * 2;
                let count = u16::from_le_bytes(object.read(&mut *disks, at, 2)?.try_into().unwrap()).checked_sub(1).ok_or(Error::Corrupt("the table of shared blocks counts fewer than it holds"))?;
                object.write(&mut *disks, at, &count.to_le_bytes())?;
            }
            let mut bonus = object.dnode.bonus.clone();
            for (at, less) in [(24, gone), (48, bytes), (40, gone * bytes)] {
                let v = le64(&bonus, at).checked_sub(less).ok_or(Error::Corrupt("the table of shared blocks totals less than it holds"))?;
                bonus[at..at + 8].copy_from_slice(&v.to_le_bytes());
            }
            object.dnode.bonus = bonus;
        }
        Ok(())
    }

    /// Charge space to the dataset directories: each dataset's to its own directory and,
    /// as a child's, to every parent; the meta object set's to `$MOS` and, as a child's,
    /// to the root. Idempotent: computed from the directories as of the last commit.
    fn charge_dirs(&mut self, disks: &mut dyn DisksMut) -> Result<()> {
        let mut charges: BTreeMap<u64, [Usage; 2]> = BTreeMap::new();
        let mut charge = |dir: u64, child: usize, u: Usage| {
            let c = &mut charges.entry(dir).or_default()[child];
            *c = Usage { used: c.used + u.used, compressed: c.compressed + u.compressed, uncompressed: c.uncompressed + u.uncompressed };
        };
        charge(self.mos_dir, 0, self.usage);
        charge(self.root_dir, 1, self.usage);
        for fs in &self.filesystems {
            for (i, dir) in fs.dirs.iter().enumerate() {
                charge(*dir, (i > 0) as usize, fs.usage);
            }
        }
        for (dir, [own, child]) in charges {
            let mut bonus = self.pool.mos_object(&mut *disks, dir)?.bonus;
            let breakdown = le64(&bonus, DIR_FLAGS) & 1 != 0;
            let mut add = |at: usize, delta: i64| {
                let v = (le64(&bonus, at) as i64 + delta).max(0) as u64;
                bonus[at..at + 8].copy_from_slice(&v.to_le_bytes());
            };
            add(DIR_USED, own.used + child.used);
            add(DIR_USED + 8, own.compressed + child.compressed);
            add(DIR_USED + 16, own.uncompressed + child.uncompressed);
            if breakdown {
                add(DIR_BREAKDOWN + BREAKDOWN_HEAD * 8, own.used);
                add(DIR_BREAKDOWN + BREAKDOWN_CHILD * 8, child.used);
            }
            self.mos.object(&mut *disks, dir)?.dnode.bonus = bonus;
        }
        Ok(())
    }

    /// Commit the open transaction group: after this returns, the pool on disk is the
    /// pool with every change made since the last commit, and before the uberblock is
    /// written it is the pool without any of them. `timestamp`: seconds since 1970.
    pub fn commit(&mut self, disks: &mut dyn DisksMut, timestamp: u64) -> Result<()> {
        let mut state = Commit::default();
        self.sync_filesystems(&mut *disks)?;
        self.settle_unshared(&mut *disks)?;
        if let Some(zap) = self.log_zap {
            self.tend_logs(&mut *disks, &mut state, zap)?;
        }
        let mut root = self.mos.root.clone();
        for pass in 0.. {
            if pass > 16 {
                return Err(Error::Corrupt("a commit does not settle"));
            }
            let before = (self.alloc.generation, self.usage);
            self.log_space(&mut *disks, &mut state)?;
            self.charge_dirs(&mut *disks)?;
            let mut ctx = Sync { disks: &mut *disks, pool: &self.pool, alloc: &mut self.alloc, txg: self.txg, mos: true, lz4: self.lz4, compress_data: true, raw: pass >= 3, held_until: 0, clones: &mut [], unshared: &mut Vec::new(), usage: self.usage };
            root = self.mos.sync(&mut ctx)?;
            self.usage = ctx.usage;
            if (self.alloc.generation, self.usage) == before && pass > 0 {
                break;
            }
        }
        if root == self.pool.uberblock.root {
            return Ok(()); // nothing changed: no transaction group
        }
        // Everything new is in free space. Make it durable, then switch the root: the
        // uberblock goes to the first label pair of every disk, then to the second.
        disks.flush()?;
        let slot = self.pool.uberblock.next(self.txg, timestamp, &root)?;
        let at = Uberblock::slot_offset(Uberblock::slot_of(self.txg, slot.len()), slot.len()) as u64;
        for pair in [[0usize, 2], [1, 3]] {
            for vdev in 0..self.pool.labels.len() as u64 {
                let labels = label::label_offsets(disks.size(vdev)?);
                for l in pair {
                    let mut sealed = slot.clone();
                    label::tail_seal(&mut sealed, labels[l] + at);
                    disks.write(vdev, labels[l] + at, &sealed)?;
                }
            }
            disks.flush()?;
        }
        // Start the next group from what is now on disk.
        let pool = Pool::open(&mut *disks)?;
        if pool.txg != self.txg || pool.uberblock.root != root {
            return Err(Error::Corrupt("the uberblock just written is not the pool's newest"));
        }
        self.pool = pool;
        let log = state.log.map(|(object, _)| LogMap { txg: self.txg, object, entries: state.log_entries });
        self.alloc.committed(self.txg, &state.maps, log, &state.flushed, &state.retired)?;
        self.mos = Set::open(&self.pool.mos);
        self.usage = Usage::default();
        self.reopen_filesystems(&mut *disks)?;
        for vdev in 0..self.clones.len() {
            self.clones[vdev] = crate::brt::Table::open(&self.pool, &mut *disks, vdev as u64)?;
        }
        self.txg += 1;
        Ok(())
    }
}
