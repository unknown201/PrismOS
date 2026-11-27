//! Allocation: where new blocks go, and what a transaction group took and gave back.
//!
//! Metaslabs are loaded on first use. An allocation takes the lowest run that fits in a
//! loaded metaslab, loading the next one (those already in use first) when none fits.
//! Space freed in transaction group N is recorded as free in N but not handed out again
//! before N+2, so the last two uberblocks stay intact.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::blkptr::Dva;
use crate::pool::Pool;
use crate::space::{LogMap, Metaslab};
use crate::spacemap::Ranges;
use crate::{Disks, Error, Result, le64};

/// A loaded metaslab and what the open transaction group did in it (offsets within it).
pub struct Loaded {
    /// As loaded from disk; `ms.free` is what can be allocated now.
    pub ms: Metaslab,
    pub allocated: Ranges,
    pub freed: Ranges,
    /// Freed in the previous transaction group: free on disk, not yet handed out.
    pub held: Ranges,
    /// Free on disk but in use until the commit (blocks of an intent log being
    /// replayed): not handed out, not recorded.
    pub reserved: Ranges,
}

impl Loaded {
    /// Whether the open transaction group changed the metaslab.
    pub fn touched(&self) -> bool {
        !self.allocated.is_empty() || !self.freed.is_empty()
    }
}

struct Vdev {
    ashift: u32,
    shift: u32,
    /// Space map object per metaslab (0: never used).
    maps: Vec<u64>,
    loaded: BTreeMap<u64, Loaded>,
}

pub struct Allocator {
    logs: Vec<LogMap>,
    vdevs: Vec<Vdev>,
    turn: usize,
    /// Counts every allocation and free: unchanged means nothing moved.
    pub generation: u64,
}

impl Allocator {
    pub fn new(pool: &Pool, disks: &mut dyn Disks) -> Result<Allocator> {
        let logs = pool.log_maps(disks)?;
        let mut vdevs = Vec::new();
        for (id, label) in pool.labels.iter().enumerate() {
            let count = pool.metaslab_count(id as u64)?;
            let array = pool.mos_object(disks, label.metaslab_array)?;
            let raw = array.read(disks, 0, count as usize * 8)?;
            vdevs.push(Vdev { ashift: label.ashift, shift: label.metaslab_shift, maps: (0..count as usize).map(|i| le64(&raw, i * 8)).collect(), loaded: BTreeMap::new() });
        }
        Ok(Allocator { logs, vdevs, turn: 0, generation: 0 })
    }

    /// The sector size every allocation is a multiple of (the largest of the vdevs').
    pub fn sector(&self) -> u64 {
        1 << self.vdevs.iter().map(|v| v.ashift).max().unwrap_or(9)
    }

    fn load(&mut self, pool: &Pool, disks: &mut dyn Disks, vdev: usize, id: u64) -> Result<&mut Loaded> {
        let v = self.vdevs.get_mut(vdev).ok_or(Error::Corrupt("a block on a vdev the pool does not have"))?;
        if !v.loaded.contains_key(&id) {
            let ms = pool.metaslab(disks, vdev as u64, id, &self.logs)?;
            v.loaded.insert(id, Loaded { ms, allocated: Ranges::new(), freed: Ranges::new(), held: Ranges::new(), reserved: Ranges::new() });
        }
        Ok(v.loaded.get_mut(&id).unwrap())
    }

    fn alloc_on(&mut self, pool: &Pool, disks: &mut dyn Disks, vdev: usize, size: u64) -> Result<Option<Dva>> {
        let (shift, sector) = (self.vdevs[vdev].shift, 1u64 << self.vdevs[vdev].ashift);
        // Loaded metaslabs first, then the rest: those with a space map before the unused.
        let mut order: Vec<u64> = self.vdevs[vdev].loaded.keys().copied().collect();
        let maps = &self.vdevs[vdev].maps;
        order.extend((0..maps.len() as u64).filter(|i| maps[*i as usize] != 0 && !self.vdevs[vdev].loaded.contains_key(i)));
        order.extend((0..maps.len() as u64).filter(|i| maps[*i as usize] == 0 && !self.vdevs[vdev].loaded.contains_key(i)));
        for id in order {
            let loaded = self.load(pool, disks, vdev, id)?;
            if let Some(at) = loaded.ms.free.first_fit(size, sector) {
                loaded.ms.free.remove(at, size)?;
                loaded.allocated.add(at, size)?;
                self.generation += 1;
                return Ok(Some(Dva { vdev: vdev as u64, offset: (id << shift) + at, asize: size, gang: false }));
            }
        }
        Ok(None)
    }

    /// `size` bytes (a multiple of `sector()`) for one copy of a block, on a vdev not in
    /// `avoid` if there is one with room.
    pub fn alloc(&mut self, pool: &Pool, disks: &mut dyn Disks, size: u64, avoid: &[u64]) -> Result<Dva> {
        if size == 0 || size % self.sector() != 0 {
            return Err(Error::Corrupt("an allocation that is not whole sectors"));
        }
        let count = self.vdevs.len();
        self.turn = (self.turn + 1) % count;
        let mut order: Vec<usize> = (0..count).map(|i| (self.turn + i) % count).collect();
        order.sort_by_key(|v| avoid.contains(&(*v as u64))); // stable: the avoided last
        for vdev in order {
            if let Some(dva) = self.alloc_on(pool, disks, vdev, size)? {
                return Ok(dva);
            }
        }
        Err(Error::Io(String::from("the pool has no free run long enough")))
    }

    /// Give a copy back. One allocated in the open transaction group (`ours`) is simply
    /// free again; an older one is recorded as freed and held back.
    pub fn free(&mut self, pool: &Pool, disks: &mut dyn Disks, dva: &Dva, ours: bool) -> Result<()> {
        if dva.gang {
            return Err(Error::Unsupported("freeing a gang block".into()));
        }
        let v = self.vdevs.get(dva.vdev as usize).ok_or(Error::Corrupt("a block on a vdev the pool does not have"))?;
        let (id, at) = (dva.offset >> v.shift, dva.offset & ((1 << v.shift) - 1));
        if id >= v.maps.len() as u64 || at + dva.asize > 1 << v.shift {
            return Err(Error::Corrupt("a block beyond its vdev, or across two metaslabs"));
        }
        let loaded = self.load(pool, disks, dva.vdev as usize, id)?;
        if ours {
            loaded.allocated.remove(at, dva.asize)?;
            loaded.ms.free.add(at, dva.asize)?;
        } else {
            if loaded.ms.free.overlaps(at, dva.asize) || loaded.held.overlaps(at, dva.asize) {
                return Err(Error::Corrupt("a block to free lies in free space"));
            }
            loaded.freed.add(at, dva.asize)?;
        }
        self.generation += 1;
        Ok(())
    }

    /// The pool's log space maps as of the last commit, oldest first.
    pub fn logs(&self) -> &[LogMap] {
        &self.logs
    }

    /// Metaslab `id` of `vdev`, loaded if it was not.
    pub fn metaslab(&mut self, pool: &Pool, disks: &mut dyn Disks, vdev: u64, id: u64) -> Result<&Loaded> {
        self.load(pool, disks, vdev as usize, id).map(|l| &*l)
    }

    /// Keep a copy of a block from being handed out until the commit, if the space maps
    /// call its space free (a log block written for a transaction group that never
    /// reached the disk). Returns whether the space maps have it allocated instead.
    pub fn reserve(&mut self, pool: &Pool, disks: &mut dyn Disks, dva: &Dva) -> Result<bool> {
        let v = self.vdevs.get(dva.vdev as usize).ok_or(Error::Corrupt("a block on a vdev the pool does not have"))?;
        let (id, at) = (dva.offset >> v.shift, dva.offset & ((1 << v.shift) - 1));
        if dva.gang || id >= v.maps.len() as u64 || at + dva.asize > 1 << v.shift {
            return Err(Error::Corrupt("a log block that is ganged, beyond its vdev, or across two metaslabs"));
        }
        let loaded = self.load(pool, disks, dva.vdev as usize, id)?;
        if loaded.ms.free.contains(at, dva.asize) {
            loaded.ms.free.remove(at, dva.asize)?;
            loaded.reserved.add(at, dva.asize)?;
            return Ok(false);
        }
        if loaded.ms.free.overlaps(at, dva.asize) || loaded.reserved.overlaps(at, dva.asize) {
            return Err(Error::Corrupt("a log block that is half free, or held twice"));
        }
        Ok(true)
    }

    /// Every loaded metaslab, by (vdev, metaslab).
    pub fn loaded(&self) -> impl Iterator<Item = (u64, u64, &Loaded)> {
        self.vdevs.iter().enumerate().flat_map(|(v, vdev)| vdev.loaded.iter().map(move |(id, l)| (v as u64, *id, l)))
    }

    /// The open transaction group is on disk: `flushed` gives, per metaslab whose own
    /// space map was written or made, its object and header. What was freed becomes held,
    /// what was held becomes free.
    pub fn committed(&mut self, txg: u64, flushed: &BTreeMap<(u64, u64), (u64, crate::spacemap::Header)>, log: Option<LogMap>, folded: &[(u64, u64)], retired: &[u64]) -> Result<()> {
        // A log space map written for this group applies to metaslabs loaded from now on;
        // retired logs to none.
        let logged = log.is_some();
        self.logs.retain(|l| !retired.contains(&l.txg));
        self.logs.extend(log);
        for (v, vdev) in self.vdevs.iter_mut().enumerate() {
            for (id, l) in vdev.loaded.iter_mut() {
                if let Some((object, header)) = flushed.get(&(v as u64, *id)) {
                    l.ms.map_object = *object;
                    l.ms.header = Some(header.clone());
                    l.ms.unflushed_txg = txg;
                    vdev.maps[*id as usize] = *object;
                }
                // What waits in logs for this metaslab: nothing older once it was folded
                // into its map, and from now on this group's entries.
                if folded.contains(&(v as u64, *id)) {
                    l.ms.unflushed.clear();
                }
                if logged {
                    let entry = |alloc: bool| move |(offset, run): (u64, u64)| crate::spacemap::Entry { alloc, vdev: None, offset, run };
                    l.ms.unflushed.extend(l.allocated.iter().map(entry(true)));
                    l.ms.unflushed.extend(l.freed.iter().map(entry(false)));
                }
                let held = core::mem::take(&mut l.held);
                for (start, len) in held.iter() {
                    l.ms.free.add(start, len)?;
                }
                l.held = core::mem::take(&mut l.freed);
                l.allocated = Ranges::new();
                for (start, len) in core::mem::take(&mut l.reserved).iter() {
                    l.ms.free.add(start, len)?;
                }
            }
        }
        Ok(())
    }
}
