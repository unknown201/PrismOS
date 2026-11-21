//! A pool checker: walk every block the newest uberblock reaches and compare what is
//! referenced with what the space maps say is allocated. Nothing may be referenced twice,
//! lie in free space, or be allocated without a reference (a leak). This is the core of
//! what `zdb -b` checks, done by our own reader, so every test of the write path can run
//! it after every commit (and it only reads: it can be pointed at any pool).
//!
//! What is walked: the meta object set and every object in it; every dataset (head or
//! snapshot) from its record there, leaving out blocks its previous snapshot already
//! holds; the first block of each dataset's intent log; and the blocks waiting in the
//! pool's lists of deferred frees.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::blkptr::{self, BlkPtr, Kind};
use crate::dmu::{self, DNODE_BYTES, Dnode, ObjSet};
use crate::pool::Pool;
use crate::spacemap::Ranges;
use crate::{Disks, Error, Result, le64, zil};

/// Bonus type of a list of block pointers (`bpobj`).
const OT_BPOBJ_HEADER: u8 = 6;

#[derive(Debug, Default)]
pub struct Report {
    /// Blocks referenced (pointers with space on disk) and their bytes, every copy.
    pub blocks: u64,
    pub bytes: u64,
    pub datasets: u64,
    pub objects: u64,
    /// What is wrong; empty for a sound pool.
    pub problems: Vec<String>,
}

struct Walk<'a> {
    disks: &'a mut dyn Disks,
    /// Whether file contents are read too (every checksum in the pool, like a scrub).
    data: bool,
    referenced: Vec<Ranges>,
    report: Report,
}

impl Walk<'_> {
    fn problem(&mut self, what: String) {
        if self.report.problems.len() < 50 {
            self.report.problems.push(what);
        }
    }

    fn visit(&mut self, bp: &BlkPtr, what: &str) {
        let Kind::Stored(dvas) = &bp.kind else { return };
        self.report.blocks += 1;
        for dva in dvas {
            self.report.bytes += dva.asize;
            if dva.gang {
                self.problem(format!("{what}: a gang block (not followed)"));
                continue;
            }
            match self.referenced.get_mut(dva.vdev as usize) {
                Some(r) => {
                    if r.add(dva.offset, dva.asize).is_err() {
                        self.problem(format!("{what}: vdev {} offset {:#x} is referenced twice", dva.vdev, dva.offset));
                    }
                }
                None => self.problem(format!("{what}: a block on vdev {} which the pool does not have", dva.vdev)),
            }
        }
    }

    /// Walk a block and everything below it; `leaf` gets the contents of data blocks
    /// when it asks for them. Blocks born at or before `held` belong to an earlier
    /// snapshot and are not walked here.
    fn tree(&mut self, bp: &BlkPtr, held: u64, what: &str, read_leaves: bool, leaf: &mut dyn FnMut(&mut Self, &[u8]) -> Result<()>) -> Result<()> {
        if bp.is_hole() || bp.birth <= held {
            return Ok(());
        }
        self.visit(bp, what);
        if bp.level == 0 && !read_leaves && !self.data {
            return Ok(());
        }
        let block = match bp.read(self.disks) {
            Ok(b) => b,
            Err(e) => {
                self.problem(format!("{what}: a level {} block cannot be read: {e:?}", bp.level));
                return Ok(());
            }
        };
        if bp.level == 0 {
            return if read_leaves { leaf(self, &block) } else { Ok(()) };
        }
        for raw in block.chunks_exact(blkptr::SIZE) {
            match BlkPtr::parse(raw) {
                Ok(child) => self.tree(&child, held, what, read_leaves, leaf)?,
                Err(e) => self.problem(format!("{what}: a pointer in a level {} block: {e:?}", bp.level)),
            }
        }
        Ok(())
    }

    fn dnode(&mut self, dnode: &Dnode, raw: &[u8], held: u64, what: &str) -> Result<()> {
        self.report.objects += 1;
        for bp in dnode.pointers.clone() {
            self.tree(&bp, held, what, false, &mut |_, _| Ok(()))?;
        }
        if dnode.has_spill() {
            match BlkPtr::parse(&raw[DNODE_BYTES - blkptr::SIZE..]) {
                Ok(spill) => self.tree(&spill, held, what, false, &mut |_, _| Ok(()))?,
                Err(e) => self.problem(format!("{what}: its spill pointer: {e:?}")),
            }
        }
        Ok(())
    }

    /// Walk an object set; `each` sees every dnode of it (number, dnode).
    fn objset(&mut self, bp: &BlkPtr, held: u64, what: &str, each: &mut dyn FnMut(&mut Self, u64, &Dnode) -> Result<()>) -> Result<()> {
        if bp.is_hole() || bp.birth <= held {
            return Ok(());
        }
        self.visit(bp, what);
        let os = match ObjSet::open(self.disks, bp) {
            Ok(os) => os,
            Err(e) => {
                self.problem(format!("{what}: its object set cannot be read: {e:?}"));
                return Ok(());
            }
        };
        // The intent log's first block is allocated even when the log is empty.
        match os.intent_log() {
            Ok(log) => {
                self.visit(&log, what);
                if !zil::is_empty(self.disks, &log).unwrap_or(false) {
                    self.problem(format!("{what}: an intent log with records (its further blocks are not walked)"));
                }
            }
            Err(e) => self.problem(format!("{what}: its intent log header: {e:?}")),
        }
        // The accounting objects, whose dnodes are in the object-set block.
        for i in 0..3 {
            if let Some(raw) = os.phys.get(1024 + i * DNODE_BYTES..1536 + i * DNODE_BYTES) {
                if let Ok(Some(d)) = Dnode::parse(raw) {
                    self.dnode(&d, raw, held, what)?;
                }
            }
        }
        let mut number = 0u64;
        let name = String::from(what);
        for top in os.meta.pointers.clone() {
            // Each dnode block: its dnodes, and each dnode's own tree.
            let per_block = (os.meta.block_size / DNODE_BYTES) as u64;
            let before = number;
            self.tree(&top, held, what, true, &mut |walk, block| {
                for raw in block.chunks_exact(DNODE_BYTES) {
                    match Dnode::parse(raw) {
                        Ok(Some(d)) => {
                            walk.dnode(&d, raw, held, &name)?;
                            each(walk, number, &d)?;
                        }
                        Ok(None) => {}
                        Err(e) => walk.problem(format!("{name}: object {number}: {e:?}")),
                    }
                    number += 1;
                }
                Ok(())
            })?;
            // Holes skip whole ranges of object numbers: this walk only needs numbers
            // for messages, and they stay right within a top-level pointer's range.
            let span = per_block << ((os.meta.levels as u32 - 1) * os.meta.fanout_shift()).min(40);
            number = before + span;
        }
        Ok(())
    }
}

/// Check the pool. `data`: also read every file block (every checksum, as a scrub does).
pub fn check(pool: &Pool, disks: &mut dyn Disks, data: bool) -> Result<Report> {
    let mut walk = Walk { disks, data, referenced: pool.labels.iter().map(|_| Ranges::new()).collect(), report: Report::default() };
    // The meta object set, noting the datasets and the lists of deferred frees.
    let mut datasets: Vec<(u64, BlkPtr, u64)> = Vec::new();
    walk.objset(&pool.uberblock.root, 0, "the meta object set", &mut |_, number, d| {
        if d.bonus_type == dmu::OT_DSL_DATASET && d.bonus.len() >= 256 {
            datasets.push((number, BlkPtr::parse(&d.bonus[128..])?, le64(&d.bonus, 16)));
        }
        Ok(())
    })?;
    for (number, bp, held) in datasets {
        walk.report.datasets += 1;
        walk.objset(&bp, held, &format!("dataset object {number}"), &mut |_, _, _| Ok(()))?;
    }
    let directory = pool.table(walk.disks, 1)?;
    for name in ["free_bpobj", "sync_bplist"] {
        let Some(e) = directory.iter().find(|e| e.name == name) else { continue };
        let list = pool.mos_object(walk.disks, e.number())?;
        if list.bonus_type != OT_BPOBJ_HEADER || list.bonus.len() < 16 {
            walk.problem(format!("{name}: not a list of block pointers"));
            continue;
        }
        if list.bonus.len() >= 48 && le64(&list.bonus, 40) != 0 {
            walk.problem(format!("{name}: has sub-lists (not walked)"));
        }
        for i in 0..le64(&list.bonus, 0) {
            let raw = list.read(walk.disks, i * blkptr::SIZE as u64, blkptr::SIZE)?;
            walk.visit(&BlkPtr::parse(&raw)?, name);
        }
    }
    // Against the space maps: per metaslab, what is referenced must be exactly what is
    // not free.
    let logs = pool.log_maps(walk.disks)?;
    for vdev in 0..pool.labels.len() as u64 {
        let shift = pool.labels[vdev as usize].metaslab_shift;
        for id in 0..pool.metaslab_count(vdev)? {
            let ms = match pool.metaslab(walk.disks, vdev, id, &logs) {
                Ok(ms) => ms,
                Err(Error::Corrupt(why)) => {
                    walk.problem(format!("vdev {vdev} metaslab {id}: its space map does not replay: {why}"));
                    continue;
                }
                Err(e) => return Err(e),
            };
            let (start, end) = (id << shift, (id + 1) << shift);
            let mut referenced = 0;
            let within: Vec<(u64, u64)> = walk.referenced[vdev as usize].iter().filter(|(s, l)| s + l > start && *s < end).collect();
            for (s, l) in within {
                // Neighbouring blocks merge into one range, also across a metaslab's edge.
                let (s, l) = (s.max(start), (s + l).min(end) - s.max(start));
                referenced += l;
                if ms.free.overlaps(s - start, l) {
                    walk.problem(format!("vdev {vdev} metaslab {id}: {l} bytes at {s:#x} are referenced but free in the space map"));
                }
            }
            let allocated = ms.size - ms.free.bytes();
            if allocated != referenced {
                // Where: what the space map has allocated and nothing references.
                let mut unreferenced = Ranges::new();
                unreferenced.add(0, ms.size)?;
                for (s, l) in ms.free.iter() {
                    unreferenced.remove(s, l)?;
                }
                for (s, l) in walk.referenced[vdev as usize].iter().filter(|(s, l)| s + l > start && *s < end) {
                    let (s, l) = (s.max(start), (s + l).min(end) - s.max(start));
                    let _ = unreferenced.remove(s - start, l);
                }
                let places: Vec<String> = unreferenced.iter().take(6).map(|(s, l)| format!("{:#x}+{:#x}", start + s, l)).collect();
                walk.problem(format!("vdev {vdev} metaslab {id}: {allocated} bytes allocated, {referenced} referenced ({} leaked) at {}", allocated as i64 - referenced as i64, places.join(" ")));
            }
        }
    }
    Ok(walk.report)
}
