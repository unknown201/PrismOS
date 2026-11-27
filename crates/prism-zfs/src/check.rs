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

use alloc::collections::BTreeMap;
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
    /// Where the space a dnode or a dataset record claims differs from the blocks found
    /// under it (kept apart from `problems`: a pool is readable and writable with these,
    /// but `zfs list` and quotas would be off).
    pub accounting: Vec<String>,
}

struct Walk<'a> {
    disks: &'a mut dyn Disks,
    /// Whether file contents are read too (every checksum in the pool, like a scrub).
    data: bool,
    referenced: Vec<Ranges>,
    report: Report,
    /// Blocks that files share, per vdev: offset -> (references beyond the first that the
    /// pool's table records, such references met, the block's bytes on that vdev).
    shared: Vec<BTreeMap<u64, (u64, u64, u64)>>,
    /// Running totals of what `visit` saw: bytes on disk, stored bytes, and bytes as
    /// accounting counts "uncompressed".
    seen: [u64; 3],
}

impl Walk<'_> {
    fn problem(&mut self, what: String) {
        if self.report.problems.len() < 50 {
            self.report.problems.push(what);
        }
    }

    fn visit(&mut self, bp: &BlkPtr, what: &str) {
        if matches!(bp.kind, Kind::Embedded(_)) && !bp.is_metadata() {
            self.seen[2] += bp.lsize as u64;
        }
        let Kind::Stored(dvas) = &bp.kind else { return };
        self.report.blocks += 1;
        self.seen = [self.seen[0] + bp.asize(), self.seen[1] + bp.psize as u64, self.seen[2] + bp.accounted_logical()];
        for dva in dvas {
            self.report.bytes += dva.asize;
            if dva.gang {
                self.problem(format!("{what}: a gang block (not followed)"));
                continue;
            }
            match self.referenced.get_mut(dva.vdev as usize) {
                Some(r) => {
                    if let Some(entry) = self.shared.get_mut(dva.vdev as usize).and_then(|s| s.get_mut(&dva.offset)) {
                        entry.2 = dva.asize;
                    }
                    if r.add(dva.offset, dva.asize).is_err() {
                        // Twice is right for a block the table of shared blocks lists.
                        match self.shared.get_mut(dva.vdev as usize).and_then(|s| s.get_mut(&dva.offset)) {
                            Some(entry) => entry.1 += 1,
                            None => self.problem(format!("{what}: vdev {} offset {:#x} is referenced twice", dva.vdev, dva.offset)),
                        }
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
        if matches!(bp.kind, Kind::Embedded(_)) && !read_leaves {
            return Ok(());
        }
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
        let before = self.seen[0];
        for bp in dnode.pointers.clone() {
            self.tree(&bp, held, what, false, &mut |_, _| Ok(()))?;
        }
        if dnode.has_spill() {
            match BlkPtr::parse(&raw[DNODE_BYTES - blkptr::SIZE..]) {
                Ok(spill) => self.tree(&spill, held, what, false, &mut |_, _| Ok(()))?,
                Err(e) => self.problem(format!("{what}: its spill pointer: {e:?}")),
            }
        }
        // Only where nothing was left out as an earlier snapshot's.
        if held <= 1 && dnode.used != self.seen[0] - before && self.report.accounting.len() < 50 {
            self.report.accounting.push(format!("{what}: an object of type {} says it uses {} bytes, its blocks take {}", dnode.object_type, dnode.used, self.seen[0] - before));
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
                // (Allocated, but not charged to the dataset.)
                let seen = self.seen;
                self.visit(&log, what);
                self.seen = seen;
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
    let mut shared = Vec::new();
    for vdev in 0..pool.labels.len() as u64 {
        shared.push(match crate::brt::Table::open(pool, disks, vdev)? {
            Some(mut table) => table.all(pool, disks)?.iter().map(|(offset, extra)| (*offset, (*extra, 0, 0))).collect(),
            None => BTreeMap::new(),
        });
    }
    let mut walk = Walk { disks, data, referenced: pool.labels.iter().map(|_| Ranges::new()).collect(), report: Report::default(), shared, seen: [0; 3] };
    // The meta object set, noting the datasets and the lists of deferred frees.
    let mut datasets: Vec<(u64, BlkPtr, u64, [u64; 3])> = Vec::new();
    walk.objset(&pool.uberblock.root, 0, "the meta object set", &mut |_, number, d| {
        if d.bonus_type == dmu::OT_DSL_DATASET && d.bonus.len() >= 256 {
            // The record: the root, the newest snapshot's group, and the bytes it says
            // it refers to (on disk, stored, logical).
            datasets.push((number, BlkPtr::parse(&d.bonus[128..])?, le64(&d.bonus, 16), [le64(&d.bonus, 72), le64(&d.bonus, 80), le64(&d.bonus, 88)]));
        }
        Ok(())
    })?;
    for (number, bp, held, claimed) in datasets {
        walk.report.datasets += 1;
        let before = walk.seen;
        let what = format!("dataset object {number}");
        walk.objset(&bp, held, &what, &mut |_, _, _| Ok(()))?;
        let found = [walk.seen[0] - before[0], walk.seen[1] - before[1], walk.seen[2] - before[2]];
        if held <= 1 && !bp.is_hole() && found != claimed {
            walk.report.accounting.push(format!("{what}: its record says {claimed:?} bytes (on disk, stored, logical), its blocks are {found:?}"));
        }
    }
    // The dataset directories: what each says it uses is its dataset's space plus its
    // children's (where no snapshot or reservation adds to it).
    let mos_bytes = walk.seen;
    let _ = mos_bytes;
    for (name, dir, dataset) in pool.head_datasets(walk.disks)? {
        let bonus = pool.mos_object(walk.disks, dir)?.bonus;
        let record = pool.mos_object(walk.disks, dataset)?.bonus;
        if bonus.len() < 144 || record.len() < 256 || le64(&record, 16) > 1 || le64(&bonus, 72) != 0 {
            continue;
        }
        let mut expected = [le64(&record, 72), le64(&record, 80), le64(&record, 88)];
        for child in pool.table(walk.disks, le64(&bonus, 32))? {
            let c = pool.mos_object(walk.disks, child.number())?.bonus;
            if c.len() >= 64 {
                expected = [expected[0] + le64(&c, 40), expected[1] + le64(&c, 48), expected[2] + le64(&c, 56)];
            }
        }
        let claimed = [le64(&bonus, 40), le64(&bonus, 48), le64(&bonus, 56)];
        if claimed != expected {
            walk.report.accounting.push(format!("dataset {name:?}: its directory says {claimed:?} bytes (on disk, stored, logical), its dataset and children add up to {expected:?}"));
        }
        // Per user, group and project: the bytes and the number of the files they own.
        if let Ok(fs) = pool.filesystem(walk.disks, &name) {
            for line in crate::zpl::check_owners(&fs, walk.disks)? {
                walk.report.accounting.push(format!("dataset {name:?}: {line}"));
            }
        }
    }
    // The tables' own totals: shared blocks, their bytes and the bytes sharing saves
    // (a block's bytes once per reference beyond the first), and the count of shared
    // blocks per stretch of the vdev.
    for vdev in 0..pool.labels.len() as u64 {
        let Some(table) = crate::brt::Table::open(pool, walk.disks, vdev)? else { continue };
        let entries = &walk.shared[vdev as usize];
        let found = [entries.len() as u64, entries.values().map(|e| e.2).sum::<u64>(), entries.values().map(|e| e.0 * e.2).sum::<u64>()];
        let claimed = [table.total, table.used_bytes, table.saved_bytes];
        if found != claimed {
            walk.report.accounting.push(format!("vdev {vdev}: the table of shared blocks says {claimed:?} (blocks, bytes shared, bytes saved), its entries add up to {found:?}"));
        }
        let counts = pool.mos_object(walk.disks, table.counts)?;
        let mut per_stretch: BTreeMap<u64, u64> = BTreeMap::new();
        for offset in entries.keys() {
            *per_stretch.entry(offset / table.stretch).or_default() += 1;
        }
        let stored = counts.read(walk.disks, 0, ((counts.max_block + 1) * counts.block_size as u64) as usize)?;
        for (i, raw) in stored.chunks_exact(2).enumerate() {
            let (has, want) = (u16::from_le_bytes([raw[0], raw[1]]) as u64, per_stretch.get(&(i as u64)).copied().unwrap_or(0));
            if has != want && walk.report.accounting.len() < 50 {
                walk.report.accounting.push(format!("vdev {vdev}: stretch {i} of the table of shared blocks counts {has} blocks, it has {want} entries there"));
            }
        }
    }
    // Every shared block is referenced as often as its table entry says.
    let off: Vec<String> = walk.shared.iter().enumerate().flat_map(|(v, s)| s.iter().filter(|(_, e)| e.0 != e.1).map(move |(o, e)| format!("vdev {v} offset {o:#x}: the table of shared blocks says {} references beyond the first, {} were found", e.0, e.1))).take(10).collect();
    for line in off {
        walk.problem(line);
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
