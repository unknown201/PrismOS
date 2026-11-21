//! A pool's free space as it is on disk: each vdev's metaslabs, their space maps, and the
//! log space maps that hold what has not been folded into them yet.

use alloc::string::String;
use alloc::vec::Vec;

use crate::pool::Pool;
use crate::spacemap::{self, Entry, Header, Ranges};
use crate::{Disks, Error, Result, le64};

const LOG_MAPS: &str = "com.delphix:log_spacemap_zap";
const UNFLUSHED_TXGS: &str = "com.delphix:ms_unflushed_phys_txgs";
/// Log space maps count in 512-byte units over every vdev.
const LOG_SHIFT: u32 = 9;

/// One log space map: the allocations and frees of one transaction group, on any vdev.
pub struct LogMap {
    pub txg: u64,
    pub object: u64,
    pub entries: Vec<Entry>,
}

/// One metaslab, loaded.
#[derive(Debug, Clone)]
pub struct Metaslab {
    pub vdev: u64,
    pub id: u64,
    /// Byte offset in the vdev's allocatable space, and length.
    pub start: u64,
    pub size: u64,
    /// Its space map object in the MOS (0: none yet, the metaslab was never used) and that
    /// object's header.
    pub map_object: u64,
    pub header: Option<Header>,
    /// Its own map is complete for transaction groups before this one; log maps of this
    /// one and later ones apply on top (0: not tracked).
    pub unflushed_txg: u64,
    /// Free space, as offsets within the metaslab.
    pub free: Ranges,
    /// Entries of log maps that applied (they are what a flush must fold into the map).
    pub unflushed: Vec<Entry>,
}

impl Pool {
    /// How many metaslabs vdev `vdev` has.
    pub fn metaslab_count(&self, vdev: u64) -> Result<u64> {
        let label = self.labels.get(vdev as usize).ok_or(Error::Io(String::from("no such vdev")))?;
        if label.metaslab_shift < 20 || label.metaslab_shift > 60 || label.metaslab_array == 0 {
            return Err(Error::Corrupt("vdev: no metaslabs"));
        }
        Ok(label.asize >> label.metaslab_shift)
    }

    /// A space map object's header and entries (`shift`: its unit).
    pub fn space_map(&self, disks: &mut dyn Disks, object: u64, shift: u32) -> Result<(Header, Vec<Entry>)> {
        let dnode = self.mos_object(disks, object)?;
        let header = Header::parse(&dnode.bonus)?;
        if header.length % 8 != 0 || header.length > (dnode.max_block + 1) * dnode.block_size as u64 {
            return Err(Error::Corrupt("space map: its length is beyond its object"));
        }
        let raw = dnode.read(disks, 0, header.length as usize)?;
        Ok((header, spacemap::decode(&raw, shift)?))
    }

    /// The pool's log space maps, oldest first (none on a pool that was exported cleanly,
    /// or that does not use the feature).
    pub fn log_maps(&self, disks: &mut dyn Disks) -> Result<Vec<LogMap>> {
        let Some(table) = self.table(disks, 1)?.into_iter().find(|e| e.name == LOG_MAPS) else { return Ok(Vec::new()) };
        let mut maps = Vec::new();
        for e in self.table(disks, table.number())? {
            let txg = u64::from_str_radix(&e.name, 16).map_err(|_| Error::Corrupt("log space maps: a name that is not a transaction group"))?;
            let (_, entries) = self.space_map(disks, e.number(), LOG_SHIFT)?;
            maps.push(LogMap { txg, object: e.number(), entries });
        }
        maps.sort_by_key(|m| m.txg);
        Ok(maps)
    }

    /// The object holding, per metaslab of `vdev`, the transaction group its own map is
    /// complete up to (None: the pool does not track it).
    pub fn unflushed_object(&self, disks: &mut dyn Disks, vdev: u64) -> Result<Option<u64>> {
        let label = self.labels.get(vdev as usize).ok_or(Error::Io(String::from("no such vdev")))?;
        if label.top_zap == 0 {
            return Ok(None);
        }
        Ok(self.table(disks, label.top_zap)?.into_iter().find(|e| e.name == UNFLUSHED_TXGS).map(|e| e.number()))
    }

    /// Load metaslab `id` of `vdev`: its own map, then what `logs` add to it.
    pub fn metaslab(&self, disks: &mut dyn Disks, vdev: u64, id: u64, logs: &[LogMap]) -> Result<Metaslab> {
        if id >= self.metaslab_count(vdev)? {
            return Err(Error::Io(String::from("no such metaslab")));
        }
        let label = &self.labels[vdev as usize];
        let (size, shift) = (1u64 << label.metaslab_shift, label.ashift);
        let start = id << label.metaslab_shift;
        let array = self.mos_object(disks, label.metaslab_array)?;
        let map_object = le64(&array.read(disks, id * 8, 8)?, 0);
        let unflushed_txg = match self.unflushed_object(disks, vdev)? {
            Some(object) => {
                let dnode = self.mos_object(disks, object)?;
                if (id + 1) * 8 <= (dnode.max_block + 1) * dnode.block_size as u64 { le64(&dnode.read(disks, id * 8, 8)?, 0) } else { 0 }
            }
            None => 0,
        };
        let (header, mut free) = if map_object == 0 {
            let mut all = Ranges::new();
            all.add(0, size)?;
            (None, all)
        } else {
            let (header, entries) = self.space_map(disks, map_object, shift)?;
            let free = spacemap::replay_free(&entries, size)?;
            if header.alloc != (size - free.bytes()) as i64 {
                return Err(Error::Corrupt("space map: its entries do not add up to its header"));
            }
            (Some(header), free)
        };
        let mut unflushed = Vec::new();
        for log in logs.iter().filter(|l| l.txg >= unflushed_txg) {
            for e in log.entries.iter().filter(|e| e.vdev == Some(vdev) && e.offset >= start && e.offset < start + size) {
                if e.offset + e.run > start + size {
                    return Err(Error::Corrupt("log space map: a range across two metaslabs"));
                }
                let within = Entry { vdev: None, offset: e.offset - start, ..*e };
                if within.alloc { free.remove(within.offset, within.run)? } else { free.add(within.offset, within.run)? }
                unflushed.push(within);
            }
        }
        Ok(Metaslab { vdev, id, start, size, map_object, header, unflushed_txg, free, unflushed })
    }
}
