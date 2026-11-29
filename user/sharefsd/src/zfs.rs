//! ZFS datasets as shares: a declared share whose target is `zfs/<pool>[:<dataset>...]`
//! (as `share define photos //zfs/cloud-store:skydrive folder photos`) is a dataset of a
//! pool on this machine's own disks, read in place with `prism-zfs` through the block
//! service's foreign-disk requests. Read-only by construction: `prism_zfs::Disks` has no
//! write, the block service has no request that writes a foreign disk, and every changing
//! request on such a share answers EROFS before it gets here.
//!
//! The pool is not PrismOS's and nobody else has it open while PrismOS runs on the
//! machine, so what is read does not change: folder listings, attributes and blocks are
//! kept once read (within `CACHE_BYTES`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, blk, slots};
use prism_rt::{dprintln, ipc, mem};
use prism_zfs::label::{LABEL_BYTES, Label};
use prism_zfs::pool::{Fs, Kind, Pool};
use prism_zfs::{Disks, Error};

/// The block service, with the right to read foreign disks.
const BLK: CapSlot = slots::ARG2;
/// A view's tree number with this bit names a ZFS mount; an open handle with `HANDLE`.
pub const TREE: usize = 1 << 31;
pub const HANDLE: u64 = 1 << 32;
/// Blocks kept (a pool's metadata is read over and over: every object lookup goes
/// through the same few blocks of the object set).
const CACHE_BYTES: usize = 48 << 20;

type R<T> = Result<T, u64>;

/// The pool's disks through the block service: top-level vdev -> foreign disk index.
struct BlkDisks {
    vdevs: Vec<u64>,
    frame: CapSlot,
    va: u64,
    cache: BTreeMap<(u64, u64, usize), Vec<u8>>,
    cached: usize,
}

const FRAME_PAGES: u64 = 256;

fn read_foreign(frame: CapSlot, va: u64, index: u64, offset: u64, buf: &mut [u8]) -> prism_zfs::Result<()> {
    if offset % 512 != 0 || buf.len() % 512 != 0 {
        return Err(Error::Io(String::from("an unaligned read")));
    }
    let mut done = 0;
    while done < buf.len() {
        let n = (buf.len() - done).min(FRAME_PAGES as usize * 4096);
        // The message carries a copy of the frame's capability; the block service drops its own.
        let r = ipc::Message::new(blk::FOREIGN_READ_FRAME).word(index).word((offset + done as u64) / 512).word(n as u64 / 512).word(0).cap(frame).call(BLK);
        match r {
            Ok(r) if r.label() == 0 => {}
            Ok(r) => {
                let mut why = [0u8; 64];
                let n = r.bytes_at(0, &mut why);
                return Err(Error::Io(alloc::format!("disk {index}: read at {}: {}", offset + done as u64, String::from_utf8_lossy(&why[..n]))));
            }
            Err(_) => return Err(Error::Io(alloc::format!("disk {index}: the block service did not answer"))),
        }
        // SAFETY: FRAME_PAGES pages are mapped at va for this process's lifetime.
        buf[done..done + n].copy_from_slice(unsafe { core::slice::from_raw_parts(va as *const u8, n) });
        done += n;
    }
    Ok(())
}

impl Disks for BlkDisks {
    fn read(&mut self, vdev: u64, offset: u64, buf: &mut [u8]) -> prism_zfs::Result<()> {
        if let Some(hit) = self.cache.get(&(vdev, offset, buf.len())) {
            buf.copy_from_slice(hit);
            return Ok(());
        }
        let index = *self.vdevs.get(vdev as usize).ok_or(Error::Io(String::from("no disk for a vdev")))?;
        read_foreign(self.frame, self.va, index, offset, buf)?;
        if self.cached + buf.len() > CACHE_BYTES {
            self.cache.clear();
            self.cached = 0;
        }
        self.cached += buf.len();
        self.cache.insert((vdev, offset, buf.len()), buf.to_vec());
        Ok(())
    }
}

/// A dataset mounted from a pool.
pub struct Mount {
    /// The target it was asked for by (`zfs/<pool>[:<dataset>]`).
    pub target: String,
    disks: BlkDisks,
    fs: Fs,
    /// STATFS's words (the pool does not change while it is mounted here).
    pub space: [u64; 3],
    /// Folder object -> its entries; object -> STAT's words. Never stale (see above).
    folders: BTreeMap<u64, Vec<(String, u64)>>,
    stats: BTreeMap<u64, [u64; 4]>,
}

/// An open file or folder of a mount.
pub struct ZOpen {
    pub badge: u64,
    pub mount: usize,
    pub object: u64,
    pub attrs: [u64; 4],
}

fn errno(e: Error) -> u64 {
    match e {
        Error::Io(m) => {
            dprintln!("sharefsd: zfs: {m}");
            5
        }
        Error::Corrupt(m) => {
            dprintln!("sharefsd: zfs: {m}");
            5
        }
        Error::Unsupported(m) => {
            dprintln!("sharefsd: zfs: not read by this reader: {m}");
            95
        }
    }
}

impl Mount {
    /// Find the pool `target` names among the machine's foreign disks and open its dataset.
    pub fn open(target: &str) -> R<Mount> {
        let spec = target.strip_prefix("zfs/").ok_or(22u64)?;
        let (pool_name, dataset) = spec.split_once(':').unwrap_or((spec, ""));
        let dataset = dataset.replace(':', "/");
        let (frame, va) = mem::alloc_mapped(FRAME_PAGES).map_err(|_| 12u64)?;
        // Every foreign disk's label: the ones of this pool, by their place in it.
        let mut members: Vec<(u64, u64, u64)> = Vec::new(); // (vdev id, disk index, vdev count)
        let mut label = alloc::vec![0u8; LABEL_BYTES];
        let mut index = 0;
        loop {
            match ipc::Message::new(blk::FOREIGN_INFO).word(index).call(BLK) {
                Ok(r) if r.label() == 0 => {}
                _ => break,
            }
            match read_foreign(frame, va, index, 0, &mut label).and_then(|_| Label::parse(&label)) {
                Ok(l) if l.pool == pool_name => members.push((l.vdev_id, index, l.vdev_children)),
                Ok(_) => {}
                // Not a ZFS disk, or one this reader does not handle: said once per mount.
                Err(e) => dprintln!("sharefsd: zfs: foreign disk {index}: no usable ZFS label ({e:?})"),
            }
            index += 1;
        }
        let count = members.first().map_or(0, |m| m.2);
        members.sort();
        if count == 0 || members.len() as u64 != count || members.iter().enumerate().any(|(i, m)| m.0 != i as u64) {
            dprintln!("sharefsd: zfs: pool {pool_name:?}: {} of its {count} disk(s) found among {index} foreign disk(s)", members.len());
            return Err(2);
        }
        let mut disks = BlkDisks { vdevs: members.iter().map(|m| m.1).collect(), frame, va, cache: BTreeMap::new(), cached: 0 };
        let pool = Pool::open(&mut disks).map_err(errno)?;
        let fs = pool.filesystem(&mut disks, &dataset).map_err(errno)?;
        dprintln!("sharefsd: zfs: pool {:?} ({} disk(s), txg {}), dataset {dataset:?} mounted read-only", pool.name, count, pool.txg);
        // Total, available and free bytes as OpenZFS's own statfs gives them: free less the
        // slop it never hands out (a thirty-second of the pool, 128 MiB to 128 GiB).
        let (total, used) = pool.space(&mut disks).map_err(errno)?;
        let free = total.saturating_sub(used);
        let space = [total, free.saturating_sub((total / 32).clamp(128 << 20, 128 << 30)), free];
        Ok(Mount { target: String::from(target), disks, fs, space, folders: BTreeMap::new(), stats: BTreeMap::new() })
    }

    fn entries(&mut self, folder: u64) -> R<&Vec<(String, u64)>> {
        if !self.folders.contains_key(&folder) {
            let list = self.fs.read_dir(&mut self.disks, folder).map_err(|e| match e {
                Error::Io(m) if m == "not a folder" => 20,
                e => errno(e),
            })?;
            if self.folders.len() > 4096 {
                self.folders.clear();
            }
            self.folders.insert(folder, list.into_iter().map(|e| (e.name, e.object)).collect());
        }
        Ok(&self.folders[&folder])
    }

    /// The object a share-relative path names.
    pub fn lookup(&mut self, path: &str) -> R<u64> {
        let mut object = self.fs.root;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            object = self.entries(object)?.iter().find(|e| e.0 == part).ok_or(2u64)?.1;
        }
        Ok(object)
    }

    /// STAT's words for an object: is a folder, size, modified (Unix seconds), attributes.
    pub fn stat(&mut self, object: u64) -> R<[u64; 4]> {
        if let Some(s) = self.stats.get(&object) {
            return Ok(*s);
        }
        let st = self.fs.stat(&mut self.disks, object).map_err(errno)?;
        let words = [(st.kind == Kind::Dir) as u64, st.size, st.mtime.0, 0];
        if self.stats.len() > 65536 {
            self.stats.clear();
        }
        self.stats.insert(object, words);
        Ok(words)
    }

    /// A folder's entries with their STAT words.
    pub fn list(&mut self, path: &str) -> R<Vec<(String, [u64; 4])>> {
        let folder = self.lookup(path)?;
        let entries = self.entries(folder)?.clone();
        entries.into_iter().map(|(name, object)| Ok((name, self.stat(object)?))).collect()
    }

    /// Bytes of a file from `offset` into `out`; the count (0 at the end).
    pub fn read(&mut self, object: u64, offset: u64, out: &mut [u8]) -> R<usize> {
        let data = self.fs.read(&mut self.disks, object, offset, out.len()).map_err(|e| match e {
            Error::Io(m) if m == "not a file" => 21,
            e => errno(e),
        })?;
        out[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }
}
