//! ZFS datasets as shares: a declared share whose target is `zfs/<pool>[:<dataset>...]`
//! (as `share define photos //zfs/cloud-store:skydrive folder photos`) is a dataset of a
//! pool on this machine's own disks, used in place with `prism-zfs` through the block
//! service's foreign-disk requests.
//!
//! Read-only unless three things hold: the share is declared writable, the machine's
//! owner put the pool on the block service's write list (without that the block service
//! refuses every write to a disk that is not PrismOS's, and this service does not even
//! hold the right to ask), and `prism-zfs` finds nothing in the pool or the dataset that
//! it does not write (it then says what, and the mount is read-only). A read-only mount
//! is as before: `prism_zfs::Disks` has no write, and every changing request answers
//! EROFS.
//!
//! A writable mount holds the pool open (`prism_zfs::txg::Writer`; the pool's labels say
//! it is in use by PrismOS) and answers reads from the writer, which knows what it has
//! changed. A change is committed when the file it was made through is closed or
//! flushed, after every change of names (create, remove, rename, mkdir), and when
//! `COMMIT_BYTES` have been written; a commit is the pool's own transaction group, so
//! after a stop without warning the pool is the last commit, whole.
//!
//! Read-only: the pool is not PrismOS's and nobody else has it open while PrismOS runs
//! on the machine, so what is read does not change: folder listings, attributes and
//! blocks are kept once read (within `CACHE_BYTES`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, blk, slots};
use prism_rt::{dprintln, ipc, mem};
use prism_zfs::label::{LABEL_BYTES, Label};
use prism_zfs::pool::{Fs, Kind, Pool};
use prism_zfs::txg::Writer;
use prism_zfs::{Disks, DisksMut, Error};

/// Written bytes after which a writable mount commits without being asked.
const COMMIT_BYTES: u64 = 64 << 20;
/// How long a change may wait for its commit (OpenZFS's transaction groups: 5 s). A
/// FLUSH (fsync) commits at once. A commit per file made and per file closed was 140 ms
/// a file (3000 small files: 7 minutes).
const COMMIT_MS: u64 = 5000;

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
    /// Each vdev's disk size in bytes.
    sizes: Vec<u64>,
    frame: CapSlot,
    va: u64,
    cache: BTreeMap<(u64, u64, usize), Vec<u8>>,
    cached: usize,
}

const FRAME_PAGES: u64 = 256;

/// A request for a foreign disk, asked again every quarter of a second for as long as the
/// block service says the disk is away (`blk::AWAY`: a USB disk that stopped answering
/// and is being waited for; the block service gives up after its own time, with a
/// failure). The request changes nothing until it is done, so asking again is asking once.
fn ask(request: impl Fn() -> ipc::Message<'static>) -> Result<ipc::Reply, prism_abi::Error> {
    static TIMER: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    loop {
        match request().call(BLK) {
            Ok(r) if r.label() == blk::AWAY => {
                let mut ntf = TIMER.load(core::sync::atomic::Ordering::Relaxed);
                if ntf == 0 {
                    ntf = ipc::notification_create().unwrap_or(0);
                    TIMER.store(ntf, core::sync::atomic::Ordering::Relaxed);
                }
                if ntf == 0 || ipc::timer_set(ntf, 250, 1).is_err() || ipc::wait(ntf).is_err() {
                    let until = prism_rt::sys::uptime_ms() + 250;
                    while prism_rt::sys::uptime_ms() < until {
                        prism_rt::sys::yield_now();
                    }
                }
            }
            r => return r,
        }
    }
}

fn read_foreign(frame: CapSlot, va: u64, index: u64, offset: u64, buf: &mut [u8]) -> prism_zfs::Result<()> {
    if offset % 512 != 0 || buf.len() % 512 != 0 {
        return Err(Error::Io(String::from("an unaligned read")));
    }
    let mut done = 0;
    while done < buf.len() {
        let n = (buf.len() - done).min(FRAME_PAGES as usize * 4096);
        // The message carries a copy of the frame's capability; the block service drops its own.
        let r = ask(|| ipc::Message::new(blk::FOREIGN_READ_FRAME).word(index).word((offset + done as u64) / 512).word(n as u64 / 512).word(0).cap(frame));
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

impl DisksMut for BlkDisks {
    fn write(&mut self, vdev: u64, offset: u64, data: &[u8]) -> prism_zfs::Result<()> {
        if offset % 512 != 0 || data.len() % 512 != 0 {
            return Err(Error::Io(String::from("an unaligned write")));
        }
        let index = *self.vdevs.get(vdev as usize).ok_or(Error::Io(String::from("no disk for a vdev")))?;
        // What was read from where this lands is no longer what is there.
        let end = offset + data.len() as u64;
        self.cache.retain(|key, _| key.0 != vdev || key.1 >= end || key.1 + key.2 as u64 <= offset);
        self.cached = self.cache.values().map(|v| v.len()).sum();
        let mut done = 0;
        while done < data.len() {
            let n = (data.len() - done).min(FRAME_PAGES as usize * 4096);
            // SAFETY: FRAME_PAGES pages are mapped at va for this process's lifetime.
            unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, n) }.copy_from_slice(&data[done..done + n]);
            let frame = self.frame;
            let r = ask(|| ipc::Message::new(blk::FOREIGN_WRITE_FRAME).word(index).word((offset + done as u64) / 512).word(n as u64 / 512).word(0).cap(frame));
            match r {
                Ok(r) if r.label() == 0 => {}
                Ok(r) => {
                    let mut why = [0u8; 96];
                    let n = r.bytes_at(0, &mut why);
                    return Err(Error::Io(alloc::format!("disk {index}: write refused: {}", String::from_utf8_lossy(&why[..n]))));
                }
                Err(_) => return Err(Error::Io(alloc::format!("disk {index}: the block service did not answer"))),
            }
            done += n;
        }
        Ok(())
    }
    fn size(&mut self, vdev: u64) -> prism_zfs::Result<u64> {
        self.sizes.get(vdev as usize).copied().ok_or(Error::Io(String::from("no disk for a vdev")))
    }
    fn flush(&mut self) -> prism_zfs::Result<()> {
        for index in &self.vdevs {
            match ask(|| ipc::Message::new(blk::FOREIGN_FLUSH).word(*index)) {
                Ok(r) if r.label() == 0 => {}
                _ => return Err(Error::Io(alloc::format!("disk {index}: flush failed"))),
            }
        }
        Ok(())
    }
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
    /// Its pool's GUID, and whether it was asked for writable (it may have come out
    /// read-only all the same): what a takeover of the pool goes by (`take_over`).
    pub guid: u64,
    pub asked_rw: bool,
    disks: BlkDisks,
    fs: Fs,
    /// The pool held open for writing, with the dataset's handle in it, and the bytes
    /// written and requests answered since the last commit (None: a read-only mount).
    rw: Option<(Writer, usize)>,
    written: u64,
    answered: u64,
    /// When the oldest change not yet committed was made (uptime, ms; 0: none).
    dirty_since: u64,
    /// STATFS's words (a read-only mount's pool does not change while it is mounted
    /// here; a writable one's are taken again after every commit).
    pub space: [u64; 3],
    /// Handed back (`release`): the machine is going down, nothing is answered any more.
    pub released: bool,
    /// Folder object -> its entries; object -> STAT's words. Never stale (see above).
    folders: BTreeMap<u64, Vec<(String, u64)>>,
    stats: BTreeMap<u64, [u64; 4]>,
}

/// STATFS's words from a pool's size and used bytes: total, available and free as
/// OpenZFS's own statfs gives them: free less the slop it never hands out (a
/// thirty-second of the pool, 128 MiB to 128 GiB).
fn space_words((total, used): (u64, u64)) -> [u64; 3] {
    let free = total.saturating_sub(used);
    [total, free.saturating_sub((total / 32).clamp(128 << 20, 128 << 30)), free]
}

/// An open file or folder of a mount.
pub struct ZOpen {
    pub badge: u64,
    pub mount: usize,
    pub object: u64,
    pub attrs: [u64; 4],
    /// Written through since it was opened (its close commits).
    pub wrote: bool,
    /// Opened for writing (the caller's view allowed it then): WRITE, WRITE_FRAME and
    /// TRUNCATE need it. A mount is shared by everyone granted its target, writable when one
    /// grant is; a read-only grantee's handle must not write through it (review 3, H3).
    pub write: bool,
}

/// Now, as file times are kept: seconds since 1970 and nanoseconds.
fn now() -> (u64, u64) {
    let ms = prism_rt::sys::wall_ms();
    (ms / 1000, ms % 1000 * 1_000_000)
}

/// A path's folder and last name.
fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

/// The errno of something the writer said (it speaks in sentences).
fn werrno(e: Error) -> u64 {
    match &e {
        Error::Io(m) if m.contains("exists already") => 17,
        Error::Io(m) if m.starts_with("no ") => 2,
        Error::Io(m) if m.contains("is not empty") => 39,
        Error::Io(m) if m.contains("is a folder") => 21,
        Error::Io(m) if m.contains("not a folder") => 20,
        Error::Io(m) if m.contains("not a file") => 21,
        Error::Io(m) if m.contains("no free run") => 28,
        Error::Io(m) if m.contains("is not a file name") || m.contains("cannot move into itself") => 22,
        _ => errno(e),
    }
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
    pub fn open(target: &str, writable: bool, node: &str, takeover: &mut Vec<Seen>) -> R<Mount> {
        let spec = target.strip_prefix("zfs/").ok_or(22u64)?;
        let (pool_name, dataset) = spec.split_once(':').unwrap_or((spec, ""));
        let dataset = dataset.replace(':', "/");
        let (frame, va) = mem::alloc_mapped(FRAME_PAGES).map_err(|_| 12u64)?;
        // Every foreign disk's label: the ones of this pool, by their place in it.
        let mut named: Vec<(u64, (u64, u64, u64, u64))> = Vec::new(); // (pool GUID, (vdev id, disk index, vdev count, bytes))
        let mut label = alloc::vec![0u8; LABEL_BYTES];
        let mut index = 0;
        loop {
            let bytes = match ipc::Message::new(blk::FOREIGN_INFO).word(index).call(BLK) {
                Ok(r) if r.label() == 0 => r.word(0) * 512,
                _ => break,
            };
            match read_foreign(frame, va, index, 0, &mut label).and_then(|_| Label::parse_checked(&label, 0)) {
                Ok(l) if l.pool == pool_name => named.push((l.pool_guid, (l.vdev_id, index, l.vdev_children, bytes))),
                Ok(_) => {}
                // Not a ZFS disk, or one this reader does not handle: said once per mount.
                Err(e) => dprintln!("sharefsd: zfs: foreign disk {index}: no usable ZFS label ({e:?})"),
            }
            index += 1;
        }
        // A pool is its GUID: disks of another pool of the same name (an older one, a
        // disk somebody plugged in) are no members of this one (review 3, L11). Among
        // several pools of the name, the one that is whole is meant; two whole ones are
        // not chosen between.
        let whole = |members: &[(u64, u64, u64, u64)]| members.first().is_some_and(|m| m.2 != 0 && members.len() as u64 == m.2) && members.iter().enumerate().all(|(i, m)| m.0 == i as u64);
        let mut guids: Vec<u64> = named.iter().map(|n| n.0).collect();
        guids.sort();
        guids.dedup();
        let mut pools: Vec<Vec<(u64, u64, u64, u64)>> = guids.iter().map(|g| named.iter().filter(|n| n.0 == *g).map(|n| n.1).collect()).collect();
        pools.iter_mut().for_each(|p| p.sort());
        pools.retain(|p| whole(p));
        if pools.len() != 1 {
            match pools.len() {
                0 => dprintln!("sharefsd: zfs: pool {pool_name:?}: {} disk(s) of {} pool(s) of that name found among {index} foreign disk(s), none of them whole", named.len(), guids.len()),
                n => dprintln!("sharefsd: zfs: {n} whole pools are named {pool_name:?}: neither is mounted (take one's disks away, or rename it on another system)"),
            }
            return Err(2);
        }
        let members = pools.remove(0);
        let count = members.len() as u64;
        let mut disks = BlkDisks { vdevs: members.iter().map(|m| m.1).collect(), sizes: members.iter().map(|m| m.3).collect(), frame, va, cache: BTreeMap::new(), cached: 0 };
        let pool = Pool::open(&mut disks).map_err(errno)?;
        let fs = pool.filesystem(&mut disks, &dataset).map_err(errno)?;
        // Writable, if asked for and everything allows it; otherwise read-only, saying why.
        let rw = if writable {
            // Held in this machine's own name (the node's, as procd says it with a grant):
            // another PrismOS machine's pool is not ours.
            let host = prism_zfs::txg::Host::of_node(node);
            dprintln!("sharefsd: zfs: pool {pool_name:?} is held as host {:?} (id {:08x})", host.name, host.id);
            let guid = pool.labels.first().map_or(0, |l| l.pool_guid);
            let opened = match Writer::open_by(&mut disks, host.clone()) {
                // In use by another host, which the machine's owner says is gone (the
                // word a hypervisor gave at start, kept for this mount: `Seen`): taken
                // if it is as the owner saw it and nobody writes it (`take`). The word is
                // used up whatever comes of it.
                Err(Error::Unsupported(why)) if why.contains("is not exported") && takeover.iter().any(|s| s.guid == guid) => {
                    let seen = takeover.swap_remove(takeover.iter().position(|s| s.guid == guid).unwrap());
                    if prism_rt::sys::uptime_ms() > seen.until_ms {
                        dprintln!("sharefsd: zfs: pool {pool_name:?} ({guid:#x}): the word to take it over is too old: not used");
                        Err(Error::Unsupported(why))
                    } else {
                        match take(&mut disks, &seen, host) {
                            Ok(writer) => Ok(writer),
                            Err(e) => {
                                dprintln!("sharefsd: zfs: pool {pool_name:?} ({guid:#x}) is not taken over: it {e}");
                                Err(Error::Unsupported(why))
                            }
                        }
                    }
                }
                r => r,
            };
            match opened {
                Ok(mut writer) => match writer.open_fs(&mut disks, &dataset) {
                    Ok(handle) => Some((writer, handle)),
                    Err(e) => {
                        dprintln!("sharefsd: zfs: dataset {dataset:?} is mounted read-only: {e:?}");
                        // The pool was marked as ours when it was opened: hand it back.
                        if let Err(e) = writer.export(&mut disks, now().0) {
                            dprintln!("sharefsd: zfs: pool {pool_name:?} could not be marked exported again: {e:?}");
                        }
                        None
                    }
                },
                Err(e) => {
                    dprintln!("sharefsd: zfs: pool {pool_name:?} is mounted read-only: {e:?}");
                    None
                }
            }
        } else {
            None
        };
        dprintln!("sharefsd: zfs: pool {:?} ({} disk(s), txg {}), dataset {dataset:?} mounted {}", pool.name, count, pool.txg, if rw.is_some() { "for reading and writing" } else { "read-only" });
        // Total, available and free bytes as OpenZFS's own statfs gives them: free less the
        // slop it never hands out (a thirty-second of the pool, 128 MiB to 128 GiB).
        let space = space_words(pool.space(&mut disks).map_err(errno)?);
        Ok(Mount { target: String::from(target), guid: pool.guid, asked_rw: writable, disks, fs, rw, written: 0, answered: 0, dirty_since: 0, space, released: false, folders: BTreeMap::new(), stats: BTreeMap::new() })
    }

    /// A mount that is replaced by a new one of the same target (`take_over`): its
    /// transfer frame is given back. (Read-only: there is nothing to commit.)
    pub fn close(self) {
        self.disks.free();
    }

    /// Commit and hand the pool back (its labels say "exported"): before the machine
    /// restarts or turns off. Whether there was a pool to hand back.
    pub fn release(&mut self) -> R<bool> {
        self.released = true;
        let Some((writer, _)) = self.rw.take() else { return Ok(false) };
        writer.export(&mut self.disks, now().0).map_err(|e| {
            dprintln!("sharefsd: zfs: {}: the pool could not be handed back: {e:?}", self.target);
            errno(e)
        })?;
        dprintln!("sharefsd: zfs: {}: committed and handed back (exported)", self.target);
        Ok(true)
    }

    pub fn writable(&self) -> bool {
        self.rw.is_some()
    }

    /// Something was changed: it is committed within `COMMIT_MS` (`tick`), or sooner by
    /// a FLUSH, by `COMMIT_BYTES` written, or when the pool is handed back.
    pub fn changed(&mut self) {
        if self.dirty_since == 0 {
            self.dirty_since = prism_rt::sys::uptime_ms().max(1);
        }
    }

    /// The timer's word: commit if the oldest change has waited long enough.
    pub fn tick(&mut self) {
        if self.dirty_since != 0 && prism_rt::sys::uptime_ms() >= self.dirty_since + COMMIT_MS {
            let _ = self.commit();
        }
    }

    /// Commit what was changed (the pool's next transaction group).
    pub fn commit(&mut self) -> R<()> {
        let Some((writer, _)) = self.rw.as_mut() else { return Ok(()) };
        self.written = 0;
        self.dirty_since = 0;
        writer.commit(&mut self.disks, now().0).map_err(|e| {
            dprintln!("sharefsd: zfs: {}: a commit failed: {e:?}", self.target);
            errno(e)
        })?;
        // What is free now (a file removed gives its space back two commits later, as
        // in OpenZFS: the figure follows the pool's own).
        if let Ok(space) = writer.pool.space(&mut self.disks) {
            self.space = space_words(space);
        }
        Ok(())
    }

    /// The object a path names, with the writer's eyes.
    fn wlookup(&mut self, path: &str) -> R<u64> {
        let (writer, fs) = self.rw.as_mut().ok_or(30u64)?;
        // A mount that is only read lets go, now and then, of what reading brought in.
        self.answered += 1;
        if self.answered % 4096 == 0 {
            let _ = writer.forget_reads(&mut self.disks);
        }
        writer.lookup(&mut self.disks, *fs, path).map_err(werrno)
    }

    /// Open for writing: the object (made if `create` and missing), cut to nothing if
    /// `truncate`. `exclusive`: it must not exist yet.
    pub fn open_write(&mut self, path: &str, create: bool, exclusive: bool, truncate: bool) -> R<u64> {
        let existing = self.wlookup(path);
        let (dir, name) = split(path);
        let folder = if existing.is_err() && create { Some(self.wlookup(dir)?) } else { None };
        let (writer, fs) = self.rw.as_mut().ok_or(30u64)?;
        match (existing, folder) {
            (Ok(_), _) if create && exclusive => Err(17),
            (Ok(object), _) => {
                if truncate {
                    writer.truncate(&mut self.disks, *fs, object, 0, now()).map_err(werrno)?;
                    self.changed();
                }
                Ok(object)
            }
            (Err(_), Some(folder)) => {
                // A new file is its folder's owner's, as on a file server.
                let (uid, gid) = writer.owner(&mut self.disks, *fs, folder).map_err(werrno)?;
                let object = writer.create_file(&mut self.disks, *fs, folder, name, 0o644, uid, gid, now()).map_err(werrno)?;
                self.changed();
                Ok(object)
            }
            (Err(e), None) => Err(e),
        }
    }

    pub fn write(&mut self, object: u64, offset: u64, data: &[u8]) -> R<usize> {
        let (writer, fs) = self.rw.as_mut().ok_or(30u64)?;
        writer.write_file(&mut self.disks, *fs, object, offset, data, now()).map_err(werrno)?;
        self.written += data.len() as u64;
        self.changed();
        if self.written >= COMMIT_BYTES {
            self.commit()?;
        }
        Ok(data.len())
    }

    pub fn truncate(&mut self, object: u64, size: u64) -> R<()> {
        let (writer, fs) = self.rw.as_mut().ok_or(30u64)?;
        writer.truncate(&mut self.disks, *fs, object, size, now()).map_err(werrno)?;
        self.changed();
        Ok(())
    }

    pub fn unlink(&mut self, path: &str, folder: bool) -> R<()> {
        let (dir, name) = split(path);
        let parent = self.wlookup(dir)?;
        let (writer, fs) = self.rw.as_mut().ok_or(30u64)?;
        match folder {
            true => writer.rmdir(&mut self.disks, *fs, parent, name, now()),
            false => writer.remove_file(&mut self.disks, *fs, parent, name, now()),
        }
        .map_err(werrno)?;
        self.changed();
        Ok(())
    }

    pub fn mkdir(&mut self, path: &str) -> R<()> {
        let (dir, name) = split(path);
        let parent = self.wlookup(dir)?;
        let (writer, fs) = self.rw.as_mut().ok_or(30u64)?;
        let (uid, gid) = writer.owner(&mut self.disks, *fs, parent).map_err(werrno)?;
        writer.mkdir(&mut self.disks, *fs, parent, name, 0o755, uid, gid, now()).map_err(werrno)?;
        self.changed();
        Ok(())
    }

    /// Rename; what has the new name is replaced, as rename does (a file by a file, an
    /// empty folder by a folder).
    pub fn rename(&mut self, from: &str, to: &str) -> R<()> {
        let ((from_dir, from_name), (to_dir, to_name)) = (split(from), split(to));
        let (old_parent, new_parent) = (self.wlookup(from_dir)?, self.wlookup(to_dir)?);
        let moved_is_folder = self.wlookup(from).and_then(|o| self.stat(o))?[0] != 0;
        let target = self.wlookup(to).and_then(|o| self.stat(o));
        let (writer, fs) = self.rw.as_mut().ok_or(30u64)?;
        if let Ok(target) = target {
            match (moved_is_folder, target[0] != 0) {
                (true, true) => writer.rmdir(&mut self.disks, *fs, new_parent, to_name, now()).map_err(werrno)?,
                (false, false) => writer.remove_file(&mut self.disks, *fs, new_parent, to_name, now()).map_err(werrno)?,
                (false, true) => return Err(21),
                (true, false) => return Err(20),
            }
        }
        writer.rename(&mut self.disks, *fs, old_parent, from_name, new_parent, to_name, now()).map_err(werrno)?;
        self.changed();
        Ok(())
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
        if self.rw.is_some() {
            return self.wlookup(path);
        }
        let mut object = self.fs.root;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            object = self.entries(object)?.iter().find(|e| e.0 == part).ok_or(2u64)?.1;
        }
        Ok(object)
    }

    /// STAT's words for an object: is a folder, size, modified (Unix seconds), attributes.
    pub fn stat(&mut self, object: u64) -> R<[u64; 4]> {
        if let Some((writer, fs)) = self.rw.as_mut() {
            let st = writer.stat(&mut self.disks, *fs, object).map_err(werrno)?;
            return Ok([(st.kind == Kind::Dir) as u64, st.size, st.mtime.0, 0]);
        }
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
        if let Some((writer, fs)) = self.rw.as_mut() {
            let entries = writer.read_dir(&mut self.disks, *fs, folder).map_err(werrno)?;
            return entries.into_iter().map(|e| Ok((e.name, self.stat(e.object)?))).collect();
        }
        let entries = self.entries(folder)?.clone();
        entries.into_iter().map(|(name, object)| Ok((name, self.stat(object)?))).collect()
    }

    /// Bytes of a file from `offset` into `out`; the count (0 at the end).
    pub fn read(&mut self, object: u64, offset: u64, out: &mut [u8]) -> R<usize> {
        if let Some((writer, fs)) = self.rw.as_mut() {
            let data = writer.read_file(&mut self.disks, *fs, object, offset, out.len()).map_err(werrno)?;
            out[..data.len()].copy_from_slice(&data);
            return Ok(data.len());
        }
        let data = self.fs.read(&mut self.disks, object, offset, out.len()).map_err(|e| match e {
            Error::Io(m) if m == "not a file" => 21,
            e => errno(e),
        })?;
        out[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }
}

// --- Taking a pool over (docs/proposals/2026-12-22-zfs-takeover.md) ---------------------

/// What the machine's owner saw of a pool when he said it may be taken from the host that
/// left it in use (`share::TAKEOVER`): its GUID, the host name in its labels and its
/// newest transaction group. `until_ms`: a word kept for the pool's next mount is used by
/// then (uptime) or not at all.
#[derive(Clone)]
pub struct Seen {
    pub guid: u64,
    pub txg: u64,
    pub host: String,
    pub until_ms: u64,
}

/// How long a pool must stay as it is before it is taken: OpenZFS writes an uberblock
/// every five seconds while anything changes (every second with multihost on).
const QUIET_MS: u64 = 6000;

impl BlkDisks {
    fn free(self) {
        let _ = mem::unmap_from(0, self.va, FRAME_PAGES);
        let _ = prism_rt::cap::delete(self.frame);
    }

    /// What was read is forgotten: the next read is from the disks.
    fn forget(&mut self) {
        self.cache.clear();
        self.cached = 0;
    }
}

fn wait(ms: u64) {
    if let Ok(ntf) = ipc::notification_create() {
        let _ = ipc::timer_set(ntf, ms, 1);
        let _ = ipc::wait(ntf);
        let _ = prism_rt::cap::delete(ntf);
    }
}

/// The whole pools among the machine's foreign disks: (name, GUID, their disks).
fn found() -> R<Vec<(String, u64, BlkDisks)>> {
    let (frame, va) = mem::alloc_mapped(FRAME_PAGES).map_err(|_| 12u64)?;
    let mut named: Vec<(String, u64, (u64, u64, u64, u64))> = Vec::new();
    let mut label = alloc::vec![0u8; LABEL_BYTES];
    let mut index = 0;
    while let Ok(r) = ipc::Message::new(blk::FOREIGN_INFO).word(index).call(BLK) {
        if r.label() != 0 {
            break;
        }
        let bytes = r.word(0) * 512;
        if let Ok(l) = read_foreign(frame, va, index, 0, &mut label).and_then(|_| Label::parse_checked(&label, 0)) {
            named.push((l.pool, l.pool_guid, (l.vdev_id, index, l.vdev_children, bytes)));
        }
        index += 1;
    }
    let _ = mem::unmap_from(0, va, FRAME_PAGES);
    let _ = prism_rt::cap::delete(frame);
    let mut guids: Vec<u64> = named.iter().map(|n| n.1).collect();
    guids.sort();
    guids.dedup();
    let mut out = Vec::new();
    for g in guids {
        let mut members: Vec<(u64, u64, u64, u64)> = named.iter().filter(|n| n.1 == g).map(|n| n.2).collect();
        members.sort();
        // (As `Mount::open`: every top-level vdev there, once.)
        if !(members.first().is_some_and(|m| m.2 != 0 && members.len() as u64 == m.2) && members.iter().enumerate().all(|(i, m)| m.0 == i as u64)) {
            continue;
        }
        let name = named.iter().find(|n| n.1 == g).map(|n| n.0.clone()).unwrap_or_default();
        let (frame, va) = mem::alloc_mapped(FRAME_PAGES).map_err(|_| 12u64)?;
        out.push((name, g, BlkDisks { vdevs: members.iter().map(|m| m.1).collect(), sizes: members.iter().map(|m| m.3).collect(), frame, va, cache: BTreeMap::new(), cached: 0 }));
    }
    Ok(out)
}

/// The ZFS pools on the machine's disks, a line each: name, GUID (hex), the host name in
/// its labels, its newest transaction group, when that was written (seconds since 1970)
/// and `exported`, `ours` (in use by this machine) or `in-use` (by the host named), tab
/// separated. For the page an admin takes a pool over from.
pub fn pools(node: &str) -> String {
    let ours = prism_zfs::txg::Host::of_node(node);
    let mut out = String::new();
    for (name, guid, mut disks) in found().unwrap_or_default() {
        match Pool::open(&mut disks) {
            Ok(pool) => {
                let (host, state) = pool.labels.first().map(|l| (l.hostname.clone(), l.state)).unwrap_or_default();
                let state = if state == prism_zfs::label::STATE_EXPORTED {
                    "exported"
                } else if !node.is_empty() && host == ours.name {
                    "ours"
                } else {
                    "in-use"
                };
                let host: String = host.chars().filter(|c| !c.is_control()).collect();
                let name: String = name.chars().filter(|c| !c.is_control()).collect();
                out.push_str(&alloc::format!("{name}\t{guid:#x}\t{host}\t{}\t{}\t{state}\n", pool.txg, pool.uberblock.timestamp));
            }
            Err(e) => dprintln!("sharefsd: zfs: pool {name:?} ({guid:#x}) cannot be read: {e:?}"),
        }
        disks.free();
    }
    out
}

/// Take the pool on `disks` from the host that left it in use, if it is as the owner saw
/// it (`seen`) and nobody writes it: what that host promised durable is replayed from its
/// intent logs, and the pool is held open in this machine's name. Otherwise why not (a
/// sentence that follows "it").
fn take(disks: &mut BlkDisks, seen: &Seen, host: prism_zfs::txg::Host) -> Result<Writer, String> {
    disks.forget();
    let pool = Pool::open(&mut *disks).map_err(|e| alloc::format!("cannot be read ({e:?})"))?;
    let label = pool.labels.first().ok_or_else(|| String::from("has no label"))?;
    if pool.guid != seen.guid {
        return Err(String::from("is another pool"));
    }
    if pool.labels.iter().all(|l| l.state == prism_zfs::label::STATE_EXPORTED) {
        return Err(String::from("is exported: there is nothing to take, it is mounted for writing as it is"));
    }
    if !host.name.is_empty() && pool.labels.iter().all(|l| l.hostname == host.name) {
        return Err(String::from("is this machine's already"));
    }
    if pool.labels.iter().any(|l| l.hostname != seen.host) || pool.txg != seen.txg {
        return Err(alloc::format!(
            "is not as it was seen (then: host {:?}, transaction group {}; now: host {:?}, transaction group {}): look at it again",
            seen.host, seen.txg, label.hostname, pool.txg
        ));
    }
    let before = (pool.uberblock.txg, pool.uberblock.timestamp);
    wait(QUIET_MS);
    disks.forget();
    let again = Pool::open(&mut *disks).map_err(|e| alloc::format!("cannot be read a second time ({e:?})"))?;
    if (again.uberblock.txg, again.uberblock.timestamp) != before || again.labels.iter().any(|l| l.hostname != seen.host) {
        return Err(alloc::format!("is being written: its newest transaction group went from {} to {} in {} s; another host has it", before.0, again.uberblock.txg, QUIET_MS / 1000));
    }
    disks.forget();
    dprintln!("sharefsd: zfs: pool {:?} ({:#x}) was left in use by host {:?} at transaction group {}: it is taken over, on the owner's word", pool.name, pool.guid, seen.host, seen.txg);
    let mut writer = Writer::open_crashed_by(&mut *disks, host).map_err(|e| alloc::format!("cannot be opened for writing ({e:?})"))?;
    let replayed = writer.replay_logs(&mut *disks, now()).map_err(|e| alloc::format!("has intent logs that cannot be replayed ({e:?})"))?;
    writer.commit(&mut *disks, now().0).map_err(|e| alloc::format!("could not be committed ({e:?})"))?;
    dprintln!("sharefsd: zfs: pool {:?}: {replayed} intent log record(s) replayed; the pool is this machine's", pool.name);
    Ok(writer)
}

/// `take` for a pool by its GUID, now (an admin's request): found among the machine's
/// disks, taken, and handed back whole (its labels say "exported"), so that it is mounted
/// for writing as any pool this machine may write. Its name, or why not.
pub fn take_over(seen: &Seen, node: &str) -> Result<String, String> {
    if node.is_empty() {
        return Err(String::from("this machine has no name yet to hold a pool in"));
    }
    let mut pools = found().map_err(|e| alloc::format!("the disks cannot be read (error {e})"))?;
    let at = pools.iter().position(|p| p.1 == seen.guid);
    let mine = at.map(|at| pools.swap_remove(at));
    for (_, _, d) in pools {
        d.free();
    }
    let (name, _, mut disks) = mine.ok_or_else(|| String::from("no whole pool with that GUID is on this machine's disks"))?;
    let result = take(&mut disks, seen, prism_zfs::txg::Host::of_node(node)).map_err(|e| alloc::format!("pool {name:?} is not taken over: it {e}")).and_then(|writer| {
        writer.export(&mut disks, now().0).map_err(|e| alloc::format!("pool {name:?} was taken over but could not be handed back for mounting ({e:?}): restart the machine"))
    });
    disks.free();
    result.map(|_| name)
}
