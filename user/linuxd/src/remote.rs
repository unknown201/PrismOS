//! The node's store (`casd`) as Linux programs see it (CasFS proposal Section 9): a mount
//! maps a Linux path prefix onto an alias prefix of the store (`/www=/www`) or onto a tag
//! query (`/models=?model`, read-only, one file per matching node). `linuxd` owns the
//! POSIX view: files a Linux program creates become nodes tagged `linux linux:<program>`
//! (plus the mount's `tags=`), `unlink` removes an alias and deletes the node only when
//! linuxd made it and no alias is left, so a Linux program never deletes anything else.
//! Files are addressed by node id (the inode number); the position lives in the Linux fd.
//! An open fd holds a [`Pin`]: while any fd (in any process) has a node open, linuxd holds
//! one store handle for it and reads and writes go through it, so a file unlinked while
//! open stays readable until its last fd closes, as in POSIX. `chmod` keeps the mode in the
//! node's `posix.mode` attribute.
//!
//! A Linux program acts as its owner (user access U2): every store call goes through
//! capabilities badged as the person who started it (procd's EXEC), so the store shows it
//! what that person may see, `~` is their home, and what it creates is theirs. The machine's
//! own workloads (nginx) act as the machine.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;



use prism_abi::{CapSlot, slots, store as abi};
use prism_rt::{cap, dprintln};
use prism_store::{Cluster, Entry, NODE};
use spin::Mutex;

use crate::linux::{EEXIST, EINVAL, EIO, EISDIR, ENOENT, ENOTDIR, EROFS};
use crate::share;

pub(crate) const STORE: CapSlot = slots::ARG2;
const FABRIC: CapSlot = slots::ARG3;
/// No capability: every call through it fails (a person never falls back to the machine's).
const REFUSED: CapSlot = CapSlot::MAX;

/// Whom store calls act for: the badge of the program being served (0 = the machine).
/// Per thread (each serve thread sets it before handling a task's syscall), kept in the
/// thread block's `local` word.
pub fn act_as(badge: u64) {
    prism_rt::thread_block().local = badge;
}

pub(crate) fn owner() -> u64 {
    prism_rt::thread_block().local
}

/// Store and fabric capabilities badged as each owner, from procd (`linux::OWNER`, before
/// it starts or moves in a program of that owner): the node-wide linuxd holds no
/// capability to mint them from (design note 2026-11-21-linuxd-instances-default).
static CAPS: Mutex<Vec<(u64, CapSlot, CapSlot)>> = Mutex::new(Vec::new());

/// procd's capabilities for `badge`'s programs. Those it already has are kept (its tasks
/// may be using them): the new ones are dropped. Except (N12, linux-declared): an owner
/// whose first program read only its root file system (a reader's store, no fabric) and
/// whose next one declares store use gets the full ones; the reader's capability is left
/// where it is (a task may be using it), not deleted.
pub fn adopt_owner(badge: u64, store: CapSlot, fabric: CapSlot) {
    let mut caps = CAPS.lock();
    if let Some(c) = caps.iter_mut().find(|c| c.0 == badge) {
        if c.2 == CapSlot::MAX && fabric != CapSlot::MAX {
            (c.1, c.2) = (store, fabric);
            return;
        }
        let _ = cap::delete(store);
        let _ = cap::delete(fabric);
        return;
    }
    caps.push((badge, store, fabric));
}

/// Each owner's memory budget, from procd with its capabilities (`linux::OWNER`): the
/// node-wide linuxd charges an owner's programs' memory (their processes and anonymous
/// memory) to it, as an instance is charged to the one it is given, never to linuxd's own
/// (the node's: what the console's and the system's programs load from).
static POOLS: Mutex<Vec<(u64, CapSlot)>> = Mutex::new(Vec::new());

/// procd's budget for `badge`'s programs. One already held is kept (its programs' memory is
/// charged to it): the new one is dropped.
pub fn adopt_pool(badge: u64, pool: CapSlot) {
    let mut pools = POOLS.lock();
    if pools.iter().any(|p| p.0 == badge) {
        let _ = cap::delete(pool);
        return;
    }
    pools.push((badge, pool));
}

/// The budget a program of `badge` is charged to: an instance's own (its MEMORY_POOL, the
/// program's), or under the node-wide linuxd the one procd gave for that owner.
pub fn pool_of(badge: u64) -> CapSlot {
    if crate::state::instance() {
        return prism_abi::slots::MEMORY_POOL;
    }
    match POOLS.lock().iter().find(|p| p.0 == badge) {
        Some(&(_, p)) => p,
        None => {
            dprintln!("linuxd: no memory budget for owner {badge:#x} (procd gave none): linuxd's own");
            prism_abi::slots::MEMORY_POOL
        }
    }
}

fn caps_for(badge: u64) -> (CapSlot, CapSlot) {
    // An instance holds capabilities procd minted for its one principal (no DERIVE): every
    // call goes through them, whoever the task says it is.
    if crate::state::instance() {
        return (STORE, FABRIC);
    }
    match CAPS.lock().iter().find(|c| c.0 == badge) {
        Some(&(_, st, fb)) => (st, fb),
        None => {
            dprintln!("linuxd: no store capability for owner {badge:#x} (procd gave none)");
            (REFUSED, REFUSED)
        }
    }
}

/// The store as the task being served sees it (its owner's capability).
pub fn store_cap() -> CapSlot {
    caps_for(owner()).0
}

fn store_of(badge: u64) -> Cluster {
    let (st, fb) = caps_for(badge);
    Cluster::new(st, fb)
}


/// `open` flags.
pub const OPEN_CREATE: u64 = 1;
pub const OPEN_TRUNC: u64 = 2;
pub const OPEN_EXCL: u64 = 4;
/// The caller means to write (shares open for writing only when asked).
pub const OPEN_WRITE: u64 = 8;

/// Inode numbers of folders and query directories carry this bit.
const DIR_INO: u64 = prism_store::FOLDER;

pub struct Stat {
    pub is_dir: bool,
    pub size: u64,
    pub ino: u64,
    pub mtime: u64,
    /// Permission bits from `chmod` (`posix.mode`), 0 = the default.
    pub mode: u32,
}

/// Per (owner, node): (store handle, fds holding it). A handle is used only by the owner
/// that opened it (casd's rule), so each owner pins on its own.
static PINS: Mutex<BTreeMap<(u64, u64), (u64, u32)>> = Mutex::new(BTreeMap::new());
// Native delete makes a node read-only through surviving handles. Linux unlink
// must retain writable files until the last fd *and* mapping closes instead.
static ORPHANS: Mutex<BTreeMap<u64, u64>> = Mutex::new(BTreeMap::new());

/// One fd's hold on a node (see the module text): (owner, node). Cloning (dup, fork) and
/// dropping (close, exit) keep the count.
#[derive(Debug)]
pub struct Pin(u64, u64);

impl Pin {
    pub fn new(ino: u64) -> Pin {
        let owner = owner();
        let mut pins = PINS.lock();
        match pins.get_mut(&(owner, ino)) {
            Some(p) => p.1 += 1,
            None if share::is_share_ino(ino) => {
                // The share service holds the open; nothing to pin here.
                pins.insert((owner, ino), (0, 1));
            }
            None => {
                // Writable when the owner may change it, else for reading.
                let st = store_of(owner);
                let h = st.open(ino, abi::OPEN_WRITE).or_else(|_| st.open(ino, 0)).map(|(h, _)| h).unwrap_or(0);
                pins.insert((owner, ino), (h, 1));
            }
        }
        Pin(owner, ino)
    }
}

impl Clone for Pin {
    fn clone(&self) -> Pin {
        if let Some(p) = PINS.lock().get_mut(&(self.0, self.1)) {
            p.1 += 1;
        }
        Pin(self.0, self.1)
    }
}

impl Drop for Pin {
    fn drop(&mut self) {
        let mut pins = PINS.lock();
        let key = (self.0, self.1);
        if let Some(p) = pins.get_mut(&key) {
            p.1 -= 1;
            if p.1 == 0 {
                let h = p.0;
                pins.remove(&key);
                drop(pins);
                if share::is_share_ino(key.1) {
                    share::close(key.1);
                    return;
                }
                if h != 0 {
                    let _ = store_of(key.0).close(h);
                }
                if let Err(error) = reap_orphan(key.1) { dprintln!("linuxd: orphan cleanup failed: errno {error}"); }
            }
        }
    }
}

/// The word to address a node with: its pinned handle when an fd holds one.
fn addr(ino: u64) -> u64 {
    match PINS.lock().get(&(owner(), ino)) {
        Some(&(h, _)) if h != 0 => h,
        _ => NODE | ino,
    }
}

/// The machine's store as the current owner sees it: this node's casd first, the others
/// through the fabric.
fn s() -> Cluster {
    store_of(owner())
}

fn errno(e: prism_store::Error) -> i64 {
    if e.errno == 0 { EIO } else { e.errno as i64 }
}

/// A path inside a query mount: (query, file name).
fn query(path: &str) -> Option<(&str, Option<&str>)> {
    let rest = path.strip_prefix("/?")?;
    Some(match rest.split_once('/') {
        Some((q, name)) if !name.is_empty() => (q, Some(name)),
        Some((q, _)) => (q, None),
        None => (rest, None),
    })
}

/// The files a query mount shows: (name, node, size, modified). A node is named by the last
/// component of its first alias, else by its id.
fn query_files(q: &str) -> Result<Vec<(String, u64, u64, u64)>, i64> {
    let st = s();
    let mut out: Vec<(String, u64, u64, u64)> = Vec::new();
    for id in st.find(&q.replace('+', " ")).map_err(errno)? {
        let Ok(stat) = st.stat(id) else { continue };
        let name = stat.aliases.first().and_then(|a| a.rsplit('/').next()).map(String::from).unwrap_or_else(|| alloc::format!("node-{id}"));
        if !out.iter().any(|(n, ..)| *n == name) {
            out.push((name, id, stat.size, stat.modified));
        }
    }
    Ok(out)
}

fn query_file(q: &str, name: &str) -> Result<(u64, u64, u64), i64> {
    query_files(q)?.into_iter().find(|(n, ..)| n == name).map(|(_, id, size, m)| (id, size, m)).ok_or(ENOENT)
}

fn dir_ino(path: &str) -> u64 {
    DIR_INO | (blake3_lite(path.as_bytes()) & 0xffff_ffff)
}

/// A small stable hash for synthesised directory inode numbers.
fn blake3_lite(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &x in b {
        h = (h ^ x as u64).wrapping_mul(0x100_0000_01b3);
    }
    h
}

pub fn stat(path: &str) -> Result<Stat, i64> {
    if share::is_share(path) {
        return share::stat(path);
    }
    if let Some((q, name)) = query(path) {
        return Ok(match name {
            None => Stat { is_dir: true, size: 0, ino: dir_ino(path), mtime: 0, mode: 0 },
            Some(n) => {
                let (id, size, m) = query_file(q, n)?;
                Stat { is_dir: false, size, ino: id, mtime: m / 1000, mode: 0 }
            }
        });
    }
    let r = s().resolve(path).map_err(errno)?;
    Ok(match r.entry {
        Entry::Folder(f) => Stat { is_dir: true, size: 0, ino: DIR_INO | f, mtime: 0, mode: 0 },
        Entry::Node(n) => Stat { is_dir: false, size: r.size, ino: n, mtime: r.modified / 1000, mode: r.mode },
    })
}

pub fn fstat(ino: u64) -> Result<Stat, i64> {
    if share::is_share_ino(ino) {
        return share::fstat(ino);
    }
    if ino & DIR_INO != 0 {
        return Ok(Stat { is_dir: true, size: 0, ino, mtime: 0, mode: 0 });
    }
    let st = s();
    let a = addr(ino);
    // Through the handle when pinned: an unlinked open file still answers.
    let x = if a & NODE == 0 { st.stat(abi::HANDLE | a) } else { st.stat(ino) }.map_err(errno)?;
    let mode = if a & NODE != 0 { st.get_attr(ino, "posix.mode").ok().flatten() } else { None };
    let mode = mode.and_then(|v| u32::from_str_radix(core::str::from_utf8(&v).ok()?.trim(), 8).ok()).unwrap_or(0);
    let set = if a & NODE != 0 { st.get_attr(ino, "posix.mtime").ok().flatten().and_then(|v| abi::set_mtime(&v, x.modified)) } else { None };
    Ok(Stat { is_dir: false, size: x.size, ino, mtime: set.unwrap_or(x.modified) / 1000, mode })
}

/// `utimensat`/`futimens`: the modification time a program gives a store file, kept as the
/// `posix.mtime` attribute beside the store's own time at that moment (`abi::set_mtime`).
/// A copy that keeps times (rsync -t, cp -p) depends on it: without it every file looked
/// changed to the next run, and a photo's date became the day it was copied.
pub fn set_mtime(ino: u64, ms: u64) -> Result<(), i64> {
    if share::is_share_ino(ino) || ino & DIR_INO != 0 {
        return Ok(()); // a share's times are its server's; folders keep none
    }
    let st = s();
    // The store stamps a node when its written bytes become its contents, which is after
    // the write and may be after the close: that has to have happened before its stamp is
    // read, or the time set here would look stale a moment later (rsync sets the time
    // right after writing). Asking for the digest settles the node without a commit.
    crate::filemap::flush_inode(ino)?;
    st.digest(ino).map_err(errno)?;
    let now = st.stat(ino).map_err(errno)?.modified;
    st.set_attr(ino, "posix.mtime", alloc::format!("{ms}@{now}").as_bytes()).map_err(errno)
}

/// `chmod`: the permission bits as the `posix.mode` attribute (octal).
pub fn chmod(ino: u64, mode: u32) -> Result<(), i64> {
    if share::is_share_ino(ino) {
        return Ok(()); // the server's attributes are its own
    }
    s().set_attr(ino, "posix.mode", alloc::format!("{:o}", mode & 0o7777).as_bytes()).map_err(errno)
}

/// A descriptor's visible alias in this task's mount namespace. Never use the
/// ambient caller when describing a different supervised process.
/// The names file `ino` has in the store (as the caller's owner sees them).
pub fn aliases(ino: u64) -> Vec<String> {
    if share::is_share_ino(ino) || ino & DIR_INO != 0 { return Vec::new(); }
    s().stat(ino).map(|s| s.aliases).unwrap_or_default()
}

pub fn descriptor_path(owner: u64, ino: u64, mounts: &[(String, String)]) -> Option<String> {
    let stat = store_of(owner).stat(ino).ok()?;
    for alias in stat.aliases {
        for (linux, target) in mounts {
            let target = target.split_whitespace().next()?.trim_end_matches('/');
            if alias == target || alias.strip_prefix(target).is_some_and(|rest| rest.starts_with('/')) {
                return Some(alloc::format!("{}{}", linux.trim_end_matches('/'), &alias[target.len()..]));
            }
        }
    }
    None
}

/// statfs of the store: (total, free) bytes. Free counts the dead data in sealed segments
/// too (`store info`'s reclaimable): on Linux a deleted file's space is free at once, and
/// casd's cleaner gives it back before writes need it (by space pressure). Counted as used,
/// Frigate saw 2.6 GiB free where 5.6 GiB was, and its storage maintainer, which deletes
/// recordings when less than about an hour's worth is free, would have deleted early.
/// statfs of a store mount: the pool's size and free space, within the caller's quota when
/// it has one (total = the quota, free = what is left of it). Frigate's storage maintainer
/// deletes its oldest recordings by what statfs says; with the pool's numbers alone it
/// wrote on into EDQUOT (soak 99).
pub fn filesystem_bytes() -> Result<(u64, u64), i64> {
    let info = s().info().map_err(errno)?;
    let total = info[4].saturating_mul(info[5]);
    let free = info[4].saturating_sub(info[3]).saturating_mul(info[5]).saturating_add(info[15]);
    let (total, free) = (total, free.min(total));
    let [used, quota, ..] = s().local.usage().map_err(errno)?;
    Ok(within_quota(total, free, used, quota))
}

/// (total, free) of the pool limited by a byte quota (u64::MAX: none).
pub fn within_quota(total: u64, free: u64, used: u64, quota: u64) -> (u64, u64) {
    if quota == u64::MAX {
        return (total, free);
    }
    (quota.min(total), free.min(quota.saturating_sub(used)))
}

fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

fn need_folder(path: &str) -> Result<(), i64> {
    match s().resolve(path).map_err(errno)?.entry {
        Entry::Folder(_) => Ok(()),
        Entry::Node(_) => Err(ENOTDIR),
    }
}

/// Opens (creating with `tags` when OPEN_CREATE). Returns (inode, size).
pub fn open(path: &str, flags: u64, tags: &[String]) -> Result<(u64, u64), i64> {
    if share::is_share(path) {
        let mut f = 0;
        if flags & OPEN_CREATE != 0 { f |= prism_abi::share::OPEN_CREATE; }
        if flags & OPEN_TRUNC != 0 { f |= prism_abi::share::OPEN_TRUNC; }
        if flags & OPEN_EXCL != 0 { f |= prism_abi::share::OPEN_EXCL; }
        if flags & OPEN_WRITE != 0 { f |= prism_abi::share::OPEN_WRITE; }
        return share::open(path, f);
    }
    if let Some((q, name)) = query(path) {
        if flags & (OPEN_CREATE | OPEN_TRUNC) != 0 {
            return Err(EROFS);
        }
        let (id, size, _) = query_file(q, name.ok_or(EISDIR)?)?;
        return Ok((id, size));
    }
    let st = s();
    match st.resolve(path) {
        Ok(r) => match r.entry {
            Entry::Folder(_) => Err(EISDIR),
            Entry::Node(_) if flags & OPEN_EXCL != 0 => Err(EEXIST),
            Entry::Node(n) => {
                if flags & OPEN_TRUNC != 0 {
                    truncate(n, 0)?;
                    return Ok((n, 0));
                }
                Ok((n, r.size))
            }
        },
        Err(e) if e.not_found() && flags & OPEN_CREATE != 0 => {
            need_folder(parent(path))?;
            let t: Vec<&str> = tags.iter().map(|t| t.as_str()).collect();
            let n = st.create(&t, Some(path), false).map_err(errno)?;
            Ok((n, 0))
        }
        Err(e) => Err(errno(e)),
    }
}

pub fn read(ino: u64, off: u64, out: &mut [u8]) -> Result<usize, i64> {
    if share::is_share_ino(ino) {
        return share::read(ino, off, out);
    }
    let count = s().read(addr(ino), off, out).map_err(errno)?;
    crate::filemap::overlay_read(ino, off, &mut out[..count]);
    Ok(count)
}

/// Fills `frame` from its start with up to `len` bytes at `off`; returns the bytes read.
pub fn read_frame(ino: u64, off: u64, len: usize, frame: CapSlot) -> Result<usize, i64> {
    if share::is_share_ino(ino) {
        return Err(EINVAL);
    }
    crate::filemap::flush_inode(ino)?;
    s().read_frame(addr(ino), off, len, frame, 0).map_err(errno)
}

/// `off` = u64::MAX appends. Returns bytes written.
/// Bytes programs wrote to the store (write and pwrite; not mapped files), for the 30 s line.
pub static WRITTEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The same, since linuxd started (/proc/prism-io).
pub static WRITTEN_TOTAL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// /proc/prism-io: bytes programs wrote, and where casd put them (read when opened).
pub fn io_report() -> String {
    let mut t = alloc::format!(
        "programs_wrote_store {}\nprograms_wrote_memory {}\nshmem {}\n",
        WRITTEN_TOTAL.load(core::sync::atomic::Ordering::Relaxed),
        crate::shm::WRITTEN_TOTAL.load(core::sync::atomic::Ordering::Relaxed),
        crate::mm::SHARED_BYTES.load(core::sync::atomic::Ordering::Relaxed));
    if let Ok(c) = s().local.io_stats() {
        t.push_str(&c);
    }
    t
}

pub fn write(ino: u64, off: u64, data: &[u8]) -> Result<usize, i64> {
    if share::is_share_ino(ino) {
        let position = if off == u64::MAX { share::fstat(ino)?.size } else { off };
        return share::write(ino, position, data);
    }
    WRITTEN.fetch_add(data.len() as u64, core::sync::atomic::Ordering::Relaxed);
    WRITTEN_TOTAL.fetch_add(data.len() as u64, core::sync::atomic::Ordering::Relaxed);
    let position = if off == u64::MAX { fstat(ino)?.size } else { off };
    s().write(addr(ino), off, data).map_err(errno)?;
    crate::filemap::overlay_write(ino, position, data);
    Ok(data.len())
}

/// fsync/fdatasync of a store file: its mapped pages go to casd, then casd makes
/// everything written so far durable (its intent log written and the device flushed, or
/// a commit). It answered after the first step alone until 2026-11-14: SQLite's fsync
/// returned with its data in casd's memory, lost to a power cut within ~5 s.
pub fn fsync(ino: u64) -> Result<(), i64> {
    if share::is_share_ino(ino) {
        return share::flush(ino);
    }
    crate::filemap::flush_inode(ino)?;
    s().fsync(addr(ino)).map_err(errno)
}

/// sync(), syncfs(), fsync of a store directory: everything written to the store so far
/// durable (casd's durability is the whole pool's).
pub fn sync_all() -> Result<(), i64> {
    s().fsync(0).map_err(errno)
}

pub fn truncate(ino: u64, size: u64) -> Result<(), i64> {
    if share::is_share_ino(ino) {
        return share::truncate(ino, size);
    }
    crate::filemap::before_truncate(ino, size)?;
    s().truncate(addr(ino), size).map_err(errno)
}

/// A mapping retains an independently authorized store handle, even after the
/// Linux fd is closed/unlinked. Writeback uses that handle's original principal.
pub struct MappedFile { owner: u64, handle: u64, pub writable: bool, _pin: Pin }
impl MappedFile {
    pub fn open(ino: u64, writable: bool) -> Result<Self, i64> {
        let owner = owner();
        let (handle, _) = store_of(owner).open(ino, if writable { abi::OPEN_WRITE } else { 0 }).map_err(errno)?;
        Ok(Self { owner, handle, writable, _pin: Pin::new(ino) })
    }
    pub fn size(&self) -> Result<u64, i64> {
        store_of(self.owner).stat(abi::HANDLE | self.handle).map(|s| s.size).map_err(errno)
    }
    pub fn read(&self, offset: u64, out: &mut [u8]) -> Result<usize, i64> {
        store_of(self.owner).read(self.handle, offset, out).map_err(errno)
    }
    pub fn write(&self, offset: u64, data: &[u8]) -> Result<(), i64> {
        store_of(self.owner).write(self.handle, offset, data).map(|_| ()).map_err(errno)
    }
}
impl Drop for MappedFile {
    fn drop(&mut self) { let _ = store_of(self.owner).close(self.handle); }
}

/// Make a folder of the store and the ones above it (explicit folders, kept when empty):
/// a manifest's mount of a folder that does not exist yet (`/data=/var/nginx`) works the
/// first time.
pub fn ensure_folder(path: &str) {
    if share::is_share(path) {
        return;
    }
    let mut acc = String::new();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        acc.push('/');
        acc.push_str(part);
        if s().resolve(&acc).is_err() {
            let _ = s().mkdir(&acc);
        }
    }
}

pub fn mkdir(path: &str) -> Result<(), i64> {
    if share::is_share(path) {
        return share::mkdir(path);
    }
    if query(path).is_some() {
        return Err(EROFS);
    }
    need_folder(parent(path))?;
    match s().resolve(path) {
        Ok(_) => Err(EEXIST),
        Err(_) => s().mkdir(path).map_err(errno),
    }
}

/// A node that lost its last alias is deleted when a Linux program made it.
fn drop_orphan(n: u64) -> Result<(), i64> {
    let st = s();
    let stat = st.stat(n).map_err(errno)?;
    if stat.aliases.is_empty() && stat.has("linux") {
        ORPHANS.lock().insert(n, owner());
        reap_orphan(n)?;
    }
    Ok(())
}

fn reap_orphan(ino: u64) -> Result<(), i64> {
    if PINS.lock().keys().any(|(_, node)| *node == ino) { return Ok(()); }
    let Some(owner) = ORPHANS.lock().get(&ino).copied() else { return Ok(()) };
    let store = store_of(owner);
    match store.stat(ino) {
        // Gone between the stat and the delete (another descriptor's last close, or an
        // unlink, reaped it first: store calls run with the process unlocked): done.
        Ok(stat) if stat.aliases.is_empty() && stat.has("linux") => match store.delete(ino) {
            Ok(_) => {}
            Err(error) if error.not_found() => {}
            Err(error) => return Err(errno(error)),
        },
        Ok(_) => {}
        Err(error) if error.not_found() => {}
        Err(error) => return Err(errno(error)),
    }
    ORPHANS.lock().remove(&ino);
    Ok(())
}

pub fn unlink(path: &str, rmdir: bool) -> Result<(), i64> {
    if share::is_share(path) {
        return share::unlink(path, rmdir);
    }
    if query(path).is_some() {
        return Err(EROFS);
    }
    let st = s();
    match st.resolve(path).map_err(errno)?.entry {
        Entry::Folder(_) if rmdir => st.rmdir(path).map_err(errno),
        Entry::Folder(_) => Err(EISDIR),
        Entry::Node(_) if rmdir => Err(ENOTDIR),
        Entry::Node(n) => {
            st.alias_del(path).map_err(errno)?;
            drop_orphan(n)
        }
    }
}

pub fn rename(from: &str, to: &str) -> Result<(), i64> {
    if share::is_share(from) || share::is_share(to) {
        return share::rename(from, to);
    }
    if query(from).is_some() || query(to).is_some() {
        return Err(EROFS);
    }
    let st = s();
    let src = st.resolve(from).map_err(errno)?.entry;
    match st.resolve(to) {
        Ok(r) if r.entry == src => return Ok(()),
        Ok(r) if matches!(r.entry, Entry::Folder(_)) => return Err(EISDIR),
        _ => {}
    }
    need_folder(parent(to))?;
    let replaced = st.alias_move(from, to, true).map_err(errno)?;
    if replaced != 0 {
        drop_orphan(replaced)?;
    }
    Ok(())
}

/// Every entry of a directory: (is_dir, size, name).
pub fn readdir(path: &str) -> Result<Vec<(bool, u64, String)>, i64> {
    if share::is_share(path) {
        return share::readdir(path);
    }
    if let Some((q, name)) = query(path) {
        if name.is_some() {
            return Err(ENOTDIR);
        }
        return Ok(query_files(q)?.into_iter().map(|(n, _, size, _)| (false, size, n)).collect());
    }
    Ok(s().list(path).map_err(errno)?.into_iter().map(|e| (e.folder, e.size, e.name)).collect())
}
