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

use core::sync::atomic::{AtomicU64, Ordering};

use prism_abi::{CapSlot, Rights, slots, store as abi};
use prism_rt::{cap, dprintln};
use prism_store::{Cluster, Entry, NODE};
use spin::Mutex;

use crate::linux::{EEXIST, EIO, EISDIR, ENOENT, ENOTDIR, EROFS};

const STORE: CapSlot = slots::ARG2;
const FABRIC: CapSlot = slots::ARG3;
/// No capability: every call through it fails (a person never falls back to the machine's).
const REFUSED: CapSlot = CapSlot::MAX;

/// Whom store calls act for: the badge of the program being served (0 = the machine). Set
/// with the state lock held, before a task's syscall is handled.
static OWNER: AtomicU64 = AtomicU64::new(0);

pub fn act_as(badge: u64) {
    OWNER.store(badge, Ordering::Relaxed);
}

/// Store and fabric capabilities badged as each owner, minted on first use.
static CAPS: Mutex<Vec<(u64, CapSlot, CapSlot)>> = Mutex::new(Vec::new());

fn caps_for(badge: u64) -> (CapSlot, CapSlot) {
    if badge == 0 {
        return (STORE, FABRIC);
    }
    let mut caps = CAPS.lock();
    if let Some(&(_, st, fb)) = caps.iter().find(|c| c.0 == badge) {
        return (st, fb);
    }
    let st = cap::mint(0, STORE, 0, Rights::SEND | Rights::GRANT, badge);
    let fb = cap::mint(0, FABRIC, 0, Rights::SEND | Rights::GRANT, badge);
    match (st, fb) {
        (Ok(st), Ok(fb)) => {
            if caps.len() >= 64 {
                let (_, a, b) = caps.remove(0);
                let _ = cap::delete(a);
                let _ = cap::delete(b);
            }
            caps.push((badge, st, fb));
            (st, fb)
        }
        (st, fb) => {
            dprintln!("linuxd: no store capability for owner {badge:#x}");
            for c in [st, fb].into_iter().flatten() {
                let _ = cap::delete(c);
            }
            (REFUSED, REFUSED)
        }
    }
}

fn store_of(badge: u64) -> Cluster {
    let (st, fb) = caps_for(badge);
    Cluster::new(st, fb)
}


/// `open` flags.
pub const OPEN_CREATE: u64 = 1;
pub const OPEN_TRUNC: u64 = 2;
pub const OPEN_EXCL: u64 = 4;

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

/// One fd's hold on a node (see the module text): (owner, node). Cloning (dup, fork) and
/// dropping (close, exit) keep the count.
#[derive(Debug)]
pub struct Pin(u64, u64);

impl Pin {
    pub fn new(ino: u64) -> Pin {
        let owner = OWNER.load(Ordering::Relaxed);
        let mut pins = PINS.lock();
        match pins.get_mut(&(owner, ino)) {
            Some(p) => p.1 += 1,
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
                if h != 0 {
                    let _ = store_of(key.0).close(h);
                }
            }
        }
    }
}

/// The word to address a node with: its pinned handle when an fd holds one.
fn addr(ino: u64) -> u64 {
    match PINS.lock().get(&(OWNER.load(Ordering::Relaxed), ino)) {
        Some(&(h, _)) if h != 0 => h,
        _ => NODE | ino,
    }
}

/// The machine's store as the current owner sees it: this node's casd first, the others
/// through the fabric.
fn s() -> Cluster {
    store_of(OWNER.load(Ordering::Relaxed))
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
    if ino & DIR_INO != 0 {
        return Ok(Stat { is_dir: true, size: 0, ino, mtime: 0, mode: 0 });
    }
    let st = s();
    let a = addr(ino);
    // Through the handle when pinned: an unlinked open file still answers.
    let x = if a & NODE == 0 { st.stat(abi::HANDLE | a) } else { st.stat(ino) }.map_err(errno)?;
    let mode = if a & NODE != 0 { st.get_attr(ino, "posix.mode").ok().flatten() } else { None };
    let mode = mode.and_then(|v| u32::from_str_radix(core::str::from_utf8(&v).ok()?.trim(), 8).ok()).unwrap_or(0);
    Ok(Stat { is_dir: false, size: x.size, ino, mtime: x.modified / 1000, mode })
}

/// `chmod`: the permission bits as the `posix.mode` attribute (octal).
pub fn chmod(ino: u64, mode: u32) -> Result<(), i64> {
    s().set_attr(ino, "posix.mode", alloc::format!("{:o}", mode & 0o7777).as_bytes()).map_err(errno)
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
                    st.truncate(NODE | n, 0).map_err(errno)?;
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
    s().read(addr(ino), off, out).map_err(errno)
}

/// Fills `frame` from its start with up to `len` bytes at `off`; returns the bytes read.
pub fn read_frame(ino: u64, off: u64, len: usize, frame: CapSlot) -> Result<usize, i64> {
    s().read_frame(addr(ino), off, len, frame, 0).map_err(errno)
}

/// `off` = u64::MAX appends. Returns bytes written.
pub fn write(ino: u64, off: u64, data: &[u8]) -> Result<usize, i64> {
    s().write(addr(ino), off, data).map_err(errno)?;
    Ok(data.len())
}

pub fn truncate(ino: u64, size: u64) -> Result<(), i64> {
    s().truncate(addr(ino), size).map_err(errno)
}

/// Make a folder of the store and the ones above it (explicit folders, kept when empty):
/// a manifest's mount of a folder that does not exist yet (`/data=/var/nginx`) works the
/// first time.
pub fn ensure_folder(path: &str) {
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
        st.delete(n).map_err(errno)?;
    }
    Ok(())
}

pub fn unlink(path: &str, rmdir: bool) -> Result<(), i64> {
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
    if let Some((q, name)) = query(path) {
        if name.is_some() {
            return Err(ENOTDIR);
        }
        return Ok(query_files(q)?.into_iter().map(|(n, _, size, _)| (false, size, n)).collect());
    }
    Ok(s().list(path).map_err(errno)?.into_iter().map(|e| (e.folder, e.size, e.name)).collect())
}
