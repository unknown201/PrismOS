//! Remote shares (`sharefsd`): a manifest mount whose target is
//! `share://<server>/<share>[/<path>]` is served by the share service instead of the
//! store. `remote` routes to here by the `share://` prefix of a path and the `SHARE_INO`
//! bit of an inode; the syscalls above see the same `Stat`, inode and handle shapes.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, share, slots};
use prism_rt::{cap, ipc, mem};
use spin::Mutex;

use crate::linux::*;
use crate::remote::Stat;

const SHAREFS: CapSlot = slots::ARG4;
/// Inodes of files on shares carry this bit; the rest is the service's handle.
pub const SHARE_INO: u64 = 1 << 62;
/// ...and files opened read-only at the service's reader endpoint this one too: their
/// reads go there, beside the main endpoint's writes (`share::READER`).
const READER_INO: u64 = 1 << 60;
pub const PREFIX: &str = "share://";

/// Trees connected so far: ("server/share", reader endpoint?, tree id). Each endpoint
/// numbers its trees itself.
static TREES: Mutex<Vec<(String, bool, u64)>> = Mutex::new(Vec::new());

/// The reader endpoint: 0 not asked yet, u64::MAX none (an older service), else the slot.
static READER: Mutex<u64> = Mutex::new(0);

fn reader() -> Option<CapSlot> {
    let mut r = READER.lock();
    if *r == 0 {
        *r = match ipc::Message::new(share::READER).call(SHAREFS) {
            Ok(reply) if reply.label() == 0 && !reply.caps().is_empty() => reply.caps()[0] as u64,
            _ => u64::MAX,
        };
    }
    (*r != u64::MAX).then_some(*r as CapSlot)
}

/// The endpoint and the service's handle for share inode `ino`.
fn target(ino: u64) -> (CapSlot, u64) {
    if ino & READER_INO != 0
        && let Some(ep) = reader()
    {
        return (ep, ino & !(SHARE_INO | READER_INO));
    }
    (SHAREFS, ino & !(SHARE_INO | READER_INO))
}

pub fn is_share(path: &str) -> bool {
    path.starts_with(PREFIX)
}

pub fn is_share_ino(ino: u64) -> bool {
    ino & SHARE_INO != 0
}

fn call(m: ipc::Message) -> Result<ipc::Reply, i64> {
    call_at(SHAREFS, m)
}

fn call_at(ep: CapSlot, m: ipc::Message) -> Result<ipc::Reply, i64> {
    let r = m.call(ep).map_err(|_| EIO)?;
    if r.label() != 0 {
        return Err(r.word(0) as i64);
    }
    Ok(r)
}

/// `share://server/share/a/b` -> (tree, "a/b").
fn resolve(path: &str) -> Result<(u64, String), i64> {
    resolve_at(path, false)
}

fn resolve_at(path: &str, at_reader: bool) -> Result<(u64, String), i64> {
    let ep = if at_reader { reader().ok_or(EIO)? } else { SHAREFS };
    let rest = path.strip_prefix(PREFIX).ok_or(ENOENT)?;
    // `user:password@server/share/...`: the credentials belong to the connection key.
    let (server, after) = rest.split_once('/').ok_or(ENOENT)?;
    let (share_name, sub) = match after.split_once('/') {
        Some((s, p)) => (s, p),
        None => (after, ""),
    };
    if server.is_empty() || share_name.is_empty() {
        return Err(ENOENT);
    }
    let key = alloc::format!("{server}/{share_name}");
    let tree = {
        let trees = TREES.lock();
        trees.iter().find(|(k, r, _)| *k == key && *r == at_reader).map(|(_, _, t)| *t)
    };
    let tree = match tree {
        Some(t) => t,
        None => {
            let t = call_at(ep, ipc::Message::new(share::CONNECT).bytes(key.as_bytes()))?.word(0);
            TREES.lock().push((key, at_reader, t));
            t
        }
    };
    Ok((tree, String::from(sub.trim_matches('/'))))
}

fn stat_words(r: &ipc::Reply, ino: u64) -> Stat {
    Stat { is_dir: r.word(0) != 0, size: r.word(1), ino, mtime: r.word(2), mode: if r.word(3) & 1 != 0 { 0o444 } else { 0 } }
}

fn path_ino(path: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &x in path.as_bytes() {
        h = (h ^ x as u64).wrapping_mul(0x100_0000_01b3);
    }
    SHARE_INO | (1 << 61) | (h & 0xffff_ffff)
}

pub fn stat(path: &str) -> Result<Stat, i64> {
    let (tree, sub) = resolve(path)?;
    let r = call(ipc::Message::new(share::STAT).word(tree).bytes(sub.as_bytes()))?;
    Ok(stat_words(&r, path_ino(path)))
}

/// Opens (flags: `share::OPEN_*`). Returns (inode, size).
pub fn open(path: &str, flags: u64) -> Result<(u64, u64), i64> {
    // A file opened only to read goes to the reader (its own connection), when there is one.
    let changes = share::OPEN_WRITE | share::OPEN_CREATE | share::OPEN_TRUNC | share::OPEN_EXCL | share::OPEN_DIRECTORY;
    if flags & changes == 0
        && let Some(ep) = reader()
    {
        let (tree, sub) = resolve_at(path, true)?;
        let r = call_at(ep, ipc::Message::new(share::OPEN).word(tree).word(flags).bytes(sub.as_bytes()))?;
        return Ok((SHARE_INO | READER_INO | r.word(0), r.word(1)));
    }
    let (tree, sub) = resolve(path)?;
    let r = call(ipc::Message::new(share::OPEN).word(tree).word(flags).bytes(sub.as_bytes()))?;
    Ok((SHARE_INO | r.word(0), r.word(1)))
}

pub fn close(ino: u64) {
    let (ep, h) = target(ino);
    let _ = call_at(ep, ipc::Message::new(share::CLOSE).word(h));
}

pub fn fstat(ino: u64) -> Result<Stat, i64> {
    let (ep, h) = target(ino);
    let r = call_at(ep, ipc::Message::new(share::FSTAT).word(h))?;
    Ok(stat_words(&r, ino))
}

/// A scratch frame for bulk transfers, mapped in this process.
struct Scratch {
    cap: CapSlot,
    /// What the share service is sent: the frame, to read, write and map, nothing else.
    /// One copy for the scratch's life. (A copy per request, never deleted, kept every
    /// scratch frame alive: 1 MiB lost per 1 MiB written to a share, 220 MiB a minute
    /// with five cameras' recordings going to one, 2026-11-15.)
    service: CapSlot,
    va: u64,
    pages: u64,
}

impl Scratch {
    fn new(bytes: usize) -> Result<Scratch, i64> {
        let pages = (bytes as u64).div_ceil(4096).max(1);
        let (cap, va) = mem::alloc_mapped(pages).map_err(|_| ENOMEM)?;
        let service = match cap::copy(0, cap, 0, Rights::RW | Rights::MAP) {
            Ok(c) => c,
            Err(_) => {
                let _ = mem::unmap_from(0, va, pages);
                let _ = cap::delete(cap);
                return Err(EIO);
            }
        };
        Ok(Scratch { cap, service, va, pages })
    }

    fn slice(&mut self) -> &mut [u8] {
        // SAFETY: pages pages are mapped read-write at va for as long as this lives.
        unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, (self.pages * 4096) as usize) }
    }

    fn cap_for_service(&self) -> Result<CapSlot, i64> {
        Ok(self.service)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = mem::unmap_from(0, self.va, self.pages);
        let _ = cap::delete(self.service);
        let _ = cap::delete(self.cap);
    }
}

/// Reads of more than a message go through a frame, 1 MiB at a time.
const BULK: usize = 1 << 20;

pub fn read(ino: u64, off: u64, out: &mut [u8]) -> Result<usize, i64> {
    let (ep, h) = target(ino);
    if out.len() <= share::MAX_BYTES {
        let r = call_at(ep, ipc::Message::new(share::READ).word(h).word(off).word(out.len() as u64))?;
        return Ok(r.bytes_at(0, out));
    }
    let mut scratch = Scratch::new(out.len().min(BULK))?;
    let mut done = 0;
    while done < out.len() {
        let want = (out.len() - done).min(BULK);
        let frame = scratch.cap_for_service()?;
        let r = call_at(ep, ipc::Message::new(share::READ_FRAME).word(h).word(off + done as u64).word(want as u64).word(0).cap(frame))?;
        let n = r.word(0) as usize;
        out[done..done + n].copy_from_slice(&scratch.slice()[..n]);
        done += n;
        if n < want {
            break;
        }
    }
    Ok(done)
}

pub fn write(ino: u64, off: u64, data: &[u8]) -> Result<usize, i64> {
    if ino & READER_INO != 0 {
        return Err(EBADF);
    }
    let h = ino & !SHARE_INO;
    if data.len() <= share::MAX_BYTES {
        let r = call(ipc::Message::new(share::WRITE).word(h).word(off).bytes(data))?;
        return Ok(r.word(0) as usize);
    }
    let mut scratch = Scratch::new(data.len().min(BULK))?;
    let mut done = 0;
    while done < data.len() {
        let n = (data.len() - done).min(BULK);
        scratch.slice()[..n].copy_from_slice(&data[done..done + n]);
        let frame = scratch.cap_for_service()?;
        let r = call(ipc::Message::new(share::WRITE_FRAME).word(h).word(off + done as u64).word(n as u64).word(0).cap(frame))?;
        let k = r.word(0) as usize;
        if k == 0 {
            break;
        }
        done += k;
    }
    Ok(done)
}

pub fn truncate(ino: u64, size: u64) -> Result<(), i64> {
    if ino & READER_INO != 0 {
        return Err(EBADF);
    }
    call(ipc::Message::new(share::TRUNCATE).word(ino & !SHARE_INO).word(size)).map(|_| ())
}

pub fn flush(ino: u64) -> Result<(), i64> {
    // A file only read has nothing to flush.
    if ino & READER_INO != 0 {
        return Ok(());
    }
    call(ipc::Message::new(share::FLUSH).word(ino & !SHARE_INO)).map(|_| ())
}

/// (is directory, size, name) for each entry.
pub fn readdir(path: &str) -> Result<Vec<(bool, u64, String)>, i64> {
    let (tree, sub) = resolve(path)?;
    let mut out = Vec::new();
    let mut at = 0u64;
    loop {
        let r = call(ipc::Message::new(share::READDIR).word(tree).word(at).bytes(sub.as_bytes()))?;
        let mut buf = [0u8; prism_abi::IPC_DATA_BYTES];
        let n = r.bytes_at(1, &mut buf);
        for line in core::str::from_utf8(&buf[..n]).unwrap_or("").lines() {
            let mut f = line.splitn(4, ' ');
            let (Some(kind), Some(size), Some(_mtime), Some(name)) = (f.next(), f.next(), f.next(), f.next()) else { continue };
            out.push((kind == "d", size.parse().unwrap_or(0), String::from(name)));
        }
        at = r.word(0);
        if at == 0 {
            break;
        }
    }
    Ok(out)
}

/// (total, free to this user) bytes of the share's volume, as the server reports them.
pub fn statfs(path: &str) -> Result<(u64, u64), i64> {
    let (tree, sub) = resolve(path)?;
    let r = call(ipc::Message::new(share::STATFS).word(tree).word(0).bytes(sub.as_bytes()))?;
    Ok((r.word(0), r.word(1)))
}

/// As `statfs`, through an open file of the share.
pub fn fstatfs(ino: u64) -> Result<(u64, u64), i64> {
    let (ep, h) = target(ino);
    let r = call_at(ep, ipc::Message::new(share::STATFS).word(0).word(h))?;
    Ok((r.word(0), r.word(1)))
}

/// Make the mount's folder on the share and its missing parents, where they may be made
/// (under a `share::WRITABLE` directory); the server refuses the rest, quietly. Best
/// effort at program start: Frigate's `os.makedirs(RECORD_DIR)` assumes the parent exists.
pub fn ensure_folder(path: &str) {
    let Ok((tree, sub)) = resolve(path) else { return };
    let mut at = String::new();
    for part in sub.split('/').filter(|p| !p.is_empty()) {
        if !at.is_empty() {
            at.push('/');
        }
        at.push_str(part);
        if !share::WRITABLE.iter().any(|w| at == *w || at.starts_with(w) && at.as_bytes().get(w.len()) == Some(&b'/')) {
            continue;
        }
        match call(ipc::Message::new(share::MKDIR).word(tree).bytes(at.as_bytes())) {
            Ok(_) => {}
            Err(e) if e == EEXIST => {}
            Err(_) => return,
        }
    }
}

pub fn mkdir(path: &str) -> Result<(), i64> {
    let (tree, sub) = resolve(path)?;
    call(ipc::Message::new(share::MKDIR).word(tree).bytes(sub.as_bytes())).map(|_| ())
}

pub fn unlink(path: &str, rmdir: bool) -> Result<(), i64> {
    let (tree, sub) = resolve(path)?;
    call(ipc::Message::new(share::UNLINK).word(tree).word(rmdir as u64).bytes(sub.as_bytes())).map(|_| ())
}

pub fn rename(from: &str, to: &str) -> Result<(), i64> {
    // Between a share and the store (or a memory mount): not one file system. Programs
    // copy then (Python's shutil.move, mv), as across Linux mounts.
    if !is_share(from) || !is_share(to) {
        return Err(EXDEV);
    }
    let (tree, a) = resolve(from)?;
    let (tree_b, b) = resolve(to)?;
    if tree != tree_b {
        return Err(EXDEV);
    }
    let both = alloc::format!("{a}\0{b}");
    call(ipc::Message::new(share::RENAME).word(tree).bytes(both.as_bytes())).map(|_| ())
}
