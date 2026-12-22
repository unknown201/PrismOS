//! POSIX shared-memory files, scoped to the caller's service/person principal.
//! Names retain objects until unlink; descriptors and VMAs retain unlinked backing.
//!
//! A memory mount (`memory:<ns>`, vfs::MEMORY_PREFIX) keeps its files here too, named
//! `\u{1}<ns>:<path>`; its directories are objects of their own (`Object::dir`), and a
//! file or directory can be made only in a directory that exists.

use crate::linux::*;
use crate::mm::{self, Mm, SharedFrame};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

static NEXT_INO: AtomicU64 = AtomicU64::new(0x10_0000);
/// What a memory mount's objects hold (their backing, in bytes) against its limit, per
/// (owner, namespace).
#[derive(Debug)]
pub struct Usage {
    used: AtomicU64,
    limit: AtomicU64,
}
static USAGE: Mutex<Vec<(u32, String, Arc<Usage>)>> = Mutex::new(Vec::new());

impl Usage {
    fn charge(&self, bytes: u64) -> Result<(), i64> {
        let limit = self.limit.load(Ordering::Relaxed);
        self.used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |u| u.checked_add(bytes).filter(|&n| n <= limit))
            .map(|_| ())
            .map_err(|_| ENOSPC)
    }
    fn refund(&self, bytes: u64) {
        self.used.fetch_sub(bytes, Ordering::AcqRel);
    }
}

/// Sets the limit of a memory namespace (`name` is any name in it); a mount's `size=`.
pub fn set_limit(owner: u32, name: &str, limit: u64) {
    if let Some(u) = usage_of(owner, name) {
        u.limit.store(limit, Ordering::Relaxed);
    }
}

/// Bytes a memory namespace holds against its limit: (used, limit).
pub fn usage(owner: u32, name: &str) -> Option<(u64, u64)> {
    usage_of(owner, name).map(|u| (u.used.load(Ordering::Relaxed), u.limit.load(Ordering::Relaxed)))
}

fn usage_of(owner: u32, name: &str) -> Option<Arc<Usage>> {
    let (ns, _) = name.strip_prefix('\u{1}')?.split_once(':')?;
    let mut all = USAGE.lock();
    if let Some((_, _, u)) = all.iter().find(|(o, n, _)| *o == owner && n == ns) {
        return Some(u.clone());
    }
    let u = Arc::new(Usage { used: AtomicU64::new(0), limit: AtomicU64::new(u64::MAX) });
    all.push((owner, String::from(ns), u.clone()));
    Some(u)
}

/// Bytes written with write(2) to shared memory (memory mounts: Frigate's /tmp/cache), for
/// linuxd's 30 s store line.
pub static WRITTEN: AtomicU64 = AtomicU64::new(0);
pub static WRITTEN_TOTAL: AtomicU64 = AtomicU64::new(0);
static NAMES: Mutex<Vec<(u32, String, Arc<Object>)>> = Mutex::new(Vec::new());

#[derive(Debug)]
struct Data {
    len: u64,
    capacity: u64,
    extents: Vec<(u64, SharedFrame)>,
}

#[derive(Debug)]
pub struct Object {
    pub ino: u64,
    pub mode: u32,
    /// A directory of a memory mount.
    pub dir: bool,
    /// A memory mount's object: its namespace's account.
    usage: Option<Arc<Usage>>,
    data: Mutex<Data>,
}

impl Drop for Object {
    fn drop(&mut self) {
        if let Some(u) = &self.usage {
            u.refund(self.data.lock().capacity);
        }
    }
}

/// A memory mount's name (`\u{1}<ns>:<path>`) in a directory below the mount's own: that
/// directory's name.
fn parent_of(name: &str) -> Option<&str> {
    if !name.starts_with('\u{1}') {
        return None;
    }
    name.rfind('/').map(|i| &name[..i])
}

/// `name` may be made: its directory exists (the mount's own always does).
fn check_parent(names: &[(u32, String, Arc<Object>)], owner: u32, name: &str) -> Result<(), i64> {
    let Some(parent) = parent_of(name) else { return Ok(()) };
    match names.iter().find(|(o, n, _)| *o == owner && n == parent) {
        Some((_, _, d)) if d.dir => Ok(()),
        Some(_) => Err(ENOTDIR),
        None => Err(ENOENT),
    }
}

fn new_object(owner: u32, name: &str, mode: u32, dir: bool) -> Arc<Object> {
    Arc::new(Object {
        ino: NEXT_INO.fetch_add(1, Ordering::Relaxed),
        mode: mode & 0o777,
        dir,
        usage: usage_of(owner, name),
        data: Mutex::new(Data { len: 0, capacity: 0, extents: Vec::new() }),
    })
}

/// The last /dev/shm names taken away (not memory mounts' files, which come and go, and not
/// glibc's semaphore files): (owner, name, how, program, pid, uptime in seconds). Kept so
/// an open that then finds no such name can say who removed it.
static REMOVED: Mutex<alloc::collections::VecDeque<(u32, String, &'static str, String, u64, u64)>> = Mutex::new(alloc::collections::VecDeque::new());
const REMOVED_KEPT: usize = 256;

/// Every /dev/shm name made so far (not semaphore files), newest last, at most MADE_KEPT:
/// (owner, name, uptime in seconds when made, opens that missed it since). An open that
/// finds no such name can then tell a name that was there from one never made.
static MADE: Mutex<Vec<(u32, String, u64, u32)>> = Mutex::new(Vec::new());
const MADE_KEPT: usize = 4096;

fn note_made(owner: u32, name: &str) {
    if !is_dev_shm(name) || name.starts_with("sem.") {
        return;
    }
    let mut made = MADE.lock();
    let now = prism_rt::sys::uptime_us() / 1_000_000;
    if let Some(e) = made.iter_mut().find(|(o, n, ..)| *o == owner && n == name) {
        (e.2, e.3) = (now, 0);
        return;
    }
    if made.len() == MADE_KEPT {
        made.remove(0);
    }
    made.push((owner, String::from(name), now, 0));
}

/// An open missed `name`: how often that has happened since it was made, None if it was
/// never made here.
pub fn missed(owner: u32, name: &str) -> Option<u32> {
    let mut made = MADE.lock();
    let e = made.iter_mut().find(|(o, n, ..)| *o == owner && n == name)?;
    e.3 = e.3.saturating_add(1);
    Some(e.3)
}

/// Seconds since `name` was made (0 if unknown).
pub fn made_ago(owner: u32, name: &str) -> u64 {
    let now = prism_rt::sys::uptime_us() / 1_000_000;
    MADE.lock().iter().find(|(o, n, ..)| *o == owner && n == name).map_or(0, |e| now.saturating_sub(e.2))
}

/// A name of /dev/shm itself (not a memory mount's file).
pub fn is_dev_shm(name: &str) -> bool {
    !name.starts_with('\u{1}')
}

pub fn note_removal(owner: u32, name: &str, how: &'static str, program: &str, pid: u64) {
    if !is_dev_shm(name) || name.starts_with("sem.") {
        return;
    }
    let mut removed = REMOVED.lock();
    if removed.len() == REMOVED_KEPT {
        removed.pop_front();
    }
    removed.push_back((owner, String::from(name), how, String::from(program), pid, prism_rt::sys::uptime_us() / 1_000_000));
}

/// What is known about a name that is not there: who took it away, and when.
pub fn removal_of(owner: u32, name: &str) -> String {
    let now = prism_rt::sys::uptime_us() / 1_000_000;
    match REMOVED.lock().iter().rev().find(|(o, n, ..)| *o == owner && n == name) {
        Some((_, _, how, program, pid, at)) => alloc::format!("{how} by {program} pid {pid} {} s ago", now.saturating_sub(*at)),
        None => alloc::format!("no removal of it is recorded ({} name(s) of this owner now)", NAMES.lock().iter().filter(|(o, n, _)| *o == owner && is_dev_shm(n)).count()),
    }
}

pub fn name(path: &str) -> Result<Option<&str>, i64> {
    let Some(name) = path.strip_prefix("/dev/shm/") else {
        return Ok(None);
    };
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(EINVAL);
    }
    if name.len() > 255 {
        return Err(36);
    }
    Ok(Some(name))
}

pub fn open(owner: u32, name: &str, flags: u32, mode: u32) -> Result<Arc<Object>, i64> {
    let mut names = NAMES.lock();
    if let Some((_, _, object)) = names.iter().find(|(o, n, _)| *o == owner && n == name) {
        if flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL) {
            return Err(EEXIST);
        }
        let object = object.clone();
        if flags & O_TRUNC != 0 {
            if flags & O_ACCMODE == O_RDONLY {
                return Err(EACCES);
            }
            object.resize(0)?;
        }
        return Ok(object);
    }
    if flags & O_CREAT == 0 {
        return Err(ENOENT);
    }
    check_parent(&names, owner, name)?;
    let object = new_object(owner, name, mode, false);
    names.push((owner, String::from(name), object.clone()));
    drop(names);
    note_made(owner, name);
    Ok(object)
}

/// mkdir in a memory mount.
pub fn mkdir(owner: u32, name: &str, mode: u32) -> Result<(), i64> {
    let mut names = NAMES.lock();
    if names.iter().any(|(o, n, _)| *o == owner && n == name) {
        return Err(EEXIST);
    }
    check_parent(&names, owner, name)?;
    names.push((owner, String::from(name), new_object(owner, name, mode, true)));
    Ok(())
}

/// rmdir in a memory mount: an empty directory only.
pub fn rmdir(owner: u32, name: &str) -> Result<(), i64> {
    let mut names = NAMES.lock();
    let index = names.iter().position(|(o, n, _)| *o == owner && n == name).ok_or(ENOENT)?;
    if !names[index].2.dir {
        return Err(ENOTDIR);
    }
    let inside = alloc::format!("{name}/");
    if names.iter().any(|(o, n, _)| *o == owner && n.starts_with(inside.as_str())) {
        return Err(ENOTEMPTY);
    }
    names.remove(index);
    Ok(())
}

/// The entries directly in `dir` (a memory mount's directory name, or `\u{1}<ns>:` for
/// the mount's own): (name, is a directory, inode).
pub fn children(owner: u32, dir: &str) -> Vec<(String, bool, u64)> {
    let prefix = if dir.ends_with(':') { String::from(dir) } else { alloc::format!("{dir}/") };
    NAMES.lock().iter()
        .filter(|(o, _, _)| *o == owner)
        .filter_map(|(_, n, f)| n.strip_prefix(prefix.as_str()).filter(|r| !r.is_empty() && !r.contains('/')).map(|r| (String::from(r), f.dir, f.ino)))
        .collect()
}

/// The name `object` has (the first, if linked under several), while it has one.
pub fn name_of(owner: u32, object: &Arc<Object>) -> Option<String> {
    NAMES.lock().iter().find(|(o, _, f)| *o == owner && Arc::ptr_eq(f, object)).map(|(_, n, _)| n.clone())
}

pub fn unlink(owner: u32, name: &str) -> Result<(), i64> {
    let mut names = NAMES.lock();
    let index = names
        .iter()
        .position(|(o, n, _)| *o == owner && n == name)
        .ok_or(ENOENT)?;
    if names[index].2.dir {
        return Err(EISDIR);
    }
    names.remove(index);
    Ok(())
}

/// glibc sem_open atomically publishes its initialized temporary file with link.
pub fn link(owner: u32, old: &str, new: &str) -> Result<(), i64> {
    let mut names = NAMES.lock();
    let object = names
        .iter()
        .find(|(o, n, _)| *o == owner && n == old)
        .map(|(_, _, f)| f.clone())
        .ok_or(ENOENT)?;
    if names.iter().any(|(o, n, _)| *o == owner && n == new) {
        return Err(EEXIST);
    }
    if object.dir {
        return Err(EPERM);
    }
    check_parent(&names, owner, new)?;
    names.push((owner, String::from(new), object));
    Ok(())
}

pub fn rename(owner: u32, old: &str, new: &str) -> Result<(), i64> {
    let mut names = NAMES.lock();
    let object = names.iter().find(|(o, n, _)| *o == owner && n == old).map(|(_, _, f)| f.clone()).ok_or(ENOENT)?;
    if old == new || names.iter().any(|(o, n, f)| *o == owner && n == new && Arc::ptr_eq(f, &object)) { return Ok(()); }
    check_parent(&names, owner, new)?;
    if let Some((_, _, target)) = names.iter().find(|(o, n, _)| *o == owner && n == new) {
        let inside = alloc::format!("{new}/");
        match (object.dir, target.dir) {
            (false, true) => return Err(EISDIR),
            (true, false) => return Err(ENOTDIR),
            (true, true) if names.iter().any(|(o, n, _)| *o == owner && n.starts_with(inside.as_str())) => return Err(ENOTEMPTY),
            _ => {}
        }
    }
    if object.dir && new.starts_with(alloc::format!("{old}/").as_str()) {
        // Into itself.
        return Err(EINVAL);
    }
    names.retain(|(o, n, _)| *o != owner || (n != old && n != new));
    if object.dir {
        // The directory's contents move with it.
        let inside = alloc::format!("{old}/");
        for (o, n, _) in names.iter_mut() {
            if *o == owner && let Some(rest) = n.strip_prefix(inside.as_str()) {
                *n = alloc::format!("{new}/{rest}");
            }
        }
    }
    names.push((owner, String::from(new), object));
    Ok(())
}

pub fn listing(owner: u32) -> Vec<(String, u64)> {
    NAMES.lock().iter().filter(|(o, _, _)| *o == owner).map(|(_, n, f)| (n.clone(), f.ino)).collect()
}

/// The owner's last process ended: its names go, /dev/shm's and its memory mounts' (as a
/// container's tmpfs and /dev/shm go with it). An object still open or mapped somewhere
/// lives on until that ends. Without this a restarted Frigate found its previous instance's
/// full cache (ENOSPC at start) and gigabytes of old frames in /dev/shm.
pub fn drop_owner(owner: u32) -> usize {
    let gone: Vec<(u32, String, Arc<Object>)> = {
        let mut names = NAMES.lock();
        let (gone, keep): (Vec<_>, Vec<_>) = core::mem::take(&mut *names).into_iter().partition(|(o, _, _)| *o == owner);
        *names = keep;
        gone
    };
    for (_, name, _) in &gone {
        note_removal(owner, name, "dropped (its owner's last process ended)", "linuxd", 0);
    }
    // The objects are dropped here, outside the names' lock (their frames are freed).
    gone.len()
}

pub fn has_names(owner: u32) -> bool {
    NAMES.lock().iter().any(|(o, _, _)| *o == owner)
}

impl Data {
    fn resize(&mut self, len: u64, usage: Option<&Usage>) -> Result<(), i64> {
        if len < self.len && self.extents.iter().any(|(_, f)| f.mapped()) {
            // SIGBUS and revoking pages in every process are not implemented.
            return Err(EBUSY);
        }
        let capacity = len.checked_add(4095).ok_or(ENOMEM)? & !4095;
        if capacity > self.capacity {
            if let Some(u) = usage {
                u.charge(capacity - self.capacity)?;
            }
            let extent = match SharedFrame::new_for(capacity - self.capacity, crate::mm::SHARED_SHM) {
                Ok(e) => e,
                Err(e) => {
                    if let Some(u) = usage {
                        u.refund(capacity - self.capacity);
                    }
                    return Err(e);
                }
            };
            self.extents.push((self.capacity, extent));
            self.capacity = capacity;
        }
        if len < self.len {
            for (at, f) in &self.extents {
                let from = len.max(*at);
                let end = self.len.min(*at + f.len);
                if from < end {
                    f.zero(from - at, end - from);
                }
            }
        }
        self.len = len;
        Ok(())
    }

    /// Room for `end` bytes at least, for a file that grows by writes: the backing grows
    /// by its size so far (up to 4 MiB a step), not a page per append (a recording written
    /// 32 KiB at a time would otherwise be hundreds of extents, each a mapping of its own).
    fn reserve(&mut self, end: u64, usage: Option<&Usage>) -> Result<(), i64> {
        if end <= self.capacity {
            return Ok(());
        }
        let need = end.checked_add(4095).ok_or(ENOMEM)? & !4095;
        let mut step = (need - self.capacity).max(self.capacity.min(4 << 20));
        if let Some(u) = usage {
            // The doubling step when it fits, else just what the write needs.
            if u.charge(step).is_err() {
                step = need - self.capacity;
                u.charge(step)?;
            }
        }
        let extent = match SharedFrame::new_for(step, crate::mm::SHARED_SHM) {
            Ok(e) => e,
            Err(e) => {
                if let Some(u) = usage {
                    u.refund(step);
                }
                return Err(e);
            }
        };
        self.extents.push((self.capacity, extent));
        self.capacity += step;
        Ok(())
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> usize {
        let end = self.len.min(offset.saturating_add(out.len() as u64));
        if offset >= end {
            return 0;
        }
        for (at, f) in &self.extents {
            let from = offset.max(*at);
            let to = end.min(*at + f.len);
            if from < to {
                f.read(
                    from - at,
                    &mut out[(from - offset) as usize..(to - offset) as usize],
                );
            }
        }
        (end - offset) as usize
    }
}

impl Object {
    pub fn len(&self) -> u64 {
        self.data.lock().len
    }
    /// st_mode: a regular file or a memory mount's directory.
    pub fn mode_bits(&self) -> u32 {
        if self.dir { S_IFDIR | self.mode } else { S_IFREG | self.mode }
    }
    pub fn resize(&self, len: u64) -> Result<(), i64> {
        self.data.lock().resize(len, self.usage.as_deref())
    }
    pub fn read(&self, offset: u64, out: &mut [u8]) -> usize {
        self.data.lock().read(offset, out)
    }
    pub fn write(&self, offset: u64, bytes: &[u8], append: bool) -> Result<(usize, u64), i64> {
        let mut d = self.data.lock();
        let offset = if append { d.len } else { offset };
        if bytes.is_empty() {
            return Ok((0, offset));
        }
        let end = offset.checked_add(bytes.len() as u64).ok_or(EINVAL)?;
        WRITTEN.fetch_add(bytes.len() as u64, Ordering::Relaxed);
        WRITTEN_TOTAL.fetch_add(bytes.len() as u64, Ordering::Relaxed);
        if end > d.len {
            d.reserve(end, self.usage.as_deref())?;
            d.resize(end, self.usage.as_deref())?;
        }
        for (at, f) in &d.extents {
            let from = offset.max(*at);
            let to = end.min(*at + f.len);
            if from < to {
                f.write(
                    from - at,
                    &bytes[(from - offset) as usize..(to - offset) as usize],
                );
            }
        }
        Ok((bytes.len(), end))
    }

    pub fn map(
        &self,
        m: &mut Mm,
        addr: Option<u64>,
        len: u64,
        offset: u64,
        prot: u32,
        shared: bool,
    ) -> Result<u64, i64> {
        let d = self.data.lock();
        let len = len.checked_add(4095).ok_or(EINVAL)? & !4095;
        if len == 0
            || !offset.is_multiple_of(4096)
            || offset
                .checked_add(len)
                .is_none_or(|end| end > mm::page_up(d.len))
        {
            return Err(EINVAL);
        }
        if !shared {
            let start = m.map_anon(addr, len, prot)?;
            d.read(offset, m.mapping_slice(start, len)?);
            return Ok(start);
        }
        let start = m.shared_range(addr, len)?;
        for (at, f) in &d.extents {
            let from = offset.max(*at);
            let to = (offset + len).min(*at + f.len);
            if from < to
                && let Err(e) = m.map_shared(start + from - offset, f, from - at, to - from, prot)
            {
                m.unmap(start, len);
                return Err(e);
            }
        }
        Ok(start)
    }
}
