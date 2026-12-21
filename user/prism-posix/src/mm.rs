//! `mmap`, `munmap`, `mprotect` and `madvise` for a native program: private anonymous
//! memory out of one kernel anonymous-memory object, mapped lazily (a page costs memory
//! when it is first touched and is zero then), in an arena of the program's own address
//! space.
//!
//! A private mapping of a file (`MAP_PRIVATE` with a descriptor) is anonymous memory
//! with the file's bytes read into it when it is made: the program's own copy, so writes
//! to it never reach the file, which is what the call promises. It costs the mapping's
//! size in memory and reading time at once, not page by page as it is touched; pages past
//! the end of the file read zero (Linux would fault there).
//!
//! A shared mapping of a file (`MAP_SHARED` with a descriptor) is a frame holding the
//! file's bytes, read when the mapping is made. What the program writes to it reaches the
//! file when it says so (`msync`), when it unmaps, and when it exits: the pages it
//! dirtied are written back (the page tables' dirty bits say which). Two processes procd
//! links, of one principal, that map the same pages of the same file get the same frame
//! (`prism_abi::link::MAP_SHARE`): each sees the other's writes at once. What it is not:
//! the file's `read` and `write` do not see the mapping's unwritten changes, nor the
//! mapping theirs; a program that is killed loses what it had not synced; two programs
//! that procd does not link each have their own copy; it is unmapped and protected only
//! whole; never executable; never at a fixed address; at most 64 MiB.
//!
//! Executable memory follows the kernel's rule: never writable and executable at once
//! (EACCES here before the kernel is asked), and executable at all only for a program
//! whose manifest says `jit = true` (the kernel refuses the mapping otherwise: EACCES).
//! A runtime writes its code into read-write memory and then `mprotect`s it to
//! read-execute.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use prism_abi::{CapSlot, Rights, link, slots};
use prism_rt::{cap, dprintln, ipc, mem};
use spin::Mutex;

use crate::fs::{Desc, Kind};
use crate::{EACCES, EFAULT, EINVAL, ENODEV, ENOMEM, R};

const PAGE: u64 = 4096;
/// The arena: 1 TiB of addresses, clear of prism-rt's heap (0x2000_0000_0000) and of its
/// own address reservations (from 0x1000_0000_0000 up).
const BASE: u64 = 0x3000_0000_0000;
const PAGES: u64 = 1 << 28;
const END: u64 = BASE + PAGES * PAGE;

const PROT_READ: u32 = 1;
const PROT_WRITE: u32 = 2;
const PROT_EXEC: u32 = 4;
const MAP_SHARED: u32 = 0x01;
const MAP_PRIVATE: u32 = 0x02;
const MAP_FIXED: u32 = 0x10;
const MAP_ANONYMOUS: u32 = 0x20;
const MAP_NORESERVE: u32 = 0x4000;
const MAP_FIXED_NOREPLACE: u32 = 0x10_0000;
const MAP_STACK: u32 = 0x2_0000;
const MAP_POPULATE: u32 = 0x8000;

/// Whether `addr` is in the arena of mappings, where a page is given when first touched.
pub(crate) fn lazy_at(addr: u64) -> bool {
    (BASE..END).contains(&addr)
}

/// A shared mapping of a file (see the top of the file).
struct SharedMap {
    end: u64,
    frame: CapSlot,
    /// Its id at procd, when procd keeps it for other processes to find.
    share: Option<u64>,
    /// The open file: kept open by the mapping, as a mapping keeps a file.
    desc: Arc<Mutex<Desc>>,
    /// The file's byte the mapping starts at.
    offset: u64,
    /// The file was opened for writing: changes are written back.
    writable: bool,
}

/// The address ranges other processes may hold too (shared mappings procd keeps). A
/// futex wait on a word in one cannot be woken from the other process (the kernel's
/// futexes are a process's own), so `thread::futex` looks there again every few
/// milliseconds instead of sleeping until woken.
static CROSS: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());
static CROSS_COUNT: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn shared_with_others(addr: u64) -> bool {
    CROSS_COUNT.load(Ordering::Acquire) != 0 && CROSS.lock().iter().any(|(s, e)| (*s..*e).contains(&addr))
}

impl SharedMap {
    fn file(&self) -> Option<(u64, u64)> {
        match &self.desc.lock().kind {
            Kind::File { handle, id, .. } => Some((*handle, *id)),
            _ => None,
        }
    }

    /// Write the pages the program dirtied in [from, to) of the mapping at `start` back
    /// to the file, as far as the file reaches.
    fn write_back(&self, start: u64, from: u64, to: u64) -> Result<(), i64> {
        let Some((handle, id)) = self.file() else { return Ok(()) };
        if !self.writable {
            return Ok(());
        }
        let size = crate::fs::size_of(id)?;
        let mut at = from;
        while at < to {
            let count = ((to - at) / PAGE).min(64);
            // (If the page tables cannot be asked, every page counts as written.)
            let dirty = mem::scan(0, at, count).map_or(u64::MAX, |(_, _, dirty)| dirty);
            for i in (0..count).filter(|i| dirty & (1 << i) != 0) {
                let page = at + i * PAGE;
                let off = self.offset + (page - start);
                if off >= size {
                    break;
                }
                let n = PAGE.min(size - off) as usize;
                // SAFETY: a page of the mapping, mapped readable (the caller checked).
                crate::fs::write_at(handle, off, unsafe { core::slice::from_raw_parts(page as *const u8, n) })?;
            }
            at += count * PAGE;
        }
        Ok(())
    }
}

/// Memory shared among the processes of this one's tree (`link::SEG_MAKE`): what
/// `mmap(MAP_SHARED | MAP_ANONYMOUS)` gives, and an attached System V segment. An object
/// of its own, not a range of the arena's (whose pages a fork copies).
struct Seg {
    end: u64,
    object: CapSlot,
    /// Its id at procd (0: procd does not keep it yet; a fork has it kept).
    id: u64,
    /// The object's pages before the ones mapped (a System V segment's page of facts).
    skip: u64,
}

pub struct Map {
    /// The shared memory, by where it starts; each is a region too.
    segs: BTreeMap<u64, Seg>,
    /// The address ranges procd mapped from an installed library, readable and
    /// executable ("Dynamic linking"): never this program's to change.
    libs: Vec<(u64, u64, u64, u64)>,
    /// The shared file mappings, by where they start; each is a region too.
    shared: BTreeMap<u64, SharedMap>,
    /// Open files whose mappings went: for the file layer to let go of.
    released: Vec<Arc<Mutex<Desc>>>,
    /// The object every mapping is a range of, indexed by (address - BASE) / PAGE.
    anon: Option<CapSlot>,
    /// start -> (end, prot): what the program has mapped. PROT_NONE ranges are reserved
    /// addresses with nothing mapped in the page tables.
    regions: BTreeMap<u64, (u64, u32)>,
    /// Where the search for free addresses starts.
    cursor: u64,
    /// The private mappings of files (start, end): copies in the arena like any private
    /// memory, kept apart only so that `mremap` does not grow one with zeros where Linux
    /// would show more of the file.
    file_copies: Vec<(u64, u64)>,
}

fn page_up(v: u64) -> Option<u64> {
    v.checked_add(PAGE - 1).map(|v| v & !(PAGE - 1))
}

fn rights(prot: u32) -> Rights {
    // x86 has no write-only or execute-only pages: anything accessible is readable.
    let mut r = Rights::READ;
    if prot & PROT_WRITE != 0 {
        r |= Rights::WRITE;
    }
    if prot & PROT_EXEC != 0 {
        r |= Rights::EXEC;
    }
    r
}

/// Writable and executable at once: never for a file's pages. For anonymous memory the
/// kernel decides (`jit = "write-execute"` in the manifest, or NoRights: EACCES).
fn wx(prot: u32) -> bool {
    prot & (PROT_WRITE | PROT_EXEC) == PROT_WRITE | PROT_EXEC
}

fn map_error(e: prism_abi::Error) -> i64 {
    // NoRights: executable memory without `jit = true` in the manifest.
    if e == prism_abi::Error::NoRights { EACCES } else { ENOMEM }
}

impl Map {
    pub const fn new() -> Map {
        Map { segs: BTreeMap::new(), libs: Vec::new(), shared: BTreeMap::new(), released: Vec::new(), anon: None, regions: BTreeMap::new(), cursor: BASE, file_copies: Vec::new() }
    }

    /// The object the mappings are ranges of, if any was made yet (`fork.rs` clones it).
    pub(crate) fn arena(&self) -> Option<CapSlot> {
        self.anon
    }

    /// In a forked child: the regions are the parent's, and nothing of them is mapped
    /// here yet. `arena`: procd gave this process its own copy of the parent's object
    /// (at `slots::FORK_ARENA`); every region is mapped from it again with the rights it
    /// had. A shared mapping of a file is not carried over: its pages are the parent's
    /// frame, and the child has nothing at those addresses (it maps the file again if it
    /// wants it). Returns false if a region could not be mapped.
    pub(crate) fn after_fork(&mut self, arena: bool) -> bool {
        self.anon = arena.then_some(slots::FORK_ARENA);
        // (Forgotten, not dropped: what they hold are the parent's capabilities and files.)
        let shared = core::mem::take(&mut self.shared);
        for start in shared.keys() {
            self.regions.remove(start);
        }
        core::mem::forget(shared);
        core::mem::forget(core::mem::take(&mut self.released));
        // SAFETY: the one thread of a new process; a lock its copy shows held is nobody's.
        unsafe { CROSS.force_unlock() };
        let mut ok = true;
        // Shared memory: the same objects as the parent's, which procd keeps for the tree.
        {
            let mut cross = CROSS.lock();
            cross.clear();
            for (&start, seg) in self.segs.iter_mut() {
                let prot = self.regions.get(&start).map_or(0, |r| r.1);
                match crate::proc::ask(ipc::Message::new(link::SEG_TAKE).word(seg.id)).ok().and_then(|r| r.caps().first().copied()) {
                    Some(object) => {
                        seg.object = object;
                        ok &= prot == 0 || mem::map_into(0, object, start, rights(prot), seg.skip, (seg.end - start) / PAGE).is_ok();
                    }
                    None => ok = false,
                }
                cross.push((start, seg.end));
            }
            CROSS_COUNT.store(cross.len(), Ordering::Release);
        }
        // Libraries' code: procd maps the same pages of the same files here (it made
        // this process a holder of each library its parent has open).
        for &(s, e, id, first) in &self.libs {
            ok &= crate::proc::lib_exec(id, first, (e - s) / PAGE, s).is_ok();
        }
        let code = |start: u64, end: u64| self.libs.iter().any(|(s, e, ..)| *s < end && start < *e);
        let Some(obj) = self.anon else { return ok && self.regions.len() == self.segs.len() };
        for (&start, &(end, prot)) in &self.regions {
            if prot != 0 && !self.segs.contains_key(&start) && !code(start, end) && mem::map_into(0, obj, start, rights(prot), (start - BASE) / PAGE, (end - start) / PAGE).is_err() {
                ok = false;
            }
        }
        ok
    }

    /// Before a fork: procd keeps every shared mapping's object for the child to take.
    pub(crate) fn keep_segs(&mut self) -> Result<(), i64> {
        for (start, seg) in self.segs.iter_mut().filter(|(_, s)| s.id == 0) {
            let r = crate::proc::ask(ipc::Message::new(link::SEG_MAKE).word(0).word((seg.end - start) / PAGE + seg.skip).word(link::SEG_CREATE).cap(seg.object))?;
            seg.id = r.word(0);
        }
        Ok(())
    }

    /// Map shared memory at `start` (free addresses of the arena's range, or None for
    /// any): `pages` pages of `object`, after its first `skip`.
    pub(crate) fn attach(&mut self, start: Option<u64>, object: CapSlot, id: u64, skip: u64, pages: u64, prot: u32) -> Result<u64, i64> {
        let len = pages * PAGE;
        let start = match start {
            Some(s) => s,
            None => self.find(len).ok_or(ENOMEM)?,
        };
        if prot != 0 {
            mem::map_into(0, object, start, rights(prot), skip, pages).map_err(map_error)?;
        }
        self.regions.insert(start, (start + len, prot));
        self.segs.insert(start, Seg { end: start + len, object, id, skip });
        CROSS.lock().push((start, start + len));
        CROSS_COUNT.fetch_add(1, Ordering::AcqRel);
        Ok(start)
    }

    /// The shared memory wholly inside [start, end); EINVAL if one is partly inside.
    fn segs_in(&self, start: u64, end: u64) -> Result<Vec<u64>, i64> {
        let hit: Vec<u64> = self.segs.range(..end).filter(|(_, m)| m.end > start).map(|(s, _)| *s).collect();
        if hit.iter().any(|s| *s < start || self.segs[s].end > end) {
            return Err(EINVAL);
        }
        Ok(hit)
    }

    /// Shared memory is unmapped here (`munmap`, `shmdt`); the others that have it keep it.
    pub(crate) fn detach(&mut self, start: u64) -> R {
        // (`munmap` of what `shmat` gave is not taken off procd's count of attachments:
        // `shmdt` is the call for it.)
        let (object, _) = self.detach_keep(start)?;
        let _ = cap::delete(object);
        Ok(0)
    }

    /// One page of `object` (its page `page`), mapped for the length of `f`.
    pub(crate) fn peek<T>(&mut self, object: CapSlot, page: u64, f: impl FnOnce(*mut u8) -> T) -> Result<T, i64> {
        let at = self.find(PAGE).ok_or(ENOMEM)?;
        mem::map_into(0, object, at, rights(PROT_READ | PROT_WRITE), page, 1).map_err(map_error)?;
        let r = f(at as *mut u8);
        let _ = mem::unmap_from(0, at, 1);
        Ok(r)
    }

    /// As `detach`, and the object is the caller's to delete.
    pub(crate) fn detach_keep(&mut self, start: u64) -> Result<(CapSlot, u64), i64> {
        let seg = self.segs.remove(&start).ok_or(EINVAL)?;
        if self.regions.remove(&start).is_some_and(|(_, prot)| prot != 0) {
            let _ = mem::unmap_from(0, start, (seg.end - start) / PAGE);
        }
        let mut cross = CROSS.lock();
        if let Some(at) = cross.iter().position(|(s, _)| *s == start) {
            cross.swap_remove(at);
            CROSS_COUNT.fetch_sub(1, Ordering::AcqRel);
        }
        self.cursor = self.cursor.min(start);
        Ok((seg.object, seg.id))
    }

    fn object(&mut self) -> Result<CapSlot, i64> {
        if let Some(o) = self.anon {
            return Ok(o);
        }
        let o = mem::anon_create(slots::MEMORY_POOL, PAGES).map_err(|e| {
            dprintln!("prism-posix: anonymous memory object: {e:?}");
            ENOMEM
        })?;
        self.anon = Some(o);
        Ok(o)
    }

    /// Is [start, end) free of mappings?
    fn free(&self, start: u64, end: u64) -> bool {
        self.regions.range(..end).next_back().is_none_or(|(_, &(e, _))| e <= start)
    }

    /// Is [start, end) covered by mappings without a hole?
    fn covered(&self, start: u64, end: u64) -> bool {
        let mut at = start;
        let first = self.regions.range(..=start).next_back().map(|(&s, _)| s).unwrap_or(start);
        for (&s, &(e, _)) in self.regions.range(first..end) {
            if e <= at {
                continue;
            }
            if s > at {
                return false;
            }
            at = e;
            if at >= end {
                return true;
            }
        }
        at >= end
    }

    /// Cut the region that spans `at` in two there.
    fn split(&mut self, at: u64) {
        if let Some((&s, &(e, prot))) = self.regions.range(..at).next_back()
            && e > at
        {
            self.regions.insert(s, (at, prot));
            self.regions.insert(at, (e, prot));
        }
    }

    /// The regions inside [start, end), after cutting at both ends.
    fn pieces(&mut self, start: u64, end: u64) -> alloc::vec::Vec<(u64, u64, u32)> {
        self.split(start);
        self.split(end);
        self.regions.range(start..end).map(|(&s, &(e, p))| (s, e, p)).collect()
    }

    fn find(&mut self, len: u64) -> Option<u64> {
        for from in [self.cursor, BASE] {
            let mut at = from;
            // Past a region that spans the starting point.
            if let Some((_, &(e, _))) = self.regions.range(..=at).next_back()
                && e > at
            {
                at = e;
            }
            for (&s, &(e, _)) in self.regions.range(at..) {
                if s - at >= len {
                    break;
                }
                at = e;
            }
            if at.checked_add(len).is_some_and(|end| end <= END) {
                self.cursor = at + len;
                return Some(at);
            }
        }
        None
    }

    pub fn map(&mut self, addr: u64, len: u64, prot: u32, flags: u32, fd: i64) -> R {
        const KNOWN: u32 = MAP_SHARED | MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE | MAP_STACK | MAP_POPULATE;
        if flags & !KNOWN != 0 || flags & (MAP_SHARED | MAP_PRIVATE) == 0 || prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
            return Err(EINVAL);
        }
        if flags & MAP_ANONYMOUS == 0 {
            // A file's contents as memory: `map_file`.
            let _ = fd;
            return Err(ENODEV);
        }
        // Nothing is EINVAL; more than there are addresses is ENOMEM, as for any size
        // that cannot be had.
        let len = page_up(len).filter(|&l| l != 0).ok_or(EINVAL)?;
        if len > PAGES * PAGE {
            return Err(ENOMEM);
        }
        // Memory is given when a page is touched, and a touch the program's budget cannot
        // pay for ends the program (SIGSEGV). What can be told now is told now: a writable
        // mapping larger than the whole budget could never be filled and is refused, so
        // `malloc` returns NULL (as Linux refuses an obvious overcommit). Memory asked for
        // and not touched costs nothing and is not counted: mappings that fit the budget
        // one by one can still overrun it together. (Address space kept without access,
        // or MAP_NORESERVE, is not memory asked for.)
        if prot & PROT_WRITE != 0 && flags & MAP_NORESERVE == 0 && mem::pool_info().is_ok_and(|(_, limit)| limit != 0 && len / PAGE > limit) {
            return Err(ENOMEM);
        }
        let fixed = flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0;
        let start = if fixed {
            if addr % PAGE != 0 || addr < BASE || addr.checked_add(len).is_none_or(|end| end > END) {
                // Only inside the arena: the rest of the address space is the runtime's.
                return Err(if addr % PAGE != 0 { EINVAL } else { ENOMEM });
            }
            if !self.free(addr, addr + len) {
                if flags & MAP_FIXED_NOREPLACE != 0 {
                    return Err(crate::EEXIST);
                }
                self.unmap(addr, len)?;
            }
            addr
        } else {
            self.find(len).ok_or(ENOMEM)?
        };
        // Shared with the children a fork makes: an object of its own.
        if flags & MAP_SHARED != 0 {
            if wx(prot) {
                return Err(EACCES);
            }
            let object = mem::anon_create(slots::MEMORY_POOL, len / PAGE).map_err(|_| ENOMEM)?;
            return match self.attach(Some(start), object, 0, 0, len / PAGE, prot) {
                Ok(at) => Ok(at as i64),
                Err(e) => {
                    let _ = cap::delete(object);
                    Err(e)
                }
            };
        }
        let obj = self.object()?;
        if prot != 0 {
            mem::map_into(0, obj, start, rights(prot), (start - BASE) / PAGE, len / PAGE).map_err(|e| {
                if e != prism_abi::Error::NoRights {
                    dprintln!("prism-posix: map {start:#x}+{len:#x}: {e:?}");
                }
                map_error(e)
            })?;
            // Asked for with its memory (MAP_POPULATE; `malloc` asks so): every page is
            // made present now, and if the budget cannot pay for all of them the mapping
            // is not made at all. The caller gets ENOMEM instead of a fault later.
            if flags & MAP_POPULATE != 0 && mem::touch(0, start, len, prot & PROT_WRITE != 0).is_err() {
                let _ = mem::unmap_from(0, start, len / PAGE);
                let _ = mem::anon_decommit(obj, (start - BASE) / PAGE, len / PAGE);
                return Err(ENOMEM);
            }
        }
        self.regions.insert(start, (start + len, prot));
        Ok(start as i64)
    }

    /// A private mapping of the file open on `fd`, from `offset`: see the top of the file.
    #[allow(clippy::too_many_arguments)]
    pub fn map_file(&mut self, files: &crate::Files, addr: u64, len: u64, prot: u32, flags: u32, fd: i64, offset: i64) -> R {
        if flags & (MAP_SHARED | MAP_PRIVATE) == 0 || prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 || offset < 0 || offset as u64 % PAGE != 0 || len == 0 {
            return Err(EINVAL);
        }
        if let Some((id, bytes)) = files.library(fd) {
            return self.map_library(id, bytes, addr, len, prot, flags, offset as u64);
        }
        // A file of a read-only archive (`/app`, the time zone data): nobody can change it,
        // so a shared mapping and a private one read the same for ever, and both are this
        // program's copy of the bytes. (musl's `localtime` maps a zone file shared.)
        if let Some(bytes) = files.archived(fd) {
            if wx(prot) || flags & MAP_SHARED != 0 && prot & PROT_WRITE != 0 {
                return Err(EACCES);
            }
            let at = self.map(addr, len, PROT_READ | PROT_WRITE, (flags & !(MAP_POPULATE | MAP_SHARED)) | MAP_PRIVATE | MAP_ANONYMOUS, -1)? as u64;
            let from = (offset as usize).min(bytes.len());
            let n = (len as usize).min(bytes.len() - from);
            // SAFETY: the mapping just made, `len` bytes at least, writable, nobody else's yet.
            unsafe { core::ptr::copy_nonoverlapping(bytes[from..].as_ptr(), at as *mut u8, n) };
            if prot != PROT_READ | PROT_WRITE
                && let Err(e) = self.protect(at, len, prot)
            {
                let _ = self.unmap(at, len);
                return Err(e);
            }
            self.file_copies.push((at, at + page_up(len).unwrap_or(len)));
            return Ok(at as i64);
        }
        if flags & MAP_SHARED != 0 {
            return self.map_shared(files, len, prot, flags, fd, offset as u64);
        }
        let handle = files.mappable(fd)?;
        if wx(prot) {
            return Err(EACCES);
        }
        // Writable while the file is read into it, then as asked.
        let at = self.map(addr, len, PROT_READ | PROT_WRITE, (flags & !MAP_POPULATE) | MAP_ANONYMOUS, -1)? as u64;
        // SAFETY: the mapping just made: `len` bytes, readable and writable, nobody else's yet.
        let memory = unsafe { core::slice::from_raw_parts_mut(at as *mut u8, len as usize) };
        let done = crate::fs::read_at(handle, offset as u64, memory).and_then(|_| if prot == PROT_READ | PROT_WRITE { Ok(0) } else { self.protect(at, len, prot) });
        match done {
            Ok(_) => {
                self.file_copies.push((at, at + page_up(len).unwrap_or(len)));
                Ok(at as i64)
            }
            Err(e) => {
                let _ = self.unmap(at, len);
                Err(e)
            }
        }
    }

    /// `mremap` of private anonymous memory: shrink in place, grow in place when the
    /// addresses after it are free, else (MREMAP_MAYMOVE) to new addresses with the old
    /// contents copied. The arena's pages belong to their addresses, so a move is a copy:
    /// it touches every page of the old range. Shared memory, mappings of files and of
    /// libraries are EINVAL (their pages are not this arena's to move), as are
    /// MREMAP_FIXED and MREMAP_DONTUNMAP.
    pub fn remap(&mut self, addr: u64, old: u64, new: u64, flags: u32) -> R {
        const MREMAP_MAYMOVE: u32 = 1;
        let (old, new) = (page_up(old).ok_or(EINVAL)?, page_up(new).filter(|&l| l != 0).ok_or(EINVAL)?);
        // (A length of 0 asks for a second mapping of shared pages: there is none here.)
        if flags & !MREMAP_MAYMOVE != 0 || addr % PAGE != 0 || old == 0 {
            return Err(EINVAL);
        }
        let end = addr.checked_add(old).filter(|&e| addr >= BASE && e <= END).ok_or(EFAULT)?;
        if !self.covered(addr, end) {
            return Err(EFAULT);
        }
        let overlaps = |s: u64, e: u64| s < end && e > addr;
        if self.segs.iter().any(|(&s, g)| overlaps(s, g.end))
            || self.shared.iter().any(|(&s, m)| overlaps(s, m.end))
            || self.libs.iter().any(|&(s, e, _, _)| overlaps(s, e))
            || self.file_copies.iter().any(|&(s, e)| overlaps(s, e))
        {
            return Err(EINVAL);
        }
        // One kind of access over the whole range, as one Linux mapping has.
        let pieces = self.pieces(addr, end);
        let prot = pieces[0].2;
        if pieces.iter().any(|p| p.2 != prot) {
            return Err(EFAULT);
        }
        if new == old {
            return Ok(addr as i64);
        }
        if new < old {
            self.unmap(addr + new, old - new)?;
            return Ok(addr as i64);
        }
        if new > PAGES * PAGE || prot & PROT_WRITE != 0 && mem::pool_info().is_ok_and(|(_, limit)| limit != 0 && new / PAGE > limit) {
            return Err(ENOMEM);
        }
        if addr.checked_add(new).is_some_and(|e| e <= END) && self.free_after(end, addr + new) {
            self.map(end, new - old, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1)?;
            return Ok(addr as i64);
        }
        if flags & MREMAP_MAYMOVE == 0 {
            return Err(ENOMEM);
        }
        // Writable while the old contents are copied in, then as the old range was.
        let to = self.map(0, new, if prot == 0 { 0 } else { PROT_READ | PROT_WRITE }, MAP_PRIVATE | MAP_ANONYMOUS, -1)? as u64;
        if prot != 0 {
            // SAFETY: both ranges are mapped (the old one readable: on x86 any access is
            // read access; the new one just made, writable) and do not overlap.
            unsafe { core::ptr::copy_nonoverlapping(addr as *const u8, to as *mut u8, old as usize) };
            if prot != PROT_READ | PROT_WRITE
                && let Err(e) = self.protect(to, new, prot)
            {
                let _ = self.unmap(to, new);
                return Err(e);
            }
        }
        self.unmap(addr, old)?;
        Ok(to as i64)
    }

    /// Is [start, end) free of mappings, where `start` is the end of one?
    fn free_after(&self, start: u64, end: u64) -> bool {
        self.regions.range(start..end).next().is_none()
    }

    /// A private mapping of an installed shared object (`bytes`, procd's read-only frame).
    /// Without PROT_EXEC it is the program's copy, as of any file. With it, procd maps
    /// the pages themselves, readable and executable: this program never has them
    /// writable, and needs no `jit` for them.
    #[allow(clippy::too_many_arguments)]
    fn map_library(&mut self, id: u64, bytes: &[u8], addr: u64, len: u64, prot: u32, flags: u32, offset: u64) -> R {
        if flags & MAP_SHARED != 0 || wx(prot) {
            return Err(EACCES);
        }
        let exec = prot & PROT_EXEC != 0;
        // Address and bookkeeping as for anonymous memory; code starts with nothing mapped.
        let at = self.map(addr, len, if exec { 0 } else { PROT_READ | PROT_WRITE }, (flags & !MAP_POPULATE) | MAP_ANONYMOUS, -1)? as u64;
        let len = page_up(len).ok_or(EINVAL)?;
        if exec {
            return match crate::proc::lib_exec(id, offset / PAGE, len / PAGE, at) {
                Ok(()) => {
                    self.regions.insert(at, (at + len, prot));
                    self.libs.push((at, at + len, id, offset / PAGE));
                    Ok(at as i64)
                }
                Err(_) => {
                    let _ = self.unmap(at, len);
                    Err(EACCES)
                }
            };
        }
        let from = (offset as usize).min(bytes.len());
        let n = (bytes.len() - from).min(len as usize);
        // SAFETY: the mapping just made: `len` bytes, readable and writable.
        unsafe { core::slice::from_raw_parts_mut(at as *mut u8, n) }.copy_from_slice(&bytes[from..from + n]);
        if prot != PROT_READ | PROT_WRITE {
            self.protect(at, len, prot)?;
        }
        Ok(at as i64)
    }

    /// [start, end) is no longer a library's code (it was unmapped).
    fn forget_library(&mut self, start: u64, end: u64) {
        let mut rest = Vec::new();
        for (s, e, id, first) in core::mem::take(&mut self.libs) {
            if e <= start || s >= end {
                rest.push((s, e, id, first));
                continue;
            }
            if s < start {
                rest.push((s, start, id, first));
            }
            if e > end {
                rest.push((end, e, id, first + (end - s) / PAGE));
            }
        }
        self.libs = rest;
    }

    /// A shared mapping of the file open on `fd`: see the top of the file.
    fn map_shared(&mut self, files: &crate::Files, len: u64, prot: u32, flags: u32, fd: i64, offset: u64) -> R {
        if flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0 {
            return Err(EINVAL);
        }
        if prot & PROT_EXEC != 0 {
            return Err(EACCES);
        }
        let desc = files.get(fd)?;
        let (handle, id, access) = {
            let d = desc.lock();
            match &d.kind {
                Kind::File { handle, id, .. } => (*handle, *id, d.flags & 3),
                _ => return Err(ENODEV),
            }
        };
        // Readable at all, and writable if the mapping is to be written.
        let writable = access == 2;
        if access == 1 || (prot & PROT_WRITE != 0 && !writable) {
            return Err(EACCES);
        }
        let len = page_up(len).ok_or(EINVAL)?;
        let pages = len / PAGE;
        if pages > link::MAP_PAGES {
            return Err(ENOMEM);
        }
        let start = self.find(len).ok_or(ENOMEM)?;
        let mut frame = mem::alloc_frames(pages).map_err(|_| ENOMEM)?;
        let give_up = |frame: CapSlot, mapped: bool, e: i64| -> R {
            if mapped {
                let _ = mem::unmap_from(0, start, pages);
            }
            let _ = cap::delete(frame);
            Err(e)
        };
        if mem::map_into(0, frame, start, Rights::READ | Rights::WRITE, 0, pages).is_err() {
            return give_up(frame, false, ENOMEM);
        }
        // SAFETY: the pages just mapped, readable and writable, nobody else's yet.
        if let Err(e) = crate::fs::read_at(handle, offset, unsafe { core::slice::from_raw_parts_mut(start as *mut u8, len as usize) }) {
            return give_up(frame, true, e);
        }
        // Another process may have the same pages mapped already: then its frame is the
        // mapping, and what was read here is dropped.
        let mut share = None;
        if crate::proc::linked() {
            match crate::proc::ask(ipc::Message::new(link::MAP_SHARE).word(id).word(offset / PAGE).word(pages).cap(frame)) {
                Ok(r) => {
                    share = Some(r.word(0));
                    if r.word(1) == 1
                        && let Some(&theirs) = r.caps().first()
                    {
                        let _ = mem::unmap_from(0, start, pages);
                        let _ = cap::delete(frame);
                        frame = theirs;
                    }
                }
                Err(e) => return give_up(frame, true, e),
            }
        }
        // Mapped anew as asked: the reading above dirtied every page, and the dirty bits
        // are to say what the program wrote.
        let _ = mem::unmap_from(0, start, pages);
        if prot != 0 && mem::map_into(0, frame, start, rights(prot), 0, pages).is_err() {
            if let Some(id) = share {
                let _ = crate::proc::ask(ipc::Message::new(link::MAP_UNSHARE).word(id));
            }
            return give_up(frame, false, ENOMEM);
        }
        if share.is_some() {
            CROSS.lock().push((start, start + len));
            CROSS_COUNT.fetch_add(1, Ordering::AcqRel);
        }
        self.regions.insert(start, (start + len, prot));
        self.shared.insert(start, SharedMap { end: start + len, frame, share, desc, offset, writable });
        Ok(start as i64)
    }

    /// The shared mappings that reach into [start, end); `Err` if one is only partly in it
    /// (they are unmapped and protected whole).
    fn shared_in(&self, start: u64, end: u64) -> Result<Vec<u64>, i64> {
        let hit: Vec<u64> = self.shared.range(..end).filter(|(_, m)| m.end > start).map(|(s, _)| *s).collect();
        if hit.iter().any(|s| *s < start || self.shared[s].end > end) {
            return Err(EINVAL);
        }
        Ok(hit)
    }

    /// A shared mapping goes: its changes to the file, its frame back.
    fn unmap_shared(&mut self, start: u64) {
        let Some(m) = self.shared.remove(&start) else { return };
        let prot = self.regions.remove(&start).map_or(0, |(_, prot)| prot);
        if prot != 0 {
            // (A file that was unlinked meanwhile has nowhere to keep them.)
            if let Err(e) = m.write_back(start, start, m.end)
                && e != crate::ENOENT
            {
                dprintln!("prism-posix: a shared mapping's changes did not reach its file (errno {e})");
            }
            let _ = mem::unmap_from(0, start, (m.end - start) / PAGE);
        }
        let _ = cap::delete(m.frame);
        if let Some(id) = m.share {
            let _ = crate::proc::ask(ipc::Message::new(link::MAP_UNSHARE).word(id));
            let mut cross = CROSS.lock();
            if let Some(at) = cross.iter().position(|(s, _)| *s == start) {
                cross.swap_remove(at);
                CROSS_COUNT.fetch_sub(1, Ordering::AcqRel);
            }
        }
        self.released.push(m.desc);
    }

    /// The open files of mappings that went since this was last asked.
    pub(crate) fn take_released(&mut self) -> Vec<Arc<Mutex<Desc>>> {
        core::mem::take(&mut self.released)
    }

    /// `msync`: a shared mapping's changes in the range reach its file now (MS_SYNC, 4:
    /// and the disk). Other memory has nothing to write.
    pub fn sync(&mut self, addr: u64, len: u64, flags: u32) -> R {
        let len = page_up(len).ok_or(EINVAL)?;
        if addr % PAGE != 0 || flags & !7 != 0 {
            return Err(EINVAL);
        }
        if addr < BASE || addr.checked_add(len).is_none_or(|end| end > END) || !self.covered(addr, addr + len) {
            return Err(ENOMEM);
        }
        for (&start, m) in self.shared.range(..addr + len).filter(|(_, m)| m.end > addr) {
            if self.regions.get(&start).is_some_and(|(_, prot)| *prot != 0) {
                m.write_back(start, addr.max(start), (addr + len).min(m.end))?;
            }
            if flags & 4 != 0
                && let Some((handle, _)) = m.file()
            {
                crate::fs::sync(handle)?;
            }
        }
        Ok(0)
    }

    /// The program ends: what its shared mappings changed reaches their files.
    pub(crate) fn sync_all(&mut self) {
        for (&start, m) in &self.shared {
            if self.regions.get(&start).is_some_and(|(_, prot)| *prot != 0) {
                let _ = m.write_back(start, start, m.end);
            }
        }
    }

    pub fn unmap(&mut self, addr: u64, len: u64) -> R {
        let len = page_up(len).filter(|&l| l != 0).ok_or(EINVAL)?;
        if addr % PAGE != 0 || addr < BASE || addr.checked_add(len).is_none_or(|end| end > END) {
            return Err(EINVAL);
        }
        for start in self.shared_in(addr, addr + len)? {
            self.unmap_shared(start);
        }
        for start in self.segs_in(addr, addr + len)? {
            self.detach(start)?;
        }
        self.forget_library(addr, addr + len);
        self.file_copies.retain(|&(s, e)| !(s >= addr && e <= addr + len));
        let Some(obj) = self.anon else { return Ok(0) };
        for (s, e, prot) in self.pieces(addr, addr + len) {
            let pages = (e - s) / PAGE;
            if prot != 0 {
                mem::unmap_from(0, s, pages).map_err(|_| EINVAL)?;
            }
            // The pages go back to the pool, and the range reads zero when mapped again.
            let _ = mem::anon_decommit(obj, (s - BASE) / PAGE, pages);
            self.regions.remove(&s);
        }
        self.cursor = self.cursor.min(addr);
        Ok(0)
    }

    pub fn protect(&mut self, addr: u64, len: u64, prot: u32) -> R {
        let len = page_up(len).ok_or(EINVAL)?;
        if addr % PAGE != 0 || prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
            return Err(EINVAL);
        }
        if len == 0 {
            return Ok(0);
        }
        // Outside the arena are the images procd loaded (the program, the shared C
        // library): the dynamic linker makes their relocated data read-only. Access can
        // be taken away there, never added.
        if addr < BASE && addr + len <= BASE {
            if prot & (PROT_WRITE | PROT_EXEC) != 0 {
                return Err(EACCES);
            }
            let keep = if prot == 0 { Rights::empty() } else { Rights::READ };
            return mem::protect(0, addr, len / PAGE, keep, false).map(|_| 0).map_err(|_| ENOMEM);
        }
        if addr < BASE || addr + len > END || !self.covered(addr, addr + len) {
            return Err(ENOMEM);
        }
        // A library's code is procd's mapping: as it is, or not at all.
        if self.libs.iter().any(|(s, e, ..)| *s < addr + len && addr < *e) {
            return if prot == PROT_READ | PROT_EXEC { Ok(0) } else { Err(EACCES) };
        }
        // Shared memory: whole, never executable.
        let segs = self.segs_in(addr, addr + len).map_err(|_| EACCES)?;
        if !segs.is_empty() {
            if prot & PROT_EXEC != 0 || segs.len() != 1 || segs[0] != addr || self.segs[&addr].end != addr + len {
                return Err(EACCES);
            }
            let (pages, old) = (len / PAGE, self.regions[&addr].1);
            if old != 0 {
                mem::unmap_from(0, addr, pages).map_err(|_| ENOMEM)?;
            }
            if prot != 0 {
                mem::map_into(0, self.segs[&addr].object, addr, rights(prot), self.segs[&addr].skip, pages).map_err(|_| ENOMEM)?;
            }
            self.regions.insert(addr, (addr + len, prot));
            return Ok(0);
        }
        // A shared mapping: whole, never executable, writable only if its file is.
        for start in self.shared_in(addr, addr + len).map_err(|_| EACCES)? {
            let m = &self.shared[&start];
            if prot & PROT_EXEC != 0 || (prot & PROT_WRITE != 0 && !m.writable) {
                return Err(EACCES);
            }
            let (pages, old) = ((m.end - start) / PAGE, self.regions[&start].1);
            if old == prot {
                continue;
            }
            if old != 0 {
                // (Its dirty bits go with the mapping: what was written so far is saved.)
                m.write_back(start, start, m.end)?;
                mem::unmap_from(0, start, pages).map_err(|_| ENOMEM)?;
            }
            if prot != 0 {
                mem::map_into(0, m.frame, start, rights(prot), 0, pages).map_err(|_| ENOMEM)?;
            }
            self.regions.insert(start, (m.end, prot));
        }
        let obj = self.object()?;
        for (s, e, old) in self.pieces(addr, addr + len) {
            if old == prot || self.shared.contains_key(&s) {
                continue;
            }
            let pages = (e - s) / PAGE;
            // The kernel changes an anonymous mapping's rights by mapping it again; the
            // object keeps the pages, so their contents stay.
            if old != 0 {
                mem::unmap_from(0, s, pages).map_err(|_| ENOMEM)?;
            }
            if prot != 0
                && let Err(err) = mem::map_into(0, obj, s, rights(prot), (s - BASE) / PAGE, pages)
            {
                // Refused (executable without `jit`): the range is as it was.
                if old != 0 {
                    let _ = mem::map_into(0, obj, s, rights(old), (s - BASE) / PAGE, pages);
                }
                return Err(map_error(err));
            }
            self.regions.insert(s, (e, prot));
        }
        Ok(0)
    }

    pub fn advise(&mut self, addr: u64, len: u64, advice: u32) -> R {
        /// Hints that change nothing a program can see: normal, random, sequential,
        /// willneed, (no)hugepage.
        const HINTS: [u32; 6] = [0, 1, 2, 3, 14, 15];
        const MADV_DONTNEED: u32 = 4;
        const MADV_FREE: u32 = 8;
        const MADV_POPULATE_READ: u32 = 22;
        const MADV_POPULATE_WRITE: u32 = 23;
        let populate = advice == MADV_POPULATE_READ || advice == MADV_POPULATE_WRITE;
        let len = page_up(len).ok_or(EINVAL)?;
        if addr % PAGE != 0 || !(HINTS.contains(&advice) || advice == MADV_DONTNEED || advice == MADV_FREE || populate) {
            return Err(EINVAL);
        }
        if len == 0 {
            return Ok(0);
        }
        if addr < BASE || addr + len > END || !self.covered(addr, addr + len) {
            return Err(ENOMEM);
        }
        if HINTS.contains(&advice) {
            return Ok(0);
        }
        // The pages are made present now: memory the budget cannot pay for is ENOMEM
        // here, not a fault at the first touch (pages made present before the one that
        // could not be stay).
        if populate {
            return mem::touch(0, addr, len, advice == MADV_POPULATE_WRITE).map(|_| 0).map_err(|_| ENOMEM);
        }
        // A shared mapping's pages are its file's: there is nothing to give back.
        if self.shared.range(..addr + len).any(|(_, m)| m.end > addr) {
            return Ok(0);
        }
        // The pages are given back and read zero at the next touch, mapped as they are.
        let obj = self.object()?;
        mem::anon_dontneed(obj, (addr - BASE) / PAGE, len / PAGE).map(|_| 0).map_err(|_| ENOMEM)
    }
}
