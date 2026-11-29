//! `mmap`, `munmap`, `mprotect` and `madvise` for a native program: private anonymous
//! memory out of one kernel anonymous-memory object, mapped lazily (a page costs memory
//! when it is first touched and is zero then), in an arena of the program's own address
//! space.
//!
//! A private mapping of a file (`MAP_PRIVATE` with a descriptor) is anonymous memory
//! with the file's bytes read into it when it is made: the program's own copy, so writes
//! to it never reach the file, which is what the call promises. It costs the mapping's
//! size in memory and reading time at once, not page by page as it is touched; pages past
//! the end of the file read zero (Linux would fault there). A shared mapping of a file
//! (`MAP_SHARED`), whose writes must reach the file and other programs, is not done
//! (ENODEV).
//!
//! Executable memory follows the kernel's rule: never writable and executable at once
//! (EACCES here before the kernel is asked), and executable at all only for a program
//! whose manifest says `jit = true` (the kernel refuses the mapping otherwise: EACCES).
//! A runtime writes its code into read-write memory and then `mprotect`s it to
//! read-execute.

use alloc::collections::BTreeMap;

use prism_abi::{CapSlot, Rights, slots};
use prism_rt::{dprintln, mem};

use crate::{EACCES, EINVAL, ENODEV, ENOMEM, R};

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

pub struct Map {
    /// The object every mapping is a range of, indexed by (address - BASE) / PAGE.
    anon: Option<CapSlot>,
    /// start -> (end, prot): what the program has mapped. PROT_NONE ranges are reserved
    /// addresses with nothing mapped in the page tables.
    regions: BTreeMap<u64, (u64, u32)>,
    /// Where the search for free addresses starts.
    cursor: u64,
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

/// Writable and executable at once: never.
fn wx(prot: u32) -> bool {
    prot & (PROT_WRITE | PROT_EXEC) == PROT_WRITE | PROT_EXEC
}

fn map_error(e: prism_abi::Error) -> i64 {
    // NoRights: executable memory without `jit = true` in the manifest.
    if e == prism_abi::Error::NoRights { EACCES } else { ENOMEM }
}

impl Map {
    pub const fn new() -> Map {
        Map { anon: None, regions: BTreeMap::new(), cursor: BASE }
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
        if wx(prot) {
            return Err(EACCES);
        }
        // Nothing is EINVAL; more than there are addresses is ENOMEM, as for any size
        // that cannot be had.
        let len = page_up(len).filter(|&l| l != 0).ok_or(EINVAL)?;
        if len > PAGES * PAGE {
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
        let obj = self.object()?;
        if prot != 0 {
            mem::map_into(0, obj, start, rights(prot), (start - BASE) / PAGE, len / PAGE).map_err(|e| {
                if e != prism_abi::Error::NoRights {
                    dprintln!("prism-posix: map {start:#x}+{len:#x}: {e:?}");
                }
                map_error(e)
            })?;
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
        let handle = files.mappable(fd)?;
        if flags & MAP_SHARED != 0 {
            return Err(ENODEV);
        }
        if wx(prot) {
            return Err(EACCES);
        }
        // Writable while the file is read into it, then as asked.
        let at = self.map(addr, len, PROT_READ | PROT_WRITE, (flags & !MAP_POPULATE) | MAP_ANONYMOUS, -1)? as u64;
        // SAFETY: the mapping just made: `len` bytes, readable and writable, nobody else's yet.
        let memory = unsafe { core::slice::from_raw_parts_mut(at as *mut u8, len as usize) };
        let done = crate::fs::read_at(handle, offset as u64, memory).and_then(|_| if prot == PROT_READ | PROT_WRITE { Ok(0) } else { self.protect(at, len, prot) });
        match done {
            Ok(_) => Ok(at as i64),
            Err(e) => {
                let _ = self.unmap(at, len);
                Err(e)
            }
        }
    }

    pub fn unmap(&mut self, addr: u64, len: u64) -> R {
        let len = page_up(len).filter(|&l| l != 0).ok_or(EINVAL)?;
        if addr % PAGE != 0 || addr < BASE || addr.checked_add(len).is_none_or(|end| end > END) {
            return Err(EINVAL);
        }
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
        if wx(prot) {
            return Err(EACCES);
        }
        if addr < BASE || addr + len > END || !self.covered(addr, addr + len) {
            return Err(ENOMEM);
        }
        let obj = self.object()?;
        for (s, e, old) in self.pieces(addr, addr + len) {
            if old == prot {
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
        let len = page_up(len).ok_or(EINVAL)?;
        if addr % PAGE != 0 || !(HINTS.contains(&advice) || advice == MADV_DONTNEED || advice == MADV_FREE) {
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
        // The pages are given back and read zero at the next touch, mapped as they are.
        let obj = self.object()?;
        mem::anon_dontneed(obj, (addr - BASE) / PAGE, len / PAGE).map(|_| 0).map_err(|_| ENOMEM)
    }
}
