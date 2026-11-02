//! A Linux process's memory, seen from the personality.
//!
//! Every frame mapped into the foreign process is also mapped into `linuxd` at a fixed
//! offset (the task's *mirror*), so a user pointer `p` is readable here at `mirror + p`.
//! Each task gets a 4 TiB window; the foreign process may only use addresses below 4 TiB.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use prism_abi::{CapSlot, PAGE_SIZE, Rights};
use prism_rt::{cap, mem};

use crate::linux::*;

pub const SLOT_SIZE: u64 = 0x0400_0000_0000;
/// Each task's memory is mirrored into linuxd at `MIRROR_BASE + slot * SLOT_SIZE`: above
/// linuxd's own mappings (`mem::reserve_va` from 16 TiB, the heap at 32 TiB) and below the
/// program-info and IPC pages near 128 TiB. (The mirrors used to start at 16 TiB, where
/// frames linuxd maps for itself could land on slot 0's pages.)
pub const MIRROR_BASE: u64 = 0x2100_0000_0000;
pub const MAX_TASKS: usize = 23;
const _: () = assert!(MIRROR_BASE + MAX_TASKS as u64 * SLOT_SIZE <= prism_abi::INIT_STACK_TOP - (1 << 30));
/// Foreign addresses must stay below this.
pub const USER_LIMIT: u64 = SLOT_SIZE;
pub const STACK_TOP: u64 = 0x03FF_F000_0000;
pub const STACK_SIZE: u64 = 2 << 20;
/// Anonymous mappings grow down from here.
pub const MMAP_TOP: u64 = 0x03FF_0000_0000;

struct FrameRef(CapSlot);

impl Drop for FrameRef {
    fn drop(&mut self) {
        let _ = cap::delete(self.0);
    }
}

pub struct Vma {
    pub start: u64,
    pub end: u64,
    pub prot: u32,
    frame: Arc<FrameRef>,
    /// Page offset into the frame object where this VMA begins.
    frame_off: u64,
}

pub struct Mm {
    mirror: u64,
    process: CapSlot,
    vmas: Vec<Vma>,
    pub brk_start: u64,
    pub brk: u64,
    mmap_cursor: u64,
}

fn rights_for(prot: u32) -> Rights {
    let mut r = Rights::READ; // PROT_NONE pages stay readable; good enough for guards
    if prot & PROT_WRITE != 0 {
        r |= Rights::WRITE;
    }
    if prot & PROT_EXEC != 0 {
        r |= Rights::EXEC;
    }
    r
}

pub fn page_up(v: u64) -> u64 {
    v.next_multiple_of(PAGE_SIZE)
}

pub fn page_down(v: u64) -> u64 {
    v & !(PAGE_SIZE - 1)
}

impl Mm {
    pub fn new(slot: usize, process: CapSlot) -> Mm {
        Mm {
            mirror: MIRROR_BASE + slot as u64 * SLOT_SIZE,
            process,
            vmas: Vec::new(),
            brk_start: 0,
            brk: 0,
            mmap_cursor: MMAP_TOP,
        }
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.vmas.iter().any(|v| v.start < end && start < v.end)
    }

    /// Find a free range of `len` bytes, honouring `hint` when it is free.
    fn find_free(&mut self, hint: u64, len: u64) -> Option<u64> {
        if hint != 0 && hint.is_multiple_of(PAGE_SIZE) && hint + len <= USER_LIMIT && !self.overlaps(hint, hint + len) {
            return Some(hint);
        }
        let mut cand = self.mmap_cursor.checked_sub(len)?;
        loop {
            match self.vmas.iter().filter(|v| v.start < cand + len && cand < v.end).map(|v| v.start).min() {
                None => {
                    self.mmap_cursor = cand;
                    return Some(cand);
                }
                Some(s) => cand = s.checked_sub(len)?,
            }
        }
    }

    /// Map fresh zeroed memory at `addr` (or a free place when `addr` is None).
    pub fn map_anon(&mut self, addr: Option<u64>, len: u64, prot: u32) -> Result<u64, i64> {
        let len = page_up(len);
        if len == 0 {
            return Err(EINVAL);
        }
        let start = match addr {
            Some(a) => {
                if !a.is_multiple_of(PAGE_SIZE) || a + len > USER_LIMIT {
                    return Err(EINVAL);
                }
                self.unmap(a, len);
                a
            }
            None => self.find_free(0, len).ok_or(ENOMEM)?,
        };
        let pages = len / PAGE_SIZE;
        let frame = mem::alloc_frames(pages).map_err(|_| ENOMEM)?;
        let fr = Arc::new(FrameRef(frame));
        mem::map_into(0, frame, self.mirror + start, Rights::RW, 0, pages).map_err(|_| ENOMEM)?;
        // SAFETY: pages writable pages were just mapped at mirror + start.
        unsafe { core::ptr::write_bytes((self.mirror + start) as *mut u8, 0, len as usize) };
        if let Err(e) = mem::map_into(self.process, frame, start, rights_for(prot), 0, pages) {
            let _ = mem::unmap_from(0, self.mirror + start, pages);
            prism_rt::dprintln!("linuxd: map into process failed: {e:?}");
            return Err(ENOMEM);
        }
        let i = self.vmas.iter().position(|v| v.start > start).unwrap_or(self.vmas.len());
        self.vmas.insert(i, Vma { start, end: start + len, prot, frame: fr, frame_off: 0 });
        Ok(start)
    }

    /// Split VMAs so that `addr` is a boundary.
    fn split_at(&mut self, addr: u64) {
        if let Some(i) = self.vmas.iter().position(|v| v.start < addr && addr < v.end) {
            let v = &mut self.vmas[i];
            let tail = Vma {
                start: addr,
                end: v.end,
                prot: v.prot,
                frame: v.frame.clone(),
                frame_off: v.frame_off + (addr - v.start) / PAGE_SIZE,
            };
            v.end = addr;
            self.vmas.insert(i + 1, tail);
        }
    }

    pub fn unmap(&mut self, addr: u64, len: u64) {
        let (start, end) = (page_down(addr), page_up(addr + len));
        self.split_at(start);
        self.split_at(end);
        let mut i = 0;
        while i < self.vmas.len() {
            let v = &self.vmas[i];
            if v.start >= start && v.end <= end {
                let pages = (v.end - v.start) / PAGE_SIZE;
                let _ = mem::unmap_from(self.process, v.start, pages);
                let _ = mem::unmap_from(0, self.mirror + v.start, pages);
                self.vmas.remove(i);
            } else {
                i += 1;
            }
        }
    }

    pub fn protect(&mut self, addr: u64, len: u64, prot: u32) -> Result<(), i64> {
        let (start, end) = (page_down(addr), page_up(addr + len));
        self.split_at(start);
        self.split_at(end);
        for v in self.vmas.iter_mut().filter(|v| v.start >= start && v.end <= end) {
            if v.prot == prot {
                continue;
            }
            let pages = (v.end - v.start) / PAGE_SIZE;
            let _ = mem::unmap_from(self.process, v.start, pages);
            mem::map_into(self.process, v.frame.0, v.start, rights_for(prot), v.frame_off, pages).map_err(|_| ENOMEM)?;
            v.prot = prot;
        }
        Ok(())
    }

    /// Is [addr, addr+len) entirely mapped?
    pub fn check(&self, addr: u64, len: u64) -> bool {
        if len == 0 {
            return addr < USER_LIMIT;
        }
        let Some(end) = addr.checked_add(len) else { return false };
        if end > USER_LIMIT {
            return false;
        }
        let mut at = addr;
        for v in &self.vmas {
            if v.end <= at {
                continue;
            }
            if v.start > at {
                return false;
            }
            at = v.end;
            if at >= end {
                return true;
            }
        }
        false
    }

    /// A user range as a slice in the mirror.
    pub fn slice(&self, addr: u64, len: u64) -> Result<&'static mut [u8], i64> {
        if !self.check(addr, len) {
            return Err(EFAULT);
        }
        // SAFETY: the whole range is mapped in the mirror (checked above); the foreign
        // process shares the memory, which is the point.
        Ok(unsafe { core::slice::from_raw_parts_mut((self.mirror + addr) as *mut u8, len as usize) })
    }

    pub fn read_u64(&self, addr: u64) -> Result<u64, i64> {
        let s = self.slice(addr, 8)?;
        Ok(u64::from_le_bytes(s[..8].try_into().unwrap()))
    }

    pub fn write_u64(&self, addr: u64, v: u64) -> Result<(), i64> {
        self.slice(addr, 8)?.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    pub fn write_u32(&self, addr: u64, v: u32) -> Result<(), i64> {
        self.slice(addr, 4)?.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    pub fn write_bytes(&self, addr: u64, b: &[u8]) -> Result<(), i64> {
        self.slice(addr, b.len() as u64)?.copy_from_slice(b);
        Ok(())
    }

    /// A NUL-terminated user string (at most 4096 bytes).
    pub fn cstr(&self, addr: u64) -> Result<String, i64> {
        let mut out = Vec::new();
        let mut at = addr;
        loop {
            let chunk = (PAGE_SIZE - (at % PAGE_SIZE)).min(4096 - out.len() as u64);
            if chunk == 0 {
                return Err(ENAMETOOLONG);
            }
            let s = self.slice(at, chunk)?;
            match s.iter().position(|&b| b == 0) {
                Some(i) => {
                    out.extend_from_slice(&s[..i]);
                    return String::from_utf8(out).map_err(|_| EINVAL);
                }
                None => {
                    out.extend_from_slice(s);
                    at += chunk;
                }
            }
        }
    }

    /// `brk(2)`: move the program break; returns the new break.
    pub fn set_brk(&mut self, new: u64) -> u64 {
        if new == 0 || new < self.brk_start {
            return self.brk;
        }
        let (old_end, new_end) = (page_up(self.brk), page_up(new));
        if new_end > old_end {
            if self.overlaps(old_end, new_end) || self.map_anon(Some(old_end), new_end - old_end, PROT_READ | PROT_WRITE).is_err() {
                return self.brk;
            }
        } else if new_end < old_end {
            self.unmap(new_end, old_end - new_end);
        }
        self.brk = new;
        new
    }

    /// A copy of this address space for a forked child in `slot`/`process`: every mapping
    /// gets fresh frames holding the same bytes, with the same protection.
    pub fn fork(&self, slot: usize, process: CapSlot) -> Result<Mm, i64> {
        let mut m = Mm::new(slot, process);
        m.brk_start = self.brk_start;
        m.brk = self.brk;
        m.mmap_cursor = self.mmap_cursor;
        for v in &self.vmas {
            let len = v.end - v.start;
            let pages = len / PAGE_SIZE;
            let frame = mem::alloc_frames(pages).map_err(|_| ENOMEM)?;
            let fr = Arc::new(FrameRef(frame));
            mem::map_into(0, frame, m.mirror + v.start, Rights::RW, 0, pages).map_err(|_| ENOMEM)?;
            // SAFETY: both ranges are mapped in our mirrors (the parent's for the life of
            // this call, the child's just now) and do not overlap.
            unsafe { core::ptr::copy_nonoverlapping((self.mirror + v.start) as *const u8, (m.mirror + v.start) as *mut u8, len as usize) };
            mem::map_into(process, frame, v.start, rights_for(v.prot), 0, pages).map_err(|_| ENOMEM)?;
            m.vmas.push(Vma { start: v.start, end: v.end, prot: v.prot, frame: fr, frame_off: 0 });
        }
        Ok(m)
    }

    /// Drop every mapping (`execve`).
    pub fn clear(&mut self) {
        for v in self.vmas.drain(..) {
            let pages = (v.end - v.start) / PAGE_SIZE;
            let _ = mem::unmap_from(self.process, v.start, pages);
            let _ = mem::unmap_from(0, self.mirror + v.start, pages);
        }
        self.brk_start = 0;
        self.brk = 0;
        self.mmap_cursor = MMAP_TOP;
    }

    /// Its mappings as (start, end, prot), for a move to another node.
    pub fn regions(&self) -> Vec<(u64, u64, u32)> {
        self.vmas.iter().map(|v| (v.start, v.end, v.prot)).collect()
    }

    /// (brk start, brk, mmap cursor).
    pub fn layout(&self) -> (u64, u64, u64) {
        (self.brk_start, self.brk, self.mmap_cursor)
    }

    pub fn set_layout(&mut self, (brk_start, brk, mmap_cursor): (u64, u64, u64)) {
        self.brk_start = brk_start;
        self.brk = brk;
        self.mmap_cursor = mmap_cursor;
    }

    pub fn mapped_pages(&self) -> u64 {
        self.vmas.iter().map(|v| (v.end - v.start) / PAGE_SIZE).sum()
    }
}

impl Drop for Mm {
    fn drop(&mut self) {
        // The foreign process is gone or going; release our mirror and the frames.
        for v in &self.vmas {
            let _ = mem::unmap_from(0, self.mirror + v.start, (v.end - v.start) / PAGE_SIZE);
        }
        self.vmas.clear();
    }
}

pub const ENAMETOOLONG: i64 = 36;
