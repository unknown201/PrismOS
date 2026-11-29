//! Anonymous memory objects (`AnonMem`, steps 1 and 2 of
//! docs/proposals/2026-11-16-forked-memory.md): page-granular memory filled lazily with
//! zeroed 4 KiB frames, and cloned copy-on-write. A `MemMap` of an object creates a
//! mapping record without page-table entries; the first touch of a page faults into the
//! kernel, which fills it (`AddressSpace::fill`) without leaving the faulting CPU.
//!
//! Each frame an object holds has a share count (`counts`): 1 when one object holds it,
//! more after `clone_object` (a fork's snapshot). A page is mapped writable only while
//! its count is 1; a write to a shared one copies it (`AnonMem::cow`), and the other
//! mappings of the object that still show the old frame are cleared (normally linuxd's
//! mirror). A frame is charged to the pool when allocated and refunded when its last
//! holder lets it go; a clone draws on its source's pool.
//!
//! Every mapping record of an object registers the pages it covers and the process
//! whose tables hold it (`AnonRef`), until it is dropped: after its unmap's TLB
//! shootdown. `decommit` frees only pages no record covers, so a page is never freed
//! while some CPU may still reach it.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use prism_abi::{Error, Rights};
use spin::Once;
use x86_64::PhysAddr;

use super::frame;
use super::paging::phys_to_virt;
use super::radix::{MAX_PAGES, PageTree};
use super::share::{ShareCounts, ShareError};
use crate::obj::{FrameObj, MemoryPool, Process};

/// A tree entry: the frame number with this bit set (0 is the empty entry).
const PRESENT: u32 = 1 << 31;
/// An entry whose frame belongs to a frame object (a program image, `AnonAttach`): the
/// image holds it too, so it is never freed or refunded from here.
const IMAGE: u32 = 1 << 30;

static COUNTS: Once<ShareCounts> = Once::new();

/// Pages filled by kernel faults (zero-fill), pages copied by copy-on-write faults, and
/// pages held by all objects now (each frame once).
pub static FILLS: AtomicU64 = AtomicU64::new(0);
pub static COPIES: AtomicU64 = AtomicU64::new(0);
pub static LIVE_PAGES: AtomicU64 = AtomicU64::new(0);

/// Pages `AnonCopy` copies at most per call (the copy runs with interrupts off): a caller
/// calls again until fewer come back.
pub const COPY_MAX: u64 = 4096;

/// After the heap is up: one count per frame of RAM.
pub fn init() {
    COUNTS.call_once(|| ShareCounts::new(frame::frame_limit()));
}

pub fn counts() -> &'static ShareCounts {
    COUNTS.get().expect("anon::init ran")
}

fn entry_phys(e: u32) -> PhysAddr {
    PhysAddr::new(((e & !(PRESENT | IMAGE)) as u64) << 12)
}

fn count_of(phys: PhysAddr) -> u16 {
    counts().get((phys.as_u64() >> 12) as usize)
}

/// A mapping record's registration: the pages it covers, where, and in whose tables.
struct Reg {
    id: u64,
    first: u64,
    count: u64,
    vaddr: u64,
    owner: Weak<Process>,
    /// The rights the record maps the pages with (the W^X rule across mappings, `alias`).
    rights: Rights,
}

struct Inner {
    tree: PageTree,
    /// Table frames of `tree` charged to the object's pool (D4): charged before a set
    /// adds tables, given back when they go.
    tables_charged: u64,
    regs: Vec<Reg>,
    next_reg: u64,
    /// Frame objects whose pages were attached (`attach`): held as long as this object,
    /// so their frames (and the share counts they hold) outlive every entry naming them.
    images: Vec<Arc<FrameObj>>,
}

pub struct AnonMem {
    pub id: u64,
    /// Pages the object spans (indexes 0..pages).
    pub pages: u64,
    pool: Arc<MemoryPool>,
    inner: crate::cpu::Lock<Inner>,
    /// Clones in progress: between a clone's write-protect and its TLB shootdowns a
    /// write fault on this object waits (runs again) instead of copying.
    cloning: AtomicU32,
}

/// A mapping record's hold on a range of an object: registered while it lives.
pub struct AnonRef {
    pub obj: Arc<AnonMem>,
    pub rights: Rights,
    pub(crate) reg: u64,
}

impl AnonRef {
    /// Register `count` pages of `obj` from `first`, mapped at `vaddr` in `owner`'s
    /// tables, for a new record.
    pub fn new(obj: &Arc<AnonMem>, owner: &Weak<Process>, vaddr: u64, first: u64, count: u64, rights: Rights) -> AnonRef {
        let mut inner = obj.inner.lock();
        let id = inner.next_reg;
        inner.next_reg += 1;
        inner.regs.push(Reg { id, first, count, vaddr, owner: owner.clone(), rights });
        drop(inner);
        AnonRef { obj: obj.clone(), rights, reg: id }
    }
}

impl Drop for AnonRef {
    fn drop(&mut self) {
        let mut inner = self.obj.inner.lock();
        if let Some(i) = inner.regs.iter().position(|r| r.id == self.reg) {
            inner.regs.swap_remove(i);
        }
    }
}

/// What a write fault on a present, read-only page of an object did, and what is left
/// to do once the faulting space's lock is let go.
pub enum Cow {
    /// The entry was stale or the page is this object's alone: fixed in place.
    Fixed,
    /// A copy was made: `old` must leave the other mappings that still show it, then
    /// (when `free`) be freed.
    Copied { old: PhysAddr, free: bool, others: Vec<(Weak<Process>, u64)> },
}

impl AnonMem {
    /// W^X across mappings (docs/proposals/2026-11-29-native-node.md): would mapping
    /// `count` pages from `first` with `rights` into `owner`'s space give that process the
    /// same pages writable through one mapping and executable through another? Also true
    /// for an executable mapping of an object that holds pages of frame objects (`attach`):
    /// those pages are the frames' own until written here, so a writable mapping of the
    /// frame would change what this one runs. (A clone is not the same pages in this
    /// sense: either side's write gets its own copy.)
    pub fn alias(&self, owner: &Weak<Process>, first: u64, count: u64, rights: Rights) -> bool {
        let (write, exec) = (rights.contains(Rights::WRITE), rights.contains(Rights::EXEC));
        if !write && !exec {
            return false;
        }
        let inner = self.inner.lock();
        if exec && !inner.images.is_empty() {
            return true;
        }
        inner.regs.iter().any(|r| {
            r.first < first + count && first < r.first + r.count && Weak::ptr_eq(&r.owner, owner) && ((exec && r.rights.contains(Rights::WRITE)) || (write && r.rights.contains(Rights::EXEC)))
        })
    }

    /// Does a native process (one the W^X rule is for) map pages of this object
    /// executable? Such an object takes no frames' pages (`attach`).
    fn runs_native(inner: &Inner) -> bool {
        inner.regs.iter().any(|r| r.rights.contains(Rights::EXEC) && r.owner.upgrade().is_some_and(|p| !p.flags.contains(prism_abi::ProcFlags::FOREIGN_ABI)))
    }

    /// Charge the table frames a set of `index` would add (false: the pool is spent).
    fn charge_tables(&self, inner: &mut Inner, index: u64) -> bool {
        let n = inner.tree.frames_to_set(index);
        if n == 0 {
            return true;
        }
        if !self.pool.charge(n as usize) {
            return false;
        }
        inner.tables_charged += n;
        true
    }

    /// Give back the table frames the tree no longer has.
    fn settle_tables(&self, inner: &mut Inner) {
        let now = inner.tree.table_frames();
        if now < inner.tables_charged {
            self.pool.refund((inner.tables_charged - now) as usize);
            inner.tables_charged = now;
        }
    }

    pub fn new(pool: Arc<MemoryPool>, pages: u64) -> Option<Arc<Self>> {
        if pages == 0 || pages > MAX_PAGES {
            return None;
        }
        Some(Arc::new(AnonMem {
            id: crate::obj::peek_next_id(),
            pages,
            pool,
            inner: crate::cpu::Lock::new(Inner { tree: PageTree::new(), tables_charged: 0, regs: Vec::new(), next_reg: 1, images: Vec::new() }),
            cloning: AtomicU32::new(0),
        }))
    }

    /// Page `index`'s frame and share count (diagnostics).
    pub fn describe(&self, index: u64) -> alloc::string::String {
        let e = self.inner.lock().tree.get(index);
        if e == 0 {
            return alloc::string::String::from("page absent");
        }
        let phys = entry_phys(e);
        alloc::format!("page {:#x} count {}", phys.as_u64(), count_of(phys))
    }

    pub fn cloning(&self) -> bool {
        self.cloning.load(Ordering::Acquire) != 0
    }

    /// (pages present, of them shared with another object, pages counted once over all
    /// holders in 1/1024 page: a shared page adds 1024 / its count). Pages of attached
    /// images are left out (their frames are the images', counted with them).
    pub fn stats(&self) -> (u64, u64, u64) {
        let inner = self.inner.lock();
        let (mut present, mut shared, mut prop) = (0u64, 0u64, 0u64);
        inner.tree.for_each(|_, e| {
            if e & IMAGE != 0 {
                return;
            }
            present += 1;
            let c = count_of(entry_phys(e)).max(1) as u64;
            if c > 1 {
                shared += 1;
            }
            prop += 1024 / c;
        });
        (present, shared, prop)
    }

    /// Place `count` pages of `frame` from its page `fpage` at [first, first + count)
    /// (`AnonAttach`: a program image mapped private): shared with the image, so they are
    /// mapped read-only and a write copies the 4 KiB written. The range must hold no page.
    /// The object holds the frame object from now on; the frame's own hold is a share
    /// count on each of its pages (`FrameObj::count_pages`), so an attached page is never
    /// freed from here. Returns the pages attached.
    pub fn attach(&self, first: u64, frame: &Arc<FrameObj>, fpage: u64, count: u64) -> Result<u64, Error> {
        let end = first.checked_add(count).filter(|&e| e <= self.pages && count > 0).ok_or(Error::InvalidArgument)?;
        if frame.device || fpage.checked_add(count).is_none_or(|e| e > frame.count as u64) {
            return Err(Error::InvalidArgument);
        }
        let base = frame.phys.as_u64() >> 12;
        if base + frame.count as u64 > IMAGE as u64 {
            return Err(Error::InvalidArgument);
        }
        frame.count_pages();
        let mut inner = self.inner.lock();
        let mut busy = false;
        inner.tree.for_each_in(first, end, |_, _| busy = true);
        if busy {
            return Err(Error::AlreadyMapped);
        }
        // The other half of `alias`: no frames' pages into what a native process runs.
        if Self::runs_native(&inner) {
            return Err(Error::NoRights);
        }
        for i in 0..count {
            let pfn = base + fpage + i;
            if !self.charge_tables(&mut inner, first + i) {
                return Err(Error::OutOfMemory);
            }
            match counts().inc(pfn as usize) {
                Ok(_) => {
                    inner.tree.set(first + i, pfn as u32 | PRESENT | IMAGE);
                }
                // A count that is full: this object gets a copy of its own instead.
                Err(_) => {
                    let (_, e) = self.new_frame(Some(PhysAddr::new(pfn << 12))).ok_or(Error::OutOfMemory)?;
                    inner.tree.set(first + i, e);
                }
            }
        }
        if !inner.images.iter().any(|f| Arc::ptr_eq(f, frame)) {
            inner.images.push(frame.clone());
        }
        Ok(count)
    }

    /// A zeroed frame (or a copy of `from`) charged to the pool, its count 1. None: no
    /// memory.
    fn new_frame(&self, from: Option<PhysAddr>) -> Option<(PhysAddr, u32)> {
        if !self.pool.charge(1) {
            return None;
        }
        let Some(phys) = frame::alloc_frame() else {
            self.pool.refund(1);
            return None;
        };
        let pfn = phys.as_u64() >> 12;
        if pfn >= IMAGE as u64 {
            // Beyond what an entry holds (8 TiB): never on any machine this runs on.
            frame::free_frames(phys, 1);
            self.pool.refund(1);
            return None;
        }
        let dst = phys_to_virt(phys).as_mut_ptr::<u8>();
        // SAFETY: a frame just allocated, reached through the physical window; `from` is
        // a page an object holds under its lock.
        unsafe {
            match from {
                // User-visible memory never leaks earlier contents.
                None => core::ptr::write_bytes(dst, 0, 4096),
                Some(src) => core::ptr::copy_nonoverlapping(phys_to_virt(src).as_ptr::<u8>(), dst, 4096),
            }
        }
        if counts().inc(pfn as usize).is_err() {
            crate::kprintln!("anon: frame {:#x} already counted when fresh", phys.as_u64());
        }
        LIVE_PAGES.fetch_add(1, Ordering::Relaxed);
        Some((phys, pfn as u32 | PRESENT))
    }

    /// One holder fewer for `phys`. True: it was the last (the caller frees the frame
    /// with `free_frame` once no CPU can reach it).
    fn drop_count(phys: PhysAddr) -> bool {
        match counts().dec((phys.as_u64() >> 12) as usize) {
            Ok(0) => true,
            Ok(_) => false,
            Err(err) => {
                crate::kprintln!("anon: frame {:#x}: share count {err:?}", phys.as_u64());
                false
            }
        }
    }

    /// Free a frame whose last holder let it go (`drop_count` said so), back to the pool.
    pub fn free_frame(&self, phys: PhysAddr) {
        frame::free_frames(phys, 1);
        LIVE_PAGES.fetch_sub(1, Ordering::Relaxed);
        self.pool.refund(1);
    }

    /// The frame holding page `index`, filled with a zeroed frame when it has none, and
    /// whether this object holds it alone (only then may it be mapped writable). Two
    /// CPUs asking for the same page get the same frame (the object's lock). None: out
    /// of range, or no memory (pool or frames).
    pub fn page(&self, index: u64) -> Option<(PhysAddr, bool)> {
        if index >= self.pages {
            return None;
        }
        let mut inner = self.inner.lock();
        let e = inner.tree.get(index);
        if e != 0 {
            let phys = entry_phys(e);
            return Some((phys, count_of(phys) == 1));
        }
        if !self.charge_tables(&mut inner, index) {
            return None;
        }
        let (phys, e) = self.new_frame(None)?;
        inner.tree.set(index, e);
        FILLS.fetch_add(1, Ordering::Relaxed);
        Some((phys, true))
    }

    /// A write to page `index`, which the faulting record (`reg`) maps read-only from
    /// `mapped`. Under the object's lock: when the tree holds another frame now (the
    /// entry is stale), or holds `mapped` alone, the caller maps the tree's frame
    /// writable (`Fixed`, with it). Otherwise the page is copied into a frame of its own
    /// (`Copied`): the caller maps the copy, then clears `old` from the `others`. Two
    /// CPUs faulting the same page make one copy: the second finds the copy in the tree.
    /// Err: no memory.
    pub fn cow(&self, index: u64, mapped: PhysAddr, reg: u64) -> Result<(PhysAddr, Cow), Error> {
        let mut inner = self.inner.lock();
        let e = inner.tree.get(index);
        if e == 0 {
            return Err(Error::NotMapped);
        }
        let cur = entry_phys(e);
        if cur != mapped || count_of(cur) == 1 {
            return Ok((cur, Cow::Fixed));
        }
        let (new, ne) = self.new_frame(Some(cur)).ok_or(Error::OutOfMemory)?;
        inner.tree.set(index, ne);
        COPIES.fetch_add(1, Ordering::Relaxed);
        let free = Self::drop_count(cur);
        let others = inner.regs.iter()
            .filter(|r| r.id != reg && r.first <= index && index < r.first + r.count)
            .map(|r| (r.owner.clone(), r.vaddr + (index - r.first) * 4096))
            .collect();
        Ok((new, Cow::Copied { old: cur, free, others }))
    }

    /// Free the pages of [first, first + count) (`MADV_DONTNEED`, `munmap`): they read
    /// zero when touched again. A shared page loses this object's hold only. Busy while
    /// any mapping record covers one of them (an unmapped record counts until its
    /// shootdown has run). Returns the pages this object let go.
    pub fn decommit(&self, first: u64, count: u64) -> Result<u64, Error> {
        let end = first.checked_add(count).filter(|&e| e <= self.pages && count > 0).ok_or(Error::InvalidArgument)?;
        let mut inner = self.inner.lock();
        if inner.regs.iter().any(|r| r.first < end && first < r.first + r.count) {
            return Err(Error::Busy);
        }
        let mut gone = 0u64;
        // Only present pages cost anything (a reservation of gigabytes is sparse).
        inner.tree.take_in(first, end, |_, e| {
            let phys = entry_phys(e);
            if Self::drop_count(phys) {
                frame::free_frames(phys, 1);
                LIVE_PAGES.fetch_sub(1, Ordering::Relaxed);
                self.pool.refund(1);
            }
            gone += 1;
            if gone % 1024 == 0 {
                crate::cpu::flush_check();
            }
        });
        self.settle_tables(&mut inner);
        Ok(gone)
    }

    /// Copy the present pages of [first, first + count) of `src` into this object,
    /// charged to this object's pool. Pages this object holds already are left alone.
    /// Stops after `COPY_MAX` copies; returns the pages copied (fewer than `COPY_MAX`:
    /// the range is done).
    pub fn copy_from(self: &Arc<Self>, src: &Arc<AnonMem>, first: u64, count: u64) -> Result<u64, Error> {
        if Arc::ptr_eq(self, src) {
            return Err(Error::InvalidArgument);
        }
        let end = first.checked_add(count).filter(|&e| e <= self.pages.min(src.pages)).ok_or(Error::InvalidArgument)?;
        // Two objects' locks, always in the same order.
        let (a, b) = if self.id < src.id { (self, src) } else { (src, self) };
        let mut ga = a.inner.lock();
        let mut gb = b.inner.lock();
        let (from, to) = if Arc::ptr_eq(a, src) { (&mut *ga, &mut *gb) } else { (&mut *gb, &mut *ga) };
        let mut todo = Vec::new();
        from.tree.for_each_in(first, end, |index, e| {
            if (todo.len() as u64) < COPY_MAX && to.tree.get(index) == 0 {
                todo.push((index, e));
            }
        });
        let mut copied = 0u64;
        for (index, e) in todo {
            if !self.charge_tables(to, index) {
                return Err(Error::OutOfMemory);
            }
            let Some((_, ne)) = self.new_frame(Some(entry_phys(e))) else { return Err(Error::OutOfMemory) };
            to.tree.set(index, ne);
            copied += 1;
        }
        Ok(copied)
    }
}

impl Drop for AnonMem {
    fn drop(&mut self) {
        // No mapping record holds the object any more, and every record that did was
        // dropped after its unmap's shootdown: no CPU reaches these pages through it.
        let mut freed = 0usize;
        {
            let mut inner = self.inner.lock();
            freed += inner.tables_charged as usize;
            inner.tables_charged = 0;
        }
        self.inner.lock().tree.drain(|_, e| {
            let phys = entry_phys(e);
            if Self::drop_count(phys) {
                frame::free_frames(phys, 1);
                LIVE_PAGES.fetch_sub(1, Ordering::Relaxed);
                freed += 1;
            }
        });
        self.pool.refund(freed);
    }
}

/// Decrements `cloning` when a clone ends, whichever way.
struct Cloning<'a>(&'a AnonMem);

impl Drop for Cloning<'_> {
    fn drop(&mut self) {
        self.0.cloning.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A fork's snapshot of `src` (`AnonClone`): a new object holding the same frames, each
/// count raised by one (a frame whose count is full is copied instead). Every present
/// entry of `src`'s mappings loses write access first, so a write after the snapshot
/// faults and copies; a write before it lands in the frame both now hold. The spaces
/// mapping `src` are locked (in address order), then `src`: no fault can install a
/// writable entry meanwhile. Their TLBs are shot down once the locks are let go, and
/// write faults on `src` wait until that is done (`cloning`). Returns the clone and the
/// pages it shares.
pub fn clone_object(src: &Arc<AnonMem>) -> Result<(Arc<AnonMem>, u64), Error> {
    src.cloning.fetch_add(1, Ordering::AcqRel);
    let _cloning = Cloning(src);
    let dst = AnonMem::new(src.pool.clone(), src.pages).ok_or(Error::InvalidArgument)?;
    loop {
        let mut owners: Vec<Arc<Process>> = src.inner.lock().regs.iter().filter_map(|r| r.owner.upgrade()).collect();
        owners.sort_by_key(|p| Arc::as_ptr(p) as usize);
        owners.dedup_by(|a, b| Arc::ptr_eq(a, b));
        let mut spaces: Vec<_> = owners.iter().map(|p| p.space.lock()).collect();
        let inner = src.inner.lock();
        // A mapping made by a space not locked here since the list was taken: again.
        // (Pointers are compared: upgrading here could drop a last reference, and a
        // process's teardown under these locks would wait for them.)
        let at = |r: &Reg| owners.iter().position(|p| Arc::as_ptr(p) == r.owner.as_ptr());
        if inner.regs.iter().any(|r| r.owner.strong_count() > 0 && at(r).is_none()) {
            drop(inner);
            drop(spaces);
            drop(owners);
            continue;
        }
        for r in &inner.regs {
            if let Some(i) = at(r) {
                spaces[i].clear_range(r.vaddr, r.vaddr + r.count * 4096);
            }
        }
        let mut shared = 0u64;
        let mut failed = false;
        {
            let mut di = dst.inner.lock();
            di.images = inner.images.clone();
            let mut n = 0u64;
            inner.tree.for_each(|index, e| {
                // The copy's tables are the copy's budget's (D4).
                if failed || !dst.charge_tables(&mut di, index) {
                    failed = true;
                    return;
                }
                let phys = entry_phys(e);
                match counts().inc((phys.as_u64() >> 12) as usize) {
                    Ok(_) => {
                        di.tree.set(index, e);
                        shared += 1;
                    }
                    Err(ShareError::Saturated) => match dst.new_frame(Some(phys)) {
                        Some((_, ne)) => {
                            di.tree.set(index, ne);
                        }
                        None => failed = true,
                    },
                    Err(err) => crate::kprintln!("anon: clone: frame {:#x}: {err:?}", phys.as_u64()),
                }
                n += 1;
                if n % 1024 == 0 {
                    crate::cpu::flush_check();
                }
            });
        }
        let l4s: Vec<u64> = spaces.iter().map(|s| s.l4().as_u64()).collect();
        drop(inner);
        drop(spaces);
        for l4 in l4s {
            crate::cpu::shootdown(l4);
        }
        drop(owners);
        if failed {
            // `dst` drops: the counts it raised go down again.
            return Err(Error::OutOfMemory);
        }
        return Ok((dst, shared));
    }
}

/// `MADV_DONTNEED` on mapped memory (`AnonDecommit` with flag 1): the pages of
/// [first, first + count) leave `obj`, mapped or not. The spaces mapping the range are
/// locked (in address order), then the object; every present entry of the range is
/// cleared and the pages taken from the tree; the spaces are shot down once the locks
/// are let go, and only then are the frames given up (a shared one loses this object's
/// hold only). A page touched again reads zero. Returns the pages taken.
pub fn decommit_mapped(obj: &Arc<AnonMem>, first: u64, count: u64) -> Result<u64, Error> {
    let end = first.checked_add(count).filter(|&e| e <= obj.pages && count > 0).ok_or(Error::InvalidArgument)?;
    let overlaps = |r: &Reg| r.first < end && first < r.first + r.count;
    loop {
        let mut owners: Vec<Arc<Process>> = obj.inner.lock().regs.iter().filter(|r| overlaps(r)).filter_map(|r| r.owner.upgrade()).collect();
        owners.sort_by_key(|p| Arc::as_ptr(p) as usize);
        owners.dedup_by(|a, b| Arc::ptr_eq(a, b));
        let mut spaces: Vec<_> = owners.iter().map(|p| p.space.lock()).collect();
        let mut inner = obj.inner.lock();
        // (Pointers compared, as in `clone_object`: no upgrade under these locks.)
        let at = |r: &Reg| owners.iter().position(|p| Arc::as_ptr(p) == r.owner.as_ptr());
        if inner.regs.iter().any(|r| overlaps(r) && r.owner.strong_count() > 0 && at(r).is_none()) {
            drop(inner);
            drop(spaces);
            drop(owners);
            continue;
        }
        for r in inner.regs.iter().filter(|r| overlaps(r)) {
            if let Some(i) = at(r) {
                let (lo, hi) = (first.max(r.first), end.min(r.first + r.count));
                spaces[i].clear_range(r.vaddr + (lo - r.first) * 4096, r.vaddr + (hi - r.first) * 4096);
            }
        }
        let mut gone = Vec::new();
        inner.tree.take_in(first, end, |_, e| gone.push(entry_phys(e)));
        {
            let inner: &mut Inner = &mut inner;
            let now = inner.tree.table_frames();
            if now < inner.tables_charged {
                obj.pool.refund((inner.tables_charged - now) as usize);
                inner.tables_charged = now;
            }
        }
        let l4s: Vec<u64> = spaces.iter().map(|s| s.l4().as_u64()).collect();
        drop(inner);
        drop(spaces);
        for l4 in l4s {
            crate::cpu::shootdown(l4);
        }
        drop(owners);
        let taken = gone.len() as u64;
        for (n, phys) in gone.into_iter().enumerate() {
            if AnonMem::drop_count(phys) {
                obj.free_frame(phys);
            }
            if n % 1024 == 1023 {
                crate::cpu::flush_check();
            }
        }
        return Ok(taken);
    }
}
