//! Anonymous memory objects (`AnonMem`, step 1 of docs/proposals/2026-11-16-forked-memory.md):
//! page-granular memory filled lazily with zeroed 4 KiB frames. A `MemMap` of an object
//! creates a mapping record without page-table entries; the first touch of a page faults
//! into the kernel, which fills it here (`AddressSpace::fill`) without leaving the
//! faulting CPU. Each present page is charged to the object's pool and has a share count
//! (`counts`); copy-on-write sharing of pages between objects is step 2.
//!
//! Every mapping record of an object registers the pages it covers (`AnonRef`), until it
//! is dropped: after its unmap's TLB shootdown. `decommit` frees only pages no record
//! covers, so a page is never freed while some CPU may still reach it.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use prism_abi::{Error, Rights};
use spin::Once;
use x86_64::PhysAddr;

use super::frame;
use super::paging::phys_to_virt;
use super::radix::{MAX_PAGES, PageTree};
use super::share::ShareCounts;
use crate::obj::MemoryPool;

/// A tree entry: the frame number with this bit set (0 is the empty entry).
const PRESENT: u32 = 1 << 31;

static COUNTS: Once<ShareCounts> = Once::new();

/// Pages filled by kernel faults (zero-fill), and pages held by all objects now.
pub static FILLS: AtomicU64 = AtomicU64::new(0);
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
    PhysAddr::new(((e & !PRESENT) as u64) << 12)
}

struct Inner {
    tree: PageTree,
    /// (registration, first page, pages) of every mapping record alive.
    regs: Vec<(u64, u64, u64)>,
    next_reg: u64,
}

pub struct AnonMem {
    #[allow(dead_code)] // diagnostics
    pub id: u64,
    /// Pages the object spans (indexes 0..pages).
    pub pages: u64,
    pool: Arc<MemoryPool>,
    inner: crate::cpu::Lock<Inner>,
}

/// A mapping record's hold on a range of an object: registered while it lives.
pub struct AnonRef {
    pub obj: Arc<AnonMem>,
    pub rights: Rights,
    reg: u64,
}

impl AnonRef {
    /// Register `count` pages of `obj` from `first` for a new record.
    pub fn new(obj: &Arc<AnonMem>, first: u64, count: u64, rights: Rights) -> AnonRef {
        let mut inner = obj.inner.lock();
        let reg = inner.next_reg;
        inner.next_reg += 1;
        inner.regs.push((reg, first, count));
        drop(inner);
        AnonRef { obj: obj.clone(), rights, reg }
    }
}

impl Drop for AnonRef {
    fn drop(&mut self) {
        let mut inner = self.obj.inner.lock();
        if let Some(i) = inner.regs.iter().position(|r| r.0 == self.reg) {
            inner.regs.swap_remove(i);
        }
    }
}

impl AnonMem {
    pub fn new(pool: Arc<MemoryPool>, pages: u64) -> Option<Arc<Self>> {
        if pages == 0 || pages > MAX_PAGES {
            return None;
        }
        Some(Arc::new(AnonMem {
            id: crate::obj::peek_next_id(),
            pages,
            pool,
            inner: crate::cpu::Lock::new(Inner { tree: PageTree::new(), regs: Vec::new(), next_reg: 1 }),
        }))
    }

    /// Pages present now.
    pub fn present(&self) -> u64 {
        self.inner.lock().tree.present()
    }

    /// A zeroed frame (or a copy of `from`) charged to the pool and counted, for a page
    /// this object is about to hold. None: no memory.
    fn new_frame(&self, from: Option<PhysAddr>) -> Option<(PhysAddr, u32)> {
        if !self.pool.charge(1) {
            return None;
        }
        let Some(phys) = frame::alloc_frame() else {
            self.pool.refund(1);
            return None;
        };
        let pfn = phys.as_u64() >> 12;
        if pfn >= PRESENT as u64 {
            // Beyond what an entry holds (8 TiB): never on any machine this runs on.
            frame::free_frames(phys, 1);
            self.pool.refund(1);
            return None;
        }
        let dst = phys_to_virt(phys).as_mut_ptr::<u8>();
        // SAFETY: a frame just allocated, reached through the physical window; `from` is
        // a page another object holds under its lock (`copy_from`).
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

    /// One holder fewer for the page in entry `e`: freed with its last.
    fn release(e: u32) {
        let phys = entry_phys(e);
        match counts().dec((phys.as_u64() >> 12) as usize) {
            Ok(0) => frame::free_frames(phys, 1),
            Ok(_) => {}
            Err(err) => crate::kprintln!("anon: frame {:#x}: share count {err:?}", phys.as_u64()),
        }
        LIVE_PAGES.fetch_sub(1, Ordering::Relaxed);
    }

    /// The frame holding page `index`, filled with a zeroed frame charged to the pool
    /// when it has none. Two CPUs asking for the same page get the same frame (the
    /// object's lock). None: out of range, or no memory (pool or frames).
    pub fn page(&self, index: u64) -> Option<PhysAddr> {
        if index >= self.pages {
            return None;
        }
        let mut inner = self.inner.lock();
        let e = inner.tree.get(index);
        if e != 0 {
            return Some(entry_phys(e));
        }
        let (phys, e) = self.new_frame(None)?;
        inner.tree.set(index, e);
        FILLS.fetch_add(1, Ordering::Relaxed);
        Some(phys)
    }

    /// Free the pages of [first, first + count) (`MADV_DONTNEED`, `munmap`): they read
    /// zero when touched again. Busy while any mapping record covers one of them (an
    /// unmapped record counts until its shootdown has run). Returns the pages freed.
    pub fn decommit(&self, first: u64, count: u64) -> Result<u64, Error> {
        let end = first.checked_add(count).filter(|&e| e <= self.pages && count > 0).ok_or(Error::InvalidArgument)?;
        let mut inner = self.inner.lock();
        if inner.regs.iter().any(|&(_, f, n)| f < end && first < f + n) {
            return Err(Error::Busy);
        }
        let mut freed = 0u64;
        // Only present pages cost anything (a reservation of gigabytes is sparse).
        inner.tree.take_in(first, end, |_, e| {
            Self::release(e);
            freed += 1;
            if freed % 1024 == 0 {
                crate::cpu::flush_check();
            }
        });
        drop(inner);
        self.pool.refund(freed as usize);
        Ok(freed)
    }

    /// Copy the present pages of [first, first + count) of `src` into this object (a
    /// fork's eager copy, until copy-on-write in step 2), charged to this object's pool.
    /// Pages this object holds already are left alone. Stops after `COPY_MAX` copies;
    /// returns the pages copied (fewer than `COPY_MAX`: the range is done).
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
        // dropped after its unmap's shootdown: no CPU reaches these pages.
        let mut freed = 0u64;
        self.inner.lock().tree.drain(|_, e| {
            Self::release(e);
            freed += 1;
        });
        self.pool.refund(freed as usize);
    }
}
