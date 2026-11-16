//! Anonymous memory objects (`AnonMem`, step 1 of docs/proposals/2026-11-16-forked-memory.md):
//! page-granular memory filled lazily with zeroed 4 KiB frames. A `MemMap` of an object
//! creates a mapping record without page-table entries; the first touch of a page faults
//! into the kernel, which fills it here (`AddressSpace::fill`) without leaving the
//! faulting CPU. Each present page is charged to the object's pool and has a share count
//! (`counts`); copy-on-write sharing of pages between objects is step 2.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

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

/// After the heap is up: one count per frame of RAM.
pub fn init() {
    COUNTS.call_once(|| ShareCounts::new(frame::frame_limit()));
}

pub fn counts() -> &'static ShareCounts {
    COUNTS.get().expect("anon::init ran")
}

pub struct AnonMem {
    #[allow(dead_code)] // diagnostics
    pub id: u64,
    /// Pages the object spans (indexes 0..pages).
    pub pages: u64,
    pool: Arc<MemoryPool>,
    tree: crate::cpu::Lock<PageTree>,
}

impl AnonMem {
    pub fn new(pool: Arc<MemoryPool>, pages: u64) -> Option<Arc<Self>> {
        if pages == 0 || pages > MAX_PAGES {
            return None;
        }
        Some(Arc::new(AnonMem { id: crate::obj::peek_next_id(), pages, pool, tree: crate::cpu::Lock::new(PageTree::new()) }))
    }

    /// Pages present now.
    pub fn present(&self) -> u64 {
        self.tree.lock().present()
    }

    /// The frame holding page `index`, filled with a zeroed frame charged to the pool
    /// when it has none. Two CPUs asking for the same page get the same frame (the
    /// tree's lock). None: out of range, or no memory (pool or frames).
    pub fn page(&self, index: u64) -> Option<PhysAddr> {
        if index >= self.pages {
            return None;
        }
        let mut tree = self.tree.lock();
        let e = tree.get(index);
        if e != 0 {
            return Some(PhysAddr::new(((e & !PRESENT) as u64) << 12));
        }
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
        // User-visible memory never leaks earlier contents.
        // SAFETY: a frame just allocated, reached through the physical window.
        unsafe { core::ptr::write_bytes(phys_to_virt(phys).as_mut_ptr::<u8>(), 0, 4096) };
        if counts().inc(pfn as usize).is_err() {
            crate::kprintln!("anon: frame {:#x} already counted when fresh", phys.as_u64());
        }
        tree.set(index, pfn as u32 | PRESENT);
        FILLS.fetch_add(1, Ordering::Relaxed);
        LIVE_PAGES.fetch_add(1, Ordering::Relaxed);
        Some(phys)
    }
}

impl Drop for AnonMem {
    fn drop(&mut self) {
        // No mapping record holds the object any more, and every record that did was
        // dropped after its unmap's shootdown: no CPU reaches these pages.
        let mut freed = 0u64;
        self.tree.lock().drain(|_, e| {
            let pfn = (e & !PRESENT) as u64;
            match counts().dec(pfn as usize) {
                Ok(0) => frame::free_frames(PhysAddr::new(pfn << 12), 1),
                Ok(_) => {}
                Err(err) => crate::kprintln!("anon: frame {:#x}: share count {err:?}", pfn << 12),
            }
            freed += 1;
        });
        LIVE_PAGES.fetch_sub(freed, Ordering::Relaxed);
        self.pool.refund(freed as usize);
    }
}
