//! A sparse map from page index to a 32-bit page entry, for anonymous memory objects
//! (`AnonMem`): three levels of 1024 entries, so 2^30 pages (4 TiB) per object, 4 bytes
//! per present page plus the tables. 0 is the empty entry.
//!
//! The tables are frames of their own in the kernel (a middle table two, a leaf one):
//! what a budget pays for them (`table_frames`) is what they take, and they come from
//! the frame allocator, not the kernel heap. The heap is fixed at boot (1/32 of RAM), and
//! held every object's tables before: on a 1 GiB node (a 28 MiB heap) the 44 Python
//! processes of the exitbusy stress case filled it, and the next allocation panicked the
//! kernel. Only the list of middle tables (a few entries an object) is on the heap. On
//! the host (`tools/xtask/tests/anon_mem.rs` runs this file there) the tables are boxed.

use alloc::vec::Vec;

const BITS: u32 = 10;
const FAN: usize = 1 << BITS;
/// Pages an object can span.
pub const MAX_PAGES: u64 = 1 << (3 * BITS);

type LeafTable = [u32; FAN];
/// A middle table: its leaves' addresses (0: none).
type MidTable = [usize; FAN];

#[cfg(target_os = "none")]
mod tables {
    use super::super::frame;
    use super::super::paging::phys_to_virt;
    use x86_64::PhysAddr;

    /// `frames` zeroed frames, contiguous, as a kernel address; None: no memory.
    pub fn alloc(frames: usize) -> Option<usize> {
        let phys = frame::alloc_frames(frames, 1)?;
        let virt = phys_to_virt(phys).as_u64() as usize;
        // SAFETY: the frames were just allocated and are mapped by the physical-memory
        // window; nothing else holds them.
        unsafe { core::ptr::write_bytes(virt as *mut u8, 0, frames * 4096) };
        Some(virt)
    }

    pub fn free(virt: usize, frames: usize) {
        let phys = PhysAddr::new(virt as u64 - phys_to_virt(PhysAddr::new(0)).as_u64());
        frame::free_frames(phys, frames);
    }
}

#[cfg(not(target_os = "none"))]
mod tables {
    use alloc::alloc::{Layout, alloc_zeroed, dealloc};

    fn layout(frames: usize) -> Layout {
        Layout::from_size_align(frames * 4096, 4096).unwrap()
    }

    pub fn alloc(frames: usize) -> Option<usize> {
        // SAFETY: a non-zero size.
        let p = unsafe { alloc_zeroed(layout(frames)) };
        (!p.is_null()).then_some(p as usize)
    }

    pub fn free(virt: usize, frames: usize) {
        // SAFETY: allocated by `alloc` with the same layout.
        unsafe { dealloc(virt as *mut u8, layout(frames)) };
    }
}

const MID_FRAMES: usize = core::mem::size_of::<MidTable>() / 4096;
const LEAF_FRAMES: usize = core::mem::size_of::<LeafTable>() / 4096;

struct Mid {
    /// Its index in the top level.
    a: usize,
    table: usize,
    /// Present entries below, so an emptied table can go.
    used: u32,
}

impl Mid {
    fn leaves(&self) -> &MidTable {
        // SAFETY: `table` is this middle table's frames, held until it is freed.
        unsafe { &*(self.table as *const MidTable) }
    }

    fn leaves_mut(&mut self) -> &mut MidTable {
        // SAFETY: as above; `&mut self` is the only way to it.
        unsafe { &mut *(self.table as *mut MidTable) }
    }
}

fn leaf(at: usize) -> &'static LeafTable {
    // SAFETY: a non-zero entry of a middle table is a leaf table, held while it is there.
    unsafe { &*(at as *const LeafTable) }
}

fn leaf_mut(at: usize) -> &'static mut LeafTable {
    // SAFETY: as above; reached only through the tree's `&mut self`.
    unsafe { &mut *(at as *mut LeafTable) }
}

pub struct PageTree {
    /// The middle tables, by top-level index.
    mids: Vec<Mid>,
    present: u64,
    /// Leaf tables (what they cost: `table_frames`).
    leaves: u64,
}

impl Default for PageTree {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: the tables are owned by the tree alone (no aliasing); moving it between CPUs
// moves the only way to them.
unsafe impl Send for PageTree {}
unsafe impl Sync for PageTree {}

impl Drop for PageTree {
    fn drop(&mut self) {
        self.free_tables();
    }
}

fn split(index: u64) -> (usize, usize, usize) {
    let i = index as usize;
    (i >> (2 * BITS), (i >> BITS) & (FAN - 1), i & (FAN - 1))
}

#[allow(dead_code)] // take: decommit (step 3) and the tests
impl PageTree {
    pub const fn new() -> Self {
        PageTree { mids: Vec::new(), present: 0, leaves: 0 }
    }

    fn mid(&self, a: usize) -> Option<&Mid> {
        self.mids.binary_search_by_key(&a, |m| m.a).ok().map(|i| &self.mids[i])
    }

    /// Frames its tables take: each middle table (1024 entries of 8 bytes) 2, each leaf
    /// (1024 of 4) 1. What a budget pays for the tree.
    pub fn table_frames(&self) -> u64 {
        (MID_FRAMES * self.mids.len()) as u64 + LEAF_FRAMES as u64 * self.leaves
    }

    /// The table frames `set(index, _)` would add (0 when the leaf is there).
    pub fn frames_to_set(&self, index: u64) -> u64 {
        if index >= MAX_PAGES {
            return 0;
        }
        let (a, b, _) = split(index);
        match self.mid(a) {
            None => (MID_FRAMES + LEAF_FRAMES) as u64,
            Some(m) if m.leaves()[b] == 0 => LEAF_FRAMES as u64,
            Some(_) => 0,
        }
    }

    /// Entries that are not 0.
    pub fn present(&self) -> u64 {
        self.present
    }

    pub fn get(&self, index: u64) -> u32 {
        if index >= MAX_PAGES {
            return 0;
        }
        let (a, b, c) = split(index);
        match self.mid(a) {
            Some(m) if m.leaves()[b] != 0 => leaf(m.leaves()[b])[c],
            _ => 0,
        }
    }

    /// Store `value` (not 0) at `index`; returns the previous entry. None when `index`
    /// is out of range, or a table it needs cannot be had (no memory).
    pub fn set(&mut self, index: u64, value: u32) -> Option<u32> {
        if index >= MAX_PAGES || value == 0 {
            return None;
        }
        let (a, b, c) = split(index);
        let i = match self.mids.binary_search_by_key(&a, |m| m.a) {
            Ok(i) => i,
            Err(i) => {
                let table = tables::alloc(MID_FRAMES)?;
                self.mids.insert(i, Mid { a, table, used: 0 });
                i
            }
        };
        if self.mids[i].leaves()[b] == 0 {
            let Some(t) = tables::alloc(LEAF_FRAMES) else {
                // A middle table made for this entry alone goes again.
                if self.mids[i].used == 0 {
                    let m = self.mids.remove(i);
                    tables::free(m.table, MID_FRAMES);
                }
                return None;
            };
            self.mids[i].leaves_mut()[b] = t;
            self.leaves += 1;
        }
        let mid = &mut self.mids[i];
        let l = leaf_mut(mid.leaves()[b]);
        let old = l[c];
        l[c] = value;
        if old == 0 {
            mid.used += 1;
            self.present += 1;
        }
        Some(old)
    }

    /// Clear `index`; returns what it held (0: nothing). Tables left empty are freed.
    pub fn take(&mut self, index: u64) -> u32 {
        if index >= MAX_PAGES {
            return 0;
        }
        let (a, b, c) = split(index);
        let Ok(i) = self.mids.binary_search_by_key(&a, |m| m.a) else { return 0 };
        let at = self.mids[i].leaves()[b];
        if at == 0 {
            return 0;
        }
        let l = leaf_mut(at);
        let old = l[c];
        if old == 0 {
            return 0;
        }
        l[c] = 0;
        self.present -= 1;
        let mid = &mut self.mids[i];
        mid.used -= 1;
        if l.iter().all(|&e| e == 0) {
            mid.leaves_mut()[b] = 0;
            tables::free(at, LEAF_FRAMES);
            self.leaves -= 1;
        }
        if mid.used == 0 {
            let m = self.mids.remove(i);
            tables::free(m.table, MID_FRAMES);
        }
        old
    }

    /// Every present entry, in index order, as (index, entry).
    pub fn for_each(&self, mut f: impl FnMut(u64, u32)) {
        for mid in &self.mids {
            for (b, &at) in mid.leaves().iter().enumerate() {
                if at == 0 {
                    continue;
                }
                for (c, &e) in leaf(at).iter().enumerate() {
                    if e != 0 {
                        f(((mid.a << (2 * BITS)) | (b << BITS) | c) as u64, e);
                    }
                }
            }
        }
    }

    /// The present entries with index in [first, end), in order, skipping tables that
    /// do not exist (a sparse range of millions of pages costs what is present in it).
    pub fn for_each_in(&self, first: u64, end: u64, mut f: impl FnMut(u64, u32)) {
        let end = end.min(MAX_PAGES);
        if first >= end {
            return;
        }
        let start = self.mids.partition_point(|m| ((m.a as u64 + 1) << (2 * BITS)) <= first);
        for mid in &self.mids[start..] {
            let base = (mid.a as u64) << (2 * BITS);
            if base >= end {
                break;
            }
            let lo = first.max(base);
            let hi = end.min(base + (1 << (2 * BITS)));
            let mut i = lo;
            while i < hi {
                let b = ((i >> BITS) as usize) & (FAN - 1);
                let leaf_base = base + ((b as u64) << BITS);
                let leaf_end = (leaf_base + FAN as u64).min(hi);
                let at = mid.leaves()[b];
                if at != 0 {
                    let c = (i - leaf_base) as usize;
                    for (k, &e) in leaf(at)[c..c + (leaf_end - i) as usize].iter().enumerate() {
                        if e != 0 {
                            f(i + k as u64, e);
                        }
                    }
                }
                i = leaf_end;
            }
        }
    }

    /// Take the present entries with index in [first, end), handing each to `f`.
    pub fn take_in(&mut self, first: u64, end: u64, mut f: impl FnMut(u64, u32)) {
        let mut found = Vec::new();
        self.for_each_in(first, end, |i, _| found.push(i));
        for i in found {
            let e = self.take(i);
            f(i, e);
        }
    }

    fn free_tables(&mut self) {
        for mid in self.mids.drain(..) {
            for &at in mid.leaves().iter() {
                if at != 0 {
                    tables::free(at, LEAF_FRAMES);
                }
            }
            tables::free(mid.table, MID_FRAMES);
        }
        self.present = 0;
        self.leaves = 0;
    }

    /// Remove every entry, handing each to `f`.
    pub fn drain(&mut self, mut f: impl FnMut(u64, u32)) {
        self.for_each(&mut f);
        self.free_tables();
    }
}
