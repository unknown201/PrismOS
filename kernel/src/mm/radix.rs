//! A sparse map from page index to a 32-bit page entry, for anonymous memory objects
//! (`AnonMem`): three levels of 1024 entries, so 2^30 pages (4 TiB) per object, 4 bytes
//! per present page plus the tables. 0 is the empty entry. Pure (alloc only), so the
//! tests in `tools/xtask/tests/anon_mem.rs` run it on the host.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

const BITS: u32 = 10;
const FAN: usize = 1 << BITS;
/// Pages an object can span.
pub const MAX_PAGES: u64 = 1 << (3 * BITS);

// Tables are built on the heap (a 4 or 8 KiB array built on a kernel stack first is a
// risk there).
type Leaf = Box<[u32]>;

struct Mid {
    leaves: Vec<Option<Leaf>>,
    /// Present entries below, so an emptied table can go.
    used: u32,
}

pub struct PageTree {
    /// Empty until the first page is set.
    top: Vec<Option<Box<Mid>>>,
    present: u64,
    /// Tables below the top (what they cost: `table_frames`).
    mids: u64,
    leaves: u64,
}

impl Default for PageTree {
    fn default() -> Self {
        Self::new()
    }
}

fn split(index: u64) -> (usize, usize, usize) {
    let i = index as usize;
    (i >> (2 * BITS), (i >> BITS) & (FAN - 1), i & (FAN - 1))
}

fn new_leaf() -> Leaf {
    vec![0u32; FAN].into_boxed_slice()
}

fn new_mid() -> Box<Mid> {
    let mut leaves = Vec::with_capacity(FAN);
    leaves.resize_with(FAN, || None);
    Box::new(Mid { leaves, used: 0 })
}

#[allow(dead_code)] // take: decommit (step 3) and the tests
impl PageTree {
    pub const fn new() -> Self {
        PageTree { top: Vec::new(), present: 0, mids: 0, leaves: 0 }
    }

    /// Frames its tables take, rounded up per table: the top and each middle table (1024
    /// entries of 8 bytes) 2, each leaf (1024 of 4) 1. What a budget pays for the tree.
    pub fn table_frames(&self) -> u64 {
        (if self.top.is_empty() { 0 } else { 2 }) + 2 * self.mids + self.leaves
    }

    /// The table frames `set(index, _)` would add (0 when the leaf is there).
    pub fn frames_to_set(&self, index: u64) -> u64 {
        if index >= MAX_PAGES {
            return 0;
        }
        let (a, b, _) = split(index);
        if self.top.is_empty() {
            return 2 + 2 + 1;
        }
        match self.top[a].as_ref() {
            None => 2 + 1,
            Some(m) if m.leaves[b].is_none() => 1,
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
        match self.top.get(a).and_then(|m| m.as_ref()) {
            Some(m) => m.leaves[b].as_ref().map_or(0, |l| l[c]),
            None => 0,
        }
    }

    /// Store `value` (not 0) at `index`; returns the previous entry. None when `index`
    /// is out of range.
    pub fn set(&mut self, index: u64, value: u32) -> Option<u32> {
        if index >= MAX_PAGES || value == 0 {
            return None;
        }
        let (a, b, c) = split(index);
        if self.top.is_empty() {
            self.top.resize_with(FAN, || None);
        }
        if self.top[a].is_none() {
            self.mids += 1;
        }
        let mid = self.top[a].get_or_insert_with(new_mid);
        if mid.leaves[b].is_none() {
            self.leaves += 1;
        }
        let leaf = mid.leaves[b].get_or_insert_with(new_leaf);
        let old = leaf[c];
        leaf[c] = value;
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
        let Some(mid) = self.top.get_mut(a).and_then(|m| m.as_mut()) else { return 0 };
        let Some(leaf) = mid.leaves[b].as_mut() else { return 0 };
        let old = leaf[c];
        if old == 0 {
            return 0;
        }
        leaf[c] = 0;
        self.present -= 1;
        mid.used -= 1;
        if leaf.iter().all(|&e| e == 0) {
            mid.leaves[b] = None;
            self.leaves -= 1;
        }
        if mid.used == 0 {
            self.top[a] = None;
            self.mids -= 1;
            // An empty tree keeps no top table either: what it cost goes back.
            if self.mids == 0 {
                self.top = Vec::new();
            }
        }
        old
    }

    /// Every present entry, in index order, as (index, entry).
    pub fn for_each(&self, mut f: impl FnMut(u64, u32)) {
        for (a, mid) in self.top.iter().enumerate() {
            let Some(mid) = mid else { continue };
            for (b, leaf) in mid.leaves.iter().enumerate() {
                let Some(leaf) = leaf else { continue };
                for (c, &e) in leaf.iter().enumerate() {
                    if e != 0 {
                        f(((a << (2 * BITS)) | (b << BITS) | c) as u64, e);
                    }
                }
            }
        }
    }

    /// The present entries with index in [first, end), in order, skipping tables that
    /// do not exist (a sparse range of millions of pages costs what is present in it).
    pub fn for_each_in(&self, first: u64, end: u64, mut f: impl FnMut(u64, u32)) {
        let end = end.min(MAX_PAGES);
        let mut i = first;
        while i < end {
            let (a, b, c) = split(i);
            let Some(mid) = self.top.get(a).and_then(|m| m.as_ref()) else {
                i = ((a as u64) + 1) << (2 * BITS);
                continue;
            };
            let Some(leaf) = mid.leaves[b].as_ref() else {
                i = (((a as u64) << BITS) + b as u64 + 1) << BITS;
                continue;
            };
            let leaf_end = ((((a as u64) << BITS) + b as u64 + 1) << BITS).min(end);
            for (k, &e) in leaf[c..(c + (leaf_end - i) as usize)].iter().enumerate() {
                if e != 0 {
                    f(i + k as u64, e);
                }
            }
            i = leaf_end;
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

    /// Remove every entry, handing each to `f`.
    pub fn drain(&mut self, mut f: impl FnMut(u64, u32)) {
        self.for_each(&mut f);
        self.top = Vec::new();
        self.present = 0;
        self.mids = 0;
        self.leaves = 0;
    }
}
