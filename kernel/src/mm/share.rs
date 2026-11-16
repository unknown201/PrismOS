//! Share counts of physical pages held by anonymous memory objects: one `u16` per frame
//! (about 6 MiB for 12 GiB). 1 means one object holds the page; more means objects share
//! it copy-on-write (step 2 of the forked-memory proposal). Pure, tested on the host
//! (`tools/xtask/tests/anon_mem.rs`); the kernel keeps one table (`anon::counts`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, Ordering};

pub struct ShareCounts {
    counts: Vec<AtomicU16>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ShareError {
    OutOfRange,
    /// The count would pass `u16::MAX` (the caller copies instead of sharing).
    Saturated,
    /// A count that is 0 already went down: a page freed twice.
    Underflow,
}

#[allow(dead_code, deprecated)] // get/len: tests and step 2; fetch_update: try_update is not stable on every toolchain this builds with
impl ShareCounts {
    pub fn new(frames: usize) -> Self {
        let mut counts = Vec::with_capacity(frames);
        counts.resize_with(frames, || AtomicU16::new(0));
        ShareCounts { counts }
    }

    pub fn len(&self) -> usize {
        self.counts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    pub fn get(&self, pfn: usize) -> u16 {
        self.counts.get(pfn).map_or(0, |c| c.load(Ordering::Acquire))
    }

    /// One more holder; returns the new count.
    pub fn inc(&self, pfn: usize) -> Result<u16, ShareError> {
        let c = self.counts.get(pfn).ok_or(ShareError::OutOfRange)?;
        c.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_add(1))
            .map(|v| v + 1)
            .map_err(|_| ShareError::Saturated)
    }

    /// One holder fewer; returns the new count (0: the page is free to go).
    pub fn dec(&self, pfn: usize) -> Result<u16, ShareError> {
        let c = self.counts.get(pfn).ok_or(ShareError::OutOfRange)?;
        c.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_sub(1))
            .map(|v| v - 1)
            .map_err(|_| ShareError::Underflow)
    }
}
