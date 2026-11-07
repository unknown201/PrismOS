//! A bitmap of free frames that every CPU may claim from at once: a frame is claimed by
//! clearing its bit with a compare-and-swap on the word (a CPU that loses the race tries
//! the next free bit), freed with an atomic OR. A run of frames is claimed bit by bit and
//! given back if another CPU takes a frame in the middle of it; runs are rare (page-table
//! and stack allocations take one frame), so that path may retry. The bitmap lives in
//! memory the caller provides (the kernel carves it from RAM at boot).

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

pub struct AtomicBitmap {
    /// One bit per frame; 1 = free.
    words: &'static [AtomicU64],
    frames: usize,
    free: AtomicUsize,
    /// Where the next search starts (spreads CPUs over the bitmap).
    cursor: AtomicUsize,
}

impl AtomicBitmap {
    /// A bitmap over `words` (all frames initially used: free them with `free`).
    pub fn new(words: &'static [AtomicU64], frames: usize) -> AtomicBitmap {
        assert!(frames <= words.len() * 64);
        for w in words {
            w.store(0, Ordering::Relaxed);
        }
        AtomicBitmap { words, frames, free: AtomicUsize::new(0), cursor: AtomicUsize::new(0) }
    }

    pub fn frames(&self) -> usize {
        self.frames
    }

    pub fn free_count(&self) -> usize {
        self.free.load(Ordering::Relaxed)
    }

    pub fn is_free(&self, i: usize) -> bool {
        self.words[i / 64].load(Ordering::Relaxed) & (1 << (i % 64)) != 0
    }

    /// Mark frame `i` free. Returns false when it already was (a double free).
    pub fn free(&self, i: usize) -> bool {
        // Singles come from the lowest free word: the cursor goes back down to this one.
        self.cursor.fetch_min(i / 64, Ordering::Relaxed);
        let prev = self.words[i / 64].fetch_or(1 << (i % 64), Ordering::Release);
        if prev & (1 << (i % 64)) != 0 {
            return false;
        }
        self.free.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Claim frame `i` if it is free.
    pub fn claim(&self, i: usize) -> bool {
        let bit = 1u64 << (i % 64);
        let w = &self.words[i / 64];
        let mut cur = w.load(Ordering::Relaxed);
        loop {
            if cur & bit == 0 {
                return false;
            }
            match w.compare_exchange_weak(cur, cur & !bit, Ordering::Acquire, Ordering::Relaxed) {
                Ok(_) => {
                    self.free.fetch_sub(1, Ordering::Relaxed);
                    return true;
                }
                Err(now) => cur = now,
            }
        }
    }

    /// Claim any one free frame.
    pub fn claim_one(&self) -> Option<usize> {
        let n = self.words.len();
        let start = self.cursor.load(Ordering::Relaxed) % n.max(1);
        for k in 0..n {
            let wi = (start + k) % n;
            let w = &self.words[wi];
            let mut cur = w.load(Ordering::Relaxed);
            while cur != 0 {
                let b = cur.trailing_zeros() as usize;
                let i = wi * 64 + b;
                if i >= self.frames {
                    break;
                }
                match w.compare_exchange_weak(cur, cur & !(1 << b), Ordering::Acquire, Ordering::Relaxed) {
                    Ok(_) => {
                        self.free.fetch_sub(1, Ordering::Relaxed);
                        self.cursor.store(wi, Ordering::Relaxed);
                        return Some(i);
                    }
                    Err(now) => cur = now,
                }
            }
        }
        None
    }

    /// Claim `count` consecutive frames starting at a multiple of `align`. Runs are
    /// looked for from the top of memory down, single frames (`claim_one`) from the
    /// bottom up: a single frame taken out of the middle of a free run ruins it for
    /// every mapping bigger than a page, and that happened within minutes of use.
    pub fn claim_run(&self, count: usize, align: usize) -> Option<usize> {
        if count == 0 || count > self.free_count() || count > self.frames {
            return None;
        }
        if count == 1 && align <= 1 {
            return self.claim_one();
        }
        let align = align.max(1);
        let mut start = (self.frames - count) / align * align;
        loop {
            // The lowest used frame in the candidate run decides where the next
            // candidate (below it) can end. Whole words with nothing free are skipped.
            let mut lowest_used = None;
            let mut i = start;
            while i < start + count {
                let w = self.words[i / 64].load(Ordering::Relaxed);
                if w == 0 {
                    lowest_used = Some(i);
                    break;
                }
                if w & (1 << (i % 64)) == 0 {
                    lowest_used = Some(i);
                    break;
                }
                i += 1;
            }
            if let Some(used) = lowest_used {
                if used < count {
                    return None;
                }
                start = (used - count) / align * align;
                continue;
            }
            let mut got = 0;
            while got < count && self.claim(start + got) {
                got += 1;
            }
            if got == count {
                return Some(start);
            }
            // Another CPU took a frame inside the run: give back ours, look further down.
            for k in start..start + got {
                self.free(k);
            }
            if start < align {
                return None;
            }
            start = (start - align) / align * align;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use std::thread;

    fn bitmap(frames: usize) -> AtomicBitmap {
        let words: Vec<AtomicU64> = (0..frames.div_ceil(64)).map(|_| AtomicU64::new(0)).collect();
        let b = AtomicBitmap::new(Box::leak(words.into_boxed_slice()), frames);
        for i in 0..frames {
            b.free(i);
        }
        b
    }

    #[test]
    fn claim_and_free() {
        let b = bitmap(200);
        assert_eq!(b.free_count(), 200);
        let r = b.claim_run(10, 8).unwrap();
        assert_eq!(r % 8, 0);
        assert!((r..r + 10).all(|i| !b.is_free(i)));
        assert_eq!(b.free_count(), 190);
        // Freeing one frame of the run gives exactly one back.
        assert!(b.free(r));
        assert_eq!(b.free_count(), 191);
        assert!(b.claim(r));
        let mut all = Vec::new();
        while let Some(i) = b.claim_one() {
            all.push(i);
        }
        assert_eq!(b.free_count(), 0);
        assert!(b.claim_one().is_none());
        for i in all {
            assert!(b.free(i));
        }
        assert_eq!(b.free_count(), 190, "the run is still claimed");
    }

    #[test]
    fn double_free_is_reported() {
        let b = bitmap(64);
        let i = b.claim_one().unwrap();
        assert!(b.free(i));
        assert!(!b.free(i));
    }

    #[test]
    fn many_threads_never_share_a_frame() {
        const FRAMES: usize = 4096;
        let b = Arc::new(bitmap(FRAMES));
        let handles: Vec<_> = (0..8)
            .map(|t| {
                let b = b.clone();
                thread::spawn(move || {
                    let mut mine = Vec::new();
                    for round in 0..2000 {
                        if round % 7 == 0 {
                            if let Some(r) = b.claim_run(4, 4) {
                                mine.extend(r..r + 4);
                            }
                        } else if let Some(i) = b.claim_one() {
                            mine.push(i);
                        }
                        // Give some back as we go.
                        if mine.len() > 64 {
                            for i in mine.drain(..32) {
                                assert!(b.free(i), "thread {t}: frame {i} freed twice");
                            }
                        }
                    }
                    mine
                })
            })
            .collect();
        let mut held: Vec<usize> = handles.into_iter().flat_map(|h| h.join().unwrap()).collect();
        let n = held.len();
        held.sort_unstable();
        held.dedup();
        assert_eq!(held.len(), n, "a frame was claimed by two threads");
        assert_eq!(b.free_count() + n, FRAMES);
    }
}
