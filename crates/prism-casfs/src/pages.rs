//! The metadata page allocator: one bit per 4 KiB page of the page area.
//!
//! Two bitmap regions sit next to the two superblocks; a commit that writes superblock
//! slot `s` first writes the bitmap blocks of region `s` that changed since that region was
//! last written, so each superblock always describes a consistent (root, bitmap) pair.
//! A page freed while building generation `g` stays allocated in memory until `g` is
//! durable: the previous generation still points at it.

use alloc::vec;
use alloc::vec::Vec;

use crate::codec::{get_u64, put_u64};
use crate::{BLOCK, Error, Result};

pub const PAGES_PER_BITMAP_BLOCK: u64 = (BLOCK * 8) as u64;

pub struct PageAlloc {
    /// Device block of page index 0.
    pub first: u64,
    pub count: u64,
    words: Vec<u64>,
    used: u64,
    hint: u64,
    pending: Vec<u64>,
    /// Generation in which each bitmap block last changed.
    block_gen: Vec<u64>,
    /// The generation being built.
    pub generation: u64,
}

impl PageAlloc {
    pub fn new(first: u64, count: u64, generation: u64) -> PageAlloc {
        let blocks = Self::bitmap_blocks(count) as usize;
        PageAlloc {
            first,
            count,
            words: vec![0; blocks * BLOCK / 8],
            used: 0,
            hint: 0,
            pending: Vec::new(),
            block_gen: vec![generation; blocks],
            generation,
        }
    }

    pub fn bitmap_blocks(count: u64) -> u64 {
        count.div_ceil(PAGES_PER_BITMAP_BLOCK)
    }

    pub fn blocks(&self) -> usize {
        self.block_gen.len()
    }

    pub fn used(&self) -> u64 {
        self.used
    }

    pub fn free_pages(&self) -> u64 {
        self.count - self.used
    }

    fn touch(&mut self, idx: u64) {
        self.block_gen[(idx / PAGES_PER_BITMAP_BLOCK) as usize] = self.generation;
    }

    pub fn is_used(&self, idx: u64) -> bool {
        self.words[(idx / 64) as usize] & (1 << (idx % 64)) != 0
    }

    pub fn alloc(&mut self) -> Result<u64> {
        if self.used >= self.count {
            return Err(Error::NoSpace);
        }
        let words = self.count.div_ceil(64);
        let mut w = self.hint / 64;
        for _ in 0..=words {
            if w >= words {
                w = 0;
            }
            let word = self.words[w as usize];
            if word != u64::MAX {
                let bit = (!word).trailing_zeros() as u64;
                let idx = w * 64 + bit;
                if idx < self.count {
                    self.words[w as usize] |= 1 << bit;
                    self.used += 1;
                    self.hint = idx + 1;
                    self.touch(idx);
                    return Ok(self.first + idx);
                }
            }
            w += 1;
        }
        Err(Error::NoSpace)
    }

    /// Frees a page once the generation being built is durable.
    pub fn free(&mut self, block: u64) {
        debug_assert!(block >= self.first && block < self.first + self.count);
        self.pending.push(block - self.first);
    }

    /// Marks the pending frees free in the bitmap image (before it is written for the new
    /// generation). Returns them so the caller can make them allocatable after the commit.
    pub fn apply_pending(&mut self) -> Vec<u64> {
        let p = core::mem::take(&mut self.pending);
        for &idx in &p {
            self.touch(idx);
        }
        p
    }

    /// After the commit is durable: the pages freed by it can be handed out.
    pub fn release(&mut self, freed: &[u64]) {
        for &idx in freed {
            let w = (idx / 64) as usize;
            if self.words[w] & (1 << (idx % 64)) != 0 {
                self.words[w] &= !(1 << (idx % 64));
                self.used -= 1;
            }
        }
    }

    /// Bitmap block `i` as written for the generation being committed: pages pending free
    /// (passed in) are already shown free.
    pub fn block_bytes(&self, i: usize, freed: &[u64]) -> Vec<u8> {
        let mut b = vec![0u8; BLOCK];
        let words = BLOCK / 8;
        for k in 0..words {
            put_u64(&mut b, k * 8, self.words[i * words + k]);
        }
        let lo = i as u64 * PAGES_PER_BITMAP_BLOCK;
        for &idx in freed {
            if idx >= lo && idx < lo + PAGES_PER_BITMAP_BLOCK {
                let bit = (idx - lo) as usize;
                b[bit / 8] &= !(1 << (bit % 8));
            }
        }
        b
    }

    /// Bitmap blocks changed after generation `since`.
    pub fn changed_since(&self, since: u64) -> Vec<usize> {
        (0..self.block_gen.len()).filter(|&i| self.block_gen[i] > since).collect()
    }

    /// Loads bitmap block `i` from disk (mount).
    pub fn load_block(&mut self, i: usize, b: &[u8]) {
        let words = BLOCK / 8;
        for k in 0..words {
            let idx = i * words + k;
            let old = self.words[idx];
            let mut new = get_u64(b, k * 8);
            // Bits past the end of the page area never count as used.
            let base = idx as u64 * 64;
            if base >= self.count {
                new = 0;
            } else if base + 64 > self.count {
                new &= (1u64 << (self.count - base)) - 1;
            }
            self.used = self.used + new.count_ones() as u64 - old.count_ones() as u64;
            self.words[idx] = new;
        }
    }

    /// Marks every bitmap block changed in `gen`, so the next commit to either region
    /// writes all of it (used at mount for the region that was not loaded).
    pub fn touch_all(&mut self, generation: u64) {
        for g in self.block_gen.iter_mut() {
            *g = generation;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_free_release() {
        let mut a = PageAlloc::new(100, 70, 1);
        let p: Vec<u64> = (0..70).map(|_| a.alloc().unwrap()).collect();
        assert_eq!(p[0], 100);
        assert_eq!(p[69], 169);
        assert!(matches!(a.alloc(), Err(Error::NoSpace)));
        a.free(105);
        assert!(matches!(a.alloc(), Err(Error::NoSpace)), "pending frees are not reusable yet");
        let freed = a.apply_pending();
        let img = a.block_bytes(0, &freed);
        assert_eq!(img[0] & (1 << 5), 0, "the committed bitmap shows it free");
        a.release(&freed);
        assert_eq!(a.alloc().unwrap(), 105);
    }
}
