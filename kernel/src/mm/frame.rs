//! Physical frame allocator: a bitmap over all usable RAM, 4 KiB granularity.
//!
//! Simple and verifiable. Contiguous multi-frame allocation is a linear scan, which is
//! fine for the kernel's own needs (page tables, stacks); user-space bulk memory comes from
//! `MemoryPool` capabilities carved out of this at boot.

use spin::Mutex;
use x86_64::PhysAddr;

use crate::boot::BootInfo;

pub const FRAME_SIZE: u64 = 4096;

struct Bitmap {
    /// One bit per frame; 1 = free.
    bits: &'static mut [u64],
    /// One bit per frame; 1 = usable RAM (never changes after init).
    ram: &'static mut [u64],
    /// Number of frames covered (index 0 = physical address 0).
    frames: usize,
    free: usize,
    /// Frames that were ever marked free (usable RAM minus the bitmap itself).
    total: usize,
    /// Rotating search hint.
    cursor: usize,
}

static ALLOC: Mutex<Option<Bitmap>> = Mutex::new(None);

pub fn init(info: &BootInfo) {
    let max_end = info
        .regions
        .iter()
        .filter(|r| r.usable)
        .map(|r| r.end.as_u64())
        .max()
        .expect("no usable memory");
    let frames = (max_end / FRAME_SIZE) as usize;
    let words = frames.div_ceil(64);
    let bitmap_bytes = (words * 8 * 2) as u64; // free bitmap + RAM bitmap

    // Find a usable region big enough to hold the bitmap itself; carve it from the start.
    let home = info
        .regions
        .iter()
        .filter(|r| r.usable && r.end.as_u64() - r.start.as_u64() >= bitmap_bytes + FRAME_SIZE)
        .min_by_key(|r| r.start.as_u64())
        .expect("no region large enough for frame bitmap");
    let bitmap_phys = PhysAddr::new(home.start.as_u64().next_multiple_of(FRAME_SIZE));
    let bitmap_virt = info.phys_to_virt(bitmap_phys);
    // SAFETY: the region is usable RAM mapped through the physical-memory offset and
    // nothing else has claimed it yet.
    let bits: &'static mut [u64] =
        unsafe { core::slice::from_raw_parts_mut(bitmap_virt.as_mut_ptr::<u64>(), words) };
    bits.fill(0);
    // SAFETY: second half of the same reserved region.
    let ram: &'static mut [u64] =
        unsafe { core::slice::from_raw_parts_mut(bitmap_virt.as_mut_ptr::<u64>().add(words), words) };
    ram.fill(0);

    let mut bm = Bitmap {
        bits,
        ram,
        frames,
        free: 0,
        total: 0,
        cursor: 0,
    };
    let bitmap_end = bitmap_phys.as_u64() + bitmap_bytes.next_multiple_of(FRAME_SIZE);
    let mut total = 0;
    for r in info.regions.iter().filter(|r| r.usable) {
        let mut start = r.start.as_u64().next_multiple_of(FRAME_SIZE);
        let end = r.end.as_u64() & !(FRAME_SIZE - 1);
        while start < end {
            // Never hand out the bitmap's own frames or the zero frame.
            let in_bitmap = start >= bitmap_phys.as_u64() && start < bitmap_end;
            let idx = (start / FRAME_SIZE) as usize;
            bm.ram[idx / 64] |= 1 << (idx % 64);
            if !in_bitmap && start != 0 {
                bm.mark_free((start / FRAME_SIZE) as usize);
                total += 1;
            }
            start += FRAME_SIZE;
        }
    }
    bm.total = total;
    *ALLOC.lock() = Some(bm);
}

impl Bitmap {
    /// Whether frame `i` was ever part of usable RAM (tracked by this allocator).
    #[inline]
    fn tracked(&self, i: usize) -> bool {
        self.ram[i / 64] & (1 << (i % 64)) != 0
    }

    #[inline]
    fn is_free(&self, i: usize) -> bool {
        self.bits[i / 64] & (1 << (i % 64)) != 0
    }
    #[inline]
    fn mark_free(&mut self, i: usize) {
        debug_assert!(!self.is_free(i));
        self.bits[i / 64] |= 1 << (i % 64);
        self.free += 1;
    }
    #[inline]
    fn mark_used(&mut self, i: usize) {
        debug_assert!(self.is_free(i));
        self.bits[i / 64] &= !(1 << (i % 64));
        self.free -= 1;
    }

    fn alloc_contiguous(&mut self, count: usize, align_frames: usize) -> Option<usize> {
        if count == 0 || count > self.free {
            return None;
        }
        let start_hint = self.cursor.next_multiple_of(align_frames);
        for pass in 0..2 {
            let (lo, hi) = if pass == 0 { (start_hint, self.frames) } else { (0, start_hint) };
            let mut i = lo.next_multiple_of(align_frames);
            while i + count <= hi {
                // Fast skip over fully-used words when aligned to 64.
                if count >= 64 && i % 64 == 0 && self.bits[i / 64] == 0 {
                    i += 64usize.next_multiple_of(align_frames);
                    continue;
                }
                let run_ok = (i..i + count).all(|f| self.is_free(f));
                if run_ok {
                    for f in i..i + count {
                        self.mark_used(f);
                    }
                    self.cursor = i + count;
                    return Some(i);
                }
                i += align_frames;
            }
        }
        None
    }
}

/// Allocate `count` physically contiguous frames aligned to `align` frames. Frames are not
/// zeroed; callers that expose memory to user space must zero it.
pub fn alloc_frames(count: usize, align: usize) -> Option<PhysAddr> {
    let mut g = ALLOC.lock();
    let bm = g.as_mut().expect("frame allocator not initialised");
    bm.alloc_contiguous(count, align.max(1))
        .map(|i| PhysAddr::new(i as u64 * FRAME_SIZE))
}

pub fn alloc_frame() -> Option<PhysAddr> {
    alloc_frames(1, 1)
}

pub fn free_frames(start: PhysAddr, count: usize) {
    let mut g = ALLOC.lock();
    let bm = g.as_mut().expect("frame allocator not initialised");
    let first = (start.as_u64() / FRAME_SIZE) as usize;
    for i in first..first + count {
        bm.mark_free(i);
    }
}

/// True if any page of the range is RAM known to the allocator (free or allocated).
pub fn is_ram(start: PhysAddr, count: usize) -> bool {
    let g = ALLOC.lock();
    let bm = g.as_ref().expect("frame allocator not initialised");
    let first = (start.as_u64() / FRAME_SIZE) as usize;
    (first..first + count).any(|i| i < bm.frames && bm.tracked(i))
}

/// (free frames, total frames tracked)
pub fn stats() -> (usize, usize) {
    let g = ALLOC.lock();
    let bm = g.as_ref().expect("frame allocator not initialised");
    (bm.free, bm.total)
}
