//! Physical frame allocator: a bitmap over all usable RAM, 4 KiB granularity, that every
//! CPU claims from without a lock (`prism_lockfree::AtomicBitmap`).
//!
//! Simple and verifiable. Contiguous multi-frame allocation is a linear scan, which is
//! fine for the kernel's own needs (page tables, stacks); user-space bulk memory comes from
//! `MemoryPool` capabilities carved out of this at boot.

use core::sync::atomic::AtomicU64;

use prism_lockfree::AtomicBitmap;
use spin::Once;
use x86_64::PhysAddr;

use crate::boot::BootInfo;

pub const FRAME_SIZE: u64 = 4096;

/// The allocator, published once at boot; every call after that is lock-free (SMP
/// proposal: claims and frees are compare-and-swaps on one bitmap word).
struct Frames {
    /// One bit per frame; 1 = free.
    free: AtomicBitmap,
    /// One bit per frame; 1 = usable RAM (never changes after init).
    ram: &'static [u64],
    /// Frames that were ever marked free (usable RAM minus the bitmap itself).
    total: usize,
}

static ALLOC: Once<Frames> = Once::new();

fn frames() -> &'static Frames {
    ALLOC.get().expect("frame allocator not initialised")
}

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
    // nothing else has claimed it yet; AtomicU64 has the layout of u64.
    let free_words: &'static [AtomicU64] =
        unsafe { core::slice::from_raw_parts(bitmap_virt.as_ptr::<AtomicU64>(), words) };
    // SAFETY: second half of the same reserved region.
    let ram: &'static mut [u64] =
        unsafe { core::slice::from_raw_parts_mut(bitmap_virt.as_mut_ptr::<u64>().add(words), words) };
    ram.fill(0);
    let free = AtomicBitmap::new(free_words, frames);

    let bitmap_end = bitmap_phys.as_u64() + bitmap_bytes.next_multiple_of(FRAME_SIZE);
    let mut total = 0;
    for r in info.regions.iter().filter(|r| r.usable) {
        let mut start = r.start.as_u64().next_multiple_of(FRAME_SIZE);
        let end = r.end.as_u64() & !(FRAME_SIZE - 1);
        while start < end {
            // Never hand out the bitmap's own frames or the zero frame.
            let in_bitmap = start >= bitmap_phys.as_u64() && start < bitmap_end;
            let idx = (start / FRAME_SIZE) as usize;
            ram[idx / 64] |= 1 << (idx % 64);
            if !in_bitmap && start != 0 {
                free.free(idx);
                total += 1;
            }
            start += FRAME_SIZE;
        }
    }
    ALLOC.call_once(|| Frames { free, ram, total });
}

/// Allocate `count` physically contiguous frames aligned to `align` frames. Frames are not
/// zeroed; callers that expose memory to user space must zero it.
pub fn alloc_frames(count: usize, align: usize) -> Option<PhysAddr> {
    frames().free.claim_run(count, align.max(1)).map(|i| PhysAddr::new(i as u64 * FRAME_SIZE))
}

pub fn alloc_frame() -> Option<PhysAddr> {
    frames().free.claim_one().map(|i| PhysAddr::new(i as u64 * FRAME_SIZE))
}

pub fn free_frames(start: PhysAddr, count: usize) {
    let f = frames();
    let first = (start.as_u64() / FRAME_SIZE) as usize;
    for i in first..first + count {
        debug_assert!(f.ram[i / 64] & (1 << (i % 64)) != 0, "freeing frame {i} that is not RAM");
        let fresh = f.free.free(i);
        debug_assert!(fresh, "frame {i} freed twice");
    }
}

/// True if any page of the range is RAM known to the allocator (free or allocated).
pub fn is_ram(start: PhysAddr, count: usize) -> bool {
    let f = frames();
    let first = (start.as_u64() / FRAME_SIZE) as usize;
    (first..first + count).any(|i| i < f.free.frames() && f.ram[i / 64] & (1 << (i % 64)) != 0)
}

/// (free frames, total frames tracked)
pub fn stats() -> (usize, usize) {
    let f = frames();
    (f.free.free_count(), f.total)
}
