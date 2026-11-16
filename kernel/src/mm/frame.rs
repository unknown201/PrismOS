//! Physical frame allocator: a bitmap over all usable RAM, 4 KiB granularity, that every
//! CPU claims from without a lock (`prism_lockfree::AtomicBitmap`). In front of it, each
//! CPU keeps a small cache of single frames, so the common case (one frame for a page
//! table, a stack page, a user page) touches no shared memory at all.
//!
//! Simple and verifiable. Contiguous multi-frame allocation is a linear scan, which is
//! fine for the kernel's own needs (page tables, stacks); user-space bulk memory comes from
//! `MemoryPool` capabilities carved out of this at boot.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use prism_lockfree::AtomicBitmap;
use spin::Once;
use x86_64::PhysAddr;

use crate::boot::BootInfo;
use crate::cpu::{CpuCell, MAX_CPUS, PerCpuSlot};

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
    /// Frames sitting in some CPU's cache (free, though the bitmap says allocated): a
    /// second free of one of them is caught here, whichever CPU it comes through.
    cached: &'static [AtomicU64],
}

static ALLOC: Once<Frames> = Once::new();

/// Frames a CPU keeps for itself.
const CACHE: usize = 64;
/// How many it takes from, or gives back to, the bitmap at a time.
const BATCH: usize = CACHE / 2;

/// A CPU's cached free frames (indices). `len` is published so `stats` can count cached
/// frames as free from any CPU.
struct Cache {
    frames: [usize; CACHE],
    len: usize,
}

static CACHES: PerCpuSlot<Cache> =
    PerCpuSlot::new([const { CpuCell::on(0, Cache { frames: [0; CACHE], len: 0 }) }; MAX_CPUS]);
static CACHED: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
/// Set once every CPU's cache has its owner (the scheduler's init); before that, frames
/// come straight from the bitmap.
static CACHES_READY: AtomicBool = AtomicBool::new(false);

/// Give each CPU its cache (call once, when per-CPU data is set up).
pub fn init_caches() {
    CACHES.assign_owners();
    CACHES_READY.store(true, Ordering::Release);
}

fn caching() -> bool {
    CACHES_READY.load(Ordering::Acquire)
}

/// Frame numbers the allocator knows (RAM and holes below the highest RAM frame).
pub fn frame_limit() -> usize {
    frames().ram.len() * 64
}

fn frames() -> &'static Frames {
    ALLOC.get().expect("frame allocator not initialised")
}

// --- warming -----------------------------------------------------------------------------
//
// In a VM the first write to a guest page is a hypervisor fault, and on a loaded host it
// costs tens of microseconds to hundreds of milliseconds (the host reclaims memory for
// it). Paid inside MemAlloc, with interrupts off, that stalled every CPU waiting on a
// shootdown (piper, 2026-11-07: 15 ms per MiB zeroed). Idle CPUs pay it up front instead:
// each free frame is claimed, written once and freed, a batch at a time between halts.

static WARM_ENABLED: AtomicBool = AtomicBool::new(false);
static WARM_NEXT: AtomicUsize = AtomicUsize::new(0);
static WARM_DONE: AtomicBool = AtomicBool::new(false);
/// Frames warmed so far (diagnostics).
pub static WARMED: AtomicUsize = AtomicUsize::new(0);
const WARM_BATCH: usize = 64;

/// Let idle CPUs start warming free frames (once memory pools are carved out at boot).
pub fn start_warming() {
    WARM_ENABLED.store(true, Ordering::Release);
}

/// From an idle CPU, interrupts enabled: touch the next batch of free frames. False when
/// nothing is left to warm (the CPU may halt).
pub fn warm_some() -> bool {
    if !WARM_ENABLED.load(Ordering::Acquire) || WARM_DONE.load(Ordering::Relaxed) {
        return false;
    }
    let f = frames();
    let n = f.free.frames();
    let start = WARM_NEXT.fetch_add(WARM_BATCH, Ordering::Relaxed);
    if start >= n {
        if !WARM_DONE.swap(true, Ordering::Relaxed) {
            crate::kprintln!("frames: {} MiB warmed by idle CPUs", WARMED.load(Ordering::Relaxed) / 256);
        }
        return false;
    }
    for i in start..(start + WARM_BATCH).min(n) {
        if f.ram[i / 64] & (1 << (i % 64)) == 0 || !f.free.claim(i) {
            continue;
        }
        // SAFETY: a free frame this CPU just claimed, through the physical window; one
        // write per page is what makes the host back it. Free frames hold no data.
        unsafe { core::ptr::write_volatile(crate::mm::paging::phys_to_virt(PhysAddr::new(i as u64 * FRAME_SIZE)).as_mut_ptr::<u64>(), 0) };
        f.free.free(i);
        WARMED.fetch_add(1, Ordering::Relaxed);
    }
    true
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
    let bitmap_bytes = (words * 8 * 3) as u64; // free bitmap + RAM bitmap + cached bitmap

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
    // SAFETY: third part of the same reserved region.
    let cached: &'static [AtomicU64] =
        unsafe { core::slice::from_raw_parts(bitmap_virt.as_ptr::<AtomicU64>().add(2 * words), words) };
    for w in cached { w.store(0, Ordering::Relaxed); }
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
    ALLOC.call_once(|| Frames { free, ram, total, cached });
}

/// Allocate `count` physically contiguous frames aligned to `align` frames. Frames are not
/// zeroed; callers that expose memory to user space must zero it.
pub fn alloc_frames(count: usize, align: usize) -> Option<PhysAddr> {
    if count == 1 && align <= 1 {
        return alloc_frame();
    }
    let f = frames();
    let run = f.free.claim_run(count, align.max(1)).or_else(|| {
        // Short of memory: this CPU's cached frames may be what the run needs.
        flush_cache();
        f.free.claim_run(count, align.max(1))
    });
    run.map(|i| PhysAddr::new(i as u64 * FRAME_SIZE))
}

/// Frames holding page tables (allocated outside any pool budget).
pub static TABLE_FRAMES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Return this CPU's cached frames to the bitmap.
fn flush_cache() {
    if !caching() {
        return;
    }
    let f = frames();
    let mut c = CACHES.borrow();
    for k in 0..c.len {
        set_cached(f, c.frames[k], false);
        f.free.free(c.frames[k]);
    }
    c.len = 0;
    CACHED[crate::cpu::current() as usize].store(0, Ordering::Relaxed);
}

pub fn alloc_frame() -> Option<PhysAddr> {
    let f = frames();
    if !caching() {
        return f.free.claim_one().map(|i| PhysAddr::new(i as u64 * FRAME_SIZE));
    }
    let cpu = crate::cpu::current() as usize;
    let mut c = CACHES.borrow();
    if c.len == 0 {
        while c.len < BATCH {
            let Some(i) = f.free.claim_one() else { break };
            let n = c.len;
            c.frames[n] = i;
            set_cached(f, i, true);
            c.len += 1;
        }
    }
    if c.len == 0 {
        return None;
    }
    c.len -= 1;
    CACHED[cpu].store(c.len, Ordering::Relaxed);
    set_cached(f, c.frames[c.len], false);
    Some(PhysAddr::new(c.frames[c.len] as u64 * FRAME_SIZE))
}

fn set_cached(f: &Frames, i: usize, on: bool) {
    let bit = 1u64 << (i % 64);
    if on { f.cached[i / 64].fetch_or(bit, Ordering::AcqRel); } else { f.cached[i / 64].fetch_and(!bit, Ordering::AcqRel); }
}

fn is_cached(f: &Frames, i: usize) -> bool {
    f.cached[i / 64].load(Ordering::Acquire) & (1 << (i % 64)) != 0
}

/// A frame freed while it is free already (in the bitmap or some CPU's cache) is a frame
/// two owners would get next: named and not freed again.
#[track_caller]
fn double_free(f: &Frames, i: usize) -> bool {
    if f.free.is_free(i) || is_cached(f, i) {
        let at = core::panic::Location::caller();
        crate::kprintln!("frames: frame {:#x} freed twice ({}:{}); left alone", i as u64 * FRAME_SIZE, at.file(), at.line());
        return true;
    }
    false
}

#[track_caller]
pub fn free_frames(start: PhysAddr, count: usize) {
    let f = frames();
    let first = (start.as_u64() / FRAME_SIZE) as usize;
    if count == 1 && caching() {
        debug_assert!(f.ram[first / 64] & (1 << (first % 64)) != 0, "freeing frame {first} that is not RAM");
        if double_free(f, first) {
            return;
        }
        let cpu = crate::cpu::current() as usize;
        let mut c = CACHES.borrow();
        if c.len == CACHE {
            // Full: hand the older half back to the bitmap.
            for k in 0..BATCH {
                set_cached(f, c.frames[k], false);
                let fresh = f.free.free(c.frames[k]);
                debug_assert!(fresh);
            }
            c.frames.copy_within(BATCH..CACHE, 0);
            c.len -= BATCH;
        }
        let n = c.len;
        c.frames[n] = first;
        set_cached(f, first, true);
        c.len += 1;
        CACHED[cpu].store(c.len, Ordering::Relaxed);
        return;
    }
    for i in first..first + count {
        debug_assert!(f.ram[i / 64] & (1 << (i % 64)) != 0, "freeing frame {i} that is not RAM");
        if double_free(f, i) {
            continue;
        }
        f.free.free(i);
    }
}

/// A free frame below 1 MiB (for the AP trampoline), straight from the bitmap.
pub fn alloc_low() -> Option<PhysAddr> {
    let f = frames();
    (1..256usize).find(|&i| i < f.free.frames() && f.free.claim(i)).map(|i| PhysAddr::new(i as u64 * FRAME_SIZE))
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
    let cached: usize = CACHED.iter().map(|n| n.load(Ordering::Relaxed)).sum();
    (f.free.free_count() + cached, f.total)
}
