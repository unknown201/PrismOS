//! prism-rt's small-block heap (user/prism-rt/src/small.rs), run on the host as it is: the
//! allocator under every native service, hammered from eight threads with every block's
//! contents checked.

#[path = "../../../user/prism-rt/src/small.rs"]
mod small;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use small::{Backing, CLASSES, Classes, MAX_SLABS, SLAB, SMALL_MAX, class_of, class_size};

/// The host's allocator as the big heap, and a region for the slabs taken from it once.
/// `slabs` is how many slabs the region may map before `map_slab` says no.
struct Host {
    base: usize,
    slabs: usize,
    mapped: AtomicUsize,
    /// Blocks out of the big heap right now, with their layouts (a free must match).
    big: Mutex<std::collections::HashMap<usize, Layout>>,
}

impl Host {
    fn new(slabs: usize) -> Host {
        // Address space for the whole region is not needed: slabs past `slabs` never map.
        let region = Layout::from_size_align(slabs.max(1) * SLAB, SMALL_MAX).unwrap();
        let base = unsafe { System.alloc(region) } as usize;
        assert!(base != 0);
        Host { base, slabs, mapped: AtomicUsize::new(0), big: Mutex::new(Default::default()) }
    }
}

impl Backing for Host {
    fn small_base(&self) -> usize {
        self.base
    }

    fn map_slab(&self, index: usize) -> bool {
        if index >= self.slabs {
            return false;
        }
        self.mapped.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn alloc_big(&self, layout: Layout) -> *mut u8 {
        // A zero-size layout still gets a block of its own (the system allocator may not).
        let real = Layout::from_size_align(layout.size().max(1), layout.align()).unwrap();
        let p = unsafe { System.alloc(real) };
        assert!(self.big.lock().unwrap().insert(p as usize, layout).is_none());
        p
    }

    unsafe fn free_big(&self, ptr: *mut u8, layout: Layout) {
        let was = self.big.lock().unwrap().remove(&(ptr as usize));
        assert_eq!(was, Some(layout), "the big heap got back a block it did not give, or with another layout");
        let real = Layout::from_size_align(layout.size().max(1), layout.align()).unwrap();
        unsafe { System.dealloc(ptr, real) };
    }
}

/// A cheap deterministic generator (the test must fail the same way twice).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Sizes around every class boundary, zero, and well into the big heap.
fn some_size(rng: &mut Rng) -> usize {
    match rng.below(10) {
        0 => 0,
        1..=5 => {
            let edge = 16usize << rng.below(CLASSES as u64 + 2);
            (edge as i64 + rng.below(5) as i64 - 2).max(0) as usize
        }
        6..=8 => rng.below(SMALL_MAX as u64 + 64) as usize,
        _ => rng.below(200_000) as usize,
    }
}

/// Alignments from 1 to 16384: below the block's size, above it, above the largest class.
fn some_align(rng: &mut Rng) -> usize {
    if rng.below(4) == 0 { 1 << rng.below(15) } else { 1 << rng.below(4) }
}

fn fill(p: *mut u8, len: usize, tag: u8) {
    for i in 0..len {
        unsafe { p.add(i).write(tag.wrapping_add(i as u8)) };
    }
}

fn check(p: *mut u8, len: usize, tag: u8, what: &str) {
    for i in 0..len {
        assert_eq!(unsafe { p.add(i).read() }, tag.wrapping_add(i as u8), "{what}: byte {i} of {len} changed");
    }
}

fn hammer(heap: &Classes<Host>, seed: u64, rounds: usize) {
    hammer_with(heap, seed, rounds, false)
}

/// The same with a cache of the thread's own, as every thread of a service has.
fn hammer_cached(heap: &Classes<Host>, seed: u64, rounds: usize) {
    hammer_with(heap, seed, rounds, true)
}

fn hammer_with(heap: &Classes<Host>, seed: u64, rounds: usize, cached: bool) {
    let mut cache = small::Cache::new();
    // Through the cache or past it: the two must mix (a thread without memory for a cache).
    let alloc = |cache: &mut small::Cache, layout| unsafe { if cached { heap.alloc_in(cache, layout) } else { heap.alloc(layout) } };
    let dealloc = |cache: &mut small::Cache, p, layout| unsafe { if cached { heap.dealloc_in(cache, p, layout) } else { heap.dealloc(p, layout) } };
    let realloc = |cache: &mut small::Cache, p, layout, size| unsafe { if cached { heap.realloc_in(cache, p, layout, size) } else { heap.realloc(p, layout, size) } };
    let mut rng = Rng(seed);
    let mut live: Vec<(*mut u8, Layout, u8)> = Vec::new();
    for round in 0..rounds {
        let tag = round as u8;
        match rng.below(if live.len() > 300 { 2 } else { 4 }) {
            // Free one, after checking nobody wrote into it.
            0 | 1 if !live.is_empty() => {
                let (p, layout, tag) = live.swap_remove(rng.below(live.len() as u64) as usize);
                check(p, layout.size(), tag, "before free");
                dealloc(&mut cache, p, layout);
            }
            // Resize one: within its class, to another class, to the big heap and back.
            2 if !live.is_empty() => {
                let i = rng.below(live.len() as u64) as usize;
                let (p, layout, old_tag) = live[i];
                let new_size = some_size(&mut rng);
                let q = realloc(&mut cache, p, layout, new_size);
                assert!(!q.is_null());
                assert_eq!(q as usize % layout.align(), 0, "realloc lost the alignment");
                check(q, layout.size().min(new_size), old_tag, "after realloc");
                fill(q, new_size, tag);
                live[i] = (q, Layout::from_size_align(new_size, layout.align()).unwrap(), tag);
            }
            _ => {
                let layout = Layout::from_size_align(some_size(&mut rng), some_align(&mut rng)).unwrap();
                let p = alloc(&mut cache, layout);
                assert!(!p.is_null());
                assert_eq!(p as usize % layout.align(), 0, "alloc ignored the alignment {}", layout.align());
                fill(p, layout.size(), tag);
                live.push((p, layout, tag));
            }
        }
    }
    for (p, layout, tag) in live {
        check(p, layout.size(), tag, "at the end");
        dealloc(&mut cache, p, layout);
    }
    heap.flush(&mut cache);
}

#[test]
fn eight_threads_with_caches_and_two_without_keep_every_block_intact() {
    let heap = std::sync::Arc::new(Classes::new(Host::new(4096)));
    let threads: Vec<_> = (0..10u64)
        .map(|t| {
            let heap = heap.clone();
            std::thread::spawn(move || if t < 8 { hammer_cached(&heap, 0xA5A5_5A5A ^ (t + 1) * 0x9E37_79B9, 80_000) } else { hammer(&heap, 77 + t, 40_000) })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    // Everything is free again and no slab changed its size: a second round needs no new slab.
    let before = heap.slabs_by_class();
    hammer_cached(&heap, 5, 20_000);
    assert_eq!(heap.slabs_by_class(), before);
}

#[test]
fn a_thread_that_only_frees_hands_its_blocks_on() {
    // Blocks allocated by one thread and freed by another (a reply built by a serve thread
    // and dropped by the event thread) come back to the first through the shared chains.
    let heap = Classes::new(Host::new(64));
    let (mut a, mut b) = (small::Cache::new(), small::Cache::new());
    let layout = Layout::from_size_align(48, 8).unwrap();
    for round in 0..200 {
        let blocks: Vec<*mut u8> = (0..500).map(|_| unsafe { heap.alloc_in(&mut a, layout) }).collect();
        assert!(blocks.iter().all(|p| !p.is_null()));
        let mut sorted = blocks.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 500, "round {round}: a block was given out twice");
        for p in blocks {
            unsafe { heap.dealloc_in(&mut b, p, layout) };
        }
    }
    // 500 blocks of 64 bytes go round: one slab holds 1024, and the freeing thread keeps
    // at most two batches back.
    assert!(heap.slabs_by_class()[2] <= 2, "{:?}", heap.slabs_by_class());
}

#[test]
fn classes_fit_size_and_alignment() {
    for (size, align, class) in [(0, 1, Some(0)), (1, 1, Some(0)), (16, 16, Some(0)), (17, 1, Some(1)), (24, 8, Some(1)), (8, 64, Some(2)),
                                 (4096, 8, Some(8)), (4097, 8, None), (64, 4096, Some(8)), (64, 8192, None), (100_000, 8, None)] {
        let got = class_of(Layout::from_size_align(size, align).unwrap());
        assert_eq!(got, class, "size {size} align {align}");
        if let Some(c) = got {
            assert!(class_size(c) >= size && class_size(c) >= align);
        }
    }
}

#[test]
fn eight_threads_keep_every_block_intact() {
    let heap = Arc::new(Classes::new(Host::new(1024)));
    let threads: Vec<_> = (0..8u64)
        .map(|t| {
            let heap = heap.clone();
            std::thread::spawn(move || hammer(&heap, 0x9E37_79B9_7F4A_7C15 ^ (t + 1) * 0x1234_5677, 60_000))
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert!(heap.backing().big.lock().unwrap().is_empty(), "big blocks were left behind");
    assert!(heap.backing().mapped.load(Ordering::Relaxed) > 0);
}

#[test]
fn blocks_pass_between_threads() {
    // Allocated on one thread, checked and freed on another (a reply built by a serve
    // thread and dropped by the event thread).
    let heap = Arc::new(Classes::new(Host::new(256)));
    let (tx, rx) = std::sync::mpsc::sync_channel::<(usize, Layout, u8)>(64);
    let producer = {
        let heap = heap.clone();
        std::thread::spawn(move || {
            let mut rng = Rng(7);
            for n in 0..40_000u32 {
                let layout = Layout::from_size_align(some_size(&mut rng), some_align(&mut rng)).unwrap();
                let p = unsafe { heap.alloc(layout) };
                fill(p, layout.size(), n as u8);
                tx.send((p as usize, layout, n as u8)).unwrap();
            }
        })
    };
    for (p, layout, tag) in rx {
        check(p as *mut u8, layout.size(), tag, "on the other thread");
        unsafe { heap.dealloc(p as *mut u8, layout) };
    }
    producer.join().unwrap();
    assert!(heap.backing().big.lock().unwrap().is_empty());
}

#[test]
fn freed_small_blocks_are_reused_and_slabs_stay_with_their_size() {
    let heap = Classes::new(Host::new(64));
    let layout = Layout::from_size_align(100, 8).unwrap();
    let blocks: Vec<*mut u8> = (0..2000).map(|_| unsafe { heap.alloc(layout) }).collect();
    let slabs = heap.slabs_by_class();
    assert_eq!(slabs[3], 2000usize.div_ceil(SLAB / 128), "128-byte blocks: {slabs:?}");
    assert_eq!(slabs.iter().sum::<usize>(), slabs[3]);
    for &p in &blocks {
        unsafe { heap.dealloc(p, layout) };
    }
    // The same memory serves the next burst: no slab more.
    let again: Vec<*mut u8> = (0..2000).map(|_| unsafe { heap.alloc(layout) }).collect();
    assert_eq!(heap.slabs_by_class(), slabs);
    let mut a: Vec<usize> = blocks.iter().map(|p| *p as usize).collect();
    let mut b: Vec<usize> = again.iter().map(|p| *p as usize).collect();
    a.sort_unstable();
    b.sort_unstable();
    assert_eq!(a, b);
    // Another size does not take it: it maps a slab of its own.
    let other = unsafe { heap.alloc(Layout::from_size_align(16, 8).unwrap()) };
    assert_eq!(heap.slabs_by_class()[0], 1);
    unsafe { heap.dealloc(other, Layout::from_size_align(16, 8).unwrap()) };
    for p in again {
        unsafe { heap.dealloc(p, layout) };
    }
    assert!(heap.backing().big.lock().unwrap().is_empty(), "small blocks never touch the big heap");
}

#[test]
fn a_full_region_falls_back_to_the_big_heap_and_frees_find_their_way() {
    // Two slabs only: the rest of the small requests come from the big heap, and each
    // free goes where its address says.
    let heap = Classes::new(Host::new(2));
    let layout = Layout::from_size_align(4096, 8).unwrap();
    let blocks: Vec<*mut u8> = (0..100).map(|_| unsafe { heap.alloc(layout) }).collect();
    assert!(blocks.iter().all(|p| !p.is_null()));
    let in_region = blocks.iter().filter(|p| (**p as usize).wrapping_sub(heap.backing().base) < 2 * SLAB).count();
    assert_eq!(in_region, 2 * SLAB / 4096);
    assert_eq!(heap.backing().big.lock().unwrap().len(), 100 - in_region);
    for (n, &p) in blocks.iter().enumerate() {
        fill(p, 4096, n as u8);
    }
    for (n, &p) in blocks.iter().enumerate() {
        check(p, 4096, n as u8, "fallback block");
        unsafe { heap.dealloc(p, layout) };
    }
    assert!(heap.backing().big.lock().unwrap().is_empty());
    assert!(MAX_SLABS * SLAB >= 1 << 30);
}

#[test]
fn realloc_moves_between_the_lists_and_the_big_heap_and_back() {
    let heap = Classes::new(Host::new(64));
    let mut layout = Layout::from_size_align(10, 8).unwrap();
    let mut p = unsafe { heap.alloc(layout) };
    fill(p, 10, 1);
    let mut kept = 10;
    for (n, &size) in [16usize, 17, 4096, 4097, 100_000, 4096, 33, 0, 5, 70_000, 16].iter().enumerate() {
        let q = unsafe { heap.realloc(p, layout, size) };
        assert!(!q.is_null());
        check(q, kept.min(size), n as u8 + 1, "across a realloc");
        if class_of(layout).is_some() && class_of(layout) == class_of(Layout::from_size_align(size, 8).unwrap()) {
            assert_eq!(q, p, "a block that still fits its class stays where it is");
        }
        fill(q, size, n as u8 + 2);
        kept = size;
        p = q;
        layout = Layout::from_size_align(size, 8).unwrap();
    }
    unsafe { heap.dealloc(p, layout) };
    assert!(heap.backing().big.lock().unwrap().is_empty());
}

#[test]
#[should_panic(expected = "freed as")]
fn a_small_block_freed_with_another_size_stops_the_program() {
    let heap = Classes::new(Host::new(4));
    let p = unsafe { heap.alloc(Layout::from_size_align(64, 8).unwrap()) };
    // A caller that frees it as a 5000-byte block: the address says it is a 64-byte one.
    unsafe { heap.dealloc(p, Layout::from_size_align(5000, 8).unwrap()) };
}

#[test]
#[should_panic(expected = "freed as")]
fn an_address_inside_a_block_is_not_a_block() {
    let heap = Classes::new(Host::new(4));
    let layout = Layout::from_size_align(64, 8).unwrap();
    let p = unsafe { heap.alloc(layout) };
    unsafe { heap.dealloc(p.add(8), layout) };
}
