//! Small blocks of the heap: a free list per power-of-two size, in a region of their own.
//!
//! The big heap (`mem::heap`) is a first-fit linked list behind one spin lock, and a free
//! walks it to keep it sorted. linuxd's serve threads, one per CPU, queued on that lock for
//! every String and Vec of every Linux call (a quarter of a node's CPUs in Frigate's soak
//! 80), and a holder that lost its CPU left the others spinning for milliseconds. Blocks up
//! to `SMALL_MAX` bytes now come from here: each size has a free list behind its own lock,
//! held for one pop or push.
//!
//! **Where the memory lives.** Small blocks never share memory with the big heap. They come
//! from a region of address space of their own, cut into slabs of `SLAB` bytes; a slab
//! belongs to one size from the moment it is mapped, and a table says which. A free
//! therefore knows what it was given from the address alone: inside the region it is a
//! small block of the slab's size, outside it is the big heap's. The caller's `Layout` is
//! only checked against that (a mismatch is a bug in the caller and panics), never trusted
//! to choose the list.
//!
//! **Growth.** A list that runs dry maps one more slab. Freed blocks go back to their
//! size's list and stay there: a slab is never unmapped, returned to the big heap or given
//! to another size, so a size keeps the memory of its busiest moment (rounded up to a
//! slab) for the life of the process. The region bounds the sum (`MAX_SLABS` slabs); when
//! it is full, or a slab cannot be mapped, small requests are served by the big heap
//! (correct, just slower), and their frees go back there because their addresses say so.
//!
//! **A cache per thread.** One lock per size was still one lock for every thread: with
//! Frigate's five cameras linuxd's serve threads spent half their time in `alloc_small`
//! and `dealloc` (0.56 of 1.19 cores, VM 126, 2026-11-15), the lists' cache lines passing
//! from CPU to CPU. A thread now keeps a few blocks of each size to itself (`Cache`) and
//! goes to the shared lists only for a whole batch at a time: a chain of `batch` blocks,
//! taken or given back with one lock and two writes. A thread that only frees (a reply
//! built by one thread and dropped by another) hands its blocks on a batch at a time.
//!
//! No dependencies beyond `core`, so the host tests (`tools/xtask/tests/heap_small.rs`) run
//! this file as it is.

use core::alloc::Layout;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

/// Block sizes: 16, 32, ... `SMALL_MAX`.
pub const SMALL_MIN_SHIFT: u32 = 4;
pub const SMALL_MAX: usize = 4096;
pub const CLASSES: usize = 9;
/// What a dry list maps at once: 4096 blocks of 16 bytes, 16 blocks of 4096.
pub const SLAB: usize = 64 << 10;
/// The region: 1 GiB of address space, mapped slab by slab.
pub const MAX_SLABS: usize = 16384;

/// What the small blocks are built on.
pub trait Backing {
    /// Where the small-block region begins (slab `i` is at `small_base() + i * SLAB`).
    /// Always the same value; aligned to `SMALL_MAX`.
    fn small_base(&self) -> usize;
    /// Make slab `index` (below `MAX_SLABS`) readable and writable. False: no memory.
    fn map_slab(&self, index: usize) -> bool;
    /// The big heap, for everything else.
    fn alloc_big(&self, layout: Layout) -> *mut u8;
    /// # Safety
    /// `ptr` came from `alloc_big` with `layout`.
    unsafe fn free_big(&self, ptr: *mut u8, layout: Layout);
}

/// A size's free list: the first free block, each holding the address of the next.
/// (A cache line to itself: the sizes do not share one.)
#[repr(align(64))]
struct List {
    locked: AtomicBool,
    head: UnsafeCell<*mut u8>,
}

// SAFETY (both): `head` is read and written only between `lock` and `unlock`, and the
// blocks it links belong to nobody else.
unsafe impl Sync for List {}
unsafe impl Send for List {}

impl List {
    const fn new() -> List {
        List { locked: AtomicBool::new(false), head: UnsafeCell::new(core::ptr::null_mut()) }
    }

    #[inline]
    fn lock(&self) {
        while self.locked.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
    }

    #[inline]
    fn unlock(&self) {
        self.locked.store(false, Ordering::Release);
    }
}

/// Blocks a thread keeps to itself, per size: a list like the shared one, and its length.
pub struct Cache {
    head: [*mut u8; CLASSES],
    count: [u32; CLASSES],
}

impl Cache {
    pub const fn new() -> Cache {
        Cache { head: [core::ptr::null_mut(); CLASSES], count: [0; CLASSES] }
    }
}

impl Default for Cache {
    fn default() -> Cache {
        Cache::new()
    }
}

/// Blocks that move between a thread's cache and the shared lists at once: a thread holds
/// at most twice this many of a size (128 KiB of the largest).
#[inline]
pub fn batch(class: usize) -> u32 {
    if class_size(class) <= 256 { 32 } else { 8 }
}

pub struct Classes<B> {
    backing: B,
    lists: [List; CLASSES],
    /// Whole batches: the first block of a chain of `batch` blocks, whose second word is
    /// the next chain's first block.
    chains: [List; CLASSES],
    /// Slabs handed out so far (some may have failed to map: their `owner` stays 0).
    slabs: AtomicUsize,
    /// Per slab: 0 = not a small-block slab (yet), else its size class + 1.
    owner: [AtomicU8; MAX_SLABS],
}

/// The size class of a layout, when it is a small one. Blocks of a class have the class's
/// size and are aligned to it, so one class fits both the size and the alignment.
#[inline]
pub fn class_of(layout: Layout) -> Option<usize> {
    let need = layout.size().max(layout.align()).max(1 << SMALL_MIN_SHIFT);
    if need > SMALL_MAX {
        return None;
    }
    Some((need.next_power_of_two().trailing_zeros() - SMALL_MIN_SHIFT) as usize)
}

#[inline]
pub fn class_size(class: usize) -> usize {
    1 << (class as u32 + SMALL_MIN_SHIFT)
}

impl<B: Backing> Classes<B> {
    pub const fn new(backing: B) -> Classes<B> {
        Classes {
            backing,
            lists: [const { List::new() }; CLASSES],
            chains: [const { List::new() }; CLASSES],
            slabs: AtomicUsize::new(0),
            owner: [const { AtomicU8::new(0) }; MAX_SLABS],
        }
    }

    pub fn backing(&self) -> &B {
        &self.backing
    }

    /// Take every list's lock (`mem::heap::freeze`): nothing is allocated or freed
    /// through them until `thaw`.
    pub fn freeze(&self) {
        for l in self.lists.iter().chain(&self.chains) {
            l.lock();
        }
    }

    /// Let the lists go again; in a forked child, whose copy of them was taken while
    /// they were held, this is what frees them.
    pub fn thaw(&self) {
        for l in self.lists.iter().chain(&self.chains) {
            l.unlock();
        }
    }

    /// The size class of the slab `ptr` lies in; None when it is not a small block.
    #[inline]
    fn slab_class(&self, ptr: *mut u8) -> Option<usize> {
        let offset = (ptr as usize).wrapping_sub(self.backing.small_base());
        if offset >= MAX_SLABS * SLAB {
            return None;
        }
        match self.owner[offset / SLAB].load(Ordering::Acquire) {
            0 => None,
            c => Some(c as usize - 1),
        }
    }

    /// Slabs mapped per size class (diagnostics).
    pub fn slabs_by_class(&self) -> [usize; CLASSES] {
        let mut out = [0; CLASSES];
        for i in 0..self.slabs.load(Ordering::Relaxed).min(MAX_SLABS) {
            if let c @ 1.. = self.owner[i].load(Ordering::Relaxed) {
                out[c as usize - 1] += 1;
            }
        }
        out
    }

    fn alloc_small(&self, class: usize) -> *mut u8 {
        let list = &self.lists[class];
        list.lock();
        // SAFETY: the list is locked; a free block holds the next free block's address.
        let head = unsafe { *list.head.get() };
        if !head.is_null() {
            unsafe { *list.head.get() = head.cast::<*mut u8>().read() };
            list.unlock();
            return head;
        }
        list.unlock();
        // Dry: one more slab, cut into blocks. The list is not locked while it is mapped
        // (a few syscalls); two threads that find it dry at once each bring a slab.
        let index = self.slabs.fetch_add(1, Ordering::AcqRel);
        if index >= MAX_SLABS {
            self.slabs.store(MAX_SLABS, Ordering::Release);
            return core::ptr::null_mut();
        }
        if !self.backing.map_slab(index) {
            return core::ptr::null_mut();
        }
        let size = class_size(class);
        let slab = (self.backing.small_base() + index * SLAB) as *mut u8;
        // Before any block of it can be freed: the slab is this class's.
        self.owner[index].store(class as u8 + 1, Ordering::Release);
        // The first block is the caller's; the others are linked up, then put on the list.
        let count = SLAB / size;
        for i in 1..count {
            let next = if i + 1 < count { unsafe { slab.add((i + 1) * size) } } else { core::ptr::null_mut() };
            // SAFETY: block i lies in the slab just mapped, aligned to `size` >= 16.
            unsafe { slab.add(i * size).cast::<*mut u8>().write(next) };
        }
        list.lock();
        // SAFETY: the list is locked; the slab's last block takes the old head.
        unsafe {
            slab.add((count - 1) * size).cast::<*mut u8>().write(*list.head.get());
            *list.head.get() = slab.add(size);
        }
        list.unlock();
        slab
    }

    /// A block of `class` for the thread whose cache this is.
    fn alloc_cached(&self, cache: &mut Cache, class: usize) -> *mut u8 {
        let head = cache.head[class];
        if !head.is_null() {
            // SAFETY: a cached block is free and holds the next cached block's address.
            cache.head[class] = unsafe { head.cast::<*mut u8>().read() };
            cache.count[class] -= 1;
            return head;
        }
        // Empty: a whole chain, when there is one. Its first block is the caller's.
        let chains = &self.chains[class];
        chains.lock();
        // SAFETY: the list is locked; a chain's first block holds the next chain in its second word.
        let chain = unsafe { *chains.head.get() };
        if !chain.is_null() {
            unsafe { *chains.head.get() = chain.cast::<*mut u8>().add(1).read() };
        }
        chains.unlock();
        if !chain.is_null() {
            // SAFETY: the chain is ours now: `batch` blocks, the last one's link null.
            cache.head[class] = unsafe { chain.cast::<*mut u8>().read() };
            cache.count[class] = batch(class) - 1;
            return chain;
        }
        // No chain: loose blocks (a slab's, cut up not long ago), a batch of them at once.
        let list = &self.lists[class];
        list.lock();
        // SAFETY: the list is locked; each free block holds the next one's address.
        let first = unsafe { *list.head.get() };
        let (mut last, mut taken) = (first, 0);
        if !first.is_null() {
            taken = 1;
            while taken < batch(class) {
                let next = unsafe { last.cast::<*mut u8>().read() };
                if next.is_null() {
                    break;
                }
                last = next;
                taken += 1;
            }
            unsafe {
                *list.head.get() = last.cast::<*mut u8>().read();
                last.cast::<*mut u8>().write(core::ptr::null_mut());
            }
        }
        list.unlock();
        if first.is_null() {
            return self.alloc_small(class);
        }
        // SAFETY: `first` to `last` are ours, linked, ending in null.
        cache.head[class] = unsafe { first.cast::<*mut u8>().read() };
        cache.count[class] = taken - 1;
        first
    }

    /// A block of `class` back from the thread whose cache this is.
    fn dealloc_cached(&self, cache: &mut Cache, class: usize, ptr: *mut u8) {
        // SAFETY: the block is the caller's to give back, at least 16 bytes.
        unsafe { ptr.cast::<*mut u8>().write(cache.head[class]) };
        cache.head[class] = ptr;
        cache.count[class] += 1;
        let batch = batch(class);
        if cache.count[class] < 2 * batch {
            return;
        }
        // Twice a batch: the newer half goes to the shared chains as one.
        let chain = cache.head[class];
        let mut last = chain;
        for _ in 1..batch {
            // SAFETY: the cache holds at least `2 * batch` linked blocks.
            last = unsafe { last.cast::<*mut u8>().read() };
        }
        unsafe {
            cache.head[class] = last.cast::<*mut u8>().read();
            last.cast::<*mut u8>().write(core::ptr::null_mut());
        }
        cache.count[class] -= batch;
        let chains = &self.chains[class];
        chains.lock();
        // SAFETY: the list is locked; the chain's first block takes the old head in its second word.
        unsafe {
            chain.cast::<*mut u8>().add(1).write(*chains.head.get());
            *chains.head.get() = chain;
        }
        chains.unlock();
    }

    /// Everything a cache holds goes back to the shared lists (its thread ends).
    pub fn flush(&self, cache: &mut Cache) {
        for class in 0..CLASSES {
            let first = core::mem::replace(&mut cache.head[class], core::ptr::null_mut());
            cache.count[class] = 0;
            if first.is_null() {
                continue;
            }
            let mut last = first;
            loop {
                // SAFETY: the cache's blocks are linked and end in null.
                let next = unsafe { last.cast::<*mut u8>().read() };
                if next.is_null() {
                    break;
                }
                last = next;
            }
            let list = &self.lists[class];
            list.lock();
            // SAFETY: the list is locked; the last block takes the old head.
            unsafe {
                last.cast::<*mut u8>().write(*list.head.get());
                *list.head.get() = first;
            }
            list.unlock();
        }
    }

    /// `alloc` for a thread with a cache.
    ///
    /// # Safety
    /// As `GlobalAlloc::alloc`; `cache` is the calling thread's own.
    pub unsafe fn alloc_in(&self, cache: &mut Cache, layout: Layout) -> *mut u8 {
        if let Some(class) = class_of(layout) {
            let p = self.alloc_cached(cache, class);
            if !p.is_null() {
                return p;
            }
        }
        self.backing.alloc_big(layout)
    }

    /// `dealloc` for a thread with a cache.
    ///
    /// # Safety
    /// As `GlobalAlloc::dealloc`; `cache` is the calling thread's own.
    pub unsafe fn dealloc_in(&self, cache: &mut Cache, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let Some(class) = self.slab_class(ptr) else {
            // SAFETY: not a small block, so it came from the big heap with this layout.
            return unsafe { self.backing.free_big(ptr, layout) };
        };
        let size = class_size(class);
        if class_of(layout) != Some(class) || !(ptr as usize - self.backing.small_base()).is_multiple_of(size) {
            panic!("heap: a {size}-byte block at {ptr:p} freed as {} bytes aligned {}", layout.size(), layout.align());
        }
        self.dealloc_cached(cache, class, ptr);
    }

    /// `realloc` for a thread with a cache.
    ///
    /// # Safety
    /// As `GlobalAlloc::realloc`; `cache` is the calling thread's own.
    pub unsafe fn realloc_in(&self, cache: &mut Cache, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller vouches for `new_size` with the old alignment.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        if let Some(class) = self.slab_class(ptr)
            && class_of(new_layout) == Some(class)
        {
            return ptr;
        }
        // SAFETY: the caller's contract; the old block is valid for `layout.size()` bytes.
        unsafe {
            let new = self.alloc_in(cache, new_layout);
            if !new.is_null() {
                core::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
                self.dealloc_in(cache, ptr, layout);
            }
            new
        }
    }

    /// # Safety
    /// As `GlobalAlloc::alloc`.
    pub unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if let Some(class) = class_of(layout) {
            let p = self.alloc_small(class);
            if !p.is_null() {
                return p;
            }
            // The region is full or a slab could not be had: the big heap serves it.
        }
        self.backing.alloc_big(layout)
    }

    /// # Safety
    /// As `GlobalAlloc::dealloc`.
    pub unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        // The address says which heap the block is from, not the layout.
        let Some(class) = self.slab_class(ptr) else {
            // SAFETY: not a small block, so `alloc` got it from the big heap with this layout.
            return unsafe { self.backing.free_big(ptr, layout) };
        };
        let size = class_size(class);
        // A layout of another size, or an address that is not the start of a block, is the
        // caller freeing something it was never given this way: stop here, with the facts,
        // rather than link a wrong block into a list.
        if class_of(layout) != Some(class) || !(ptr as usize - self.backing.small_base()).is_multiple_of(size) {
            panic!("heap: a {size}-byte block at {ptr:p} freed as {} bytes aligned {}", layout.size(), layout.align());
        }
        let list = &self.lists[class];
        list.lock();
        // SAFETY: the list is locked; the block is the caller's to give back, >= 16 bytes.
        unsafe {
            ptr.cast::<*mut u8>().write(*list.head.get());
            *list.head.get() = ptr;
        }
        list.unlock();
    }

    /// # Safety
    /// As `GlobalAlloc::realloc`.
    pub unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller vouches for `new_size` with the old alignment.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // A small block that still fits its size stays where it is (a Vec or String growing
        // within one power of two).
        if let Some(class) = self.slab_class(ptr)
            && class_of(new_layout) == Some(class)
        {
            return ptr;
        }
        // SAFETY: the caller's contract; the old block is valid for `layout.size()` bytes.
        unsafe {
            let new = self.alloc(new_layout);
            if !new.is_null() {
                core::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
            new
        }
    }
}
