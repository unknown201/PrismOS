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

pub struct Classes<B> {
    backing: B,
    lists: [List; CLASSES],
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
            slabs: AtomicUsize::new(0),
            owner: [const { AtomicU8::new(0) }; MAX_SLABS],
        }
    }

    pub fn backing(&self) -> &B {
        &self.backing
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
