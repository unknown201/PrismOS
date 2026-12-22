//! Memory: frame allocation from the process's pool, mapping, and a simple virtual
//! address allocator for this process.

use core::sync::atomic::{AtomicU64, Ordering};

use prism_abi::{CapSlot, PAGE_SIZE, Result, Rights, Syscall, slots};

use crate::sys::*;

/// Start of the region `prism-rt` hands out for mappings. Program images live far below;
/// stacks and IPC pages far above.
const VA_BASE: u64 = 0x0000_1000_0000_0000;
/// End of that region: the heap's range starts here (`heap::HEAP_BASE`).
const VA_END: u64 = 0x0000_2000_0000_0000;
/// Where the cursor goes back to once it reaches `VA_END`. The first lap starts at
/// `VA_BASE`, where a service maps what it keeps for its whole life (device rings,
/// registers); later laps leave that half alone and reuse only the upper half, which by
/// then holds little but what was mapped and unmapped long ago.
const VA_WRAP: u64 = VA_BASE + (VA_END - VA_BASE) / 2;
static NEXT_VA: AtomicU64 = AtomicU64::new(VA_BASE);
/// Times the cursor went back to `VA_WRAP` (diagnostics).
pub static VA_LAPS: AtomicU64 = AtomicU64::new(0);

/// Reserve `pages` pages of virtual address space. Addresses come back only after the
/// cursor has gone through the whole upper half of the region (8 TiB) since they were
/// handed out; a long-lived mapping can still be there then, so map what this returns
/// with [`map_anywhere`], which tries the next range when the kernel says the pages are
/// taken. (A cursor that never wrapped ran into the heap after some days of netd mapping
/// clients' buffers: heap growth then failed and netd panicked, VM 136 2026-12-12.)
pub fn reserve_va(pages: u64) -> u64 {
    // Leave a guard page between regions.
    let size = (pages + 1) * PAGE_SIZE;
    let mut cur = NEXT_VA.load(Ordering::Relaxed);
    loop {
        let start = if cur.checked_add(size).is_none_or(|end| end > VA_END) { VA_WRAP } else { cur };
        match NEXT_VA.compare_exchange_weak(cur, start + size, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => {
                if start != cur {
                    VA_LAPS.fetch_add(1, Ordering::Relaxed);
                }
                return start;
            }
            Err(now) => cur = now,
        }
    }
}

/// Move the cursor to `pages` pages before the end of the region, so that a test sees it
/// wrap within a few reservations (`hello --va-wrap`). Returns the end of the region.
#[doc(hidden)]
pub fn va_near_end(pages: u64) -> u64 {
    NEXT_VA.store(VA_END - pages * PAGE_SIZE, Ordering::Relaxed);
    VA_END
}

/// Map `count` pages of `frame` from page `offset` into this process at an address from
/// [`reserve_va`], moving on past any range that is still taken. Returns the address.
pub fn map_anywhere(frame: CapSlot, rights: Rights, offset: u64, count: u64) -> Result<u64> {
    // Each try moves the cursor by the size asked for, so a taken range is passed in a
    // few tries; the bound only stops a loop on a region that is full.
    for _ in 0..4096 {
        let va = reserve_va(count);
        match map_into(0, frame, va, rights, offset, count) {
            Err(prism_abi::Error::AlreadyMapped) => continue,
            r => return r.map(|()| va),
        }
    }
    Err(prism_abi::Error::OutOfMemory)
}

/// Allocate `pages` frames from the pool in `pool_slot`. Returns the Frame cap slot.
pub fn alloc_frames_from(pool_slot: CapSlot, pages: u64, align_pages: u64) -> Result<CapSlot> {
    check(syscall3(Syscall::MemAlloc, pool_slot as u64, pages, align_pages)).map(|v| v as CapSlot)
}

/// A budget of `pages` inside `pool` (it also draws on `pool`); returns its capability.
pub fn pool_split(pool: CapSlot, pages: u64) -> Result<CapSlot> {
    check(syscall2(Syscall::PoolSplit, pool as u64, pages)).map(|v| v as CapSlot)
}

/// Frames left in a budget.
pub fn pool_remaining_in(pool: CapSlot) -> Result<u64> {
    check(syscall1(Syscall::PoolInfo, pool as u64))
}

pub fn alloc_frames(pages: u64) -> Result<CapSlot> {
    alloc_frames_from(slots::MEMORY_POOL, pages, 1)
}

/// This process's map, unmap (eager and lazy) and protect calls (diagnostics: a service
/// can print them to see what its memory work costs in kernel entries).
pub static CALLS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// Map `count` pages of `frame` (starting at page `offset`) into `process` (0 = self).
pub fn map_into(
    process: CapSlot,
    frame: CapSlot,
    vaddr: u64,
    rights: Rights,
    offset: u64,
    count: u64,
) -> Result<()> {
    CALLS[0].fetch_add(1, Ordering::Relaxed);
    check(syscall6(
        Syscall::MemMap,
        process as u64,
        frame as u64,
        vaddr,
        rights.bits() as u64,
        offset,
        count,
    ))
    .map(|_| ())
}

pub fn unmap_from(process: CapSlot, vaddr: u64, count: u64) -> Result<()> {
    // The lazy flag is the fourth argument: syscall3 left r10 as it was, and the kernel
    // read whatever it held (an unmap that was meant to wait for every CPU sometimes did not).
    CALLS[1].fetch_add(1, Ordering::Relaxed);
    check(syscall4(Syscall::MemUnmap, process as u64, vaddr, count, 0)).map(|_| ())
}

/// Take access away from `count` mapped pages at `vaddr` in `process` (0: this one),
/// keeping only `rights`. With `lazy`, other CPUs keep the old access until `flush`.
pub fn protect(process: CapSlot, vaddr: u64, count: u64, rights: Rights, lazy: bool) -> Result<()> {
    CALLS[3].fetch_add(1, Ordering::Relaxed);
    check(syscall5(Syscall::MemProtect, process as u64, vaddr, count, rights.bits() as u64, lazy as u64)).map(|_| ())
}

/// Make every lazy `protect` and `unmap_lazy` of `process` take effect on every CPU.
pub fn flush(process: CapSlot) -> Result<()> {
    check(syscall1(Syscall::MemFlush, process as u64)).map(|_| ())
}

/// Unmap without waiting for other CPUs to drop the pages from their TLBs: for a range
/// this process will not touch again before it is mapped anew (the kernel flushes before
/// that). The frames are released in batches.
pub fn unmap_lazy(process: CapSlot, vaddr: u64, count: u64) -> Result<()> {
    CALLS[2].fetch_add(1, Ordering::Relaxed);
    check(syscall4(Syscall::MemUnmap, process as u64, vaddr, count, 1)).map(|_| ())
}

/// What `process`'s page tables map at `vaddr`: (physical address, rights).
pub fn query(process: CapSlot, vaddr: u64) -> Result<(u64, Rights)> {
    let (r, rights) = syscall2_2(Syscall::MemQuery, process as u64, vaddr);
    check(r).map(|phys| (phys, Rights::from_bits_truncate(rights as u32)))
}

/// Page-table bits of `count` (1..=64) pages of `process` (0 = this process) from the
/// page-aligned `vaddr`: (present, accessed, dirty) masks, bit i = page i. Read only.
pub fn scan(process: CapSlot, vaddr: u64, count: u64) -> Result<(u64, u64, u64)> {
    let ret: i64;
    let (present, accessed, dirty): (u64, u64, u64);
    // SAFETY: the kernel reads three arguments and writes rax, rdx, rsi and r8.
    unsafe {
        core::arch::asm!("syscall", inlateout("rax") Syscall::MemScan as u64 as i64 => ret,
             in("rdi") process as u64, inlateout("rsi") vaddr => accessed,
             inlateout("rdx") count => present, out("r8") dirty,
             out("rcx") _, out("r11") _, options(nostack));
    }
    check(ret).map(|_| (present, accessed, dirty))
}

/// An anonymous memory object of `pages` 4 KiB pages charged to `pool` page by page as
/// they are first touched; map it with `map_into` (lazily: the kernel fills pages on
/// fault). Returns its capability.
pub fn anon_create(pool: CapSlot, pages: u64) -> Result<CapSlot> {
    check(syscall2(Syscall::AnonCreate, pool as u64, pages)).map(|v| v as CapSlot)
}

/// Free `count` pages of `anon` from page `first` (none of them may be mapped any more:
/// `Busy` until the unmaps' shootdowns, `flush`, have run). Returns the pages freed.
pub fn anon_decommit(anon: CapSlot, first: u64, count: u64) -> Result<u64> {
    check(syscall4(Syscall::AnonDecommit, anon as u64, first, count, 0))
}

/// `MADV_DONTNEED`: free `count` pages of `anon` from page `first` although they may be
/// mapped (their entries are cleared in every mapping). They read zero when touched
/// again; a page shared with a clone since a fork leaves this object only.
pub fn anon_dontneed(anon: CapSlot, first: u64, count: u64) -> Result<u64> {
    check(syscall4(Syscall::AnonDecommit, anon as u64, first, count, 1))
}

/// Copy the pages `src` holds in [first, first + count) into `dst` (count <= 4096).
/// Returns the pages copied.
pub fn anon_copy(dst: CapSlot, src: CapSlot, first: u64, count: u64) -> Result<u64> {
    check(syscall4(Syscall::AnonCopy, dst as u64, src as u64, first, count))
}

/// What an anonymous memory object holds (`anon_stats`).
#[derive(Clone, Copy, Debug, Default)]
pub struct AnonStats {
    /// Pages present.
    pub present: u64,
    /// Of them, pages shared with another object (since a clone).
    pub shared: u64,
    /// Pages counted once over all holders, in 1/1024 page.
    pub proportional: u64,
    /// Pages the object spans.
    pub pages: u64,
    /// Pages filled by kernel faults and copied by copy-on-write faults since boot (all
    /// objects).
    pub fills: u64,
    pub copies: u64,
}

pub fn anon_stats(anon: CapSlot) -> Result<AnonStats> {
    let ret: i64;
    let (shared, prop, pages, counters): (u64, u64, u64, u64);
    // SAFETY: the kernel reads one argument and writes rax, rdx, rsi, r8 and r9.
    unsafe {
        core::arch::asm!("syscall", inlateout("rax") Syscall::AnonStats as u64 as i64 => ret,
             in("rdi") anon as u64, out("rdx") shared, out("rsi") prop, out("r8") pages, out("r9") counters,
             out("rcx") _, out("r11") _, options(nostack));
    }
    check(ret).map(|present| AnonStats { present, shared, proportional: prop, pages, fills: counters & 0xFFFF_FFFF, copies: counters >> 32 })
}

/// Put `count` pages of `frame` from its page `frame_page` into `anon` at page `first`,
/// shared with the frame (a private file mapping): read-only, copied on write.
pub fn anon_attach(anon: CapSlot, first: u64, frame: CapSlot, frame_page: u64, count: u64) -> Result<u64> {
    check(syscall5(Syscall::AnonAttach, anon as u64, first, frame as u64, frame_page, count))
}

/// Make `len` bytes at `vaddr` in `process` (0 = this one) present, writable when
/// `write`, before touching them: an anonymous object out of memory is an error here
/// instead of a fault.
pub fn touch(process: CapSlot, vaddr: u64, len: u64, write: bool) -> Result<()> {
    check(syscall4(Syscall::MemTouch, process as u64, vaddr, len, write as u64)).map(|_| ())
}

/// A fork's snapshot of `anon`: a new object sharing its pages copy-on-write (a write
/// by either side copies the 4 KiB written). Returns (its capability, pages shared).
pub fn anon_clone(anon: CapSlot) -> Result<(CapSlot, u64)> {
    let (r, shared) = syscall1_2(Syscall::AnonClone, anon as u64);
    check(r).map(|slot| (slot as CapSlot, shared))
}

/// (physical address, frame count) of a Frame/DeviceMemory capability.
pub fn frame_info(frame: CapSlot) -> Result<(u64, u64)> {
    let (r, count) = syscall1_2(Syscall::MemInfo, frame as u64);
    check(r).map(|phys| (phys, count))
}

/// Pages `first..first + pages` of `frame` as a frame capability of their own, with at most
/// `rights` (and never more than `frame`'s): what maps through it reaches only those pages.
pub fn frame_sub(frame: CapSlot, first: u64, pages: u64, rights: Rights) -> Result<CapSlot> {
    check(syscall4(Syscall::FrameSub, frame as u64, first, pages, rights.bits() as u64)).map(|v| v as CapSlot)
}

/// Frames still available in this process's memory pool.
pub fn pool_remaining() -> Result<u64> {
    check(syscall1(Syscall::PoolInfo, slots::MEMORY_POOL as u64))
}

/// (remaining pages, original budget pages). Older callers still use PoolInfo's
/// first return word; the second word lets personalities report a real budget.
pub fn pool_info() -> Result<(u64, u64)> {
    pool_info_in(slots::MEMORY_POOL)
}

/// `pool_info` of a budget the caller holds.
pub fn pool_info_in(pool: CapSlot) -> Result<(u64, u64)> {
    let (remaining, limit) = syscall1_2(Syscall::PoolInfo, pool as u64);
    check(remaining).map(|remaining| (remaining, limit))
}

/// Wrap an MMIO range (e.g. a PCI BAR) as a DeviceMemory capability. Needs IRQ_CONTROL.
pub fn devmem_create(phys: u64, pages: u64) -> Result<CapSlot> {
    check(syscall3(Syscall::DevMemCreate, slots::IRQ_CONTROL as u64, phys, pages)).map(|v| v as CapSlot)
}

/// Allocate fresh zeroed memory and map it read-write into this process. Returns
/// (frame cap, virtual address).
pub fn alloc_mapped(pages: u64) -> Result<(CapSlot, u64)> {
    alloc_mapped_from(slots::MEMORY_POOL, pages)
}

/// Like `alloc_mapped`, charged to `pool`.
pub fn alloc_mapped_from(pool: CapSlot, pages: u64) -> Result<(CapSlot, u64)> {
    let frame = alloc_frames_from(pool, pages, 1)?;
    match map_anywhere(frame, Rights::RW, 0, pages) {
        Ok(va) => Ok((frame, va)),
        Err(e) => {
            let _ = crate::cap::delete(frame);
            Err(e)
        }
    }
}

/// Map an existing frame capability into this process with the given rights.
pub fn map_frame(frame: CapSlot, pages: u64, rights: Rights) -> Result<u64> {
    map_anywhere(frame, rights, 0, pages)
}

pub mod heap {
    //! A growing heap: a reserved virtual range that is backed by frames on demand. The
    //! allocator is a linked-list heap over that range; when an allocation fails, the next
    //! chunk of the range is mapped and the heap extended (chunks are contiguous, so one
    //! allocator region suffices).
    //!
    //! Blocks up to 4096 bytes do not go through that list: `crate::small` keeps a free
    //! list per size, in a region of its own after the heap's range.

    use core::alloc::{GlobalAlloc, Layout};

    use linked_list_allocator::Heap;
    use prism_abi::{PAGE_SIZE, Rights};
    use spin::Mutex;

    /// Start of the heap range (below the stacks and IPC pages, above program images).
    const HEAP_BASE: u64 = 0x0000_2000_0000_0000;
    /// Maximum heap per process (a reservation of address space; frames come as it
    /// grows). linuxd holds the file systems and images of every Linux process on the
    /// node, so this is generous.
    const HEAP_MAX: u64 = 2 << 30;
    const CHUNK: u64 = 256 << 10;

    struct State {
        heap: Heap,
        mapped: u64,
    }

    /// For a test (`hello --heap-partial`): the heap gets this many more frames and then
    /// none, as when the budget runs out; `u64::MAX` (the default) is no limit.
    #[doc(hidden)]
    pub static STARVE_AFTER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);

    /// Back `pages` pages at `va` (a range of the heap's own) with fresh frames, in runs
    /// as long as memory has them, down to single frames. False when memory runs out.
    ///
    /// The caller counts the range as mapped only when all of it is, and asks again
    /// for the same range later. So a call that ran out part-way has left its first
    /// pages mapped, and the next one must carry on behind them: mapping over them is
    /// refused by the kernel (`AlreadyMapped`), and before this was handled a process
    /// that had once run out of memory in the middle of a chunk could never grow its
    /// heap again, however much memory came back, and lost a frame at every try.
    /// A call of `map_fresh` ended for want of memory, perhaps with part of its range mapped.
    static UNFINISHED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

    fn map_fresh(va: u64, pages: u64) -> bool {
        use core::sync::atomic::Ordering;
        let mut done = 0u64;
        let mut run = pages;
        // Once a call has ended part-way, a later one looks before it maps: mapping over
        // the pages that are there is refused and handled below, but the kernel writes a
        // line each time, and a process short of memory comes here again and again.
        let careful = UNFINISHED.load(Ordering::Relaxed);
        while done < pages {
            // (A test's limit: as if memory ran out after that many more frames.)
            let allowed = STARVE_AFTER.load(Ordering::Relaxed);
            if allowed == 0 {
                UNFINISHED.store(true, Ordering::Relaxed);
                return false;
            }
            let mut n = (pages - done).min(run).min(allowed);
            if careful {
                let Ok((present, _, _)) = super::scan(0, va + done * PAGE_SIZE, (pages - done).min(64)) else { return false };
                if present & 1 != 0 {
                    done += (present.trailing_ones() as u64).min(pages - done);
                    continue;
                }
                // Up to the first page that is there, or as far as the look went.
                n = n.min(if present != 0 { present.trailing_zeros() as u64 } else { 64 });
            }
            let frame = match super::alloc_frames(n) {
                Ok(frame) => frame,
                Err(_) if run > 1 => {
                    run /= 2;
                    continue;
                }
                Err(_) => {
                    UNFINISHED.store(true, Ordering::Relaxed);
                    return false;
                }
            };
            match super::map_into(0, frame, va + done * PAGE_SIZE, Rights::RW, 0, n) {
                Ok(()) => {
                    done += n;
                    if allowed != u64::MAX {
                        STARVE_AFTER.fetch_sub(n, Ordering::Relaxed);
                    }
                }
                Err(e) => {
                    // Nothing of this frame was mapped (the kernel maps all or nothing).
                    let _ = crate::cap::delete(frame);
                    if e != prism_abi::Error::AlreadyMapped {
                        return false;
                    }
                    // Pages of an earlier, unfinished call: step over those that are
                    // there, or map only up to the first of them.
                    let Ok((present, _, _)) = super::scan(0, va + done * PAGE_SIZE, (pages - done).min(64)) else { return false };
                    if present & 1 != 0 {
                        done += (present.trailing_ones() as u64).min(pages - done);
                    } else if present != 0 {
                        run = present.trailing_zeros() as u64;
                    } else if n > 64 {
                        // The taken page is further on than a scan sees: go there in
                        // steps of that size.
                        run = 64;
                    } else {
                        // Refused, and none of these pages is there: not ours to solve.
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Map `bytes` more at the end of the range. Returns false when out of memory.
    fn grow(st: &mut State, bytes: u64) -> bool {
        let want = bytes.div_ceil(CHUNK) * CHUNK;
        if st.mapped + want > HEAP_MAX {
            return false;
        }
        let pages = want / PAGE_SIZE;
        let va = HEAP_BASE + st.mapped;
        // The heap needs the chunk contiguous in its own address space only: when one
        // physical run of that size is not to be had (free memory fragments as processes
        // come and go), map it from smaller runs, down to single frames.
        if !map_fresh(va, pages) {
            return false;
        }
        if st.mapped == 0 {
            // SAFETY: the range [va, va + want) was just mapped writable for us.
            unsafe { st.heap.init(va as *mut u8, want as usize) };
        } else {
            // SAFETY: the new chunk directly follows the current heap region.
            unsafe { st.heap.extend(want as usize) };
        }
        st.mapped += want;
        true
    }

    /// The big heap: the linked list and how much of its range is mapped.
    struct Linked(Mutex<State>);

    // Slabs are mapped sixteen at a time (1 MiB): one frame capability per group
    // instead of one per slab (a process's capability table is not endless).
    const GROUP: usize = 16;
    /// Which groups of slabs are mapped, a bit each.
    static MAPPED: Mutex<[u64; crate::small::MAX_SLABS / GROUP / 64]> = Mutex::new([0; crate::small::MAX_SLABS / GROUP / 64]);

    /// The small blocks' region, after the big heap's range.
    const SMALL_BASE: u64 = HEAP_BASE + (4 << 30);

    impl crate::small::Backing for Linked {
        fn small_base(&self) -> usize {
            SMALL_BASE as usize
        }

        fn map_slab(&self, index: usize) -> bool {
            let group = index / GROUP;
            let mut mapped = MAPPED.lock();
            if mapped[group / 64] & 1 << (group % 64) != 0 {
                return true;
            }
            let pages = (GROUP * crate::small::SLAB) as u64 / PAGE_SIZE;
            let va = SMALL_BASE + (group * GROUP * crate::small::SLAB) as u64;
            if !map_fresh(va, pages) {
                return false;
            }
            mapped[group / 64] |= 1 << (group % 64);
            true
        }

        fn alloc_big(&self, layout: Layout) -> *mut u8 {
            let mut st = self.0.lock();
            loop {
                if let Ok(p) = st.heap.allocate_first_fit(layout) {
                    return p.as_ptr();
                }
                let need = (layout.size() as u64 + layout.align() as u64).max(CHUNK);
                if !grow(&mut st, need) {
                    return core::ptr::null_mut();
                }
            }
        }

        unsafe fn free_big(&self, ptr: *mut u8, layout: Layout) {
            if let Some(nn) = core::ptr::NonNull::new(ptr) {
                // SAFETY: ptr came from allocate_first_fit with this layout.
                unsafe { self.0.lock().heap.deallocate(nn, layout) };
            }
        }
    }

    struct GrowHeap(crate::small::Classes<Linked>);

    /// See that the big heap has `bytes` free, growing it if it must. False when it has
    /// not and there is no memory to grow it: the caller should take on nothing that
    /// needs lasting memory, and what is free serves the allocations that cannot fail.
    /// (A block of any size comes from the big heap when no slab can be had.)
    /// `grow` false: only look (a caller that was just refused does not ask the kernel
    /// again at every step).
    pub fn spare(bytes: usize, grow_it: bool) -> bool {
        let mut st = HEAP.0.backing().0.lock();
        loop {
            if st.mapped != 0 && st.heap.free() >= bytes {
                return true;
            }
            if !grow_it || !grow(&mut st, CHUNK) {
                return false;
            }
        }
    }

    #[global_allocator]
    static HEAP: GrowHeap = GrowHeap(crate::small::Classes::new(Linked(Mutex::new(State {
        heap: Heap::empty(),
        mapped: 0,
    }))));

    /// The big heap: (bytes mapped, bytes of them free). Mapped memory is never given
    /// back, so the difference is what the process uses now and `mapped` its high mark.
    pub fn big_heap() -> (u64, u64) {
        let st = HEAP.0.backing().0.lock();
        (st.mapped, if st.mapped == 0 { 0 } else { st.heap.free() as u64 })
    }

    /// Slabs of small blocks mapped so far, per size (16, 32, ... 4096 bytes), 64 KiB each.
    pub fn small_slabs() -> [usize; crate::small::CLASSES] {
        HEAP.0.slabs_by_class()
    }

    /// The word of a thread's block that holds the address of its small-block cache.
    const CACHE_WORD: usize = 0;

    /// The calling thread's small-block cache, made at its first allocation; None when
    /// there is no memory for one (the shared lists serve the thread then).
    fn cache() -> Option<&'static mut crate::small::Cache> {
        use crate::small::{Backing, Cache};
        let block = crate::thread_block();
        if block._reserved[CACHE_WORD] == 0 {
            let p = HEAP.0.backing().alloc_big(Layout::new::<Cache>()) as *mut Cache;
            if p.is_null() {
                return None;
            }
            // SAFETY: a fresh block of the cache's size and alignment.
            unsafe { p.write(Cache::new()) };
            block._reserved[CACHE_WORD] = p as u64;
        }
        // SAFETY: the word holds this thread's cache, which only this thread reaches.
        Some(unsafe { &mut *(block._reserved[CACHE_WORD] as *mut Cache) })
    }

    /// The calling thread ends: what its cache holds goes back to the shared lists.
    pub fn thread_done() {
        use crate::small::{Backing, Cache};
        let block = crate::thread_block();
        let p = core::mem::replace(&mut block._reserved[CACHE_WORD], 0) as *mut Cache;
        if !p.is_null() {
            // SAFETY: the thread's own cache, from `cache()`; nothing refers to it any more.
            unsafe {
                HEAP.0.flush(&mut *p);
                HEAP.0.backing().free_big(p as *mut u8, Layout::new::<Cache>());
            }
        }
    }

    unsafe impl GlobalAlloc for GrowHeap {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY (all three): the caller's GlobalAlloc contract, passed on unchanged.
            match cache() {
                Some(c) => unsafe { self.0.alloc_in(c, layout) },
                None => unsafe { self.0.alloc(layout) },
            }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            match cache() {
                Some(c) => unsafe { self.0.dealloc_in(c, ptr, layout) },
                None => unsafe { self.0.dealloc(ptr, layout) },
            }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            match cache() {
                Some(c) => unsafe { self.0.realloc_in(c, ptr, layout, new_size) },
                None => unsafe { self.0.realloc(ptr, layout, new_size) },
            }
        }
    }

    /// The heap held still (`freeze`): until this is dropped no thread allocates or frees,
    /// the caller included (it would wait for itself).
    pub struct Frozen(spin::MutexGuard<'static, State>, spin::MutexGuard<'static, [u64; crate::small::MAX_SLABS / GROUP / 64]>);

    /// Hold the heap still, for `fork` to copy it (user/prism-posix/src/fork.rs).
    pub fn freeze() -> Frozen {
        // (In the order an allocation takes them: a size's list, then what backs it.)
        HEAP.0.freeze();
        let mapped = MAPPED.lock();
        Frozen(HEAP.0.backing().0.lock(), mapped)
    }

    impl Frozen {
        /// Every range of addresses the heap has memory at: (address, pages).
        pub fn ranges(&self, mut f: impl FnMut(u64, u64)) {
            if self.0.mapped != 0 {
                f(HEAP_BASE, self.0.mapped / PAGE_SIZE);
            }
            let group_pages = (GROUP * crate::small::SLAB) as u64 / PAGE_SIZE;
            let groups = crate::small::MAX_SLABS / GROUP;
            let on = |g: usize| g < groups && self.1[g / 64] & 1 << (g % 64) != 0;
            let mut g = 0;
            while g < groups {
                if !on(g) {
                    g += 1;
                    continue;
                }
                let first = g;
                while on(g) {
                    g += 1;
                }
                f(SMALL_BASE + first as u64 * group_pages * PAGE_SIZE, (g - first) as u64 * group_pages);
            }
        }
    }

    impl Drop for Frozen {
        fn drop(&mut self) {
            HEAP.0.thaw();
        }
    }

    /// The word of the calling thread's block that names its cache of small blocks.
    pub fn thread_cache() -> u64 {
        crate::thread_block()._reserved[CACHE_WORD]
    }

    /// The first thing a forked child does: its heap is its parent's as `freeze` held
    /// it, locks and all. `cache`: the forking thread's `thread_cache()`, which the one
    /// thread there is here takes over.
    ///
    /// # Safety
    /// Only in a forked child before anything allocates: no other thread exists.
    pub unsafe fn after_fork(cache: u64) {
        // SAFETY: the locks were held by the thread that forked, which this thread is
        // the copy of; nobody else holds them.
        unsafe {
            MAPPED.force_unlock();
            HEAP.0.backing().0.force_unlock();
        }
        HEAP.0.thaw();
        crate::thread_block()._reserved[CACHE_WORD] = cache;
    }

    pub fn init() {
        let mut st = HEAP.0.backing().0.lock();
        if st.mapped == 0 {
            let _ = grow(&mut st, CHUNK);
        }
    }
}
