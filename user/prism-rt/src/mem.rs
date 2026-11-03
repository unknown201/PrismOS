//! Memory: frame allocation from the process's pool, mapping, and a simple virtual
//! address allocator for this process.

use core::sync::atomic::{AtomicU64, Ordering};

use prism_abi::{CapSlot, PAGE_SIZE, Result, Rights, Syscall, slots};

use crate::sys::*;

/// Start of the region `prism-rt` hands out for mappings. Program images live far below;
/// stacks and IPC pages far above.
const VA_BASE: u64 = 0x0000_1000_0000_0000;
static NEXT_VA: AtomicU64 = AtomicU64::new(VA_BASE);

/// Reserve `pages` pages of virtual address space (never reused).
pub fn reserve_va(pages: u64) -> u64 {
    // Leave a guard page between regions.
    NEXT_VA.fetch_add((pages + 1) * PAGE_SIZE, Ordering::Relaxed)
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

/// Map `count` pages of `frame` (starting at page `offset`) into `process` (0 = self).
pub fn map_into(
    process: CapSlot,
    frame: CapSlot,
    vaddr: u64,
    rights: Rights,
    offset: u64,
    count: u64,
) -> Result<()> {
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
    check(syscall3(Syscall::MemUnmap, process as u64, vaddr, count)).map(|_| ())
}

/// (physical address, frame count) of a Frame/DeviceMemory capability.
pub fn frame_info(frame: CapSlot) -> Result<(u64, u64)> {
    let (r, count) = syscall1_2(Syscall::MemInfo, frame as u64);
    check(r).map(|phys| (phys, count))
}

/// Frames still available in this process's memory pool.
pub fn pool_remaining() -> Result<u64> {
    check(syscall1(Syscall::PoolInfo, slots::MEMORY_POOL as u64))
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
    let va = reserve_va(pages);
    map_into(0, frame, va, Rights::RW, 0, pages)?;
    Ok((frame, va))
}

/// Map an existing frame capability into this process with the given rights.
pub fn map_frame(frame: CapSlot, pages: u64, rights: Rights) -> Result<u64> {
    let va = reserve_va(pages);
    map_into(0, frame, va, rights, 0, pages)?;
    Ok(va)
}

pub mod heap {
    //! A growing heap: a reserved virtual range that is backed by frames on demand. The
    //! allocator is a linked-list heap over that range; when an allocation fails, the next
    //! chunk of the range is mapped and the heap extended (chunks are contiguous, so one
    //! allocator region suffices).

    use core::alloc::{GlobalAlloc, Layout};

    use linked_list_allocator::Heap;
    use prism_abi::{PAGE_SIZE, Rights};
    use spin::Mutex;

    /// Start of the heap range (below the stacks and IPC pages, above program images).
    const HEAP_BASE: u64 = 0x0000_2000_0000_0000;
    /// Maximum heap per process.
    const HEAP_MAX: u64 = 256 << 20;
    const CHUNK: u64 = 256 << 10;

    struct State {
        heap: Heap,
        mapped: u64,
    }

    struct GrowHeap(Mutex<State>);

    #[global_allocator]
    static HEAP: GrowHeap = GrowHeap(Mutex::new(State {
        heap: Heap::empty(),
        mapped: 0,
    }));

    /// Map `bytes` more at the end of the range. Returns false when out of memory.
    fn grow(st: &mut State, bytes: u64) -> bool {
        let want = bytes.div_ceil(CHUNK) * CHUNK;
        if st.mapped + want > HEAP_MAX {
            return false;
        }
        let pages = want / PAGE_SIZE;
        let Ok(frame) = super::alloc_frames(pages) else { return false };
        let va = HEAP_BASE + st.mapped;
        if super::map_into(0, frame, va, Rights::RW, 0, pages).is_err() {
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

    unsafe impl GlobalAlloc for GrowHeap {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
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

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if let Some(nn) = core::ptr::NonNull::new(ptr) {
                // SAFETY: ptr came from allocate_first_fit with this layout.
                unsafe { self.0.lock().heap.deallocate(nn, layout) };
            }
        }
    }

    pub fn init() {
        let mut st = HEAP.0.lock();
        if st.mapped == 0 {
            let _ = grow(&mut st, CHUNK);
        }
    }
}
