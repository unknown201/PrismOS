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
    let frame = alloc_frames(pages)?;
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
    use linked_list_allocator::LockedHeap;

    // Static arena for the first milestone. Grows through `MemAlloc` later.
    const HEAP_SIZE: usize = 512 * 1024;
    #[repr(align(4096))]
    #[allow(dead_code)]
    struct Arena([u8; HEAP_SIZE]);
    static mut ARENA: Arena = Arena([0; HEAP_SIZE]);

    #[global_allocator]
    static HEAP: LockedHeap = LockedHeap::empty();

    pub fn init() {
        // SAFETY: ARENA is handed to the allocator exactly once, before main runs.
        unsafe { HEAP.lock().init(core::ptr::addr_of_mut!(ARENA) as *mut u8, HEAP_SIZE) };
    }
}
