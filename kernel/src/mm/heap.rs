//! Kernel heap: a fixed-size region carved from the frame allocator at boot and served by a
//! linked-list allocator. The kernel's heap use is bounded (kernel objects, capability
//! tables); bulk memory never goes through here.

use linked_list_allocator::LockedHeap;
use x86_64::VirtAddr;

use crate::boot::BootInfo;
use crate::mm::frame::{self, FRAME_SIZE};

/// The smallest heap (a 1 GiB node gets 32 MiB) and the largest one.
pub const MIN_HEAP_SIZE: usize = 8 * 1024 * 1024;
pub const MAX_HEAP_SIZE: usize = 512 * 1024 * 1024;

#[global_allocator]
static HEAP: LockedHeap = LockedHeap::empty();

static HEAP_BYTES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// The heap's size: 1/32 of the usable RAM, within the bounds above. Capability tables and
/// mapping records grow with the workloads (a Frigate node runs twenty Linux processes
/// with thousands of mappings each); a fixed 8 MiB heap ran out there.
pub fn size() -> usize {
    HEAP_BYTES.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn init(info: &BootInfo) {
    let (_, total_frames) = frame::stats();
    let want = (total_frames * FRAME_SIZE as usize / 32).clamp(MIN_HEAP_SIZE, MAX_HEAP_SIZE) / FRAME_SIZE as usize * FRAME_SIZE as usize;
    let mut size = want;
    let phys = loop {
        if let Some(p) = frame::alloc_frames(size / FRAME_SIZE as usize, 1) {
            break p;
        }
        if size <= MIN_HEAP_SIZE {
            panic!("not enough contiguous memory for kernel heap");
        }
        size /= 2;
    };
    HEAP_BYTES.store(size, core::sync::atomic::Ordering::Relaxed);
    let virt: VirtAddr = info.phys_to_virt(phys);
    // SAFETY: the frames are freshly allocated, mapped through the physical-memory offset,
    // and owned by the heap for the kernel's lifetime.
    unsafe { HEAP.lock().init(virt.as_mut_ptr::<u8>(), size) };
}

/// (in use, size), unless the heap is locked (a panic inside the allocator).
pub fn try_stats() -> Option<(usize, usize)> {
    HEAP.try_lock().map(|h| (h.used(), h.size()))
}

pub fn used() -> usize {
    HEAP.lock().used()
}
