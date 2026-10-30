//! Kernel heap: a fixed-size region carved from the frame allocator at boot and served by a
//! linked-list allocator. The kernel's heap use is bounded (kernel objects, capability
//! tables); bulk memory never goes through here.

use linked_list_allocator::LockedHeap;
use x86_64::VirtAddr;

use crate::boot::BootInfo;
use crate::mm::frame::{self, FRAME_SIZE};

pub const HEAP_SIZE: usize = 8 * 1024 * 1024;

#[global_allocator]
static HEAP: LockedHeap = LockedHeap::empty();

pub fn init(info: &BootInfo) {
    let frames = HEAP_SIZE / FRAME_SIZE as usize;
    let phys = frame::alloc_frames(frames, 1).expect("not enough contiguous memory for kernel heap");
    let virt: VirtAddr = info.phys_to_virt(phys);
    // SAFETY: the frames are freshly allocated, mapped through the physical-memory offset,
    // and owned by the heap for the kernel's lifetime.
    unsafe { HEAP.lock().init(virt.as_mut_ptr::<u8>(), HEAP_SIZE) };
}

#[allow(dead_code)]
pub fn used() -> usize {
    HEAP.lock().used()
}
