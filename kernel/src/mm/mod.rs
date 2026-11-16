//! Memory management: physical frame allocator and kernel heap.

pub mod addrspace;
pub mod anon;
pub mod radix;
pub mod share;
mod mapping;
pub mod frame;
pub mod heap;
pub mod paging;

use crate::boot::BootInfo;

pub fn init(info: &mut BootInfo) {
    paging::init(info.phys_offset);
    frame::init(info);
    heap::init(info);
    anon::init();
    if let Some(fb) = info.framebuffer.as_mut() {
        fb.phys = paging::translate(fb.base);
        crate::kprintln!(
            "mm: framebuffer {}x{} at phys {:#x}",
            fb.width,
            fb.height,
            fb.phys.map(|p| p.as_u64()).unwrap_or(0)
        );
    }
    let (free, total) = frame::stats();
    crate::kprintln!(
        "mm: {} MiB free of {} MiB usable, heap {} KiB",
        free * 4 / 1024,
        total * 4 / 1024,
        heap::size() / 1024
    );
}
