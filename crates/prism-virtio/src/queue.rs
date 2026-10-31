//! Split virtqueues (virtio 1.0 section 2.6) with descriptor chains, plus DMA buffers.

use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};

use prism_abi::CapSlot;
use prism_rt::mem;

use crate::transport::{Transport, C_QUEUE_DESC, C_QUEUE_DEVICE, C_QUEUE_DRIVER, C_QUEUE_ENABLE, C_QUEUE_MSIX_VECTOR, C_QUEUE_NOTIFY_OFF, C_QUEUE_SELECT, C_QUEUE_SIZE};

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;

/// Physically contiguous, mapped memory the device may read or write.
pub struct DmaBuf {
    pub cap: CapSlot,
    pub va: u64,
    pub pa: u64,
    pub pages: u64,
}

impl DmaBuf {
    pub fn new(pages: u64) -> Option<DmaBuf> {
        let (cap, va) = mem::alloc_mapped(pages).ok()?;
        let (pa, _) = mem::frame_info(cap).ok()?;
        Some(DmaBuf { cap, va, pa, pages })
    }

    pub fn len(&self) -> usize {
        (self.pages * 4096) as usize
    }

    pub fn is_empty(&self) -> bool {
        self.pages == 0
    }

    #[allow(clippy::mut_from_ref)] // the buffer is this process's own DMA memory
    pub fn as_slice(&self) -> &mut [u8] {
        // SAFETY: the pages are mapped writable for this process and owned by this buffer.
        unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, self.len()) }
    }
}

/// One element of a descriptor chain: a physical range the device reads, or writes.
#[derive(Clone, Copy)]
pub struct Buf {
    pub pa: u64,
    pub len: u32,
    pub device_writes: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

pub struct Virtqueue {
    pub index: u16,
    pub size: u16,
    desc: *mut Desc,
    avail: *mut u16,
    used: *mut u8,
    notify_addr: *mut u16,
    free: Vec<u16>,
    last_used: u16,
    _rings: DmaBuf,
}

// SAFETY: see Transport.
unsafe impl Send for Virtqueue {}

impl Virtqueue {
    /// Create queue `index` with up to `max_size` entries, bound to MSI-X vector 0.
    pub fn new(t: &Transport, index: u16, max_size: u16) -> Option<Virtqueue> {
        t.common.w16(C_QUEUE_SELECT, index);
        let dev_max = t.common.r16(C_QUEUE_SIZE);
        if dev_max == 0 {
            return None;
        }
        let size = max_size.min(dev_max);
        t.common.w16(C_QUEUE_SIZE, size);

        // desc (16*size), avail (6 + 2*size), used (6 + 8*size), each page-aligned.
        let desc_bytes = 16 * size as u64;
        let avail_bytes = 6 + 2 * size as u64;
        let used_bytes = 6 + 8 * size as u64;
        let pages = desc_bytes.div_ceil(4096) + avail_bytes.div_ceil(4096) + used_bytes.div_ceil(4096);
        let rings = DmaBuf::new(pages)?;
        let desc_off = 0u64;
        let avail_off = desc_bytes.div_ceil(4096) * 4096;
        let used_off = avail_off + avail_bytes.div_ceil(4096) * 4096;
        t.common.w64(C_QUEUE_DESC, rings.pa + desc_off);
        t.common.w64(C_QUEUE_DRIVER, rings.pa + avail_off);
        t.common.w64(C_QUEUE_DEVICE, rings.pa + used_off);
        let notify_off = t.common.r16(C_QUEUE_NOTIFY_OFF) as usize;
        t.common.w16(C_QUEUE_MSIX_VECTOR, 0);
        if t.common.r16(C_QUEUE_MSIX_VECTOR) != 0 {
            return None;
        }
        t.common.w16(C_QUEUE_ENABLE, 1);

        Some(Virtqueue {
            index,
            size,
            desc: (rings.va + desc_off) as *mut Desc,
            avail: (rings.va + avail_off) as *mut u16,
            used: (rings.va + used_off) as *mut u8,
            // SAFETY: the notify region covers notify_off * mult + 2.
            notify_addr: unsafe { t.notify.base.add(notify_off * t.notify_mult as usize) as *mut u16 },
            free: (0..size).rev().collect(),
            last_used: 0,
            _rings: rings,
        })
    }

    pub fn free_descriptors(&self) -> usize {
        self.free.len()
    }

    /// Queue a descriptor chain; returns its head index, or None when the ring is full.
    pub fn submit(&mut self, chain: &[Buf]) -> Option<u16> {
        if chain.is_empty() || chain.len() > self.free.len() {
            return None;
        }
        let idxs: Vec<u16> = (0..chain.len()).map(|_| self.free.pop().unwrap()).collect();
        for (k, b) in chain.iter().enumerate() {
            let last = k + 1 == chain.len();
            let mut flags = if b.device_writes { DESC_F_WRITE } else { 0 };
            if !last {
                flags |= DESC_F_NEXT;
            }
            // SAFETY: idxs[k] < size; the descriptor table has `size` entries.
            unsafe {
                write_volatile(
                    self.desc.add(idxs[k] as usize),
                    Desc {
                        addr: b.pa,
                        len: b.len,
                        flags,
                        next: if last { 0 } else { idxs[k + 1] },
                    },
                )
            }
        }
        let head = idxs[0];
        // SAFETY: avail ring slot within bounds.
        unsafe {
            let idx = read_volatile(self.avail.add(1));
            write_volatile(self.avail.add(2 + (idx % self.size) as usize), head);
            fence(Ordering::SeqCst);
            write_volatile(self.avail.add(1), idx.wrapping_add(1));
        }
        fence(Ordering::SeqCst);
        Some(head)
    }

    pub fn kick(&self) {
        fence(Ordering::SeqCst);
        // SAFETY: notify_addr is inside the mapped notify region.
        unsafe { write_volatile(self.notify_addr, self.index) };
    }

    /// Take one completed chain: (head, bytes written by the device). Frees its descriptors.
    pub fn pop_used(&mut self) -> Option<(u16, u32)> {
        fence(Ordering::SeqCst);
        // SAFETY: used ring header and entries are inside the mapped used area.
        let used_idx = unsafe { read_volatile(self.used.add(2) as *const u16) };
        if self.last_used == used_idx {
            return None;
        }
        let slot = (self.last_used % self.size) as usize;
        let (head, len) = unsafe {
            let p = self.used.add(4 + slot * 8) as *const u32;
            (read_volatile(p) as u16, read_volatile(p.add(1)))
        };
        self.last_used = self.last_used.wrapping_add(1);
        // Walk the chain to free every descriptor.
        let mut i = head;
        loop {
            // SAFETY: i < size.
            let d = unsafe { read_volatile(self.desc.add(i as usize)) };
            self.free.push(i);
            if d.flags & DESC_F_NEXT == 0 {
                break;
            }
            i = d.next;
        }
        Some((head, len))
    }
}
