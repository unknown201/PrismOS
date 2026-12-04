//! virtio 1.0 ("modern") PCI transport and split virtqueues, specialised for virtio-net.
//! Everything the device touches lives in physically contiguous frames obtained from the
//! memory pool; descriptors carry physical addresses from `MemInfo`.

use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU64, Ordering, fence};

use prism_abi::{CapSlot, Rights, Syscall, slots};
use prism_rt::sys::{check, syscall3_2};
use prism_rt::{dprintln, mem};

use crate::pci;
#[allow(unused_imports)]
use prism_virtio as _;

/// What the card was asked to do (diagnostics, printed and reset in netd's 30 s summary):
/// frames sent, notifications ("kicks") for them, receive buffers given back, kicks for
/// those. A kick is a write the hypervisor has to act on: the dear part of a send in a VM.
pub static TX_FRAMES: AtomicU64 = AtomicU64::new(0);
pub static TX_KICKS: AtomicU64 = AtomicU64::new(0);
pub static RX_RETURNED: AtomicU64 = AtomicU64::new(0);
pub static RX_KICKS: AtomicU64 = AtomicU64::new(0);

const VIRTIO_VENDOR: u16 = 0x1AF4;
/// Transitional (0x1000) and modern (0x1041) virtio-net ids.
const VIRTIO_NET_IDS: [u16; 2] = [0x1000, 0x1041];

const CAP_VENDOR: u8 = 0x09;
const CAP_MSIX: u8 = 0x11;
const CFG_COMMON: u8 = 1;
const CFG_NOTIFY: u8 = 2;
const CFG_DEVICE: u8 = 4;

const STATUS_ACK: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;
const STATUS_FAILED: u8 = 128;

const F_NET_MAC: u64 = 1 << 5;
const F_VERSION_1: u64 = 1 << 32;

const DESC_F_WRITE: u16 = 2;

/// virtio_net_hdr with VERSION_1: 12 bytes, all zero for plain frames.
pub const NET_HDR_LEN: usize = 12;
pub const QUEUE_SIZE: u16 = 128;
pub const BUF_LEN: usize = 2048;
pub const MTU: usize = 1514;
/// The largest frame sent: MTU plus an 802.1Q tag (vlan.rs).
pub const WIRE_MAX: usize = MTU + 4;

// Common configuration structure offsets.
const C_DEVICE_FEATURE_SELECT: usize = 0;
const C_DEVICE_FEATURE: usize = 4;
const C_DRIVER_FEATURE_SELECT: usize = 8;
const C_DRIVER_FEATURE: usize = 12;
const C_MSIX_CONFIG: usize = 16;
const C_NUM_QUEUES: usize = 18;
const C_DEVICE_STATUS: usize = 20;
const C_QUEUE_SELECT: usize = 22;
const C_QUEUE_SIZE: usize = 24;
const C_QUEUE_MSIX_VECTOR: usize = 26;
const C_QUEUE_ENABLE: usize = 28;
const C_QUEUE_NOTIFY_OFF: usize = 30;
const C_QUEUE_DESC: usize = 32;
const C_QUEUE_DRIVER: usize = 40;
const C_QUEUE_DEVICE: usize = 48;

struct Mmio {
    base: *mut u8,
}

impl Mmio {
    // SAFETY (all): base points at mapped device memory of sufficient length.
    fn r8(&self, o: usize) -> u8 {
        unsafe { read_volatile(self.base.add(o)) }
    }
    fn r16(&self, o: usize) -> u16 {
        unsafe { read_volatile(self.base.add(o) as *const u16) }
    }
    fn r32(&self, o: usize) -> u32 {
        unsafe { read_volatile(self.base.add(o) as *const u32) }
    }
    fn w8(&self, o: usize, v: u8) {
        unsafe { write_volatile(self.base.add(o), v) }
    }
    fn w16(&self, o: usize, v: u16) {
        unsafe { write_volatile(self.base.add(o) as *mut u16, v) }
    }
    fn w32(&self, o: usize, v: u32) {
        unsafe { write_volatile(self.base.add(o) as *mut u32, v) }
    }
    fn w64(&self, o: usize, v: u64) {
        self.w32(o, v as u32);
        self.w32(o + 4, (v >> 32) as u32);
    }
}

/// Map `len` bytes of a BAR region at `bar_base + offset` as device memory.
fn map_region(bar_base: u64, offset: u32, len: u32) -> Option<Mmio> {
    let start = bar_base + offset as u64;
    let page_start = start & !0xFFF;
    let pages = (start + len as u64 - page_start).div_ceil(4096);
    let cap = mem::devmem_create(page_start, pages).ok()?;
    let va = mem::map_frame(cap, pages, Rights::RW).ok()?;
    Some(Mmio {
        base: (va + (start - page_start)) as *mut u8,
    })
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

/// One split virtqueue with pre-allocated buffers.
pub struct Queue {
    size: u16,
    desc: *mut Desc,
    avail: *mut u16, // flags, idx, ring[size], used_event
    used: *mut u8,   // flags u16, idx u16, ring[size] of {id u32, len u32}
    buffers_va: u64,
    buffers_pa: u64,
    notify_addr: *mut u16,
    last_used: u16,
    /// For tx: free descriptor indices. For rx: unused.
    free: Vec<u16>,
    _frames: [CapSlot; 4],
}

// SAFETY: raw pointers refer to memory owned by this process for the queue's lifetime; the
// stack mutex serialises access between threads.
unsafe impl Send for Queue {}

impl Queue {
    fn new(common: &Mmio, index: u16, notify: &Mmio, notify_mult: u32, write_buffers: bool) -> Option<Queue> {
        common.w16(C_QUEUE_SELECT, index);
        let max = common.r16(C_QUEUE_SIZE);
        if max == 0 {
            return None;
        }
        let size = QUEUE_SIZE.min(max);
        common.w16(C_QUEUE_SIZE, size);

        let (desc_cap, desc_va) = mem::alloc_mapped(1).ok()?;
        let (avail_cap, avail_va) = mem::alloc_mapped(1).ok()?;
        let (used_cap, used_va) = mem::alloc_mapped(1).ok()?;
        let buf_pages = (size as u64 * BUF_LEN as u64).div_ceil(4096);
        let (buf_cap, buf_va) = mem::alloc_mapped(buf_pages).ok()?;
        let (desc_pa, _) = mem::frame_info(desc_cap).ok()?;
        let (avail_pa, _) = mem::frame_info(avail_cap).ok()?;
        let (used_pa, _) = mem::frame_info(used_cap).ok()?;
        let (buf_pa, _) = mem::frame_info(buf_cap).ok()?;

        common.w64(C_QUEUE_DESC, desc_pa);
        common.w64(C_QUEUE_DRIVER, avail_pa);
        common.w64(C_QUEUE_DEVICE, used_pa);
        let notify_off = common.r16(C_QUEUE_NOTIFY_OFF) as usize;

        let mut q = Queue {
            size,
            desc: desc_va as *mut Desc,
            avail: avail_va as *mut u16,
            used: used_va as *mut u8,
            buffers_va: buf_va,
            buffers_pa: buf_pa,
            // SAFETY: notify region is mapped at least notify_off * mult + 2 bytes.
            notify_addr: unsafe { notify.base.add(notify_off * notify_mult as usize) as *mut u16 },
            last_used: 0,
            free: (0..size).collect(),
            _frames: [desc_cap, avail_cap, used_cap, buf_cap],
        };
        // Descriptors point at their buffer slots, one buffer per descriptor.
        for i in 0..size {
            q.set_desc(i, buf_pa + i as u64 * BUF_LEN as u64, BUF_LEN as u32, if write_buffers { DESC_F_WRITE } else { 0 });
        }
        Some(q)
    }

    fn set_desc(&mut self, i: u16, addr: u64, len: u32, flags: u16) {
        // SAFETY: i < size, desc table has size entries.
        unsafe {
            write_volatile(
                self.desc.add(i as usize),
                Desc {
                    addr,
                    len,
                    flags,
                    next: 0,
                },
            )
        }
    }

    fn avail_idx(&self) -> u16 {
        unsafe { read_volatile(self.avail.add(1)) }
    }

    fn push_avail(&mut self, desc_index: u16) {
        let idx = self.avail_idx();
        // SAFETY: ring slot (idx % size) within avail ring.
        unsafe { write_volatile(self.avail.add(2 + (idx % self.size) as usize), desc_index) };
        fence(Ordering::SeqCst);
        unsafe { write_volatile(self.avail.add(1), idx.wrapping_add(1)) };
        fence(Ordering::SeqCst);
    }

    fn used_idx(&self) -> u16 {
        unsafe { read_volatile(self.used.add(2) as *const u16) }
    }

    /// Pop one used element: (descriptor index, bytes written).
    fn pop_used(&mut self) -> Option<(u16, u32)> {
        fence(Ordering::SeqCst);
        if self.last_used == self.used_idx() {
            return None;
        }
        let slot = (self.last_used % self.size) as usize;
        // SAFETY: used ring entries start at offset 4, 8 bytes each.
        let (id, len) = unsafe {
            let p = self.used.add(4 + slot * 8) as *const u32;
            (read_volatile(p), read_volatile(p.add(1)))
        };
        self.last_used = self.last_used.wrapping_add(1);
        Some((id as u16, len))
    }

    pub fn notify(&self, queue_index: u16) {
        fence(Ordering::SeqCst);
        // SAFETY: notify_addr is inside the mapped notify region.
        unsafe { write_volatile(self.notify_addr, queue_index) };
    }

    /// Does the device want a notification for what was just made available? It sets
    /// VIRTQ_USED_F_NO_NOTIFY in the used ring's flags while it is working through the
    /// ring anyway (virtio 1.0, 2.4.7.2). Read after the available index is written and
    /// fenced: the device clears the flag and looks at the ring once more before it
    /// rests, so either it sees the new entries or we see the flag clear.
    fn wants_notify(&self) -> bool {
        fence(Ordering::SeqCst);
        // SAFETY: the used ring's flags are its first 16 bits.
        unsafe { read_volatile(self.used as *const u16) & 1 == 0 }
    }

    /// VIRTQ_AVAIL_F_NO_INTERRUPT: the device need not interrupt when it has used a buffer
    /// of this queue (a hint; it may still).
    fn set_no_interrupt(&mut self, quiet: bool) {
        // SAFETY: the available ring's flags are its first 16 bits.
        unsafe { write_volatile(self.avail, quiet as u16) };
        fence(Ordering::SeqCst);
    }

    #[allow(clippy::mut_from_ref)] // the buffer area is owned by this queue; callers hold &mut Nic
    pub fn buffer(&self, i: u16) -> &mut [u8] {
        // SAFETY: buffer i is inside the mapped buffer area owned by this queue.
        unsafe { core::slice::from_raw_parts_mut((self.buffers_va + i as u64 * BUF_LEN as u64) as *mut u8, BUF_LEN) }
    }
}

pub struct Nic {
    common: Mmio,
    rx: Queue,
    tx: Queue,
    pub mac: [u8; 6],
    pub irq_cap: CapSlot,
    /// Frames queued for sending, and receive buffers given back, that the device has not
    /// been told of yet (`flush`).
    tx_pending: bool,
    rx_pending: bool,
    /// The transmit queue's interrupts are off (it has descriptors to spare).
    tx_quiet: bool,
}

// SAFETY: see Queue.
unsafe impl Send for Nic {}

impl Nic {
    /// Find and initialise the first virtio-net device. `irq_ntf` receives `irq_bits`
    /// on every device interrupt (MSI-X vector 0 shared by all queues).
    pub fn init(irq_ntf: CapSlot, irq_bits: u64) -> Option<Nic> {
        let dev = pci::find(VIRTIO_VENDOR, &VIRTIO_NET_IDS)?;
        dprintln!("netd: virtio-net at pci {}:{}.{}", dev.bus, dev.slot, dev.func);

        let mut common = None;
        let mut notify = None;
        let mut notify_mult = 0u32;
        let mut device_cfg = None;
        let mut msix = None;
        for (id, off) in pci::capabilities(dev) {
            match id {
                CAP_VENDOR => {
                    let cfg_type = pci::read8(dev, off + 3);
                    let bar = pci::read8(dev, off + 4);
                    let offset = pci::read32(dev, off + 8);
                    let length = pci::read32(dev, off + 12);
                    let Some(base) = pci::bar(dev, bar) else { continue };
                    match cfg_type {
                        CFG_COMMON => common = map_region(base, offset, length),
                        CFG_NOTIFY => {
                            notify_mult = pci::read32(dev, off + 16);
                            notify = map_region(base, offset, length);
                        }
                        CFG_DEVICE => device_cfg = map_region(base, offset, length),
                        _ => {}
                    }
                }
                CAP_MSIX => msix = Some(off),
                _ => {}
            }
        }
        let common = common?;
        let notify = notify?;
        let device_cfg = device_cfg?;
        let msix_off = msix?;
        pci::enable(dev);

        // MSI-X: one vector (table entry 0) for everything.
        let (irq_cap, msi_addr, msi_data) = bind_msi(irq_ntf, irq_bits)?;
        {
            let table = pci::read32(dev, msix_off + 4);
            let bir = (table & 7) as u8;
            let offset = table & !7;
            let base = pci::bar(dev, bir)?;
            let t = map_region(base, offset, 16)?;
            t.w32(0, msi_addr);
            t.w32(4, 0);
            t.w32(8, msi_data);
            t.w32(12, 0); // unmask
            let ctrl = pci::read16(dev, msix_off + 2);
            pci::write16(dev, msix_off + 2, (ctrl | 1 << 15) & !(1 << 14));
        }

        // Device initialisation sequence (virtio 1.0 section 3.1).
        common.w8(C_DEVICE_STATUS, 0);
        while common.r8(C_DEVICE_STATUS) != 0 {}
        common.w8(C_DEVICE_STATUS, STATUS_ACK);
        common.w8(C_DEVICE_STATUS, STATUS_ACK | STATUS_DRIVER);

        common.w32(C_DEVICE_FEATURE_SELECT, 0);
        let f_lo = common.r32(C_DEVICE_FEATURE) as u64;
        common.w32(C_DEVICE_FEATURE_SELECT, 1);
        let f_hi = (common.r32(C_DEVICE_FEATURE) as u64) << 32;
        let offered = f_lo | f_hi;
        if offered & F_VERSION_1 == 0 {
            dprintln!("netd: device does not offer VIRTIO_F_VERSION_1");
            common.w8(C_DEVICE_STATUS, STATUS_FAILED);
            return None;
        }
        let wanted = (F_VERSION_1 | F_NET_MAC) & offered;
        common.w32(C_DRIVER_FEATURE_SELECT, 0);
        common.w32(C_DRIVER_FEATURE, wanted as u32);
        common.w32(C_DRIVER_FEATURE_SELECT, 1);
        common.w32(C_DRIVER_FEATURE, (wanted >> 32) as u32);
        common.w8(C_DEVICE_STATUS, STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK);
        if common.r8(C_DEVICE_STATUS) & STATUS_FEATURES_OK == 0 {
            dprintln!("netd: device rejected features");
            common.w8(C_DEVICE_STATUS, STATUS_FAILED);
            return None;
        }

        common.w16(C_MSIX_CONFIG, 0xFFFF); // no config-change interrupts
        let nq = common.r16(C_NUM_QUEUES);
        if nq < 2 {
            return None;
        }
        let mut rx = Queue::new(&common, 0, &notify, notify_mult, true)?;
        let tx = Queue::new(&common, 1, &notify, notify_mult, false)?;
        for (qi, q) in [(0u16, &rx), (1u16, &tx)] {
            common.w16(C_QUEUE_SELECT, qi);
            common.w16(C_QUEUE_MSIX_VECTOR, 0);
            if common.r16(C_QUEUE_MSIX_VECTOR) != 0 {
                dprintln!("netd: queue {qi} rejected MSI-X vector");
                return None;
            }
            let _ = q;
            common.w16(C_QUEUE_ENABLE, 1);
        }

        let mut mac = [0u8; 6];
        for (i, b) in mac.iter_mut().enumerate() {
            *b = device_cfg.r8(i);
        }

        common.w8(C_DEVICE_STATUS, STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK);

        // Post every receive buffer.
        for i in 0..rx.size {
            rx.push_avail(i);
        }
        rx.notify(0);
        rx.free.clear();

        Some(Nic {
            common,
            rx,
            tx,
            mac,
            irq_cap,
            tx_pending: false,
            rx_pending: false,
            tx_quiet: false,
        })
    }

    /// Take one received frame, if any: returns (descriptor index, frame bytes). The caller
    /// must hand the index back with `rx_done`.
    pub fn rx_pop(&mut self) -> Option<(u16, &[u8])> {
        let (id, len) = self.rx.pop_used()?;
        let len = (len as usize).min(BUF_LEN);
        if len < NET_HDR_LEN {
            self.rx_done(id);
            return None;
        }
        let buf = self.rx.buffer(id);
        Some((id, &buf[NET_HDR_LEN..len]))
    }

    /// Frame bytes of a popped receive buffer (without the virtio header).
    pub fn rx_buffer(&mut self, id: u16, len: usize) -> &[u8] {
        &self.rx.buffer(id)[NET_HDR_LEN..NET_HDR_LEN + len]
    }

    /// Give a receive buffer back. The device hears of it at the next `flush`.
    pub fn rx_done(&mut self, id: u16) {
        self.rx.push_avail(id);
        self.rx_pending = true;
        RX_RETURNED.fetch_add(1, Ordering::Relaxed);
    }

    /// Tell the device of what was queued since the last flush: one notification a queue
    /// for a whole poll's frames, and none while the device says it is looking at the ring
    /// already. A notification is a trap to the hypervisor: it was most of a send's cost
    /// in a VM (one for every frame sent and one for every receive buffer given back).
    pub fn flush(&mut self) {
        if core::mem::take(&mut self.tx_pending) && self.tx.wants_notify() {
            self.tx.notify(1);
            TX_KICKS.fetch_add(1, Ordering::Relaxed);
        }
        if core::mem::take(&mut self.rx_pending) && self.rx.wants_notify() {
            self.rx.notify(0);
            RX_KICKS.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Reclaim completed transmit descriptors.
    pub fn tx_reclaim(&mut self) {
        while let Some((id, _)) = self.tx.pop_used() {
            self.tx.free.push(id);
        }
    }

    pub fn tx_available(&mut self) -> bool {
        self.tx_reclaim();
        !self.tx.free.is_empty()
    }

    /// Transmit one frame of `len` bytes filled in by `f`.
    pub fn tx_send(&mut self, len: usize, f: impl FnOnce(&mut [u8])) -> bool {
        self.tx_reclaim();
        if self.tx.free.is_empty() {
            // Full: the device hears of what is queued now, and what it has sent by now
            // comes back.
            self.flush();
            self.tx_reclaim();
        }
        // No interrupt for a frame sent while there are descriptors to spare (they are
        // taken back at the next send): one came for every frame, and each woke the poll
        // thread for nothing. With few left the interrupts are on again, so a full queue
        // is polled as soon as the device has room.
        let quiet = self.tx.free.len() > self.tx.size as usize / 4;
        if quiet != self.tx_quiet {
            self.tx_quiet = quiet;
            self.tx.set_no_interrupt(quiet);
            if !quiet {
                self.tx_reclaim();
            }
        }
        let Some(id) = self.tx.free.pop() else { return false };
        let total = NET_HDR_LEN + len.min(WIRE_MAX);
        {
            let buf = self.tx.buffer(id);
            buf[..NET_HDR_LEN].fill(0);
            f(&mut buf[NET_HDR_LEN..total]);
        }
        let pa = self.tx.buffers_pa + id as u64 * BUF_LEN as u64;
        self.tx.set_desc(id, pa, total as u32, 0);
        self.tx.push_avail(id);
        self.tx_pending = true;
        TX_FRAMES.fetch_add(1, Ordering::Relaxed);
        true
    }

    pub fn status(&self) -> u8 {
        self.common.r8(C_DEVICE_STATUS)
    }
}

fn bind_msi(ntf: CapSlot, bits: u64) -> Option<(CapSlot, u32, u32)> {
    let (r, second) = syscall3_2(Syscall::IrqBindMsi, slots::IRQ_CONTROL as u64, ntf as u64, bits);
    let slot = check(r).ok()? as CapSlot;
    Some((slot, (second >> 32) as u32, second as u32))
}
