//! Intel gigabit Ethernet of the e1000e family: the 82574L (QEMU's `-device e1000e`) and the
//! controllers built into Intel chipsets (I217, I218, I219). One receive and one transmit
//! ring of legacy 16-byte descriptors, each descriptor with its own 2048-byte buffer in a
//! physically contiguous range; one MSI vector.
//!
//! What is done for a chipset controller is deliberately little: the firmware has brought
//! the PHY up and it is left as found (no reset, no PHY register is written), the rings are
//! set and the link asked for. Proven in QEMU on the 82574L only; on an I219 it is what
//! small systems do and it has not been run on one from here.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};

use prism_abi::CapSlot;
use prism_rt::{dprintln, mem, sys};
use prism_virtio::pci;
use prism_virtio::transport::{Mmio, bind_msi, map_region};

use crate::virtio::{BUF_LEN, WIRE_MAX};

const INTEL: u16 = 0x8086;
/// The 82574L and 82583V: discrete controllers, reset before use.
const DISCRETE: [u16; 3] = [0x10D3, 0x10F6, 0x150C];
/// Chipset controllers (I217, I218, I219 through its generations).
const CHIPSET: [u16; 42] = [
    0x153A, 0x153B, 0x155A, 0x1559, 0x15A0, 0x15A1, 0x15A2, 0x15A3, 0x156F, 0x1570, 0x15B7, 0x15B8, 0x15B9, 0x15D7, 0x15D8, 0x15E3, 0x15D6,
    0x15BD, 0x15BE, 0x15BB, 0x15BC, 0x15DF, 0x15E0, 0x15E1, 0x15E2, 0x0D4E, 0x0D4F, 0x0D4C, 0x0D4D, 0x0D53, 0x0D55, 0x15FB, 0x15FC, 0x15F9,
    0x15FA, 0x15F4, 0x15F5, 0x1A1E, 0x1A1F, 0x1A1C, 0x1A1D, 0x550A,
];

const CTRL: usize = 0x0000;
const STATUS: usize = 0x0008;
const ICR: usize = 0x00C0;
const IMS: usize = 0x00D0;
const IMC: usize = 0x00D8;
const RCTL: usize = 0x0100;
const TCTL: usize = 0x0400;
const RDBAL: usize = 0x2800;
const RDLEN: usize = 0x2808;
const RDH: usize = 0x2810;
const RDT: usize = 0x2818;
const TDBAL: usize = 0x3800;
const TDLEN: usize = 0x3808;
const TDH: usize = 0x3810;
const TDT: usize = 0x3818;
const MTA: usize = 0x5200;
const RAL0: usize = 0x5400;
const RAH0: usize = 0x5404;

const CTRL_SLU: u32 = 1 << 6;
const CTRL_RST: u32 = 1 << 26;
const CTRL_VME: u32 = 1 << 30;
const STATUS_LU: u32 = 1 << 1;
/// Receive: on, every unicast and multicast frame (the interfaces of workloads have their
/// own addresses), broadcast, 2048-byte buffers, the checksum stripped; no VLAN filter.
const RCTL_SET: u32 = 1 << 1 | 1 << 3 | 1 << 4 | 1 << 15 | 1 << 26;
/// Transmit: on, short frames padded, the collision figures of the data sheet.
const TCTL_SET: u32 = 1 << 1 | 1 << 3 | 0x0F << 4 | 0x3F << 12;
/// Interrupts: link change, frames received, the receive ring low or overrun, the transmit
/// ring emptied.
const IRQS: u32 = 1 << 2 | 1 << 7 | 1 << 4 | 1 << 6 | 1 << 1;

const RX_COUNT: u16 = 256;
const TX_COUNT: u16 = 128;
const TX_HANG_MS: u64 = 2000;
const DD: u8 = 1;
const EOP: u8 = 2;
/// Transmit command: the end of a frame, add its checksum, report when sent.
const TX_CMD: u8 = 1 | 2 | 8;

/// A ring of 16-byte descriptors with one buffer each.
struct Ring {
    desc: *mut u8,
    buffers_va: u64,
    buffers_pa: u64,
    _frames: [CapSlot; 2],
}

impl Ring {
    fn new(count: u16) -> Option<(Ring, u64)> {
        let (desc_cap, desc_va) = mem::alloc_mapped((count as u64 * 16).div_ceil(4096)).ok()?;
        let (buf_cap, buf_va) = mem::alloc_mapped((count as u64 * BUF_LEN as u64).div_ceil(4096)).ok()?;
        let (desc_pa, _) = mem::frame_info(desc_cap).ok()?;
        let (buf_pa, _) = mem::frame_info(buf_cap).ok()?;
        // SAFETY: the descriptor pages were just mapped for this process.
        unsafe { core::ptr::write_bytes(desc_va as *mut u8, 0, count as usize * 16) };
        Some((Ring { desc: desc_va as *mut u8, buffers_va: buf_va, buffers_pa: buf_pa, _frames: [desc_cap, buf_cap] }, desc_pa))
    }

    // SAFETY (all): i < count; the descriptor table has count entries of 16 bytes.
    fn set_addr(&self, i: u16) {
        unsafe { write_volatile(self.desc.add(i as usize * 16) as *mut u64, self.buffers_pa + i as u64 * BUF_LEN as u64) }
    }
    fn r16(&self, i: u16, at: usize) -> u16 {
        unsafe { read_volatile(self.desc.add(i as usize * 16 + at) as *const u16) }
    }
    fn w16(&self, i: u16, at: usize, v: u16) {
        unsafe { write_volatile(self.desc.add(i as usize * 16 + at) as *mut u16, v) }
    }
    fn r8(&self, i: u16, at: usize) -> u8 {
        unsafe { read_volatile(self.desc.add(i as usize * 16 + at)) }
    }
    fn w8(&self, i: u16, at: usize, v: u8) {
        unsafe { write_volatile(self.desc.add(i as usize * 16 + at), v) }
    }

    #[allow(clippy::mut_from_ref)] // the buffer area is owned by this ring; callers hold &mut Nic
    fn buffer(&self, i: u16) -> &mut [u8] {
        // SAFETY: buffer i is inside the mapped buffer area owned by this ring.
        unsafe { core::slice::from_raw_parts_mut((self.buffers_va + i as u64 * BUF_LEN as u64) as *mut u8, BUF_LEN) }
    }
}

pub struct Nic {
    reg: Mmio,
    rx: Ring,
    tx: Ring,
    /// The next receive descriptor the controller will fill.
    rx_next: u16,
    /// Transmit: where the next frame goes, and the oldest one not yet known sent.
    tx_tail: u16,
    tx_clean: u16,
    /// The transmit watchdog: since when (uptime ms) frames have waited behind `tx_clean`
    /// without one being sent, calls since the clock was last read, and resets so far.
    tx_waiting: Option<(u64, u16)>,
    tx_calls: u8,
    pub tx_resets: u32,
    pub mac: [u8; 6],
    pub irq_cap: CapSlot,
}

// SAFETY: raw pointers refer to memory owned by this process for the card's lifetime; the
// stack mutex serialises access between threads.
unsafe impl Send for Nic {}

fn pause(ms: u64) {
    let until = sys::uptime_ms() + ms;
    while sys::uptime_ms() < until {
        sys::yield_now();
    }
}

impl Nic {
    /// Find and start the first controller of the family. `irq_ntf` receives `irq_bits` on
    /// its interrupt.
    pub fn init(irq_ntf: CapSlot, irq_bits: u64) -> Option<Nic> {
        let (dev, id) = pci::scan().into_iter().find(|(_, id)| {
            (id & 0xFFFF) as u16 == INTEL && (DISCRETE.contains(&((id >> 16) as u16)) || CHIPSET.contains(&((id >> 16) as u16)))
        })?;
        let device = (id >> 16) as u16;
        dprintln!("netd: intel ethernet {device:04x} at pci {}:{}.{}", dev.bus, dev.slot, dev.func);
        let reg = map_region(pci::bar(dev, 0)?, 0, 0x2_0000)?;
        pci::enable(dev);

        // Quiet: no interrupts, nothing received or sent while the rings change.
        reg.w32(IMC, 0xFFFF_FFFF);
        reg.w32(RCTL, 0);
        reg.w32(TCTL, 1 << 3);
        let _ = reg.r32(STATUS);
        pause(10);
        if DISCRETE.contains(&device) {
            reg.w32(CTRL, reg.r32(CTRL) | CTRL_RST);
            pause(5);
            let until = sys::uptime_ms() + 1000;
            while reg.r32(CTRL) & CTRL_RST != 0 {
                if sys::uptime_ms() > until {
                    dprintln!("netd: intel ethernet: the reset did not finish");
                    return None;
                }
            }
            reg.w32(IMC, 0xFFFF_FFFF);
        }
        let _ = reg.r32(ICR);

        // The address the firmware (or the reset, from the controller's own memory) left.
        let (lo, hi) = (reg.r32(RAL0), reg.r32(RAH0));
        let mac = [lo as u8, (lo >> 8) as u8, (lo >> 16) as u8, (lo >> 24) as u8, hi as u8, (hi >> 8) as u8];
        if mac == [0; 6] || mac == [0xFF; 6] {
            dprintln!("netd: intel ethernet: no address in the controller");
            return None;
        }
        reg.w32(RAL0, lo);
        reg.w32(RAH0, hi & 0xFFFF | 1 << 31);
        for i in 0..128 {
            reg.w32(MTA + i * 4, 0);
        }

        let off = pci::capabilities(dev).find(|(id, _)| *id == 0x05).map(|(_, off)| off);
        let Some(off) = off else {
            dprintln!("netd: intel ethernet: no MSI");
            return None;
        };
        let (irq_cap, addr, data) = bind_msi(irq_ntf, irq_bits)?;
        let control = pci::read16(dev, off + 2);
        pci::write32(dev, off + 4, addr);
        if control & 1 << 7 != 0 {
            pci::write32(dev, off + 8, 0);
            pci::write16(dev, off + 12, data as u16);
        } else {
            pci::write16(dev, off + 8, data as u16);
        }
        pci::write16(dev, off + 2, (control & !(7 << 4)) | 1);

        let (rx, rx_pa) = Ring::new(RX_COUNT)?;
        let (tx, tx_pa) = Ring::new(TX_COUNT)?;
        for i in 0..RX_COUNT {
            rx.set_addr(i);
        }
        for i in 0..TX_COUNT {
            tx.set_addr(i);
            // Nothing sent yet reads as sent.
            tx.w8(i, 12, DD);
        }
        fence(Ordering::SeqCst);
        reg.w64(RDBAL, rx_pa);
        reg.w32(RDLEN, RX_COUNT as u32 * 16);
        reg.w32(RDH, 0);
        reg.w32(RDT, 0);
        reg.w64(TDBAL, tx_pa);
        reg.w32(TDLEN, TX_COUNT as u32 * 16);
        reg.w32(TDH, 0);
        reg.w32(TDT, 0);

        // Tags stay in the frames (vlan.rs reads and writes them); the link is asked for.
        reg.w32(CTRL, (reg.r32(CTRL) | CTRL_SLU) & !CTRL_VME);
        reg.w32(TCTL, TCTL_SET);
        reg.w32(RCTL, RCTL_SET);
        // Every receive buffer but one is the controller's (head == tail reads as none).
        reg.w32(RDT, RX_COUNT as u32 - 1);
        reg.w32(IMS, IRQS);
        dprintln!("netd: intel ethernet: link {}", if reg.r32(STATUS) & STATUS_LU != 0 { "up" } else { "not up yet" });
        Some(Nic { reg, rx, tx, rx_next: 0, tx_tail: 0, tx_clean: 0, tx_waiting: None, tx_calls: 0, tx_resets: 0, mac, irq_cap })
    }

    /// What the interrupt reported is taken, so that what comes next raises a new one. Call
    /// before the rings are looked at.
    pub fn irq_clear(&mut self) {
        let cause = self.reg.r32(ICR);
        self.reg.w32(ICR, cause);
    }

    /// Take one received frame, if any: (descriptor index, frame bytes). The caller hands
    /// the index back with `rx_done`, in the order taken.
    pub fn rx_pop(&mut self) -> Option<(u16, &[u8])> {
        loop {
            fence(Ordering::SeqCst);
            let id = self.rx_next;
            let status = self.rx.r8(id, 12);
            if status & DD == 0 {
                return None;
            }
            self.rx_next = (id + 1) % RX_COUNT;
            let len = self.rx.r16(id, 8) as usize;
            // A frame over more than one buffer, or one received in error, is dropped.
            if status & EOP == 0 || self.rx.r8(id, 13) != 0 || len > BUF_LEN {
                self.rx_done(id);
                continue;
            }
            return Some((id, &self.rx.buffer(id)[..len]));
        }
    }

    pub fn rx_buffer(&mut self, id: u16, len: usize) -> &[u8] {
        &self.rx.buffer(id)[..len]
    }

    pub fn rx_done(&mut self, id: u16) {
        self.rx.w8(id, 12, 0);
        fence(Ordering::SeqCst);
        self.reg.w32(RDT, id as u32);
    }

    fn tx_reclaim(&mut self) {
        while self.tx_clean != self.tx_tail && self.tx.r8(self.tx_clean, 12) & DD != 0 {
            self.tx_clean = (self.tx_clean + 1) % TX_COUNT;
        }
        self.tx_watch();
    }

    /// The transmit watchdog. A controller of this family can stop sending with frames in
    /// its ring (Linux's "Detected Hardware Unit Hang"; this host's port has done it): when
    /// frames have waited `TX_HANG_MS` with the link up and none was sent, the transmit side
    /// is restarted and what waited is dropped (TCP sends it again).
    fn tx_watch(&mut self) {
        if self.tx_clean == self.tx_tail {
            self.tx_waiting = None;
            return;
        }
        // The clock is a system call: read on every sixteenth look, or when the ring is full.
        self.tx_calls = self.tx_calls.wrapping_add(1);
        if self.tx_calls % 16 != 0 && (self.tx_tail + 1) % TX_COUNT != self.tx_clean {
            return;
        }
        let now = sys::uptime_ms();
        match self.tx_waiting {
            Some((since, at)) if at == self.tx_clean => {
                if now - since >= TX_HANG_MS && self.reg.r32(STATUS) & STATUS_LU != 0 {
                    self.tx_reset();
                }
            }
            _ => self.tx_waiting = Some((now, self.tx_clean)),
        }
    }

    /// Stop the transmit side, empty its ring and start it again.
    fn tx_reset(&mut self) {
        self.tx_resets += 1;
        if self.tx_resets.is_power_of_two() {
            dprintln!("netd: intel ethernet: nothing sent for {TX_HANG_MS} ms with frames waiting (head {} tail {}): transmit restarted ({} so far)", self.reg.r32(TDH), self.tx_tail, self.tx_resets);
        }
        self.reg.w32(TCTL, 1 << 3);
        let _ = self.reg.r32(STATUS);
        for i in 0..TX_COUNT {
            self.tx.w8(i, 11, 0);
            self.tx.w8(i, 12, DD);
        }
        fence(Ordering::SeqCst);
        self.reg.w32(TDH, 0);
        self.reg.w32(TDT, 0);
        self.tx_tail = 0;
        self.tx_clean = 0;
        self.tx_waiting = None;
        self.reg.w32(TCTL, TCTL_SET);
    }

    pub fn tx_available(&mut self) -> bool {
        self.tx_reclaim();
        (self.tx_tail + 1) % TX_COUNT != self.tx_clean
    }

    /// Transmit one frame of `len` bytes filled in by `f`.
    pub fn tx_send(&mut self, len: usize, f: impl FnOnce(&mut [u8])) -> bool {
        if !self.tx_available() {
            return false;
        }
        let id = self.tx_tail;
        let len = len.min(WIRE_MAX);
        f(&mut self.tx.buffer(id)[..len]);
        self.tx.w16(id, 8, len as u16);
        self.tx.w8(id, 10, 0);
        self.tx.w8(id, 11, TX_CMD);
        self.tx.w8(id, 12, 0);
        self.tx_tail = (id + 1) % TX_COUNT;
        fence(Ordering::SeqCst);
        self.reg.w32(TDT, self.tx_tail as u32);
        true
    }

    /// The low byte of the controller's status (bit 1: the link is up).
    pub fn status(&self) -> u8 {
        self.reg.r32(STATUS) as u8
    }
}
