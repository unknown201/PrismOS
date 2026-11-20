//! NVMe driver (NVM Express 1.4, the NVM command set over PCI): the first of the drivers
//! PrismOS needs on real hardware (docs/proposals/2026-11-20-single-guest-roadmap.md,
//! Stage 6). One controller, namespace 1, the admin queue and one I/O queue pair, MSI-X
//! vector 0 for both (polled when the controller has no MSI-X).
//!
//! Data is described by physical addresses (PRP entries): a transfer is a physically
//! contiguous range, as blkd's request buffer and its clients' frames are. Transfers larger
//! than the controller takes at once (MDTS) or than one PRP list holds are split.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Syscall};
use prism_rt::{dprintln, ipc, sys};
use prism_virtio::DmaBuf;
use prism_virtio::pci::{self, Device};
use prism_virtio::transport::{Mmio, bind_msi, map_region};

// Controller registers.
const CAP: usize = 0x00;
const CC: usize = 0x14;
const CSTS: usize = 0x1C;
const AQA: usize = 0x24;
const ASQ: usize = 0x28;
const ACQ: usize = 0x30;
const DOORBELLS: usize = 0x1000;

// Admin opcodes.
const ADMIN_CREATE_SQ: u8 = 0x01;
const ADMIN_CREATE_CQ: u8 = 0x05;
const ADMIN_IDENTIFY: u8 = 0x06;
// NVM opcodes.
const NVM_FLUSH: u8 = 0x00;
const NVM_WRITE: u8 = 0x01;
const NVM_READ: u8 = 0x02;

/// Entries of each queue (a page holds 64 submission entries).
const QUEUE: u16 = 64;
/// Commands in flight on the I/O queue: each has a PRP list page of its own.
const DEPTH: usize = 32;
/// The most one command transfers here whatever the controller allows: its PRP list is one
/// page (511 entries after the first page).
const MAX_COMMAND_BYTES: usize = 1 << 20;

/// One transfer: write or read `bytes` (a multiple of 512) at 512-byte sector `lba`,
/// to or from the physically contiguous memory at `pa`.
#[derive(Clone, Copy)]
pub struct Io {
    pub write: bool,
    pub lba: u64,
    pub pa: u64,
    pub bytes: usize,
}

struct Queue {
    sq: DmaBuf,
    cq: DmaBuf,
    id: u16,
    tail: u16,
    head: u16,
    /// The phase bit of a new completion entry (it flips each time the queue wraps).
    phase: u16,
}

impl Queue {
    fn new(id: u16) -> Option<Queue> {
        let (sq, cq) = (DmaBuf::new(1)?, DmaBuf::new(1)?);
        sq.as_slice().fill(0);
        cq.as_slice().fill(0);
        Some(Queue { sq, cq, id, tail: 0, head: 0, phase: 1 })
    }
}

pub struct Nvme {
    pub dev: Device,
    reg: Mmio,
    /// Doorbell stride in bytes (4 << CAP.DSTRD).
    stride: usize,
    admin: Queue,
    io: Queue,
    /// MSI-X: the notification the vector signals and its capability (`IrqAck`).
    irq: Option<(CapSlot, CapSlot)>,
    lists: DmaBuf,
    /// Namespace 1: its size in 512-byte sectors and log2 of its block size.
    pub sectors: u64,
    lba_shift: u32,
    max_bytes: usize,
    /// The controller has a volatile write cache (a flush means something).
    pub write_cache: bool,
    pub model: String,
}

// SAFETY: raw MMIO pointers valid for the process lifetime; blkd serves on one thread.
unsafe impl Send for Nvme {}

fn command(opcode: u8, cid: u16, nsid: u32, prp1: u64, prp2: u64, cdw10: u32, cdw11: u32, cdw12: u32) -> [u8; 64] {
    let mut c = [0u8; 64];
    c[0] = opcode;
    c[2..4].copy_from_slice(&cid.to_le_bytes());
    c[4..8].copy_from_slice(&nsid.to_le_bytes());
    c[24..32].copy_from_slice(&prp1.to_le_bytes());
    c[32..40].copy_from_slice(&prp2.to_le_bytes());
    c[40..44].copy_from_slice(&cdw10.to_le_bytes());
    c[44..48].copy_from_slice(&cdw11.to_le_bytes());
    c[48..52].copy_from_slice(&cdw12.to_le_bytes());
    c
}

impl Nvme {
    /// The first NVMe controller (PCI class 01:08:02), reset and brought up with one I/O
    /// queue pair. `ntf`/`bits`: the notification its interrupt signals.
    pub fn open(ntf: CapSlot, bits: u64) -> Option<Nvme> {
        let dev = pci::scan().into_iter().map(|(d, _)| d).find(|d| pci::read32(*d, 0x08) >> 8 == 0x01_08_02)?;
        let bar = pci::bar(dev, 0)?;
        pci::enable(dev);
        // Registers and the doorbells of the two queue pairs (any stride).
        let reg = map_region(bar, 0, 0x2000)?;
        let cap = reg.r64(CAP);
        let stride = 4usize << ((cap >> 32) & 0xF);
        if (cap >> 48) & 0xF != 0 {
            dprintln!("nvme: the controller's smallest page is larger than 4 KiB; not driven");
            return None;
        }
        // CAP.TO: how long a state change may take, in 500 ms units.
        let timeout_ms = (((cap >> 24) & 0xFF) * 500).max(1000);
        let wait_ready = |want: u32| {
            let until = sys::uptime_ms() + timeout_ms;
            while reg.r32(CSTS) & 1 != want {
                if reg.r32(CSTS) & 2 != 0 || sys::uptime_ms() > until {
                    return false;
                }
                sys::yield_now();
            }
            true
        };
        reg.w32(CC, reg.r32(CC) & !1);
        if !wait_ready(0) {
            dprintln!("nvme: the controller did not stop (CSTS {:#x})", reg.r32(CSTS));
            return None;
        }
        let irq = Self::msix(dev, ntf, bits);
        let (admin, io) = (Queue::new(0)?, Queue::new(1)?);
        reg.w32(AQA, (QUEUE as u32 - 1) | (QUEUE as u32 - 1) << 16);
        reg.w64(ASQ, admin.sq.pa);
        reg.w64(ACQ, admin.cq.pa);
        // Enable: NVM command set, 4 KiB pages, 64-byte submission and 16-byte completion entries.
        reg.w32(CC, 1 | 6 << 16 | 4 << 20);
        if !wait_ready(1) {
            dprintln!("nvme: the controller did not start (CSTS {:#x})", reg.r32(CSTS));
            return None;
        }
        let lists = DmaBuf::new(DEPTH as u64)?;
        let mut n = Nvme { dev, reg, stride, admin, io, irq, lists, sectors: 0, lba_shift: 9, max_bytes: MAX_COMMAND_BYTES, write_cache: false, model: String::new() };
        let page = DmaBuf::new(1)?;
        // Identify controller: model, the largest transfer (MDTS, in pages as a power of
        // two; 0 = no limit), the volatile write cache.
        n.admin_command(ADMIN_IDENTIFY, 0, page.pa, 1, 0).ok()?;
        let id = page.as_slice();
        n.model = String::from_utf8_lossy(&id[24..64]).trim().into();
        if id[77] != 0 {
            n.max_bytes = n.max_bytes.min(4096usize << id[77].min(16));
        }
        n.write_cache = id[525] & 1 != 0;
        // Identify namespace 1: its size and block size.
        n.admin_command(ADMIN_IDENTIFY, 1, page.pa, 0, 0).ok()?;
        let id = page.as_slice();
        let blocks = u64::from_le_bytes(id[0..8].try_into().unwrap());
        let format = (id[26] & 0xF) as usize;
        n.lba_shift = id[128 + format * 4 + 2] as u32;
        if !(9..=12).contains(&n.lba_shift) || blocks == 0 {
            dprintln!("nvme: namespace 1 has {blocks} blocks of 2^{} bytes; not driven", n.lba_shift);
            return None;
        }
        n.sectors = blocks << (n.lba_shift - 9);
        // The I/O queue pair: its completion queue (interrupt vector 0 when there is one),
        // then its submission queue.
        let size = (QUEUE as u32 - 1) << 16 | 1;
        n.admin_command(ADMIN_CREATE_CQ, 0, n.io.cq.pa, size, 1 | if n.irq.is_some() { 2 } else { 0 }).ok()?;
        n.admin_command(ADMIN_CREATE_SQ, 0, n.io.sq.pa, size, 1 | 1 << 16).ok()?;
        Some(n)
    }

    /// Program MSI-X entry 0 to signal `ntf` and turn MSI-X on.
    fn msix(dev: Device, ntf: CapSlot, bits: u64) -> Option<(CapSlot, CapSlot)> {
        let off = pci::capabilities(dev).find(|(id, _)| *id == 0x11).map(|(_, off)| off)?;
        let table = pci::read32(dev, off + 4);
        let base = pci::bar(dev, (table & 7) as u8)?;
        let t = map_region(base, table & !7, 16)?;
        let (irq_cap, addr, data) = bind_msi(ntf, bits)?;
        t.w32(0, addr);
        t.w32(4, 0);
        t.w32(8, data);
        t.w32(12, 0);
        let ctrl = pci::read16(dev, off + 2);
        pci::write16(dev, off + 2, (ctrl | 1 << 15) & !(1 << 14));
        Some((ntf, irq_cap))
    }

    fn doorbell(&self, queue: u16, completion: bool, value: u16) {
        self.reg.w32(DOORBELLS + (2 * queue as usize + completion as usize) * self.stride, value as u32);
    }

    fn submit(&mut self, io: bool, c: &[u8; 64]) {
        let q = if io { &mut self.io } else { &mut self.admin };
        let at = q.tail as usize * 64;
        q.sq.as_slice()[at..at + 64].copy_from_slice(c);
        q.tail = (q.tail + 1) % QUEUE;
        let (id, tail) = (q.id, q.tail);
        self.doorbell(id, false, tail);
    }

    /// The next completion of a queue, if one is there: (command id, status; 0 = success).
    fn completed(&mut self, io: bool) -> Option<(u16, u16)> {
        let q = if io { &mut self.io } else { &mut self.admin };
        let at = q.head as usize * 16;
        let e = &q.cq.as_slice()[at..at + 16];
        let status = u16::from_le_bytes([e[14], e[15]]);
        if status & 1 != q.phase {
            return None;
        }
        let cid = u16::from_le_bytes([e[12], e[13]]);
        q.head = (q.head + 1) % QUEUE;
        if q.head == 0 {
            q.phase ^= 1;
        }
        let (id, head) = (q.id, q.head);
        self.doorbell(id, true, head);
        Some((cid, status >> 1))
    }

    /// Wait for the controller's interrupt (or give the CPU away when it is polled).
    fn wait(&self) {
        match self.irq {
            Some((ntf, irq_cap)) => {
                let _ = ipc::wait(ntf);
                let _ = sys::syscall1(Syscall::IrqAck, irq_cap as u64);
            }
            None => sys::yield_now(),
        }
    }

    /// One admin command, polled (interrupts come into play with the I/O queue).
    fn admin_command(&mut self, opcode: u8, nsid: u32, prp1: u64, cdw10: u32, cdw11: u32) -> Result<(), String> {
        self.submit(false, &command(opcode, 0, nsid, prp1, 0, cdw10, cdw11, 0));
        let until = sys::uptime_ms() + 5000;
        loop {
            if let Some((_, status)) = self.completed(false) {
                return if status == 0 { Ok(()) } else { Err(alloc::format!("nvme: admin command {opcode:#x} status {status:#x}")) };
            }
            if sys::uptime_ms() > until {
                return Err(alloc::format!("nvme: admin command {opcode:#x} timed out"));
            }
            sys::yield_now();
        }
    }

    /// The command for one piece of a transfer, with its PRP list in slot `slot`'s page.
    fn io_command(&mut self, slot: usize, io: &Io) -> [u8; 64] {
        let first = 4096 - (io.pa & 0xFFF) as usize;
        let prp2 = if io.bytes <= first {
            0
        } else if io.bytes <= first + 4096 {
            io.pa + first as u64
        } else {
            let list = &mut self.lists.as_slice()[slot * 4096..(slot + 1) * 4096];
            let mut at = io.pa + first as u64;
            for entry in list.chunks_mut(8).take((io.bytes - first).div_ceil(4096)) {
                entry.copy_from_slice(&at.to_le_bytes());
                at += 4096;
            }
            self.lists.pa + (slot * 4096) as u64
        };
        let block = io.lba >> (self.lba_shift - 9);
        let blocks = (io.bytes >> self.lba_shift) as u32;
        command(if io.write { NVM_WRITE } else { NVM_READ }, slot as u16, 1, io.pa, prp2, block as u32, (block >> 32) as u32, blocks - 1)
    }

    /// Every transfer of `ios`, up to `DEPTH` commands in flight; returns when all have
    /// completed (the first error, if any).
    pub fn transfer(&mut self, ios: &[Io]) -> Result<(), String> {
        let block = 1usize << self.lba_shift;
        // The largest piece: the controller's limit, in whole blocks.
        let piece = self.max_bytes & !(block - 1);
        let mut pieces: Vec<Io> = Vec::new();
        for io in ios {
            if io.bytes == 0 || io.bytes % block != 0 || io.lba % (block as u64 / 512) != 0 {
                return Err(alloc::format!("nvme: a transfer of {} bytes at sector {} does not fit {block}-byte blocks", io.bytes, io.lba));
            }
            if io.lba + (io.bytes / 512) as u64 > self.sectors {
                return Err(String::from("beyond capacity"));
            }
            let mut done = 0;
            while done < io.bytes {
                // After the first piece the address is whatever it is: PRP1 may start
                // anywhere in a page.
                let n = (io.bytes - done).min(piece);
                pieces.push(Io { write: io.write, lba: io.lba + (done / 512) as u64, pa: io.pa + done as u64, bytes: n });
                done += n;
            }
        }
        let mut busy = [false; DEPTH];
        let (mut next, mut pending) = (0, 0);
        let mut failed: Option<String> = None;
        while next < pieces.len() || pending > 0 {
            while next < pieces.len() {
                let Some(slot) = busy.iter().position(|b| !b) else { break };
                let c = self.io_command(slot, &pieces[next]);
                self.submit(true, &c);
                busy[slot] = true;
                pending += 1;
                next += 1;
            }
            // What has completed already, before waiting: an interrupt that came for an
            // earlier completion must not be waited for again.
            let mut any = false;
            while let Some((cid, status)) = self.completed(true) {
                any = true;
                if let Some(b) = busy.get_mut(cid as usize) {
                    *b = false;
                }
                pending -= 1;
                if status != 0 && failed.is_none() {
                    failed = Some(alloc::format!("nvme: device status {status:#x}"));
                }
            }
            if !any && pending > 0 {
                self.wait();
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// Everything written so far on stable storage.
    pub fn flush(&mut self) -> Result<(), String> {
        if !self.write_cache {
            return Ok(());
        }
        self.submit(true, &command(NVM_FLUSH, 0, 1, 0, 0, 0, 0, 0));
        loop {
            if let Some((_, status)) = self.completed(true) {
                return if status == 0 { Ok(()) } else { Err(alloc::format!("nvme: flush status {status:#x}")) };
            }
            self.wait();
        }
    }
}
