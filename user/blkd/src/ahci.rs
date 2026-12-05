//! AHCI (Serial ATA AHCI 1.3.1) driver: SATA disks on real hardware
//! (docs/proposals/2026-11-20-single-guest-roadmap.md, Stage 6). The host this is for has
//! an Intel controller in RAID mode (PCI class 01:04), which is an AHCI controller all the
//! same; QEMU's q35 has one in AHCI mode (01:06).
//!
//! One controller, every port with an ATA disk on it. Commands are READ/WRITE DMA EXT
//! (48-bit LBA) and FLUSH CACHE EXT, several issued at once on a port's command slots
//! (the controller runs them one after the other; native command queuing is not used
//! yet). Data is described by physical addresses (PRD entries): a transfer is a
//! physically contiguous range. One MSI vector, or polling when the controller has none.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Syscall};
use prism_rt::{dprintln, ipc, sys};
use prism_virtio::DmaBuf;
use prism_virtio::pci::{self, Device};
use prism_virtio::transport::{Mmio, bind_msi, map_region};

use crate::nvme::Io;

// Controller registers.
const CAP: usize = 0x00;
const GHC: usize = 0x04;
const IS: usize = 0x08;
const PI: usize = 0x0C;
// Port registers, from 0x100 + port * 0x80.
const P_CLB: usize = 0x00;
const P_FB: usize = 0x08;
const P_IS: usize = 0x10;
const P_IE: usize = 0x14;
const P_CMD: usize = 0x18;
const P_TFD: usize = 0x20;
const P_SIG: usize = 0x24;
const P_SSTS: usize = 0x28;
const P_SERR: usize = 0x30;
const P_CI: usize = 0x38;

const CMD_ST: u32 = 1 << 0;
const CMD_FRE: u32 = 1 << 4;
const CMD_FR: u32 = 1 << 14;
const CMD_CR: u32 = 1 << 15;
/// Task file error (a command failed).
const IS_TFES: u32 = 1 << 30;

const ATA_IDENTIFY: u8 = 0xEC;
const ATA_READ_DMA_EXT: u8 = 0x25;
const ATA_WRITE_DMA_EXT: u8 = 0x35;
const ATA_FLUSH_EXT: u8 = 0xEA;

/// Command slots used per port (a controller has up to 32).
const SLOTS: usize = 8;
/// Bytes of one command table: the command FIS area (128) and one PRD entry (16); a PRD
/// entry describes up to 4 MiB, and a command here transfers at most `MAX_COMMAND_BYTES`.
const TABLE: usize = 256;
/// The most one command transfers: 65535 sectors is the command's limit; this keeps a
/// command within one PRD entry.
const MAX_COMMAND_BYTES: usize = 2 << 20;

/// A disk found on a port.
pub struct Port {
    pub number: u32,
    reg: Mmio,
    /// Command list (1 KiB), received-FIS area (256 bytes) and `SLOTS` command tables.
    mem: DmaBuf,
    /// Size in 512-byte sectors.
    pub sectors: u64,
    pub model: String,
    /// The disk has a volatile write cache (a flush means something).
    pub write_cache: bool,
    max_slots: usize,
}

pub struct Ahci {
    pub dev: Device,
    hba: Mmio,
    /// MSI: the notification the vector signals and its capability (`IrqAck`).
    irq: Option<(CapSlot, CapSlot)>,
    pub ports: Vec<Port>,
    /// The controller takes 64-bit addresses.
    wide: bool,
}

// SAFETY: raw MMIO pointers valid for the process lifetime; blkd serves on one thread.
unsafe impl Send for Ahci {}

fn spin_until(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let until = sys::uptime_ms() + ms;
    while !done() {
        if sys::uptime_ms() > until {
            return false;
        }
        sys::yield_now();
    }
    true
}

impl Port {
    const LIST: usize = 0;
    const FIS: usize = 1024;
    const TABLES: usize = 2048;

    /// Fill slot `slot`: a host-to-device register FIS for `command` at `lba` with `count`
    /// sectors, and its data (none when `bytes` is 0).
    fn prepare(&mut self, slot: usize, command: u8, lba: u64, count: u16, pa: u64, bytes: usize, write: bool) {
        let table_pa = self.mem.pa + (Self::TABLES + slot * TABLE) as u64;
        let m = self.mem.as_slice();
        let t = &mut m[Self::TABLES + slot * TABLE..Self::TABLES + (slot + 1) * TABLE];
        t.fill(0);
        t[0] = 0x27; // register FIS, host to device
        t[1] = 0x80; // a command (not a control update)
        t[2] = command;
        t[4..7].copy_from_slice(&lba.to_le_bytes()[0..3]);
        t[7] = 0x40; // LBA mode
        t[8..11].copy_from_slice(&lba.to_le_bytes()[3..6]);
        t[12..14].copy_from_slice(&count.to_le_bytes());
        if bytes > 0 {
            t[128..136].copy_from_slice(&pa.to_le_bytes());
            t[140..144].copy_from_slice(&(bytes as u32 - 1).to_le_bytes());
        }
        // The slot's header: FIS length 5 dwords, direction, one PRD entry or none.
        let h = &mut m[Self::LIST + slot * 32..Self::LIST + (slot + 1) * 32];
        h.fill(0);
        let flags: u32 = 5 | if write { 1 << 6 } else { 0 } | if bytes > 0 { 1 << 16 } else { 0 };
        h[0..4].copy_from_slice(&flags.to_le_bytes());
        h[8..16].copy_from_slice(&table_pa.to_le_bytes());
    }

    /// The task file after a failed command, as text.
    fn failure(&self) -> String {
        let tfd = self.reg.r32(P_TFD);
        alloc::format!("ahci: port {} status {:#x} error {:#x}", self.number, tfd & 0xFF, (tfd >> 8) & 0xFF)
    }
}

impl Ahci {
    /// The first AHCI controller (PCI class 01:06, or Intel's RAID-mode ids of class
    /// 01:04), with every ATA disk on its ports identified. `ntf`/`bits`: the notification
    /// its interrupt signals.
    pub fn open(ntf: CapSlot, bits: u64) -> Option<Ahci> {
        let dev = pci::scan().into_iter().find(|(d, id)| {
            let class = pci::read32(*d, 0x08) >> 16;
            class == 0x0106 || class == 0x0104 && id & 0xFFFF == 0x8086
        })?.0;
        // The AHCI registers are BAR 5.
        let bar = pci::bar(dev, 5).filter(|b| *b != 0)?;
        pci::enable(dev);
        // Its registers for the ports it has, no further: a controller with 30 ports or
        // fewer (QEMU's ICH9 has 6, in a BAR of one page) needs one page, and the page
        // after the BAR is another device's (H4: DevMemCreate maps only inside a BAR).
        let mut hba = map_region(bar, 0, 0x1000)?;
        let need = 0x100 + (32 - hba.r32(PI).leading_zeros()) * 0x80;
        if need > 0x1000 {
            hba = map_region(bar, 0, need)?;
        }
        // AHCI mode on; the firmware's settings (ports implemented, staggered spin-up) stay.
        hba.w32(GHC, hba.r32(GHC) | 1 << 31);
        let cap = hba.r32(CAP);
        let wide = cap & 1 << 31 != 0;
        let max_slots = (((cap >> 8) & 0x1F) as usize + 1).min(SLOTS);
        let irq = Self::msi(dev, ntf, bits);
        let implemented = hba.r32(PI);
        let mut ahci = Ahci { dev, hba, irq, ports: Vec::new(), wide };
        for number in 0..32u32 {
            if implemented & 1 << number == 0 {
                continue;
            }
            let reg = Mmio { base: unsafe { hba.base.add(0x100 + number as usize * 0x80) } };
            // A device is there and the link is up (DET 3), and it is an ATA disk (not
            // an optical drive, a port multiplier or an enclosure).
            if reg.r32(P_SSTS) & 0xF != 3 || reg.r32(P_SIG) != 0x0000_0101 {
                continue;
            }
            // Stop the port before giving it our memory.
            reg.w32(P_CMD, reg.r32(P_CMD) & !CMD_ST);
            if !spin_until(500, || reg.r32(P_CMD) & CMD_CR == 0) {
                dprintln!("ahci: port {number} did not stop; skipped");
                continue;
            }
            reg.w32(P_CMD, reg.r32(P_CMD) & !CMD_FRE);
            if !spin_until(500, || reg.r32(P_CMD) & CMD_FR == 0) {
                dprintln!("ahci: port {number} did not stop receiving; skipped");
                continue;
            }
            let Some(mem) = DmaBuf::new(((Port::TABLES + SLOTS * TABLE) as u64).div_ceil(4096)) else { continue };
            if !wide && mem.pa + mem.len() as u64 > 1 << 32 {
                dprintln!("ahci: the controller takes 32-bit addresses only and the port's memory is above 4 GiB; port {number} skipped");
                continue;
            }
            mem.as_slice().fill(0);
            reg.w64(P_CLB, mem.pa + Port::LIST as u64);
            reg.w64(P_FB, mem.pa + Port::FIS as u64);
            reg.w32(P_SERR, 0xFFFF_FFFF);
            reg.w32(P_IS, 0xFFFF_FFFF);
            reg.w32(P_CMD, reg.r32(P_CMD) | CMD_FRE);
            reg.w32(P_CMD, reg.r32(P_CMD) | CMD_ST);
            // Device-to-host, PIO setup, DMA setup and set-device-bits FISes, and errors.
            reg.w32(P_IE, 0xF | IS_TFES);
            let mut port = Port { number, reg, mem, sectors: 0, model: String::new(), write_cache: false, max_slots };
            match ahci.identify(&mut port) {
                Ok(()) => ahci.ports.push(port),
                Err(e) => dprintln!("{e}; port {number} skipped"),
            }
        }
        if ahci.irq.is_some() {
            hba.w32(IS, 0xFFFF_FFFF);
            hba.w32(GHC, hba.r32(GHC) | 1 << 1);
        }
        Some(ahci)
    }

    /// Program the controller's MSI capability to signal `ntf` and turn it on.
    fn msi(dev: Device, ntf: CapSlot, bits: u64) -> Option<(CapSlot, CapSlot)> {
        let off = pci::capabilities(dev).find(|(id, _)| *id == 0x05).map(|(_, off)| off)?;
        let (irq_cap, addr, data) = bind_msi(ntf, bits)?;
        let control = pci::read16(dev, off + 2);
        pci::write32(dev, off + 4, addr);
        if control & 1 << 7 != 0 {
            pci::write32(dev, off + 8, 0);
            pci::write16(dev, off + 12, data as u16);
        } else {
            pci::write16(dev, off + 8, data as u16);
        }
        // One vector, enabled.
        pci::write16(dev, off + 2, (control & !(7 << 4)) | 1);
        Some((ntf, irq_cap))
    }

    /// Wait for the controller's interrupt (or give the CPU away when it is polled), and
    /// clear what the interrupt reported.
    fn wait(&self, port: &Port) {
        match self.irq {
            Some((ntf, irq_cap)) => {
                let _ = ipc::wait(ntf);
                port.reg.w32(P_IS, port.reg.r32(P_IS));
                self.hba.w32(IS, 1 << port.number);
                let _ = sys::syscall1(Syscall::IrqAck, irq_cap as u64);
            }
            None => sys::yield_now(),
        }
    }

    /// IDENTIFY DEVICE: size, model, write cache. Polled.
    fn identify(&self, port: &mut Port) -> Result<(), String> {
        let page = DmaBuf::new(1).ok_or("ahci: no memory")?;
        if !self.wide && page.pa >= 1 << 32 {
            return Err(String::from("ahci: identify buffer above 4 GiB on a 32-bit controller"));
        }
        port.prepare(0, ATA_IDENTIFY, 0, 0, page.pa, 512, false);
        port.reg.w32(P_CI, 1);
        if !spin_until(5000, || port.reg.r32(P_CI) & 1 == 0 || port.reg.r32(P_IS) & IS_TFES != 0) || port.reg.r32(P_IS) & IS_TFES != 0 {
            return Err(alloc::format!("ahci: port {}: identify failed", port.number));
        }
        port.reg.w32(P_IS, port.reg.r32(P_IS));
        let id = page.as_slice();
        let word = |n: usize| u16::from_le_bytes([id[n * 2], id[n * 2 + 1]]);
        if word(83) & 1 << 10 == 0 {
            return Err(alloc::format!("ahci: port {}: a disk without 48-bit addressing", port.number));
        }
        // A logical sector other than 512 bytes (word 106 bit 12) is not handled.
        if word(106) & 0xC000 == 0x4000 && word(106) & 1 << 12 != 0 {
            return Err(alloc::format!("ahci: port {}: logical sectors larger than 512 bytes", port.number));
        }
        port.sectors = (100..104).rev().fold(0u64, |n, w| n << 16 | word(w) as u64);
        // The model is ASCII with the bytes of each word swapped.
        let model: Vec<u8> = (27..47).flat_map(|w| [id[w * 2 + 1], id[w * 2]]).collect();
        port.model = String::from_utf8_lossy(&model).trim().into();
        port.write_cache = word(85) & 1 << 5 != 0;
        Ok(())
    }

    /// Every transfer of `ios` on port index `p`, up to the port's slots in flight; returns
    /// when all have completed (the first error, if any).
    pub fn transfer(&mut self, p: usize, ios: &[Io]) -> Result<(), String> {
        let wide = self.wide;
        let mut pieces: Vec<Io> = Vec::new();
        {
            let port = &self.ports[p];
            for io in ios {
                if io.bytes == 0 || io.bytes % 512 != 0 {
                    return Err(String::from("bad length"));
                }
                if io.lba + (io.bytes / 512) as u64 > port.sectors {
                    return Err(String::from("beyond capacity"));
                }
                if !wide && io.pa + io.bytes as u64 > 1 << 32 {
                    return Err(String::from("ahci: memory above 4 GiB on a 32-bit controller"));
                }
                let mut done = 0;
                while done < io.bytes {
                    let n = (io.bytes - done).min(MAX_COMMAND_BYTES);
                    pieces.push(Io { write: io.write, lba: io.lba + (done / 512) as u64, pa: io.pa + done as u64, bytes: n });
                    done += n;
                }
            }
        }
        let slots = self.ports[p].max_slots;
        let (mut next, mut issued) = (0usize, 0u32);
        while next < pieces.len() || issued != 0 {
            while next < pieces.len() {
                let Some(slot) = (0..slots).find(|s| issued & 1 << s == 0) else { break };
                let io = pieces[next];
                let port = &mut self.ports[p];
                port.prepare(slot, if io.write { ATA_WRITE_DMA_EXT } else { ATA_READ_DMA_EXT }, io.lba, (io.bytes / 512) as u16, io.pa, io.bytes, io.write);
                port.reg.w32(P_CI, 1 << slot);
                issued |= 1 << slot;
                next += 1;
            }
            let port = &self.ports[p];
            if port.reg.r32(P_IS) & IS_TFES != 0 {
                let e = port.failure();
                port.reg.w32(P_IS, port.reg.r32(P_IS));
                return Err(e);
            }
            // A slot's bit in CI goes when its command has completed.
            let running = port.reg.r32(P_CI) & issued;
            if running == issued {
                self.wait(port);
            }
            issued = self.ports[p].reg.r32(P_CI) & issued;
        }
        Ok(())
    }

    /// Everything written so far to port index `p` on stable storage.
    pub fn flush(&mut self, p: usize) -> Result<(), String> {
        if !self.ports[p].write_cache {
            return Ok(());
        }
        self.ports[p].prepare(0, ATA_FLUSH_EXT, 0, 0, 0, 0, false);
        let port = &self.ports[p];
        port.reg.w32(P_CI, 1);
        // A flush of a large cache may take many seconds.
        let until = sys::uptime_ms() + 60_000;
        while port.reg.r32(P_CI) & 1 != 0 {
            if port.reg.r32(P_IS) & IS_TFES != 0 {
                let e = port.failure();
                port.reg.w32(P_IS, port.reg.r32(P_IS));
                return Err(e);
            }
            if sys::uptime_ms() > until {
                return Err(alloc::format!("ahci: port {}: flush timed out", port.number));
            }
            self.wait(port);
        }
        Ok(())
    }
}
