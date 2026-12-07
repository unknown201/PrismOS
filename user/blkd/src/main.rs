//! `blkd`: the block service: a virtio-blk driver (spec ADR-008, Stage 3b) and, when the
//! machine has no virtio disk, NVMe, AHCI and USB ones (`nvme.rs`, `ahci.rs`, `xhci.rs` with
//! `usbms.rs`). On such a machine
//! there may be disks that are not PrismOS's: only a disk that carries PrismOS's partitions,
//! or one that is blank, is ever served (`Owner`); every other disk is left alone, unread
//! beyond its first megabyte and never written.
//!
//! Finds the PrismOS partitions in the boot disk's GPT (`boot`, `prism-meta`, `prism-data`)
//! and serves them (`prism_abi::blk`). Clients never see the rest of the disk, and a
//! capability badged with partitions (`blk::badge`) reaches only those: `casd` gets the
//! metadata and data partitions, `pkgd` the ESP. init alone (unbadged) reaches the whole
//! disk (`PART_DISK`), to install PrismOS on a blank one, and asks for the table again
//! afterwards (`RESCAN`).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::{string::String, collections::BTreeMap, boxed::Box};

use prism_abi::{CapSlot, Rights, blk, slots};
use prism_rt::{cap, dprintln, ipc, mem};
use prism_virtio::{BLK_IDS, Buf, DmaBuf, Transport, Virtqueue};

use nvme::Io;

mod ahci;
mod nvme;
mod usbhub;
mod usbms;
mod xhci;

prism_rt::entry!(main);

const BIT_IRQ: u64 = 1 << 0;
const REQ_IN: u32 = 0;
const REQ_OUT: u32 = 1;
const SECTOR: usize = 512;
const META_NAME: &str = "prism-meta";
/// The name the metadata partition had before CasFS (disks flashed earlier).
const META_OLD_NAME: &str = "prism-store";
const REQ_FLUSH: u32 = 4;
const F_FLUSH: u64 = 1 << 9;
/// Sectors per request through the queue (the IPC path moves one at a time).
/// Sectors per virtio request: the request buffer holds a 512-byte header plus this many.
const MAX_SECTORS: usize = blk::MAX_FRAME_SECTORS;

/// Device time per request (diagnostics: what more requests in flight could buy): by kind
/// (0 write, 1 read, 2 flush) and size (up to 4 KiB, 64 KiB, 256 KiB, larger): count, total
/// and longest microseconds. Printed and reset every 30 s.
static mut STATS: [[(u64, u64, u64); 4]; 3] = [[(0, 0, 0); 4]; 3];
/// WRITE_VEC requests and the writes they carried (for the 30 s line).
static VEC_STATS: (core::sync::atomic::AtomicU64, core::sync::atomic::AtomicU64) = (core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0));
/// Requests of one WRITE_VEC on the queue at once (each takes three descriptors).
const VEC_SLOTS: usize = 21;
/// Depth probes made (each reads other places).
static PROBES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static mut STATS_SINCE: u64 = 0;
/// Bytes by kind (as STATS) in the 30 s.
static mut BYTES: [u64; 3] = [0; 3];

fn note(kind: usize, bytes: usize, us: u64) {
    let size = if bytes <= 4096 { 0 } else if bytes <= 65536 { 1 } else if bytes <= 262144 { 2 } else { 3 };
    // SAFETY: blkd serves on one thread.
    unsafe {
        let e = &mut (*core::ptr::addr_of_mut!(STATS))[kind][size];
        e.0 += 1;
        e.1 += us;
        e.2 = e.2.max(us);
        (*core::ptr::addr_of_mut!(BYTES))[kind] += bytes as u64;
    }
}

/// Every 30 s: the device's time per request, as blkd saw it.
fn report_stats() {
    let now = prism_rt::sys::uptime_us();
    // SAFETY: as in `note`.
    unsafe {
        let since = &mut *core::ptr::addr_of_mut!(STATS_SINCE);
        if *since == 0 {
            *since = now;
            return;
        }
        if now - *since < 30_000_000 {
            return;
        }
        *since = now;
        let s = &mut *core::ptr::addr_of_mut!(STATS);
        let mut line = String::new();
        for (k, name) in ["write", "read", "flush"].iter().enumerate() {
            for (z, size) in ["<=4K", "<=64K", "<=256K", ">256K"].iter().enumerate() {
                let (n, total, max) = s[k][z];
                if n > 0 {
                    line.push_str(&alloc::format!("{name} {size} {n} in {} ms avg, {} ms max; ", total / n / 1000, max / 1000));
                }
            }
        }
        *s = [[(0, 0, 0); 4]; 3];
        let vecs = VEC_STATS.0.swap(0, core::sync::atomic::Ordering::Relaxed);
        let vec_writes = VEC_STATS.1.swap(0, core::sync::atomic::Ordering::Relaxed);
        let b = core::mem::take(&mut *core::ptr::addr_of_mut!(BYTES));
        dprintln!("blkd: device in 30 s (wrote {} KiB, read {} KiB; {vecs} vectored requests carrying {vec_writes} writes; the rest one at a time): {line}", b[0] >> 10, b[1] >> 10);
    }
}

/// Where a disk on real hardware is: the NVMe namespace, an AHCI port (by index), a USB
/// disk (by index).
#[derive(Clone, Copy, PartialEq, Debug)]
enum At {
    Nvme,
    Ahci(usize),
    Usb(usize),
}

/// The machine's real disk controllers (none of them on a virtio-only machine).
struct Machine {
    nvme: Option<nvme::Nvme>,
    ahci: Option<ahci::Ahci>,
    xhci: Option<xhci::Xhci>,
    usb: alloc::vec::Vec<usbms::UsbDisk>,
    /// Disks that are not PrismOS's, in the order found: readable through
    /// `blk::FOREIGN_READ_FRAME`; written only when on the write list below.
    foreign: alloc::vec::Vec<(At, u64, String)>,
    /// The write list: per foreign disk, the GUID of the pool it was listed for (by
    /// init, on the owner's word; `blk::FOREIGN_ALLOW`) and the disk's own id in that
    /// pool. Empty unless the owner said so.
    writable: alloc::vec::Vec<Option<(u64, u64)>>,
    /// Whether a transfer waits here for a USB disk that stopped answering (see
    /// usbms.rs `patient`): not while a request for a foreign disk is answered.
    patient: bool,
}

impl Machine {
    fn none() -> Machine {
        Machine { nvme: None, ahci: None, xhci: None, usb: alloc::vec::Vec::new(), foreign: alloc::vec::Vec::new(), writable: alloc::vec::Vec::new(), patient: true }
    }
    fn transfer(&mut self, at: At, ios: &[nvme::Io]) -> Result<(), String> {
        match at {
            At::Nvme => self.nvme.as_mut().ok_or("no NVMe disk")?.transfer(ios),
            At::Ahci(p) => self.ahci.as_mut().ok_or("no SATA disk")?.transfer(p, ios),
            At::Usb(i) => {
                let x = self.xhci.as_mut().ok_or("no USB disk")?;
                let usb = self.usb.get_mut(i).ok_or("no USB disk")?;
                usb.patient = self.patient;
                usb.transfer(x, ios)
            }
        }
    }
    fn flush(&mut self, at: At) -> Result<(), String> {
        match at {
            At::Nvme => self.nvme.as_mut().ok_or("no NVMe disk")?.flush(),
            At::Ahci(p) => self.ahci.as_mut().ok_or("no SATA disk")?.flush(p),
            At::Usb(i) => {
                let x = self.xhci.as_mut().ok_or("no USB disk")?;
                let usb = self.usb.get_mut(i).ok_or("no USB disk")?;
                usb.patient = self.patient;
                usb.flush(x)
            }
        }
    }
    fn dev(&self, at: At) -> Option<prism_virtio::pci::Device> {
        match at {
            At::Nvme => self.nvme.as_ref().map(|n| n.dev),
            At::Ahci(_) => self.ahci.as_ref().map(|a| a.dev),
            At::Usb(_) => self.xhci.as_ref().map(|x| x.dev),
        }
    }
    fn sectors(&self, at: At) -> u64 {
        match at {
            At::Nvme => self.nvme.as_ref().map_or(0, |n| n.sectors),
            At::Ahci(p) => self.ahci.as_ref().and_then(|a| a.ports.get(p)).map_or(0, |p| p.sectors),
            At::Usb(i) => self.usb.get(i).map_or(0, |d| d.sectors),
        }
    }
    fn write_cache(&self, at: At) -> bool {
        match at {
            At::Nvme => self.nvme.as_ref().is_some_and(|n| n.write_cache),
            At::Ahci(p) => self.ahci.as_ref().and_then(|a| a.ports.get(p)).is_some_and(|p| p.write_cache),
            // Asked to flush always: an enclosure's bridge does not say what its disk caches.
            At::Usb(_) => true,
        }
    }
}

fn name_of(at: At) -> &'static str {
    match at {
        At::Nvme => "nvme",
        At::Ahci(_) => "ahci",
        At::Usb(_) => "usb",
    }
}

/// Whose a disk is, from its first megabyte.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Owner {
    /// Its GPT names PrismOS's partitions.
    Prism,
    /// Nothing is on it: PrismOS may be installed there.
    Blank,
    /// Anything else: another system's disk, or data. Never written.
    Foreign,
}

/// The names in a GPT held in `first` (the disk's first megabyte), PrismOS's among them?
fn owner_of(first: &[u8]) -> Owner {
    if first.iter().all(|&b| b == 0) {
        return Owner::Blank;
    }
    let hdr = &first[SECTOR..2 * SECTOR];
    if &hdr[0..8] != b"EFI PART" {
        return Owner::Foreign;
    }
    // The header's numbers are the disk's: checked, never wrapped (review 3, M9).
    let Some(entries) = usize::try_from(u64::from_le_bytes(hdr[72..80].try_into().unwrap())).ok().and_then(|lba| lba.checked_mul(SECTOR)) else { return Owner::Foreign };
    let n = u32::from_le_bytes(hdr[80..84].try_into().unwrap()) as usize;
    let size = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as usize;
    if size < 128 {
        return Owner::Foreign;
    }
    for i in 0..n.min(128) {
        let Some(at) = i.checked_mul(size).and_then(|o| entries.checked_add(o)) else { break };
        let Some(e) = first.get(at..at.saturating_add(128)) else { break };
        let name: String = e[56..128].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).filter_map(|u| char::from_u32(u as u32)).collect();
        if name == META_NAME || name == META_OLD_NAME {
            return Owner::Prism;
        }
    }
    Owner::Foreign
}

/// The machine's real disks, each named with its verdict. With `choose`, the disk to
/// serve: the first that is PrismOS's, else the first blank one (a machine with a virtio
/// disk serves that and chooses none here). Every disk that is neither is kept as a
/// foreign one: readable, never written.
fn open_hardware(ntf: CapSlot, choose: bool) -> (Machine, Option<At>) {
    let mut m = Machine::none();
    let Some(first) = DmaBuf::new(256) else { return (m, None) };
    let read = Io { write: false, lba: 0, pa: first.pa, bytes: 1 << 20 };
    let mut pick: Option<(Owner, At)> = None;
    m.nvme = nvme::Nvme::open(ntf, BIT_IRQ);
    m.ahci = ahci::Ahci::open(ntf, BIT_IRQ);
    m.xhci = xhci::Xhci::open(ntf, BIT_IRQ);
    m.usb = m.xhci.as_mut().map(usbms::UsbDisk::find).unwrap_or_default();
    let mut found: alloc::vec::Vec<(At, String, String)> = alloc::vec::Vec::new();
    if let Some(n) = m.nvme.as_ref() {
        found.push((At::Nvme, String::from("nvme"), n.model.clone()));
    }
    if let Some(a) = m.ahci.as_ref() {
        for (p, port) in a.ports.iter().enumerate() {
            found.push((At::Ahci(p), alloc::format!("ahci port {}", port.number), port.model.clone()));
        }
    }
    for (i, d) in m.usb.iter().enumerate() {
        found.push((At::Usb(i), alloc::format!("usb port {}", d.port), d.model.clone()));
    }
    for (at, what, model) in found {
        let sectors = m.sectors(at);
        let owner = if sectors >= 2048 { m.transfer(at, &[read]).map(|_| owner_of(first.as_slice())) } else { Ok(Owner::Foreign) };
        match &owner {
            Ok(Owner::Prism) if choose => dprintln!("blkd: {what} {model:?}, {} MiB: a PrismOS disk", sectors / 2048),
            Ok(Owner::Blank) if choose => dprintln!("blkd: {what} {model:?}, {} MiB: blank", sectors / 2048),
            Ok(Owner::Prism) | Ok(Owner::Blank) => dprintln!("blkd: {what} {model:?}, {} MiB: not used (the system disk is the virtio one)", sectors / 2048),
            Ok(Owner::Foreign) => dprintln!("blkd: {what} {model:?}, {} MiB: not PrismOS's; read-only, never written", sectors / 2048),
            Err(e) => dprintln!("blkd: {what} {model:?}, {} MiB: could not be read ({e}); left alone", sectors / 2048),
        }
        match owner {
            Ok(Owner::Foreign) => m.foreign.push((at, sectors, model)),
            Ok(o) if choose && (o == Owner::Prism && pick.is_none_or(|p| p.0 != Owner::Prism) || o == Owner::Blank && pick.is_none()) => pick = Some((o, at)),
            _ => {}
        }
    }
    (m, pick.map(|p| p.1))
}

struct Disk {
    t: Option<Transport>,
    q: Option<Virtqueue>,
    /// The machine's real controllers, and the disk served when it is one of theirs
    /// (then `t` and `q` are None).
    machine: Machine,
    system: Option<At>,
    /// Request area: header (16) at 0, status (1) at 16, data from 512.
    req: Option<DmaBuf>,
    ntf: CapSlot,
    capacity: u64,
    physical: u64,
    staged: Option<BTreeMap<u64, Box<[u8; 4096]>>>,
    /// The device offers VIRTIO_BLK_F_FLUSH.
    flush: bool,
    /// Headers and statuses of the requests of a WRITE_VEC (32 bytes each).
    slots: Option<DmaBuf>,
    meta_start: u64,
    meta_sectors: u64,
    esp_start: u64,
    esp_sectors: u64,
    data_start: u64,
    data_sectors: u64,
}

impl Disk {
    fn io(&mut self, write: bool, lba: u64, data: &mut [u8]) -> Result<(), String> {
        if lba.checked_add((data.len()/512) as u64).is_none_or(|end| end > self.capacity) { return Err("beyond capacity".into()); }
        if let Some(blocks) = &mut self.staged {
            for (i, sector) in data.as_chunks_mut::<512>().0.iter_mut().enumerate() {
                let at = lba + i as u64;
                let (block, off) = (at / 8, (at % 8) as usize * 512);
                if write {
                    if !blocks.contains_key(&block) && blocks.len() >= 131072 { return Err("live setup RAM disk is full (512 MiB)".into()); }
                    blocks.entry(block).or_insert_with(|| Box::new([0;4096]))[off..off+512].copy_from_slice(sector);
                } else if let Some(b) = blocks.get(&block) { sector.copy_from_slice(&b[off..off+512]); }
                else { sector.fill(0); }
            }
            return Ok(());
        }
        self.physical_io(write, lba, data)
    }
    fn physical_io(&mut self, write: bool, lba: u64, data: &mut [u8]) -> Result<(), String> {
        let req = self.req.as_ref().ok_or("no writable target disk (attach a virtio or NVMe disk)")?;
        if let Some(at) = self.system {
            let n = &mut self.machine;
            let sectors = data.len() / SECTOR;
            if sectors == 0 || sectors > MAX_SECTORS || !data.len().is_multiple_of(SECTOR) {
                return Err(String::from("bad length"));
            }
            if write {
                req.as_slice()[512..512 + data.len()].copy_from_slice(data);
            }
            let started = prism_rt::sys::uptime_us();
            n.transfer(at, &[nvme::Io { write, lba, pa: req.pa + 512, bytes: data.len() }])?;
            note(if write { 0 } else { 1 }, data.len(), prism_rt::sys::uptime_us() - started);
            if !write {
                data.copy_from_slice(&req.as_slice()[512..512 + data.len()]);
            }
            return Ok(());
        }
        let q = self.q.as_mut().ok_or("no target disk")?;
        let t = self.t.as_ref().ok_or("no target disk")?;
        let sectors = data.len() / SECTOR;
        if sectors == 0 || sectors > MAX_SECTORS || !data.len().is_multiple_of(SECTOR) {
            return Err(String::from("bad length"));
        }
        if lba + sectors as u64 > self.capacity {
            return Err(String::from("beyond capacity"));
        }
        let area = req.as_slice();
        area[0..4].copy_from_slice(&(if write { REQ_OUT } else { REQ_IN }).to_le_bytes());
        area[4..8].fill(0);
        area[8..16].copy_from_slice(&lba.to_le_bytes());
        area[16] = 0xFF;
        if write {
            area[512..512 + data.len()].copy_from_slice(data);
        }
        let chain = [
            Buf { pa: req.pa, len: 16, device_writes: false },
            Buf { pa: req.pa + 512, len: data.len() as u32, device_writes: !write },
            Buf { pa: req.pa + 16, len: 1, device_writes: true },
        ];
        let started = prism_rt::sys::uptime_us();
        let head = q.submit(&chain).ok_or("queue full")?;
        q.kick();
        loop {
            let _ = ipc::wait(self.ntf);
            let _ = prism_rt::sys::syscall1(prism_abi::Syscall::IrqAck, t.irq_cap as u64);
            while let Some((h, _)) = q.pop_used() {
                if h == head {
                    note(if write { 0 } else { 1 }, data.len(), prism_rt::sys::uptime_us() - started);
                    let status = req.as_slice()[16];
                    if status != 0 {
                        return Err(alloc::format!("device status {status}"));
                    }
                    if !write {
                        data.copy_from_slice(&req.as_slice()[512..512 + data.len()]);
                    }
                    return Ok(());
                }
            }
        }
    }

    /// Several writes from one physically contiguous frame (`blk::WRITE_VEC`), all on the
    /// queue at once: `writes` are (lba, sectors, byte offset). Each request has its own
    /// header and status in `slots`; the data goes straight from the frame (no copy).
    /// Returns when every write has completed.
    fn write_vec(&mut self, frame_pa: u64, writes: &[(u64, usize, usize)], mapped: &[u8]) -> Result<(), String> {
        if self.staged.is_some() {
            for &(lba, sectors, off) in writes {
                let mut piece = mapped[off..off + sectors * SECTOR].to_vec();
                self.io(true, lba, &mut piece)?;
            }
            return Ok(());
        }
        if let Some(at) = self.system {
            let n = &mut self.machine;
            let ios: alloc::vec::Vec<nvme::Io> = writes.iter().map(|&(lba, sectors, off)| nvme::Io { write: true, lba, pa: frame_pa + off as u64, bytes: sectors * SECTOR }).collect();
            let started = prism_rt::sys::uptime_us();
            n.transfer(at, &ios)?;
            note(0, ios.iter().map(|io| io.bytes).sum(), prism_rt::sys::uptime_us() - started);
            VEC_STATS.0.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            VEC_STATS.1.fetch_add(writes.len() as u64, core::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }
        let q = self.q.as_mut().ok_or("no target disk")?;
        let t = self.t.as_ref().ok_or("no target disk")?;
        let slots = self.slots.as_ref().ok_or("no request slots")?;
        for &(lba, sectors, _) in writes {
            if sectors == 0 || lba + sectors as u64 > self.capacity {
                return Err(String::from("beyond capacity"));
            }
        }
        let started = prism_rt::sys::uptime_us();
        // Each request: header (16 bytes) and status (1) in its slot of 32 bytes.
        let mut pending: alloc::vec::Vec<(u16, usize)> = alloc::vec::Vec::new();
        let mut next = 0;
        let mut failed: Option<String> = None;
        let area = slots.as_slice();
        while next < writes.len() || !pending.is_empty() {
            // Put on the queue what it takes.
            while next < writes.len() {
                let (lba, sectors, off) = writes[next];
                let slot = next % VEC_SLOTS;
                if pending.iter().any(|&(_, s)| s % VEC_SLOTS == slot) {
                    break;
                }
                let h = &mut area[slot * 32..slot * 32 + 32];
                h[0..4].copy_from_slice(&REQ_OUT.to_le_bytes());
                h[4..8].fill(0);
                h[8..16].copy_from_slice(&lba.to_le_bytes());
                h[16] = 0xFF;
                let base = slots.pa + (slot * 32) as u64;
                let chain = [
                    Buf { pa: base, len: 16, device_writes: false },
                    Buf { pa: frame_pa + off as u64, len: (sectors * SECTOR) as u32, device_writes: false },
                    Buf { pa: base + 16, len: 1, device_writes: true },
                ];
                match q.submit(&chain) {
                    Some(head) => {
                        pending.push((head, next));
                        next += 1;
                    }
                    None => break,
                }
            }
            q.kick();
            if pending.is_empty() {
                if next < writes.len() {
                    return Err(String::from("queue full"));
                }
                break;
            }
            let _ = ipc::wait(self.ntf);
            let _ = prism_rt::sys::syscall1(prism_abi::Syscall::IrqAck, t.irq_cap as u64);
            while let Some((h, _)) = q.pop_used() {
                if let Some(i) = pending.iter().position(|&(head, _)| head == h) {
                    let (_, w) = pending.remove(i);
                    let status = area[(w % VEC_SLOTS) * 32 + 16];
                    if status != 0 && failed.is_none() {
                        failed = Some(alloc::format!("device status {status}"));
                    }
                }
            }
        }
        let bytes: usize = writes.iter().map(|w| w.1 * SECTOR).sum();
        note(0, bytes, prism_rt::sys::uptime_us() - started);
        VEC_STATS.0.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        VEC_STATS.1.fetch_add(writes.len() as u64, core::sync::atomic::Ordering::Relaxed);
        match failed {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// What several requests in flight buy on this device: 1 MiB reads of the data
    /// partition, 8 one at a time and 8 others all at once, twice with the roles swapped
    /// (fresh places each time, so a host cache helps neither side). Reads only.
    fn probe_depth(&mut self) {
        if self.staged.is_some() || self.data_sectors < 64 * 2048 {
            return;
        }
        let Some(buf) = DmaBuf::new(8 * 256) else { return };
        let spread = self.data_sectors / 2048 / 40;
        let start = self.data_start;
        // Each probe reads other places than the one before (a host cache helps neither).
        let shift = PROBES.fetch_add(1, core::sync::atomic::Ordering::Relaxed) * 32;
        let place = move |k: u64| start + (((k + shift) % 40) * spread + 7) * 2048;
        let mut serial_us = 0u64;
        let mut parallel_us = 0u64;
        for round in 0..2u64 {
            for mode in 0..2u64 {
                let first = (round * 2 + mode) * 8;
                let reads: alloc::vec::Vec<u64> = (0..8).map(|i| place(first + i)).collect();
                let t0 = prism_rt::sys::uptime_us();
                let ok = if (mode + round) % 2 == 0 {
                    reads.iter().all(|&lba| self.read_many(&buf, &[lba]).is_ok())
                } else {
                    self.read_many(&buf, &reads).is_ok()
                };
                let took = prism_rt::sys::uptime_us() - t0;
                if !ok {
                    dprintln!("blkd: depth probe failed");
                    return;
                }
                if (mode + round) % 2 == 0 { serial_us += took } else { parallel_us += took }
            }
        }
        dprintln!("blkd: depth probe: 16 reads of 1 MiB one at a time {} ms, 16 others 8 at once {} ms", serial_us / 1000, parallel_us / 1000);
    }

    /// 1 MiB reads at `lbas` into `buf` (one MiB each, in order), all on the queue at once.
    fn read_many(&mut self, buf: &DmaBuf, lbas: &[u64]) -> Result<(), String> {
        if let Some(at) = self.system {
            let n = &mut self.machine;
            let ios: alloc::vec::Vec<nvme::Io> = lbas.iter().enumerate().map(|(i, &lba)| nvme::Io { write: false, lba, pa: buf.pa + (i as u64) * (1 << 20), bytes: 1 << 20 }).collect();
            return n.transfer(at, &ios);
        }
        let q = self.q.as_mut().ok_or("no target disk")?;
        let t = self.t.as_ref().ok_or("no target disk")?;
        let slots = self.slots.as_ref().ok_or("no request slots")?;
        let area = slots.as_slice();
        let mut pending: alloc::vec::Vec<u16> = alloc::vec::Vec::new();
        for (i, &lba) in lbas.iter().enumerate() {
            let h = &mut area[i * 32..i * 32 + 32];
            h[0..4].copy_from_slice(&REQ_IN.to_le_bytes());
            h[4..8].fill(0);
            h[8..16].copy_from_slice(&lba.to_le_bytes());
            h[16] = 0xFF;
            let base = slots.pa + (i * 32) as u64;
            let chain = [
                Buf { pa: base, len: 16, device_writes: false },
                Buf { pa: buf.pa + (i as u64) * (1 << 20), len: 1 << 20, device_writes: true },
                Buf { pa: base + 16, len: 1, device_writes: true },
            ];
            pending.push(q.submit(&chain).ok_or("queue full")?);
        }
        q.kick();
        while !pending.is_empty() {
            let _ = ipc::wait(self.ntf);
            let _ = prism_rt::sys::syscall1(prism_abi::Syscall::IrqAck, t.irq_cap as u64);
            while let Some((h, _)) = q.pop_used() {
                pending.retain(|&p| p != h);
            }
        }
        Ok(())
    }

    /// Waits until the device has everything written so far on stable storage.
    fn flush(&mut self) -> Result<(), String> {
        if self.staged.is_some() { return Ok(()); }
        self.physical_flush()
    }
    fn physical_flush(&mut self) -> Result<(), String> {
        if let Some(at) = self.system {
            let started = prism_rt::sys::uptime_us();
            self.machine.flush(at)?;
            note(2, 0, prism_rt::sys::uptime_us() - started);
            return Ok(());
        }
        let req = self.req.as_ref().ok_or("no target disk")?;
        let q = self.q.as_mut().ok_or("no target disk")?;
        let t = self.t.as_ref().ok_or("no target disk")?;
        if !self.flush {
            return Ok(());
        }
        let area = req.as_slice();
        area[0..4].copy_from_slice(&REQ_FLUSH.to_le_bytes());
        area[4..16].fill(0);
        area[16] = 0xFF;
        let chain = [
            Buf { pa: req.pa, len: 16, device_writes: false },
            Buf { pa: req.pa + 16, len: 1, device_writes: true },
        ];
        let started = prism_rt::sys::uptime_us();
        let head = q.submit(&chain).ok_or("queue full")?;
        q.kick();
        loop {
            let _ = ipc::wait(self.ntf);
            let _ = prism_rt::sys::syscall1(prism_abi::Syscall::IrqAck, t.irq_cap as u64);
            while let Some((h, _)) = q.pop_used() {
                if h == head {
                    note(2, 0, prism_rt::sys::uptime_us() - started);
                    let status = req.as_slice()[16];
                    return if status == 0 { Ok(()) } else { Err(alloc::format!("flush status {status}")) };
                }
            }
        }
    }

    fn read(&mut self, lba: u64, data: &mut [u8]) -> Result<(), String> {
        self.io(false, lba, data)
    }

    fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), String> {
        let mut tmp = alloc::vec![0u8; data.len()];
        tmp.copy_from_slice(data);
        self.io(true, lba, &mut tmp)
    }

    /// (first lba, sectors) of a served partition.
    fn partition(&self, which: u64) -> (u64, u64) {
        match which {
            blk::PART_ESP => (self.esp_start, self.esp_sectors),
            blk::PART_DATA => (self.data_start, self.data_sectors),
            blk::PART_META => (self.meta_start, self.meta_sectors),
            blk::PART_DISK => (0, self.capacity),
            _ => (0, 0),
        }
    }

    /// Find the PrismOS partitions (again, after an install).
    fn scan(&mut self) {
        (self.meta_start, self.meta_sectors, self.esp_start, self.esp_sectors, self.data_start, self.data_sectors) = (0, 0, 0, 0, 0, 0);
        if let Ok((start, sectors)) = self.find_partition("prism-data") {
            self.data_start = start;
            self.data_sectors = sectors;
        }
        if let Ok((start, sectors)) = self.find_partition("boot") {
            self.esp_start = start;
            self.esp_sectors = sectors;
        }
        match self.find_partition(META_NAME).or_else(|_| self.find_partition(META_OLD_NAME)) {
            Ok((start, sectors)) => {
                self.meta_start = start;
                self.meta_sectors = sectors;
                let dev = self.t.as_ref().map(|t| t.dev).or(self.system.and_then(|at| self.machine.dev(at)));
                dprintln!(
                    "blkd: {} at pci {}:{}.{}, {} MiB{}; prism-meta {} MiB, prism-data {} MiB",
                    self.system.map_or("virtio-blk", name_of),
                    dev.map_or(0, |d| d.bus),
                    dev.map_or(0, |d| d.slot),
                    dev.map_or(0, |d| d.func),
                    self.capacity / 2048,
                    if self.flush { ", flush" } else { "" },
                    sectors / 2048,
                    self.data_sectors / 2048
                );
            }
            Err(e) => dprintln!("blkd: disk {} MiB but {e}; no store", self.capacity / 2048),
        }
    }

    /// Locate a partition by GPT name.
    fn find_partition(&mut self, wanted: &str) -> Result<(u64, u64), String> {
        let mut hdr = [0u8; SECTOR];
        self.read(1, &mut hdr)?;
        if &hdr[0..8] != b"EFI PART" {
            return Err(String::from("no GPT header"));
        }
        let entries_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
        let n = u32::from_le_bytes(hdr[80..84].try_into().unwrap()) as usize;
        let esz = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as usize;
        if !(128..=SECTOR).contains(&esz) {
            return Err(String::from("unexpected GPT entry size"));
        }
        let per_sector = SECTOR / esz;
        let mut sec = [0u8; SECTOR];
        for i in 0..n.min(128) {
            if i % per_sector == 0 {
                self.read(entries_lba + (i / per_sector) as u64, &mut sec)?;
            }
            let e = &sec[(i % per_sector) * esz..(i % per_sector) * esz + 128];
            if e[0..16].iter().all(|&b| b == 0) {
                continue;
            }
            let first = u64::from_le_bytes(e[32..40].try_into().unwrap());
            let last = u64::from_le_bytes(e[40..48].try_into().unwrap());
            let name: String = e[56..128]
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .filter_map(|u| char::from_u32(u as u32))
                .collect();
            if name == wanted {
                let len = last.checked_add(1).and_then(|end| end.checked_sub(first)).ok_or_else(|| alloc::format!("{wanted}: a partition that ends before it starts"))?;
                return Ok((first, len));
            }
        }
        Err(alloc::format!("no {wanted} partition"))
    }
}

fn main(_arg: u64) {
    let ntf = ipc::notification_create().expect("blk notification");
    let Some(t) = Transport::open(&BLK_IDS, ntf, BIT_IRQ) else {
        // No virtio disk: real hardware (or QEMU's NVMe, AHCI and USB devices).
        let (machine, system) = open_hardware(ntf, true);
        if let Some(at) = system {
            let capacity = machine.sectors(at);
            let mut disk = Disk {
                slots: None,
                t: None,
                q: None,
                req: Some(DmaBuf::new((512 + MAX_SECTORS * SECTOR).div_ceil(4096) as u64).expect("request buffer")),
                flush: machine.write_cache(at),
                machine,
                system,
                ntf,
                capacity,
                physical: capacity,
                staged: None,
                meta_start: 0,
                meta_sectors: 0,
                esp_start: 0,
                esp_sectors: 0,
                data_start: 0,
                data_sectors: 0,
            };
            disk.scan();
            disk.probe_depth();
            serve(&mut disk, slots::ARG0);
        }
        dprintln!("blkd: no virtio disk, and no NVMe, SATA or USB disk that is PrismOS's or blank; serving nothing");
        serve_none(machine, slots::ARG0);
    };
    let features = match t.negotiate(F_FLUSH) {
        Ok(f) => f,
        Err(e) => {
            dprintln!("blkd: {e}");
            serve_none(Machine::none(), slots::ARG0);
        }
    };
    let capacity = t.device_cfg.r64(0);
    let offered = t.device_features();
    let queues = t.num_queues();
    let Some(q) = Virtqueue::new(&t, 0, 64) else {
        dprintln!("blkd: queue 0 unavailable");
        serve_none(Machine::none(), slots::ARG0);
    };
    // What the device offers (what several requests in flight, more queues or its write
    // cache could give): flush (bit 9), write-cache config (11), multiqueue (12), segment
    // limits (2), block size (6).
    dprintln!("blkd: device offers flush {}, write-cache config {}, multiqueue {} ({queues} queue(s)), seg-max {}, blk-size {}; queue size {}, driver uses one request at a time",
        offered & 1 << 9 != 0, offered & 1 << 11 != 0, offered & 1 << 12 != 0, offered & 1 << 2 != 0, offered & 1 << 6 != 0, q.size);
    t.driver_ok();
    let req = DmaBuf::new((512 + MAX_SECTORS * SECTOR).div_ceil(4096) as u64).expect("request buffer");
    let slots = DmaBuf::new(1).expect("request slots");
    let mut disk = Disk {
        slots: Some(slots),
        t: Some(t),
        q: Some(q),
        // Real disks beside the virtio one are never the system disk; foreign ones are
        // readable.
        machine: open_hardware(ntf, false).0,
        system: None,
        req: Some(req),
        ntf,
        capacity,
        physical: capacity,
        staged: None,
        flush: features & F_FLUSH != 0,
        meta_start: 0,
        meta_sectors: 0,
        esp_start: 0,
        esp_sectors: 0,
        data_start: 0,
        data_sectors: 0,
    };
    disk.scan();
    disk.probe_depth();
    serve(&mut disk, slots::ARG0);
}

fn serve_none(machine: Machine, ep: CapSlot) -> ! {
    let mut disk = Disk { slots: None, t:None, q:None, machine, system:None, req:None, ntf:0, capacity:0, physical:0, staged:None, flush:false,
        meta_start:0, meta_sectors:0, esp_start:0, esp_sectors:0, data_start:0, data_sectors:0 };
    serve(&mut disk, ep);
}

impl Disk {
    /// Before a request for foreign disk `index` is answered: a USB disk that was away
    /// and came back is the same make and size, which the other disk of a pool of two
    /// alike is too (swapped in an enclosure, or put back in the other port). A disk on
    /// the write list is read again: when its label no longer names the pool and the
    /// disk that were listed, it is off the list and the request fails (review 3, L11).
    /// A disk that is only read needs no such look: its reader checks every block.
    fn same_disk(&mut self, index: usize) -> Result<(), String> {
        let &(at, _, _) = self.machine.foreign.get(index).ok_or("no such disk")?;
        let At::Usb(i) = at else { return Ok(()) };
        if !self.machine.usb.get(i).is_some_and(|u| u.returned) {
            return Ok(());
        }
        let Some((pool, guid)) = self.machine.writable.get(index).copied().flatten() else {
            self.machine.usb[i].returned = false;
            return Ok(());
        };
        if self.req.is_none() {
            self.req = DmaBuf::new((512 + MAX_SECTORS * SECTOR).div_ceil(4096) as u64);
        }
        let req_pa = self.req.as_ref().ok_or("no memory")?.pa;
        // The first label, or the second: the disk may have gone while its first label
        // was being written (the two front labels are never written in one step).
        // (Away again while a label is read: it comes back as returned once more.)
        let mut found = None;
        for n in 0..2u64 {
            let place = n * prism_zfs::label::LABEL_BYTES as u64;
            self.machine.transfer(at, &[Io { write: false, lba: place / SECTOR as u64, pa: req_pa + 512, bytes: prism_zfs::label::LABEL_BYTES }])?;
            let label = &self.req.as_ref().unwrap().as_slice()[512..512 + prism_zfs::label::LABEL_BYTES];
            let config = &label[prism_zfs::label::CONFIG_AT..prism_zfs::label::CONFIG_AT + prism_zfs::label::CONFIG_BYTES];
            if let (true, Ok(l)) = (prism_zfs::label::tail_verifies(config, place + prism_zfs::label::CONFIG_AT as u64), prism_zfs::label::Label::parse(label)) {
                found = Some((l.pool_guid, l.guid));
                break;
            }
        }
        if found != Some((pool, guid)) {
            self.machine.writable[index] = None;
            dprintln!("blkd: foreign disk {index} came back as another disk (its label: {found:x?}; listed: pool {pool:#x}, disk {guid:#x}): it is off the write list");
            return Err(String::from("the disk that came back is not the disk that was listed for writing"));
        }
        self.machine.usb[i].returned = false;
        Ok(())
    }
}

fn serve(disk: &mut Disk, ep: CapSlot) -> ! {
    let mut sector = [0u8; SECTOR];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        let reply = match msg.label() {
            blk::STAGE if msg.badge() == 0 => {
                if disk.staged.is_some() || disk.meta_sectors != 0 { ipc::Message::new(1).bytes(b"a store is already active") }
                else {
                    disk.capacity = if disk.physical < 2 * 1024 * 2048 { 8 * 1024 * 2048 } else { disk.physical };
                    disk.staged = Some(BTreeMap::new());
                    disk.esp_sectors = 0;
                    disk.data_sectors = 0;
                    ipc::Message::new(0)
                }
            }
            blk::INSTALL if msg.badge() == 0 => {
                let result = (|| -> Result<(), String> {
                    if disk.physical == 0 { return Err("no target disk: attach a writable virtio disk before booting setup".into()); }
                    if disk.capacity > disk.physical { return Err("the target disk is too small; installation needs at least 2 GiB".into()); }
                    let mut blocks = disk.staged.take().ok_or("this is already an installed disk")?;
                    // Keep the RAM image on any error so setup can retry. GPT is activated last.
                    let result = (|| {
                        for (&at, bytes) in blocks.iter_mut().filter(|(at,_)| **at >= 256) {
                            let n = ((disk.capacity - at*8).min(8) * 512) as usize;
                            disk.physical_io(true, at*8, &mut bytes[..n])?;
                        }
                        disk.physical_flush()?;
                        for (&at, bytes) in blocks.iter_mut().filter(|(at,_)| **at < 256) {
                            disk.physical_io(true, at*8, &mut bytes[..])?;
                        }
                        disk.physical_flush()
                    })();
                    if result.is_err() { disk.staged = Some(blocks); }
                    result
                })();
                match result { Ok(()) => ipc::Message::new(0), Err(e) => ipc::Message::new(1).bytes(e.as_bytes()) }
            }
            blk::INFO => ipc::Message::new(0).word(disk.meta_sectors).word(disk.capacity).word(disk.esp_sectors).word(disk.data_sectors).word(disk.physical).word(disk.staged.is_some() as u64),
            blk::RESCAN if msg.badge() == 0 => {
                disk.scan();
                ipc::Message::new(0).word(disk.meta_sectors).word(disk.capacity).word(disk.esp_sectors).word(disk.data_sectors)
            }
            blk::FLUSH => match disk.flush() {
                Ok(()) => ipc::Message::new(0),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            blk::READ | blk::WRITE | blk::WRITE_FRAME | blk::READ_FRAME if !blk::allows(msg.badge(), msg.word(1)) => {
                if let Some(&frame) = msg.caps().first() {
                    let _ = cap::delete(frame);
                }
                ipc::Message::new(1).bytes(b"partition not granted")
            }
            blk::READ => {
                let lba = msg.word(0);
                let (start, len) = disk.partition(msg.word(1));
                if len == 0 || lba >= len {
                    ipc::Message::new(1).bytes(b"out of range")
                } else {
                    match disk.read(start + lba, &mut sector) {
                        Ok(()) => ipc::Message::new(0).bytes(&sector),
                        Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                    }
                }
            }
            // The write list: init alone adds to it, and only a disk whose ZFS label
            // (whole, by its checksum) names the pool it is listed for.
            blk::FOREIGN_ALLOW => {
                let (index, guid) = (msg.word(0) as usize, msg.word(1));
                let r = (|| -> Result<(), String> {
                    if msg.badge() != 0 {
                        return Err(String::from("only init lists a disk for writing"));
                    }
                    let &(at, size, _) = disk.machine.foreign.get(index).ok_or("no such disk")?;
                    let label_sectors = prism_zfs::label::LABEL_BYTES / SECTOR;
                    if size < 4 * label_sectors as u64 {
                        return Err(String::from("too small for a pool's disk"));
                    }
                    if disk.req.is_none() {
                        disk.req = DmaBuf::new((512 + MAX_SECTORS * SECTOR).div_ceil(4096) as u64);
                    }
                    let req_pa = disk.req.as_ref().ok_or("no memory")?.pa;
                    disk.machine.transfer(at, &[Io { write: false, lba: 0, pa: req_pa + 512, bytes: prism_zfs::label::LABEL_BYTES }])?;
                    let label = &disk.req.as_ref().unwrap().as_slice()[512..512 + prism_zfs::label::LABEL_BYTES];
                    let config = &label[prism_zfs::label::CONFIG_AT..prism_zfs::label::CONFIG_AT + prism_zfs::label::CONFIG_BYTES];
                    if !prism_zfs::label::tail_verifies(config, prism_zfs::label::CONFIG_AT as u64) {
                        return Err(String::from("no whole ZFS label"));
                    }
                    let parsed = prism_zfs::label::Label::parse(label).map_err(|e| alloc::format!("its label: {e:?}"))?;
                    if parsed.pool_guid != guid {
                        return Err(alloc::format!("it belongs to pool {:?} ({:#x}), not the pool named", parsed.pool, parsed.pool_guid));
                    }
                    if disk.machine.writable.len() < disk.machine.foreign.len() {
                        disk.machine.writable.resize(disk.machine.foreign.len(), None);
                    }
                    disk.machine.writable[index] = Some((guid, parsed.guid));
                    dprintln!("blkd: foreign disk {index} (pool {:?}, {guid:#x}) is on the write list, on the owner's word", parsed.pool);
                    Ok(())
                })();
                match r {
                    Ok(()) => ipc::Message::new(0),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            blk::FOREIGN_WRITE_FRAME | blk::FOREIGN_FLUSH => {
                let index = msg.word(0) as usize;
                let frame = msg.caps().first().copied();
                // (A disk that stopped answering is not waited for here: `blk::AWAY`.)
                disk.machine.patient = false;
                let r = (|| -> Result<(), String> {
                    // Both: the right to write foreign disks at all, and this disk listed.
                    if msg.badge() & blk::BADGE_PARTS == 0 || !blk::allows(msg.badge(), blk::PART_FOREIGN_WRITE) {
                        return Err(String::from("writing foreign disks not granted"));
                    }
                    let &(at, size, _) = disk.machine.foreign.get(index).ok_or("no such disk")?;
                    if disk.machine.writable.get(index).copied().flatten().is_none() {
                        return Err(String::from("not PrismOS's disk and not on the write list: never written"));
                    }
                    disk.same_disk(index)?;
                    if msg.label() == blk::FOREIGN_FLUSH {
                        return disk.machine.flush(at);
                    }
                    let (lba, sectors, off) = (msg.word(1), msg.word(2) as usize, if msg.len() > 3 { msg.word(3) as usize } else { 0 });
                    let frame = frame.ok_or("no frame")?;
                    if sectors == 0 || sectors > blk::MAX_FRAME_SECTORS || lba.checked_add(sectors as u64).is_none_or(|end| end > size) {
                        return Err(String::from("out of range"));
                    }
                    let (_, pages) = mem::frame_info(frame).map_err(|_| "not a frame")?;
                    if !blk::frame_fits(off, sectors, (pages * 4096) as usize) {
                        return Err(String::from("frame too small"));
                    }
                    if disk.req.is_none() {
                        disk.req = DmaBuf::new((512 + MAX_SECTORS * SECTOR).div_ceil(4096) as u64);
                    }
                    let req_pa = disk.req.as_ref().ok_or("no memory")?.pa;
                    let va = mem::map_frame(frame, pages, Rights::READ).map_err(|_| "map frame")?;
                    // SAFETY: pages pages mapped at va until unmapped below; the range checked above.
                    let data = unsafe { core::slice::from_raw_parts((va as usize + off) as *const u8, sectors * SECTOR) };
                    let mut r = Ok(());
                    for (i, chunk) in data.chunks(MAX_SECTORS * SECTOR).enumerate() {
                        disk.req.as_ref().unwrap().as_slice()[512..512 + chunk.len()].copy_from_slice(chunk);
                        r = disk.machine.transfer(at, &[Io { write: true, lba: lba + (i * MAX_SECTORS) as u64, pa: req_pa + 512, bytes: chunk.len() }]);
                        if r.is_err() {
                            break;
                        }
                    }
                    let _ = mem::unmap_from(0, va, pages);
                    r
                })();
                disk.machine.patient = true;
                if let Some(frame) = frame {
                    let _ = cap::delete(frame);
                }
                match r {
                    Ok(()) => ipc::Message::new(0),
                    Err(e) if e == usbms::AWAY => ipc::Message::new(blk::AWAY),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            blk::FOREIGN_INFO | blk::FOREIGN_READ_FRAME if !blk::allows(msg.badge(), blk::PART_FOREIGN) => {
                if let Some(&frame) = msg.caps().first() {
                    let _ = cap::delete(frame);
                }
                ipc::Message::new(1).bytes(b"foreign disks not granted")
            }
            blk::FOREIGN_INFO => match disk.machine.foreign.get(msg.word(0) as usize) {
                Some((_, sectors, model)) => ipc::Message::new(0).word(*sectors).word(disk.machine.foreign.len() as u64).bytes(model.as_bytes()),
                None => ipc::Message::new(1).bytes(b"no such disk"),
            },
            // Reading a disk that is not PrismOS's (a ZFS pool's member, for the share
            // service). Through the request buffer: the caller's frame need not be
            // contiguous. Nothing here, or anywhere, writes such a disk.
            blk::FOREIGN_READ_FRAME => {
                let (index, lba, sectors, off) = (msg.word(0) as usize, msg.word(1), msg.word(2) as usize, if msg.len() > 3 { msg.word(3) as usize } else { 0 });
                let frame = msg.caps().first().copied();
                disk.machine.patient = false;
                let r = (|| -> Result<(), String> {
                    let frame = frame.ok_or("no frame")?;
                    disk.same_disk(index)?;
                    let &(at, size, _) = disk.machine.foreign.get(index).ok_or("no such disk")?;
                    if sectors == 0 || sectors > blk::MAX_FRAME_SECTORS || lba.checked_add(sectors as u64).is_none_or(|end| end > size) {
                        return Err(String::from("out of range"));
                    }
                    let (_, pages) = mem::frame_info(frame).map_err(|_| "not a frame")?;
                    if !blk::frame_fits(off, sectors, (pages * 4096) as usize) {
                        return Err(String::from("frame too small"));
                    }
                    if disk.req.is_none() {
                        disk.req = DmaBuf::new((512 + MAX_SECTORS * SECTOR).div_ceil(4096) as u64);
                    }
                    let req_pa = disk.req.as_ref().ok_or("no memory")?.pa;
                    let va = mem::map_frame(frame, pages, Rights::RW).map_err(|_| "map frame")?;
                    // SAFETY: pages pages mapped at va until unmapped below; the range checked above.
                    let data = unsafe { core::slice::from_raw_parts_mut((va as usize + off) as *mut u8, sectors * SECTOR) };
                    let mut r = Ok(());
                    for (i, chunk) in data.chunks_mut(MAX_SECTORS * SECTOR).enumerate() {
                        r = disk.machine.transfer(at, &[Io { write: false, lba: lba + (i * MAX_SECTORS) as u64, pa: req_pa + 512, bytes: chunk.len() }]);
                        if r.is_err() {
                            break;
                        }
                        chunk.copy_from_slice(&disk.req.as_ref().unwrap().as_slice()[512..512 + chunk.len()]);
                    }
                    let _ = mem::unmap_from(0, va, pages);
                    r
                })();
                disk.machine.patient = true;
                if let Some(frame) = frame {
                    let _ = cap::delete(frame);
                }
                match r {
                    Ok(()) => ipc::Message::new(0),
                    Err(e) if e == usbms::AWAY => ipc::Message::new(blk::AWAY),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            blk::WRITE_FRAME | blk::READ_FRAME => {
                let write = msg.label() == blk::WRITE_FRAME;
                // Words past the message's length are stale: the offset is optional.
                let (lba, sectors, off) = (msg.word(0), msg.word(2) as usize, if msg.len() > 3 { msg.word(3) as usize } else { 0 });
                let (start, len) = disk.partition(msg.word(1));
                let frame = msg.caps().first().copied();
                let r = match frame {
                    Some(frame) => {
                        if len == 0 || !blk::lba_fits(lba, sectors, len) {
                            Err(String::from("out of range"))
                        } else {
                            match mem::frame_info(frame) {
                                Ok((_, pages)) if blk::frame_fits(off, sectors, (pages * 4096) as usize) => match mem::map_frame(frame, pages, if write { Rights::READ } else { Rights::RW }) {
                                    Ok(va) => {
                                        // SAFETY: pages pages mapped at va until unmapped below; the
                                        // range checked above.
                                        let data = unsafe { core::slice::from_raw_parts_mut((va as usize + off) as *mut u8, sectors * SECTOR) };
                                        let mut r = Ok(());
                                        for (i, chunk) in data.chunks_mut(MAX_SECTORS * SECTOR).enumerate() {
                                            let at = start + lba + (i * MAX_SECTORS) as u64;
                                            r = if write { disk.write(at, chunk) } else { disk.read(at, chunk) };
                                            if r.is_err() {
                                                break;
                                            }
                                        }
                                        let _ = mem::unmap_from(0, va, pages);
                                        r
                                    }
                                    Err(_) => Err(String::from("map frame")),
                                },
                                Ok(_) => Err(String::from("frame too small")),
                                Err(_) => Err(String::from("not a frame")),
                            }
                        }
                    }
                    None => Err(String::from("no frame")),
                };
                if let Some(frame) = frame {
                    let _ = cap::delete(frame);
                }
                match r {
                    Ok(()) => ipc::Message::new(0),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            blk::WRITE_VEC if !blk::allows(msg.badge(), msg.word(0)) => {
                if let Some(&frame) = msg.caps().first() {
                    let _ = cap::delete(frame);
                }
                ipc::Message::new(1).bytes(b"partition not granted")
            }
            blk::WRITE_VEC => {
                let (start, len) = disk.partition(msg.word(0));
                let n = (msg.word(1) as usize).min(blk::MAX_VEC);
                let frame = msg.caps().first().copied();
                let mut writes: alloc::vec::Vec<(u64, usize, usize)> = alloc::vec::Vec::with_capacity(n);
                for i in 0..n {
                    let (lba, packed) = (msg.word(2 + 2 * i), msg.word(3 + 2 * i));
                    writes.push((lba, (packed >> 32) as usize, (packed & 0xFFFF_FFFF) as usize * SECTOR));
                }
                let r = match frame {
                    None => Err(String::from("no frame")),
                    Some(frame) => match mem::frame_info(frame) {
                        Ok((pa, pages)) => {
                            let bytes = (pages * 4096) as usize;
                            if len == 0 || writes.iter().any(|&(lba, sectors, off)| !blk::lba_fits(lba, sectors, len) || !blk::frame_fits(off, sectors, bytes)) {
                                Err(String::from("out of range"))
                            } else {
                                for w in writes.iter_mut() {
                                    w.0 += start;
                                }
                                // Mapped only for the staged RAM disk's copy; the device reads the
                                // frame by its physical address.
                                match mem::map_frame(frame, pages, Rights::READ) {
                                    Ok(va) => {
                                        // SAFETY: pages pages mapped at va until unmapped below.
                                        let mapped = unsafe { core::slice::from_raw_parts(va as *const u8, bytes) };
                                        let r = disk.write_vec(pa, &writes, mapped);
                                        let _ = mem::unmap_from(0, va, pages);
                                        r
                                    }
                                    Err(_) => Err(String::from("map frame")),
                                }
                            }
                        }
                        Err(_) => Err(String::from("not a frame")),
                    },
                };
                if let Some(frame) = frame {
                    let _ = cap::delete(frame);
                }
                match r {
                    Ok(()) => ipc::Message::new(0),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            blk::WRITE => {
                let lba = msg.word(0);
                let (start, len) = disk.partition(msg.word(1));
                let n = msg.bytes_at(2, &mut sector);
                if len == 0 || lba >= len || n != SECTOR {
                    ipc::Message::new(1).bytes(b"out of range or short sector")
                } else {
                    match disk.write(start + lba, &sector) {
                        Ok(()) => ipc::Message::new(0),
                        Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                    }
                }
            }
            other => {
                dprintln!("blkd: unknown request {other}");
                ipc::Message::new(u64::MAX)
            }
        };
        report_stats();
        // The depth probe once more with the store busy (about 8 minutes after start).
        if PROBES.load(core::sync::atomic::Ordering::Relaxed) == 1 && prism_rt::sys::uptime_us() > 480_000_000 {
            // The reply is built in the IPC buffer already: kept across the probe's waits.
            ipc::keep_message(|| disk.probe_depth());
        }
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}
