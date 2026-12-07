//! USB mass storage, bulk-only transport (the "BOT" every USB disk answers, UAS drives
//! included on their first alternate setting), with the SCSI commands a disk needs:
//! INQUIRY, TEST UNIT READY, READ CAPACITY (10 and 16), READ(16), WRITE(16), SYNCHRONIZE
//! CACHE and REQUEST SENSE. Roadmap Section 6.1: the host's pool is two USB drives.
//!
//! A command is three steps on two bulk endpoints: a 31-byte command wrapper out, the
//! data in or out, a 13-byte status wrapper in. One command at a time (the transport has
//! no queue). A stalled endpoint is cleared and the command reported failed with the
//! disk's sense data; a transport that stops answering gets a mass-storage reset.

use alloc::string::String;
use alloc::vec::Vec;

use prism_rt::dprintln;
use prism_virtio::DmaBuf;

use crate::nvme::Io;
use crate::xhci::{Endpoint, UsbDevice, Xhci};

/// The most one command transfers (a READ/WRITE(16) could ask for more; enclosure
/// bridges are happier with modest transfers, and Linux's default is 120 KiB to 1 MiB).
const MAX_COMMAND_BYTES: usize = 512 << 10;
/// How long a disk that stopped answering is waited for (an enclosure that resets is back
/// in a few seconds; a disk spinning up takes ten or more).
const REVIVE_MS: u64 = 60_000;

pub struct UsbDisk {
    dev: UsbDevice,
    out: Endpoint,
    inp: Endpoint,
    interface: u8,
    /// The command and status wrappers, and small replies (inquiry, capacity, sense).
    buf: DmaBuf,
    tag: u32,
    pub sectors: u64,
    block: u32,
    pub model: String,
    /// Where it is: a root port, or `port.hub port` behind hubs.
    pub port: String,
    /// Being brought back after it stopped answering (no second attempt inside the first).
    reviving: bool,
    /// It stopped answering and is looked for until then (uptime, ms; 0: it is here).
    away: u64,
    /// Whether a command waits here for a disk that stopped answering (PrismOS's own
    /// disk: there is nothing else to do), or fails at once with `AWAY` and finds the
    /// disk looked for again at the next command (a foreign disk: the one who asked
    /// waits and asks again, and the block service answers everyone else meanwhile).
    pub patient: bool,
    /// It was away and is back: what is there now answers to the same ids, model and
    /// size, which another disk of the same make does too. Whoever knows the disk by
    /// what is written on it looks again before it is written (main.rs `same_disk`).
    pub returned: bool,
}

/// What a command fails with when its disk is away and nobody is to be kept waiting.
pub const AWAY: &str = "away";

/// The mass-storage interface of a configuration, bulk-only: (configuration value,
/// interface number, bulk IN endpoint, bulk OUT endpoint), each endpoint as (address, max
/// packet size, SuperSpeed burst).
fn find_interface(config: &[u8]) -> Option<(u8, u8, (u8, u16, u8), (u8, u16, u8))> {
    let value = *config.get(5)?;
    let (mut at, mut wanted, mut interface) = (0, false, 0);
    let (mut inp, mut out): (Option<(u8, u16, u8)>, Option<(u8, u16, u8)>) = (None, None);
    while at + 2 <= config.len() {
        let (len, kind) = (config[at] as usize, config[at + 1]);
        if len < 2 || at + len > config.len() {
            break;
        }
        let d = &config[at..at + len];
        match kind {
            // Interface: class 8 (mass storage), subclass 6 (SCSI), protocol 0x50 (bulk-only).
            4 if len >= 9 => {
                if wanted && inp.is_some() && out.is_some() {
                    break;
                }
                wanted = d[5] == 8 && d[6] == 6 && d[7] == 0x50;
                interface = d[2];
                (inp, out) = (None, None);
            }
            // Endpoint: a bulk one of the wanted interface. Endpoint 0 is the control
            // endpoint (its context would be overwritten) and a packet size of 0 moves
            // nothing: a device that says either is not used (review 3, L2).
            5 if len >= 7 && wanted && d[3] & 3 == 2 && d[2] & 0x0F != 0 && u16::from_le_bytes([d[4], d[5]]) & 0x7FF != 0 => {
                let e = (d[2], u16::from_le_bytes([d[4], d[5]]) & 0x7FF, 0);
                if d[2] & 0x80 != 0 { inp = Some(e) } else { out = Some(e) }
            }
            // SuperSpeed endpoint companion: the burst of the endpoint just seen.
            0x30 if len >= 3 && wanted => {
                for e in [&mut inp, &mut out].into_iter().flatten() {
                    if e.2 == 0 {
                        e.2 = d[2];
                    }
                }
            }
            _ => {}
        }
        at += len;
    }
    Some((value, interface, inp?, out?))
}

impl UsbDisk {
    /// Every disk on the controller, on a root port or behind hubs, that speaks bulk-only
    /// mass storage.
    pub fn find(x: &mut Xhci) -> Vec<UsbDisk> {
        let mut disks = Vec::new();
        for mut dev in crate::usbhub::devices(x) {
            let at = crate::usbhub::place(&dev);
            let Some((value, interface, inp, out)) = find_interface(&dev.config) else { continue };
            let mut eps = match x.configure(&mut dev, value, &[out, inp]) {
                Ok(e) => e,
                Err(e) => {
                    dprintln!("usb: port {at} ({:04x}:{:04x}): {e}", dev.vendor, dev.product);
                    continue;
                }
            };
            let (inp, out) = (eps.pop().unwrap(), eps.pop().unwrap());
            let Some(buf) = DmaBuf::new(1) else { continue };
            let mut disk = UsbDisk { dev, out, inp, interface, buf, tag: 1, sectors: 0, block: 512, model: String::new(), port: at.clone(), reviving: false, away: 0, patient: true, returned: false };
            match disk.identify(x) {
                Ok(()) => disks.push(disk),
                Err(e) => dprintln!("usb: port {at}: a mass-storage device that is not a usable disk ({e})"),
            }
        }
        disks
    }

    /// One SCSI command: `cdb`, with `bytes` of data at physical address `pa` going out
    /// (`write`) or coming in. Ok(residue) when the disk reports success.
    fn command(&mut self, x: &mut Xhci, cdb: &[u8], pa: u64, bytes: usize, write: bool, ms: u64) -> Result<usize, String> {
        self.tag = self.tag.wrapping_add(1);
        let w = &mut self.buf.as_slice()[0..31];
        w.fill(0);
        w[0..4].copy_from_slice(b"USBC");
        w[4..8].copy_from_slice(&self.tag.to_le_bytes());
        w[8..12].copy_from_slice(&(bytes as u32).to_le_bytes());
        w[12] = if write { 0 } else { 0x80 };
        w[14] = cdb.len() as u8;
        w[15..15 + cdb.len()].copy_from_slice(cdb);
        x.bulk(&self.dev, &mut self.out, self.buf.pa, 31, 5000).map_err(|e| alloc::format!("command wrapper: {e}"))?;
        if bytes > 0 {
            let ep = if write { &mut self.out } else { &mut self.inp };
            match x.bulk(&self.dev, ep, pa, bytes, ms) {
                Ok(_) => {}
                // A stall in the data stage: the disk refuses the command; its status follows.
                Err(e) if e == "stall" => self.clear_halt(x, !write)?,
                Err(e) => return Err(e),
            }
        }
        // The status wrapper; a stall here is cleared and the wrapper asked for once more.
        let status_pa = self.buf.pa + 64;
        if let Err(e) = x.bulk(&self.dev, &mut self.inp, status_pa, 13, ms) {
            if e != "stall" {
                return Err(e);
            }
            self.clear_halt(x, true)?;
            x.bulk(&self.dev, &mut self.inp, status_pa, 13, ms)?;
        }
        let s = &self.buf.as_slice()[64..77];
        if &s[0..4] != b"USBS" || s[4..8] != self.tag.to_le_bytes() {
            return Err(String::from("a status wrapper that does not match the command"));
        }
        let residue = u32::from_le_bytes(s[8..12].try_into().unwrap()) as usize;
        match s[12] {
            0 => Ok(residue),
            1 => Err(String::from("check condition")),
            _ => Err(String::from("phase error")),
        }
    }

    /// Clear a stalled bulk endpoint: on the controller, then on the device.
    fn clear_halt(&mut self, x: &mut Xhci, input: bool) -> Result<(), String> {
        let ep = if input { &mut self.inp } else { &mut self.out };
        x.recover(&self.dev, ep)?;
        let address = (ep.dci / 2) as u16 | if input { 0x80 } else { 0 };
        // CLEAR_FEATURE(ENDPOINT_HALT) to the endpoint.
        x.control(&mut self.dev, 0x02, 1, 0, address, &mut [], true).map(|_| ())
    }

    /// What the disk says went wrong (REQUEST SENSE): key, code, qualifier.
    fn sense(&mut self, x: &mut Xhci) -> String {
        let pa = self.buf.pa + 128;
        match self.command(x, &[0x03, 0, 0, 0, 18, 0], pa, 18, false, 5000) {
            Ok(_) => {
                let s = &self.buf.as_slice()[128..146];
                alloc::format!("sense key {:#x}, code {:#04x}/{:#04x}", s[2] & 0xF, s[12], s[13])
            }
            Err(e) => alloc::format!("no sense data ({e})"),
        }
    }

    /// A command whose failure is explained by the disk's sense data. A disk that stops
    /// answering (an enclosure that resets, a cable pulled and put back) is waited for and
    /// the command given again: reads and writes name their sectors, so twice is once.
    fn scsi(&mut self, x: &mut Xhci, cdb: &[u8], pa: u64, bytes: usize, write: bool, ms: u64) -> Result<usize, String> {
        // Away since an earlier command that did not wait for it: looked for first.
        if self.away != 0 && !self.reviving {
            self.back(x, cdb[0])?;
        }
        let mut tries = 0;
        loop {
            tries += 1;
            match self.command(x, cdb, pa, bytes, write, ms) {
                Err(e) if e == "check condition" => {
                    let sense = self.sense(x);
                    // Unit attention (the disk was reset, by itself or its bridge): said
                    // once, then the command is taken.
                    if sense.starts_with("sense key 0x6") && tries < 3 {
                        continue;
                    }
                    return Err(alloc::format!("usb disk on port {}: command {:#04x} failed: {sense}", self.port, cdb[0]));
                }
                Err(e) => {
                    if self.reviving || tries >= 3 {
                        return Err(alloc::format!("usb disk on port {}: command {:#04x}: {e}", self.port, cdb[0]));
                    }
                    dprintln!("usb: disk on port {} stopped answering (command {:#04x}: {e}); waiting {} s for it", self.port, cdb[0], REVIVE_MS / 1000);
                    x.release(&self.dev);
                    self.away = prism_rt::sys::uptime_ms() + REVIVE_MS;
                    self.back(x, cdb[0])?;
                }
                ok => return ok,
            }
        }
    }

    /// The disk that went away (its slot was given up then), looked for until its time
    /// is up: here, when the command is to wait for it; else once, and `AWAY` says that
    /// it is not back yet. Ok: it is back, and the command can be given (again).
    fn back(&mut self, x: &mut Xhci, command: u8) -> Result<(), String> {
        self.reviving = true;
        let found = loop {
            match self.look(x) {
                Ok(()) => break Ok(()),
                Err((true, why)) => break Err(why),
                Err((false, why)) if prism_rt::sys::uptime_ms() > self.away => break Err(why),
                Err(_) if !self.patient => {
                    self.reviving = false;
                    return Err(String::from(AWAY));
                }
                Err(_) => {
                    let wait = prism_rt::sys::uptime_ms() + 500;
                    while prism_rt::sys::uptime_ms() < wait {
                        prism_rt::sys::yield_now();
                    }
                }
            }
        };
        self.reviving = false;
        self.away = 0;
        match found {
            Ok(()) => {
                dprintln!("usb: disk on port {} is back; the command is given again", self.port);
                self.returned = true;
                // (Not given again here when nobody waited: the one who asked asks again,
                // and the disk is looked at first.)
                if self.patient { Ok(()) } else { Err(String::from(AWAY)) }
            }
            Err(why) => Err(alloc::format!("usb disk on port {}: command {command:#04x}: the disk stopped answering and did not come back ({why})", self.port)),
        }
    }

    /// One look at the port of the disk that went away: a device there is taken only
    /// when it is the same disk (ids, model and size). Err: (no use looking again, why).
    fn look(&mut self, x: &mut Xhci) -> Result<(), (bool, String)> {
        let (port, route) = (self.dev.port, self.dev.route);
        match crate::usbhub::again(x, port, route) {
            Ok(Some(mut dev)) => match self.take(x, &mut dev) {
                Ok((out, inp, interface)) => {
                    let (sectors, model) = (self.sectors, core::mem::take(&mut self.model));
                    // The old device's memory is the controller's no longer (release).
                    self.dev = dev;
                    (self.out, self.inp, self.interface) = (out, inp, interface);
                    let last = match self.identify(x) {
                        Ok(()) if self.sectors == sectors && self.model == model => return Ok(()),
                        Ok(()) => return Err((true, alloc::format!("another disk is there now: {:?}, {} sectors", self.model, self.sectors))),
                        Err(e) => e,
                    };
                    self.sectors = sectors;
                    self.model = model;
                    x.release(&self.dev);
                    Err((false, last))
                }
                Err(e) => {
                    x.release(&dev);
                    Err((false, e))
                }
            },
            Ok(None) => Err((false, String::from("nothing connected there"))),
            Err(e) => Err((false, e)),
        }
    }

    /// The endpoints of `dev` when it is what this disk was: (out, in, interface).
    fn take(&self, x: &mut Xhci, dev: &mut UsbDevice) -> Result<(Endpoint, Endpoint, u8), String> {
        if (dev.vendor, dev.product) != (self.dev.vendor, self.dev.product) {
            return Err(alloc::format!("another device is there now ({:04x}:{:04x})", dev.vendor, dev.product));
        }
        let (value, interface, inp, out) = find_interface(&dev.config).ok_or("no mass-storage interface")?;
        let mut eps = x.configure(dev, value, &[out, inp])?;
        let (inp, out) = (eps.pop().unwrap(), eps.pop().unwrap());
        Ok((out, inp, interface))
    }

    fn identify(&mut self, x: &mut Xhci) -> Result<(), String> {
        let _ = self.interface;
        let pa = self.buf.pa + 256;
        self.scsi(x, &[0x12, 0, 0, 0, 36, 0], pa, 36, false, 5000)?;
        let inq = &self.buf.as_slice()[256..292];
        if inq[0] & 0x1F != 0 {
            return Err(alloc::format!("device type {:#x}", inq[0] & 0x1F));
        }
        self.model = String::from_utf8_lossy(&inq[8..32]).split_whitespace().collect::<Vec<_>>().join(" ");
        // Wait for the unit to be ready (a drive spinning up answers "not ready" first).
        let mut ready = Err(String::new());
        for _ in 0..30 {
            ready = self.scsi(x, &[0, 0, 0, 0, 0, 0], 0, 0, false, 5000);
            if ready.is_ok() {
                break;
            }
            let until = prism_rt::sys::uptime_ms() + 500;
            while prism_rt::sys::uptime_ms() < until {
                prism_rt::sys::yield_now();
            }
        }
        ready?;
        // READ CAPACITY(10); a disk too large for it answers all ones and is asked with (16).
        self.scsi(x, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], pa, 8, false, 5000)?;
        let c = &self.buf.as_slice()[256..264];
        let (mut last, mut block) = (u32::from_be_bytes(c[0..4].try_into().unwrap()) as u64, u32::from_be_bytes(c[4..8].try_into().unwrap()));
        if last == 0xFFFF_FFFF {
            self.scsi(x, &[0x9E, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0], pa, 32, false, 5000)?;
            let c = &self.buf.as_slice()[256..288];
            last = u64::from_be_bytes(c[0..8].try_into().unwrap());
            block = u32::from_be_bytes(c[8..12].try_into().unwrap());
        }
        if block != 512 {
            return Err(alloc::format!("{block}-byte logical blocks"));
        }
        self.block = block;
        // A device's own number: one that wraps is a disk not to use (review 3, M9: the
        // add aborted blkd at every start while the device was plugged in).
        self.sectors = last.checked_add(1).ok_or("a capacity past the end of the address space")?;
        Ok(())
    }

    /// Every transfer of `ios`, one command after the other.
    pub fn transfer(&mut self, x: &mut Xhci, ios: &[Io]) -> Result<(), String> {
        for io in ios {
            if io.bytes == 0 || io.bytes % 512 != 0 {
                return Err(String::from("bad length"));
            }
            if io.lba + (io.bytes / 512) as u64 > self.sectors {
                return Err(String::from("beyond capacity"));
            }
            let mut done = 0;
            while done < io.bytes {
                let n = (io.bytes - done).min(MAX_COMMAND_BYTES);
                let (lba, blocks) = (io.lba + (done / 512) as u64, (n / 512) as u32);
                let mut cdb = [0u8; 16];
                cdb[0] = if io.write { 0x8A } else { 0x88 };
                cdb[2..10].copy_from_slice(&lba.to_be_bytes());
                cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
                let residue = self.scsi(x, &cdb, io.pa + done as u64, n, io.write, 30_000)?;
                if residue != 0 {
                    return Err(alloc::format!("usb disk on port {}: {residue} of {n} bytes not transferred at sector {lba}", self.port));
                }
                done += n;
            }
        }
        Ok(())
    }

    /// Everything written so far on stable storage (SYNCHRONIZE CACHE; a large cache on
    /// a spinning disk can take many seconds).
    pub fn flush(&mut self, x: &mut Xhci) -> Result<(), String> {
        self.scsi(x, &[0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0, 0, false, 60_000).map(|_| ())
    }
}
