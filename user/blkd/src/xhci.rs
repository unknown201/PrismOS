//! xHCI host controller driver (eXtensible Host Controller Interface 1.2), as far as USB
//! disks need it (docs/proposals/2026-11-20-single-guest-roadmap.md, Section 6.1): the
//! host's pool is two USB drives and stays on USB.
//!
//! One controller. Devices on its root ports are addressed and their descriptors read;
//! a device is handed to its class driver (`usbms.rs`) as a slot with a control endpoint
//! and whatever bulk endpoints that driver configures. Transfers are synchronous: one is
//! queued, the controller's event is waited for (its interrupt, with a timer so a dead
//! device is a timeout and not a hang). Hubs and hot-plug are not handled yet.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Syscall};
use prism_rt::{dprintln, ipc, sys};
use prism_virtio::DmaBuf;
use prism_virtio::pci::{self, Device};
use prism_virtio::transport::{Mmio, bind_msi, map_region};

/// The notification bit a transfer's timeout timer signals (blkd's interrupt bit is 1).
const BIT_TIMER: u64 = 1 << 1;

// Operational registers.
const USBCMD: usize = 0x00;
const USBSTS: usize = 0x04;
const CRCR: usize = 0x18;
const DCBAAP: usize = 0x30;
const CONFIG: usize = 0x38;
const PORTS: usize = 0x400;
// PORTSC bits.
const PORT_CCS: u32 = 1 << 0;
const PORT_PED: u32 = 1 << 1;
const PORT_PR: u32 = 1 << 4;
const PORT_PP: u32 = 1 << 9;
/// The status-change bits (written 1 to clear), and PED, which a 1 written to disables.
const PORT_CHANGES: u32 = 0x00FE_0000;

// TRB types.
const TRB_NORMAL: u32 = 1;
const TRB_SETUP: u32 = 2;
const TRB_DATA: u32 = 3;
const TRB_STATUS: u32 = 4;
const TRB_LINK: u32 = 6;
const TRB_ENABLE_SLOT: u32 = 9;
const TRB_DISABLE_SLOT: u32 = 10;
const TRB_ADDRESS_DEVICE: u32 = 11;
const TRB_CONFIGURE_ENDPOINT: u32 = 12;
const TRB_EVALUATE_CONTEXT: u32 = 13;
const TRB_RESET_ENDPOINT: u32 = 14;
const TRB_SET_DEQUEUE: u32 = 16;
const EV_TRANSFER: u32 = 32;
const EV_COMMAND: u32 = 33;
const EV_PORT: u32 = 34;

const CC_SUCCESS: u32 = 1;
const CC_STALL: u32 = 6;
const CC_SHORT: u32 = 13;

/// TRBs in a ring's page; the last is the link back to the first.
const RING: usize = 256;

/// A transfer or command ring: one page of TRBs.
struct Ring {
    mem: DmaBuf,
    at: usize,
    cycle: u32,
}

impl Ring {
    fn new() -> Option<Ring> {
        let mem = DmaBuf::new(1)?;
        mem.as_slice().fill(0);
        Some(Ring { mem, at: 0, cycle: 1 })
    }

    /// Queue a TRB (the cycle bit is added); returns its physical address.
    fn push(&mut self, param: u64, status: u32, control: u32) -> u64 {
        let m = self.mem.as_slice();
        if self.at == RING - 1 {
            // The link TRB, with Toggle Cycle: the ring wraps.
            m[self.at * 16..self.at * 16 + 8].copy_from_slice(&self.mem.pa.to_le_bytes());
            m[self.at * 16 + 8..self.at * 16 + 12].fill(0);
            m[self.at * 16 + 12..self.at * 16 + 16].copy_from_slice(&(TRB_LINK << 10 | 1 << 1 | self.cycle).to_le_bytes());
            self.at = 0;
            self.cycle ^= 1;
        }
        let pa = self.mem.pa + (self.at * 16) as u64;
        let t = &mut m[self.at * 16..self.at * 16 + 16];
        t[0..8].copy_from_slice(&param.to_le_bytes());
        t[8..12].copy_from_slice(&status.to_le_bytes());
        t[12..16].copy_from_slice(&(control | self.cycle).to_le_bytes());
        self.at += 1;
        pa
    }

    /// Start again from the first TRB (after the controller was told the same).
    fn restart(&mut self) {
        self.mem.as_slice().fill(0);
        self.at = 0;
        self.cycle = 1;
    }
}

/// A bulk endpoint of a device, as its class driver asked for it.
pub struct Endpoint {
    /// Device context index: 2 * endpoint number + 1 for IN.
    pub dci: u8,
    ring: Ring,
}

/// An addressed device, on a root port or behind hubs.
pub struct UsbDevice {
    pub slot: u8,
    /// The root port it is on or under.
    pub port: u8,
    /// The hub ports from the root port down to it, four bits each (0: on the root port).
    pub route: u32,
    /// For a low- or full-speed device behind a high-speed hub: that hub's slot and port.
    pub tt: Option<(u8, u8)>,
    /// A hub's number of ports, once it is known (0: not a hub).
    pub hub_ports: u8,
    /// The device descriptor's class (9: a hub).
    pub class: u8,
    /// 1 full, 2 low, 3 high, 4 SuperSpeed.
    pub speed: u8,
    ep0: Ring,
    /// The output device context (the controller's) and the input context (ours).
    _out_ctx: DmaBuf,
    in_ctx: DmaBuf,
    pub vendor: u16,
    pub product: u16,
    /// The first configuration's descriptors, whole.
    pub config: Vec<u8>,
}

pub struct Xhci {
    pub dev: Device,
    op: Mmio,
    rt: Mmio,
    db: Mmio,
    /// Bytes per context (32, or 64 with HCCPARAMS1.CSZ).
    ctx: usize,
    max_ports: u8,
    dcbaa: DmaBuf,
    _scratch: Vec<DmaBuf>,
    cmd: Ring,
    events: DmaBuf,
    _erst: DmaBuf,
    ev_at: usize,
    ev_cycle: u32,
    ntf: CapSlot,
    irq: Option<CapSlot>,
    buf: DmaBuf,
    /// Hubs with devices under them: theirs for as long as the controller runs.
    pub hubs: Vec<UsbDevice>,
}

// SAFETY: raw MMIO pointers valid for the process lifetime; blkd serves on one thread.
unsafe impl Send for Xhci {}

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

impl Xhci {
    /// The first xHCI controller (PCI class 0C:03:30), reset and running. `ntf`/`bits`: the
    /// notification its interrupt signals.
    pub fn open(ntf: CapSlot, bits: u64) -> Option<Xhci> {
        let dev = pci::scan().into_iter().map(|(d, _)| d).find(|d| pci::read32(*d, 0x08) >> 8 == 0x0C_03_30)?;
        let bar = pci::bar(dev, 0).filter(|b| *b != 0)?;
        pci::enable(dev);
        let cap = map_region(bar, 0, 0x40)?;
        let caplength = cap.r8(0) as u32;
        let (hcs1, hcs2, hcc1) = (cap.r32(0x04), cap.r32(0x08), cap.r32(0x10));
        let max_ports = (hcs1 >> 24) as u8;
        let max_slots = (hcs1 & 0xFF).min(32);
        let op = map_region(bar, caplength, PORTS as u32 + max_ports as u32 * 0x10)?;
        let rt = map_region(bar, cap.r32(0x18) & !0x1F, 0x40)?;
        let db = map_region(bar, cap.r32(0x14) & !3, 4 * (max_slots + 1))?;
        Self::take_from_firmware(bar, hcc1);
        // Stop, reset, wait until the controller is ready.
        op.w32(USBCMD, op.r32(USBCMD) & !1);
        if !spin_until(1000, || op.r32(USBSTS) & 1 != 0) {
            dprintln!("xhci: the controller did not halt");
            return None;
        }
        op.w32(USBCMD, 1 << 1);
        if !spin_until(2000, || op.r32(USBCMD) & 1 << 1 == 0 && op.r32(USBSTS) & 1 << 11 == 0) {
            dprintln!("xhci: the controller did not come out of reset");
            return None;
        }
        op.w32(CONFIG, max_slots);
        // The device context array; its entry 0 points at the scratchpad pages the
        // controller asks for.
        let dcbaa = DmaBuf::new(1)?;
        dcbaa.as_slice().fill(0);
        let scratch_n = ((hcs2 >> 21 & 0x1F) << 5 | hcs2 >> 27) as usize;
        let mut scratch = Vec::new();
        if scratch_n > 0 {
            let array = DmaBuf::new((scratch_n as u64 * 8).div_ceil(4096))?;
            for i in 0..scratch_n {
                let page = DmaBuf::new(1)?;
                page.as_slice().fill(0);
                array.as_slice()[i * 8..i * 8 + 8].copy_from_slice(&page.pa.to_le_bytes());
                scratch.push(page);
            }
            dcbaa.as_slice()[0..8].copy_from_slice(&array.pa.to_le_bytes());
            scratch.push(array);
        }
        op.w64(DCBAAP, dcbaa.pa);
        let cmd = Ring::new()?;
        op.w64(CRCR, cmd.mem.pa | 1);
        // One event ring segment of a page, on interrupter 0.
        let events = DmaBuf::new(1)?;
        events.as_slice().fill(0);
        let erst = DmaBuf::new(1)?;
        erst.as_slice().fill(0);
        erst.as_slice()[0..8].copy_from_slice(&events.pa.to_le_bytes());
        erst.as_slice()[8..12].copy_from_slice(&(RING as u32).to_le_bytes());
        rt.w32(0x20 + 0x08, 1);
        rt.w64(0x20 + 0x18, events.pa);
        rt.w64(0x20 + 0x10, erst.pa);
        let irq = Self::interrupt(dev, ntf, bits);
        if irq.is_some() {
            rt.w32(0x20, rt.r32(0x20) | 2);
        }
        op.w32(USBCMD, 1 | if irq.is_some() { 1 << 2 } else { 0 });
        if !spin_until(1000, || op.r32(USBSTS) & 1 == 0) {
            dprintln!("xhci: the controller did not start");
            return None;
        }
        Some(Xhci { dev, op, rt, db, ctx: if hcc1 & 1 << 2 != 0 { 64 } else { 32 }, max_ports, dcbaa, _scratch: scratch, cmd, events, _erst: erst, ev_at: 0, ev_cycle: 1, ntf, irq, buf: DmaBuf::new(1)?, hubs: Vec::new() })
    }

    /// Take the controller from the firmware (the USB legacy support capability), which
    /// drives it for its own keyboard and boot-device support until asked to let go.
    fn take_from_firmware(bar: u64, hcc1: u32) {
        let mut off = (hcc1 >> 16) * 4;
        for _ in 0..32 {
            if off == 0 {
                return;
            }
            let Some(x) = map_region(bar, off, 8) else { return };
            let v = x.r32(0);
            if v & 0xFF == 1 {
                x.w32(0, v | 1 << 24);
                if !spin_until(1000, || x.r32(0) & 1 << 16 == 0) {
                    dprintln!("xhci: the firmware kept the controller; taking it anyway");
                }
                // No legacy (SMI) events from now on.
                x.w32(4, x.r32(4) & 0x1F_E000 | 0xE000_0000);
                return;
            }
            let next = (v >> 8) & 0xFF;
            if next == 0 {
                return;
            }
            off += next * 4;
        }
    }

    /// MSI-X entry 0, or MSI, to signal `ntf`.
    fn interrupt(dev: Device, ntf: CapSlot, bits: u64) -> Option<CapSlot> {
        let caps: Vec<(u8, u8)> = pci::capabilities(dev).collect();
        if let Some(&(_, off)) = caps.iter().find(|(id, _)| *id == 0x11) {
            let table = pci::read32(dev, off + 4);
            let t = map_region(pci::bar(dev, (table & 7) as u8)?, table & !7, 16)?;
            let (irq_cap, addr, data) = bind_msi(ntf, bits)?;
            t.w32(0, addr);
            t.w32(4, 0);
            t.w32(8, data);
            t.w32(12, 0);
            let ctrl = pci::read16(dev, off + 2);
            pci::write16(dev, off + 2, (ctrl | 1 << 15) & !(1 << 14));
            return Some(irq_cap);
        }
        let &(_, off) = caps.iter().find(|(id, _)| *id == 0x05)?;
        let (irq_cap, addr, data) = bind_msi(ntf, bits)?;
        let control = pci::read16(dev, off + 2);
        pci::write32(dev, off + 4, addr);
        if control & 1 << 7 != 0 {
            pci::write32(dev, off + 8, 0);
            pci::write16(dev, off + 12, data as u16);
        } else {
            pci::write16(dev, off + 8, data as u16);
        }
        pci::write16(dev, off + 2, (control & !(7 << 4)) | 1);
        Some(irq_cap)
    }

    /// The next event, if one is there: (type, completion code, parameter, status, control).
    fn event(&mut self) -> Option<(u32, u32, u64, u32, u32)> {
        let e = &self.events.as_slice()[self.ev_at * 16..self.ev_at * 16 + 16];
        let control = u32::from_le_bytes(e[12..16].try_into().unwrap());
        if control & 1 != self.ev_cycle {
            return None;
        }
        let param = u64::from_le_bytes(e[0..8].try_into().unwrap());
        let status = u32::from_le_bytes(e[8..12].try_into().unwrap());
        self.ev_at += 1;
        if self.ev_at == RING {
            self.ev_at = 0;
            self.ev_cycle ^= 1;
        }
        // The new dequeue pointer, with Event Handler Busy cleared.
        self.rt.w64(0x20 + 0x18, self.events.pa + (self.ev_at * 16) as u64 | 1 << 3);
        Some((control >> 10 & 0x3F, status >> 24, param, status, control))
    }

    /// The event that `wanted` accepts, within `ms`, for a device under root port `port` (0:
    /// none). Other events (port changes, a late completion of something given up on) are
    /// dropped.
    fn wait_event(&mut self, ms: u64, port: u8, wanted: impl Fn(u32, u64, u32) -> bool) -> Result<(u32, u32), String> {
        let until = sys::uptime_ms() + ms;
        loop {
            while let Some((kind, code, param, status, control)) = self.event() {
                if wanted(kind, param, control) {
                    return Ok((code, status & 0xFF_FFFF));
                }
                // The root port of the device waited on changed and nothing is connected
                // there any more: no answer will come.
                if kind == EV_PORT && port != 0 && (param >> 24) as u8 == port && self.portsc(port) & PORT_CCS == 0 {
                    return Err(String::from("the device is gone from its port"));
                }
            }
            let now = sys::uptime_ms();
            if now > until {
                return Err(String::from("xhci: no answer from the controller (timed out)"));
            }
            match self.irq {
                Some(irq_cap) => {
                    // The interrupt, or the timer when the device never answers.
                    let _ = ipc::timer_set(self.ntf, (until - now).clamp(1, 1000), BIT_TIMER);
                    let _ = ipc::wait(self.ntf);
                    self.op.w32(USBSTS, 1 << 3);
                    self.rt.w32(0x20, self.rt.r32(0x20) | 1);
                    let _ = sys::syscall1(Syscall::IrqAck, irq_cap as u64);
                }
                None => sys::yield_now(),
            }
        }
    }

    /// A command on the command ring; the slot id the completion names.
    fn command(&mut self, param: u64, control: u32) -> Result<u8, String> {
        let pa = self.cmd.push(param, 0, control);
        self.db.w32(0, 0);
        let (code, _) = self.wait_event(5000, 0, |kind, p, _| kind == EV_COMMAND && p == pa)?;
        // The slot id is in the event's control word; ask the ring's own event again is
        // not possible, so commands that need it read it from the last event seen.
        if code != CC_SUCCESS {
            return Err(alloc::format!("xhci: command {} failed (completion code {code})", control >> 10 & 0x3F));
        }
        Ok(self.last_slot())
    }

    /// The slot id of the event just consumed (the entry before the dequeue position).
    fn last_slot(&self) -> u8 {
        let at = (self.ev_at + RING - 1) % RING;
        self.events.as_slice()[at * 16 + 15]
    }

    fn portsc(&self, port: u8) -> u32 {
        self.op.r32(PORTS + (port as usize - 1) * 0x10)
    }

    /// Root ports with a device connected, enabled (reset first when they are not: USB 2
    /// ports need it, USB 3 ports enable themselves): (port, speed).
    pub fn connected(&mut self) -> Vec<(u8, u8)> {
        let mut found = Vec::new();
        for port in 1..=self.max_ports {
            let at = PORTS + (port as usize - 1) * 0x10;
            let sc = self.portsc(port);
            if sc & PORT_CCS == 0 {
                continue;
            }
            if sc & PORT_PED == 0 {
                self.op.w32(at, sc & !(PORT_CHANGES | PORT_PED) | PORT_PP | PORT_PR);
                if !spin_until(1000, || self.portsc(port) & PORT_PR == 0 && self.portsc(port) & PORT_PED != 0) {
                    dprintln!("xhci: port {port} did not enable after a reset (PORTSC {:#x})", self.portsc(port));
                    continue;
                }
            }
            // Acknowledge the changes seen so far.
            let sc = self.portsc(port);
            self.op.w32(at, sc & !PORT_PED | PORT_CHANGES & sc);
            found.push((port, (sc >> 10 & 0xF) as u8));
        }
        found
    }

    /// Root port `port` once more: its device's speed when one is connected and the port
    /// enabled after a reset (a device that dropped out and came back starts over).
    pub fn root_port_again(&mut self, port: u8) -> Option<u8> {
        let at = PORTS + (port as usize - 1) * 0x10;
        let sc = self.portsc(port);
        if sc & PORT_CCS == 0 {
            // Acknowledge the disconnection, so that the connection shows.
            self.op.w32(at, sc & !PORT_PED | PORT_CHANGES & sc);
            return None;
        }
        self.op.w32(at, sc & !(PORT_CHANGES | PORT_PED) | PORT_PP | PORT_PR);
        if !spin_until(1000, || self.portsc(port) & PORT_PR == 0 && self.portsc(port) & PORT_PED != 0) {
            return None;
        }
        let sc = self.portsc(port);
        self.op.w32(at, sc & !PORT_PED | PORT_CHANGES & sc);
        Some((sc >> 10 & 0xF) as u8)
    }

    /// Give up a device's slot: the controller forgets it and whatever was in flight to it.
    pub fn release(&mut self, d: &UsbDevice) {
        let _ = self.command(0, TRB_DISABLE_SLOT << 10 | (d.slot as u32) << 24);
        self.dcbaa.as_slice()[d.slot as usize * 8..d.slot as usize * 8 + 8].fill(0);
    }

    fn ctx_slice<'a>(&self, mem: &'a DmaBuf, index: usize) -> &'a mut [u8] {
        &mut mem.as_slice()[index * self.ctx..(index + 1) * self.ctx]
    }

    /// The slot context of `d` in its input context, `entries` its highest endpoint context.
    fn write_slot(&self, d: &UsbDevice, entries: u32) {
        let slot_ctx = self.ctx_slice(&d.in_ctx, 1);
        slot_ctx[0..4].copy_from_slice(&(d.route | (d.speed as u32) << 20 | ((d.hub_ports != 0) as u32) << 26 | entries << 27).to_le_bytes());
        slot_ctx[4..8].copy_from_slice(&((d.port as u32) << 16 | (d.hub_ports as u32) << 24).to_le_bytes());
        let (tt_slot, tt_port) = d.tt.unwrap_or((0, 0));
        slot_ctx[8..12].copy_from_slice(&(tt_slot as u32 | (tt_port as u32) << 8).to_le_bytes());
    }

    /// Endpoint 0's context of `d` in its input context, with `packet` its packet size.
    fn write_ep0(&self, d: &UsbDevice, packet: u32) {
        let ep = self.ctx_slice(&d.in_ctx, 2);
        ep[4..8].copy_from_slice(&(3 << 1 | 4 << 3 | packet << 16).to_le_bytes());
        ep[8..16].copy_from_slice(&(d.ep0.mem.pa | 1).to_le_bytes());
        ep[16..20].copy_from_slice(&8u32.to_le_bytes());
    }

    /// Give the device on root port `port` an address and read its descriptors.
    pub fn attach(&mut self, port: u8, speed: u8) -> Result<UsbDevice, String> {
        self.attach_at(port, 0, speed, None)
    }

    /// Give a device an address and read its descriptors: the one on root port `port`, or
    /// under it by `route` (see `UsbDevice`), behind the transaction translator `tt`.
    pub fn attach_at(&mut self, port: u8, route: u32, speed: u8, tt: Option<(u8, u8)>) -> Result<UsbDevice, String> {
        let slot = self.command(0, TRB_ENABLE_SLOT << 10)?;
        let (out_ctx, in_ctx) = (DmaBuf::new(1).ok_or("xhci: no memory")?, DmaBuf::new(1).ok_or("xhci: no memory")?);
        out_ctx.as_slice().fill(0);
        in_ctx.as_slice().fill(0);
        self.dcbaa.as_slice()[slot as usize * 8..slot as usize * 8 + 8].copy_from_slice(&out_ctx.pa.to_le_bytes());
        let ep0 = Ring::new().ok_or("xhci: no memory")?;
        let packet: u32 = match speed {
            4.. => 512,
            3 => 64,
            2 => 8,
            _ => 64,
        };
        let mut d = UsbDevice { slot, port, route, tt, hub_ports: 0, class: 0, speed, ep0, _out_ctx: out_ctx, in_ctx, vendor: 0, product: 0, config: Vec::new() };
        // Input control context: the slot and endpoint 0 are added.
        self.ctx_slice(&d.in_ctx, 0)[4..8].copy_from_slice(&3u32.to_le_bytes());
        self.write_slot(&d, 1);
        self.write_ep0(&d, packet);
        self.command(d.in_ctx.pa, TRB_ADDRESS_DEVICE << 10 | (slot as u32) << 24)?;
        if speed == 1 {
            // A full-speed device says what endpoint 0's packet size is (8 to 64) in the
            // first eight bytes of its descriptor.
            let mut head = [0u8; 8];
            self.control(&mut d, 0x80, 6, 0x0100, 0, &mut head, false)?;
            if matches!(head[7], 8 | 16 | 32) {
                d.in_ctx.as_slice().fill(0);
                self.ctx_slice(&d.in_ctx, 0)[4..8].copy_from_slice(&2u32.to_le_bytes());
                self.write_slot(&d, 1);
                self.write_ep0(&d, head[7] as u32);
                self.command(d.in_ctx.pa, TRB_EVALUATE_CONTEXT << 10 | (slot as u32) << 24)?;
            }
        }
        let mut desc = [0u8; 18];
        self.control(&mut d, 0x80, 6, 0x0100, 0, &mut desc, false)?;
        d.class = desc[4];
        d.vendor = u16::from_le_bytes([desc[8], desc[9]]);
        d.product = u16::from_le_bytes([desc[10], desc[11]]);
        let mut head = [0u8; 9];
        self.control(&mut d, 0x80, 6, 0x0200, 0, &mut head, false)?;
        let total = (u16::from_le_bytes([head[2], head[3]]) as usize).clamp(9, 1024);
        let mut config = alloc::vec![0u8; total];
        self.control(&mut d, 0x80, 6, 0x0200, 0, &mut config, false)?;
        d.config = config;
        Ok(d)
    }

    /// A control transfer on endpoint 0; `data` is read into (IN) or sent (`out`).
    #[allow(clippy::too_many_arguments)]
    pub fn control(&mut self, d: &mut UsbDevice, request_type: u8, request: u8, value: u16, index: u16, data: &mut [u8], out: bool) -> Result<usize, String> {
        let len = data.len().min(4096);
        if out {
            self.buf.as_slice()[..len].copy_from_slice(&data[..len]);
        }
        let setup = request_type as u64 | (request as u64) << 8 | (value as u64) << 16 | (index as u64) << 32 | (len as u64) << 48;
        // Setup stage: immediate data, 8 bytes; transfer type 3 = IN data, 2 = OUT data, 0 = none.
        let trt = if len == 0 { 0 } else if out { 2 } else { 3 };
        d.ep0.push(setup, 8, TRB_SETUP << 10 | 1 << 6 | trt << 16);
        if len > 0 {
            d.ep0.push(self.buf.pa, len as u32, TRB_DATA << 10 | if out { 0 } else { 1 << 16 });
        }
        // Status stage, the other direction, with the interrupt.
        let last = d.ep0.push(0, 0, TRB_STATUS << 10 | 1 << 5 | if len > 0 && !out { 0 } else { 1 << 16 });
        self.db.w32(d.slot as usize * 4, 1);
        let slot = d.slot;
        let (code, _) = self.wait_event(5000, d.port, |kind, p, control| kind == EV_TRANSFER && (control >> 24) as u8 == slot && (p == last || control >> 16 & 0x1F == 1))?;
        if code != CC_SUCCESS && code != CC_SHORT {
            return Err(alloc::format!("xhci: control request {request:#x} failed (completion code {code})"));
        }
        if !out {
            data[..len].copy_from_slice(&self.buf.as_slice()[..len]);
        }
        Ok(len)
    }

    /// Configure the device's bulk endpoints (address with bit 7 for IN, max packet size,
    /// SuperSpeed burst) and select its configuration. A hub (`hub_ports` set) has none
    /// asked for: its ports are read with requests, and the controller learns it is a hub.
    pub fn configure(&mut self, d: &mut UsbDevice, configuration: u8, endpoints: &[(u8, u16, u8)]) -> Result<Vec<Endpoint>, String> {
        let mut made = Vec::new();
        d.in_ctx.as_slice().fill(0);
        let mut add = 1u32;
        let mut highest = 1u32;
        for &(address, packet, burst) in endpoints {
            let dci = (address & 0xF) * 2 + (address >> 7);
            let ring = Ring::new().ok_or("xhci: no memory")?;
            let ep = self.ctx_slice(&d.in_ctx, dci as usize + 1);
            // Bulk OUT is type 2, bulk IN type 6; three retries.
            ep[4..8].copy_from_slice(&(3 << 1 | (if address & 0x80 != 0 { 6u32 } else { 2 }) << 3 | (burst as u32) << 8 | (packet as u32) << 16).to_le_bytes());
            ep[8..16].copy_from_slice(&(ring.mem.pa | 1).to_le_bytes());
            ep[16..20].copy_from_slice(&3072u32.to_le_bytes());
            add |= 1 << dci;
            highest = highest.max(dci as u32);
            made.push(Endpoint { dci, ring });
        }
        self.ctx_slice(&d.in_ctx, 0)[4..8].copy_from_slice(&add.to_le_bytes());
        self.write_slot(d, highest);
        self.command(d.in_ctx.pa, TRB_CONFIGURE_ENDPOINT << 10 | (d.slot as u32) << 24)?;
        self.control(d, 0x00, 9, configuration as u16, 0, &mut [], true)?;
        Ok(made)
    }

    /// A bulk transfer of `bytes` at physical address `pa` on `ep`; returns the bytes not
    /// transferred (a short packet). The buffer is split where it crosses 64 KiB.
    pub fn bulk(&mut self, d: &UsbDevice, ep: &mut Endpoint, pa: u64, bytes: usize, ms: u64) -> Result<usize, String> {
        let (mut at, mut left, mut last) = (pa, bytes, 0);
        while left > 0 {
            let n = left.min(0x1_0000 - (at & 0xFFFF) as usize);
            left -= n;
            // Chained to the next piece; the last one interrupts, any short one too.
            last = ep.ring.push(at, n as u32, TRB_NORMAL << 10 | if left > 0 { 1 << 4 } else { 1 << 5 } | 1 << 2);
            at += n as u64;
        }
        self.db.w32(d.slot as usize * 4, ep.dci as u32);
        let (slot, dci) = (d.slot, ep.dci as u32);
        let (code, residue) = self.wait_event(ms, d.port, |kind, _, control| kind == EV_TRANSFER && (control >> 24) as u8 == slot && control >> 16 & 0x1F == dci)?;
        match code {
            CC_SUCCESS => Ok(0),
            // A short packet on an earlier piece ends the transfer: what is left is the
            // rest of that piece and every later one, which only the caller can size
            // (it knows what it asked for); for the single-piece transfers that are
            // allowed to be short this is exact.
            CC_SHORT => {
                let _ = last;
                Ok(residue as usize)
            }
            CC_STALL => Err(String::from("stall")),
            _ => Err(alloc::format!("xhci: transfer failed (completion code {code})")),
        }
    }

    /// After a stall: the endpoint is reset on the controller and its ring restarted (the
    /// class driver clears the halt on the device).
    pub fn recover(&mut self, d: &UsbDevice, ep: &mut Endpoint) -> Result<(), String> {
        self.command(0, TRB_RESET_ENDPOINT << 10 | (d.slot as u32) << 24 | (ep.dci as u32) << 16)?;
        ep.ring.restart();
        self.command(ep.ring.mem.pa | 1, TRB_SET_DEQUEUE << 10 | (d.slot as u32) << 24 | (ep.dci as u32) << 16)?;
        Ok(())
    }
}
