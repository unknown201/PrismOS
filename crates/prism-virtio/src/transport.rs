//! PCI transport: find the device, map its common/notify/device configuration regions,
//! program one MSI-X vector, negotiate features.

use core::ptr::{read_volatile, write_volatile};

use prism_abi::{CapSlot, Rights, Syscall, slots};
use prism_rt::mem;
use prism_rt::sys::{check, syscall3_2};

use crate::pci::{self, Device};

const CAP_VENDOR: u8 = 0x09;
const CAP_MSIX: u8 = 0x11;
const CFG_COMMON: u8 = 1;
const CFG_NOTIFY: u8 = 2;
const CFG_DEVICE: u8 = 4;

pub const STATUS_ACK: u8 = 1;
pub const STATUS_DRIVER: u8 = 2;
pub const STATUS_DRIVER_OK: u8 = 4;
pub const STATUS_FEATURES_OK: u8 = 8;
pub const STATUS_FAILED: u8 = 128;

// Common configuration offsets (virtio 1.0 section 4.1.4.3).
pub const C_DEVICE_FEATURE_SELECT: usize = 0;
pub const C_DEVICE_FEATURE: usize = 4;
pub const C_DRIVER_FEATURE_SELECT: usize = 8;
pub const C_DRIVER_FEATURE: usize = 12;
pub const C_MSIX_CONFIG: usize = 16;
pub const C_NUM_QUEUES: usize = 18;
pub const C_DEVICE_STATUS: usize = 20;
pub const C_QUEUE_SELECT: usize = 22;
pub const C_QUEUE_SIZE: usize = 24;
pub const C_QUEUE_MSIX_VECTOR: usize = 26;
pub const C_QUEUE_ENABLE: usize = 28;
pub const C_QUEUE_NOTIFY_OFF: usize = 30;
pub const C_QUEUE_DESC: usize = 32;
pub const C_QUEUE_DRIVER: usize = 40;
pub const C_QUEUE_DEVICE: usize = 48;

/// A mapped MMIO region.
#[derive(Clone, Copy)]
pub struct Mmio {
    pub base: *mut u8,
}

impl Mmio {
    // SAFETY (all accessors): base points at mapped device memory of sufficient length.
    pub fn r8(&self, o: usize) -> u8 {
        unsafe { read_volatile(self.base.add(o)) }
    }
    pub fn r16(&self, o: usize) -> u16 {
        unsafe { read_volatile(self.base.add(o) as *const u16) }
    }
    pub fn r32(&self, o: usize) -> u32 {
        unsafe { read_volatile(self.base.add(o) as *const u32) }
    }
    pub fn r64(&self, o: usize) -> u64 {
        self.r32(o) as u64 | ((self.r32(o + 4) as u64) << 32)
    }
    pub fn w8(&self, o: usize, v: u8) {
        unsafe { write_volatile(self.base.add(o), v) }
    }
    pub fn w16(&self, o: usize, v: u16) {
        unsafe { write_volatile(self.base.add(o) as *mut u16, v) }
    }
    pub fn w32(&self, o: usize, v: u32) {
        unsafe { write_volatile(self.base.add(o) as *mut u32, v) }
    }
    pub fn w64(&self, o: usize, v: u64) {
        self.w32(o, v as u32);
        self.w32(o + 4, (v >> 32) as u32);
    }
}

/// Map `len` bytes of a BAR region at `bar_base + offset` as device memory.
pub fn map_region(bar_base: u64, offset: u32, len: u32) -> Option<Mmio> {
    let start = bar_base + offset as u64;
    let page_start = start & !0xFFF;
    let pages = (start + len as u64 - page_start).div_ceil(4096);
    let cap = mem::devmem_create(page_start, pages).ok()?;
    let va = mem::map_frame(cap, pages, Rights::RW).ok()?;
    Some(Mmio {
        base: (va + (start - page_start)) as *mut u8,
    })
}

/// A message-signalled interrupt that signals `bits` on `ntf`: (its capability for `IrqAck`,
/// the address and data to program into the device's MSI-X entry).
pub fn bind_msi(ntf: CapSlot, bits: u64) -> Option<(CapSlot, u32, u32)> {
    let (r, second) = syscall3_2(Syscall::IrqBindMsi, slots::IRQ_CONTROL as u64, ntf as u64, bits);
    let slot = check(r).ok()? as CapSlot;
    Some((slot, (second >> 32) as u32, second as u32))
}

pub struct Transport {
    pub dev: Device,
    pub common: Mmio,
    pub notify: Mmio,
    pub notify_mult: u32,
    pub device_cfg: Mmio,
    /// Interrupt capability for `IrqAck` (MSI-X vector 0 serves every queue).
    pub irq_cap: CapSlot,
}

// SAFETY: raw MMIO pointers are valid for the process lifetime; drivers serialise access.
unsafe impl Send for Transport {}

impl Transport {
    /// Find the first device with one of `device_ids`, map its regions, program MSI-X
    /// entry 0 to signal `irq_ntf` with `irq_bits`, and reset it (status ACK|DRIVER).
    pub fn open(device_ids: &[u16], irq_ntf: CapSlot, irq_bits: u64) -> Option<Transport> {
        let dev = pci::find(crate::VIRTIO_VENDOR, device_ids)?;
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
                        CFG_DEVICE => device_cfg = map_region(base, offset, length.max(64)),
                        _ => {}
                    }
                }
                CAP_MSIX => msix = Some(off),
                _ => {}
            }
        }
        let (common, notify, device_cfg, msix_off) = (common?, notify?, device_cfg?, msix?);
        pci::enable(dev);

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
            t.w32(12, 0);
            let ctrl = pci::read16(dev, msix_off + 2);
            pci::write16(dev, msix_off + 2, (ctrl | 1 << 15) & !(1 << 14));
        }

        common.w8(C_DEVICE_STATUS, 0);
        while common.r8(C_DEVICE_STATUS) != 0 {}
        common.w8(C_DEVICE_STATUS, STATUS_ACK);
        common.w8(C_DEVICE_STATUS, STATUS_ACK | STATUS_DRIVER);
        Some(Transport {
            dev,
            common,
            notify,
            notify_mult,
            device_cfg,
            irq_cap,
        })
    }

    pub fn device_features(&self) -> u64 {
        self.common.w32(C_DEVICE_FEATURE_SELECT, 0);
        let lo = self.common.r32(C_DEVICE_FEATURE) as u64;
        self.common.w32(C_DEVICE_FEATURE_SELECT, 1);
        lo | ((self.common.r32(C_DEVICE_FEATURE) as u64) << 32)
    }

    /// Accept `wanted & offered`, requiring VERSION_1. Returns the accepted set.
    pub fn negotiate(&self, wanted: u64) -> Result<u64, &'static str> {
        let offered = self.device_features();
        if offered & crate::F_VERSION_1 == 0 {
            self.common.w8(C_DEVICE_STATUS, STATUS_FAILED);
            return Err("device does not offer VIRTIO_F_VERSION_1");
        }
        let accepted = (wanted | crate::F_VERSION_1) & offered;
        self.common.w32(C_DRIVER_FEATURE_SELECT, 0);
        self.common.w32(C_DRIVER_FEATURE, accepted as u32);
        self.common.w32(C_DRIVER_FEATURE_SELECT, 1);
        self.common.w32(C_DRIVER_FEATURE, (accepted >> 32) as u32);
        self.common.w8(C_DEVICE_STATUS, STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK);
        if self.common.r8(C_DEVICE_STATUS) & STATUS_FEATURES_OK == 0 {
            self.common.w8(C_DEVICE_STATUS, STATUS_FAILED);
            return Err("device rejected features");
        }
        self.common.w16(C_MSIX_CONFIG, 0xFFFF);
        Ok(accepted)
    }

    pub fn num_queues(&self) -> u16 {
        self.common.r16(C_NUM_QUEUES)
    }

    pub fn driver_ok(&self) {
        self.common.w8(C_DEVICE_STATUS, STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK);
    }

    pub fn status(&self) -> u8 {
        self.common.r8(C_DEVICE_STATUS)
    }
}
