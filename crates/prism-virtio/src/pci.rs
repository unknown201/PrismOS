//! Minimal PCI configuration-space access through the legacy 0xCF8/0xCFC mechanism,
//! using the IoPort capability. Walks bridges from bus 0, since Proxmox places virtio
//! devices behind a PCI bridge on q35.

use prism_abi::{Syscall, slots};
use prism_rt::sys::{check, syscall3, syscall4};

const CONFIG_ADDR: u64 = 0xCF8;
const CONFIG_DATA: u64 = 0xCFC;

#[derive(Clone, Copy, Debug)]
pub struct Device {
    pub bus: u8,
    pub slot: u8,
    pub func: u8,
}

fn addr(d: Device, off: u8) -> u64 {
    0x8000_0000 | ((d.bus as u64) << 16) | ((d.slot as u64) << 11) | ((d.func as u64) << 8) | (off as u64 & 0xFC)
}

pub fn read32(d: Device, off: u8) -> u32 {
    let _ = check(syscall4(Syscall::IoPortOut, slots::IO_PORTS as u64, CONFIG_ADDR, 4, addr(d, off)));
    check(syscall3(Syscall::IoPortIn, slots::IO_PORTS as u64, CONFIG_DATA, 4)).unwrap_or(0xFFFF_FFFF) as u32
}

pub fn write32(d: Device, off: u8, v: u32) {
    let _ = check(syscall4(Syscall::IoPortOut, slots::IO_PORTS as u64, CONFIG_ADDR, 4, addr(d, off)));
    let _ = check(syscall4(Syscall::IoPortOut, slots::IO_PORTS as u64, CONFIG_DATA, 4, v as u64));
}

pub fn read16(d: Device, off: u8) -> u16 {
    (read32(d, off & 0xFC) >> ((off & 2) * 8)) as u16
}

pub fn read8(d: Device, off: u8) -> u8 {
    (read32(d, off & 0xFC) >> ((off & 3) * 8)) as u8
}

pub fn write16(d: Device, off: u8, v: u16) {
    let cur = read32(d, off & 0xFC);
    let shift = (off & 2) * 8;
    let new = (cur & !(0xFFFF << shift)) | ((v as u32) << shift);
    write32(d, off & 0xFC, new);
}

/// Every function reachable from bus 0, walking PCI-to-PCI bridges and PCIe root ports:
/// (device, vendor | device << 16).
pub fn scan() -> alloc::vec::Vec<(Device, u32)> {
    let mut out = alloc::vec::Vec::new();
    let mut pending: alloc::vec::Vec<u8> = alloc::vec![0];
    let mut seen: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    while let Some(bus) = pending.pop() {
        if seen.contains(&bus) {
            continue;
        }
        seen.push(bus);
        for slot in 0..32u8 {
            for func in 0..8u8 {
                let d = Device { bus, slot, func };
                let id = read32(d, 0);
                if id == 0xFFFF_FFFF {
                    if func == 0 {
                        break;
                    }
                    continue;
                }
                let header = read8(d, 0x0E);
                if header & 0x7F == 1 {
                    // Bridge: secondary bus number at 0x19.
                    let secondary = read8(d, 0x19);
                    if secondary != 0 && !seen.contains(&secondary) {
                        pending.push(secondary);
                    }
                }
                out.push((d, id));
                if func == 0 && header & 0x80 == 0 {
                    break;
                }
            }
        }
    }
    out
}

/// Find the first function with the given vendor and any of `device_ids`.
pub fn find(vendor: u16, device_ids: &[u16]) -> Option<Device> {
    scan()
        .into_iter()
        .find(|(_, id)| (id & 0xFFFF) as u16 == vendor && device_ids.contains(&((id >> 16) as u16)))
        .map(|(d, _)| d)
}

/// Physical base of BAR `n` (handles 64-bit BARs). Returns None for I/O BARs.
pub fn bar(d: Device, n: u8) -> Option<u64> {
    let off = 0x10 + n * 4;
    let lo = read32(d, off);
    if lo & 1 == 1 {
        return None;
    }
    let is64 = (lo >> 1) & 3 == 2;
    let mut base = (lo & !0xF) as u64;
    if is64 {
        base |= (read32(d, off + 4) as u64) << 32;
    }
    Some(base)
}

/// Iterate capability list entries: (id, offset).
pub fn capabilities(d: Device) -> impl Iterator<Item = (u8, u8)> {
    let has_caps = read16(d, 0x06) & (1 << 4) != 0;
    let mut next = if has_caps { read8(d, 0x34) & 0xFC } else { 0 };
    let mut guard = 0;
    core::iter::from_fn(move || {
        if next == 0 || guard > 48 {
            return None;
        }
        guard += 1;
        let off = next;
        let id = read8(d, off);
        next = read8(d, off + 1) & 0xFC;
        Some((id, off))
    })
}

/// Enable memory space and bus mastering, disable INTx.
pub fn enable(d: Device) {
    let cmd = read16(d, 0x04);
    write16(d, 0x04, cmd | (1 << 1) | (1 << 2) | (1 << 10));
}
