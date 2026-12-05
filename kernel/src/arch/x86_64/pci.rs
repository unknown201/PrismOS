//! The device memory a driver may map (review 3, H4 step 1;
//! docs/proposals/2026-12-05-driver-hardware-scope.md).
//!
//! At boot, before any program runs, the kernel walks PCI configuration space (the legacy
//! 0xCF8/0xCFC mechanism the drivers use, bridges followed from bus 0) and sizes every
//! memory BAR. `DevMemCreate` is then checked against that list: a range wholly inside one
//! BAR (its pages) is device memory; anything else (RAM the allocator does not track, the
//! kernel image, boot page tables, ACPI tables, the APICs, firmware) is not. The list is a
//! snapshot: a driver that moves a BAR afterwards (it holds every I/O port, so it can) does
//! not move what the kernel lets it map.
//!
//! Enforcement is the host's choice while the real machines tell us what their drivers
//! use: `opt/prism/devmem-scope` = 1 in fw_cfg (or the build switch
//! PRISM_DEVMEM_SCOPE=1 for the metal) refuses an out-of-scope request; otherwise it is
//! mapped as before and logged, "would be refused". Setup-time only: drivers map their
//! BARs when they start, never per frame or packet.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use spin::Once;
use x86_64::instructions::port::Port;

/// A memory BAR: [start, end) in physical bytes, and where it was found.
#[derive(Clone, Copy)]
pub struct Bar {
    pub start: u64,
    pub end: u64,
    pub bus: u8,
    pub slot: u8,
    pub func: u8,
    pub index: u8,
}

static BARS: Once<Vec<Bar>> = Once::new();
static ENFORCE: AtomicBool = AtomicBool::new(false);
/// Out-of-scope requests seen; only the first `LOGGED` are logged one by one.
static OUTSIDE: AtomicU32 = AtomicU32::new(0);
const LOGGED: u32 = 64;

fn addr(bus: u8, slot: u8, func: u8, off: u8) -> u32 {
    0x8000_0000 | (bus as u32) << 16 | (slot as u32) << 11 | (func as u32) << 8 | (off as u32 & 0xFC)
}

fn read32(bus: u8, slot: u8, func: u8, off: u8) -> u32 {
    // SAFETY: PCI configuration mechanism #1; the kernel is the only user this early (no
    // program runs yet, the other CPUs are not started).
    unsafe {
        Port::<u32>::new(0xCF8).write(addr(bus, slot, func, off));
        Port::<u32>::new(0xCFC).read()
    }
}

fn write32(bus: u8, slot: u8, func: u8, off: u8, v: u32) {
    // SAFETY: as in `read32`.
    unsafe {
        Port::<u32>::new(0xCF8).write(addr(bus, slot, func, off));
        Port::<u32>::new(0xCFC).write(v);
    }
}

/// Size the memory BARs of one function. Memory and I/O decoding are off while a BAR
/// holds all ones, then the command register is put back as it was.
fn function_bars(bus: u8, slot: u8, func: u8, count: u8, out: &mut Vec<Bar>) {
    let command = read32(bus, slot, func, 0x04);
    write32(bus, slot, func, 0x04, command & !0x3 & 0xFFFF);
    let mut i = 0;
    while i < count {
        let off = 0x10 + i * 4;
        let lo = read32(bus, slot, func, off);
        if lo & 1 == 1 {
            i += 1;
            continue; // I/O BAR: ports, not memory
        }
        let is64 = (lo >> 1) & 3 == 2 && i + 1 < count;
        let hi = if is64 { read32(bus, slot, func, off + 4) } else { 0 };
        write32(bus, slot, func, off, 0xFFFF_FFFF);
        let lo_mask = read32(bus, slot, func, off) & !0xF;
        write32(bus, slot, func, off, lo);
        let mut mask = lo_mask as u64 | 0xFFFF_FFFF_0000_0000;
        if is64 {
            write32(bus, slot, func, off + 4, 0xFFFF_FFFF);
            let hi_mask = read32(bus, slot, func, off + 4);
            write32(bus, slot, func, off + 4, hi);
            mask = lo_mask as u64 | (hi_mask as u64) << 32;
        }
        let base = (lo & !0xF) as u64 | (hi as u64) << 32;
        let size = (!mask).wrapping_add(1);
        if lo_mask != 0 && base != 0 && size != 0 {
            if let Some(end) = base.checked_add(size) {
                out.push(Bar { start: base, end, bus, slot, func, index: i });
            }
        }
        i += if is64 { 2 } else { 1 };
    }
    write32(bus, slot, func, 0x04, command & 0xFFFF);
}

/// Walk PCI from bus 0 and record every memory BAR. Before the other CPUs start.
pub fn init() {
    let mut bars = Vec::new();
    let mut pending: Vec<u8> = alloc::vec![0];
    let mut seen: Vec<u8> = Vec::new();
    let mut functions = 0;
    while let Some(bus) = pending.pop() {
        if seen.contains(&bus) {
            continue;
        }
        seen.push(bus);
        for slot in 0..32u8 {
            for func in 0..8u8 {
                let id = read32(bus, slot, func, 0);
                if id == 0xFFFF_FFFF || id & 0xFFFF == 0xFFFF {
                    if func == 0 {
                        break;
                    }
                    continue;
                }
                functions += 1;
                let header = (read32(bus, slot, func, 0x0C) >> 16) as u8;
                match header & 0x7F {
                    0 => function_bars(bus, slot, func, 6, &mut bars),
                    1 => {
                        function_bars(bus, slot, func, 2, &mut bars);
                        let secondary = (read32(bus, slot, func, 0x18) >> 8) as u8;
                        if secondary != 0 && !seen.contains(&secondary) {
                            pending.push(secondary);
                        }
                    }
                    _ => {}
                }
                if func == 0 && header & 0x80 == 0 {
                    break;
                }
            }
        }
    }
    for b in &bars {
        let id = read32(b.bus, b.slot, b.func, 0);
        crate::kprintln!(
            "pci: {:02x}:{:02x}.{} {:04x}:{:04x} BAR{} {:#x}+{:#x}",
            b.bus,
            b.slot,
            b.func,
            id & 0xFFFF,
            id >> 16,
            b.index,
            b.start,
            b.end - b.start
        );
    }
    let enforce = match crate::arch::x86_64::fw_cfg::file("opt/prism/devmem-scope", 16) {
        Some(v) => v.trim_ascii() == b"1",
        None => option_env!("PRISM_DEVMEM_SCOPE") == Some("1"),
    };
    ENFORCE.store(enforce, Ordering::Relaxed);
    crate::kprintln!(
        "devmem: {} memory BAR(s) on {} PCI function(s) are device memory; a request outside them is {}",
        bars.len(),
        functions,
        if enforce { "refused (devmem-scope = 1)" } else { "logged and allowed (devmem-scope off)" }
    );
    BARS.call_once(|| bars);
}

/// Whether `pages` pages from `start` lie inside one BAR (its pages: a BAR smaller than a
/// page brings the rest of its page).
pub fn in_device(start: u64, pages: u64) -> bool {
    let Some(end) = pages.checked_mul(4096).and_then(|n| start.checked_add(n)) else { return false };
    BARS.get().is_some_and(|bars| {
        bars.iter().any(|b| start >= b.start & !0xFFF && end <= b.end.next_multiple_of(4096))
    })
}

/// `DevMemCreate`'s check: Ok to map, Err to refuse. Out-of-scope requests are logged
/// either way ("would be refused" while enforcement is off).
pub fn check(who: &str, start: u64, pages: u64) -> Result<(), ()> {
    if in_device(start, pages) {
        return Ok(());
    }
    let enforce = ENFORCE.load(Ordering::Relaxed);
    let n = OUTSIDE.fetch_add(1, Ordering::Relaxed) + 1;
    let end = start.saturating_add(pages.saturating_mul(4096));
    if n <= LOGGED {
        crate::kprintln!(
            "devmem: {who} mapped {start:#x}..{end:#x} ({pages} page(s)) outside any enumerated device: {}",
            if enforce { "refused" } else { "would be refused" }
        );
    } else if n.is_power_of_two() {
        crate::kprintln!("devmem: {n} requests outside any enumerated device so far (the last by {who})");
    }
    if enforce { Err(()) } else { Ok(()) }
}
