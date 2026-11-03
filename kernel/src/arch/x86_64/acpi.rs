//! Just enough ACPI to find the CPUs: RSDP -> XSDT (or RSDT) -> MADT, whose Processor
//! Local APIC entries list every CPU's local APIC id.

use alloc::vec::Vec;
use x86_64::PhysAddr;

use crate::mm::paging::phys_to_virt;

fn read<T: Copy>(p: PhysAddr) -> T {
    // SAFETY: ACPI tables sit in RAM (or reserved memory) the physical window maps; the
    // reads are unaligned-safe.
    unsafe { core::ptr::read_unaligned(phys_to_virt(p).as_ptr::<T>()) }
}

/// Find the table with signature `sig` through the RSDP.
fn find_table(rsdp: PhysAddr, sig: &[u8; 4]) -> Option<PhysAddr> {
    let signature: [u8; 8] = read(rsdp);
    if &signature != b"RSD PTR " {
        return None;
    }
    let revision: u8 = read(rsdp + 15u64);
    let (root, entry_size) = if revision >= 2 {
        (PhysAddr::new(read::<u64>(rsdp + 24u64)), 8)
    } else {
        (PhysAddr::new(read::<u32>(rsdp + 16u64) as u64), 4)
    };
    let len: u32 = read(root + 4u64);
    let entries = (len as u64).saturating_sub(36) / entry_size;
    for i in 0..entries {
        let at = root + 36 + i * entry_size;
        let table = if entry_size == 8 { read::<u64>(at) } else { read::<u32>(at) as u64 };
        let table = PhysAddr::new(table);
        if &read::<[u8; 4]>(table) == sig {
            return Some(table);
        }
    }
    None
}

/// Local APIC ids of the usable CPUs, in MADT order (the bootstrap CPU among them).
pub fn cpu_apic_ids(rsdp: Option<PhysAddr>) -> Vec<u32> {
    let mut ids = Vec::new();
    let Some(madt) = rsdp.and_then(|r| find_table(r, b"APIC")) else {
        return ids;
    };
    let len: u32 = read(madt + 4u64);
    let mut at = 44u64;
    while at + 2 <= len as u64 {
        let kind: u8 = read(madt + at);
        let size: u8 = read(madt + at + 1);
        if size < 2 {
            break;
        }
        if kind == 0 && size >= 8 {
            let apic_id: u8 = read(madt + at + 3);
            let flags: u32 = read(madt + at + 4);
            // Enabled, or online-capable (can be started).
            if flags & 0b11 != 0 {
                ids.push(apic_id as u32);
            }
        }
        at += size as u64;
    }
    ids
}
