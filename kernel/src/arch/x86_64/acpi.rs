//! Just enough ACPI to find the CPUs (RSDP -> XSDT or RSDT -> MADT, whose Processor Local
//! APIC entries list every CPU's local APIC id) and to turn the machine off (the FADT's
//! power management ports and the DSDT's `_S5` values).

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

/// The RSDP the boot loader handed over (0: none), kept for `power_off`.
static RSDP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The sleep type values of state S5 (off) for the two control ports: the `_S5` package
/// of the DSDT. Its bytes are looked for rather than the table interpreted: the name,
/// a package, and its first two elements as small integers, which is how every firmware
/// writes it.
fn s5_types(dsdt: PhysAddr) -> Option<(u16, u16)> {
    let len = read::<u32>(dsdt + 4u64) as u64;
    let byte = |at: u64| read::<u8>(dsdt + at);
    let mut at = 36u64;
    while at + 12 < len {
        if read::<[u8; 4]>(dsdt + at) == *b"_S5_" && byte(at + 4) == 0x12 {
            // PackageOp, its length (one byte, or more as the top two bits say), the
            // element count, then the elements: a byte prefix (0x0A) and a value, or a
            // bare 0 or 1.
            let mut p = at + 5 + 1 + (byte(at + 5) >> 6) as u64 + 1;
            let mut values = [0u16; 2];
            for v in values.iter_mut() {
                if byte(p) == 0x0A {
                    p += 1;
                }
                *v = byte(p) as u16;
                p += 1;
            }
            return Some((values[0], values[1]));
        }
        at += 1;
    }
    None
}

/// Where the power button is read: the interrupt ACPI events arrive on, the event port
/// block and its length (status in its first half, enables in its second), packed as
/// interrupt | port << 16 | length << 32. 0: this machine has no such thing.
pub fn power_events() -> u64 {
    let rsdp = RSDP.load(core::sync::atomic::Ordering::Relaxed);
    let Some(fadt) = (rsdp != 0).then(|| find_table(PhysAddr::new(rsdp), b"FACP")).flatten() else { return 0 };
    let (sci, events, len): (u16, u32, u8) = (read(fadt + 46u64), read(fadt + 56u64), read(fadt + 88u64));
    // Flags bit 4: the power button is a control-method device, not this fixed one.
    let flags: u32 = read(fadt + 112u64);
    if events == 0 || events > 0xFFFF || len < 4 || sci > 23 || flags & 1 << 4 != 0 {
        return 0;
    }
    sci as u64 | (events as u64) << 16 | (len as u64) << 32
}

/// Turn the machine off: ACPI state S5. Returns only when that is not possible here (no
/// FADT, no `_S5`, or the firmware did not act on it).
pub fn power_off() {
    use x86_64::instructions::port::Port;
    let rsdp = RSDP.load(core::sync::atomic::Ordering::Relaxed);
    let Some(fadt) = (rsdp != 0).then(|| find_table(PhysAddr::new(rsdp), b"FACP")).flatten() else { return };
    let len: u32 = read(fadt + 4u64);
    let x_dsdt = if len >= 148 { read::<u64>(fadt + 140u64) } else { 0 };
    let dsdt = PhysAddr::new(if x_dsdt != 0 { x_dsdt } else { read::<u32>(fadt + 40u64) as u64 });
    let (smi_cmd, acpi_enable): (u32, u8) = (read(fadt + 48u64), read(fadt + 52u64));
    let (pm1a, pm1b): (u32, u32) = (read(fadt + 64u64), read(fadt + 68u64));
    let Some((a, b)) = s5_types(dsdt) else { return };
    if pm1a == 0 || pm1a > 0xFFFF {
        return;
    }
    // SAFETY: the ports are the firmware's power management control registers.
    unsafe {
        let mut control = Port::<u16>::new(pm1a as u16);
        // The firmware hands the registers over when asked (most have already).
        if control.read() & 1 == 0 && smi_cmd != 0 && acpi_enable != 0 {
            Port::<u8>::new(smi_cmd as u16).write(acpi_enable);
            for _ in 0..3_000_000 {
                if control.read() & 1 != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
        }
        // The sleep type, and the bit that enters it.
        let now = control.read();
        control.write(now & 0xE3FF | a << 10 | 1 << 13);
        if pm1b != 0 && pm1b <= 0xFFFF {
            let mut control = Port::<u16>::new(pm1b as u16);
            let now = control.read();
            control.write(now & 0xE3FF | b << 10 | 1 << 13);
        }
        for _ in 0..50_000_000 {
            core::hint::spin_loop();
        }
    }
}

/// Local APIC ids of the usable CPUs, in MADT order (the bootstrap CPU among them).
pub fn cpu_apic_ids(rsdp: Option<PhysAddr>) -> Vec<u32> {
    RSDP.store(rsdp.map_or(0, |r| r.as_u64()), core::sync::atomic::Ordering::Relaxed);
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
