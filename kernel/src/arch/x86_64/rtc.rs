//! The CMOS real-time clock, read once at boot: wall-clock time is that reading plus the
//! uptime since. QEMU (and so Proxmox) presents the host's clock here, in UTC. Stores use
//! it to tell which of two versions written on different nodes is the newer one.

use core::sync::atomic::{AtomicU64, Ordering};

use x86_64::instructions::port::Port;

/// Unix milliseconds at the reading, and the uptime (ms) when it was taken. 0: no clock.
static BOOT_WALL_MS: AtomicU64 = AtomicU64::new(0);
static READ_AT_MS: AtomicU64 = AtomicU64::new(0);

fn cmos(reg: u8) -> u8 {
    // SAFETY: the CMOS index/data ports; reading a register has no side effect but the
    // NMI-disable bit, which stays clear.
    unsafe {
        Port::<u8>::new(0x70).write(reg);
        Port::<u8>::new(0x71).read()
    }
}

fn updating() -> bool {
    cmos(0x0A) & 0x80 != 0
}

/// One consistent reading: (second, minute, hour, day, month, year in the century,
/// century register).
fn reading() -> [u8; 7] {
    let read = || [cmos(0x00), cmos(0x02), cmos(0x04), cmos(0x07), cmos(0x08), cmos(0x09), cmos(0x32)];
    for _ in 0..1_000_000 {
        if !updating() {
            break;
        }
        core::hint::spin_loop();
    }
    let mut a = read();
    // Read until two readings agree (an update may land between registers).
    loop {
        let b = read();
        if a == b {
            return a;
        }
        a = b;
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    // Howard Hinnant's algorithm: days since 1970-01-01.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn init() {
    let r = reading();
    let status_b = cmos(0x0B);
    let bcd = status_b & 0x04 == 0;
    let dec = |v: u8| if bcd { (v & 0x0F) + (v >> 4) * 10 } else { v };
    let (sec, min, mut hour, day, month, year) = (dec(r[0]), dec(r[1]), r[2], dec(r[3]), dec(r[4]), dec(r[5]));
    // 12-hour mode keeps PM in bit 7 of the hour.
    let pm = hour & 0x80 != 0;
    hour = dec(hour & 0x7F);
    if status_b & 0x02 == 0 && pm {
        hour = (hour % 12) + 12;
    }
    let century = match dec(r[6]) {
        c @ 19..=21 => c as i64,
        _ => 20,
    };
    let full_year = century * 100 + year as i64;
    if !(2000..2200).contains(&full_year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return;
    }
    let days = days_from_civil(full_year, month as i64, day as i64);
    let secs = days * 86_400 + hour as i64 * 3600 + min as i64 * 60 + sec as i64;
    READ_AT_MS.store(super::apic::uptime_ms(), Ordering::Relaxed);
    BOOT_WALL_MS.store(secs as u64 * 1000, Ordering::Relaxed);
}

/// Unix milliseconds now, or 0 when the machine has no usable clock.
pub fn wall_ms() -> u64 {
    let at = BOOT_WALL_MS.load(Ordering::Relaxed);
    if at == 0 {
        return 0;
    }
    at + super::apic::uptime_ms().saturating_sub(READ_AT_MS.load(Ordering::Relaxed))
}
