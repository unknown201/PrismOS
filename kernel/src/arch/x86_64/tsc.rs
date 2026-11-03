//! Wall-clock-ish time from the time-stamp counter. Tick counting loses ticks when the
//! guest is descheduled (periodic APIC interrupts coalesce), so uptime and timers are
//! derived from the TSC, calibrated once against the PIT at boot. Every CPU in the target
//! tiers has an invariant TSC; QEMU's TCG TSC follows host time.

use core::sync::atomic::{AtomicU64, Ordering};

static TSC_PER_US: AtomicU64 = AtomicU64::new(0);
static TSC_BASE: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn rdtsc() -> u64 {
    // SAFETY: rdtsc has no side effects; CR4.TSD is clear.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Record the calibration: `tsc_delta` cycles elapsed during `window_us` microseconds.
pub fn calibrate(tsc_delta: u64, window_us: u64) {
    let per_us = (tsc_delta / window_us).max(1);
    TSC_PER_US.store(per_us, Ordering::Relaxed);
    TSC_BASE.store(rdtsc(), Ordering::Relaxed);
}

pub fn per_us() -> u64 {
    TSC_PER_US.load(Ordering::Relaxed)
}

pub fn uptime_us() -> u64 {
    let per = TSC_PER_US.load(Ordering::Relaxed);
    if per == 0 {
        return 0;
    }
    rdtsc().wrapping_sub(TSC_BASE.load(Ordering::Relaxed)) / per
}

pub fn uptime_ms() -> u64 {
    uptime_us() / 1000
}

/// Busy-wait `us` microseconds.
pub fn spin_us(us: u64) {
    let until = uptime_us() + us;
    while uptime_us() < until {
        core::hint::spin_loop();
    }
}
