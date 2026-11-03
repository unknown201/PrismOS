//! Wall-clock-ish time from the time-stamp counter. Tick counting loses ticks when the
//! guest is descheduled (periodic APIC interrupts coalesce), so uptime and timers are
//! derived from the TSC, calibrated once against the PIT at boot. Every CPU in the target
//! tiers has an invariant TSC; QEMU's TCG TSC follows host time.
//!
//! The CPUs' counters need not agree (a hypervisor may start each vCPU's at its own value),
//! so each AP measures its offset from the bootstrap CPU's when it starts (`sync_ap`) and
//! uptime adds it: time read on any CPU is the bootstrap CPU's time.

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use crate::cpu::MAX_CPUS;

static TSC_PER_US: AtomicU64 = AtomicU64::new(0);
static TSC_BASE: AtomicU64 = AtomicU64::new(0);
/// Bootstrap CPU's TSC minus this CPU's.
static OFFSET: [AtomicI64; MAX_CPUS] = [const { AtomicI64::new(0) }; MAX_CPUS];
/// The handshake `sync_ap` uses: the AP says it is waiting, the bootstrap CPU answers with
/// its counter.
static AP_WAITING: AtomicBool = AtomicBool::new(false);
static BSP_TSC: AtomicU64 = AtomicU64::new(0);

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

/// This CPU's TSC, on the bootstrap CPU's scale.
fn now() -> u64 {
    let off = if crate::arch::x86_64::percpu::ready() { OFFSET[crate::cpu::current() as usize].load(Ordering::Relaxed) } else { 0 };
    rdtsc().wrapping_add_signed(off)
}

pub fn uptime_us() -> u64 {
    let per = TSC_PER_US.load(Ordering::Relaxed);
    if per == 0 {
        return 0;
    }
    now().saturating_sub(TSC_BASE.load(Ordering::Relaxed)) / per
}

/// On a starting AP: measure its offset from the bootstrap CPU, which is waiting in
/// `sync_bsp`. The round trip bounds the error; the best of a few rounds is kept.
pub fn sync_ap(cpu: u32) -> i64 {
    let mut best: Option<(u64, i64)> = None;
    for _ in 0..8 {
        BSP_TSC.store(0, Ordering::Release);
        let t0 = rdtsc();
        AP_WAITING.store(true, Ordering::Release);
        let bsp = loop {
            let v = BSP_TSC.load(Ordering::Acquire);
            if v != 0 {
                break v;
            }
            core::hint::spin_loop();
        };
        let t1 = rdtsc();
        // The bootstrap CPU read its counter somewhere between t0 and t1 (ours).
        let mid = t0 + (t1 - t0) / 2;
        let off = bsp as i64 - mid as i64;
        if best.is_none_or(|(rt, _)| t1 - t0 < rt) {
            best = Some((t1 - t0, off));
        }
    }
    let off = best.map(|b| b.1).unwrap_or(0);
    OFFSET[cpu as usize].store(off, Ordering::Relaxed);
    off
}

/// On the bootstrap CPU while an AP starts: answer `sync_ap`'s rounds, until `done()`.
pub fn sync_bsp(done: impl Fn() -> bool) {
    while !done() {
        if AP_WAITING.swap(false, Ordering::AcqRel) {
            BSP_TSC.store(rdtsc().max(1), Ordering::Release);
        }
        core::hint::spin_loop();
    }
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
