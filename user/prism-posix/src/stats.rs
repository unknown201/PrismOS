//! Call counts for measurements, compiled in only with the feature `stats` (no normal
//! build has it): how many of each C-library call a program made, how many requests it
//! sent netd and how long they took (the store's client keeps its own counts), and how long it slept. `setpriority`
//! (call 141, which is ENOSYS here either way) prints the counts since the last print to
//! the debug log; Node reaches it with `os.setPriority`. See "Why sixteen connections were
//! slower" in docs/proposals/2026-11-29-native-node.md.

#[cfg(feature = "stats")]
mod on {
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    #[allow(clippy::declare_interior_mutable_const)]
    const ZERO: AtomicU64 = AtomicU64::new(0);
    static CALLS: [AtomicU64; 512] = [ZERO; 512];
    /// Requests to netd by label: count and microseconds (the store's client counts its own).
    static SENT: [AtomicU64; 128] = [ZERO; 128];
    static SENT_US: [AtomicU64; 128] = [ZERO; 128];
    static SLEEPS: AtomicU64 = ZERO;
    static SLEEP_US: AtomicU64 = ZERO;
    static SINCE: AtomicU64 = ZERO;

    pub fn call(n: i64) {
        if let Some(c) = CALLS.get(n as usize) {
            c.fetch_add(1, Relaxed);
        }
    }

    pub fn sent(label: u64, us: u64) {
        let k = (label as usize).min(127);
        SENT[k].fetch_add(1, Relaxed);
        SENT_US[k].fetch_add(us, Relaxed);
    }

    pub fn slept(us: u64) {
        SLEEPS.fetch_add(1, Relaxed);
        SLEEP_US.fetch_add(us, Relaxed);
    }

    pub fn now() -> u64 {
        prism_rt::sys::uptime_us()
    }

    pub fn dump() {
        use alloc::string::String;
        use core::fmt::Write;
        let now = now();
        let ms = (now - SINCE.swap(now, Relaxed)) / 1000;
        let mut calls = String::new();
        for (n, c) in CALLS.iter().enumerate() {
            let v = c.swap(0, Relaxed);
            if v != 0 {
                let _ = write!(calls, " {n}:{v}");
            }
        }
        prism_rt::dprintln!("posix-stats: {ms} ms; calls (number:count){calls}");
        let mut line = String::new();
        for k in 0..128 {
            let (v, us) = (SENT[k].swap(0, Relaxed), SENT_US[k].swap(0, Relaxed));
            if v != 0 {
                let _ = write!(line, " {k}:{v}/{}us", us / v);
            }
        }
        prism_rt::dprintln!("posix-stats: netd requests (label:count/average){line}");
        prism_rt::dprintln!("posix-stats: store requests: {}", prism_store::take_latency_report());
        let (n, us) = (SLEEPS.swap(0, Relaxed), SLEEP_US.swap(0, Relaxed));
        prism_rt::dprintln!("posix-stats: epoll sleeps {n}, {} ms asleep", us / 1000);
    }
}

#[cfg(feature = "stats")]
pub use on::*;

#[cfg(not(feature = "stats"))]
mod off {
    #[inline(always)]
    pub fn call(_n: i64) {}
    #[inline(always)]
    pub fn sent(_label: u64, _us: u64) {}
    #[inline(always)]
    pub fn slept(_us: u64) {}
    #[inline(always)]
    pub fn now() -> u64 {
        0
    }
    #[inline(always)]
    pub fn dump() {}
}

#[cfg(not(feature = "stats"))]
pub use off::*;
