//! Clock syscalls of foreign (Linux) threads, in the kernel: what a vDSO does on Linux.
//!
//! `clock_gettime`, `gettimeofday`, `time` and `clock_getres` are among the most
//! frequent syscalls of a Python program (every timeout, every log record, every
//! `time.monotonic()`), and each was a round trip to linuxd. They are answered here from
//! the TSC and the RTC, written straight into the caller's memory when the page is
//! writable; otherwise (a copy-on-write page not yet broken) the call goes to linuxd as
//! before. The answers follow linuxd's: every clock but the real-time ones is uptime,
//! and the real-time epoch is fixed at first use.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use prism_abi::Rights;

use crate::arch::x86_64::trap::TrapFrame;
use crate::arch::x86_64::tsc::uptime_us;
use crate::ipc::Outcome;
use crate::mm::addrspace::USER_END;
use crate::obj::Thread;

const SYS_GETTIMEOFDAY: u64 = 96;
const SYS_TIME: u64 = 201;
const SYS_CLOCK_GETTIME: u64 = 228;
const SYS_CLOCK_GETRES: u64 = 229;
const CLOCK_REALTIME: u64 = 0;
const CLOCK_REALTIME_COARSE: u64 = 5;
/// linuxd's wall clock when the node has no RTC (`linux::EPOCH_BASE_S` there).
const EPOCH_BASE_S: u64 = 1_793_404_800;

static EPOCH: AtomicU64 = AtomicU64::new(0);

/// Microseconds of uptime at the Unix epoch, fixed at first use as linuxd fixes its own.
pub fn epoch_us() -> u64 {
    let e = EPOCH.load(Ordering::Relaxed);
    if e != 0 {
        return e;
    }
    let wall = crate::arch::x86_64::rtc::wall_ms();
    let e = if wall == 0 { EPOCH_BASE_S * 1_000_000 } else { (wall * 1000).saturating_sub(uptime_us()) };
    let _ = EPOCH.compare_exchange(0, e, Ordering::Relaxed, Ordering::Relaxed);
    EPOCH.load(Ordering::Relaxed)
}

/// Can `len` bytes at `addr` (8-byte aligned, inside one page) be written by the caller
/// right now?
fn writable(t: &Arc<Thread>, addr: u64, len: u64) -> bool {
    if addr == 0 || !addr.is_multiple_of(8) || addr.checked_add(len).is_none_or(|end| end > USER_END) || (addr % 4096) + len > 4096 {
        return false;
    }
    let Some(p) = t.process.as_ref() else { return false };
    p.space.lock().rights_at(addr).is_some_and(|r| r.contains(Rights::WRITE))
}

fn write_u64s(addr: u64, words: &[u64]) {
    for (i, w) in words.iter().enumerate() {
        // SAFETY: `writable` found the range inside a page the caller may write.
        unsafe { core::ptr::write_volatile((addr + i as u64 * 8) as *mut u64, *w) };
    }
}

/// A foreign thread's syscall: answered here when it is a clock read into writable
/// memory (Some), else the supervisor's (None).
pub fn on_syscall(t: &Arc<Thread>, frame: &mut TrapFrame) -> Option<Outcome> {
    match frame.rax {
        SYS_CLOCK_GETTIME => {
            let (clock, ts) = (frame.rdi, frame.rsi);
            if ts == 0 {
                return Some(Outcome::Done(0));
            }
            if !writable(t, ts, 16) {
                return None;
            }
            let us = uptime_us() + if matches!(clock, CLOCK_REALTIME | CLOCK_REALTIME_COARSE) { epoch_us() } else { 0 };
            write_u64s(ts, &[us / 1_000_000, (us % 1_000_000) * 1000]);
            Some(Outcome::Done(0))
        }
        SYS_CLOCK_GETRES => {
            let res = frame.rsi;
            if res == 0 {
                return Some(Outcome::Done(0));
            }
            if !writable(t, res, 16) {
                return None;
            }
            write_u64s(res, &[0, 1000]);
            Some(Outcome::Done(0))
        }
        SYS_GETTIMEOFDAY => {
            let (tv, tz) = (frame.rdi, frame.rsi);
            if (tv != 0 && !writable(t, tv, 16)) || (tz != 0 && !writable(t, tz, 8)) {
                return None;
            }
            if tv != 0 {
                let us = epoch_us() + uptime_us();
                write_u64s(tv, &[us / 1_000_000, us % 1_000_000]);
            }
            if tz != 0 {
                write_u64s(tz, &[0]);
            }
            Some(Outcome::Done(0))
        }
        SYS_TIME => {
            let tloc = frame.rdi;
            if tloc != 0 && !writable(t, tloc, 8) {
                return None;
            }
            let s = (epoch_us() + uptime_us()) / 1_000_000;
            if tloc != 0 {
                write_u64s(tloc, &[s]);
            }
            Some(Outcome::Done(s))
        }
        _ => None,
    }
}
