//! futex(2) for foreign (Linux) threads, in the kernel.
//!
//! Wait and wake are the hottest syscalls of a multi-threaded Linux program: every
//! mutex hand-off, every condition variable, CPython's interpreter lock. Through the
//! supervisor each one was an IPC round trip to linuxd and a `ForeignResume` back, and
//! the woken thread reached its CPU hundreds of microseconds later, by which time the
//! thread that woke it had taken the lock again. Here a wait parks the thread and a
//! wake makes it ready on its own CPU, with no supervisor in the path.
//!
//! What stays with the supervisor: operations other than wait and wake (requeue, wake-op),
//! and a wait by a thread with a signal pending for it (the supervisor delivers the
//! signal; it answers EAGAIN and the thread comes back here). A wait never parks in the
//! supervisor any more, so there is one list of waiters, this one.
//!
//! The waiters are kept in buckets by their word's key, each behind its own lock: a wait
//! or a wake looks at the few waiters that share its bucket. They were one vector behind
//! one lock: every wake scanned (and shifted) all the node's waiters, about 600 with
//! Frigate running, and CPU 0's tick scanned them all every millisecond for deadlines
//! while every other CPU's futex call waited for that lock (22.7 us per futex call in
//! soak 81's profile). The tick now takes no lock at all until the earliest deadline is
//! due (`NEXT_DUE`).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use spin::Mutex;

use crate::arch::x86_64::trap::TrapFrame;
use crate::arch::x86_64::tsc::uptime_us;
use crate::ipc::Outcome;
use crate::cpu::Lock;
use crate::mm::addrspace::{AddressSpace, USER_END};
use crate::mm::paging::phys_to_virt;
use x86_64::PhysAddr;
use crate::obj::{Thread, ThreadState};
use crate::sched;

const LINUX_FUTEX: u64 = 202;
const FUTEX_WAIT: u32 = 0;
const FUTEX_WAKE: u32 = 1;
const FUTEX_WAIT_BITSET: u32 = 9;
const FUTEX_WAKE_BITSET: u32 = 10;
const CMD_MASK: u32 = 0x7f;
const PRIVATE: u32 = 0x80;
const CLOCK_REALTIME: u32 = 0x100;
const EINTR: i64 = -4;
const EAGAIN: i64 = -11;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ETIMEDOUT: i64 = -110;

struct Waiter {
    /// A native thread's `FutexWait`: a timeout ends it with the native `TimedOut`.
    native: bool,
    key: (u64, u64),
    bitset: u32,
    thread: Arc<Thread>,
    deadline: Option<u64>,
    /// The user address and the value it was expected to hold, and when the wait began
    /// (for `report`).
    addr: u64,
    val: u32,
    since: u64,
}

const BUCKETS: usize = 256;
static WAITERS: [Mutex<Vec<Waiter>>; BUCKETS] = [const { Mutex::new(Vec::new()) }; BUCKETS];
/// Waiters in all buckets.
static PARKED: AtomicUsize = AtomicUsize::new(0);
/// The earliest deadline any waiter has, or earlier (never later): the tick looks at the
/// buckets only once this has come. `u64::MAX`: no waiter has a deadline.
static NEXT_DUE: AtomicU64 = AtomicU64::new(u64::MAX);
/// When the tick next looks at every bucket anyway, for entries of threads that died.
static NEXT_SWEEP: AtomicU64 = AtomicU64::new(0);
const SWEEP_US: u64 = 1_000_000;
/// Waits parked here, wake-ups delivered, timeouts (diagnostics).
pub static STATS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Threads parked in a futex wait right now.
pub fn waiting() -> usize {
    PARKED.load(Ordering::Relaxed)
}

/// The bucket of a word's key (words of one process differ in their low address bits;
/// the multiplier spreads those and the process over the buckets).
fn bucket(key: (u64, u64)) -> &'static Mutex<Vec<Waiter>> {
    let h = (key.0 ^ key.1 >> 2).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    &WAITERS[(h >> 56) as usize % BUCKETS]
}

/// A word's identity: a private futex is (process, address); a shared one is the
/// physical address, which processes mapping the same memory agree on.
fn key_for(t: &Arc<Thread>, addr: u64, private: bool) -> Option<(u64, u64)> {
    let p = t.process.as_ref()?;
    if private {
        return Some((Arc::as_ptr(p) as u64, addr));
    }
    let phys = p.space.lock().translate(addr)?;
    Some((0, phys))
}

/// Microseconds of uptime at the Unix epoch (one epoch for every clock answer).
fn epoch_us() -> u64 {
    crate::vclock::epoch_us()
}

/// Why the kernel could not read a user value (`read_user_u32`, `read_user_timespec`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserRead {
    /// A page the value lies on has no page-table entry (yet): memory the supervisor
    /// populates on first touch, or memory unmapped. The call goes to the supervisor,
    /// which populates it or answers EFAULT, and the program comes back.
    NotPresent,
    /// Misaligned, or not a user address at all: the caller's EFAULT or EINVAL.
    Fault,
}

/// The kernel's address of the aligned user item of `size` bytes at `vaddr`, looked up in
/// `space`'s tables (whose lock the caller holds). The item never crosses a page.
fn item(space: &mut AddressSpace, vaddr: u64, size: u64) -> Result<*const u8, UserRead> {
    if !vaddr.is_multiple_of(size) || vaddr.checked_add(size).is_none_or(|end| end > USER_END) {
        return Err(UserRead::Fault);
    }
    let phys = space.translate(vaddr).ok_or(UserRead::NotPresent)?;
    Ok(phys_to_virt(PhysAddr::new(phys)).as_ptr::<u8>())
}

// Every kernel read of user memory here goes through the two helpers below: each page the
// value touches is translated through the process's own tables while its space lock is
// held, and the frame is read through the physical window. A user pointer is never
// dereferenced: a page another thread unmaps meanwhile, or one never populated, would
// fault the kernel (a kernel-mode page fault halts the node). Holding the lock keeps an
// unmap from freeing the frame between the lookup and the read.

/// The futex word at `vaddr` (4-byte aligned) of `space`.
pub fn read_user_u32(space: &Lock<AddressSpace>, vaddr: u64) -> Result<u32, UserRead> {
    let mut s = space.lock();
    let p = item(&mut s, vaddr, 4)?;
    // SAFETY: an aligned word of a frame the tables map, kept mapped by the held lock.
    Ok(unsafe { core::ptr::read_volatile(p as *const u32) })
}

/// The `struct timespec` (tv_sec, tv_nsec; 8-byte aligned, 16 bytes) at `vaddr` of
/// `space`. Each half is translated on its own: with the alignment both lie in one page,
/// but nothing here depends on that.
pub fn read_user_timespec(space: &Lock<AddressSpace>, vaddr: u64) -> Result<(u64, u64), UserRead> {
    let end = vaddr.checked_add(16).ok_or(UserRead::Fault)?;
    let mut s = space.lock();
    let (sec, nsec) = (item(&mut s, vaddr, 8)?, item(&mut s, end - 8, 8)?);
    // SAFETY: as in `read_user_u32`.
    Ok(unsafe { (core::ptr::read_volatile(sec as *const u64), core::ptr::read_volatile(nsec as *const u64)) })
}

/// A timespec as microseconds; None for a tv_nsec out of range or a time too large.
fn timespec_us((s, ns): (u64, u64)) -> Option<u64> {
    if ns >= 1_000_000_000 {
        return None;
    }
    s.checked_mul(1_000_000).map(|us| us + ns / 1000)
}

/// A foreign thread's syscall: handled here when it is a futex wait or wake this
/// module takes (Some), else the supervisor's (None).
pub fn on_syscall(t: &Arc<Thread>, frame: &mut TrapFrame) -> Option<Outcome> {
    if frame.rax != LINUX_FUTEX {
        return None;
    }
    let (addr, op_full, val, timeout, val3) = (frame.rdi, frame.rsi as u32, frame.rdx as u32, frame.r10, frame.r9 as u32);
    let (op, private) = (op_full & CMD_MASK, op_full & PRIVATE != 0);
    let done = |v: i64| Some(Outcome::Done(v as u64));
    match op {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            if t.interrupt_pending.load(Ordering::Relaxed) {
                return None;
            }
            let bitset = if op == FUTEX_WAIT_BITSET { val3 } else { u32::MAX };
            if bitset == 0 {
                return done(EINVAL);
            }
            let process = t.process.as_ref()?;
            // Unmapped (or not yet populated) word: the supervisor's. A misaligned one
            // is EINVAL below, after the timeout, as before.
            if read_user_u32(&process.space, addr) == Err(UserRead::NotPresent) {
                return None;
            }
            let now = uptime_us();
            let deadline = if timeout == 0 {
                None
            } else {
                let us = match read_user_timespec(&process.space, timeout) {
                    Ok(ts) => timespec_us(ts),
                    Err(UserRead::NotPresent) => return None,
                    Err(UserRead::Fault) => None,
                };
                let Some(us) = us else { return done(EFAULT) };
                Some(if op == FUTEX_WAIT {
                    now.saturating_add(us)
                } else if op_full & CLOCK_REALTIME != 0 {
                    us.saturating_sub(epoch_us())
                } else {
                    us
                })
            };
            if deadline.is_some_and(|d| d <= now) {
                return done(ETIMEDOUT);
            }
            if !addr.is_multiple_of(4) || addr.checked_add(4).is_none_or(|end| end > USER_END) {
                return done(EINVAL);
            }
            let Some(key) = key_for(t, addr, private) else { return done(EFAULT) };
            // Order matters across CPUs. The state is blocked before the waiter can be
            // seen, so a wake that finds it makes it ready for good; the word is read and
            // the waiter published under the one lock a waker takes, so a change to the
            // word followed by a wake is either seen here (EAGAIN) or wakes us.
            sched::block_current(ThreadState::BlockedFutex);
            {
                let mut w = bucket(key).lock();
                if t.interrupt_pending.load(Ordering::Relaxed) {
                    // A signal is due: the supervisor delivers it around this call
                    // (answering EAGAIN) and the program comes back.
                    drop(w);
                    t.set_state(ThreadState::Running);
                    return None;
                }
                // The space lock inside the bucket lock: nothing takes them the other
                // way round (`wake_in` lets go of the space before it wakes).
                let cur = match read_user_u32(&process.space, addr) {
                    Ok(cur) => cur,
                    Err(e) => {
                        // Unmapped since the check above (another thread's munmap): the
                        // supervisor answers it, as for a word never mapped.
                        drop(w);
                        t.set_state(ThreadState::Running);
                        return if e == UserRead::NotPresent { None } else { done(EFAULT) };
                    }
                };
                if cur != val {
                    drop(w);
                    t.set_state(ThreadState::Running);
                    return done(EAGAIN);
                }
                w.push(Waiter { native: false, key, bitset, thread: t.clone(), deadline, addr, val, since: now });
                PARKED.fetch_add(1, Ordering::Relaxed);
            }
            // After the waiter is in its bucket: the tick either sees this, or finds the
            // waiter when it looks (it clears `NEXT_DUE` before it looks).
            if let Some(d) = deadline {
                NEXT_DUE.fetch_min(d, Ordering::AcqRel);
            }
            STATS[0].fetch_add(1, Ordering::Relaxed);
            Some(Outcome::Blocked)
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let bitset = if op == FUTEX_WAKE_BITSET { val3 } else { u32::MAX };
            if bitset == 0 {
                return done(EINVAL);
            }
            if !addr.is_multiple_of(4) || addr.checked_add(4).is_none_or(|end| end > USER_END) {
                return done(EINVAL);
            }
            let Some(key) = key_for(t, addr, private) else { return done(EFAULT) };
            done(wake(key, val, bitset) as i64)
        }
        _ => None,
    }
}

/// Write `value` to the aligned word at `vaddr` of `space` (made present and writable by
/// the caller: `addrspace::touch`). False when it is not mapped after all.
pub fn write_user_u32(space: &Lock<AddressSpace>, vaddr: u64, value: u32) -> bool {
    let mut s = space.lock();
    match item(&mut s, vaddr, 4) {
        Ok(p) => {
            // SAFETY: an aligned word of a frame the tables map, kept mapped by the held lock.
            unsafe { core::ptr::write_volatile(p as *mut u32, value) };
            true
        }
        Err(_) => false,
    }
}

/// A native thread's `FutexWait(addr, expected, timeout_us, shared)`: the same waiters,
/// buckets and wake as a Linux thread's, keyed by (process, address). With `shared` the
/// key is the word's physical address instead: a wake from any process that maps the
/// same page ends the wait (`FutexWake` wakes a word's waiters under both keys), and
/// from no other, since only a process that maps the page can name it.
pub fn wait_native(t: &Arc<Thread>, addr: u64, val: u32, timeout_us: u64, shared: bool) -> Result<Outcome, prism_abi::Error> {
    use prism_abi::Error;
    let process = t.process.as_ref().ok_or(Error::InvalidCap)?;
    if !addr.is_multiple_of(4) || addr.checked_add(4).is_none_or(|end| end > USER_END) {
        return Err(Error::Fault);
    }
    // An untouched anonymous page is filled first (it reads zero, like any other).
    crate::mm::addrspace::touch(process, addr, 4, false).map_err(|_| Error::Fault)?;
    let now = uptime_us();
    let deadline = (timeout_us != 0).then(|| now.saturating_add(timeout_us));
    let key = if shared { (0, process.space.lock().translate(addr).ok_or(Error::Fault)?) } else { (Arc::as_ptr(process) as u64, addr) };
    // As in `on_syscall`: blocked before the waiter can be seen; the word read and the
    // waiter published under the one lock a waker takes.
    sched::block_current(ThreadState::BlockedFutex);
    {
        let mut w = bucket(key).lock();
        let cur = match read_user_u32(&process.space, addr) {
            Ok(cur) => cur,
            Err(_) => {
                drop(w);
                t.set_state(ThreadState::Running);
                return Err(Error::Fault);
            }
        };
        if cur != val {
            drop(w);
            t.set_state(ThreadState::Running);
            return Err(Error::WouldBlock);
        }
        // An interrupt asked for before the wait began (`ThreadInterrupt`): under the
        // lock its sender takes to end a wait, so one or the other sees it.
        if t.interrupt_pending.swap(false, Ordering::AcqRel) {
            drop(w);
            t.set_state(ThreadState::Running);
            return Err(Error::Interrupted);
        }
        w.push(Waiter { native: true, key, bitset: u32::MAX, thread: t.clone(), deadline, addr, val, since: now });
        PARKED.fetch_add(1, Ordering::Relaxed);
    }
    if let Some(d) = deadline {
        NEXT_DUE.fetch_min(d, Ordering::AcqRel);
    }
    STATS[0].fetch_add(1, Ordering::Relaxed);
    Ok(Outcome::Blocked)
}

/// Wake up to `max` threads parked on `key` whose bitset matches; returns how many.
pub fn wake(key: (u64, u64), max: u32, bitset: u32) -> u64 {
    if max == 0 {
        return 0;
    }
    let woken: Vec<Arc<Thread>> = {
        let mut w = bucket(key).lock();
        let mut out = Vec::new();
        let mut i = 0;
        while i < w.len() && (out.len() as u32) < max {
            if w[i].key == key && w[i].bitset & bitset != 0 {
                // In arrival order, as before: the longest waiter of a word is woken first.
                let x = w.remove(i);
                PARKED.fetch_sub(1, Ordering::Relaxed);
                if x.thread.state() == ThreadState::BlockedFutex {
                    out.push(x.thread);
                }
            } else {
                i += 1;
            }
        }
        out
    };
    STATS[1].fetch_add(woken.len() as u64, Ordering::Relaxed);
    for th in &woken {
        sched::complete(th, 0, 0);
    }
    woken.len() as u64
}

/// Print the waits older than `min_age_us` (at most 24): who waits, where, for what, and
/// what the word holds now. A word no longer holding the value its waiter expected,
/// with nobody woken, is a lost wake-up. From a syscall (never an interrupt): it takes
/// address-space locks. Returns how many waits are that old.
pub fn report(min_age_us: u64) -> u64 {
    let now = uptime_us();
    let mut old: Vec<((u64, u64), u64, u32, u64, Arc<Thread>, u32)> = Vec::new();
    for b in &WAITERS {
        let w = b.lock();
        old.extend(w.iter().filter(|x| now.saturating_sub(x.since) >= min_age_us)
            .map(|x| (x.key, x.addr, x.val, x.since, x.thread.clone(), x.bitset)));
    }
    for (key, addr, val, since, thread, bitset) in old.iter().take(24) {
        let word = if key.0 == 0 {
            Some(key.1)
        } else {
            thread.process.as_ref().and_then(|p| p.space.lock().translate(*addr))
        };
        // SAFETY: a physical address the waiter's tables map, read through the window.
        let cur = word.map(|phys| unsafe { core::ptr::read_volatile(crate::mm::paging::phys_to_virt(x86_64::PhysAddr::new(phys)).as_ptr::<u32>()) });
        let pname = thread.process.as_ref().map(|p| p.name.lock().clone()).unwrap_or_default();
        let pid = thread.process.as_ref().map(|p| p.pid).unwrap_or(0);
        crate::kprintln!(
            "futex: {} (kernel pid {}) thread {} waits {} s on {:#x} ({}{}) expecting {:#x}, word now {}{}",
            pname, pid, thread.index, now.saturating_sub(*since) / 1_000_000, addr,
            if key.0 == 0 { "shared" } else { "private" },
            if *bitset != u32::MAX { alloc::format!(", bitset {bitset:#x}") } else { alloc::string::String::new() },
            val,
            cur.map(|c| alloc::format!("{c:#x}")).unwrap_or_else(|| alloc::string::String::from("unmapped")),
            if cur.is_some_and(|c| c != *val) { " (CHANGED: a wake-up was lost)" } else { "" });
    }
    old.len() as u64
}

/// The supervisor woke the waiters of a word in `process` (a thread's clear_child_tid at
/// exit): both the private and the shared identity of the word.
pub fn wake_in(process: &Arc<crate::obj::Process>, addr: u64, max: u32) -> u64 {
    let mut n = wake((Arc::as_ptr(process) as u64, addr), max, u32::MAX);
    if n < max as u64 {
        // The space lock is let go before the bucket lock is taken (a wait takes the
        // space lock inside the bucket lock, reading the word).
        let phys = process.space.lock().translate_fill(addr);
        if let Some(phys) = phys {
            n += wake((0, phys), max - n as u32, u32::MAX);
        }
    }
    n
}

/// A signal is to be delivered to `t`: its wait ends with EINTR (the program retries
/// after the handler). True when it was waiting here.
pub fn interrupt(t: &Arc<Thread>) -> bool {
    // Its bucket is not known from the thread: every bucket is looked at (a signal is
    // rare beside waits and wakes, and a bucket holds a few entries).
    let (mut found, mut native) = (false, false);
    for b in &WAITERS {
        let mut w = b.lock();
        let before = w.len();
        w.retain(|x| {
            let it = Arc::ptr_eq(&x.thread, t);
            native |= it && x.native;
            !it
        });
        if w.len() != before {
            PARKED.fetch_sub(before - w.len(), Ordering::Relaxed);
            found = true;
            break;
        }
    }
    if found && t.state() == ThreadState::BlockedFutex {
        // A native thread's wait (`ThreadInterrupt`) ends with the kernel's own error;
        // the interrupt is taken by that.
        if native {
            t.interrupt_pending.store(false, Ordering::Release);
        }
        sched::complete(t, if native { prism_abi::Error::Interrupted as i64 as u64 } else { EINTR as u64 }, 0);
    }
    found
}

/// From the timer tick (one CPU): waits past their deadline end with ETIMEDOUT; entries
/// of dead threads go. Nothing is locked or looked at until the earliest deadline is due
/// (or, once a second, for the dead).
pub fn on_tick() {
    let now = uptime_us();
    let sweep = now >= NEXT_SWEEP.load(Ordering::Relaxed);
    if now < NEXT_DUE.load(Ordering::Acquire) && !sweep {
        return;
    }
    if sweep {
        NEXT_SWEEP.store(now + SWEEP_US, Ordering::Relaxed);
    }
    // Cleared before the buckets are looked at: a wait that adds itself from here on
    // lowers it again itself; one that was added before is found below.
    NEXT_DUE.store(u64::MAX, Ordering::Release);
    let mut next = u64::MAX;
    let mut expired: Vec<(Arc<Thread>, bool)> = Vec::new();
    for b in &WAITERS {
        // Interrupt context: never spin on a lock (the interrupted code on this CPU may
        // hold it); the next tick looks again.
        let Some(mut w) = b.try_lock() else {
            next = now;
            continue;
        };
        if w.is_empty() {
            continue;
        }
        let before = w.len();
        w.retain(|x| {
            if x.thread.state() != ThreadState::BlockedFutex {
                return false;
            }
            match x.deadline {
                Some(d) if d <= now => {
                    expired.push((x.thread.clone(), x.native));
                    false
                }
                Some(d) => {
                    next = next.min(d);
                    true
                }
                None => true,
            }
        });
        PARKED.fetch_sub(before - w.len(), Ordering::Relaxed);
    }
    NEXT_DUE.fetch_min(next, Ordering::AcqRel);
    STATS[2].fetch_add(expired.len() as u64, Ordering::Relaxed);
    for (th, native) in &expired {
        sched::complete(th, if *native { prism_abi::Error::TimedOut as i64 as u64 } else { ETIMEDOUT as u64 }, 0);
    }
}
