//! System V shared memory and semaphores for the processes of one tree (a workload's
//! first process and what descends from it by `fork` and `posix_spawn`).
//!
//! A segment is an anonymous-memory object procd keeps for the tree (`link::SEG_MAKE`);
//! a key names it within the tree only, so no other workload can reach it, whatever key
//! it asks for. It goes when the tree's last process has ended (there is no segment that
//! outlives its workload). `shmctl` knows `IPC_RMID` and `IPC_STAT` (the size alone).
//!
//! A semaphore set is such a segment too, one page: a lock, a count of changes, and the
//! values. `semop` does all of its operations or none, under the lock, and sleeps on the
//! count of changes when it must wait (the kernel's futex keyed by the page's frame, so a
//! change in any process of the tree wakes it). `SEM_UNDO` is accepted and not done: a
//! process that dies holding a semaphore leaves it taken.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use prism_abi::{CapSlot, PAGE_SIZE, link, slots};
use prism_rt::{cap, ipc, mem, thread};
use spin::Mutex;

use crate::proc::ask;
use crate::{EAGAIN, EINVAL, ENOMEM, R, bytes, bytes_mut, with};

const IPC_CREAT: i64 = 0o1000;
const IPC_EXCL: i64 = 0o2000;
const IPC_NOWAIT: i64 = 0o4000;
const IPC_RMID: i64 = 0;
const IPC_STAT: i64 = 2;
const SHM_RDONLY: i64 = 0o10000;
const PROT_READ: u32 = 1;
const PROT_WRITE: u32 = 2;
const E2BIG: i64 = 7;
const EFBIG: i64 = 27;
const ERANGE: i64 = 34;
const EIDRM: i64 = 43;
/// The keys of shared memory and of semaphore sets are two spaces at procd.
const SHM: u64 = 1 << 32;
const SEM: u64 = 2 << 32;
const SEMS_MAX: u64 = 250;
const SEM_VALUE_MAX: i64 = 32767;

/// Find or make a segment: (its id, its pages).
fn make(space: u64, key: i64, pages: u64, flags: i64) -> Result<(u64, u64), i64> {
    let create = key == 0 || flags & IPC_CREAT != 0;
    let key = if key == 0 { 0 } else { space | key as u32 as u64 };
    let object = if create { Some(mem::anon_create(slots::MEMORY_POOL, pages.max(1)).map_err(|_| ENOMEM)?) } else { None };
    let mut m = ipc::Message::new(link::SEG_MAKE).word(key).word(pages).word(if create { link::SEG_CREATE } else { 0 } | if flags & IPC_EXCL != 0 { link::SEG_EXCLUSIVE } else { 0 });
    if let Some(o) = object {
        m = m.cap(o);
    }
    let r = ask(m);
    // (procd keeps a capability of its own to what it took.)
    if let Some(o) = object {
        let _ = cap::delete(o);
    }
    r.map(|r| (r.word(0), r.word(1)))
}

fn take(id: i64) -> Result<(CapSlot, u64), i64> {
    let r = ask(ipc::Message::new(link::SEG_TAKE).word(id as u64))?;
    r.caps().first().map(|c| (*c, r.word(0))).ok_or(EINVAL)
}

pub fn shmget(key: i64, size: i64, flags: i64) -> R {
    if size < 0 {
        return Err(EINVAL);
    }
    make(SHM, key, (size as u64).div_ceil(PAGE_SIZE), flags).map(|(id, _)| id as i64)
}

pub fn shmat(id: i64, addr: i64, flags: i64) -> R {
    if addr != 0 {
        return Err(EINVAL);
    }
    let (object, pages) = take(id)?;
    let prot = if flags & SHM_RDONLY != 0 { PROT_READ } else { PROT_READ | PROT_WRITE };
    with(|st| st.mm.attach(None, object, id as u64, pages, prot)).map(|at| at as i64).inspect_err(|_| drop(cap::delete(object)))
}

pub fn shmdt(addr: i64) -> R {
    with(|st| st.mm.detach(addr as u64))
}

pub fn shmctl(id: i64, cmd: i64, buf: i64) -> R {
    match cmd & 0xff {
        IPC_RMID => ask(ipc::Message::new(link::SEG_DROP).word(id as u64)).map(|_| 0),
        IPC_STAT => {
            let (object, pages) = take(id)?;
            let _ = cap::delete(object);
            // SAFETY: the C library's `struct shmid_ds` (112 bytes; its size at 48).
            let out = unsafe { bytes_mut(buf, 112)? };
            out.fill(0);
            out[48..56].copy_from_slice(&(pages * PAGE_SIZE).to_le_bytes());
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

// --- semaphores --------------------------------------------------------------------------------

/// The page of a semaphore set.
#[repr(C)]
struct Set {
    lock: AtomicU32,
    /// Bumped at every change: what a waiting `semop` sleeps on.
    changes: AtomicU32,
    /// How many semaphores (0: not set up yet).
    count: AtomicU32,
    removed: AtomicU32,
    values: [AtomicU32; SEMS_MAX as usize],
}

/// The sets this process has mapped: (id, address). (A forked child has them at the same
/// addresses: `mm.rs` maps shared memory again there.)
static SETS: Mutex<Vec<(i64, u64)>> = Mutex::new(Vec::new());

/// In a forked child (`fork.rs`).
pub(crate) fn after_fork() {
    // SAFETY: the one thread of a new process; a lock its copy shows held is nobody's.
    unsafe { SETS.force_unlock() };
}

fn set(id: i64) -> Result<&'static Set, i64> {
    let mut sets = SETS.lock();
    if let Some((_, at)) = sets.iter().find(|(i, _)| *i == id) {
        // SAFETY: a page mapped for the life of the process.
        return Ok(unsafe { &*(*at as *const Set) });
    }
    let (object, pages) = take(id)?;
    let at = with(|st| st.mm.attach(None, object, id as u64, pages, PROT_READ | PROT_WRITE)).inspect_err(|_| drop(cap::delete(object)))?;
    sets.push((id, at));
    // SAFETY: as above.
    Ok(unsafe { &*(at as *const Set) })
}

impl Set {
    fn locked<T>(&self, f: impl FnOnce() -> T) -> T {
        while self.lock.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
            // (Held for a few instructions; a holder that was descheduled is waited for.)
            let _ = thread::futex_wait_shared(&self.lock, 1, 1000);
        }
        let r = f();
        self.lock.store(0, Ordering::Release);
        r
    }

    fn changed(&self) {
        self.changes.fetch_add(1, Ordering::AcqRel);
        let _ = thread::futex_wake(0, &self.changes as *const _ as u64, u32::MAX);
    }

    fn live(&self) -> Result<u32, i64> {
        if self.removed.load(Ordering::Acquire) != 0 { Err(EIDRM) } else { Ok(self.count.load(Ordering::Acquire)) }
    }
}

pub fn semget(key: i64, nsems: i64, flags: i64) -> R {
    if !(0..=SEMS_MAX as i64).contains(&nsems) {
        return Err(EINVAL);
    }
    let (id, _) = make(SEM, key, 1, flags)?;
    let s = set(id as i64)?;
    // Whoever made it says how many; a later caller may ask for no more than there are.
    let had = s.locked(|| {
        let had = s.count.load(Ordering::Acquire);
        if had == 0 {
            s.count.store(nsems.max(1) as u32, Ordering::Release);
        }
        had
    });
    if had != 0 && nsems as u32 > had { Err(EINVAL) } else { Ok(id as i64) }
}

/// `semop` and `semtimedop` (`timeout`: a `struct timespec`, or 0 for none).
pub fn semop(id: i64, ops: i64, nops: i64, timeout: i64) -> R {
    if !(1..=32).contains(&nops) {
        return Err(if nops > 32 { E2BIG } else { EINVAL });
    }
    let s = set(id)?;
    // SAFETY: `nops` records of the C library's `struct sembuf` (six bytes each).
    let raw = unsafe { bytes(ops, nops * 6)? };
    let ops: Vec<(usize, i64, i64)> = raw.chunks_exact(6).map(|r| (u16::from_le_bytes([r[0], r[1]]) as usize, i16::from_le_bytes([r[2], r[3]]) as i64, i16::from_le_bytes([r[4], r[5]]) as i64)).collect();
    let wait_us = if timeout == 0 {
        None
    } else {
        // SAFETY: the caller's `struct timespec`.
        let t = unsafe { bytes(timeout, 16)? };
        Some(i64::from_le_bytes(t[..8].try_into().unwrap()).max(0) as u64 * 1_000_000 + i64::from_le_bytes(t[8..].try_into().unwrap()).max(0) as u64 / 1000)
    };
    let end = wait_us.map(|us| prism_rt::sys::uptime_us() + us);
    loop {
        let count = s.live()? as usize;
        if ops.iter().any(|(n, ..)| *n >= count) {
            return Err(EFBIG);
        }
        // (Read before the look: a change after it moves the count, and the wait below
        // then returns at once.)
        let seen = s.changes.load(Ordering::Acquire);
        // All of them or none: tried on the values as they would be after the ones before.
        let outcome = s.locked(|| {
            let mut now: Vec<(usize, i64)> = Vec::new();
            for (n, op, flg) in &ops {
                let v = now.iter().rev().find(|(i, _)| i == n).map_or(s.values[*n].load(Ordering::Acquire) as i64, |(_, v)| *v);
                let after = match *op {
                    0 if v == 0 => v,
                    o if o != 0 && v + o >= 0 => v + o,
                    _ => return Err(*flg & IPC_NOWAIT != 0),
                };
                if after > SEM_VALUE_MAX {
                    return Ok(Err(ERANGE));
                }
                now.push((*n, after));
            }
            for (n, v) in now {
                s.values[n].store(v as u32, Ordering::Release);
            }
            Ok(Ok(()))
        });
        match outcome {
            Ok(Ok(())) => {
                s.changed();
                return Ok(0);
            }
            Ok(Err(e)) => return Err(e),
            Err(true) => return Err(EAGAIN),
            Err(false) => {}
        }
        let left = match end {
            Some(end) => match end.checked_sub(prism_rt::sys::uptime_us()) {
                Some(us) if us > 0 => us,
                _ => return Err(EAGAIN),
            },
            // (Looked at again every second: a set that was removed is noticed.)
            None => 1_000_000,
        };
        let _asleep = crate::signal::sleeping(crate::signal::SLEEP_FUTEX, &s.changes as *const _ as u64);
        if crate::signal::waiting() {
            return Err(crate::signal::EINTR);
        }
        let _ = thread::futex_wait_shared(&s.changes, seen, left.min(1_000_000));
        if crate::signal::waiting() {
            return Err(crate::signal::EINTR);
        }
    }
}

pub fn semctl(id: i64, num: i64, cmd: i64, arg: i64) -> R {
    const GETPID: i64 = 11;
    const GETVAL: i64 = 12;
    const GETALL: i64 = 13;
    const GETNCNT: i64 = 14;
    const GETZCNT: i64 = 15;
    const SETVAL: i64 = 16;
    const SETALL: i64 = 17;
    let cmd = cmd & 0xff;
    let s = set(id)?;
    if cmd == IPC_RMID {
        s.removed.store(1, Ordering::Release);
        s.changed();
        return ask(ipc::Message::new(link::SEG_DROP).word(id as u64)).map(|_| 0);
    }
    let count = s.live()? as usize;
    let one = || if (0..count as i64).contains(&num) { Ok(&s.values[num as usize]) } else { Err(EINVAL) };
    match cmd {
        GETVAL => Ok(one()?.load(Ordering::Acquire) as i64),
        SETVAL if !(0..=SEM_VALUE_MAX).contains(&(arg as i32 as i64)) => Err(ERANGE),
        SETVAL => {
            let v = one()?;
            s.locked(|| v.store(arg as i32 as u32, Ordering::Release));
            s.changed();
            Ok(0)
        }
        GETALL => {
            // SAFETY: the caller's array of `count` unsigned shorts.
            let out = unsafe { bytes_mut(arg, count as i64 * 2)? };
            for (i, o) in out.chunks_exact_mut(2).enumerate() {
                o.copy_from_slice(&(s.values[i].load(Ordering::Acquire) as u16).to_le_bytes());
            }
            Ok(0)
        }
        SETALL => {
            // SAFETY: as above.
            let from = unsafe { bytes(arg, count as i64 * 2)? };
            s.locked(|| {
                for (i, v) in from.chunks_exact(2).enumerate() {
                    s.values[i].store(u16::from_le_bytes([v[0], v[1]]) as u32, Ordering::Release);
                }
            });
            s.changed();
            Ok(0)
        }
        GETPID | GETNCNT | GETZCNT => Ok(0),
        IPC_STAT => {
            // SAFETY: the C library's `struct semid_ds` (104 bytes; the count at 80).
            let out = unsafe { bytes_mut(arg, 104)? };
            out.fill(0);
            out[80..88].copy_from_slice(&(count as u64).to_le_bytes());
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}
