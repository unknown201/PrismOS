//! System V shared memory and semaphores for the processes of one tree (a workload's
//! first process and what descends from it by `fork` and `posix_spawn`).
//!
//! A segment is an anonymous-memory object procd keeps for the tree (`link::SEG_MAKE`);
//! a key names it within the tree only, so no other workload can reach it, whatever key
//! it asks for. It goes when the tree's last process has ended (there is no segment that
//! outlives its workload). `shmctl` knows `IPC_RMID` and `IPC_STAT`; the facts `IPC_STAT`
//! gives are kept in the object's first page, which no attachment maps; `shm_nattch` is
//! procd's count (`link::SEG_TAKE`), which is exact for processes that fork and that end
//! in any way: a starting PostgreSQL reads from it whether processes of a killed
//! postmaster still live. (A segment whose key was removed stays until the tree ends.)
//!
//! A semaphore set is such a segment too, one page: a lock, a count of changes, and the
//! values. `semop` does all of its operations or none, under the lock, and sleeps on the
//! count of changes when it must wait (the kernel's futex keyed by the page's frame, so a
//! change in any process of the tree wakes it). `SEM_UNDO`: what a process's end must
//! give back is written in the set's page (`link::SemUndo`, 128 records a set: ENOSPC
//! past that), and procd does it when the process has ended, however it ended. A forked
//! child starts with nothing to undo; `execve` keeps it.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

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
const SEMS_MAX: u64 = link::SEMS_MAX as u64;
const SEM_VALUE_MAX: i64 = link::SEM_VALUE_MAX;
const SEM_UNDO: i64 = 0x1000;
const ENOSPC: i64 = 28;

/// Find or make a segment: (its id, its pages).
fn make(space: u64, key: i64, pages: u64, flags: i64) -> Result<(u64, u64), i64> {
    let create = key == 0 || flags & IPC_CREAT != 0;
    let key = if key == 0 { 0 } else { space | key as u32 as u64 };
    // A semaphore set is one frame (its page is there at once, from this program's
    // budget): procd reads it when a process ends, and takes nothing else for a set.
    let object = match (create, space == SEM) {
        (false, _) => None,
        (true, true) => Some(mem::alloc_frames(1).map_err(|_| ENOMEM)?),
        (true, false) => Some(mem::anon_create(slots::MEMORY_POOL, pages.max(1)).map_err(|_| ENOMEM)?),
    };
    let mut m = ipc::Message::new(link::SEG_MAKE).word(key).word(pages).word(if create { link::SEG_CREATE } else { 0 } | if flags & IPC_EXCL != 0 { link::SEG_EXCLUSIVE } else { 0 } | if space == SEM { link::SEG_SEM } else { 0 });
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

/// The first page of a shared-memory object: what `IPC_STAT` tells.
#[repr(C)]
struct Head {
    bytes: u64,
    made: u64,
    attached: u64,
    detached: u64,
    maker: u32,
    last: u32,
    attachments: u32,
    mode: u32,
}

fn now() -> u64 {
    crate::clock(crate::CLOCK_REALTIME).map_or(0, |(s, _)| s as u64)
}

/// Look at, or change, a segment's facts.
fn head<T>(object: CapSlot, f: impl FnOnce(&mut Head) -> T) -> Result<T, i64> {
    // SAFETY: a page of the object mapped for the call; `Head` is plain words. (Two
    // processes changing it at once may lose a count: these are facts for `IPC_STAT`.)
    with(|st| st.mm.peek(object, 0, |p| f(unsafe { &mut *(p as *mut Head) })))
}

/// The C library's `struct ipc_perm`, at the start of `out`.
fn perm(out: &mut [u8], mode: u32) {
    for at in [4, 8, 12, 16] {
        out[at..at + 4].copy_from_slice(&1000u32.to_le_bytes());
    }
    out[20..24].copy_from_slice(&mode.to_le_bytes());
}

fn take(id: i64) -> Result<(CapSlot, u64), i64> {
    take_as(id, 0).map(|(object, pages, _)| (object, pages))
}

/// The segment's object, its pages and how often it is attached. `how` 1: the caller
/// attaches it and procd counts that (`detached` takes it back).
fn take_as(id: i64, how: u64) -> Result<(CapSlot, u64, u64), i64> {
    let r = ask(ipc::Message::new(link::SEG_TAKE).word(id as u64).word(how))?;
    r.caps().first().map(|c| (*c, r.word(0), r.word(1))).ok_or(EINVAL)
}

fn detached(id: u64) {
    let _ = ask(ipc::Message::new(link::SEG_TAKE).word(id).word(2));
}

pub fn shmget(key: i64, size: i64, flags: i64) -> R {
    if size < 0 {
        return Err(EINVAL);
    }
    let (id, pages) = make(SHM, key, (size as u64).div_ceil(PAGE_SIZE) + 1, flags)?;
    let (object, _) = take(id as i64)?;
    // Whoever made it writes its facts; a size larger than it has is refused.
    let fits = head(object, |h| {
        if h.made == 0 {
            *h = Head { bytes: size as u64, made: now().max(1), attached: 0, detached: 0, maker: crate::proc::pid() as u32, last: 0, attachments: 0, mode: flags as u32 & 0o777 };
        }
        size as u64 <= h.bytes
    });
    let _ = cap::delete(object);
    let _ = pages;
    if fits? { Ok(id as i64) } else { Err(EINVAL) }
}

pub fn shmat(id: i64, addr: i64, flags: i64) -> R {
    if addr != 0 {
        return Err(EINVAL);
    }
    let (object, pages, _) = take_as(id, 1)?;
    if pages < 2 {
        detached(id as u64);
        let _ = cap::delete(object);
        return Err(EINVAL);
    }
    let prot = if flags & SHM_RDONLY != 0 { PROT_READ } else { PROT_READ | PROT_WRITE };
    let at = with(|st| st.mm.attach(None, object, id as u64, 1, pages - 1, prot)).inspect_err(|_| {
        detached(id as u64);
        let _ = cap::delete(object);
    })?;
    let _ = head(object, |h| {
        h.attachments += 1;
        h.last = crate::proc::pid() as u32;
        h.attached = now();
    });
    Ok(at as i64)
}

pub fn shmdt(addr: i64) -> R {
    let (object, id) = with(|st| st.mm.detach_keep(addr as u64))?;
    detached(id);
    let _ = head(object, |h| {
        h.attachments = h.attachments.saturating_sub(1);
        h.last = crate::proc::pid() as u32;
        h.detached = now();
    });
    let _ = cap::delete(object);
    Ok(0)
}

pub fn shmctl(id: i64, cmd: i64, buf: i64) -> R {
    match cmd & 0xff {
        IPC_RMID => ask(ipc::Message::new(link::SEG_DROP).word(id as u64)).map(|_| 0),
        IPC_STAT => {
            let (object, _, attached) = take_as(id, 0)?;
            // SAFETY: the C library's `struct shmid_ds` (112 bytes).
            let out = unsafe { bytes_mut(buf, 112) };
            let r = out.and_then(|out| {
                head(object, |h| {
                    out.fill(0);
                    perm(out, h.mode);
                    for (at, v) in [(48, h.bytes), (56, h.attached), (64, h.detached), (72, h.made), (80, h.maker as u64 | (h.last as u64) << 32), (88, attached)] {
                        out[at..at + 8].copy_from_slice(&v.to_le_bytes());
                    }
                })
            });
            let _ = cap::delete(object);
            r.map(|_| 0)
        }
        _ => Err(EINVAL),
    }
}

// --- semaphores --------------------------------------------------------------------------------

/// The page of a semaphore set.
type Set = link::SemSet;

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
    let at = with(|st| st.mm.attach(None, object, id as u64, 0, pages, PROT_READ | PROT_WRITE)).inspect_err(|_| {
        let _ = cap::delete(object);
    })?;
    sets.push((id, at));
    // SAFETY: as above.
    Ok(unsafe { &*(at as *const Set) })
}

trait Held {
    fn locked<T>(&self, f: impl FnOnce() -> T) -> T;
    fn changed(&self);
    fn live(&self) -> Result<u32, i64>;
    fn forget(&self, sem: Option<usize>);
}

impl Held for Set {
    fn locked<T>(&self, f: impl FnOnce() -> T) -> T {
        // (Its holder's id: procd frees it if that process ends in here.)
        let me = crate::proc::real() as u32;
        while let Err(held) = self.lock.compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed) {
            // (Held for a few instructions; a holder that was descheduled is waited for.)
            let _ = thread::futex_wait_shared(&self.lock, held, 1000);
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

    /// A semaphore (or all) was set outright: nobody's end changes it any more. (Locked.)
    fn forget(&self, sem: Option<usize>) {
        for u in self.undo.iter().filter(|u| u.pid.load(Ordering::Acquire) != 0 && sem.is_none_or(|s| u.sem.load(Ordering::Acquire) as usize == s)) {
            u.pid.store(0, Ordering::Release);
        }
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
            s.magic.store(link::SEM_MAGIC, Ordering::Release);
            s.count.store(nsems.max(1) as u32, Ordering::Release);
            s.mode.store(flags as u32 & 0o777, Ordering::Release);
            s.made.store(now(), Ordering::Release);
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
            // What this process's end gives back: a record per semaphore, found or made
            // before anything changes.
            let me = crate::proc::real() as u32;
            let mut undo: Vec<(usize, i64)> = Vec::new();
            for (n, op, flg) in ops.iter().filter(|(_, op, flg)| *op != 0 && *flg & SEM_UNDO != 0) {
                let _ = flg;
                if let Some(at) = undo.iter().position(|(u, _)| s.undo[*u].sem.load(Ordering::Acquire) as usize == *n) {
                    undo[at].1 -= *op;
                    continue;
                }
                let mine = s.undo.iter().position(|u| u.pid.load(Ordering::Acquire) == me && u.sem.load(Ordering::Acquire) as usize == *n);
                let free = || s.undo.iter().enumerate().position(|(i, u)| u.pid.load(Ordering::Acquire) == 0 && !undo.iter().any(|(k, _)| *k == i));
                let Some(at) = mine.or_else(free) else { return Ok(Err(ENOSPC)) };
                if mine.is_none() {
                    s.undo[at].sem.store(*n as u16, Ordering::Release);
                    s.undo[at].adjust.store(0, Ordering::Release);
                }
                undo.push((at, -*op));
            }
            if undo.iter().any(|(at, d)| !(-SEM_VALUE_MAX..=SEM_VALUE_MAX).contains(&(s.undo[*at].adjust.load(Ordering::Acquire) as i64 + d))) {
                return Ok(Err(ERANGE));
            }
            for (at, d) in undo {
                let adjust = s.undo[at].adjust.load(Ordering::Acquire) as i64 + d;
                s.undo[at].adjust.store(adjust as i16, Ordering::Release);
                s.undo[at].pid.store(if adjust == 0 { 0 } else { me }, Ordering::Release);
            }
            for (n, v) in now {
                s.values[n].store(v as u32, Ordering::Release);
                s.pids[n].store(crate::proc::pid() as u32, Ordering::Release);
            }
            s.changed_at.store(self::now(), Ordering::Release);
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
            s.locked(|| {
                v.store(arg as i32 as u32, Ordering::Release);
                s.forget(Some(num as usize));
            });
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
                s.forget(None);
            });
            s.changed();
            Ok(0)
        }
        GETPID => {
            one()?;
            Ok(s.pids[num as usize].load(Ordering::Acquire) as i64)
        }
        // (Who waits is not counted.)
        GETNCNT | GETZCNT => Ok(0),
        IPC_STAT => {
            // SAFETY: the C library's `struct semid_ds` (104 bytes; the count at 80).
            let out = unsafe { bytes_mut(arg, 104)? };
            out.fill(0);
            perm(out, s.mode.load(Ordering::Acquire));
            out[48..56].copy_from_slice(&s.changed_at.load(Ordering::Acquire).to_le_bytes());
            out[64..72].copy_from_slice(&s.made.load(Ordering::Acquire).to_le_bytes());
            out[80..88].copy_from_slice(&(count as u64).to_le_bytes());
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}
