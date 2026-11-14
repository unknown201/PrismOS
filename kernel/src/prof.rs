//! Where the CPUs' time goes (diagnostics, off until asked for): a sampling profiler and
//! kernel-time accounting, started and reported with the `Prof` syscall (`top prof`).
//!
//! - **Samples.** Every timer tick on every CPU notes what the tick interrupted: the
//!   process, the thread and the instruction. The kernel runs with interrupts off, so a
//!   tick that falls into a kernel entry is taken when that entry returns to user mode and
//!   lands on the thread it returns to, at its resume address; those samples sit on the
//!   instruction after a `syscall` and are what the second instrument measures exactly.
//! - **Kernel time.** Every kernel entry (interrupt vector, native syscall, Linux syscall
//!   of a foreign thread) is timed from entry to the return to user mode, per kind.
//!
//! The report goes to the kernel console, never to the caller: it names other processes'
//! code addresses.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use spin::Once;

use crate::arch::x86_64::trap::TrapFrame;
use crate::arch::x86_64::tsc;

/// Samples kept per CPU (the newest; 65 s at the 1 kHz tick).
const RING: usize = 1 << 16;
/// Kernel entry kinds: 0x100 | vector, 0x200 | native syscall, 0x400 | Linux syscall.
const KINDS: usize = 0x600;
/// Code addresses are reported in buckets of this many bytes (2^6).
const BUCKET_SHIFT: u32 = 6;
const NAMES: usize = 1024;
const LINUX_CALLS: usize = 512;

struct Cpu {
    /// (pid << 16 | thread index, bit 63: kernel mode; rip). 0/0: idle.
    samples: Vec<[AtomicU64; 2]>,
    next: AtomicUsize,
    /// Per entry kind: (cycles, entries).
    kernel: Vec<[AtomicU64; 2]>,
    entered: AtomicU64,
    kind: AtomicU64,
    /// Per Linux syscall number, calls the supervisor answered without parking the thread:
    /// (cycles from the thread's `syscall` to the reply, calls, longest in cycles).
    linux: Vec<[AtomicU64; 3]>,
}

static CPUS: Once<Vec<Cpu>> = Once::new();
static ON: AtomicBool = AtomicBool::new(false);
static STARTED_US: AtomicU64 = AtomicU64::new(0);
/// Names of the processes sampled: (pid + 1, 24 name bytes), open addressing by pid.
static NAME_TABLE: [[AtomicU64; 4]; NAMES] = [const { [const { AtomicU64::new(0) }; 4] }; NAMES];

fn cpus() -> &'static Vec<Cpu> {
    CPUS.call_once(|| {
        (0..crate::cpu::count())
            .map(|_| Cpu {
                samples: (0..RING).map(|_| [AtomicU64::new(0), AtomicU64::new(0)]).collect(),
                next: AtomicUsize::new(0),
                kernel: (0..KINDS).map(|_| [AtomicU64::new(0), AtomicU64::new(0)]).collect(),
                entered: AtomicU64::new(0),
                kind: AtomicU64::new(0),
                linux: (0..LINUX_CALLS).map(|_| [const { AtomicU64::new(0) }; 3]).collect(),
            })
            .collect()
    })
}

fn me() -> Option<&'static Cpu> {
    if !ON.load(Ordering::Relaxed) {
        return None;
    }
    CPUS.get()?.get(crate::cpu::current() as usize)
}

/// Start (or restart) profiling: everything counted so far is forgotten.
pub fn start() {
    ON.store(false, Ordering::SeqCst);
    for c in cpus() {
        c.next.store(0, Ordering::Relaxed);
        c.entered.store(0, Ordering::Relaxed);
        for k in &c.kernel {
            k[0].store(0, Ordering::Relaxed);
            k[1].store(0, Ordering::Relaxed);
        }
        for l in &c.linux {
            l.iter().for_each(|x| x.store(0, Ordering::Relaxed));
        }
    }
    for n in &NAME_TABLE {
        n[0].store(0, Ordering::Relaxed);
    }
    STARTED_US.store(tsc::uptime_us(), Ordering::Relaxed);
    ON.store(true, Ordering::SeqCst);
}

/// A kernel entry of `kind` begins on this CPU.
#[inline]
pub fn enter(kind: u64) {
    if let Some(c) = me() {
        c.kind.store(kind, Ordering::Relaxed);
        c.entered.store(tsc::rdtsc(), Ordering::Relaxed);
    }
}

/// This CPU is about to return to user mode (or to its idle loop).
#[inline]
pub fn leave() {
    if let Some(c) = me() {
        let at = c.entered.swap(0, Ordering::Relaxed);
        if at != 0 {
            let k = &c.kernel[(c.kind.load(Ordering::Relaxed) as usize).min(KINDS - 1)];
            k[0].fetch_add(tsc::rdtsc().wrapping_sub(at), Ordering::Relaxed);
            k[1].fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// A foreign thread's Linux syscall `nr` goes to its supervisor now.
#[inline]
pub fn linux_call(t: &crate::obj::Thread, nr: u64) {
    if ON.load(Ordering::Relaxed) {
        t.linux_call[1].store(nr, Ordering::Relaxed);
        t.linux_call[0].store(tsc::rdtsc(), Ordering::Relaxed);
    }
}

/// The supervisor replied to it (`parked`: the thread waits on; the wait is not the
/// call's cost and is not counted).
#[inline]
pub fn linux_reply(t: &crate::obj::Thread, parked: bool) {
    let at = t.linux_call[0].swap(0, Ordering::Relaxed);
    if at == 0 || parked {
        return;
    }
    if let Some(c) = me() {
        let took = tsc::rdtsc().wrapping_sub(at);
        let l = &c.linux[(t.linux_call[1].load(Ordering::Relaxed) as usize).min(LINUX_CALLS - 1)];
        l[0].fetch_add(took, Ordering::Relaxed);
        l[1].fetch_add(1, Ordering::Relaxed);
        l[2].fetch_max(took, Ordering::Relaxed);
    }
}

fn remember_name(p: &crate::obj::Process) {
    let key = p.pid + 1;
    let mut i = (p.pid as usize) % NAMES;
    for _ in 0..16 {
        let slot = &NAME_TABLE[i];
        let cur = slot[0].load(Ordering::Relaxed);
        if cur == key {
            return;
        }
        if cur == 0 {
            // The name's last 24 bytes (a Linux program's path ends in what tells it apart).
            let Some(name) = p.name.try_lock() else { return };
            let src = name.as_bytes();
            let src = &src[src.len().saturating_sub(24)..];
            let mut b = [0u8; 24];
            b[..src.len()].copy_from_slice(src);
            if slot[0].compare_exchange(0, key, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                for w in 0..3 {
                    slot[1 + w].store(u64::from_le_bytes(b[w * 8..w * 8 + 8].try_into().unwrap()), Ordering::Relaxed);
                }
            }
            return;
        }
        i = (i + 1) % NAMES;
    }
}

fn name_of(pid: u64) -> String {
    let mut i = (pid as usize) % NAMES;
    for _ in 0..16 {
        let slot = &NAME_TABLE[i];
        if slot[0].load(Ordering::Relaxed) == pid + 1 {
            let mut b = [0u8; 24];
            for w in 0..3 {
                b[w * 8..w * 8 + 8].copy_from_slice(&slot[1 + w].load(Ordering::Relaxed).to_le_bytes());
            }
            return String::from(core::str::from_utf8(&b).unwrap_or("?").trim_end_matches('\0'));
        }
        i = (i + 1) % NAMES;
    }
    String::from("?")
}

/// From the timer tick: what did it interrupt?
pub fn sample(frame: &TrapFrame) {
    let Some(c) = me() else { return };
    let (who, rip) = match crate::sched::current() {
        Some(t) => match &t.process {
            Some(p) => {
                remember_name(p);
                ((p.pid << 16 | t.index as u64 & 0xffff) | if frame.from_user() { 0 } else { 1 << 63 }, frame.rip)
            }
            None => (0, 0),
        },
        None => (0, 0),
    };
    let i = c.next.fetch_add(1, Ordering::Relaxed) % RING;
    c.samples[i][0].store(who, Ordering::Relaxed);
    c.samples[i][1].store(rip, Ordering::Relaxed);
}

fn kind_name(kind: usize) -> String {
    match kind {
        k if k & 0x400 != 0 => alloc::format!("linux syscall {} (to its supervisor)", k & 0x1ff),
        k if k & 0x200 != 0 => match prism_abi::Syscall::from_u64((k & 0xff) as u64) {
            Some(s) => alloc::format!("{s:?}"),
            None => alloc::format!("syscall {}", k & 0xff),
        },
        k => alloc::format!("vector {:#x}", k & 0xff),
    }
}

/// Stop profiling and print the report on the kernel console.
pub fn stop_and_report() {
    if !ON.swap(false, Ordering::SeqCst) {
        crate::kprintln!("prof: not running (`top prof start` first)");
        return;
    }
    let Some(all) = CPUS.get() else { return };
    let ms = tsc::uptime_us().saturating_sub(STARTED_US.load(Ordering::Relaxed)) / 1000;
    let per_us = tsc::per_us().max(1);

    // --- samples ---
    let mut samples: Vec<(u64, u64)> = Vec::new();
    let mut lost = 0;
    for c in all {
        let n = c.next.load(Ordering::Relaxed);
        lost += n.saturating_sub(RING);
        for s in &c.samples[..n.min(RING)] {
            samples.push((s[0].load(Ordering::Relaxed), s[1].load(Ordering::Relaxed)));
        }
    }
    let total = samples.len().max(1) as u64;
    let pct = |n: u64| alloc::format!("{}.{}%", n * 100 / total, n * 1000 / total % 10);
    crate::kprintln!("prof: {} samples in {ms} ms on {} CPUs ({lost} older ones overwritten)", samples.len(), all.len());

    let count_by = |key: &dyn Fn(&(u64, u64)) -> (u64, u64)| -> Vec<((u64, u64), u64)> {
        let mut keys: Vec<(u64, u64)> = samples.iter().map(key).collect();
        keys.sort_unstable();
        let mut out: Vec<((u64, u64), u64)> = Vec::new();
        for k in keys {
            match out.last_mut() {
                Some(last) if last.0 == k => last.1 += 1,
                _ => out.push((k, 1)),
            }
        }
        out.sort_unstable_by(|a, b| b.1.cmp(&a.1));
        out
    };
    let pid_of = |who: u64| who << 1 >> 17;
    // Per process.
    for ((pid, _), n) in count_by(&|s| (if s.0 == 0 { u64::MAX } else { pid_of(s.0) }, 0)).into_iter().take(40) {
        if pid == u64::MAX {
            crate::kprintln!("prof: proc idle {n} {}", pct(n));
        } else {
            crate::kprintln!("prof: proc {pid} {} {n} {}", name_of(pid), pct(n));
        }
    }
    // Per thread.
    for ((pid, thread), n) in count_by(&|s| (pid_of(s.0), s.0 & 0xffff)).into_iter().filter(|x| x.0.0 != 0).take(40) {
        crate::kprintln!("prof: thread {pid} {} #{thread} {n} {}", name_of(pid), pct(n));
    }
    // Per code bucket, down to 0.05 % of the samples.
    let floor = (total / 2000).max(2);
    for ((pid, bucket), n) in count_by(&|s| (pid_of(s.0), s.1 >> BUCKET_SHIFT)).into_iter().filter(|x| x.0.0 != 0 && x.1 >= floor).take(600) {
        crate::kprintln!("prof: hot {pid} {} {:#x} {n}", name_of(pid), bucket << BUCKET_SHIFT);
    }

    // --- kernel time ---
    let mut kinds: Vec<(usize, u64, u64)> = (0..KINDS)
        .map(|k| {
            let (cycles, n) = all.iter().fold((0, 0), |a, c| (a.0 + c.kernel[k][0].load(Ordering::Relaxed), a.1 + c.kernel[k][1].load(Ordering::Relaxed)));
            (k, cycles, n)
        })
        .filter(|x| x.2 != 0)
        .collect();
    // Every Linux syscall number takes the same path to the supervisor: one line for all.
    let linux = kinds.iter().filter(|x| x.0 & 0x400 != 0).fold((0, 0), |a, x| (a.0 + x.1, a.1 + x.2));
    let sum: u64 = kinds.iter().map(|x| x.1).sum();
    let cpu_ms = (ms * all.len() as u64).max(1);
    let tenths = sum / per_us / cpu_ms;
    crate::kprintln!("prof: kernel time {} ms of {cpu_ms} CPU-ms ({}.{}%)", sum / per_us / 1000, tenths / 10, tenths % 10);
    if linux.1 != 0 {
        crate::kprintln!("prof: kernel linux-syscalls n={} total={} ms avg={} ns", linux.1, linux.0 / per_us / 1000, linux.0 * 1000 / per_us / linux.1);
    }
    kinds.sort_unstable_by(|a, b| b.1.cmp(&a.1));
    for (k, cycles, n) in kinds.into_iter().take(30) {
        crate::kprintln!("prof: kernel {} n={n} total={} ms avg={} ns", kind_name(k), cycles / per_us / 1000, cycles * 1000 / per_us / n);
    }
    // --- Linux syscalls, as the calling thread saw them ---
    let mut calls: Vec<(usize, u64, u64, u64)> = (0..LINUX_CALLS)
        .map(|nr| {
            let (cycles, n, max) = all.iter().fold((0, 0, 0u64), |a, c| {
                (a.0 + c.linux[nr][0].load(Ordering::Relaxed), a.1 + c.linux[nr][1].load(Ordering::Relaxed), a.2.max(c.linux[nr][2].load(Ordering::Relaxed)))
            });
            (nr, cycles, n, max)
        })
        .filter(|x| x.2 != 0)
        .collect();
    let (cycles, n) = calls.iter().fold((0, 0), |a, x| (a.0 + x.1, a.1 + x.2));
    if n != 0 {
        crate::kprintln!("prof: linux answered n={n} total={} ms avg={} ns (syscall to reply, calls that did not wait)", cycles / per_us / 1000, cycles * 1000 / per_us / n);
    }
    calls.sort_unstable_by(|a, b| b.1.cmp(&a.1));
    for (nr, cycles, n, max) in calls.into_iter().take(30) {
        crate::kprintln!("prof: linux nr={nr} n={n} total={} ms avg={} ns max={} us", cycles / per_us / 1000, cycles * 1000 / per_us / n, max / per_us);
    }
    crate::kprintln!("prof: end");
}
