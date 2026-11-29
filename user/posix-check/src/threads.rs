//! `run posix-check threads`: threads, thread-local storage and futexes as the C library
//! will use them (M2). Thread-local storage is what compiled C does with it: each thread's
//! FS base points at a block whose first word is its own address, and the thread reads its
//! values at fixed offsets from FS.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};

use prism_posix::nr;
use prism_posix::thread::__prism_clone;

use crate::{Check, call};

const THREAD: u64 = 0x100 | 0x200 | 0x400 | 0x800 | 0x1_0000 | 0x8_0000 | 0x10_0000 | 0x20_0000;
const STACK: i64 = 256 << 10;

/// A thread control block as the x86-64 TLS ABI has it: its own address first.
#[repr(C, align(64))]
struct Tcb {
    this: u64,
    tag: u64,
    counter: u64,
}

fn fs(offset: u64) -> u64 {
    let v: u64;
    // SAFETY: FS points at a `Tcb` in every thread of this test.
    unsafe {
        match offset {
            0 => core::arch::asm!("mov {}, fs:[0]", out(reg) v, options(nostack, readonly, preserves_flags)),
            8 => core::arch::asm!("mov {}, fs:[8]", out(reg) v, options(nostack, readonly, preserves_flags)),
            _ => core::arch::asm!("mov {}, fs:[16]", out(reg) v, options(nostack, readonly, preserves_flags)),
        }
    }
    v
}

fn fs_add_counter() {
    // SAFETY: as `fs`; the block is this thread's own.
    unsafe { core::arch::asm!("add qword ptr fs:[16], 1", options(nostack)) };
}

fn futex_wait(word: &AtomicU32, expected: u32, timeout_ns: Option<i64>) -> i64 {
    let ts = [timeout_ns.unwrap_or(0) / 1_000_000_000, timeout_ns.unwrap_or(0) % 1_000_000_000];
    call(nr::FUTEX, [word as *const _ as i64, 128, expected as i64, if timeout_ns.is_some() { ts.as_ptr() as i64 } else { 0 }, 0, 0])
}

fn futex_wake(word: &AtomicU32, n: i64) -> i64 {
    call(nr::FUTEX, [word as *const _ as i64, 129, n, 0, 0, 0])
}

/// A mutex of three states on a futex (free, taken, taken with waiters).
struct Mutex(AtomicU32);

impl Mutex {
    fn lock(&self) {
        if self.0.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_ok() {
            return;
        }
        while self.0.swap(2, Ordering::Acquire) != 0 {
            futex_wait(&self.0, 2, None);
        }
    }
    fn unlock(&self) {
        if self.0.swap(0, Ordering::Release) == 2 {
            futex_wake(&self.0, 1);
        }
    }
}

struct Shared {
    lock: Mutex,
    count: AtomicU64,
    rounds: u64,
    tls_wrong: AtomicU64,
    ran: AtomicU32,
    /// The ping-pong word: whose turn it is.
    turn: AtomicU32,
    pings: u32,
}

struct Job {
    shared: &'static Shared,
    tcb: *mut Tcb,
    tag: u64,
    /// 0: counter under the mutex; 1 and 2: the two sides of the ping-pong; 3: sleeps for ever.
    role: u32,
}

unsafe extern "C" fn worker(arg: *mut c_void) -> i32 {
    // SAFETY: the Job `spawn` leaked for this thread.
    let job = unsafe { &*(arg as *const Job) };
    let s = job.shared;
    let own = |what: &str| {
        if fs(0) != job.tcb as u64 || fs(8) != job.tag {
            s.tls_wrong.fetch_add(1, Ordering::Relaxed);
            prism_rt::dprintln!("posix-check: thread {} {what}: fs:[0] {:#x} (its block {:#x}), tag {:#x}", job.tag, fs(0), job.tcb as u64, fs(8));
        }
    };
    own("at start");
    match job.role {
        0 => {
            for i in 0..s.rounds {
                s.lock.lock();
                // Not atomic on purpose: the mutex is what keeps this right.
                let v = s.count.load(Ordering::Relaxed);
                if i % 64 == 0 {
                    call(nr::SCHED_YIELD, [0; 6]);
                }
                s.count.store(v + 1, Ordering::Relaxed);
                s.lock.unlock();
                fs_add_counter();
                if i % 512 == 0 {
                    own("in the loop");
                }
            }
            if fs(16) != s.rounds {
                s.tls_wrong.fetch_add(1, Ordering::Relaxed);
            }
        }
        1 | 2 => {
            let (mine, other) = (job.role, 3 - job.role);
            for _ in 0..s.pings {
                while s.turn.load(Ordering::Acquire) != mine {
                    futex_wait(&s.turn, other, None);
                }
                s.turn.store(other, Ordering::Release);
                futex_wake(&s.turn, 1);
            }
        }
        _ => {
            let never = AtomicU32::new(0);
            loop {
                futex_wait(&never, 0, None);
            }
        }
    }
    own("at the end");
    s.ran.fetch_add(1, Ordering::Relaxed);
    0
}

/// Start a thread: (its id, the word the kernel clears when it has ended).
fn spawn(shared: &'static Shared, tag: u64, role: u32) -> (i64, &'static AtomicI32, i32) {
    let stack = call(nr::MMAP, [0, STACK, 3, 0x22, -1, 0]);
    let tcb = alloc::boxed::Box::leak(alloc::boxed::Box::new(Tcb { this: 0, tag, counter: 0 }));
    tcb.this = tcb as *mut Tcb as u64;
    let job = alloc::boxed::Box::leak(alloc::boxed::Box::new(Job { shared, tcb, tag, role }));
    let cleared: &'static AtomicI32 = alloc::boxed::Box::leak(alloc::boxed::Box::new(AtomicI32::new(-1)));
    let mut ptid = 0i32;
    // SAFETY: a fresh stack, a leaked job and block, words of our own.
    let id = unsafe { __prism_clone(worker, (stack + STACK) as *mut c_void, THREAD, job as *mut Job as *mut c_void, &mut ptid, tcb as *mut Tcb as u64, cleared.as_ptr()) };
    (id, cleared, ptid)
}

fn join(cleared: &AtomicI32) {
    loop {
        let v = cleared.load(Ordering::Acquire);
        if v == 0 {
            return;
        }
        // SAFETY: an i32 and a u32 are the same word to a futex.
        futex_wait(unsafe { &*(cleared as *const AtomicI32 as *const AtomicU32) }, v as u32, None);
    }
}

pub fn run(k: &mut Check, threads: u64, rounds: u64) {
    // The first thread takes a thread pointer too, as a C program's does.
    let main_tcb = alloc::boxed::Box::leak(alloc::boxed::Box::new(Tcb { this: 0, tag: 0xAAAA, counter: 0 }));
    main_tcb.this = main_tcb as *mut Tcb as u64;
    let set = prism_rt::thread::set_fs_base(main_tcb.this);
    k.step("the first thread sets its FS base and reads through it", set.is_ok() && fs(0) == main_tcb.this && fs(8) == 0xAAAA, format!("{set:?}"));
    k.step("its id is 1", call(nr::GETTID, [0; 6]) == 1 && call(nr::GETPID, [0; 6]) == 1, String::new());

    // Futex answers.
    let word = AtomicU32::new(7);
    let r = futex_wait(&word, 8, None);
    k.step("a futex wait on a word that holds something else is EAGAIN", r == -11, format!("{r}"));
    let mut ts = [0i64; 2];
    call(nr::CLOCK_GETTIME, [1, ts.as_mut_ptr() as i64, 0, 0, 0, 0]);
    let before = ts[0] * 1_000_000 + ts[1] / 1000;
    let r = futex_wait(&word, 7, Some(30_000_000));
    call(nr::CLOCK_GETTIME, [1, ts.as_mut_ptr() as i64, 0, 0, 0, 0]);
    let took = ts[0] * 1_000_000 + ts[1] / 1000 - before;
    k.step("a futex wait of 30 ms that nobody wakes times out", r == -110 && (30_000..300_000).contains(&took), format!("{r} after {took} us"));
    let r = futex_wake(&word, 1);
    k.step("a wake with no waiter wakes 0", r == 0, format!("{r}"));
    let r = call(nr::FUTEX, [1, 128, 0, 0, 0, 0]);
    k.step("a futex wait on a misaligned address is EFAULT", r == -14, format!("{r}"));

    let shared: &'static Shared = alloc::boxed::Box::leak(alloc::boxed::Box::new(Shared {
        lock: Mutex(AtomicU32::new(0)),
        count: AtomicU64::new(0),
        rounds,
        tls_wrong: AtomicU64::new(0),
        ran: AtomicU32::new(0),
        turn: AtomicU32::new(1),
        pings: (rounds / 4) as u32,
    }));
    let mut started: Vec<(i64, &'static AtomicI32, i32)> = (0..threads).map(|i| spawn(shared, 0x1000 + i, 0)).collect();
    started.push(spawn(shared, 0x2001, 1));
    started.push(spawn(shared, 0x2002, 2));
    let ids: Vec<i64> = started.iter().map(|s| s.0).collect();
    let mut distinct = ids.clone();
    distinct.sort();
    distinct.dedup();
    k.step("threads start: distinct ids above 1, the parent's id word set", ids.iter().all(|&i| i > 1) && distinct.len() == ids.len() && started.iter().all(|s| s.2 as i64 == s.0), format!("{ids:?}"));
    for s in &started {
        join(s.1);
    }
    k.step("every thread ended and its join word was cleared", shared.ran.load(Ordering::Relaxed) == threads as u32 + 2, format!("{} ran", shared.ran.load(Ordering::Relaxed)));
    let count = shared.count.load(Ordering::Relaxed);
    k.step("the counter under the futex mutex is exact (no lost update, no lost wake-up)", count == threads * rounds, format!("{count} of {}", threads * rounds));
    k.step("the ping-pong on one futex word finished", shared.turn.load(Ordering::Relaxed) == 1, format!("{} rounds", shared.pings));
    k.step("every thread read its own thread-local block throughout", shared.tls_wrong.load(Ordering::Relaxed) == 0 && fs(0) == main_tcb.this && fs(8) == 0xAAAA, format!("{} wrong", shared.tls_wrong.load(Ordering::Relaxed)));
    // Threads whose ids are used again after the first lot ended.
    let again: Vec<(i64, &'static AtomicI32, i32)> = (0..threads).map(|i| spawn(shared, 0x3000 + i, 0)).collect();
    for s in &again {
        join(s.1);
    }
    let count = shared.count.load(Ordering::Relaxed);
    k.step("a second lot of threads (ids used again) is exact too", count == 2 * threads * rounds && shared.tls_wrong.load(Ordering::Relaxed) == 0, format!("{count}"));
    // One thread parked for ever: the program's exit must end it with the rest.
    let parked = spawn(shared, 0x4000, 3);
    k.step("a thread left parked when the program exits", parked.0 > 1, format!("id {}", parked.0));
}
