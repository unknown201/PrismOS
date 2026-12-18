//! POSIX signals for the C library (docs/proposals/2026-11-29-native-node.md, "Signals").
//!
//! The kernel knows nothing of signals. A signal is a bit in a pending set here: one set
//! a thread, one for the process. Each thread has its mask. Handlers are the process's
//! (`sigaction`). Two things run a handler:
//!
//! - **At the edge of a library call.** Every `__prism_call` ends by looking at what is
//!   pending and not blocked for its thread and runs those handlers there, as ordinary
//!   calls (on the alternate stack when the action says so). `raise` is therefore
//!   synchronous, as POSIX wants; a signal from another thread or process reaches a
//!   thread at its next call. `sigsuspend`, `pause` and `sigtimedwait` sleep until one is
//!   there.
//! - **A fault** (the kernel's fault delivery, K3): the handler the kernel enters maps the
//!   CPU exception onto SIGSEGV, SIGBUS, SIGFPE, SIGILL or SIGTRAP. Without a handler for
//!   it the program ends with that signal as its status. With one, the kernel's frame is
//!   answered at once with a jump into `dispatch` (so the kernel no longer counts the
//!   thread as inside a fault: the handler may fault again, or leave with `siglongjmp`),
//!   which saves the SSE and AVX registers, calls the handler with the registers in a
//!   `ucontext_t`, and resumes what was interrupted through one more deliberate fault
//!   that the first handler turns into the kernel's `FaultReturn`.
//!
//! **A thread asleep in a library call** (a read of a pipe, a socket or the console, `poll`,
//! `epoll_wait`, `nanosleep`, `waitpid`) is woken for a signal it would take: each such
//! sleep says what it sleeps on (`sleeping`), and whoever makes a signal pending pokes
//! that: the sleeper's version word or its notification, so the wake-up cannot be lost.
//! The call returns EINTR, the handler runs at the call's edge, and the call starts again
//! if every handler that ran has SA_RESTART and the call is one that restarts.
//!
//! **A thread running its own code, or asleep on a word of the C library's** (a lock, a
//! condition, a semaphore) is interrupted through the kernel (`ThreadInterrupt`, K7): a
//! futex wait ends, or is not begun, with `Interrupted`; a running thread enters the
//! fault handler from wherever it is, with the vector `INTERRUPT`. If it is in its own
//! code (or the C library's upper half) its handlers run there and then, the registers
//! and flags as the kernel saved them and the SSE and AVX state saved here around them.
//! If it is inside a call into this library (`depth`), nothing runs: this library's
//! locks may be held, and the call's edge is near; the interrupt is asked for again, so
//! a futex wait the call may be heading for does not begin.
//!
//! **Timers**: `setitimer(ITIMER_REAL)` and `alarm` are kept by one thread here, which
//! sends SIGALRM. That thread, the one listening to procd and the console's reader carry
//! out a default action that ends the program themselves, so SIGALRM, SIGTERM and SIGINT
//! end a program that is busy and makes no calls.
//!
//! A default action is: end the program (its wait status is the signal), or nothing for
//! SIGCHLD, SIGCONT, SIGURG and SIGWINCH. Stopping is not there: the stop signals do
//! nothing.

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU64, Ordering};

use prism_abi::fault as f;
use prism_rt::{dprintln, thread};
use spin::Mutex;

use crate::local::Wake;
use crate::{EAGAIN, EINVAL, ENOMEM, R, bytes, bytes_mut};

pub const EINTR: i64 = 4;
const ESRCH: i64 = 3;
const EPERM: i64 = 1;

pub const SIGILL: u32 = 4;
pub const SIGTRAP: u32 = 5;
pub const SIGBUS: u32 = 7;
pub const SIGFPE: u32 = 8;
pub const SIGKILL: u32 = 9;
pub const SIGSEGV: u32 = 11;
pub const SIGPIPE: u32 = 13;
pub const SIGCHLD: u32 = 17;
const SIGCONT: u32 = 18;
const SIGSTOP: u32 = 19;
const SIGURG: u32 = 23;
const SIGWINCH: u32 = 28;
const NSIG: usize = 65;

const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTART: u64 = 0x1000_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;
const SS_ONSTACK: u64 = 1;
const SS_DISABLE: u64 = 2;
const MINSIGSTKSZ: u64 = 2048;

const fn bit(sig: u32) -> u64 {
    1 << (sig - 1)
}

/// Never blocked, caught or ignored.
const UNMASKABLE: u64 = bit(SIGKILL) | bit(SIGSTOP);
const IGNORED_BY_DEFAULT: u64 = bit(SIGCHLD) | bit(SIGCONT) | bit(SIGURG) | bit(SIGWINCH) | bit(SIGSTOP) | bit(20) | bit(21) | bit(22);

#[derive(Clone, Copy)]
struct Action {
    handler: u64,
    flags: u64,
    mask: u64,
}

static ACTIONS: Mutex<[Action; NSIG]> = Mutex::new([Action { handler: SIG_DFL, flags: 0, mask: 0 }; NSIG]);

/// A thread's signal state, by its index in the process. Atomics: a fault handler reads
/// it, and other threads set its pending bits.
struct Thread {
    mask: AtomicU64,
    pending: AtomicU64,
    /// The alternate stack: its lowest address, its size (0: none).
    alt_base: AtomicU64,
    alt_size: AtomicU64,
    /// The frame `dispatch` wants resumed (its deliberate fault is under way).
    resume: AtomicU64,
    /// What the thread sleeps on in a library call (`SLEEP_*`, 0: it is not asleep there),
    /// under `sleep_lock`.
    sleep_lock: core::sync::atomic::AtomicBool,
    sleep_kind: AtomicU64,
    sleep_on: AtomicU64,
    /// A thread of the C program's runs under this index (not one of the library's own).
    live: core::sync::atomic::AtomicBool,
    /// How deep the thread is in calls into this library (`__prism_call`): no handler
    /// runs on it from an interrupt while it is.
    depth: AtomicU64,
    /// The thread is in a call that is a cancellation point: the address of its
    /// cancellation flag in the C library (0: it is not).
    cancel: AtomicU64,
}

/// A `Wake` (its address): poked by a `notify`.
pub(crate) const SLEEP_WAKE: u64 = 1;
/// A notification (its capability): signalled with the bit that means "look again".
pub(crate) const SLEEP_NTF: u64 = 2;
/// A futex word of the C library's (its address): woken, on a best effort.
pub(crate) const SLEEP_FUTEX: u64 = 3;

impl Thread {
    fn locked<T>(&self, f: impl FnOnce() -> T) -> T {
        while self.sleep_lock.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        let r = f();
        self.sleep_lock.store(false, Ordering::Release);
        r
    }

    /// Wake it from the sleep it registered, if any.
    fn poke(&self) {
        self.locked(|| {
            let on = self.sleep_on.load(Ordering::Relaxed);
            match self.sleep_kind.load(Ordering::Relaxed) {
                // SAFETY: the sleeper keeps the `Wake` alive until it has taken its
                // registration back, which it does under this lock.
                SLEEP_WAKE => unsafe { &*(on as *const Wake) }.notify(),
                SLEEP_NTF => drop(prism_rt::ipc::signal(on as prism_abi::CapSlot, crate::local::BIT_WAKE)),
                SLEEP_FUTEX => drop(thread::futex_wake(0, on, u32::MAX)),
                _ => {}
            }
        })
    }
}

/// The calling thread is about to sleep on something; dropped when it is awake again.
pub(crate) struct Sleeping(&'static Thread);

/// Say what the calling thread will sleep on. After this, and before sleeping, it looks
/// at `waiting()`: a signal that arrives later pokes what was named here.
pub(crate) fn sleeping(kind: u64, on: u64) -> Sleeping {
    let t = me();
    t.locked(|| {
        t.sleep_on.store(on, Ordering::Relaxed);
        t.sleep_kind.store(kind, Ordering::Relaxed);
    });
    Sleeping(t)
}

impl Drop for Sleeping {
    fn drop(&mut self) {
        self.0.locked(|| self.0.sleep_kind.store(0, Ordering::Relaxed));
    }
}

static THREADS: [Thread; prism_abi::MAX_THREADS_PER_PROCESS as usize] =
    [const { Thread { mask: AtomicU64::new(0), pending: AtomicU64::new(0), alt_base: AtomicU64::new(0), alt_size: AtomicU64::new(0), resume: AtomicU64::new(0), sleep_lock: core::sync::atomic::AtomicBool::new(false), sleep_kind: AtomicU64::new(0), sleep_on: AtomicU64::new(0), live: core::sync::atomic::AtomicBool::new(false), depth: AtomicU64::new(0), cancel: AtomicU64::new(0) } }; prism_abi::MAX_THREADS_PER_PROCESS as usize];
/// Signals for the process: any thread that does not block one takes it.
static PROCESS: AtomicU64 = AtomicU64::new(0);
/// Bumped whenever a signal is made pending: `sigsuspend` and `sigtimedwait` sleep on it.
static ARRIVED: Wake = Wake::new();

static TIMER_STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// In a forked child (`fork.rs`): its one thread is the copy of the parent's thread
/// `index` and has that thread's mask, alternate stack and depth in the library; no
/// signal is pending for it, no timer runs, and the other threads are not there. The
/// handlers stay as they were.
pub(crate) fn after_fork(index: u64) {
    let from = &THREADS[index as usize % THREADS.len()];
    let (mask, alt_base, alt_size, depth) = (from.mask.load(Ordering::Acquire), from.alt_base.load(Ordering::Acquire), from.alt_size.load(Ordering::Acquire), from.depth.load(Ordering::Acquire));
    for t in &THREADS {
        t.mask.store(0, Ordering::Release);
        t.pending.store(0, Ordering::Release);
        t.alt_size.store(0, Ordering::Release);
        t.resume.store(0, Ordering::Release);
        t.sleep_lock.store(false, Ordering::Release);
        t.sleep_kind.store(0, Ordering::Release);
        t.live.store(false, Ordering::Release);
        t.depth.store(0, Ordering::Release);
        t.cancel.store(0, Ordering::Release);
    }
    let t = me();
    t.mask.store(mask, Ordering::Release);
    t.alt_base.store(alt_base, Ordering::Release);
    t.alt_size.store(alt_size, Ordering::Release);
    t.depth.store(depth, Ordering::Release);
    t.live.store(true, Ordering::Release);
    PROCESS.store(0, Ordering::Release);
    // SAFETY: the one thread of a new process; a lock its copy shows held is nobody's.
    unsafe {
        ACTIONS.force_unlock();
        ITIMER.force_unlock();
    }
    *ITIMER.lock() = (0, 0);
    TIMER_STARTED.store(false, Ordering::Release);
    // (The kernel keeps a process's fault handler with the process: this one has none yet.)
    last_resort();
    if thread::set_fault_handler(Some(fault_entry)).is_err() {
        dprintln!("prism-posix: no fault handler in a forked child: a fault ends its thread without a signal");
    }
}

fn me() -> &'static Thread {
    &THREADS[prism_rt::thread_block().thread_index as usize % THREADS.len()]
}

/// A new thread starts with its maker's mask and nothing pending (its index may have been
/// another thread's before).
pub(crate) fn thread_started(index: u64, mask: u64) {
    let t = &THREADS[index as usize % THREADS.len()];
    t.mask.store(mask, Ordering::Release);
    t.pending.store(0, Ordering::Release);
    t.alt_size.store(0, Ordering::Release);
    t.resume.store(0, Ordering::Release);
    t.depth.store(0, Ordering::Release);
    t.cancel.store(0, Ordering::Release);
    t.live.store(true, Ordering::Release);
}

/// The calling thread ends.
pub(crate) fn thread_ended() {
    me().live.store(false, Ordering::Release);
}

/// Every live thread's signal state, to the kernel log (a stuck test asks for it).
pub(crate) fn dump() {
    prism_rt::dprintln!("prism-posix: signals: process pending {:#x}; asked by thread {}", PROCESS.load(Ordering::Acquire), prism_rt::thread_block().thread_index + 1);
    for (i, t) in THREADS.iter().enumerate().filter(|(_, t)| t.live.load(Ordering::Acquire)) {
        prism_rt::dprintln!(
            "prism-posix: signals: thread {}: mask {:#x} pending {:#x} depth {} asleep on {} ({:#x}) resume {:#x} cancel point {:#x}",
            i + 1,
            t.mask.load(Ordering::Acquire),
            t.pending.load(Ordering::Acquire),
            t.depth.load(Ordering::Acquire),
            t.sleep_kind.load(Ordering::Acquire),
            t.sleep_on.load(Ordering::Acquire),
            t.resume.load(Ordering::Acquire),
            t.cancel.load(Ordering::Acquire)
        );
    }
}

/// The calling thread enters (`flag`: the address of its cancellation flag) or leaves (0)
/// a call that is a cancellation point.
pub(crate) fn cancel_point(flag: u64) {
    me().cancel.store(flag, Ordering::Release);
}

/// Is the calling thread at a cancellation point and cancelled?
pub(crate) fn cancelled() -> bool {
    let flag = me().cancel.load(Ordering::Acquire);
    // SAFETY: the thread's own flag in its C library thread block, alive while it runs.
    flag != 0 && unsafe { core::ptr::read_volatile(flag as *const i32) } != 0
}

/// The calling thread enters a call into this library, and leaves it.
pub(crate) fn enter() {
    me().depth.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn leave() {
    me().depth.fetch_sub(1, Ordering::Relaxed);
}

/// Have the kernel interrupt a thread (not the caller: it is in a call and looks at its
/// signals at the call's edge).
fn interrupt(index: usize) {
    if index as u64 != prism_rt::thread_block().thread_index {
        let _ = thread::interrupt(index as u64);
    }
}

pub(crate) fn mask() -> u64 {
    me().mask.load(Ordering::Acquire)
}

// --- making a signal pending ---------------------------------------------------------------------

/// A signal for the process (`kill` of itself, from its parent, SIGCHLD).
pub fn send_process(sig: u32) {
    if (1..NSIG as u32).contains(&sig) {
        PROCESS.fetch_or(bit(sig), Ordering::AcqRel);
        ARRIVED.notify();
        // Every thread asleep in a call that would take it: one will, the others go
        // back to sleep.
        for t in THREADS.iter() {
            if t.sleep_kind.load(Ordering::Relaxed) != 0 && t.mask.load(Ordering::Relaxed) & bit(sig) == 0 {
                t.poke();
            }
        }
        // And one thread that lets the signal in is interrupted, whatever it is doing:
        // the caller itself if it does (it takes the signal at this call's edge).
        let open = |t: &Thread| t.live.load(Ordering::Relaxed) && t.mask.load(Ordering::Relaxed) & bit(sig) == 0;
        let own = prism_rt::thread_block().thread_index as usize % THREADS.len();
        if !open(&THREADS[own]) {
            // (Taking turns, so that one thread does not take every signal of a timer.)
            static TURN: AtomicU64 = AtomicU64::new(0);
            let from = TURN.fetch_add(1, Ordering::Relaxed) as usize;
            if let Some(index) = (0..THREADS.len()).map(|k| (from + k) % THREADS.len()).find(|&i| open(&THREADS[i])) {
                interrupt(index);
            }
        }
    }
}

/// A signal for one thread (`pthread_kill`, `raise`, SIGPIPE for the writer).
pub fn send_thread(tid: i64, sig: u32) -> R {
    if !(1..=THREADS.len() as i64).contains(&tid) {
        return Err(ESRCH);
    }
    if sig != 0 {
        THREADS[tid as usize - 1].pending.fetch_or(bit(sig), Ordering::AcqRel);
        ARRIVED.notify();
        THREADS[tid as usize - 1].poke();
        interrupt(tid as usize - 1);
    }
    Ok(0)
}

pub fn send_self(sig: u32) {
    let _ = send_thread(crate::thread::tid(), sig);
}

/// From the thread that listens to procd (`proc.rs`), which no handler ever runs on: a
/// signal for the process arrived from outside. One whose action is to end the program
/// ends it here and now, whatever its threads are doing; any other waits for a thread to
/// reach a library call.
pub(crate) fn from_outside(sig: u32) {
    if !(1..NSIG as u32).contains(&sig) {
        return;
    }
    let handler = ACTIONS.lock()[sig as usize].handler;
    if handler == SIG_DFL && IGNORED_BY_DEFAULT & bit(sig) == 0 {
        terminate(sig, "");
    }
    send_process(sig);
}

// --- the calls -------------------------------------------------------------------------------------

/// `rt_sigaction(sig, act, old)`: musl's `struct k_sigaction` is the handler, the flags,
/// a restorer (unused: a handler returns into this library) and the mask.
pub fn sigaction(sig: i64, act: i64, old: i64) -> R {
    if !(1..NSIG as i64).contains(&sig) {
        return Err(EINVAL);
    }
    let word = |b: &[u8], i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    // (The caller's memory is read before the lock is taken: the fault handler takes it.)
    let new = match act {
        0 => None,
        _ if UNMASKABLE & bit(sig as u32) != 0 => return Err(EINVAL),
        _ => {
            // SAFETY: the C library's `struct k_sigaction`.
            let b = unsafe { bytes(act, 32)? };
            Some(Action { handler: word(b, 0), flags: word(b, 1), mask: word(b, 3) & !UNMASKABLE })
        }
    };
    let before = {
        let mut actions = ACTIONS.lock();
        let before = actions[sig as usize];
        if let Some(new) = new {
            actions[sig as usize] = new;
        }
        before
    };
    if old != 0 {
        // SAFETY: as above.
        let b = unsafe { bytes_mut(old, 32)? };
        for (i, v) in [before.handler, before.flags, 0, before.mask].into_iter().enumerate() {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
    }
    Ok(0)
}

/// `rt_sigprocmask(how, set, old)`: the calling thread's mask.
pub fn sigprocmask(how: i64, set: i64, old: i64) -> R {
    let t = me();
    let before = t.mask.load(Ordering::Acquire);
    if set != 0 {
        // SAFETY: the C library's 8-byte signal set.
        let set = u64::from_le_bytes(unsafe { bytes(set, 8)? }.try_into().unwrap());
        let new = match how {
            0 => before | set,
            1 => before & !set,
            2 => set,
            _ => return Err(EINVAL),
        };
        t.mask.store(new & !UNMASKABLE, Ordering::Release);
    }
    if old != 0 {
        // SAFETY: as above.
        unsafe { bytes_mut(old, 8)? }.copy_from_slice(&before.to_le_bytes());
    }
    Ok(0)
}

/// `rt_sigpending(set)`: what is pending for the thread and blocked by it.
pub fn sigpending(set: i64) -> R {
    let t = me();
    let pending = (t.pending.load(Ordering::Acquire) | PROCESS.load(Ordering::Acquire)) & t.mask.load(Ordering::Acquire);
    // SAFETY: the C library's signal set.
    unsafe { bytes_mut(set, 8)? }.copy_from_slice(&pending.to_le_bytes());
    Ok(0)
}

fn on_alt_stack(t: &Thread, sp: u64) -> bool {
    let (base, size) = (t.alt_base.load(Ordering::Acquire), t.alt_size.load(Ordering::Acquire));
    size != 0 && (base..base + size).contains(&sp)
}

fn stack_pointer() -> u64 {
    let sp: u64;
    // SAFETY: reads a register.
    unsafe { asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags)) };
    sp
}

/// `sigaltstack(new, old)`: `stack_t` is the address, flags (an int) and the size.
pub fn sigaltstack(new: i64, old: i64) -> R {
    let t = me();
    let (base, size) = (t.alt_base.load(Ordering::Acquire), t.alt_size.load(Ordering::Acquire));
    let on = on_alt_stack(t, stack_pointer());
    if new != 0 {
        if on {
            return Err(EPERM);
        }
        // SAFETY: the C library's `stack_t`.
        let b = unsafe { bytes(new, 24)? };
        let (sp, flags, len) = (u64::from_le_bytes(b[..8].try_into().unwrap()), u32::from_le_bytes(b[8..12].try_into().unwrap()) as u64, u64::from_le_bytes(b[16..].try_into().unwrap()));
        if flags & SS_DISABLE != 0 {
            t.alt_size.store(0, Ordering::Release);
        } else if flags != 0 {
            return Err(EINVAL);
        } else if len < MINSIGSTKSZ {
            return Err(ENOMEM);
        } else {
            t.alt_base.store(sp, Ordering::Release);
            t.alt_size.store(len, Ordering::Release);
        }
    }
    if old != 0 {
        // SAFETY: as above.
        let b = unsafe { bytes_mut(old, 24)? };
        b.fill(0);
        b[..8].copy_from_slice(&base.to_le_bytes());
        b[8..12].copy_from_slice(&((if size == 0 { SS_DISABLE } else if on { SS_ONSTACK } else { 0 }) as u32).to_le_bytes());
        b[16..].copy_from_slice(&size.to_le_bytes());
    }
    Ok(0)
}

/// `rt_sigsuspend(mask)` and `pause` (no mask given): sleep until a handler has run.
pub fn sigsuspend(set: i64) -> R {
    let t = me();
    let before = t.mask.load(Ordering::Acquire);
    if set != 0 {
        // SAFETY: the C library's signal set.
        let set = u64::from_le_bytes(unsafe { bytes(set, 8)? }.try_into().unwrap());
        t.mask.store(set & !UNMASKABLE, Ordering::Release);
    }
    loop {
        let seen = ARRIVED.version();
        // The handler runs with the temporary mask in place; the old one is what it
        // returns to.
        if run_pending(Some(before)).0 {
            return Err(EINTR);
        }
        ARRIVED.sleep_plain(seen, 0);
    }
}

/// `rt_sigtimedwait(set, info, timeout)`: take a pending signal of `set` without running
/// its handler.
pub fn sigtimedwait(set: i64, info: i64, timeout: i64) -> R {
    // SAFETY: the C library's signal set.
    let set = u64::from_le_bytes(unsafe { bytes(set, 8)? }.try_into().unwrap()) & !UNMASKABLE;
    let until = match timeout {
        0 => None,
        at => {
            // SAFETY: the C library's `struct timespec`.
            let b = unsafe { bytes(at, 16)? };
            let (sec, nsec) = (i64::from_le_bytes(b[..8].try_into().unwrap()), i64::from_le_bytes(b[8..].try_into().unwrap()));
            if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                return Err(EINVAL);
            }
            Some(prism_rt::sys::uptime_us() + sec as u64 * 1_000_000 + nsec as u64 / 1000)
        }
    };
    let t = me();
    loop {
        let seen = ARRIVED.version();
        if let Some(sig) = take(&t.pending, set).or_else(|| take(&PROCESS, set)) {
            if info != 0 {
                // SAFETY: the C library's `siginfo_t`.
                let b = unsafe { bytes_mut(info, 128)? };
                b.fill(0);
                b[..4].copy_from_slice(&sig.to_le_bytes());
            }
            return Ok(sig as i64);
        }
        let left = match until {
            None => 0,
            Some(at) => match at.checked_sub(prism_rt::sys::uptime_us()) {
                Some(left) if left > 0 => left,
                _ => return Err(EAGAIN),
            },
        };
        ARRIVED.sleep_plain(seen, left);
    }
}

// --- running handlers --------------------------------------------------------------------------------

/// Take the lowest signal of `set` out of a pending word.
fn take(pending: &AtomicU64, set: u64) -> Option<u32> {
    loop {
        let now = pending.load(Ordering::Acquire);
        let ready = now & set;
        if ready == 0 {
            return None;
        }
        let low = ready & ready.wrapping_neg();
        if pending.compare_exchange(now, now & !low, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            return Some(low.trailing_zeros() + 1);
        }
    }
}

/// Is a signal waiting that the calling thread would take now?
pub fn waiting() -> bool {
    let t = me();
    (t.pending.load(Ordering::Relaxed) | PROCESS.load(Ordering::Relaxed)) & !t.mask.load(Ordering::Relaxed) != 0
}

/// The program ends with `sig` as its wait status.
global_asm!(
    // Where the kernel sends a thread whose fault could not be handed to `fault_entry`
    // (`Syscall::FaultLast`, K10): its stack cannot grow for want of memory, or it
    // faulted inside the handler. No stack and no register is used: the process is
    // ended as a whole (`ProcDestroy` on itself), then this thread if that came back.
    // Nothing is closed or synced and procd is told nothing, as for a kill: the program
    // ends by SIGKILL to whoever waits for it. The kernel has said why on the console.
    ".global __prism_fault_last",
    "__prism_fault_last:",
    "mov eax, {destroy}",
    "mov edi, {this}",
    "syscall",
    "mov eax, {exit}",
    "syscall",
    "ud2",
    destroy = const prism_abi::Syscall::ProcDestroy as u32,
    this = const prism_abi::slots::SELF_PROCESS,
    exit = const prism_abi::Syscall::ThreadExit as u32,
);

unsafe extern "C" {
    fn __prism_fault_last();
}

/// Name `__prism_fault_last` to the kernel (a new process, and a forked child, has none).
fn last_resort() {
    let _ = thread::set_fault_last(__prism_fault_last as *const () as usize as u64);
}

/// The frame pointer of the code a fatal fault interrupted (0: the end is not by a fault).
static FAULT_FP: AtomicU64 = AtomicU64::new(0);

fn terminate(sig: u32, detail: &str) -> ! {
    const NAMES: [&str; 16] = ["", "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGBUS", "SIGFPE", "SIGKILL", "SIGUSR1", "SIGSEGV", "SIGUSR2", "SIGPIPE", "SIGALRM", "SIGTERM"];
    // An abort says nothing of where it came from: the return addresses up the stack,
    // as far as frame pointers lead (code built without them ends the walk or misleads).
    let mut trail = [0u8; 16 * 19];
    let mut used = 0;
    // A fault's walk starts at the frame pointer the faulting code had.
    let from = FAULT_FP.load(Ordering::Acquire);
    if sig == 6 || from != 0 {
        use core::fmt::Write;
        let mut fp: u64 = from & !1;
        if from == 0 {
            // SAFETY: reads a register.
            unsafe { asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack, preserves_flags)) };
        }
        let mut s = Text(&mut trail, 0);
        for _ in 0..16 {
            // Two readable words at the frame pointer, in this process's own memory.
            if fp == 0 || fp % 8 != 0 || prism_rt::mem::query(0, fp & !0xFFF).is_err() || prism_rt::mem::query(0, (fp + 15) & !0xFFF).is_err() {
                break;
            }
            // SAFETY: the two words were just found mapped.
            let (next, ret) = unsafe { ((fp as *const u64).read(), ((fp + 8) as *const u64).read()) };
            let _ = write!(s, " {ret:#x}");
            if next <= fp {
                break;
            }
            fp = next;
        }
        used = s.1;
    }
    let trail = core::str::from_utf8(&trail[..used]).unwrap_or("");
    let called = if trail.is_empty() { "" } else { "; called from" };
    match NAMES.get(sig as usize) {
        Some(name) if !trail.is_empty() => dprintln!("prism-posix: the program ends by {name}{detail}{called}{trail}"),
        Some(name) => dprintln!("prism-posix: the program ends by {name}{detail}"),
        None => dprintln!("prism-posix: the program ends by signal {sig}{detail}"),
    }
    crate::end(sig as u64 & 0x7f)
}

global_asm!(
    // prism_call_on(stack top, f, a, b, c): f(a, b, c) on another stack.
    ".global __prism_call_on",
    "__prism_call_on:",
    "push rbp",
    "mov rbp, rsp",
    "mov rsp, rdi",
    "and rsp, -16",
    "mov rax, rsi",
    "mov rdi, rdx",
    "mov rsi, rcx",
    "mov rdx, r8",
    "call rax",
    "mov rsp, rbp",
    "pop rbp",
    "ret",
);

unsafe extern "C" {
    fn __prism_call_on(stack: u64, f: u64, a: u64, b: u64, c: u64);
}

/// `ucontext_t` (musl, x86_64): 936 bytes; the words this fills.
const UC_BYTES: usize = 936;
const UC_STACK: usize = 16;
const UC_GREGS: usize = 40;
const UC_FPREGS: usize = 224;
const UC_SIGMASK: usize = 296;
/// musl's order of `gregs`, as indexes into the kernel's fault frame.
const GREGS: [usize; 18] = [f::R8, f::R9, f::R10, f::R11, f::R12, f::R13, f::R14, f::R15, f::RDI, f::RSI, f::RBP, f::RBX, f::RDX, f::RAX, f::RCX, f::RSP, f::RIP, f::RFLAGS];

/// Where RBP, RSP and RIP are in `gregs`.
const GREG_RBP: usize = 10;
const GREG_RSP: usize = 15;
const GREG_RIP: usize = 16;

#[repr(C, align(16))]
struct Context([u8; UC_BYTES]);

/// Call `action`'s handler for `sig`: the mask it asks for while it runs, the alternate
/// stack if it asks for that, then the mask in the context it leaves (`old`, unless the
/// handler changed it).
fn call_handler(t: &Thread, sig: u32, action: Action, old: u64, info: &mut [u8; 128], uc: &mut Context) {
    let during = old | action.mask | if action.flags & SA_NODEFER != 0 { 0 } else { bit(sig) };
    t.mask.store(during & !UNMASKABLE, Ordering::Release);
    info[..4].copy_from_slice(&sig.to_le_bytes());
    let (base, size) = (t.alt_base.load(Ordering::Acquire), t.alt_size.load(Ordering::Acquire));
    let on = on_alt_stack(t, stack_pointer());
    uc.0[UC_STACK..UC_STACK + 8].copy_from_slice(&base.to_le_bytes());
    uc.0[UC_STACK + 8..UC_STACK + 12].copy_from_slice(&((if size == 0 { SS_DISABLE } else if on { SS_ONSTACK } else { 0 }) as u32).to_le_bytes());
    uc.0[UC_STACK + 16..UC_STACK + 24].copy_from_slice(&size.to_le_bytes());
    uc.0[UC_SIGMASK..UC_SIGMASK + 8].copy_from_slice(&old.to_le_bytes());
    let args = (sig as u64, info.as_mut_ptr() as u64, uc.0.as_mut_ptr() as u64);
    if action.flags & SA_ONSTACK != 0 && size != 0 && !on {
        // SAFETY: the program's handler, on the stack it named for handlers.
        unsafe { __prism_call_on(base + size, action.handler, args.0, args.1, args.2) };
    } else {
        // SAFETY: the program's handler: `void (*)(int, siginfo_t *, void *)`.
        let handler: extern "C" fn(u64, u64, u64) = unsafe { core::mem::transmute(action.handler) };
        handler(args.0, args.1, args.2);
    }
    let after = u64::from_le_bytes(uc.0[UC_SIGMASK..UC_SIGMASK + 8].try_into().unwrap());
    t.mask.store(after & !UNMASKABLE, Ordering::Release);
}

/// The action for `sig`, taken as a delivery takes it (SA_RESETHAND).
///
/// Handlers are run with the thread outside the library (at a call's edge, or from an
/// interrupt), so an interrupt for another signal may arrive at any instruction here,
/// and its handlers would come back to this function on the same thread. The lock is
/// therefore held as inside a call (`enter`): an interrupt that arrives meanwhile is put
/// off (`fault_entry` asks for it again and returns). Without that, a thread interrupted
/// while it held the lock spun on it for ever in its own handler, and every other thread
/// behind it at its next signal (found with `c-signal-check stress`, 4 CPUs).
fn action_for(sig: u32) -> Action {
    enter();
    let action = {
        let mut actions = ACTIONS.lock();
        let action = actions[sig as usize];
        if action.flags & SA_RESETHAND != 0 && action.handler > SIG_IGN {
            actions[sig as usize] = Action { handler: SIG_DFL, flags: 0, mask: 0 };
        }
        action
    };
    leave();
    action
}

/// Run what is pending and not blocked for the calling thread. `old`: the mask a handler
/// returns to when it is not the current one (`sigsuspend`). Returns (a handler ran,
/// every handler that ran asked for interrupted calls to be restarted).
pub fn run_pending(old: Option<u64>) -> (bool, bool) {
    run_pending_at(old, None)
}

/// `run_pending` with what the handlers are told of the interrupted code: `frame` is the
/// kernel's frame when the thread was interrupted in its own code. At a call's edge
/// there is none, and the context says where the thread is: in this function, with the
/// stack and frame pointers it has here (a sampling profiler reads the three and walks
/// from them; all zero sent V8's into address 0).
fn run_pending_at(old: Option<u64>, frame: Option<&[u64]>) -> (bool, bool) {
    let t = me();
    let (mut ran, mut restart) = (false, true);
    loop {
        let open = !t.mask.load(Ordering::Acquire);
        let Some(sig) = take(&t.pending, open).or_else(|| take(&PROCESS, open)) else { break };
        let action = action_for(sig);
        match action.handler {
            SIG_IGN => {}
            SIG_DFL if IGNORED_BY_DEFAULT & bit(sig) != 0 => {}
            SIG_DFL => terminate(sig, ""),
            _ => {
                let mut info = [0u8; 128];
                let mut uc = Context([0; UC_BYTES]);
                let mut greg = |i: usize, v: u64| uc.0[UC_GREGS + i * 8..UC_GREGS + i * 8 + 8].copy_from_slice(&v.to_le_bytes());
                match frame {
                    Some(w) => GREGS.iter().enumerate().for_each(|(i, r)| greg(i, w[*r])),
                    None => {
                        let fp: u64;
                        // SAFETY: reads a register.
                        unsafe { asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack, preserves_flags)) };
                        greg(GREG_RBP, fp);
                        greg(GREG_RSP, stack_pointer());
                        greg(GREG_RIP, run_pending_at as *const () as usize as u64);
                    }
                }
                let back = old.unwrap_or_else(|| t.mask.load(Ordering::Acquire));
                call_handler(t, sig, action, back, &mut info, &mut uc);
                ran = true;
                restart &= action.flags & SA_RESTART != 0;
                if old.is_some() {
                    // The temporary mask has done its work: one handler, then back.
                    break;
                }
            }
        }
    }
    (ran, restart)
}

// --- faults --------------------------------------------------------------------------------------------

/// The signal a CPU exception is, and its `si_code`.
fn fault_signal(vector: u64, error: u64) -> (u32, i32) {
    match vector {
        0 => (SIGFPE, 1),   // FPE_INTDIV
        16 | 19 => (SIGFPE, 6), // FPE_FLTINV: an unmasked x87 or SSE exception
        6 => (SIGILL, 2),   // ILL_ILLOPN
        3 | 1 => (SIGTRAP, 1),
        // `int3` in a program: the kernel's breakpoint entry is not open to programs, so
        // the CPU reports a general-protection fault that names the entry (3 << 3 | 2).
        // V8 and others end themselves this way on a fatal error.
        13 if error == 0x1a => (SIGTRAP, 1),
        17 => (SIGBUS, 1),  // BUS_ADRALN
        // A page fault: nothing mapped there, or the access is not allowed.
        14 => (SIGSEGV, if error & f::ERROR_PRESENT != 0 { 2 } else { 1 }),
        _ => (SIGSEGV, 0x80), // SI_KERNEL: general protection and the rest
    }
}

/// Do the CPU and the kernel keep the registers with XSAVE (AVX and all), or FXSAVE?
fn has_xsave() -> bool {
    // CPUID leaf 1, ECX bit 27: OSXSAVE.
    core::arch::x86_64::__cpuid(1).ecx & (1 << 27) != 0
}

#[repr(C, align(64))]
struct Registers([u8; 4096]);

/// Where the kernel enters a faulting thread (`FaultHandler`), on that thread's own stack
/// below what it was using.
extern "C" fn fault_entry(frame: *mut u64) -> ! {
    let t = me();
    // `dispatch` is done: its deliberate fault is how it asks for the interrupted
    // registers back.
    let resume = t.resume.swap(0, Ordering::AcqRel);
    if resume != 0 {
        thread::fault_return(resume as *mut u64);
    }
    // SAFETY: the kernel's frame (`prism_abi::fault::WORDS` words).
    let w = unsafe { core::slice::from_raw_parts(frame, f::WORDS) };
    if w[f::VECTOR] == f::INTERRUPT {
        // Not a fault: another thread asked for this one to be interrupted, for a signal.
        if !waiting() {
            thread::fault_return(frame);
        }
        if t.depth.load(Ordering::Relaxed) != 0 {
            // Inside a call into this library: its edge handles the signal. Asked for
            // again, so that a futex wait the call may be about to make does not begin.
            let _ = thread::interrupt(prism_rt::thread_block().thread_index);
            thread::fault_return(frame);
        }
        // In the program's own code: its handlers run now, below the interrupted stack.
        let mut jump = [0u64; f::WORDS];
        jump.copy_from_slice(w);
        jump[f::RIP] = dispatch as *const () as usize as u64;
        jump[f::RSP] = ((frame as u64 - 64) & !15) - 8;
        jump[f::RDI] = frame as u64;
        thread::fault_return(jump.as_mut_ptr());
    }
    let (sig, _) = fault_signal(w[f::VECTOR], w[f::ERROR]);
    let action = ACTIONS.lock()[sig as usize];
    // No handler, or the signal is blocked or ignored: a fault cannot be waited out.
    if action.handler <= SIG_IGN || t.mask.load(Ordering::Acquire) & bit(sig) != 0 {
        let mut detail = [0u8; 480];
        let text = {
            use core::fmt::Write;
            let mut s = Text(&mut detail, 0);
            let _ = write!(s, " (exception {} at {:#x}, address {:#x})", w[f::VECTOR], w[f::RIP], w[f::ADDRESS]);
            // A page of the mapping arena that was to be given at this touch, with the
            // budget used up: the program is out of memory, which the bare fault does not
            // say. (Whether the address is mapped is not looked up: the file state's lock
            // may be held by the thread that faulted.)
            let left = prism_rt::mem::pool_remaining().ok().map(|p| p * 4).filter(|k| *k < 256);
            if let Some(left) = left {
                if w[f::VECTOR] == 14 && w[f::ERROR] & f::ERROR_PRESENT == 0 && crate::mm::lazy_at(w[f::ADDRESS]) {
                    let _ = write!(s, ": out of memory (the budget has {left} KiB left; memory mapped by the program itself is given at the first touch)");
                } else {
                    // Not the touch of a page that could not be given, but most likely
                    // what followed an allocation that failed (a null pointer used, the
                    // program's own fatal-error exit).
                    let _ = write!(s, ": the budget has {left} KiB left, so probably out of memory");
                }
            }
            // What the code had in hand: enough to tell a null pointer from a wild one and,
            // with the word at the stack's top (the caller, in a function without a frame),
            // where it came from.
            let top = if w[f::RSP] % 8 == 0 && prism_rt::mem::query(0, w[f::RSP] & !0xFFF).is_ok() {
                // SAFETY: the page was just found mapped.
                unsafe { (w[f::RSP] as *const u64).read() }
            } else {
                0
            };
            let _ = write!(s, "; code {:#x} rsp {:#x} rbp {:#x} rax {:#x} rdi {:#x} rsi {:#x} rdx {:#x} rcx {:#x} stack top {:#x}",
                w[f::ERROR], w[f::RSP], w[f::RBP], w[f::RAX], w[f::RDI], w[f::RSI], w[f::RDX], w[f::RCX], top);
            s.1
        };
        FAULT_FP.store(w[f::RBP] | 1, Ordering::Release);
        terminate(sig, core::str::from_utf8(&detail[..text]).unwrap_or(""));
    }
    // Answer the kernel with a jump into `dispatch`, on the alternate stack if the action
    // asks for it and the thread is not on it already, else right below this frame.
    let (base, size) = (t.alt_base.load(Ordering::Acquire), t.alt_size.load(Ordering::Acquire));
    let top = if action.flags & SA_ONSTACK != 0 && size != 0 && !on_alt_stack(t, w[f::RSP]) { base + size } else { frame as u64 };
    let mut jump = [0u64; f::WORDS];
    jump.copy_from_slice(w);
    jump[f::RIP] = dispatch as *const () as usize as u64;
    // As a function is entered: 16-byte aligned before the return address.
    jump[f::RSP] = ((top - 64) & !15) - 8;
    jump[f::RDI] = frame as u64;
    thread::fault_return(jump.as_mut_ptr())
}

struct Text<'a>(&'a mut [u8], usize);

impl core::fmt::Write for Text<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.0.len() - self.1);
        self.0[self.1..self.1 + n].copy_from_slice(&s.as_bytes()[..n]);
        self.1 += n;
        Ok(())
    }
}

/// A fault's handler, run as ordinary code of the thread: `frame` is what the kernel
/// saved of the interrupted code.
extern "C" fn dispatch(frame: *mut u64) -> ! {
    let t = me();
    // SAFETY: the kernel's frame, still on the interrupted stack.
    let w = unsafe { core::slice::from_raw_parts_mut(frame, f::WORDS) };
    let (sig, code) = fault_signal(w[f::VECTOR], w[f::ERROR]);
    // The interrupted code's SSE and AVX registers: the handler is compiled C and may
    // use them all.
    let mut regs = Registers([0; 4096]);
    let xsave = has_xsave();
    // SAFETY: a zeroed, 64-byte aligned area large enough for x87, SSE and AVX state.
    unsafe {
        if xsave {
            asm!("xsave64 [{}]", in(reg) regs.0.as_mut_ptr(), in("eax") u32::MAX, in("edx") u32::MAX, options(nostack));
        } else {
            asm!("fxsave64 [{}]", in(reg) regs.0.as_mut_ptr(), options(nostack));
        }
    }
    if w[f::VECTOR] == f::INTERRUPT {
        // An interrupt for signals (`fault_entry`): what is pending for this thread runs
        // here, as at a call's edge, and the interrupted code goes on. The handlers see
        // the interrupted code's registers (they cannot change them: the frame is not
        // read back).
        run_pending_at(None, Some(&*w));
        // SAFETY: the area saved above.
        unsafe {
            if xsave {
                asm!("xrstor64 [{}]", in(reg) regs.0.as_ptr(), in("eax") u32::MAX, in("edx") u32::MAX, options(nostack));
            } else {
                asm!("fxrstor64 [{}]", in(reg) regs.0.as_ptr(), options(nostack));
            }
        }
        t.resume.store(frame as u64, Ordering::Release);
        // SAFETY: as at the end of this function.
        unsafe { asm!("ud2", options(noreturn)) }
    }
    let mut info = [0u8; 128];
    info[8..12].copy_from_slice(&code.to_le_bytes());
    info[16..24].copy_from_slice(&w[f::ADDRESS].to_le_bytes());
    let mut uc = Context([0; UC_BYTES]);
    for (i, r) in GREGS.iter().enumerate() {
        uc.0[UC_GREGS + i * 8..UC_GREGS + i * 8 + 8].copy_from_slice(&w[*r].to_le_bytes());
    }
    // ERR, TRAPNO and CR2, where Linux has them.
    for (i, v) in [(19, w[f::ERROR]), (20, w[f::VECTOR]), (22, w[f::ADDRESS])] {
        uc.0[UC_GREGS + i * 8..UC_GREGS + i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    uc.0[UC_FPREGS..UC_FPREGS + 8].copy_from_slice(&(regs.0.as_ptr() as u64).to_le_bytes());
    let action = action_for(sig);
    if action.handler <= SIG_IGN {
        terminate(sig, "");
    }
    let old = t.mask.load(Ordering::Acquire);
    call_handler(t, sig, action, old, &mut info, &mut uc);
    // The handler may have changed where and with what the code goes on.
    for (i, r) in GREGS.iter().enumerate() {
        w[*r] = u64::from_le_bytes(uc.0[UC_GREGS + i * 8..UC_GREGS + i * 8 + 8].try_into().unwrap());
    }
    // SAFETY: the area saved above.
    unsafe {
        if xsave {
            asm!("xrstor64 [{}]", in(reg) regs.0.as_ptr(), in("eax") u32::MAX, in("edx") u32::MAX, options(nostack));
        } else {
            asm!("fxrstor64 [{}]", in(reg) regs.0.as_ptr(), options(nostack));
        }
    }
    t.resume.store(frame as u64, Ordering::Release);
    // SAFETY: an invalid opcode on purpose: `fault_entry` answers it with the frame.
    unsafe { asm!("ud2", options(noreturn)) }
}

// --- timers ----------------------------------------------------------------------------------------------

const SIGALRM: u32 = 14;
pub const SIGINT: u32 = 2;
/// The real-time interval timer: (when it next expires, uptime in microseconds, 0: not
/// set; its interval, 0: once).
static ITIMER: Mutex<(u64, u64)> = Mutex::new((0, 0));
static ITIMER_SET: Wake = Wake::new();

extern "C" fn timer_thread(_arg: u64) -> ! {
    loop {
        let seen = ITIMER_SET.version();
        let now = prism_rt::sys::uptime_us();
        let due = {
            let mut t = ITIMER.lock();
            let (next, interval) = *t;
            if next != 0 && now >= next {
                // (An interval that fell behind is not made up for: signals do not queue.)
                t.0 = if interval == 0 { 0 } else { (next + interval).max(now + 1) };
                None
            } else {
                Some(next)
            }
        };
        match due {
            None => from_outside(SIGALRM),
            Some(next) => ITIMER_SET.sleep_plain(seen, if next == 0 { 0 } else { next - now }),
        }
    }
}

fn timeval(b: &[u8]) -> Result<u64, i64> {
    let (sec, usec) = (i64::from_le_bytes(b[..8].try_into().unwrap()), i64::from_le_bytes(b[8..16].try_into().unwrap()));
    if sec < 0 || !(0..1_000_000).contains(&usec) {
        return Err(EINVAL);
    }
    Ok((sec as u64).saturating_mul(1_000_000).saturating_add(usec as u64))
}

/// `setitimer(which, new, old)` and `getitimer` (no `new`) on `struct itimerval`: the
/// interval, then the time until the next expiry (each seconds and microseconds). The
/// real-time timer only; the CPU-time ones are not there (ENOSYS).
pub fn itimer(which: i64, new: i64, old: i64) -> R {
    if which != 0 {
        return Err(if matches!(which, 1 | 2) { crate::ENOSYS } else { EINVAL });
    }
    let set = match new {
        0 => None,
        // SAFETY: the C library's `struct itimerval`.
        at => Some(unsafe { bytes(at, 32) }.and_then(|b| Ok((timeval(&b[..16])?, timeval(&b[16..])?)))?),
    };
    let now = prism_rt::sys::uptime_us();
    let before = {
        let mut t = ITIMER.lock();
        let before = *t;
        if let Some((interval, value)) = set {
            *t = (if value == 0 { 0 } else { now + value }, if value == 0 { 0 } else { interval });
        }
        before
    };
    if set.is_some() {
        if !TIMER_STARTED.swap(true, Ordering::AcqRel) && thread::spawn(timer_thread, 0).is_err() {
            dprintln!("prism-posix: no thread for the interval timer: SIGALRM will not come");
        }
        ITIMER_SET.notify();
    }
    if old != 0 {
        let left = if before.0 == 0 { 0 } else { before.0.saturating_sub(now).max(1) };
        // SAFETY: as above.
        let b = unsafe { bytes_mut(old, 32)? };
        for (i, v) in [before.1 / 1_000_000, before.1 % 1_000_000, left / 1_000_000, left % 1_000_000].into_iter().enumerate() {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
    }
    Ok(0)
}

/// A C program's start: faults go to signals from here on.
pub fn init() {
    THREADS[0].live.store(true, Ordering::Release);
    last_resort();
    if thread::set_fault_handler(Some(fault_entry)).is_err() {
        dprintln!("prism-posix: no fault handler: a fault ends the thread it happens on, without a signal");
    }
}
