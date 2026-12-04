//! Targeted wake-ups.
//!
//! A parked Linux thread waits for one thing: a pipe or socket pair, a futex word, a child,
//! a signal, the network, or a deadline. Whoever changes that thing names the task to look
//! at again (`kick_task`), and the event thread looks at those tasks only. A change made
//! by the task being handled (a thread waking a sibling through a futex or a pipe) is
//! looked at before its syscall is answered, on the CPU that made it, without the event
//! thread at all (`take_self`). A pass over every task once a second is the safety net for
//! a wake-up nobody named, and the moment processes killed from outside are noticed.
//!
//! The previous design re-ran every parked syscall of every process on every kick, so a
//! byte through a pipe cost a pass over hundreds of threads, most of them network polls
//! that ask `netd`; with Frigate's four hundred threads the event thread never caught up
//! and the serve threads spent their time yielding to it.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use spin::Mutex;

const MAX_THREADS: usize = prism_abi::MAX_THREADS_PER_PROCESS as usize;

/// The task each of our threads is handling (by thread index), 0 for none, and since when.
static CURRENT: [AtomicU64; MAX_THREADS] = [const { AtomicU64::new(0) }; MAX_THREADS];
static SINCE: [AtomicU64; MAX_THREADS] = [const { AtomicU64::new(0) }; MAX_THREADS];
/// The syscall each thread handles (for the same diagnostics).
static DOING: [AtomicU64; MAX_THREADS] = [const { AtomicU64::new(0) }; MAX_THREADS];

/// The Linux call this thread is handling (u64::MAX: none), for diagnostics.
pub fn current_nr() -> u64 {
    DOING[me()].load(Ordering::Relaxed)
}

pub fn doing(nr: u64) {
    DOING[me()].store(nr, Ordering::Relaxed);
}

/// A step within a long request (for the same diagnostics): a static string's address.
static PHASE: [core::sync::atomic::AtomicUsize; MAX_THREADS] = [const { core::sync::atomic::AtomicUsize::new(0) }; MAX_THREADS];

pub fn phase(step: &'static str) {
    PHASE[me()].store(step as *const str as *const u8 as usize | (step.len() << 48), Ordering::Relaxed);
}

fn phase_of(i: usize) -> &'static str {
    let v = PHASE[i].load(Ordering::Relaxed);
    if v == 0 {
        return "";
    }
    let (ptr, len) = ((v & ((1 << 48) - 1)) as *const u8, v >> 48);
    // SAFETY: stored by `phase` from a static string's pointer and length.
    unsafe { core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr, len)) }
}
/// Set when the task a thread handles was kicked by that thread's own work.
/// What the task this thread handles kicked in itself (keys; see `kick_task_key`).
static SELF_KICK: [Mutex<Vec<u64>>; MAX_THREADS] = [const { Mutex::new(Vec::new()) }; MAX_THREADS];
/// Tasks named for the event thread.
/// Tasks to look at, with what changed for them (`KEY_ANY`: anything; see `kick_task_key`).
static PENDING: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// What changed, for a targeted re-check: only a parked thread whose wait involves the
/// object (or whose wait cannot be classified) is looked at again. Every pass re-checked
/// every parked thread of the task: 30 threads x 100 epoll items in Frigate's main process
/// for each event (8-12 s of the event thread's 30 s, soak 63).
pub const KEY_ANY: u64 = u64::MAX;
/// Any socket's readiness (netd's signal names no connection).
pub const KEY_NET: u64 = 4 << 60;
pub fn key_pipe(id: usize) -> u64 { 1 << 60 | id as u64 }
pub fn key_pair(id: usize) -> u64 { 2 << 60 | id as u64 }
pub fn key_eventfd(id: usize) -> u64 { 3 << 60 | id as u64 }
/// Every task (a kick without a target).
static ALL: AtomicBool = AtomicBool::new(false);
/// Deadlines noted since the event thread last looked, and the one it is armed for.
static DEADLINES: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());
static ARMED: AtomicU64 = AtomicU64::new(u64::MAX);
/// Tasks with a thread parked on the network.
static NET: Mutex<Vec<u64>> = Mutex::new(Vec::new());
/// Network signals taken so far, and the count each thread of ours saw when it began to
/// handle its task (`net_wait_new`).
static NET_SIGNALS: AtomicU64 = AtomicU64::new(0);
static NET_SEEN: [AtomicU64; MAX_THREADS] = [const { AtomicU64::new(0) }; MAX_THREADS];
/// Waits that registered after a network signal had passed them by, re-checked at once.
pub static NET_LATE: AtomicU64 = AtomicU64::new(0);

/// Counts for the periodic summary: self kicks, named kicks, kicks of every task, full
/// passes, network passes.
pub static STATS: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];

fn me() -> usize {
    (prism_rt::thread_block().thread_index as usize).min(MAX_THREADS - 1)
}

/// This thread now handles task `kpid`.
pub fn enter(kpid: u64) {
    let i = me();
    CURRENT[i].store(kpid, Ordering::Relaxed);
    SINCE[i].store(prism_rt::sys::uptime_us(), Ordering::Relaxed);
    DOING[i].store(u64::MAX, Ordering::Relaxed);
    PHASE[i].store(0, Ordering::Relaxed);
    NET_SEEN[i].store(NET_SIGNALS.load(Ordering::Acquire), Ordering::Relaxed);
    SELF_KICK[i].lock().clear();
}

/// One line per thread of ours that is handling a task: "thread i: task K for N ms".
pub fn where_are_we(now: u64) -> alloc::string::String {
    let mut s = alloc::string::String::new();
    for i in 0..MAX_THREADS {
        let k = CURRENT[i].load(Ordering::Relaxed);
        if k != 0 {
            let nr = DOING[i].load(Ordering::Relaxed);
            let what = if nr == u64::MAX { "a request" } else { crate::linux::name(nr) };
            let _ = core::fmt::Write::write_fmt(&mut s, format_args!("linuxd thread {i}: task {} in {what} ({}) for {} ms\n", if k == u64::MAX { alloc::string::String::from("(event thread)") } else { alloc::format!("{k}") }, phase_of(i), now.saturating_sub(SINCE[i].load(Ordering::Relaxed)) / 1000));
        }
    }
    s
}

/// `where_are_we` for threads in a request for over `min_us` (empty when none).
pub fn where_are_we_over(now: u64, min_us: u64) -> alloc::string::String {
    let mut s = alloc::string::String::new();
    for i in 0..MAX_THREADS {
        let k = CURRENT[i].load(Ordering::Relaxed);
        let since = SINCE[i].load(Ordering::Relaxed);
        if k != 0 && now.saturating_sub(since) >= min_us {
            let nr = DOING[i].load(Ordering::Relaxed);
            let what = if nr == u64::MAX { "a request" } else { crate::linux::name(nr) };
            let _ = core::fmt::Write::write_fmt(&mut s, format_args!("linuxd thread {i}: task {} in {what} ({}) for {} ms; ", if k == u64::MAX { alloc::string::String::from("(event thread)") } else { alloc::format!("{k}") }, phase_of(i), now.saturating_sub(since) / 1000));
        }
    }
    s
}

pub fn leave() {
    let i = me();
    let kpid = CURRENT[i].swap(0, Ordering::Relaxed);
    // A task held for 200 ms by one request: said when it ends, with what it was.
    let held = prism_rt::sys::uptime_us().saturating_sub(SINCE[i].load(Ordering::Relaxed));
    if kpid != 0 && held >= 200_000 {
        let nr = DOING[i].load(Ordering::Relaxed);
        let what = if nr == u64::MAX { "a request" } else { crate::linux::name(nr) };
        if kpid == u64::MAX {
            crate::dprintln!("linuxd: the event thread's pass took {} ms (last step: {})", held / 1000, phase_of(i));
        } else {
            crate::dprintln!("linuxd: thread {i} held task {kpid} for {} ms in {what} (last step: {})", held / 1000, phase_of(i));
        }
    }
    // What the task kicked in itself and no round re-checked (the rounds are capped): to
    // the event thread. Dropped, the object's waiter list was already taken by the kick,
    // so the parked thread waited for the once-a-second full pass.
    let left = core::mem::take(&mut *SELF_KICK[i].lock());
    if kpid != 0 && kpid != u64::MAX && !left.is_empty() {
        STATS[1].fetch_add(1, Ordering::Relaxed);
        {
            let mut p = PENDING.lock();
            for key in left {
                if !p.contains(&(kpid, key)) {
                    p.push((kpid, key));
                }
            }
        }
        signal();
    }
}

/// Keys taken by `take_self` that no round will re-check: back, for `leave`.
pub fn put_back_self(keys: Vec<u64>) {
    let mut k = SELF_KICK[me()].lock();
    for key in keys {
        if !k.contains(&key) {
            k.push(key);
        }
    }
}

/// The task this thread handles (0 outside a request).
pub fn current() -> u64 {
    CURRENT[me()].load(Ordering::Relaxed)
}

/// The task an object's waiter list gets while this thread checks another task's parked
/// thread (0: the one it handles); returns the previous setting.
static REGISTER_AS: [AtomicU64; MAX_THREADS] = [const { AtomicU64::new(0) }; MAX_THREADS];

/// Waiter registrations in 30 s that `register_as` gave another task than the one being
/// handled, and ones with no task at all (dropped): see the summary.
pub static REGISTER_ODD: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

pub fn register_as(kpid: u64) -> u64 {
    REGISTER_AS[me()].swap(kpid, Ordering::Relaxed)
}

fn signal() {
    let _ = prism_rt::ipc::signal(crate::event_ntf(), crate::BIT_KICK);
}

/// Something task `kpid` may be waiting for changed.
pub fn kick_task(kpid: u64) {
    kick_task_key(kpid, KEY_ANY);
}

/// Object `key` changed and task `kpid` may wait on it.
/// The last few thousand wake-up events (diagnostics for a wake-up only the full pass made):
/// (uptime us, task, key or keys' first, what: see `trace`).
static TRACE: Mutex<([(u64, u64, u64, u8); 4096], usize)> = Mutex::new(([(0, 0, 0, 0); 4096], 0));

/// Record a wake-up event: b'S' kick to itself, b'D' kick deferred to the waker, b'P' kick to
/// the event thread, b'W' re-check by the waker, b'E' by the event thread, b'M' from the
/// mailbox, b'B' task busy (mailbox and event thread), b'Q' busy for the event thread
/// (requeued for anything), b'F' a full pass.
pub fn trace(kpid: u64, key: u64, what: u8) {
    let mut t = TRACE.lock();
    let i = t.1 % 4096;
    t.0[i] = (prism_rt::sys::uptime_us(), kpid, key, what);
    t.1 += 1;
}

/// The traced events of task `kpid` in the last `ms` milliseconds, oldest first.
pub fn trace_of(kpid: u64, ms: u64) -> alloc::string::String {
    let now = prism_rt::sys::uptime_us();
    let t = TRACE.lock();
    let mut out = alloc::string::String::new();
    let n = t.1.min(4096);
    let mut last: Option<(u8, u64)> = None;
    let mut run = 0u32;
    for j in 0..n {
        let (at, k, key, what) = t.0[(t.1 - n + j) % 4096];
        if k == kpid && now.saturating_sub(at) <= ms * 1000 {
            if last == Some((what, key)) {
                run += 1;
                continue;
            }
            if run > 0 {
                let _ = core::fmt::Write::write_fmt(&mut out, format_args!("x{}", run + 1));
            }
            run = 0;
            last = Some((what, key));
            let _ = core::fmt::Write::write_fmt(&mut out, format_args!(" -{}ms {}{:x}", now.saturating_sub(at) / 1000, what as char, key & 0xfff));
        }
    }
    if run > 0 {
        let _ = core::fmt::Write::write_fmt(&mut out, format_args!("x{}", run + 1));
    }
    // The console line has room for the most recent events.
    if out.len() > 900 {
        let cut = out.len() - 900;
        let cut = (cut..out.len()).find(|&i| out.is_char_boundary(i)).unwrap_or(cut);
        out = alloc::format!(" ...{}", &out[cut..]);
    }
    out
}

pub fn kick_task_key(kpid: u64, key: u64) {
    if kpid == 0 {
        return;
    }
    if kpid == current() {
        trace(kpid, key, b'S');
        STATS[0].fetch_add(1, Ordering::Relaxed);
        let mut k = SELF_KICK[me()].lock();
        if !k.contains(&key) {
            // Many objects at once: anything.
            if k.len() >= 16 {
                k.clear();
                k.push(KEY_ANY);
            } else if !k.contains(&KEY_ANY) {
                k.push(key);
            }
        }
        return;
    }
    // A serve thread runs the wake-ups its call made itself, once the call's task is let go
    // (`run_deferred`): through the event thread they waited up to 2.2 s for it on busy CPUs
    // (the frame-pipe stress case; the Reolink sockets unread for 10-73 s).
    if SERVING[me()].load(Ordering::Relaxed) {
        trace(kpid, key, b'D');
        STATS[3].fetch_add(1, Ordering::Relaxed);
        let _ = DEFER_SINCE[me()].compare_exchange(0, prism_rt::sys::uptime_us(), Ordering::Relaxed, Ordering::Relaxed);
        let mut d = DEFERRED[me()].lock();
        if !d.contains(&(kpid, key)) {
            d.push((kpid, key));
        }
        return;
    }
    trace(kpid, key, b'P');
    STATS[1].fetch_add(1, Ordering::Relaxed);
    {
        let mut p = PENDING.lock();
        let _ = KICK_SINCE.compare_exchange(0, prism_rt::sys::uptime_us(), Ordering::Relaxed, Ordering::Relaxed);
        if !p.contains(&(kpid, key)) {
            p.push((kpid, key));
        }
    }
    signal();
}

/// This thread serves a Linux call: its kicks are deferred to it (`take_deferred`).
static SERVING: [AtomicBool; MAX_THREADS] = [const { AtomicBool::new(false) }; MAX_THREADS];
static DEFERRED: [Mutex<Vec<(u64, u64)>>; MAX_THREADS] = [const { Mutex::new(Vec::new()) }; MAX_THREADS];

/// Is this thread serving a call (its kicks and store closes wait for the end of it)?
pub fn serving_now() -> bool {
    SERVING[me()].load(Ordering::Relaxed)
}

/// This thread starts (true) or stops serving a call whose kicks it runs itself.
pub fn serving(on: bool) {
    SERVING[me()].store(on, Ordering::Relaxed);
}

/// The wake-ups this thread deferred (task, key).
pub fn take_deferred() -> Vec<(u64, u64)> {
    let since = DEFER_SINCE[me()].swap(0, Ordering::Relaxed);
    if since != 0 {
        WAKE_LATENCY[0].fetch_max(prism_rt::sys::uptime_us().saturating_sub(since), Ordering::Relaxed);
    }
    core::mem::take(&mut *DEFERRED[me()].lock())
}

static DEFER_SINCE: [AtomicU64; MAX_THREADS] = [const { AtomicU64::new(0) }; MAX_THREADS];

/// The longest a wake-up waited in the summary period (us), from the kick to the woken
/// task's re-check, by path: run by the waker, from a busy task's mailbox, through the
/// event thread; and how late a deadline ran (us). The stress suite's pass criterion.
pub static WAKE_LATENCY: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// Wake-ups for the event thread after all (the task was busy, or too many rounds).
pub fn to_event_thread(list: &[(u64, u64)]) {
    {
        let mut p = PENDING.lock();
        for &e in list {
            if !p.contains(&e) {
                p.push(e);
            }
        }
    }
    signal();
}

/// When the pending kicks became non-empty, and the longest they waited for the event
/// thread in the summary period (us): a slow event thread, not a lost wake-up.
static KICK_SINCE: AtomicU64 = AtomicU64::new(0);
pub static KICK_WAIT_MAX: AtomicU64 = AtomicU64::new(0);

pub fn kick_tasks_key(list: Vec<u64>, key: u64) {
    for k in list {
        kick_task_key(k, key);
    }
}

/// Something changed that any task may be waiting for.
pub fn kick_all() {
    STATS[2].fetch_add(1, Ordering::Relaxed);
    ALL.store(true, Ordering::Release);
    signal();
}

/// Was the task this thread handles kicked by its own work? (Cleared.)
pub fn take_self() -> Option<Vec<u64>> {
    let keys = core::mem::take(&mut *SELF_KICK[me()].lock());
    (!keys.is_empty()).then_some(keys)
}

/// Task `kpid` has a wait that ends at `deadline` (microseconds of uptime).
pub fn note_deadline(kpid: u64, deadline: u64) {
    if deadline == u64::MAX {
        return;
    }
    DEADLINES.lock().push((kpid, deadline));
    if deadline < ARMED.load(Ordering::Relaxed) {
        signal();
    }
}

/// Task `kpid` has a thread parked on the network: a readiness change there wakes it.
/// It stays on the list until a re-check finds no such thread (`net_unwait`): drained by
/// each network signal, a task whose re-check could not run then (its lock busy) was not
/// named by the next signals and waited for the once-a-second pass.
pub fn net_wait(kpid: u64) {
    let mut n = NET.lock();
    if !n.contains(&kpid) {
        n.push(kpid);
    }
}

/// `net_wait` for a call that just found nothing ready and parks. A signal of netd's that
/// came between that look and this registration named nobody (the task was not on the
/// list yet): the wait is then looked at again by its own thread, now. (bun's server on one
/// keep-alive connection: the next request often arrived in that gap, and the wait slept
/// until the full pass, 100 ms and more.)
pub fn net_wait_new(kpid: u64) {
    net_wait(kpid);
    if kpid == current() && NET_SIGNALS.load(Ordering::Acquire) != NET_SEEN[me()].load(Ordering::Relaxed) {
        NET_LATE.fetch_add(1, Ordering::Relaxed);
        kick_task_key(kpid, KEY_NET);
    }
}

/// Is task `kpid` on the object named by `key` (its waiter list, or the network's)?
/// None: no such object (diagnostics for a wake-up only the full pass made).
pub fn registered(key: u64, kpid: u64) -> Option<alloc::string::String> {
    let id = (key & ((1 << 60) - 1)) as usize;
    match key >> 60 {
        1 => crate::pipe::has_waiter(id, kpid),
        2 => crate::local::has_waiter(id, kpid),
        3 => crate::eventfd::has_waiter(id, kpid),
        4 => Some(alloc::string::String::from(if NET.lock().contains(&kpid) { "listed" } else { "unlisted" })),
        _ => None,
    }
}

/// Task `kpid` has no thread parked on the network any more.
pub fn net_unwait(kpid: u64) {
    NET.lock().retain(|&k| k != kpid);
}

/// What the event thread should look at after a wake-up with `bits`.
pub struct Due {
    pub all: bool,
    pub tasks: Vec<u64>,
    /// What changed for each task named (contains `KEY_ANY` when anything may have).
    pub keys: alloc::collections::BTreeMap<u64, Vec<u64>>,
    pub deadlines: Vec<(u64, u64)>,
}

pub fn take(bits: u64) -> Due {
    let mut pending = core::mem::take(&mut *PENDING.lock());
    let since = KICK_SINCE.swap(0, Ordering::Relaxed);
    if since != 0 {
        let waited = prism_rt::sys::uptime_us().saturating_sub(since);
        KICK_WAIT_MAX.fetch_max(waited, Ordering::Relaxed);
        WAKE_LATENCY[2].fetch_max(waited, Ordering::Relaxed);
    }
    if bits & crate::BIT_NET != 0 {
        STATS[4].fetch_add(1, Ordering::Relaxed);
        // Counted before the list is read: a wait registered after this read sees the count.
        NET_SIGNALS.fetch_add(1, Ordering::AcqRel);
        for &k in NET.lock().iter() {
            pending.push((k, KEY_NET));
        }
    }
    let mut tasks = Vec::new();
    let mut keys: alloc::collections::BTreeMap<u64, Vec<u64>> = alloc::collections::BTreeMap::new();
    for (k, key) in pending {
        if !tasks.contains(&k) {
            tasks.push(k);
        }
        let e = keys.entry(k).or_default();
        if !e.contains(&key) {
            e.push(key);
        }
    }
    Due { all: ALL.swap(false, Ordering::AcqRel), tasks, keys, deadlines: core::mem::take(&mut *DEADLINES.lock()) }
}

/// Deadlines noted since the last `take` (merged before the event thread arms its timer,
/// so one noted during its pass is not slept through).
pub fn pending_deadlines() -> Vec<(u64, u64)> {
    core::mem::take(&mut *DEADLINES.lock())
}

/// Tasks the event thread could not attend (their cells were busy): back on the list,
/// to be tried again on its next wake.
pub fn requeue(kpids: &[u64]) {
    let now = prism_rt::sys::uptime_us();
    {
        let mut since = BUSY_SINCE.lock();
        // Tasks no longer busy start over.
        since.retain(|k, _| kpids.contains(k));
        for &k in kpids {
            let (first, reported) = since.entry(k).or_insert((now, false));
            if !*reported && now.saturating_sub(*first) >= 300_000 {
                *reported = true;
                crate::dprintln!("linuxd: task {k} busy for {} ms; held by: {}", now.saturating_sub(*first) / 1000, holder_of(k, now));
            }
        }
    }
    for &k in kpids {
        trace(k, KEY_ANY, b'Q');
    }
    let mut p = PENDING.lock();
    for &k in kpids {
        if !p.contains(&(k, KEY_ANY)) {
            p.push((k, KEY_ANY));
        }
    }
}

/// Since when the event thread has found each task busy (uptime us), and whether that
/// was reported (a task held for 300 ms names its holder).
static BUSY_SINCE: Mutex<alloc::collections::BTreeMap<u64, (u64, bool)>> = Mutex::new(alloc::collections::BTreeMap::new());

/// Which of our threads handles task `kpid`, doing what, for how long.
fn holder_of(kpid: u64, now: u64) -> alloc::string::String {
    let mut out = alloc::string::String::new();
    for i in 0..MAX_THREADS {
        if CURRENT[i].load(Ordering::Relaxed) == kpid {
            let nr = DOING[i].load(Ordering::Relaxed);
            let what = if nr == u64::MAX { "a request" } else { crate::linux::name(nr) };
            let _ = core::fmt::Write::write_fmt(&mut out, format_args!("linuxd thread {i} in {what} ({}) for {} ms; ", phase_of(i), now.saturating_sub(SINCE[i].load(Ordering::Relaxed)) / 1000));
        }
    }
    if out.is_empty() {
        out.push_str("no thread of ours names it (a lock held outside a call: procfs, the fallback thread, a fault or interrupt)");
    }
    out
}

/// How late the event thread woke after the deadline it was armed for (us; 0: not late).
pub fn woke_late(now: u64) -> u64 {
    let armed = ARMED.load(Ordering::Relaxed);
    if armed == 0 || armed == u64::MAX { 0 } else { now.saturating_sub(armed) }
}

/// The event thread sleeps until `deadline` (or a kick).
pub fn arm(deadline: u64) {
    ARMED.store(deadline, Ordering::Relaxed);
}

/// The tasks waiting on one object (a pipe, a socket pair): registered by the task being
/// handled when it finds nothing to do, woken by whoever changes the object.
#[derive(Default)]
pub struct Waiters(Vec<u64>, Taken);

/// The last time a waiter list was taken (diagnostics): when (uptime us), by the task
/// being handled, and the tasks it kicked.
#[derive(Default)]
struct Taken(u64, u64, Vec<u64>);

impl Waiters {
    pub const fn new() -> Waiters {
        Waiters(Vec::new(), Taken(0, 0, Vec::new()))
    }

    /// Is task `kpid` registered, and if not, who took the list last (diagnostics)?
    pub fn describe(&self, kpid: u64) -> alloc::string::String {
        if self.0.contains(&kpid) {
            return alloc::string::String::from("listed");
        }
        let Taken(at, by, ref kicked) = self.1;
        if at == 0 {
            return alloc::string::String::from("unlisted, never taken");
        }
        alloc::format!("unlisted, taken {} ms ago by {by} kicking {kicked:?}", prism_rt::sys::uptime_us().saturating_sub(at) / 1000)
    }

    /// The task being handled will park on (or poll) this object.
    pub fn register(&mut self) {
        let k = match REGISTER_AS[me()].load(Ordering::Relaxed) {
            0 => current(),
            k => {
                if k != current() {
                    REGISTER_ODD[0].fetch_add(1, Ordering::Relaxed);
                }
                k
            }
        };
        if k == 0 {
            REGISTER_ODD[1].fetch_add(1, Ordering::Relaxed);
        }
        if k != 0 && !self.0.contains(&k) {
            self.0.push(k);
        }
    }

    /// The object changed: the tasks to kick (after the object's lock is dropped).
    pub fn wake(&mut self) -> Vec<u64> {
        let w = core::mem::take(&mut self.0);
        if !w.is_empty() {
            self.1 = Taken(prism_rt::sys::uptime_us(), current(), w.clone());
        }
        w
    }
}

static LAST_REPORT: AtomicU64 = AtomicU64::new(0);

/// One line of counters (at most every five seconds) when a process ends: how the
/// wake-ups of a workload were served.
pub fn report(now: u64) {
    let last = LAST_REPORT.load(Ordering::Relaxed);
    if now.saturating_sub(last) < 5_000_000 {
        return;
    }
    LAST_REPORT.store(now, Ordering::Relaxed);
    let s: Vec<u64> = STATS.iter().map(|c| c.swap(0, Ordering::Relaxed)).collect();
    if s.iter().any(|&x| x != 0) {
        prism_rt::dprintln!("linuxd: wake-ups: {} inline, {} named, {} every task, {} net passes", s[0], s[1], s[2], s[4]);
    }
}
