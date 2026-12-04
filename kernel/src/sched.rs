//! Scheduler: fixed-priority round robin over 16 run queues per CPU, preemptive via each
//! CPU's APIC timer. The only "context switch" is returning a different `TrapFrame` pointer
//! to the assembly exit path. A thread runs on the CPU that owns it; it moves to another
//! CPU (`move_current`) when it needs an object that CPU owns (SMP proposal, Section 6).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use spin::Once;

use x86_64::VirtAddr;
use x86_64::registers::model_specific::FsBase;

use crate::arch::x86_64::percpu;
use crate::cpu::{CpuCell, PerCpuSlot};
use crate::arch::x86_64::trap::{TrapFrame, enter_frame};
use crate::obj::{KernelStack, SchedState, Thread, ThreadState};

pub const PRIORITIES: usize = 16;
pub const SLICE_TICKS: u32 = 10;

struct Scheduler {
    queues: [VecDeque<Arc<Thread>>; PRIORITIES],
    current: Option<Arc<Thread>>,
    idle: Option<Arc<Thread>>,
    need_resched: bool,
    /// Threads that exited while running; their kernel stacks are freed once we are no
    /// longer on them.
    reaper: Vec<Arc<Thread>>,
    /// Threads leaving this CPU, handed over once it is off their stacks.
    moving: Vec<(Arc<Thread>, u32)>,
}

const MAX_CPUS: usize = crate::cpu::MAX_CPUS;

/// TSC at each CPU's last context switch, for CPU accounting.
static LAST_SWITCH: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Each CPU's idle thread (its cycles are the CPU's idle time).
static IDLE: [Once<Arc<Thread>>; MAX_CPUS] = [const { Once::new() }; MAX_CPUS];
/// Each CPU's busy percent over its last whole second, and where that second started
/// (TSC, idle cycles then).
static BUSY_PCT: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static WINDOW: [(AtomicU64, AtomicU64); MAX_CPUS] = [const { (AtomicU64::new(0), AtomicU64::new(0)) }; MAX_CPUS];
/// Each CPU's queued threads, published at every switch for other CPUs to read.
static QUEUED: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Of those, the ones an idle CPU may take (ready, not pinned).
static STEALABLE: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Until when (uptime, us) an idle CPU does not ask again: set by the CPU it asked and
/// that had nothing to give.
static NO_WORK_UNTIL: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// After an empty answer an idle CPU waits this long before it asks again. A ready thread
/// on a busy CPU is still taken within a tick of this plus `STEAL_HOLD_US`.
const STEAL_BACKOFF_US: u64 = 1_000;
/// Requests to steal sent, and those answered with nothing (diagnostics).
pub static STEAL_ASKS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// CPUs in their idle loop, a bit each. A CPU that sends a woken thread to an idle one
/// takes its bit (so two wakers do not pick the same CPU); the CPU sets it again when it
/// next has nothing to run.
static IDLE_CPUS: AtomicU64 = AtomicU64::new(0);
/// Woken threads sent to an idle CPU instead of waiting behind a running one (diagnostics).
pub static SPREAD: AtomicU64 = AtomicU64::new(0);

/// Take an idle CPU other than this one, if there is one: the caller sends it a thread.
fn claim_idle() -> Option<u32> {
    let me = crate::cpu::current();
    loop {
        let mask = IDLE_CPUS.load(Ordering::Relaxed) & !(1 << me);
        if mask == 0 {
            return None;
        }
        // Not always the lowest: start after this CPU, so wakers on different CPUs spread.
        let rotated = mask.rotate_right(me + 1);
        let c = (rotated.trailing_zeros() + me + 1) % 64;
        if IDLE_CPUS.fetch_and(!(1 << c), Ordering::AcqRel) & 1 << c != 0 {
            return Some(c);
        }
    }
}

/// Charge the time since the last switch to `t` and restart the interval.
fn account(t: &Arc<Thread>) {
    let now = crate::arch::x86_64::tsc::rdtsc();
    let last = LAST_SWITCH[crate::cpu::current() as usize].swap(now, Ordering::Relaxed);
    if last != 0 {
        t.cpu_cycles.fetch_add(now.wrapping_sub(last), Ordering::Relaxed);
    }
}

/// Idle time in microseconds, averaged over the CPUs (so that idle time over wall time
/// stays the idle fraction of the machine).
pub fn idle_us() -> u64 {
    let n = crate::cpu::count() as u64;
    let cycles: u64 =
        (0..n as usize).filter_map(|c| IDLE[c].get()).map(|i| i.cpu_cycles.load(Ordering::Relaxed)).sum();
    cycles / crate::arch::x86_64::tsc::per_us().max(1) / n.max(1)
}

/// Runnable threads waiting in the queues, all CPUs.
pub fn runq_depth() -> u64 {
    (0..crate::cpu::count() as usize).map(|c| QUEUED[c].load(Ordering::Relaxed)).sum()
}

fn publish_queued(sched: &Scheduler) {
    let me = crate::cpu::current() as usize;
    let n = sched.queues.iter().map(|q| q.len() as u64).sum();
    QUEUED[me].store(n, Ordering::Relaxed);
    // What an idle CPU could take: ready and not pinned. Pinned threads (linuxd's serve
    // threads, a driver's) wait here whatever an idle CPU asks.
    let takeable = sched.queues.iter().flatten().filter(|t| t.state() == ThreadState::Ready && !t.pinned.load(Ordering::Relaxed)).count();
    STEALABLE[me].store(takeable as u64, Ordering::Relaxed);
}

/// One scheduler per CPU, touched only by its CPU (no lock: SMP proposal).
static SCHED: PerCpuSlot<Scheduler> = PerCpuSlot::new(
    [const {
        CpuCell::on(0, Scheduler {
            queues: [const { VecDeque::new() }; PRIORITIES],
            current: None,
            idle: None,
            need_resched: false,
            reaper: Vec::new(),
            moving: Vec::new(),
        })
    }; crate::cpu::MAX_CPUS],
);

fn idle_loop() -> ! {
    loop {
        // Interrupts are enabled in the idle frame's rflags; hlt wakes on the next one.
        // Until every free frame has been touched once, an idle CPU warms frames instead
        // of halting (`frame::warm_some`).
        // ... and pushes queued serial output to the UART.
        if !crate::mm::frame::warm_some() && !crate::arch::x86_64::serial::drain() {
            x86_64::instructions::hlt();
        }
    }
}

pub fn init() {
    SCHED.assign_owners();
    crate::cpu::init_inboxes();
    crate::mm::frame::init_caches();
    crate::timer::init();
    make_idle();
}

/// An AP's scheduler: just its idle thread to begin with.
pub fn init_ap() {
    make_idle();
}

fn make_idle() {
    let kstack = KernelStack::new(None).expect("idle stack");
    let frame_ptr = kstack.frame_slot();
    let rsp = (kstack.top() - 64u64).as_u64() & !0xF;
    // SAFETY: writing the initial frame into the idle thread's own stack.
    unsafe {
        frame_ptr.write(TrapFrame::new_kernel(idle_loop as *const () as usize as u64, rsp - 8));
    }
    let idle = Arc::new(Thread {
        tid: 0,
        process: None,
        index: 0,
        kstack,
        ipc_frame: None,
        ipc_vaddr: 0,
        sched: crate::cpu::CpuCell::new(SchedState {
            priority: 0,
            slice_left: SLICE_TICKS,
            saved_frame: frame_ptr,
            pending_ret: None,
            frozen_blocked: false,
        }),
        cpu_cycles: AtomicU64::new(0),
        fs_base: AtomicU64::new(0),
        reply_to: crate::cpu::CpuCell::new(None),
        supervisor_call: spin::Mutex::new((false, None)),
        blocked_on: crate::cpu::CpuCell::new(None),
        wants_reply: crate::cpu::CpuCell::new(false),
        pending_send: crate::cpu::CpuCell::new((0, false)),
        run_state: crate::obj::StateWord::new(ThreadState::Ready),
        home: core::sync::atomic::AtomicU32::new(crate::cpu::current()),
        visits: crate::cpu::CpuCell::new((0, 0, 0)),
        interrupt_pending: core::sync::atomic::AtomicBool::new(false),
        fault_stack: core::sync::atomic::AtomicU64::new(0),
        in_fault: core::sync::atomic::AtomicBool::new(false),
        pinned: core::sync::atomic::AtomicBool::new(false),
        stolen_at: core::sync::atomic::AtomicU64::new(0),
        ready_at: core::sync::atomic::AtomicU64::new(0),
        stages: [const { core::sync::atomic::AtomicU64::new(0) }; 5],
        linux_call: [const { core::sync::atomic::AtomicU64::new(0) }; 2],
        fpu: crate::obj::FpuArea::initial(),
    });
    IDLE[crate::cpu::current() as usize].call_once(|| idle.clone());
    SCHED.borrow().idle = Some(idle);
}

/// Move the current thread to CPU `to`: it stops here, and once this CPU is off its stack
/// (`after_switch`) its state is handed to `to`, which makes it ready.
/// Visits to one CPU within `VISIT_WINDOW_US` that make it the thread's home: a thread
/// talking to objects there that often runs faster beside them (no cross-CPU trip per
/// call); a thread that computes and rarely calls keeps its own CPU.
const VISITS_TO_MOVE_HOME: u32 = 32;
const VISIT_WINDOW_US: u64 = 100_000;
/// Threads whose home moved to the CPU they kept calling (diagnostics).
pub static REHOMED: AtomicU64 = AtomicU64::new(0);

pub fn move_current(to: u32) {
    let mut sched = SCHED.borrow();
    let cur = sched.current.clone().expect("move with no current thread");
    if cur.home.load(Ordering::Relaxed) != to && !cur.pinned.load(Ordering::Relaxed) {
        let now = crate::arch::x86_64::tsc::uptime_us();
        let mut v = cur.visits.borrow();
        if v.0 != to || now.saturating_sub(v.2) > VISIT_WINDOW_US {
            *v = (to, 0, now);
        }
        v.1 += 1;
        if v.1 >= VISITS_TO_MOVE_HOME {
            cur.home.store(to, Ordering::Relaxed);
            REHOMED.fetch_add(1, Ordering::Relaxed);
            *v = (to, 0, now);
        }
    }
    cur.set_state(ThreadState::Moving);
    sched.moving.push((cur, to));
    sched.need_resched = true;
    percpu::get().moves_pending = 1;
}

/// Called by the exit path after it left the previous thread's stack.
pub fn after_switch() {
    let moving = core::mem::take(&mut SCHED.borrow().moving);
    percpu::get().moves_pending = 0;
    for (t, to) in moving {
        t.hand_over(to);
        crate::cpu::post(to, crate::cpu::Msg::Arrive(t));
    }
}

/// Which CPU a thread being started runs on: a process's first thread goes to the next
/// CPU in turn (spreading services over the machine); later ones start beside their
/// creator.
pub fn place(t: &Arc<Thread>) -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = crate::cpu::count();
    if t.index == 0 && n > 1 {
        NEXT.fetch_add(1, Ordering::Relaxed) % n
    } else if t.is_foreign() {
        // A Linux program's new thread: an idle CPU rather than behind its creator, which
        // is running (a thread pool started on one CPU stayed there until idle CPUs stole
        // its threads one by one, a tick apart).
        claim_idle().unwrap_or_else(crate::cpu::current)
    } else {
        crate::cpu::current()
    }
}

/// Start a suspended thread that this CPU owns, on the CPU `place` picks.
pub fn start_thread(t: &Arc<Thread>) {
    let to = place(t);
    t.home.store(to, Ordering::Relaxed);
    if to == crate::cpu::current() {
        make_ready(t);
    } else {
        t.hand_over(to);
        crate::cpu::post(to, crate::cpu::Msg::Wake(t.clone()));
    }
}

/// Finish a blocked thread with `rax`/`rdx`, on whichever CPU owns it.
pub fn complete(t: &Arc<Thread>, rax: u64, rdx: u64) {
    crate::cpu::on_thread(t, move |t| {
        t.set_return(rax, rdx);
        make_ready_spread(t);
    });
}

/// Make a thread runnable whose waker runs on (a futex wake, a parked Linux call finished
/// by another thread's): a Linux thread whose home CPU is busy goes to an idle CPU, which
/// becomes its home, instead of waiting behind what runs there. Every woken thread used to
/// queue on its home CPU, where its waker was usually running, until an idle CPU's next
/// tick stole it: a thread pool's workers (the ONNX detector's, FFmpeg's) ran one after
/// the other on one CPU with seven idle. A reply to a thread's own call is not this: its
/// supervisor blocks at once and the thread runs on where it was (`make_ready`).
pub fn make_ready_spread(t: &Arc<Thread>) {
    let me = crate::cpu::current();
    if t.owner() != me {
        crate::cpu::post(t.owner(), crate::cpu::Msg::WakeSpread(t.clone()));
        return;
    }
    if t.is_foreign() && !t.pinned.load(Ordering::Relaxed) && !matches!(t.state(), ThreadState::Dead | ThreadState::Frozen) {
        let home = t.home.load(Ordering::Relaxed);
        // Its home is idle: it is that CPU's now (no second waker sends another there).
        let home_idle = home < 64 && home != me && IDLE_CPUS.fetch_and(!(1 << home), Ordering::AcqRel) & 1 << home != 0;
        let here_idle = home == me && SCHED.borrow().current.as_ref().is_none_or(|c| c.process.is_none());
        if !home_idle && !here_idle
            && let Some(c) = claim_idle()
        {
            SPREAD.fetch_add(1, Ordering::Relaxed);
            t.home.store(c, Ordering::Relaxed);
            t.hand_over(c);
            crate::cpu::post(c, crate::cpu::Msg::Arrive(t.clone()));
            return;
        }
    }
    make_ready(t);
}

pub fn current() -> Option<Arc<Thread>> {
    SCHED.borrow().current.clone()
}

pub fn current_name() -> String {
    current().map(|t| t.name()).unwrap_or_else(|| String::from("?"))
}

/// Make a thread runnable. A thread homed on another CPU is made ready by that CPU: the
/// request goes to its inbox.
pub fn make_ready(t: &Arc<Thread>) {
    let me = crate::cpu::current();
    let owner = t.owner();
    if owner != me {
        crate::cpu::post(owner, crate::cpu::Msg::Wake(t.clone()));
        return;
    }
    // A thread visiting this CPU (it called an object here) goes back to its home CPU.
    let home = t.home.load(Ordering::Relaxed);
    if home != me && home < crate::cpu::count() && !matches!(t.state(), ThreadState::Dead | ThreadState::Frozen) {
        t.hand_over(home);
        crate::cpu::post(home, crate::cpu::Msg::Wake(t.clone()));
        return;
    }
    queue_here(t);
}

/// Make a thread this CPU owns ready here, wherever its home is (it moved or was stolen
/// to run here).
pub fn queue_here(t: &Arc<Thread>) {
    // Its process is being destroyed: it dies here instead of running on (a destroyer
    // visiting the CPUs in turn would otherwise chase a thread that keeps moving).
    if t.process.as_ref().is_some_and(|p| p.destroyed.load(Ordering::Relaxed)) && t.state() != ThreadState::Dead {
        kill_thread(t);
        return;
    }
    let prio = {
        let mut s = t.sched.borrow();
        if matches!(t.state(), ThreadState::Dead) {
            return;
        }
        if t.state() == ThreadState::Frozen && !crate::migrate_resuming() {
            // A wake-up for a frozen thread: remember it was no longer blocked.
            s.frozen_blocked = false;
            return;
        }
        t.set_state(ThreadState::Ready);
        t.ready_at.store(crate::arch::x86_64::tsc::uptime_us(), Ordering::Relaxed);
        s.slice_left = SLICE_TICKS;
        s.priority as usize
    };
    let mut sched = SCHED.borrow();
    // Preempt a lower-priority current thread.
    if let Some(cur) = &sched.current
        && cur.sched.borrow().priority < prio as u8
    {
        sched.need_resched = true;
    }
    sched.queues[prio].push_back(t.clone());
}

/// Called first thing on every kernel entry: remember where the current thread's frame is.
pub fn note_entry(frame: &mut TrapFrame) {
    if let Some(cur) = &SCHED.borrow().current {
        cur.sched.borrow().saved_frame = frame;
    }
    // Work other CPUs handed this one.
    crate::cpu::drain();
    reap();
}

fn reap() {
    let dead = {
        let mut s = SCHED.borrow();
        if s.reaper.is_empty() {
            return;
        }
        let cur_tid = s.current.as_ref().map(|c| c.tid);
        let (now, later): (Vec<_>, Vec<_>) =
            s.reaper.drain(..).partition(|t| Some(t.tid) != cur_tid);
        s.reaper = later;
        now
    };
    for t in dead {
        if let Some(p) = &t.process {
            p.threads.lock().retain(|w| w.upgrade().is_some_and(|x| x.tid != t.tid));
        }
        // Dropping the last Arc frees the kernel stack and IPC frame.
        drop(t);
    }
}

/// Idle cycles of this CPU so far, counting an idle stretch still going on.
fn idle_cycles_now(sched: &Scheduler, now: u64) -> u64 {
    let c = crate::cpu::current() as usize;
    let mut cycles = IDLE[c].get().map(|i| i.cpu_cycles.load(Ordering::Relaxed)).unwrap_or(0);
    if sched.current.as_ref().is_some_and(|t| t.process.is_none()) {
        let last = LAST_SWITCH[c].load(Ordering::Relaxed);
        if last != 0 {
            cycles += now.wrapping_sub(last);
        }
    }
    cycles
}

/// Close this CPU's busy window once a second has passed.
fn measure_busy(sched: &Scheduler) {
    let c = crate::cpu::current() as usize;
    let now = crate::arch::x86_64::tsc::rdtsc();
    let per_s = crate::arch::x86_64::tsc::per_us().max(1) * 1_000_000;
    let (start, idle0) = (&WINDOW[c].0, &WINDOW[c].1);
    let s = start.load(Ordering::Relaxed);
    if s != 0 && now.wrapping_sub(s) < per_s {
        return;
    }
    let idle = idle_cycles_now(sched, now);
    if s != 0 {
        let span = now.wrapping_sub(s).max(1);
        let idle_d = idle.saturating_sub(idle0.load(Ordering::Relaxed)).min(span);
        BUSY_PCT[c].store(100 - idle_d * 100 / span, Ordering::Relaxed);
    }
    start.store(now, Ordering::Relaxed);
    idle0.store(idle, Ordering::Relaxed);
}

/// What each CPU ran at its last tick: kernel pid << 16 | thread index (0: idle), and the
/// first 16 bytes of the process name. CPU 0 names them every 10 s while every CPU is busy
/// with a program (soaks 56-57: all CPUs spun in a Linux program's code and every service,
/// the console included, starved; the samples gave addresses but not the program).
static RUNNING: [AtomicU64; crate::cpu::MAX_CPUS] = [const { AtomicU64::new(0) }; crate::cpu::MAX_CPUS];
static RUNNING_NAME: [[AtomicU64; 2]; crate::cpu::MAX_CPUS] = [const { [const { AtomicU64::new(0) }; 2] }; crate::cpu::MAX_CPUS];
static RUNNING_REPORTED: AtomicU64 = AtomicU64::new(0);

fn note_running(cur: Option<&Arc<Thread>>) {
    let me = crate::cpu::current() as usize;
    let Some(t) = cur else { RUNNING[me].store(0, Ordering::Relaxed); return };
    let Some(p) = &t.process else { RUNNING[me].store(0, Ordering::Relaxed); return };
    RUNNING[me].store(p.pid << 16 | (t.index as u64 & 0xffff), Ordering::Relaxed);
    if let Some(name) = p.name.try_lock() {
        let mut b = [0u8; 16];
        let src = name.as_bytes();
        let src = &src[src.len().saturating_sub(16)..];
        b[..src.len()].copy_from_slice(src);
        RUNNING_NAME[me][0].store(u64::from_le_bytes(b[..8].try_into().unwrap()), Ordering::Relaxed);
        RUNNING_NAME[me][1].store(u64::from_le_bytes(b[8..].try_into().unwrap()), Ordering::Relaxed);
    }
    if me != 0 {
        return;
    }
    let now = crate::arch::x86_64::tsc::uptime_us();
    if now.saturating_sub(RUNNING_REPORTED.load(Ordering::Relaxed)) < 10_000_000 {
        return;
    }
    let n = crate::cpu::count() as usize;
    if (0..n).any(|c| RUNNING[c].load(Ordering::Relaxed) == 0) {
        return;
    }
    RUNNING_REPORTED.store(now, Ordering::Relaxed);
    let mut line = alloc::string::String::from("sched: every CPU busy:");
    for c in 0..n {
        let r = RUNNING[c].load(Ordering::Relaxed);
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&RUNNING_NAME[c][0].load(Ordering::Relaxed).to_le_bytes());
        b[8..].copy_from_slice(&RUNNING_NAME[c][1].load(Ordering::Relaxed).to_le_bytes());
        let name = core::str::from_utf8(&b).unwrap_or("?").trim_end_matches('\0');
        line.push_str(&alloc::format!(" cpu{c} {name} (kernel pid {} thread {})", r >> 16, r & 0xffff));
    }
    crate::kprintln!("{line}");
}

pub fn on_tick() {
    let mut sched = SCHED.borrow();
    measure_busy(&sched);
    note_running(sched.current.as_ref());
    let mut idle = false;
    if let Some(cur) = &sched.current {
        idle = cur.process.is_none();
        let mut s = cur.sched.borrow();
        if s.slice_left > 0 {
            s.slice_left -= 1;
        }
        if s.slice_left == 0 && s.priority > 0 {
            drop(s);
            sched.need_resched = true;
        }
    }
    drop(sched);
    if idle {
        // Still idle: a waker that took this CPU's bit for a thread that never came (it
        // died on the way) must not have taken it for good.
        IDLE_CPUS.fetch_or(1 << crate::cpu::current(), Ordering::AcqRel);
        ask_to_steal();
    }
}

/// This CPU has nothing to run: ask the CPU with the most threads it could give for one.
/// One request at a time; the victim clears it.
///
/// A request is an interrupt on a CPU that is running something. Idle CPUs used to ask on
/// every tick and every time they went idle, whenever any CPU had a thread queued, also
/// when all that waited there were pinned threads nobody can take or threads stolen a
/// moment ago: 545,000 interrupts a minute on Frigate's node with five CPUs of eight idle
/// (soak 81). They now ask only a CPU that has a thread to give, and after an empty answer
/// wait `STEAL_BACKOFF_US`.
fn ask_to_steal() {
    let me = crate::cpu::current();
    let n = crate::cpu::count();
    if n < 2 || STEAL_ASKED[me as usize].load(Ordering::Relaxed) {
        return;
    }
    let victim = (0..n).filter(|&c| c != me).max_by_key(|&c| STEALABLE[c as usize].load(Ordering::Relaxed));
    let Some(v) = victim.filter(|&c| STEALABLE[c as usize].load(Ordering::Relaxed) > 0) else { return };
    if crate::arch::x86_64::tsc::uptime_us() < NO_WORK_UNTIL[me as usize].load(Ordering::Relaxed) {
        return;
    }
    STEAL_ASKED[me as usize].store(true, Ordering::Relaxed);
    STEAL_ASKS[0].fetch_add(1, Ordering::Relaxed);
    crate::cpu::post(v, crate::cpu::Msg::Steal(me));
}

static STEAL_ASKED: [core::sync::atomic::AtomicBool; MAX_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; MAX_CPUS];
/// Threads handed to idle CPUs (diagnostics).
pub static STOLEN: AtomicU64 = AtomicU64::new(0);
/// A stolen thread stays where it landed for this long before another idle CPU may
/// take it.
const STEAL_HOLD_US: u64 = 4_000;

/// An idle CPU `thief` asked for work: give it the most urgent ready thread waiting here.
pub fn give_work(thief: u32) {
    let taken = {
        let mut sched = SCHED.borrow();
        let mut found = None;
        for q in sched.queues.iter_mut().rev() {
            // Pinned threads stay; stale entries are skipped here and dropped by `pick_next`.
            let now = crate::arch::x86_64::tsc::uptime_us();
            if let Some(i) = q.iter().position(|t| t.state() == ThreadState::Ready && !t.pinned.load(Ordering::Relaxed) && now.saturating_sub(t.stolen_at.load(Ordering::Relaxed)) >= STEAL_HOLD_US) {
                found = q.remove(i);
                break;
            }
        }
        publish_queued(&sched);
        found
    };
    if taken.is_none() {
        // Nothing to give (what waits here was stolen a moment ago, or went meanwhile).
        STEAL_ASKS[1].fetch_add(1, Ordering::Relaxed);
        NO_WORK_UNTIL[thief as usize].store(crate::arch::x86_64::tsc::uptime_us() + STEAL_BACKOFF_US, Ordering::Relaxed);
    }
    STEAL_ASKED[thief as usize].store(false, Ordering::Relaxed);
    if let Some(t) = taken {
        STOLEN.fetch_add(1, Ordering::Relaxed);
        t.stolen_at.store(crate::arch::x86_64::tsc::uptime_us(), Ordering::Relaxed);
        // A foreign (Linux) thread needs no particular CPU: its supervisor is served on
        // every one. The thief's CPU becomes its home, so its next wake-up keeps it there
        // and the machine stays balanced; a native thread goes back to its objects.
        if t.is_foreign() {
            t.home.store(thief, Ordering::Relaxed);
        }
        t.hand_over(thief);
        crate::cpu::post(thief, crate::cpu::Msg::Arrive(t));
    }
}

/// CPU `cpu`'s idle microseconds since boot, waiting threads, and busy percent over its
/// last second.
pub fn cpu_info(cpu: u32) -> Option<(u64, u64, u64)> {
    if cpu >= crate::cpu::count() {
        return None;
    }
    let c = cpu as usize;
    let idle = IDLE[c].get().map(|i| i.cpu_cycles.load(Ordering::Relaxed)).unwrap_or(0);
    Some((
        idle / crate::arch::x86_64::tsc::per_us().max(1),
        QUEUED[c].load(Ordering::Relaxed),
        BUSY_PCT[c].load(Ordering::Relaxed),
    ))
}

/// Block the current thread in `state`. The caller has already queued it on the object
/// it waits for. A reschedule follows at `finish`.
pub fn block_current(state: ThreadState) {
    let mut sched = SCHED.borrow();
    if let Some(cur) = &sched.current {
        cur.set_state(state);
    }
    sched.need_resched = true;
}

pub fn yield_current() {
    SCHED.borrow().need_resched = true;
}

/// Terminate the current thread.
pub fn exit_current() {
    let mut sched = SCHED.borrow();
    if let Some(cur) = sched.current.clone() {
        cur.set_state(ThreadState::Dead);
        // Anyone waiting on a reply from us will never get it.
        let caller = cur.reply_to.borrow().take();
        if let Some(caller) = caller {
            drop(sched);
            complete(&caller, prism_abi::Error::Interrupted as i64 as u64, 0);
            sched = SCHED.borrow();
        }
        if let Some(p) = &cur.process {
            drop(sched);
            p.on_thread_dead(cur.cpu_cycles.load(Ordering::Relaxed));
            sched = SCHED.borrow();
        }
        sched.reaper.push(cur);
    }
    sched.need_resched = true;
}

fn pick_next(sched: &mut Scheduler) -> Arc<Thread> {
    for q in sched.queues.iter_mut().rev() {
        while let Some(t) = q.pop_front() {
            if t.state() == ThreadState::Ready {
                return t;
            }
            // Stale entry (thread died or blocked after being queued): skip.
        }
    }
    sched.idle.clone().expect("scheduler not initialised")
}

/// Decide what runs next. Returns the frame to resume: the same one if the current thread
/// continues, another thread's saved frame otherwise.
pub fn finish(frame: &mut TrapFrame) -> *mut TrapFrame {
    let next = finish_entry(frame);
    crate::prof::leave();
    next
}

fn finish_entry(frame: &mut TrapFrame) -> *mut TrapFrame {
    let mut sched = SCHED.borrow();
    let cur = sched.current.clone();
    let cur_state = cur.as_ref().map(|c| c.state());
    let must_switch = sched.need_resched || !matches!(cur_state, Some(ThreadState::Running));
    if !must_switch {
        return frame;
    }
    sched.need_resched = false;

    // Put the outgoing thread back in its queue if it is still runnable.
    if let Some(c) = &cur {
        account(c);
        let mut s = c.sched.borrow();
        s.saved_frame = frame;
        if c.state() == ThreadState::Running {
            c.set_state(ThreadState::Ready);
            c.ready_at.store(crate::arch::x86_64::tsc::uptime_us(), Ordering::Relaxed);
            s.slice_left = SLICE_TICKS;
            let p = s.priority as usize;
            drop(s);
            if c.process.is_some() {
                sched.queues[p].push_back(c.clone());
            }
        }
    }

    let next = pick_next(&mut sched);
    publish_queued(&sched);
    let bit = 1u64 << crate::cpu::current();
    if next.process.is_none() {
        IDLE_CPUS.fetch_or(bit, Ordering::AcqRel);
    } else {
        IDLE_CPUS.fetch_and(!bit, Ordering::AcqRel);
    }
    if next.process.is_none() {
        // Going idle: look for work elsewhere at once rather than at the next tick.
        drop(sched);
        ask_to_steal();
        sched = SCHED.borrow();
    }
    if let Some(c) = &cur
        && Arc::ptr_eq(c, &next)
    {
        next.set_state(ThreadState::Running);
        sched.current = Some(next);
        return frame;
    }
    if let Some(c) = &cur
        && c.process.is_some()
    {
        // SAFETY: the area is this thread's own, 64-byte aligned and large enough for the
        // enabled state (`limit_xsave`), and nothing else touches it while we run with
        // interrupts disabled.
        unsafe {
            match crate::arch::x86_64::smp::xsave_mask() {
                0 => core::arch::asm!("fxsave64 [{0}]", in(reg) c.fpu.as_ptr(), options(nostack, preserves_flags)),
                mask => core::arch::asm!("xsave64 [{0}]", in(reg) c.fpu.as_ptr(), in("eax") mask as u32, in("edx") (mask >> 32) as u32, options(nostack, preserves_flags)),
            }
        }
    }
    switch_to(&mut sched, next)
}

/// A ready thread that waited this long for a CPU is reported (one line, at most one a
/// second): who it was, and what waited beside it on this CPU, by priority.
const LONG_READY_US: u64 = 100_000;
static LONG_READY_SAID: AtomicU64 = AtomicU64::new(0);

fn report_long_ready(sched: &Scheduler, next: &Arc<Thread>) {
    let at = next.ready_at.swap(0, Ordering::Relaxed);
    if at == 0 || next.process.is_none() {
        return;
    }
    let now = crate::arch::x86_64::tsc::uptime_us();
    let waited = now.saturating_sub(at);
    if waited < LONG_READY_US || (!next.is_foreign() && now.saturating_sub(LONG_READY_SAID.load(Ordering::Relaxed)) < 1_000_000) {
        return;
    }
    LONG_READY_SAID.store(now, Ordering::Relaxed);
    let mut line = alloc::format!("sched: {} (priority {}) was ready {} ms before it ran on cpu{}; before it:", next.name(), next.sched.borrow().priority, waited / 1000, crate::cpu::current());
    if let Some(c) = &sched.current {
        line.push_str(&alloc::format!(" {} (priority {});", c.name(), c.sched.borrow().priority));
    }
    line.push_str(" still queued here:");
    for (p, q) in sched.queues.iter().enumerate().rev() {
        let ready: Vec<String> = q.iter().filter(|t| t.state() == ThreadState::Ready).take(6).map(|t| t.name()).collect();
        if !ready.is_empty() {
            line.push_str(&alloc::format!(" priority {p}: {} ({} in all);", ready.join(" "), q.len()));
        }
    }
    crate::kprintln!("{line}");
}

/// A foreign thread whose call took 200 ms from the trap to running again: where the
/// time went (to the supervisor's CPU, waiting for a supervisor thread, the supervisor's
/// work, back to a CPU).
fn report_slow_call(next: &Arc<Thread>) {
    if !next.is_foreign() {
        return;
    }
    let s: [u64; 5] = core::array::from_fn(|i| next.stages[i].load(Ordering::Relaxed));
    if s[0] == 0 || s[3] == 0 {
        return;
    }
    next.stages[0].store(0, Ordering::Relaxed);
    let now = crate::arch::x86_64::tsc::uptime_us();
    if now.saturating_sub(s[0]) >= 200_000 {
        crate::kprintln!("sched: {} call {} took {} ms: {} ms to its supervisor's CPU ({} moves), {} ms until received, {} ms handled, {} ms until it ran again (cpu{})", next.name(), s[4] & 0xffff_ffff, (now - s[0]) / 1000, s[1].saturating_sub(s[0]) / 1000, s[4] >> 32, s[2].saturating_sub(s[1]) / 1000, s[3].saturating_sub(s[2]) / 1000, now.saturating_sub(s[3]) / 1000, crate::cpu::current());
    }
}

fn switch_to(sched: &mut Scheduler, next: Arc<Thread>) -> *mut TrapFrame {
    report_long_ready(sched, &next);
    report_slow_call(&next);
    let frame_ptr = {
        let mut s = next.sched.borrow();
        next.set_state(ThreadState::Running);
        s.slice_left = s.slice_left.max(1);
        if let Some((rax, rdx)) = s.pending_ret.take() {
            // SAFETY: saved_frame is this thread's frame on its own kernel stack.
            unsafe {
                (*s.saved_frame).rax = rax;
                (*s.saved_frame).rdx = rdx;
            }
        }
        s.saved_frame
    };
    if let Some(p) = &next.process {
        p.space.lock().activate();
        percpu::set_kernel_stack(next.kstack.top());
        // A Linux thread's FS base is its supervisor's choice. A native thread's is its
        // IPC page until it sets one of its own (`ThreadSetFsBase`: a C library's
        // thread-local storage); its GS base is always its IPC page.
        let set = next.fs_base.load(Ordering::Relaxed);
        let fs = if next.is_foreign() || set != 0 { set } else { next.ipc_vaddr };
        // Never a panic on a bad value (the supervisor's are checked in `foreign`).
        FsBase::write(VirtAddr::try_new(fs).unwrap_or(VirtAddr::zero()));
        // In the kernel the user's GS base waits in this register for the `swapgs` back.
        x86_64::registers::model_specific::KernelGsBase::write(VirtAddr::new(if next.is_foreign() { 0 } else { next.ipc_vaddr }));
        // SAFETY: a valid image (initial or saved by `finish` with the same mask), 64-byte aligned.
        unsafe {
            match crate::arch::x86_64::smp::xsave_mask() {
                0 => core::arch::asm!("fxrstor64 [{0}]", in(reg) next.fpu.as_ptr(), options(nostack, preserves_flags)),
                mask => core::arch::asm!("xrstor64 [{0}]", in(reg) next.fpu.as_ptr(), in("eax") mask as u32, in("edx") (mask >> 32) as u32, options(nostack, preserves_flags)),
            }
        }
    } else {
        // A kernel thread (idle) runs on the kernel's own table, so that no CPU keeps a
        // dead process's table loaded.
        use x86_64::registers::control::Cr3;
        let kernel = crate::arch::x86_64::smp::kernel_cr3();
        let (cur_l4, flags) = Cr3::read();
        if cur_l4.start_address() != kernel {
            crate::cpu::note_cr3(kernel.as_u64());
            // SAFETY: the kernel table maps everything the kernel uses.
            unsafe { Cr3::write(x86_64::structures::paging::PhysFrame::containing_address(kernel), flags) };
        }
        percpu::set_kernel_stack(next.kstack.top());
    }
    sched.current = Some(next);
    frame_ptr
}

/// Hand the CPU to the scheduler for good. Called once from `kernel_main`.
pub fn start() -> ! {
    let frame = {
        let mut sched = SCHED.borrow();
        let next = pick_next(&mut sched);
        switch_to(&mut sched, next)
    };
    enter_frame(frame)
}

/// Kill a thread that is not the current one: mark it dead, wake its caller, account it.
/// Queues that still hold it skip dead entries when they pop.
pub fn kill_thread(t: &Arc<Thread>) {
    {
        if t.state() == ThreadState::Dead {
            return;
        }
        t.set_state(ThreadState::Dead);
    }
    let caller = t.reply_to.borrow().take();
    if let Some(caller) = caller {
        complete(&caller, prism_abi::Error::Interrupted as i64 as u64, 0);
    }
    *t.blocked_on.borrow() = None;
    if let Some(p) = &t.process {
        p.on_thread_dead(t.cpu_cycles.load(Ordering::Relaxed));
    }
}

/// Snapshot for diagnostics: (name, state, priority) per known thread.
#[allow(dead_code)]
pub fn snapshot() -> Vec<(String, ThreadState, u8)> {
    let sched = SCHED.borrow();
    let mut out = Vec::new();
    if let Some(c) = &sched.current {
        let s = c.sched.borrow();
        out.push((c.name(), c.state(), s.priority));
    }
    for q in sched.queues.iter() {
        for t in q {
            let s = t.sched.borrow();
            out.push((t.name(), t.state(), s.priority));
        }
    }
    out
}
