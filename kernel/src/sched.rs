//! Scheduler: fixed-priority round robin over 16 run queues, one CPU, preemptive via the
//! APIC timer. The only "context switch" is returning a different `TrapFrame` pointer to
//! the assembly exit path.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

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
}

/// TSC at the last context switch, for CPU accounting.
static LAST_SWITCH: AtomicU64 = AtomicU64::new(0);

/// Charge the time since the last switch to `t` and restart the interval.
fn account(t: &Arc<Thread>) {
    let now = crate::arch::x86_64::tsc::rdtsc();
    let last = LAST_SWITCH.swap(now, Ordering::Relaxed);
    if last != 0 {
        t.cpu_cycles.fetch_add(now.wrapping_sub(last), Ordering::Relaxed);
    }
}

/// Idle CPU time in microseconds.
pub fn idle_us() -> u64 {
    let s = SCHED.borrow();
    let cycles = s.idle.as_ref().map(|i| i.cpu_cycles.load(Ordering::Relaxed)).unwrap_or(0);
    cycles / crate::arch::x86_64::tsc::per_us().max(1)
}

/// Runnable threads waiting in the queues.
pub fn runq_depth() -> u64 {
    let s = SCHED.borrow();
    s.queues.iter().map(|q| q.iter().filter(|t| t.state() == ThreadState::Ready).count() as u64).sum()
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
        })
    }; crate::cpu::MAX_CPUS],
);

fn idle_loop() -> ! {
    loop {
        // Interrupts are enabled in the idle frame's rflags; hlt wakes on the next one.
        x86_64::instructions::hlt();
    }
}

pub fn init() {
    SCHED.assign_owners();
    crate::mm::frame::init_caches();
    crate::timer::init();
    let kstack = KernelStack::new().expect("idle stack");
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
        blocked_on: crate::cpu::CpuCell::new(None),
        wants_reply: crate::cpu::CpuCell::new(false),
        pending_send: crate::cpu::CpuCell::new((0, false)),
        run_state: crate::obj::StateWord::new(ThreadState::Ready),
        interrupt_pending: core::sync::atomic::AtomicBool::new(false),
        fpu: crate::obj::FpuArea::initial(),
    });
    SCHED.borrow().idle = Some(idle);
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
    let home = t.sched.owner();
    if home != crate::cpu::current() {
        crate::cpu::post(home, crate::cpu::Msg::Wake(t.clone()));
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

pub fn on_tick() {
    let mut sched = SCHED.borrow();
    if let Some(cur) = &sched.current {
        let mut s = cur.sched.borrow();
        if s.slice_left > 0 {
            s.slice_left -= 1;
        }
        if s.slice_left == 0 && s.priority > 0 {
            drop(s);
            sched.need_resched = true;
        }
    }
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
        if let Some(caller) = cur.reply_to.borrow().take() {
            caller.set_return(prism_abi::Error::Interrupted as i64 as u64, 0);
            drop(sched);
            make_ready(&caller);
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
            s.slice_left = SLICE_TICKS;
            let p = s.priority as usize;
            drop(s);
            if c.process.is_some() {
                sched.queues[p].push_back(c.clone());
            }
        }
    }

    let next = pick_next(&mut sched);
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
        // SAFETY: the area is this thread's own, 16-byte aligned, and nothing else touches
        // it while we run with interrupts disabled.
        unsafe { core::arch::asm!("fxsave64 [{0}]", in(reg) c.fpu.as_ptr(), options(nostack, preserves_flags)) };
    }
    switch_to(&mut sched, next)
}

fn switch_to(sched: &mut Scheduler, next: Arc<Thread>) -> *mut TrapFrame {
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
        let fs = if next.is_foreign() { next.fs_base.load(Ordering::Relaxed) } else { next.ipc_vaddr };
        FsBase::write(VirtAddr::new(fs));
        // SAFETY: a valid fxsave64 image (initial or saved by `finish`), 16-byte aligned.
        unsafe { core::arch::asm!("fxrstor64 [{0}]", in(reg) next.fpu.as_ptr(), options(nostack, preserves_flags)) };
    } else {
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
    if let Some(caller) = t.reply_to.borrow().take() {
        caller.set_return(prism_abi::Error::Interrupted as i64 as u64, 0);
        make_ready(&caller);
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
