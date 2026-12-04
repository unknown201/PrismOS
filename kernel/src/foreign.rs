//! Foreign-ABI supervision (spec Section 4.2): a `FOREIGN_ABI` process's syscalls and
//! faults are delivered to its supervisor endpoint as messages, and the thread resumes
//! with whatever the supervisor replies. This is the mechanism `linuxd` builds on.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use prism_abi::foreign::*;
use prism_abi::{Error, Rights};

use crate::arch::x86_64::trap::TrapFrame;
use crate::cap::{Capability, Object};
use crate::ipc;
use crate::obj::{Thread, ThreadState};
use crate::sched;

const LINUX_SCHED_YIELD: u64 = 24;

fn badge_for(t: &Thread) -> u64 {
    let pid = t.process.as_ref().map(|p| p.pid).unwrap_or(0);
    (pid << 16) | t.index as u64
}

fn fill_registers(t: &Thread, frame: &TrapFrame, label: u64) -> bool {
    let Some(buf) = t.ipc_buffer() else { return false };
    buf.label = label;
    buf.cap_count = 0;
    buf.data[R_RAX] = frame.rax;
    buf.data[R_RDI] = frame.rdi;
    buf.data[R_RSI] = frame.rsi;
    buf.data[R_RDX] = frame.rdx;
    buf.data[R_R10] = frame.r10;
    buf.data[R_R8] = frame.r8;
    buf.data[R_R9] = frame.r9;
    buf.data[R_RIP] = frame.rip;
    buf.data[R_RSP] = frame.rsp;
    buf.data[R_RBP] = frame.rbp;
    buf.data[R_RBX] = frame.rbx;
    buf.data[R_R12] = frame.r12;
    buf.data[R_R13] = frame.r13;
    buf.data[R_R14] = frame.r14;
    buf.data[R_R15] = frame.r15;
    buf.data[R_FS_BASE] = t.fs_base.load(Ordering::Relaxed);
    buf.data[R_RCX] = frame.rcx;
    buf.data[R_R11] = frame.r11;
    buf.data[FAULT_VECTOR] = 0;
    buf.data[FAULT_CODE] = 0;
    buf.data[FAULT_ADDR] = 0;
    buf.data[R_RFLAGS] = frame.rflags;
    buf.len = (R_RFLAGS + 1) as u32;
    true
}

enum Call {
    Sent,
    /// No supervisor (the thread is then killed by the caller).
    NoSupervisor,
    /// The supervisor's endpoint belongs to this CPU: the thread must move there first.
    MoveTo(u32),
}

/// Send the message in the thread's IPC buffer to the supervisor as a `call`.
fn call_supervisor(t: &Arc<Thread>) -> Call {
    let Some(p) = &t.process else { return Call::NoSupervisor };
    let me = crate::cpu::current();
    // The supervisor serving this CPU, if the supervisor runs one here; otherwise the
    // process's one supervisor, wherever it is.
    let here = p.supervisors.lock().get(me as usize).cloned().flatten();
    let Some(ep) = here.or_else(|| p.supervisor.lock().clone()) else { return Call::NoSupervisor };
    let owner = ep.senders.owner();
    if owner != me {
        return Call::MoveTo(owner);
    }
    let cap = Capability {
        object: Object::Endpoint(ep.clone()),
        rights: Rights::SEND,
        badge: badge_for(t),
    };
    // Always blocks (the supervisor replies through `on_reply`), unless the supervisor is
    // already waiting, in which case the thread parks in BlockedReply straight away.
    *t.supervisor_call.lock() = (true, None);
    let _ = ipc::send(t, &ep, &cap, true);
    Call::Sent
}

/// A redirected syscall from the current (foreign) thread.
pub fn on_syscall(t: &Arc<Thread>, frame: &mut TrapFrame) {
    // futex wait and wake are the kernel's (a pending interrupt sends a wait on to the
    // supervisor, which delivers the signal).
    if let Some(outcome) = crate::futex::on_syscall(t, frame).or_else(|| crate::vclock::on_syscall(t, frame)) {
        if let ipc::Outcome::Done(v) = outcome {
            frame.rax = v;
        }
        return;
    }
    // sched_yield needs nothing of the supervisor (the ONNX detector's idle workers call it
    // thousands of times a second, each a round trip before).
    if frame.rax == LINUX_SCHED_YIELD {
        sched::yield_current();
        frame.rax = 0;
        return;
    }
    // The supervisor sees the thread now; a requested interrupt is moot.
    t.interrupt_pending.store(false, Ordering::Relaxed);
    crate::prof::linux_call(t, frame.rax);
    if !fill_registers(t, frame, SYSCALL) {
        crate::kprintln!("{}: foreign syscall {} with no IPC buffer; thread killed", t.name(), frame.rax);
        sched::exit_current();
        return;
    }
    match call_supervisor(t) {
        Call::Sent => {}
        // Re-issued on the supervisor's CPU.
        Call::MoveTo(cpu) => crate::syscall::rerun_on(frame, cpu),
        Call::NoSupervisor => {
            crate::kprintln!("{}: foreign syscall {} with no supervisor; thread killed", t.name(), frame.rax);
            sched::exit_current();
        }
    }
}

/// `ForeignInterrupt` was requested and the current (foreign) thread is about to return to
/// user mode from an interrupt: call the supervisor with its registers instead.
pub fn on_interrupt(t: &Arc<Thread>, frame: &mut TrapFrame) {
    if !fill_registers(t, frame, INTERRUPT) {
        return;
    }
    if let Call::MoveTo(cpu) = call_supervisor(t) {
        // Delivered when it next returns to user mode, there.
        t.interrupt_pending.store(true, Ordering::Relaxed);
        sched::move_current(cpu);
    }
}

/// Deliver a pending `ForeignInterrupt` if `frame` returns the current thread to user mode.
pub fn check_interrupt(frame: &mut TrapFrame) {
    if !frame.from_user() {
        return;
    }
    if let Some(cur) = sched::current()
        && cur.is_foreign()
        && cur.state() == ThreadState::Running
        && cur.interrupt_pending.swap(false, Ordering::Relaxed)
    {
        on_interrupt(&cur, frame);
    }
}

/// A fault in the current (foreign) thread. Returns true when it was delivered.
pub fn on_fault(t: &Arc<Thread>, frame: &mut TrapFrame, addr: u64) -> bool {
    on_fault_as(t, frame, addr, frame.vector)
}

/// A fault delivered with `vector` in its message (`FAULT_NO_MEMORY`: the kernel could
/// not serve an anonymous-memory fault).
pub fn on_fault_as(t: &Arc<Thread>, frame: &mut TrapFrame, addr: u64, vector: u64) -> bool {
    t.interrupt_pending.store(false, Ordering::Relaxed);
    if !fill_registers(t, frame, FAULT) {
        return false;
    }
    if let Some(buf) = t.ipc_buffer() {
        buf.data[FAULT_VECTOR] = vector;
        buf.data[FAULT_CODE] = frame.error_code;
        buf.data[FAULT_ADDR] = addr;
        buf.len = (R_RFLAGS + 1) as u32;
    }
    match call_supervisor(t) {
        Call::Sent => true,
        Call::NoSupervisor => false,
        Call::MoveTo(cpu) => {
            // The faulting instruction runs again there and faults again.
            sched::move_current(cpu);
            true
        }
    }
}

/// `ForeignResume`: the supervisor finishes a parked syscall with the message in its own
/// IPC buffer. On a thread that was created and not yet started, a `REPLY_REGISTERS`
/// message loads its initial registers instead (how `clone` children get the parent's
/// state); the thread stays suspended until `ThreadStart`.
pub fn resume(cur: &Arc<Thread>, t: &Arc<Thread>) -> Result<(), Error> {
    if !t.is_foreign() {
        return Err(Error::InvalidArgument);
    }
    let Some(src) = cur.ipc_buffer() else { return Err(Error::InvalidArgument) };
    let len = (src.len as usize).min(prism_abi::IPC_DATA_WORDS);
    if t.owner() == crate::cpu::current() {
        return finish_resume(t, src.label, &src.data[..len]);
    }
    // The thread belongs to another CPU: its state and IPC buffer are that CPU's to
    // touch, so the reply travels there as a message (the caller stays put).
    let label = src.label;
    let data: alloc::vec::Vec<u64> = src.data[..len].to_vec();
    crate::cpu::on_thread(t, move |t| {
        if let Err(e) = finish_resume(t, label, &data) {
            crate::kprintln!("{}: resume on CPU {} failed: {e:?}", t.name(), crate::cpu::current());
        }
    });
    Ok(())
}

/// Load a supervisor reply into `t`'s IPC buffer and act on it. On `t`'s CPU.
fn finish_resume(t: &Arc<Thread>, label: u64, data: &[u64]) -> Result<(), Error> {
    {
        // The supervisor parked the thread and finished its wait before its reply to the
        // thread's call got here: keep the resume for that reply (`on_supervisor_reply`).
        // Applied now it would let the thread run on, and the late reply would land on
        // its next call (parked there with nobody to finish it); refused, it was lost.
        let mut call = t.supervisor_call.lock();
        if call.0 {
            call.1 = Some((label, data.to_vec()));
            return Ok(());
        }
    }
    let state = t.state();
    if !matches!(state, ThreadState::BlockedReply | ThreadState::Suspended) || t.reply_to.borrow().is_some() {
        return Err(Error::Busy);
    }
    let Some(dst) = t.ipc_buffer() else { return Err(Error::InvalidArgument) };
    dst.label = label;
    dst.len = data.len() as u32;
    dst.data[..data.len()].copy_from_slice(data);
    dst.cap_count = 0;
    // Finished by another thread's call or by the supervisor's event thread, which run on.
    on_reply(t, true);
    Ok(())
}

/// The supervisor's own reply to `t`'s call: act on it, then on a resume that arrived
/// before it (only after a park; any other reply makes it moot).
pub fn on_supervisor_reply(t: &Arc<Thread>) {
    let early = {
        let mut call = t.supervisor_call.lock();
        call.0 = false;
        call.1.take()
    };
    let parked = t.ipc_buffer().is_some_and(|b| b.label == REPLY_PARK);
    crate::prof::linux_reply(t, parked);
    on_reply(t, false);
    if parked && let Some((label, data)) = early {
        let Some(dst) = t.ipc_buffer() else { return };
        dst.label = label;
        dst.len = data.len() as u32;
        dst.data[..data.len()].copy_from_slice(&data);
        dst.cap_count = 0;
        on_reply(t, true);
    }
}

/// An address a user thread may run from or point its FS base at: below the end of the
/// user half (`USER_END` itself is not canonical). 0 is allowed: a thread with no TLS yet,
/// or a fault the thread takes itself.
fn user_address(a: u64) -> bool {
    a < crate::mm::addrspace::USER_END
}

/// The supervisor replied to `t`'s message: load the result and let it run. `spread`: the
/// one that finished it runs on, so the thread may go to an idle CPU.
/// What `on_reply` uses of a reply, read once from the thread's IPC page.
struct Reply {
    label: u64,
    len: u32,
    data: [u64; R_RFLAGS + 1],
}

impl Reply {
    fn read(page: &prism_abi::IpcBuffer) -> Reply {
        // SAFETY: plain reads of words of a mapped page; volatile, so each is read exactly
        // once here and never again from the page.
        unsafe {
            let mut data = [0u64; R_RFLAGS + 1];
            for (i, w) in data.iter_mut().enumerate() {
                *w = core::ptr::read_volatile(&page.data[i]);
            }
            Reply { label: core::ptr::read_volatile(&page.label), len: core::ptr::read_volatile(&page.len), data }
        }
    }
}

pub fn on_reply(t: &Arc<Thread>, spread: bool) {
    let ready = |t: &Arc<Thread>| if spread { sched::make_ready_spread(t) } else { sched::make_ready(t) };
    // Whatever was pending, the supervisor has just decided what the thread does next.
    t.interrupt_pending.store(false, Ordering::Relaxed);
    let Some(page) = t.ipc_buffer() else {
        sched::kill_thread(t);
        return;
    };
    // The page is mapped writable into the thread's own process, so a sibling thread can
    // change it while this runs (review 3, H1): read what is used once, check and apply that
    // copy, never the page again.
    let buf = Reply::read(page);
    match buf.label {
        REPLY_PARK => {
            // Stays BlockedReply with no one to reply; `ForeignResume` finishes it.
        }
        REPLY_KILL => {
            sched::kill_thread(t);
        }
        // Addresses the thread will run from must be user-half addresses: a supervisor
        // (any process may create and supervise a FOREIGN_ABI child) must not make the
        // kernel load a non-canonical or kernel `rip` (iretq faults in ring 0), `rsp` or
        // FS base (a panic at the next switch). A reply that names one ends the thread.
        REPLY_REGISTERS if !user_address(buf.data[R_RIP]) || !user_address(buf.data[R_RSP]) || !user_address(buf.data[R_FS_BASE]) => {
            sched::kill_thread(t);
        }
        REPLY_REGISTERS => {
            let mut s = t.sched.borrow();
            // SAFETY: the thread is blocked; its frame sits at the top of its own kernel stack.
            let f = unsafe { &mut *s.saved_frame };
            s.pending_ret = None;
            f.rax = buf.data[R_RAX];
            f.rdi = buf.data[R_RDI];
            f.rsi = buf.data[R_RSI];
            f.rdx = buf.data[R_RDX];
            f.r10 = buf.data[R_R10];
            f.r8 = buf.data[R_R8];
            f.r9 = buf.data[R_R9];
            f.rip = buf.data[R_RIP];
            f.rsp = buf.data[R_RSP];
            f.rbp = buf.data[R_RBP];
            f.rbx = buf.data[R_RBX];
            f.r12 = buf.data[R_R12];
            f.r13 = buf.data[R_R13];
            f.r14 = buf.data[R_R14];
            f.r15 = buf.data[R_R15];
            if buf.len as usize > R_R11 {
                f.rcx = buf.data[R_RCX];
                f.r11 = buf.data[R_R11];
            }
            // The status flags and DF, nothing else of rflags (never IF or IOPL).
            if buf.len as usize > R_RFLAGS {
                f.rflags = (f.rflags & !RFLAGS_USER) | (buf.data[R_RFLAGS] & RFLAGS_USER);
            }
            drop(s);
            t.fs_base.store(buf.data[R_FS_BASE], Ordering::Relaxed);
            if t.state() == ThreadState::BlockedReply {
                ready(t);
            }
        }
        _ => {
            // Only rax changes: the Linux ABI preserves every other register across a
            // syscall (rcx/r11 are clobbered by the instruction itself).
            let rax = if buf.len > 0 { buf.data[0] } else { Error::Fault as i64 as u64 };
            {
                let mut s = t.sched.borrow();
                s.pending_ret = None;
                if !s.saved_frame.is_null() {
                    // SAFETY: the thread is blocked; its frame sits on its own kernel stack.
                    unsafe { (*s.saved_frame).rax = rax };
                }
            }
            if t.state() == ThreadState::BlockedReply {
                ready(t);
            }
        }
    }
}
