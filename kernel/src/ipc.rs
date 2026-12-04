//! Synchronous endpoints and asynchronous notifications (ADR-005).
//!
//! Message data lives in each thread's IPC buffer page; the kernel copies between the two
//! pages at rendezvous and moves capabilities between tables.
//!
//! SMP: an endpoint's queues and a notification's waiters belong to the CPU that created
//! the object. `send`, `recv`, `reply` and `notification_wait` run on that CPU (the system
//! call moves the thread there first, see `syscall::owner_cpu`), so every thread they
//! touch is owned by the CPU running them. A signal from another CPU sets the bits at once
//! and asks the owner to wake a waiter.

use alloc::sync::Arc;

use prism_abi::{Error, IPC_CAP_SLOTS, IPC_DATA_WORDS, Rights};

use crate::cap::Capability;
use crate::obj::{BlockedOn, Endpoint, Notification, Thread, ThreadState};
use crate::sched;

/// Outcome of a syscall that may block: `Done(v)` returns `v` now; `Blocked` means the
/// return value is delivered later through `Thread::set_return`.
pub enum Outcome {
    Done(u64),
    Blocked,
}

/// Copy the message in `from`'s IPC buffer into `to`'s, transferring capabilities if the
/// sender's endpoint capability allowed it. `badge` is the sender's endpoint badge.
fn transfer(from: &Arc<Thread>, to: &Arc<Thread>, badge: u64, grant: bool) {
    let (Some(src), Some(dst)) = (from.ipc_buffer(), to.ipc_buffer()) else {
        return;
    };
    if from.is_foreign() {
        from.stages[2].store(crate::arch::x86_64::tsc::uptime_us(), core::sync::atomic::Ordering::Relaxed);
    }
    dst.label = src.label;
    let len = (src.len as usize).min(IPC_DATA_WORDS);
    dst.len = len as u32;
    dst.data[..len].copy_from_slice(&src.data[..len]);
    dst.badge = badge;
    dst.cap_count = 0;
    dst.caps = [0; IPC_CAP_SLOTS];

    let ncaps = (src.cap_count as usize).min(IPC_CAP_SLOTS);
    if ncaps == 0 || !grant {
        return;
    }
    let (Some(fp), Some(tp)) = (&from.process, &to.process) else {
        return;
    };
    let src_caps = fp.caps.lock();
    let mut dst_caps = tp.caps.lock();
    let mut placed = 0;
    for i in 0..ncaps {
        if let Ok(cap) = src_caps.get(src.caps[i])
            && let Ok(slot) = dst_caps.insert(0, cap.clone())
        {
            dst.caps[placed] = slot;
            placed += 1;
        }
    }
    dst.cap_count = placed as u32;
}

fn park_on_endpoint(t: &Arc<Thread>, ep: &Arc<Endpoint>, state: ThreadState) {
    *t.blocked_on.borrow() = Some(BlockedOn::Endpoint(ep.clone()));
    match state {
        ThreadState::BlockedSend => ep.senders.borrow().push_back(t.clone()),
        ThreadState::BlockedRecv => ep.receivers.borrow().push_back(t.clone()),
        _ => {}
    }
    sched::block_current(state);
}

/// `send`/`call`: deliver to a waiting receiver or block until one arrives.
pub fn send(cur: &Arc<Thread>, ep: &Arc<Endpoint>, cap: &Capability, want_reply: bool) -> Outcome {
    let grant = cap.rights.contains(Rights::GRANT);
    let receiver = pop_live(&mut ep.receivers.borrow(), ThreadState::BlockedRecv);
    match receiver {
        Some(rx) => {
            transfer(cur, &rx, cap.badge, grant);
            *rx.blocked_on.borrow() = None;
            if want_reply {
                *rx.reply_to.borrow() = Some(cur.clone());
                *cur.blocked_on.borrow() = None;
                sched::block_current(ThreadState::BlockedReply);
                rx.set_return(0, 0);
                sched::make_ready(&rx);
                Outcome::Blocked
            } else {
                rx.set_return(0, 0);
                sched::make_ready(&rx);
                Outcome::Done(0)
            }
        }
        None => {
            *cur.wants_reply.borrow() = want_reply;
            // The badge and grant right travel with the blocked sender.
            cur.sched.borrow().pending_ret = None;
            *cur.pending_send.borrow() = (cap.badge, grant);
            park_on_endpoint(cur, ep, ThreadState::BlockedSend);
            Outcome::Blocked
        }
    }
}

/// Pop the first waiter that is still blocked in `state`; dead or already-woken threads
/// left behind by `ProcDestroy` are dropped.
fn pop_live(q: &mut alloc::collections::VecDeque<Arc<Thread>>, state: ThreadState) -> Option<Arc<Thread>> {
    while let Some(t) = q.pop_front() {
        if t.state() == state {
            return Some(t);
        }
    }
    None
}


/// `recv`: take a waiting sender's message or block.
pub fn recv(cur: &Arc<Thread>, ep: &Arc<Endpoint>) -> Outcome {
    let sender = pop_live(&mut ep.senders.borrow(), ThreadState::BlockedSend);
    match sender {
        Some(tx) => {
            let (badge, grant) = core::mem::take(&mut *tx.pending_send.borrow());
            transfer(&tx, cur, badge, grant);
            *tx.blocked_on.borrow() = None;
            if *tx.wants_reply.borrow() {
                *cur.reply_to.borrow() = Some(tx.clone());
                tx.set_state(ThreadState::BlockedReply);
            } else {
                tx.set_return(0, 0);
                sched::make_ready(&tx);
            }
            Outcome::Done(0)
        }
        None => {
            park_on_endpoint(cur, ep, ThreadState::BlockedRecv);
            Outcome::Blocked
        }
    }
}

/// `reply`: send our IPC buffer back to the thread whose call we hold.
pub fn reply(cur: &Arc<Thread>) -> Result<(), Error> {
    let caller = cur.reply_to.borrow().take().ok_or(Error::NotFound)?;
    if caller.state() != ThreadState::BlockedReply {
        return Err(Error::NotFound);
    }
    // Replies may carry capabilities (e.g. a server handing out a notification).
    transfer(cur, &caller, 0, true);
    if caller.is_foreign() {
        caller.stages[3].store(crate::arch::x86_64::tsc::uptime_us(), core::sync::atomic::Ordering::Relaxed);
        // The reply is the result of a redirected syscall (spec 4.2).
        crate::foreign::on_supervisor_reply(&caller);
    } else {
        caller.set_return(0, 0);
        sched::make_ready(&caller);
    }
    Ok(())
}

pub fn notification_signal(ntf: &Arc<Notification>, bits: u64) {
    ntf.word.fetch_or(bits, core::sync::atomic::Ordering::AcqRel);
    let owner = ntf.waiters.owner();
    if owner != crate::cpu::current() {
        crate::cpu::post(owner, crate::cpu::Msg::Signal(ntf.clone()));
        return;
    }
    notification_wake(ntf);
}

/// Wake a waiter of `ntf` (on the CPU that owns it) if bits are set.
pub fn notification_wake(ntf: &Arc<Notification>) {
    if ntf.word.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return;
    }
    let waiter = pop_live(&mut ntf.waiters.borrow(), ThreadState::BlockedNotification);
    if let Some(w) = waiter {
        let word = ntf.word.swap(0, core::sync::atomic::Ordering::Relaxed);
        *w.blocked_on.borrow() = None;
        w.set_return(word, 0);
        sched::make_ready(&w);
    }
}

pub fn notification_wait(cur: &Arc<Thread>, ntf: &Arc<Notification>) -> Outcome {
    let word = ntf.word.swap(0, core::sync::atomic::Ordering::Relaxed);
    if word != 0 {
        return Outcome::Done(word);
    }
    *cur.blocked_on.borrow() = Some(BlockedOn::Notification(ntf.clone()));
    ntf.waiters.borrow().push_back(cur.clone());
    sched::block_current(ThreadState::BlockedNotification);
    Outcome::Blocked
}

pub fn notification_poll(ntf: &Arc<Notification>) -> u64 {
    ntf.word.swap(0, core::sync::atomic::Ordering::Relaxed)
}
