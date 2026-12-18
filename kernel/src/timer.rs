//! One-shot timers that signal a `Notification` after a delay. Each CPU keeps its own
//! list (no lock: SMP proposal), set by the threads running there and checked on its tick;
//! the list is short (a few per service) so a linear scan is fine.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::cpu::{CpuCell, PerCpuSlot};

use crate::arch::x86_64::tsc::uptime_us;
use crate::obj::Notification;

struct Timer {
    deadline: u64,
    ntf: Arc<Notification>,
    bits: u64,
}

static TIMERS: PerCpuSlot<Vec<Timer>> = PerCpuSlot::new([const { CpuCell::on(0, Vec::new()) }; crate::cpu::MAX_CPUS]);

/// Every CPU owns its own list: call once at boot.
pub fn init() {
    TIMERS.assign_owners();
}

/// Pending timers per notification on one CPU, at most (each with other bits).
pub const PER_NOTIFICATION: usize = 16;

/// One pending timer per (notification, bits) on a CPU: setting it again keeps the earlier
/// deadline (a wake-up never comes later than asked; an early one is one any notification
/// can have, its holders signal it too). Different bits are different timers (the shell
/// waits for a program's exit and for its own timeout on one notification), at most
/// `PER_NOTIFICATION` of them: a program cannot grow this list, scanned with interrupts off
/// on every tick from the kernel heap, beyond that per notification it holds. False: too
/// many.
pub fn set(ntf: Arc<Notification>, ms: u64, bits: u64) -> bool {
    let deadline = uptime_us().saturating_add(ms.max(1).saturating_mul(1000));
    let mut t = TIMERS.borrow();
    if let Some(x) = t.iter_mut().find(|x| Arc::ptr_eq(&x.ntf, &ntf) && x.bits == bits) {
        x.deadline = x.deadline.min(deadline);
        return true;
    }
    if t.iter().filter(|x| Arc::ptr_eq(&x.ntf, &ntf)).count() >= PER_NOTIFICATION {
        return false;
    }
    t.push(Timer { deadline, ntf, bits });
    true
}

/// The soonest deadline (uptime us) of this CPU's timers, `u64::MAX` for none. With
/// interrupts off (the list is also the timer interrupt's).
pub fn next_deadline() -> u64 {
    TIMERS.borrow().iter().map(|x| x.deadline).min().unwrap_or(u64::MAX)
}

/// Timers pending on this CPU (a test's measure).
#[allow(dead_code)]
pub fn pending() -> usize {
    TIMERS.borrow().len()
}

/// Called from the timer interrupt. Fires every expired timer.
pub fn on_tick() {
    let now = uptime_us();
    let fired: Vec<Timer> = {
        let mut t = TIMERS.borrow();
        if t.iter().all(|x| x.deadline > now) {
            return;
        }
        let (due, rest): (Vec<_>, Vec<_>) = t.drain(..).partition(|x| x.deadline <= now);
        *t = rest;
        due
    };
    for t in fired {
        crate::ipc::notification_signal(&t.ntf, t.bits);
    }
}
