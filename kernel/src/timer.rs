//! One-shot timers that signal a `Notification` after a delay. Checked on every tick; the
//! list is short (a few per service) so a linear scan is fine.

use alloc::sync::Arc;
use alloc::vec::Vec;

use spin::Mutex;

use crate::arch::x86_64::apic::{TICK_HZ, ticks};
use crate::obj::Notification;

struct Timer {
    deadline: u64,
    ntf: Arc<Notification>,
    bits: u64,
}

static TIMERS: Mutex<Vec<Timer>> = Mutex::new(Vec::new());

pub fn set(ntf: Arc<Notification>, ms: u64, bits: u64) {
    let deadline = ticks() + ms.max(1) * TICK_HZ / 1000;
    TIMERS.lock().push(Timer { deadline, ntf, bits });
}

/// Called from the timer interrupt. Fires every expired timer.
pub fn on_tick() {
    let now = ticks();
    let fired: Vec<Timer> = {
        let mut t = TIMERS.lock();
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
