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

pub fn set(ntf: Arc<Notification>, ms: u64, bits: u64) {
    let deadline = uptime_us() + ms.max(1) * 1000;
    TIMERS.borrow().push(Timer { deadline, ntf, bits });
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
