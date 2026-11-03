//! Per-CPU ownership (SMP proposal, 2026-11-02): state that one CPU owns and only that CPU
//! touches, so it needs no lock. The kernel runs with interrupts off, so the owner's access
//! is already exclusive; what is left to guard against is another CPU touching it (a bug:
//! it must send the owner a message instead) and re-entry on the same CPU (also a bug; a
//! spin lock would have deadlocked). Both are checked.
//!
//! - [`CpuCell`]: an object's state, owned by one CPU (a thread's by its home CPU; an
//!   endpoint's or notification's by the CPU that made it).
//! - [`PerCpuSlot`]: one value per CPU (the scheduler, the timers), reached by the CPU it
//!   belongs to.
//! - [`post`]: work for another CPU, pushed onto its inbox (lock-free; the owner takes it on
//!   its next kernel entry).

use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use prism_lockfree::Inbox;
use spin::Once;

use crate::obj::Thread;

/// CPUs the kernel can run on.
pub const MAX_CPUS: usize = 16;

/// The CPU running this code.
#[inline]
pub fn current() -> u32 {
    crate::arch::x86_64::percpu::get().cpu_id as u32
}

/// State owned by one CPU.
pub struct CpuCell<T> {
    owner: AtomicU32,
    busy: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: the value is reached only by its owner CPU (checked in `borrow`), once at a time
// (checked), with interrupts off.
unsafe impl<T: Send> Send for CpuCell<T> {}
unsafe impl<T: Send> Sync for CpuCell<T> {}

impl<T> CpuCell<T> {
    /// Owned by the CPU that makes it.
    pub fn new(value: T) -> CpuCell<T> {
        CpuCell::on(current(), value)
    }

    pub const fn on(cpu: u32, value: T) -> CpuCell<T> {
        CpuCell { owner: AtomicU32::new(cpu), busy: AtomicBool::new(false), value: UnsafeCell::new(value) }
    }

    pub fn owner(&self) -> u32 {
        self.owner.load(Ordering::Acquire)
    }

    #[track_caller]
    pub fn borrow(&self) -> CpuRef<'_, T> {
        let me = current();
        let owner = self.owner();
        assert_eq!(me, owner, "CPU {me} touched state owned by CPU {owner}");
        assert!(!self.busy.swap(true, Ordering::Relaxed), "CPU {me} re-entered state it is using");
        CpuRef { cell: self }
    }

    /// Give the state to another CPU (a thread moving home). The caller is the owner and
    /// does not touch it afterwards.
    #[allow(dead_code)] // threads move between CPUs from SMP step S1 on
    pub fn hand_over(&self, to: u32) {
        let me = current();
        let prev = self.owner.swap(to, Ordering::AcqRel);
        assert_eq!(prev, me, "CPU {me} handed over state owned by CPU {prev}");
    }
}

pub struct CpuRef<'a, T> {
    cell: &'a CpuCell<T>,
}

impl<T> Deref for CpuRef<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the owner holds the only borrow (checked in `borrow`).
        unsafe { &*self.cell.value.get() }
    }
}

impl<T> DerefMut for CpuRef<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as in `deref`.
        unsafe { &mut *self.cell.value.get() }
    }
}

impl<T> Drop for CpuRef<'_, T> {
    fn drop(&mut self) {
        self.cell.busy.store(false, Ordering::Relaxed);
    }
}

/// One value per CPU; each CPU reaches only its own.
pub struct PerCpuSlot<T> {
    slots: [CpuCell<T>; MAX_CPUS],
}

impl<T> PerCpuSlot<T> {
    /// `make(i)` builds CPU i's value.
    pub const fn new(slots: [CpuCell<T>; MAX_CPUS]) -> PerCpuSlot<T> {
        PerCpuSlot { slots }
    }

    #[track_caller]
    pub fn borrow(&self) -> CpuRef<'_, T> {
        self.slots[current() as usize].borrow()
    }

    /// Every CPU's value is owned by that CPU: call once at boot.
    pub fn assign_owners(&self) {
        for (i, s) in self.slots.iter().enumerate() {
            s.owner.store(i as u32, Ordering::Release);
        }
    }
}

// --- messages between CPUs ---------------------------------------------------------------

/// Work one CPU hands another.
pub enum Msg {
    /// Make this thread (homed on the receiving CPU) ready.
    Wake(Arc<Thread>),
}

static INBOX: [Once<Inbox<Msg>>; MAX_CPUS] = [const { Once::new() }; MAX_CPUS];

fn inbox(cpu: u32) -> &'static Inbox<Msg> {
    INBOX[cpu as usize].call_once(Inbox::new)
}

/// Hand `msg` to CPU `cpu`: done now when it is this CPU, else queued for it.
pub fn post(cpu: u32, msg: Msg) {
    if cpu == current() {
        handle(msg);
        return;
    }
    inbox(cpu).push(msg);
    // SMP step S1 adds the IPI that makes an idle CPU look at once; until then the other
    // CPU takes it on its next kernel entry (its timer tick at the latest).
}

/// Take what other CPUs sent this one (on every kernel entry).
pub fn drain() {
    let q = inbox(current());
    // SAFETY: this CPU is the inbox's only consumer, with interrupts off.
    while let Some(m) = unsafe { q.pop() } {
        handle(m);
    }
}

fn handle(msg: Msg) {
    match msg {
        Msg::Wake(t) => crate::sched::make_ready(&t),
    }
}
