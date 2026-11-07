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

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use prism_lockfree::Inbox;
use spin::Once;

use crate::obj::{Notification, Thread};

/// CPUs the kernel can run on.
pub const MAX_CPUS: usize = 64;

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

    /// Give the state to another CPU (a thread moving). The caller is the owner and does
    /// not touch it afterwards.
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

// --- CPUs online -------------------------------------------------------------------------

static ONLINE: AtomicU32 = AtomicU32::new(1);
static APIC_ID: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

/// CPUs running (they are numbered 0..count).
pub fn count() -> u32 {
    ONLINE.load(Ordering::Acquire)
}

pub fn set_apic_id(cpu: u32, id: u32) {
    APIC_ID[cpu as usize].store(id, Ordering::Relaxed);
}

/// An AP is up and scheduling.
pub fn mark_online(cpu: u32) {
    ONLINE.fetch_max(cpu + 1, Ordering::AcqRel);
}

fn kick(cpu: u32) {
    use crate::arch::x86_64::{apic, idt::VECTOR_IPI};
    apic::send_ipi(APIC_ID[cpu as usize].load(Ordering::Relaxed), VECTOR_IPI);
}

// --- messages between CPUs ---------------------------------------------------------------

/// Work to run on the CPU that owns a thread.
pub type ThreadWork = Box<dyn FnOnce(&Arc<Thread>) + Send>;

/// Work one CPU hands another.
pub enum Msg {
    /// Make this thread (now owned by the receiving CPU) ready; it goes on to its home
    /// CPU if this is not it.
    Wake(Arc<Thread>),
    /// This thread moved here (or was stolen): make it ready here.
    Arrive(Arc<Thread>),
    /// The CPU named is idle: hand it a ready thread if there is one.
    Steal(u32),
    /// Run this on the CPU that owns the thread (forwarded if the thread has moved on).
    OnThread(Arc<Thread>, ThreadWork),
    /// Bits were set on a notification this CPU owns: wake a waiter.
    Signal(Arc<Notification>),
}

static INBOX: [Once<Inbox<Msg>>; MAX_CPUS] = [const { Once::new() }; MAX_CPUS];
/// Messages that had to follow a thread to another CPU (diagnostics: a storm of these
/// is a thread bouncing between CPUs).
pub static FORWARDED: AtomicU64 = AtomicU64::new(0);

fn inbox(cpu: u32) -> &'static Inbox<Msg> {
    INBOX[cpu as usize].get().expect("inboxes not set up")
}

/// Make every CPU's inbox (at boot, so that no trap path allocates).
pub fn init_inboxes() {
    for i in &INBOX {
        i.call_once(Inbox::new);
    }
}

/// Hand `msg` to CPU `cpu`: done now when it is this CPU, else queued for it and the CPU
/// interrupted so it looks at once.
pub fn post(cpu: u32, msg: Msg) {
    if cpu == current() {
        handle(msg);
        return;
    }
    inbox(cpu).push(msg);
    kick(cpu);
}

/// Run `f` on the CPU that owns `t` (now, if that is this one).
pub fn on_thread(t: &Arc<Thread>, f: impl FnOnce(&Arc<Thread>) + Send + 'static) {
    let owner = t.owner();
    if owner == current() {
        f(t);
    } else {
        post(owner, Msg::OnThread(t.clone(), Box::new(f)));
    }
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
        Msg::Arrive(t) => crate::sched::queue_here(&t),
        Msg::Steal(thief) => crate::sched::give_work(thief),
        Msg::OnThread(t, f) => {
            if t.owner() == current() {
                f(&t);
            } else {
                // It moved while the message travelled: follow it.
                FORWARDED.fetch_add(1, Ordering::Relaxed);
                post(t.owner(), Msg::OnThread(t, f));
            }
        }
        Msg::Signal(n) => crate::ipc::notification_wake(&n),
    }
}

// --- TLB shootdown -------------------------------------------------------------------------

/// The page table each CPU has loaded.
static ACTIVE_CR3: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Flush requests made of each CPU, and the last one it carried out.
static FLUSH_REQ: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static FLUSH_DONE: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// This CPU is about to load page table `l4`.
pub fn note_cr3(l4: u64) {
    ACTIVE_CR3[current() as usize].store(l4, Ordering::SeqCst);
}

/// Carry out flush requests other CPUs made of this one.
pub fn flush_check() {
    let me = current() as usize;
    let req = FLUSH_REQ[me].load(Ordering::Acquire);
    if req != FLUSH_DONE[me].load(Ordering::Relaxed) {
        x86_64::instructions::tlb::flush_all();
        FLUSH_DONE[me].store(req, Ordering::Release);
    }
}

/// Mappings of page table `l4` were removed: make every other CPU that has it loaded flush
/// its TLB, and wait until they have (only then may the frames be reused). The caller
/// holds no lock another CPU could be spinning on.
pub fn shootdown(l4: u64) {
    let me = current();
    core::sync::atomic::fence(Ordering::SeqCst);
    let mut waits: [u64; MAX_CPUS] = [0; MAX_CPUS];
    for c in 0..count() {
        if c != me && ACTIVE_CR3[c as usize].load(Ordering::SeqCst) == l4 {
            waits[c as usize] = FLUSH_REQ[c as usize].fetch_add(1, Ordering::AcqRel) + 1;
            kick(c);
        }
    }
    for c in 0..count() as usize {
        while waits[c] != 0 && FLUSH_DONE[c].load(Ordering::Acquire) < waits[c] {
            // Another CPU may be waiting for us the same way.
            flush_check();
            core::hint::spin_loop();
        }
    }
}

// --- counted locks ---------------------------------------------------------------------

/// A spin lock that counts how often a CPU found it taken (SMP step S3: the locks left,
/// a process's capability table and address space, are justified by these numbers).
pub struct Lock<T> {
    inner: spin::Mutex<T>,
}

static LOCK_TAKEN: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static LOCK_WAITED: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

impl<T> Lock<T> {
    pub const fn new(v: T) -> Lock<T> {
        Lock { inner: spin::Mutex::new(v) }
    }

    pub fn lock(&self) -> spin::MutexGuard<'_, T> {
        let me = current() as usize;
        LOCK_TAKEN[me].fetch_add(1, Ordering::Relaxed);
        if let Some(g) = self.inner.try_lock() {
            return g;
        }
        LOCK_WAITED[me].fetch_add(1, Ordering::Relaxed);
        self.inner.lock()
    }
}

/// (acquisitions that had to wait, all acquisitions), every CPU.
pub fn lock_stats() -> (u64, u64) {
    let sum = |a: &[AtomicU64; MAX_CPUS]| a.iter().map(|x| x.load(Ordering::Relaxed)).sum();
    (sum(&LOCK_WAITED), sum(&LOCK_TAKEN))
}
