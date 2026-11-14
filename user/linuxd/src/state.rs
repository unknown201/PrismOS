//! The task table and its locking.
//!
//! The table is a reader-writer lock over reference-counted task cells. A syscall,
//! interrupt or fault handler takes it for reading just long enough to find its task's
//! cell, then holds the cell's own lock for the work, so the handlers of different
//! processes run in parallel and a slow one (a store read, an exec) delays nobody else.
//! Work that reaches across tasks (fork's insertion, kill, wait, exit, `/proc`, moving a
//! program) takes the table for writing, and locks each cell it touches: a cell is
//! reachable through its `Arc` by a handler that let go of the table, so the write lock
//! alone owns the table, not the tasks. A writer waiting makes new readers stand back,
//! so a fork never starves behind a stream of syscalls; what readers hold is short now.
//!
//! A task that ends is taken out of the table under the write lock and buried once the
//! lock is let go (`WriteGuard`'s drop): destroying its kernel process, unmapping it and
//! closing its descriptors is the slow part, and it held the whole table for seconds.
//!
//! A contender spins briefly (a hold by another CPU's syscall is short) and then parks
//! on a notification of its own until the holder lets go. It never spins or yields for
//! long: the serve threads run at service priority, so a yielding serve thread is picked
//! again at once and every Linux thread on its CPU stands still until the lock is free;
//! a parked one leaves the CPU to them.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::mem::ManuallyDrop;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use prism_abi::CapSlot;
use prism_rt::ipc;

use crate::task::Task;

pub struct State {
    pub tasks: Vec<Option<Arc<TaskCell>>>,
}

/// Next Linux pid/tid (one namespace, as on Linux).
static NEXT_PID: AtomicU32 = AtomicU32::new(100);

pub fn next_pid() -> u32 {
    NEXT_PID.fetch_add(1, Ordering::Relaxed)
}

/// Pids up to `pid` are taken (a program that arrived from another node).
pub fn note_pid(pid: u32) {
    NEXT_PID.fetch_max(pid, Ordering::Relaxed);
}

/// Slots reserved by a fork in progress: the child is built under the parent's lock and
/// put in the table afterwards, and nobody else takes the slot meanwhile.
static RESERVED: [AtomicBool; crate::mm::MAX_TASKS] = [const { AtomicBool::new(false) }; crate::mm::MAX_TASKS];

pub fn release_slot(slot: usize) {
    RESERVED[slot].store(false, Ordering::Release);
}

impl State {
    /// A free slot, reserved for the caller (who holds the table for reading): the
    /// caller inserts into it later under the write lock and releases the reservation.
    pub fn free_slot(&self) -> Option<usize> {
        (0..self.tasks.len().min(crate::mm::MAX_TASKS))
            .find(|&i| self.tasks[i].is_none() && RESERVED[i].compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed).is_ok())
    }

    /// A free slot for a holder of the write lock, who inserts at once.
    pub fn free_slot_now(&self) -> Option<usize> {
        (0..self.tasks.len().min(crate::mm::MAX_TASKS)).find(|&i| self.tasks[i].is_none() && !RESERVED[i].load(Ordering::Acquire))
    }

    /// The slot of the task with kernel pid `kpid`.
    pub fn slot_of(&self, kpid: u64) -> Option<usize> {
        self.tasks.iter().position(|t| t.as_ref().is_some_and(|t| t.kpid == kpid))
    }

    /// The task with kernel pid `kpid` (its cell, to lock after letting the table go).
    pub fn cell(&self, kpid: u64) -> Option<Arc<TaskCell>> {
        self.tasks.iter().flatten().find(|t| t.kpid == kpid).cloned()
    }

    /// The cell in `slot`, if any.
    pub fn at(&self, slot: usize) -> Option<Arc<TaskCell>> {
        self.tasks.get(slot).and_then(|c| c.clone())
    }
}

// --- the instance ---------------------------------------------------------------------------

/// Running as one program's instance (ADR-018), not the node-wide service.
pub static INSTANCE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// The instance's program has started (its EXEC succeeded): from then on an empty table
/// means the program has ended.
pub static STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn instance() -> bool {
    INSTANCE.load(Ordering::Relaxed)
}

/// An instance whose program has ended (no task in the table, none left to tear down, no
/// vfork child or zombie: those are tasks too) ends itself as a whole; procd sees the
/// program end and destroys the instance, which takes anything left with it.
pub fn end_instance_if_done() {
    if !instance() || !STARTED.load(Ordering::Acquire) || !GRAVEYARD.lock().is_empty() {
        return;
    }
    let Some(st) = try_read_state() else { return };
    if st.tasks.iter().any(|t| t.is_some()) {
        return;
    }
    drop(st);
    prism_rt::dprintln!("linuxd: instance: the program has ended");
    let r = prism_rt::thread::process_destroy(0);
    // Only reached when the kernel refused: the instance stays, and says why.
    prism_rt::dprintln!("linuxd: instance: cannot end itself: {r:?}");
}

// --- the graveyard ---------------------------------------------------------------------------

/// Tasks taken out of the table, with their slots, to be torn down once the write lock
/// is let go. The slot stays reserved until then: its mirror of the task's memory is
/// still mapped, and a fork reusing the slot found it so (`fork mirror: AlreadyMapped`).
static GRAVEYARD: spin::Mutex<Vec<(Arc<TaskCell>, usize)>> = spin::Mutex::new(Vec::new());

/// Hand a task that left `slot` to the graveyard (the caller holds the write lock).
pub fn bury(cell: Arc<TaskCell>, slot: usize) {
    RESERVED[slot].store(true, Ordering::Release);
    GRAVEYARD.lock().push((cell, slot));
}

/// Tear down what the graveyard holds (with no table lock held); each slot is free again
/// once its task's memory is unmapped.
fn bury_the_dead() {
    loop {
        let next = GRAVEYARD.lock().pop();
        match next {
            Some((cell, slot)) => {
                crate::teardown(cell);
                release_slot(slot);
            }
            None => {
                end_instance_if_done();
                return;
            }
        }
    }
}

// --- parking -------------------------------------------------------------------------------

const MAX_THREADS: usize = prism_abi::MAX_THREADS_PER_PROCESS as usize;
/// Spins before parking, for a lock held briefly by another CPU.
const SPINS: u32 = 200;

/// Each thread's own notification, made on first use. A pinned serve thread makes it on
/// its CPU, so waiting on it never moves the thread.
static NTFS: [AtomicU32; MAX_THREADS] = [const { AtomicU32::new(0) }; MAX_THREADS];

fn my_ntf() -> CapSlot {
    let i = (prism_rt::thread_block().thread_index as usize).min(MAX_THREADS - 1);
    let n = NTFS[i].load(Ordering::Relaxed);
    if n != 0 {
        return n;
    }
    let n = ipc::notification_create().expect("lock notification");
    NTFS[i].store(n, Ordering::Relaxed);
    n
}

/// Threads parked on a lock: their notifications, signalled by whoever lets the lock go.
pub struct Waiters {
    any: AtomicBool,
    list: spin::Mutex<Vec<CapSlot>>,
}

impl Waiters {
    pub const fn new() -> Waiters {
        Waiters { any: AtomicBool::new(false), list: spin::Mutex::new(Vec::new()) }
    }

    /// Wait until the lock may be free: register, try once more (a release in between
    /// is not missed: the notification's bits stay set until waited for), then park.
    /// True when the lock was taken on that try.
    fn park(&self, try_lock: &mut dyn FnMut() -> bool) -> bool {
        let ntf = my_ntf();
        {
            let mut l = self.list.lock();
            l.push(ntf);
            self.any.store(true, Ordering::Release);
        }
        if try_lock() {
            return true;
        }
        let _ = ipc::wait(ntf);
        false
    }

    /// The lock was let go: wake everyone parked on it.
    fn wake_all(&self) {
        if !self.any.load(Ordering::Acquire) {
            return;
        }
        let parked: Vec<CapSlot> = {
            let mut l = self.list.lock();
            self.any.store(false, Ordering::Release);
            core::mem::take(&mut *l)
        };
        for n in parked {
            let _ = ipc::signal(n, 1);
        }
    }
}

/// Take a lock: spin a little, then park until it is let go.
fn acquire(waiters: &Waiters, mut try_lock: impl FnMut() -> bool) {
    for _ in 0..SPINS {
        if try_lock() {
            return;
        }
        core::hint::spin_loop();
    }
    loop {
        if waiters.park(&mut try_lock) || try_lock() {
            return;
        }
    }
}

// --- tasks ---------------------------------------------------------------------------------

/// A task in the table, reached through `lock()` only: by a handler that found it under
/// the table's read lock and let the table go, or by a writer owning the table.
pub struct TaskCell {
    /// The kernel pid, fixed for the task's life (readable without its lock).
    pub kpid: u64,
    /// Its Linux pid and owner, fixed for its life too (`/proc` is built from them without
    /// waiting for a task that is busy in a call).
    pub pid: u32,
    pub owner: u64,
    /// Its parent's pid, mirrored from the task (it changes only when the parent ends and
    /// it is handed to pid 1), so a parent's end finds its children without locking each.
    pub ppid: core::sync::atomic::AtomicU32,
    busy: AtomicBool,
    waiters: Waiters,
    /// Wake-ups (keys, see `wake::kick_task_key`) that found the task busy: the thread
    /// holding it runs them before it lets go (`after_settle`).
    wakes: spin::Mutex<alloc::vec::Vec<u64>>,
    /// When the first of those was posted (uptime us; 0: none).
    wakes_since: core::sync::atomic::AtomicU64,
    /// Children that ended while this task was busy (pid, pgid, wait status, exit code,
    /// signal): its next lock holder delivers them (`main::deliver_exits`), not the ending
    /// child's `finish`, which holds the table.
    exits: spin::Mutex<alloc::vec::Vec<(u32, u32, i32, i32, i32)>>,
    /// When the oldest of those was posted (uptime us; 0: none): a child's end not yet
    /// delivered for long is a lost one (the 30 s summary says so).
    exits_since: core::sync::atomic::AtomicU64,
    task: UnsafeCell<Task>,
}

// SAFETY: the task inside is reached through `lock()`, which admits one holder at a time.
unsafe impl Sync for TaskCell {}
unsafe impl Send for TaskCell {}

/// Bumped whenever a task joins or leaves the table (a /proc view older than a change is
/// rebuilt at once: `procfs::requested`).
pub static TABLE_GEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

impl TaskCell {
    /// A wake-up for this task while another thread holds it.
    pub fn post_wake(&self, key: u64) {
        let _ = self.wakes_since.compare_exchange(0, prism_rt::sys::uptime_us(), Ordering::Relaxed, Ordering::Relaxed);
        let mut w = self.wakes.lock();
        if !w.contains(&key) {
            w.push(key);
        }
    }

    /// A child's end for this task while another thread holds it.
    pub fn post_exit(&self, exit: (u32, u32, i32, i32, i32)) {
        let mut e = self.exits.lock();
        if e.is_empty() {
            self.exits_since.store(prism_rt::sys::uptime_us(), Ordering::Relaxed);
        }
        e.push(exit);
    }

    pub fn take_exits(&self) -> alloc::vec::Vec<(u32, u32, i32, i32, i32)> {
        let mut e = self.exits.lock();
        if e.is_empty() { return alloc::vec::Vec::new(); }
        self.exits_since.store(0, Ordering::Relaxed);
        core::mem::take(&mut *e)
    }

    /// Children's ends waiting in this task's mailbox: (how many, since when, uptime us).
    pub fn pending_exits(&self) -> (usize, u64) {
        (self.exits.lock().len(), self.exits_since.load(Ordering::Relaxed))
    }

    /// Are wake-ups posted and not yet run?
    pub fn has_wakes(&self) -> bool {
        !self.wakes.lock().is_empty()
    }

    /// The wake-ups posted while it was held (empty: none).
    pub fn take_wakes(&self) -> alloc::vec::Vec<u64> {
        let since = self.wakes_since.swap(0, Ordering::Relaxed);
        if since != 0 {
            crate::wake::WAKE_LATENCY[1].fetch_max(prism_rt::sys::uptime_us().saturating_sub(since), Ordering::Relaxed);
        }
        core::mem::take(&mut *self.wakes.lock())
    }

    pub fn new(task: Task) -> TaskCell {
        TABLE_GEN.fetch_add(1, Ordering::Relaxed);
        TaskCell { kpid: task.kpid, pid: task.pid, owner: task.owner, ppid: core::sync::atomic::AtomicU32::new(task.ppid), busy: AtomicBool::new(false), waiters: Waiters::new(), wakes: spin::Mutex::new(alloc::vec::Vec::new()), wakes_since: core::sync::atomic::AtomicU64::new(0), exits: spin::Mutex::new(alloc::vec::Vec::new()), exits_since: core::sync::atomic::AtomicU64::new(0), task: UnsafeCell::new(task) }
    }

    /// The task, for its one holder at a time.
    pub fn lock(&self) -> TaskGuard<'_> {
        acquire(&self.waiters, || self.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok());
        TaskGuard(self)
    }

    /// The task if its lock is free right now, else None (the event thread never waits
    /// behind a handler: that handler rechecks the task when it is done).
    pub fn try_lock(&self) -> Option<TaskGuard<'_>> {
        // `then`, not `then_some`: a guard built eagerly for a failed attempt was dropped
        // at once, and its drop let go of the lock its real holder still had (a fork of a
        // large process lost its lock to the event thread's attempt, and a page fault of
        // the same task ran in the middle of it: page tables and linuxd's record parted).
        self.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok().then(|| TaskGuard(self))
    }

    /// Is the task's lock held right now (for diagnostics)?
    pub fn is_busy(&self) -> bool {
        self.busy.load(Ordering::Relaxed)
    }
}

impl TaskCell {
    /// The task itself, for a cell nobody else refers to any more (a program leaving the
    /// node).
    pub fn into_task(self: Arc<Self>) -> Result<Task, Arc<Self>> {
        Arc::try_unwrap(self).map(|c| c.task.into_inner())
    }
}

pub struct TaskGuard<'a>(&'a TaskCell);

impl Deref for TaskGuard<'_> {
    type Target = Task;
    fn deref(&self) -> &Task {
        // SAFETY: this guard is the task's one holder.
        unsafe { &*self.0.task.get() }
    }
}

impl DerefMut for TaskGuard<'_> {
    fn deref_mut(&mut self) -> &mut Task {
        // SAFETY: this guard is the task's one holder.
        unsafe { &mut *self.0.task.get() }
    }
}

impl Drop for TaskGuard<'_> {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
        self.0.waiters.wake_all();
    }
}

// --- the table -----------------------------------------------------------------------------

static STATE: spin::RwLock<State> = spin::RwLock::new(State { tasks: Vec::new() });
/// Writers waiting for the table; readers stand back while there is one.
static WRITERS_WAITING: AtomicUsize = AtomicUsize::new(0);
static STATE_WAITERS: Waiters = Waiters::new();

pub struct ReadGuard(ManuallyDrop<spin::RwLockReadGuard<'static, State>>);
pub struct WriteGuard(ManuallyDrop<spin::RwLockWriteGuard<'static, State>>, u64);

/// vfork children's threads run in their parents' kernel processes, so their calls,
/// faults and interrupts arrive under the parent's kernel pid: (parent kpid, thread index)
/// -> the child's kernel pid.
static ROUTES: spin::Mutex<alloc::collections::BTreeMap<(u64, u32), u64>> = spin::Mutex::new(alloc::collections::BTreeMap::new());
static ROUTED: AtomicUsize = AtomicUsize::new(0);

/// The task a kernel thread (by its process's kernel pid and its index) belongs to.
pub fn route(kpid: u64, index: u32) -> u64 {
    if ROUTED.load(Ordering::Acquire) == 0 {
        return kpid;
    }
    ROUTES.lock().get(&(kpid, index)).copied().unwrap_or(kpid)
}

pub fn add_route(parent_kpid: u64, index: u32, child_kpid: u64) {
    if ROUTES.lock().insert((parent_kpid, index), child_kpid).is_none() {
        ROUTED.fetch_add(1, Ordering::AcqRel);
    }
}

/// The route of a vfork child's thread goes once that thread has died or is dying (the
/// index may be given to another thread of the parent).
pub fn remove_route(parent_kpid: u64, index: u32) -> bool {
    let gone = ROUTES.lock().remove(&(parent_kpid, index)).is_some();
    if gone {
        ROUTED.fetch_sub(1, Ordering::AcqRel);
    }
    gone
}

/// vfork children that exec'd or ended: their parents' waiting threads are released.
static RELEASED: spin::Mutex<alloc::vec::Vec<u32>> = spin::Mutex::new(alloc::vec::Vec::new());

/// The vfork child `pid` no longer runs on its parent's memory: wake the parent.
pub fn vfork_release(pid: u32, parent_kpid: u64) {
    RELEASED.lock().push(pid);
    crate::wake::kick_task(parent_kpid);
}

/// Has the vfork child `pid` been released (taken once)?
pub fn take_released(pid: u32) -> bool {
    let mut r = RELEASED.lock();
    match r.iter().position(|&p| p == pid) {
        Some(i) => {
            r.swap_remove(i);
            true
        }
        None => false,
    }
}

/// The table's holds (diagnostics; linuxd's 30 s summary): [0] longest wait for the write
/// lock, [1] longest write hold, [2] the Linux call that held it (u64::MAX: not a call),
/// [3] longest /proc refresh (a read hold that every writer, and so every reader after
/// it, waits for), [4] refreshes, [5] their total, all in microseconds.
pub static TABLE_STATS: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];

/// Note a /proc refresh's time under the read lock.
pub fn note_refresh(us: u64) {
    TABLE_STATS[3].fetch_max(us, Ordering::Relaxed);
    TABLE_STATS[4].fetch_add(1, Ordering::Relaxed);
    TABLE_STATS[5].fetch_add(us, Ordering::Relaxed);
}

impl Deref for ReadGuard {
    type Target = State;
    fn deref(&self) -> &State {
        &self.0
    }
}

impl Drop for ReadGuard {
    fn drop(&mut self) {
        // SAFETY: dropped once, here; the waiters are woken only once the lock is free.
        unsafe { ManuallyDrop::drop(&mut self.0) };
        STATE_WAITERS.wake_all();
    }
}

impl Deref for WriteGuard {
    type Target = State;
    fn deref(&self) -> &State {
        &self.0
    }
}

impl DerefMut for WriteGuard {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.0
    }
}

impl Drop for WriteGuard {
    fn drop(&mut self) {
        let held = crate::sys::now_us().saturating_sub(self.1);
        if TABLE_STATS[1].fetch_max(held, Ordering::Relaxed) < held {
            TABLE_STATS[2].store(crate::wake::current_nr(), Ordering::Relaxed);
        }
        // SAFETY: as for `ReadGuard`.
        unsafe { ManuallyDrop::drop(&mut self.0) };
        STATE_WAITERS.wake_all();
        // Tasks this writer ended are torn down now, with the table free.
        bury_the_dead();
    }
}

/// The table, shared: lock the one task to work on.
pub fn read_state() -> ReadGuard {
    let mut got = None;
    acquire(&STATE_WAITERS, || {
        if WRITERS_WAITING.load(Ordering::Acquire) == 0
            && let Some(g) = STATE.try_read()
        {
            got = Some(g);
            return true;
        }
        false
    });
    ReadGuard(ManuallyDrop::new(got.expect("read lock")))
}

/// The table, shared, if it can be had within a few spins (diagnostics that must not
/// hang behind a stuck holder).
pub fn try_read_state() -> Option<ReadGuard> {
    for _ in 0..SPINS {
        if let Some(g) = STATE.try_read() {
            return Some(ReadGuard(ManuallyDrop::new(g)));
        }
        core::hint::spin_loop();
    }
    None
}

/// The table, owned: every task is the caller's to touch.
pub fn write_state() -> WriteGuard {
    let asked = crate::sys::now_us();
    WRITERS_WAITING.fetch_add(1, Ordering::AcqRel);
    let mut got = None;
    acquire(&STATE_WAITERS, || {
        if let Some(g) = STATE.try_write() {
            got = Some(g);
            return true;
        }
        false
    });
    WRITERS_WAITING.fetch_sub(1, Ordering::AcqRel);
    // Readers that stood back for this writer wake when it lets the lock go.
    let now = crate::sys::now_us();
    TABLE_STATS[0].fetch_max(now - asked, Ordering::Relaxed);
    WriteGuard(ManuallyDrop::new(got.expect("write lock")), now)
}
