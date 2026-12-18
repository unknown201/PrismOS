//! Kernel objects (spec Section 3.1). All are reference counted; a capability holds an
//! `Arc`. Interrupts are disabled whenever kernel code runs. IPC and scheduling state is in
//! `CpuCell`s, owned by one CPU each (SMP proposal); a process's own tables keep spin locks,
//! which another CPU can now contend for.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use prism_abi::ProcFlags;
use spin::Mutex;

use crate::cpu::CpuCell;
use x86_64::{PhysAddr, VirtAddr};

use crate::arch::x86_64::trap::TrapFrame;
use crate::cap::CapTable;
use crate::mm::addrspace::AddressSpace;
use crate::mm::frame;
use crate::mm::paging::phys_to_virt;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn next_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// Allocate a fresh object id (used by code that builds objects outside this module).
pub fn peek_next_id() -> u64 {
    next_id()
}

// ---------------------------------------------------------------------------------------
// Memory

/// Physically contiguous frames. Freed when the last reference drops, unless `device`.
pub struct FrameObj {
    pub phys: PhysAddr,
    pub count: usize,
    pub device: bool,
    /// The budget these frames were charged to; they go back to it when freed.
    pool: Option<Arc<MemoryPool>>,
    /// True once anonymous memory objects attached pages of these frames
    /// (`AnonMem::attach`): each page then carries a share count of 1 for these frames'
    /// own hold, taken back when they go.
    counted: Mutex<bool>,
    /// A view of some of another frame's pages (`FrameSub`): it keeps that frame alive and
    /// never frees or refunds the pages itself.
    parent: Option<Arc<FrameObj>>,
}

/// Pages zeroed for fresh frames, and the microseconds that took (diagnostics: in a VM the
/// first touch of a guest page is a hypervisor fault, so zeroing is the kernel's main cost).
pub static ZEROED_PAGES: AtomicU64 = AtomicU64::new(0);
pub static ZEROING_US: AtomicU64 = AtomicU64::new(0);

impl FrameObj {
    pub fn alloc(count: usize, align: usize) -> Option<Arc<Self>> {
        let phys = frame::alloc_frames(count, align)?;
        // User-visible memory must never leak previous contents. Zeroed in steps: between
        // them this CPU answers the TLB flushes other CPUs wait for (interrupts are off in
        // a syscall, and a large allocation in a VM takes milliseconds to touch).
        let started = crate::arch::x86_64::tsc::uptime_us();
        let base = phys_to_virt(phys).as_mut_ptr::<u8>();
        const STEP: usize = 64;
        let mut done = 0;
        while done < count {
            let n = (count - done).min(STEP);
            // SAFETY: freshly allocated, mapped through the physical window.
            unsafe { core::ptr::write_bytes(base.add(done * 4096), 0, n * 4096) };
            done += n;
            if done < count {
                crate::cpu::flush_check();
            }
        }
        ZEROED_PAGES.fetch_add(count as u64, Ordering::Relaxed);
        ZEROING_US.fetch_add(crate::arch::x86_64::tsc::uptime_us().saturating_sub(started), Ordering::Relaxed);
        Some(Arc::new(FrameObj {
            phys,
            count,
            device: false,
            pool: None,
            counted: Mutex::new(false),
            parent: None,
        }))
    }

    pub fn device(phys: PhysAddr, count: usize) -> Arc<Self> {
        Arc::new(FrameObj {
            phys,
            count,
            device: true,
            pool: None,
            counted: Mutex::new(false),
            parent: None,
        })
    }

    /// Pages `first..first + count` of `parent` as a frame of their own (`FrameSub`): what
    /// maps through it reaches those pages and no others. None outside the parent. A view
    /// of a view keeps the frame that owns the pages, not the view it was cut from: views
    /// never chain (a chain of them, its links dropped one inside another, would overflow
    /// the kernel stack), and the pages live as long as any view of them.
    pub fn view(parent: &Arc<FrameObj>, first: usize, count: usize) -> Option<Arc<Self>> {
        if count == 0 || first.checked_add(count)? > parent.count {
            return None;
        }
        let owner = parent.parent.clone().unwrap_or_else(|| parent.clone());
        Some(Arc::new(FrameObj {
            phys: PhysAddr::new(parent.phys.as_u64() + first as u64 * 4096),
            count,
            device: parent.device,
            pool: None,
            counted: Mutex::new(false),
            parent: Some(owner),
        }))
    }

    /// Wrap already-allocated RAM frames (e.g. the ramdisk) so they are freed on drop.
    pub fn adopt(phys: PhysAddr, count: usize) -> Arc<Self> {
        Arc::new(FrameObj {
            phys,
            count,
            device: false,
            pool: None,
            counted: Mutex::new(false),
            parent: None,
        })
    }

    /// Kernel view of the frames through the physical-memory window.
    #[allow(clippy::mut_from_ref)] // the window is the kernel's; callers serialise use
    pub fn as_slice_mut(&self) -> &mut [u8] {
        // SAFETY: the frames are owned by this object and mapped in the physical window;
        // callers hold the only kernel-side reference while writing.
        unsafe { core::slice::from_raw_parts_mut(phys_to_virt(self.phys).as_mut_ptr::<u8>(), self.count * 4096) }
    }

    pub fn virt(&self) -> VirtAddr {
        phys_to_virt(self.phys)
    }
}

impl FrameObj {
    /// Before pages of these frames go into an anonymous memory object: one share count
    /// on each for these frames' own hold (once), so the pages always count as shared
    /// there: mapped read-only, copied on write, never freed by an object.
    pub fn count_pages(&self) {
        let mut counted = self.counted.lock();
        if !*counted {
            let base = (self.phys.as_u64() >> 12) as usize;
            for i in 0..self.count {
                let _ = crate::mm::anon::counts().inc(base + i);
            }
            *counted = true;
        }
    }
}

impl Drop for FrameObj {
    fn drop(&mut self) {
        // The frames' own hold on their share counts (no object holds a page any more:
        // each held this frame object).
        if *self.counted.lock() {
            let base = (self.phys.as_u64() >> 12) as usize;
            for i in 0..self.count {
                if crate::mm::anon::counts().dec(base + i) != Ok(0) {
                    crate::kprintln!("frame {:#x}: share count left after its last holder", (base + i) * 4096);
                }
            }
        }
        // A view's pages are its parent's to free.
        if self.parent.is_some() {
            return;
        }
        if !self.device {
            frame::free_frames(self.phys, self.count);
        }
        if let Some(pool) = self.pool.take() {
            pool.refund(self.count);
        }
    }
}

/// Budget of frames a holder may allocate. The root process gets one covering all free
/// memory and hands out sub-budgets (`PoolSplit`): a sub-budget also draws on its parent,
/// so it caps a holder's use without setting memory aside. Frames go back to the budget
/// they were charged to when their last capability goes.
pub struct MemoryPool {
    pub remaining: AtomicUsize,
    pub limit: usize,
    /// Bytes of small kernel objects charged to this budget (endpoints, notifications):
    /// a frame is taken each time they cross a page, given back as they go below it.
    small_bytes: AtomicUsize,
    parent: Option<Arc<MemoryPool>>,
    /// Budgets above this one (0 for the root's): charging and refunding walk them, so it
    /// is bounded (`MAX_POOL_DEPTH`).
    depth: u32,
}

/// The deepest a budget may sit below the root's: init's, procd's, a principal's, a
/// program's, a linuxd instance's and a few more fit; a chain made by splitting a split
/// again and again (each charge walks it, its drop recurses) does not.
pub const MAX_POOL_DEPTH: u32 = 16;

impl MemoryPool {
    pub fn new(frames: usize) -> Arc<Self> {
        Arc::new(MemoryPool {
            remaining: AtomicUsize::new(frames),
            limit: frames,
            small_bytes: AtomicUsize::new(0),
            parent: None,
            depth: 0,
        })
    }

    /// A budget of `frames` inside this one; None at `MAX_POOL_DEPTH`.
    pub fn split(self: &Arc<Self>, frames: usize) -> Option<Arc<Self>> {
        if self.depth >= MAX_POOL_DEPTH {
            return None;
        }
        Some(Arc::new(MemoryPool {
            remaining: AtomicUsize::new(frames),
            limit: frames,
            small_bytes: AtomicUsize::new(0),
            parent: Some(self.clone()),
            depth: self.depth + 1,
        }))
    }

    /// Take `count` frames from this budget and every one above it, or from none.
    pub(crate) fn charge(&self, count: usize) -> bool {
        loop {
            let cur = self.remaining.load(Ordering::Relaxed);
            let Some(next) = cur.checked_sub(count) else { return false };
            if self.remaining.compare_exchange(cur, next, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                break;
            }
        }
        if let Some(p) = &self.parent
            && !p.charge(count)
        {
            self.remaining.fetch_add(count, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// Charge `bytes` of a small kernel object: a frame each time the total crosses a page.
    pub(crate) fn charge_small(&self, bytes: usize) -> bool {
        let before = self.small_bytes.fetch_add(bytes, Ordering::Relaxed);
        let frames = (before + bytes).div_ceil(4096) - before.div_ceil(4096);
        if frames > 0 && !self.charge(frames) {
            self.small_bytes.fetch_sub(bytes, Ordering::Relaxed);
            return false;
        }
        true
    }

    pub(crate) fn refund_small(&self, bytes: usize) {
        let before = self.small_bytes.fetch_sub(bytes, Ordering::Relaxed);
        let frames = before.div_ceil(4096) - (before - bytes).div_ceil(4096);
        if frames > 0 {
            self.refund(frames);
        }
    }

    pub(crate) fn refund(&self, count: usize) {
        self.remaining.fetch_add(count, Ordering::Relaxed);
        if let Some(p) = &self.parent {
            p.refund(count);
        }
    }

    pub fn alloc(self: &Arc<Self>, count: usize, align: usize) -> Option<Arc<FrameObj>> {
        if !self.charge(count) {
            return None;
        }
        match FrameObj::alloc(count, align) {
            Some(f) => {
                // Fresh: nobody else holds it yet.
                let mut f = Arc::try_unwrap(f).ok()?;
                f.pool = Some(self.clone());
                Some(Arc::new(f))
            }
            None => {
                self.refund(count);
                None
            }
        }
    }
}

pub struct IoPortRange {
    pub base: u16,
    pub len: u32,
}

impl IoPortRange {
    pub fn contains(&self, port: u16, width: u8) -> bool {
        let end = self.base as u32 + self.len;
        (port as u32) >= self.base as u32 && (port as u32 + width as u32) <= end
    }
}

// ---------------------------------------------------------------------------------------
// IPC objects

#[allow(dead_code)] // ids are for diagnostics and the future revocation tree
pub struct Endpoint {
    pub id: u64,
    /// Threads blocked in send/call, oldest first.
    pub senders: CpuCell<VecDeque<Arc<Thread>>>,
    /// Threads blocked in recv, oldest first.
    pub receivers: CpuCell<VecDeque<Arc<Thread>>>,
    /// The budget a program's `EpCreate` charged (refunded when it goes).
    charged: Option<Arc<MemoryPool>>,
}

/// What a small kernel object a program creates costs its budget (bytes).
pub const SMALL_OBJECT_BYTES: usize = 256;

impl Endpoint {
    pub fn new() -> Arc<Self> {
        Arc::new(Endpoint {
            id: next_id(),
            senders: CpuCell::new(VecDeque::new()),
            receivers: CpuCell::new(VecDeque::new()),
            charged: None,
        })
    }

    /// An endpoint a program creates, charged to `pool`; None when it is spent.
    pub fn charged(pool: &Arc<MemoryPool>) -> Option<Arc<Self>> {
        if !pool.charge_small(SMALL_OBJECT_BYTES) {
            return None;
        }
        Some(Arc::new(Endpoint {
            id: next_id(),
            senders: CpuCell::new(VecDeque::new()),
            receivers: CpuCell::new(VecDeque::new()),
            charged: Some(pool.clone()),
        }))
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        if let Some(p) = &self.charged {
            p.refund_small(SMALL_OBJECT_BYTES);
        }
    }
}

#[allow(dead_code)]
pub struct Notification {
    pub id: u64,
    pub word: AtomicU64,
    pub waiters: CpuCell<VecDeque<Arc<Thread>>>,
    /// The budget a program's `NtfCreate` charged (refunded when it goes).
    charged: Option<Arc<MemoryPool>>,
}

impl Notification {
    pub fn new() -> Arc<Self> {
        Arc::new(Notification {
            id: next_id(),
            word: AtomicU64::new(0),
            waiters: CpuCell::new(VecDeque::new()),
            charged: None,
        })
    }

    /// A notification a program creates, charged to `pool`; None when it is spent.
    pub fn charged(pool: &Arc<MemoryPool>) -> Option<Arc<Self>> {
        if !pool.charge_small(SMALL_OBJECT_BYTES) {
            return None;
        }
        Some(Arc::new(Notification {
            id: next_id(),
            word: AtomicU64::new(0),
            waiters: CpuCell::new(VecDeque::new()),
            charged: Some(pool.clone()),
        }))
    }
}

impl Drop for Notification {
    fn drop(&mut self) {
        if let Some(p) = &self.charged {
            p.refund_small(SMALL_OBJECT_BYTES);
        }
    }
}

#[allow(dead_code)]
pub struct Interrupt {
    /// I/O APIC input, or None for a message-signalled interrupt.
    pub gsi: Option<u8>,
    pub vector: u8,
    pub notification: Arc<Notification>,
}

impl Drop for Interrupt {
    fn drop(&mut self) {
        crate::arch::x86_64::irq::unbind(self.vector);
    }
}

// ---------------------------------------------------------------------------------------
// Processes and threads

#[allow(dead_code)] // pid/flags are read once FOREIGN_ABI and ProcDestroy land
pub struct Process {
    pub pid: u64,
    pub name: Mutex<String>,
    pub flags: ProcFlags,
    pub space: crate::cpu::Lock<AddressSpace>,
    pub caps: crate::cpu::Lock<CapTable>,
    pub threads: Mutex<Vec<Weak<Thread>>>,
    pub next_thread_index: AtomicU32,
    /// Indices of threads that are gone (nothing refers to them any more), for new
    /// threads: an index was never reused, so a process could create 256 threads in its
    /// life, and Frigate's long-lived processes, starting short-lived threads all along,
    /// ran out ("can't start new thread" from its recording maintainer).
    pub free_thread_indices: Mutex<Vec<u32>>,
    /// Where a native thread of this process goes when it faults (`FaultHandler`); 0: it
    /// is killed.
    pub fault_entry: AtomicU64,
    /// Where such a thread goes when its fault cannot be handed over (`FaultLast`): code
    /// of the program that ends the whole process. 0: the thread is killed alone.
    pub fault_last: AtomicU64,
    pub supervisor: Mutex<Option<Arc<Endpoint>>>,
    /// The supervisor used instead while a thread runs on each CPU (index = CPU), so a
    /// syscall can be served on the CPU it was made on. `supervisor` covers the rest.
    pub supervisors: Mutex<Vec<Option<Arc<Endpoint>>>>,
    /// Threads created and not yet dead.
    pub live_threads: AtomicU32,
    /// CPU cycles of threads that already died (live threads keep their own count).
    pub cpu_cycles_dead: AtomicU64,
    /// Send/Call/Recv/Reply operations performed by this process.
    pub ipc_ops: AtomicU64,
    /// Signalled with `bits` when `live_threads` reaches zero.
    pub exit_notification: Mutex<Option<(Arc<Notification>, u64)>>,
    pub destroyed: core::sync::atomic::AtomicBool,
    /// Strong references to frozen or freshly imported threads, which sit in no run or
    /// wait queue and would otherwise be freed before `ProcResume`.
    pub parked: Mutex<Vec<Arc<Thread>>>,
    /// FOREIGN_ABI processes this process created (a `linuxd` instance's Linux
    /// processes): `ProcDestroy` of this process destroys them too, so a program dies
    /// with its supervisor instead of leaving threads blocked on an endpoint nobody
    /// receives on (ADR-018).
    pub created: Mutex<Vec<Weak<Process>>>,
    /// The budget its kernel memory is charged to (the creator's `MEMORY_POOL`; none for
    /// init): this record, its page tables, its threads' kernel stacks (audit 2026-11-21,
    /// D4). Refunded as each goes.
    pub kernel_pool: Option<Arc<MemoryPool>>,
}

impl Drop for Process {
    fn drop(&mut self) {
        if let Some(p) = &self.kernel_pool {
            p.refund(1);
        }
    }
}

impl Process {
    pub fn new(name: &str, flags: ProcFlags) -> Option<Arc<Self>> {
        Self::with_cap_slots(name, flags, crate::cap::DEFAULT_SLOTS, None)
    }

    /// A process whose capability table holds at most `cap_slots` slots. `pool`: the budget its kernel memory is charged to (None: nobody's, init alone).
    pub fn with_cap_slots(name: &str, flags: ProcFlags, cap_slots: usize, pool: Option<Arc<MemoryPool>>) -> Option<Arc<Self>> {
        // This record: a frame of the budget (refunded in Drop).
        if let Some(p) = &pool
            && !p.charge(1)
        {
            return None;
        }
        let Some(mut space) = AddressSpace::new(pool.clone()) else {
            if let Some(p) = &pool {
                p.refund(1);
            }
            return None;
        };
        Some(Arc::new_cyclic(|me| {
            // Anonymous memory mappings note whose tables they are in (anon.rs).
            space.owner = me.clone();
            Process {
            pid: next_id(),
            name: Mutex::new(String::from(name)),
            flags,
            space: crate::cpu::Lock::new(space),
            caps: crate::cpu::Lock::new(CapTable::charged_to(cap_slots, pool.clone())),
            threads: Mutex::new(Vec::new()),
            next_thread_index: AtomicU32::new(0),
            free_thread_indices: Mutex::new(Vec::new()),
            fault_entry: AtomicU64::new(0),
            fault_last: AtomicU64::new(0),
            supervisor: Mutex::new(None),
            supervisors: Mutex::new(Vec::new()),
            live_threads: AtomicU32::new(0),
            cpu_cycles_dead: AtomicU64::new(0),
            ipc_ops: AtomicU64::new(0),
            exit_notification: Mutex::new(None),
            destroyed: core::sync::atomic::AtomicBool::new(false),
            parked: Mutex::new(Vec::new()),
            created: Mutex::new(Vec::new()),
            kernel_pool: pool,
            }
        }))
    }
}

impl Process {
    /// Total CPU cycles consumed by this process so far.
    pub fn cpu_cycles(&self) -> u64 {
        let live: u64 = self
            .threads
            .lock()
            .iter()
            .filter_map(|w| w.upgrade())
            .map(|t| t.cpu_cycles.load(Ordering::Relaxed))
            .sum();
        live + self.cpu_cycles_dead.load(Ordering::Relaxed)
    }

    /// A thread of this process died. Signals the exit notification on the last one.
    pub fn on_thread_dead(&self, cycles: u64) {
        self.cpu_cycles_dead.fetch_add(cycles, Ordering::Relaxed);
        let before = self.live_threads.fetch_sub(1, Ordering::Relaxed);
        if before == 1
            && let Some((ntf, bits)) = self.exit_notification.lock().clone()
        {
            crate::ipc::notification_signal(&ntf, bits);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ThreadState {
    /// Created, not yet started.
    Suspended,
    Ready,
    Running,
    /// Blocked in send/call on an endpoint, waiting for a receiver.
    BlockedSend,
    /// Blocked in recv on an endpoint.
    BlockedRecv,
    /// Sent a call; waiting for the receiver's reply.
    BlockedReply,
    BlockedNotification,
    /// Stopped for migration (`ProcFreeze`); never scheduled until `ProcResume`.
    Frozen,
    Dead,
    /// Leaving for another CPU (SMP): made ready there once handed over.
    Moving,
    /// A foreign thread parked in a futex wait (`futex.rs`).
    BlockedFutex,
}

pub const KERNEL_STACK_FRAMES: usize = 8; // 32 KiB

pub struct KernelStack {
    frames: Arc<FrameObj>,
}

impl KernelStack {
    /// From `pool` when the thread's process has a budget (refunded when the stack goes).
    pub fn new(pool: Option<&Arc<MemoryPool>>) -> Option<Self> {
        Some(KernelStack {
            frames: match pool {
                Some(p) => p.alloc(KERNEL_STACK_FRAMES, 1)?,
                None => FrameObj::alloc(KERNEL_STACK_FRAMES, 1)?,
            },
        })
    }

    pub fn top(&self) -> VirtAddr {
        self.frames.virt() + (KERNEL_STACK_FRAMES * 4096) as u64
    }

    /// Address where a suspended user thread's `TrapFrame` sits (top of stack minus one
    /// frame). Both the interrupt path and the syscall path land it exactly there.
    pub fn frame_slot(&self) -> *mut TrapFrame {
        (self.top() - core::mem::size_of::<TrapFrame>() as u64).as_mut_ptr()
    }
}

/// A thread's run state as one atomic byte, so that other CPUs read it without touching
/// the owner's state (SMP proposal, Section 3.1).
pub struct StateWord(core::sync::atomic::AtomicU8);

impl StateWord {
    const ALL: [ThreadState; 11] = [
        ThreadState::Suspended,
        ThreadState::Ready,
        ThreadState::Running,
        ThreadState::BlockedSend,
        ThreadState::BlockedRecv,
        ThreadState::BlockedReply,
        ThreadState::BlockedNotification,
        ThreadState::Frozen,
        ThreadState::Dead,
        ThreadState::Moving,
        ThreadState::BlockedFutex,
    ];

    pub const fn new(s: ThreadState) -> StateWord {
        StateWord(core::sync::atomic::AtomicU8::new(s as u8))
    }

    pub fn get(&self) -> ThreadState {
        Self::ALL[self.0.load(Ordering::Acquire) as usize]
    }

    pub fn set(&self, s: ThreadState) {
        self.0.store(s as u8, Ordering::Release);
    }
}

pub struct SchedState {
    pub priority: u8,
    pub slice_left: u32,
    /// Where this thread's register state lives while it is not running.
    pub saved_frame: *mut TrapFrame,
    /// Pending return value to deliver in rax when the thread resumes from a block.
    pub pending_ret: Option<(u64, u64)>,
    /// Set by `ProcFreeze` when the thread was blocked in a syscall at freeze time.
    pub frozen_blocked: bool,
}

// SAFETY: `saved_frame` points into the owning thread's kernel stack; it is only
// dereferenced by the scheduler with interrupts disabled on the single CPU.
unsafe impl Send for SchedState {}
unsafe impl Sync for SchedState {}

impl Drop for Thread {
    /// The last reference is gone: its index (and IPC page address) may serve a new thread
    /// of the process (`create_thread` replaces the page).
    fn drop(&mut self) {
        if self.ipc_vaddr != 0
            && let Some(p) = &self.process
        {
            p.free_thread_indices.lock().push(self.index);
        }
    }
}

pub struct Thread {
    pub tid: u64,
    /// None for the kernel idle thread.
    pub process: Option<Arc<Process>>,
    pub index: u32,
    pub kstack: KernelStack,
    /// IPC page (kernel view) and its user address.
    pub ipc_frame: Option<Arc<FrameObj>>,
    pub ipc_vaddr: u64,
    pub sched: CpuCell<SchedState>,
    /// TSC cycles this thread has run (accounted at every context switch).
    pub cpu_cycles: AtomicU64,
    /// User FS base for foreign-ABI threads (their TLS); native threads use the IPC page.
    pub fs_base: AtomicU64,
    /// The thread whose `call` we received and must `reply` to.
    pub reply_to: CpuCell<Option<Arc<Thread>>>,
    /// A foreign thread between calling its supervisor and that supervisor's reply (true),
    /// and a `ForeignResume` that arrived meanwhile (label, words): the supervisor may
    /// have parked the thread and finished its wait before its own reply got here.
    pub supervisor_call: spin::Mutex<(bool, Option<(u64, alloc::vec::Vec<u64>)>)>,
    /// While blocked on an endpoint or notification: which one (for cleanup on exit).
    pub blocked_on: CpuCell<Option<BlockedOn>>,
    /// While in `call`: the message to be transferred when a receiver shows up is in our
    /// IPC buffer; this records whether we want a reply.
    pub wants_reply: CpuCell<bool>,
    /// The badge and grant right of the endpoint capability it is blocked sending on.
    pub pending_send: CpuCell<(u64, bool)>,
    /// Run state: written only by the CPU that owns the thread, read by any CPU.
    pub run_state: StateWord,
    /// The CPU it runs on when it is not visiting another CPU's objects; a wake-up sends
    /// it back here (SMP proposal, step S3).
    pub home: AtomicU32,
    /// Its recent visits to one other CPU: (CPU, count, start of the window in us). A
    /// thread that keeps calling objects on one CPU moves its home there (`sched`).
    pub visits: CpuCell<(u32, u32, u64)>,
    /// `ForeignInterrupt` was requested: call the supervisor at the next return to user
    /// mode from an interrupt.
    pub interrupt_pending: core::sync::atomic::AtomicBool,
    /// A native thread's fault stack (`FaultStack`; 0: its own stack), and whether it is
    /// in its program's fault handler now (a fault there kills it).
    pub fault_stack: AtomicU64,
    pub in_fault: core::sync::atomic::AtomicBool,
    /// Sent to its process's `FaultLast` code already (a fault there kills it).
    pub fault_ended: core::sync::atomic::AtomicBool,
    /// `CpuPin`: stays on its home CPU (never stolen or rehomed).
    pub pinned: core::sync::atomic::AtomicBool,
    /// Uptime (us) when an idle CPU last took this thread (`give_work`): a thread is
    /// not stolen again within a few ms, or two idle CPUs pass it back and forth with
    /// every message for it chasing it in IPIs.
    pub stolen_at: core::sync::atomic::AtomicU64,
    /// Set while the thread is on its way to a CPU it asked for (`sched::move_current`)
    /// and has not run there yet: an idle CPU does not steal it meanwhile.
    pub arriving: core::sync::atomic::AtomicBool,
    /// A foreign thread's Linux syscall on its way to the supervisor: (TSC at entry, its
    /// number), for the profiler's per-call service times. 0: none being timed.
    pub linux_call: [core::sync::atomic::AtomicU64; 2],
    /// x87, SSE and (where the CPU has it) AVX state while the thread is switched out.
    pub fpu: FpuArea,
}

/// Room for an `xsave64` image of x87, SSE and AVX state (832 bytes), 64-byte aligned;
/// its first 512 bytes are the `fxsave64` image on a CPU without XSAVE. Written and read
/// only by the scheduler on the single CPU with interrupts disabled.
pub const FPU_AREA: usize = 1024;
#[repr(C, align(64))]
pub struct FpuArea(pub core::cell::UnsafeCell<[u8; FPU_AREA]>);

// SAFETY: see above; the scheduler is the only accessor and runs with interrupts off.
unsafe impl Sync for FpuArea {}

impl FpuArea {
    /// The state a fresh thread starts with: x87 control word 0x37F (all exceptions
    /// masked, extended precision) and MXCSR 0x1F80 (all SIMD exceptions masked).
    pub fn initial() -> FpuArea {
        let mut b = [0u8; FPU_AREA];
        b[0..2].copy_from_slice(&0x37Fu16.to_le_bytes());
        b[24..28].copy_from_slice(&0x1F80u32.to_le_bytes());
        // The XSAVE header (XSTATE_BV): the x87 and SSE state above are in the image; the
        // AVX state is not, so a restore gives it its initial value (zero).
        b[512..520].copy_from_slice(&3u64.to_le_bytes());
        FpuArea(core::cell::UnsafeCell::new(b))
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.0.get() as *mut u8
    }
}

#[derive(Clone)]
#[allow(dead_code)] // consulted when a blocked thread is destroyed (ProcDestroy)
pub enum BlockedOn {
    Endpoint(Arc<Endpoint>),
    Notification(Arc<Notification>),
}

impl Thread {
    /// Threads of a FOREIGN_ABI process: syscalls go to the supervisor.
    pub fn is_foreign(&self) -> bool {
        self.process.as_ref().is_some_and(|p| p.flags.contains(ProcFlags::FOREIGN_ABI))
    }

    /// Kernel-side pointer to the IPC buffer (the `IpcBuffer` inside the thread block).
    #[allow(clippy::mut_from_ref)] // one CPU, interrupts off: no concurrent access
    pub fn ipc_buffer(&self) -> Option<&mut prism_abi::IpcBuffer> {
        let f = self.ipc_frame.as_ref()?;
        let block = f.virt().as_mut_ptr::<prism_abi::ThreadBlock>();
        // SAFETY: the IPC frame is owned by this thread and mapped in the physical window.
        Some(unsafe { &mut (*block).ipc })
    }

    pub fn name(&self) -> String {
        match &self.process {
            Some(p) => alloc::format!("{}:{}", p.name.lock(), self.index),
            None => String::from("idle"),
        }
    }

    /// The CPU that owns this thread's state: the one it runs on, or, while it is
    /// blocked, the one that owns what it waits for (SMP proposal, Section 6).
    pub fn owner(&self) -> u32 {
        self.sched.owner()
    }

    /// Give the thread's state to CPU `to`. Only the owner may, while the thread is not
    /// running on it.
    pub fn hand_over(&self, to: u32) {
        self.sched.hand_over(to);
        self.reply_to.hand_over(to);
        self.blocked_on.hand_over(to);
        self.wants_reply.hand_over(to);
        self.pending_send.hand_over(to);
        self.visits.hand_over(to);
    }

    /// Any CPU may read this.
    pub fn state(&self) -> ThreadState {
        self.run_state.get()
    }

    /// Only the CPU that owns the thread may change it.
    #[track_caller]
    pub fn set_state(&self, s: ThreadState) {
        debug_assert_eq!(self.sched.owner(), crate::cpu::current(), "thread state changed by a CPU that does not own it");
        self.run_state.set(s);
    }

    /// Record the value the thread will see in rax (and rdx) when it next runs.
    pub fn set_return(&self, rax: u64, rdx: u64) {
        let mut s = self.sched.borrow();
        if s.saved_frame.is_null() {
            s.pending_ret = Some((rax, rdx));
        } else {
            // SAFETY: saved_frame points into this thread's own kernel stack.
            unsafe {
                (*s.saved_frame).rax = rax;
                (*s.saved_frame).rdx = rdx;
            }
        }
    }
}
