//! Linux processes and threads as the personality sees them.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use prism_abi::CapSlot;
use prism_abi::foreign::*;
use prism_rt::cap;

use crate::mm::Mm;
use crate::signal::SigInfo;
use crate::vfs::Vfs;

/// The register words of a supervisor message, in message order, and the thread's rflags
/// (`R_RFLAGS`: the status flags and DF are what a reply sets).
#[derive(Clone, Copy, Default)]
pub struct Regs(pub [u64; R_COUNT], pub u64);

impl Regs {
    pub fn from_msg(r: &prism_rt::ipc::Reply) -> Regs {
        let mut g = Regs::default();
        for (i, w) in g.0.iter_mut().enumerate() {
            *w = r.word(i);
        }
        g.1 = r.word(R_RFLAGS);
        g
    }
    /// A `REPLY_REGISTERS` message of these registers and flags.
    pub fn reply(&self) -> prism_rt::ipc::Message<'static> {
        let mut m = prism_rt::ipc::Message::new(REPLY_REGISTERS);
        for w in self.0 {
            m = m.word(w);
        }
        // The fault words' places, then the flags.
        m.word(0).word(0).word(0).word(self.1)
    }
    pub fn nr(&self) -> u64 {
        self.0[R_RAX]
    }
    pub fn arg(&self, i: usize) -> u64 {
        self.0[[R_RDI, R_RSI, R_RDX, R_R10, R_R8, R_R9][i]]
    }
    pub fn args(&self) -> [u64; 6] {
        [self.arg(0), self.arg(1), self.arg(2), self.arg(3), self.arg(4), self.arg(5)]
    }
}

/// What a parked thread is waiting for.
#[derive(Clone, Debug)]
pub enum Wait {
    /// nanosleep until this uptime (microseconds).
    Sleep(u64),
    /// read(fd) on the console: buffer and length.
    Stdin { buf: u64, len: u64 },
    /// futex wait on a user word.
    Futex { addr: u64, deadline: Option<u64> },
    /// Network readiness for accept/recv: the syscall is re-run when netd signals.
    Socket { deadline: Option<u64> },
    /// epoll_wait / poll: re-run when netd signals or the deadline passes.
    Epoll { deadline: Option<u64> },
    Poll { deadline: Option<u64> },
    /// wait4: re-run when a child exits.
    Child,
    /// A blocking POSIX record lock, with the original file kept alive.
    FileLock { file: crate::file_locks::File, lock: crate::file_locks::Lock, _file: FdKind },
    /// pause / rt_sigsuspend: until a signal is delivered (`old_mask` is restored then).
    Suspend { old_mask: u64 },
    /// rt_sigtimedwait: until one of `set` is pending (written to `info` when non-zero).
    Sigset { set: u64, info: u64, deadline: Option<u64> },
    /// A store call made by a store worker (storeop.rs), which resumes the thread with its
    /// result. Not interrupted by a signal (as disk I/O on Linux): the signal waits for the
    /// call to complete.
    Store,
    /// vfork: the calling thread waits until the child execs or ends (its result is the
    /// child's pid). A signal waits too.
    Vfork { child: u32 },
}

/// sigaltstack(2) state of a thread: (ss_sp, ss_size, disabled).
pub type AltStack = (u64, u64, bool);

pub struct LThread {
    /// Kernel thread index within the process (low 16 bits of the badge).
    pub index: u32,
    pub tid: u32,
    pub cap: CapSlot,
    pub clear_child_tid: u64,
    pub wait: Option<Wait>,
    /// Registers at the parking syscall (for the eventual reply).
    pub regs: Regs,
    /// True while we hold this thread's syscall or fault message (its reply decides what
    /// it does next, so no `ForeignInterrupt` is needed to reach it).
    pub in_syscall: bool,
    /// Blocked signals (per thread, as on Linux).
    pub sigmask: u64,
    /// Thread-directed signals not yet taken.
    pub pending: Vec<(u64, SigInfo)>,
    pub altstack: AltStack,
    /// When the current wait began and when it was last reported as long (diagnostics).
    pub parked_at: u64,
    pub reported_at: u64,
    /// The wait ends with a readiness change netd reports (it is on a socket, or a poll).
    pub on_net: bool,
    /// The last eight syscall numbers (newest last), for the two-minute summary.
    pub recent: [u16; 8],
    pub recent_n: u32,
    /// What the file call it waits in (a store call a worker completes) will have changed
    /// for the program's inotify watches (`inotify::before`).
    pub watch_note: Option<crate::inotify::Note>,
}

impl LThread {
    pub fn new(index: u32, tid: u32, cap: CapSlot, sigmask: u64) -> LThread {
        LThread { index, tid, cap, clear_child_tid: 0, wait: None, regs: Regs::default(), in_syscall: false, sigmask, pending: Vec::new(), altstack: (0, 0, true), parked_at: 0, reported_at: 0, on_net: false, recent: [0; 8], recent_n: 0, watch_note: None }
    }
}

impl Drop for LThread {
    fn drop(&mut self) { crate::sys::futex_cancel(self.tid); }
}

/// How a syscall ends.
pub enum Action {
    Ret(i64),
    /// Resume with the (modified) registers.
    Regs,
    Kill,
    Park(Wait),
}

/// What an open made, shared by every descriptor dup'd, inherited (fork) or passed
/// (SCM_RIGHTS) from it, as Linux's open file description: the position and the status
/// flags (access mode, O_APPEND, O_NONBLOCK). Close-on-exec is the descriptor's own.
/// (docs/proposals/2026-11-13-linuxd-waiting-core.md 5.4: a parent and child writing one
/// file through a copied position overwrote each other.)
pub struct OpenFile {
    pos: core::sync::atomic::AtomicU64,
    flags: core::sync::atomic::AtomicU32,
    /// A folder of the store or of a share, as it was listed when reading it began: the
    /// position is a place in this listing. (Listed anew at every getdents, a folder
    /// whose entries were being removed lost entries: `rm -r` of a folder longer than one
    /// buffer removed some files, skipped as many, and then could not remove the folder.)
    listing: spin::Mutex<Option<Arc<Vec<(alloc::string::String, u8, u64)>>>>,
}

/// A descriptor: the open file description it names, and its own close-on-exec flag.
/// Cloning it (fork, dup) shares the description.
#[derive(Clone)]
pub struct Fd {
    pub kind: FdKind,
    cloexec: bool,
    desc: Arc<OpenFile>,
}

impl Fd {
    /// A new open file description (open, socket, pipe ...) with `flags` (O_CLOEXEC goes to
    /// the descriptor).
    pub fn new(kind: FdKind, flags: u32, pos: u64) -> Fd {
        use core::sync::atomic::{AtomicU32, AtomicU64};
        Fd { kind, cloexec: flags & crate::linux::O_CLOEXEC != 0, desc: Arc::new(OpenFile { pos: AtomicU64::new(pos), flags: AtomicU32::new(flags & !crate::linux::O_CLOEXEC), listing: spin::Mutex::new(None) }) }
    }

    /// Another descriptor of the same open file description (dup, F_DUPFD): close-on-exec
    /// its own.
    pub fn dup(&self, cloexec: bool) -> Fd {
        Fd { kind: self.kind.clone(), cloexec, desc: self.desc.clone() }
    }

    /// The folder's listing as taken when reading it began (see `OpenFile`).
    pub fn listing(&self) -> Option<Arc<Vec<(alloc::string::String, u8, u64)>>> {
        self.desc.listing.lock().clone()
    }

    pub fn set_listing(&self, listing: Arc<Vec<(alloc::string::String, u8, u64)>>) {
        *self.desc.listing.lock() = Some(listing);
    }

    pub fn pos(&self) -> u64 {
        self.desc.pos.load(core::sync::atomic::Ordering::Acquire)
    }

    pub fn set_pos(&self, pos: u64) {
        self.desc.pos.store(pos, core::sync::atomic::Ordering::Release);
    }

    /// Move the position from `from` to `to` if nothing moved it meanwhile.
    pub fn move_pos(&self, from: u64, to: u64) -> bool {
        self.desc.pos.compare_exchange(from, to, core::sync::atomic::Ordering::AcqRel, core::sync::atomic::Ordering::Acquire).is_ok()
    }

    /// The description's status flags, with O_CLOEXEC when this descriptor has it.
    pub fn flags(&self) -> u32 {
        self.desc.flags.load(core::sync::atomic::Ordering::Acquire) | if self.cloexec { crate::linux::O_CLOEXEC } else { 0 }
    }

    /// Status flags go to the description (every descriptor of it sees them), O_CLOEXEC to
    /// this descriptor.
    pub fn set_flags(&mut self, flags: u32) {
        self.cloexec = flags & crate::linux::O_CLOEXEC != 0;
        self.desc.flags.store(flags & !crate::linux::O_CLOEXEC, core::sync::atomic::Ordering::Release);
    }

    pub fn set_cloexec(&mut self, on: bool) {
        self.cloexec = on;
    }

    pub fn or_flags(&mut self, flags: u32) {
        let f = self.flags() | flags;
        self.set_flags(f);
    }

    pub fn and_flags(&mut self, mask: u32) {
        let f = self.flags() & mask;
        self.set_flags(f);
    }

    /// Take `n` bytes at the position and move it past them, in one step: two processes
    /// sharing the description (fork, dup) get ranges of their own, as Linux's position
    /// lock gives them. Returns where the range starts.
    pub fn reserve(&self, n: u64) -> u64 {
        self.desc.pos.fetch_add(n, core::sync::atomic::Ordering::AcqRel)
    }

    pub fn add_pos(&self, n: u64) {
        self.desc.pos.fetch_add(n, core::sync::atomic::Ordering::AcqRel);
    }
}

#[derive(Clone, Debug)]
pub enum FdKind {
    /// The PrismOS console (fds 0, 1, 2 at start).
    Console,
    /// A file system node.
    Node(usize),
    /// A named POSIX shared-memory object, confined to its principal's namespace.
    Shm(Arc<crate::shm::Object>),
    /// A directory node (pos = next child index).
    Dir(usize),
    /// A socket handled by the network layer (index into `Task::sockets`).
    Socket(usize),
    /// A named AF_UNIX socket; dup and fork share its open socket description.
    Unix(Arc<crate::unix::Socket>),
    Epoll(usize),
    /// eventfd(2): a counter shared by every descriptor to it (`eventfd.rs`).
    EventFd(usize),
    /// A file in the store: its node id, and the fd's pin on it (see `remote::Pin`).
    Remote(u64, crate::remote::Pin),
    /// A directory on the shared file system (its path there).
    RemoteDir(alloc::string::String),
    /// One end (0 or 1) of an AF_UNIX socket pair (index into `local::PAIRS`).
    Local(usize, usize),
    /// One end (0 = read, 1 = write) of a pipe (index into `pipe::PIPES`).
    Pipe(usize, usize),
    /// timerfd(2) (index into `Task::timerfds`).
    TimerFd(usize),
    /// An AF_NETLINK route socket (`netlink.rs`); dup and fork share it.
    Netlink(Arc<crate::netlink::Socket>),
    /// An inotify instance (`inotify.rs`); dup and fork share it.
    Inotify(Arc<crate::inotify::Instance>),
}

/// An interval timer: when it next fires (uptime, microseconds) and its period (0 = once).
#[derive(Clone, Copy, Default)]
pub struct Timer {
    pub realtime: bool,
    pub deadline: Option<u64>,
    pub interval: u64,
    /// timerfd: expirations not yet read.
    pub expirations: u64,
}

/// A live child: (Linux pid, its process group).
pub type Child = (u32, u32);
/// An exited child not yet collected: (pid, process group, wait status).
pub type Zombie = (u32, u32, i32);

pub struct Task {
    pub argv: Vec<String>,
    pub started_us: u64,
    pub kpid: u64,
    pub pid: u32,
    /// Linux parent pid: 1 for programs started by `procd` and for orphans.
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub name: String,
    pub process: CapSlot,
    pub console: CapSlot,
    /// The program's network (`netd` endpoint): its workload's own interface, or 0 for the
    /// node's address, outbound only (`net::netd_of`). Children inherit it.
    pub net: CapSlot,
    /// No network at all, not even the node's outbound address (`proto::EXEC_NO_NET`, N12).
    /// Children inherit it.
    pub no_network: bool,
    /// All its networks when it has more than one (VLAN proposal V4, netsel.rs): shared by
    /// the program's processes, children inherit it.
    pub nets: crate::netsel::Shared,
    /// The program's inotify instances (`inotify.rs`): shared by its processes, children
    /// inherit it.
    pub watching: Arc<crate::inotify::Registry>,
    /// The destination a UDP socket about to be opened sends to first (netsel::pick_udp).
    pub route_hint: u32,
    /// A manifest-authorized GPU permit, bound lazily per process. Never a guest cap.
    pub gpu: Option<crate::gpu::Access>,
    /// A manifest-authorized permit to detect objects on the GPU (`detectd`).
    pub detect: Option<crate::detect::Access>,
    pub mm: Mm,
    pub vfs: Vfs,
    pub fds: Vec<Option<Fd>>,
    pub cwd: usize,
    pub umask: u32,
    pub threads: Vec<LThread>,
    pub exited: bool,
    pub exit_code: i32,
    /// Non-zero when the process ended by a signal (wait status = the signal number).
    pub exit_signal: i32,
    /// Per signal: handler, flags, restorer, mask (the kernel `sigaction` layout).
    pub sigactions: Vec<[u64; 4]>,
    /// Process-directed signals not yet taken by a thread.
    pub pending: Vec<(u64, SigInfo)>,
    /// setitimer(ITIMER_REAL) / alarm.
    pub itimer: Timer,
    pub timerfds: Vec<Timer>,
    pub sockets: Vec<Option<crate::net::Socket>>,
    pub epolls: Vec<Option<crate::net::Epoll>>,
    pub trace: bool,
    /// Being moved to another node (`migrate::export`): its parked threads stay parked.
    pub exporting: bool,
    pub syscalls: u64,
    /// Page faults handled for it, and both counts at the last two-minute summary.
    pub faults: u64,
    pub syscalls_reported: u64,
    pub faults_reported: u64,
    /// The last fault answered "run again" because the mapping permits it: (page, error
    /// code, times in a row). One that keeps coming back means linuxd's record and the
    /// page tables disagree.
    pub last_fault: (u64, u64, u32),
    /// When its /proc view was last rebuilt (`procfs::requested` rebuilds it at most once
    /// a second, except for descriptor listings).
    pub proc_at: (u64, u64),
    /// epoll_wait/poll calls in a row that returned ready at once (a program spinning on a
    /// readiness it never consumes is named at power-of-two counts).
    pub ready_streak: u64,
    /// Time the event thread spent re-checking its parked threads since the last summary.
    pub attend_us: u64,
    /// Syscalls finished since the last summary, by number: (calls, errors, last errno),
    /// and calls per (number, first argument) for the descriptor calls (diagnostics).
    pub hist: alloc::collections::BTreeMap<u16, (u64, u64, i64)>,
    pub hist_fds: alloc::collections::BTreeMap<(u16, u64), u64>,
    /// Scheduling priority of its threads (from the manifest).
    pub priority: u64,
    /// Live children and exited ones not yet collected.
    pub children: Vec<Child>,
    pub zombies: Vec<Zombie>,
    /// The executable image (`/proc/self/exe`; shared with forked children).
    pub exe: Arc<crate::bytes::Bytes>,
    /// The badge of the person (or the machine, 0) the program acts for in the store.
    pub owner: u64,
    /// A vfork child that has not exec'd or ended: its thread runs in its parent's kernel
    /// process, on the parent's memory (docs/proposals/2026-11-13-linuxd-waiting-core.md
    /// 5.1). Its own kernel process stays empty until execve.
    pub vfork: Option<Vfork>,
    /// The parent's memory record is in `mm` right now (`main::ParentMemory`): a nested
    /// borrow (a re-check inside a call) leaves it as it is.
    pub borrowed: bool,
}

/// What a vfork child shares: the parent's cell (locked, and its memory record swapped
/// in, for each of the child's calls, faults and interrupts) and the parent's kernel pid
/// (the child thread's calls arrive under it: `state::route`).
pub struct Vfork {
    pub parent: Arc<crate::state::TaskCell>,
    pub parent_kpid: u64,
}

impl Task {
    pub fn alloc_fd(&mut self, kind: FdKind, flags: u32) -> Result<usize, i64> {
        self.place_fd(Fd::new(kind, flags, 0))
    }

    /// The lowest free descriptor number for `fd` (a new open file description, or one
    /// shared by dup).
    pub fn place_fd(&mut self, fd: Fd) -> Result<usize, i64> {
        let i = match self.fds.iter().position(|f| f.is_none()) {
            Some(i) => i,
            None => {
                if self.fds.len() >= 1024 {
                    return Err(crate::linux::EMFILE);
                }
                self.fds.push(None);
                self.fds.len() - 1
            }
        };
        self.fds[i] = Some(fd);
        Ok(i)
    }

    pub fn fd(&self, n: u64) -> Result<&Fd, i64> {
        self.fds.get(n as usize).and_then(|f| f.as_ref()).ok_or(crate::linux::EBADF)
    }

    pub fn fd_mut(&mut self, n: u64) -> Result<&mut Fd, i64> {
        self.fds.get_mut(n as usize).and_then(|f| f.as_mut()).ok_or(crate::linux::EBADF)
    }

    pub fn thread_by_index(&self, index: u32) -> Option<usize> {
        self.threads.iter().position(|t| t.index == index)
    }

    pub fn thread_by_tid(&self, tid: u32) -> Option<usize> {
        self.threads.iter().position(|t| t.tid == tid)
    }

    /// Release every capability we hold for this task.
    pub fn release(&mut self) {
        crate::sys::release_file_locks(self.pid);
        self.gpu = None;
        self.detect = None;
        for t in &self.threads {
            let _ = cap::delete(t.cap);
        }
        self.threads.clear();
        let _ = cap::delete(self.process);
        let _ = cap::delete(self.console);
        if self.net != 0 {
            let _ = cap::delete(self.net);
        }
        self.nets = None;
        for s in self.sockets.iter_mut().flatten() {
            s.close();
        }
        for f in self.fds.iter().flatten() {
            match f.kind {
                FdKind::Local(p, e) => crate::local::release(p, e),
                FdKind::Pipe(p, e) => crate::pipe::release(p, e),
                FdKind::EventFd(i) => crate::eventfd::release(i),
                _ => {}
            }
        }
    }

    /// The descriptor table of a forked child (shared objects gain a reference).
    pub fn fork_fds(&self) -> Vec<Option<Fd>> {
        for f in self.fds.iter().flatten() {
            match f.kind {
                FdKind::Local(p, e) => crate::local::retain(p, e),
                FdKind::Pipe(p, e) => crate::pipe::retain(p, e),
                FdKind::EventFd(i) => crate::eventfd::retain(i),
                _ => {}
            }
        }
        self.fds.clone()
    }
}
