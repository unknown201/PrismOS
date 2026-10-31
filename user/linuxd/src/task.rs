//! Linux processes and threads as the personality sees them.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use prism_abi::CapSlot;
use prism_abi::foreign::*;
use prism_rt::cap;

use crate::mm::Mm;
use crate::vfs::Vfs;

/// The register words of a supervisor message, in message order.
#[derive(Clone, Copy, Default)]
pub struct Regs(pub [u64; R_COUNT]);

impl Regs {
    pub fn from_msg(r: &prism_rt::ipc::Reply) -> Regs {
        let mut g = Regs::default();
        for (i, w) in g.0.iter_mut().enumerate() {
            *w = r.word(i);
        }
        g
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
}

pub struct LThread {
    /// Kernel thread index within the process (low 16 bits of the badge).
    pub index: u32,
    pub tid: u32,
    pub cap: CapSlot,
    pub clear_child_tid: u64,
    pub wait: Option<Wait>,
    /// Registers at the parking syscall (for the eventual reply).
    pub regs: Regs,
}

/// How a syscall ends.
pub enum Action {
    Ret(i64),
    /// Resume with the (modified) registers.
    Regs,
    Kill,
    Park(Wait),
}

#[derive(Clone)]
pub struct Fd {
    pub kind: FdKind,
    pub flags: u32,
    pub pos: u64,
}

#[derive(Clone, Debug)]
pub enum FdKind {
    /// The PrismOS console (fds 0, 1, 2 at start).
    Console,
    /// A file system node.
    Node(usize),
    /// A directory node (pos = next child index).
    Dir(usize),
    /// A socket handled by the network layer (index into `Task::sockets`).
    Socket(usize),
    Epoll(usize),
    /// eventfd(2): a counter (index into `Task::eventfds`).
    EventFd(usize),
    /// A file on the shared file system (`fsd` inode).
    Remote(u64),
    /// A directory on the shared file system (its path there).
    RemoteDir(alloc::string::String),
    /// One end (0 or 1) of an AF_UNIX socket pair (index into `local::PAIRS`).
    Local(usize, usize),
}

pub struct Task {
    pub kpid: u64,
    pub pid: u32,
    /// Linux parent pid: 1 for programs started by `procd` and for orphans.
    pub ppid: u32,
    pub name: String,
    pub process: CapSlot,
    pub console: CapSlot,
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
    pub sigmask: u64,
    pub sigactions: Vec<[u64; 4]>,
    pub sockets: Vec<Option<crate::net::Socket>>,
    pub epolls: Vec<Option<crate::net::Epoll>>,
    pub eventfds: Vec<u64>,
    pub trace: bool,
    pub syscalls: u64,
    /// Scheduling priority of its threads (from the manifest).
    pub priority: u64,
    /// Live children (Linux pids) and exited ones not yet collected: (pid, wait status).
    pub children: Vec<u32>,
    pub zombies: Vec<(u32, i32)>,
    /// The executable image (`/proc/self/exe`; shared with forked children).
    pub exe: Arc<Vec<u8>>,
}

impl Task {
    pub fn alloc_fd(&mut self, kind: FdKind, flags: u32) -> Result<usize, i64> {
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
        self.fds[i] = Some(Fd { kind, flags, pos: 0 });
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

    /// Release every capability we hold for this task.
    pub fn release(&mut self) {
        for t in &self.threads {
            let _ = cap::delete(t.cap);
        }
        self.threads.clear();
        let _ = cap::delete(self.process);
        let _ = cap::delete(self.console);
        for s in self.sockets.iter_mut().flatten() {
            s.close();
        }
        for f in self.fds.iter().flatten() {
            if let FdKind::Local(p, e) = f.kind {
                crate::local::release(p, e);
            }
        }
    }

    /// The descriptor table of a forked child (shared objects gain a reference).
    pub fn fork_fds(&self) -> Vec<Option<Fd>> {
        for f in self.fds.iter().flatten() {
            if let FdKind::Local(p, e) = f.kind {
                crate::local::retain(p, e);
            }
        }
        self.fds.clone()
    }
}
