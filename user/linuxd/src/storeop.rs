//! Store calls made with the task unlocked: the store slice of S3 in
//! docs/proposals/2026-11-13-linuxd-waiting-core.md.
//!
//! linuxd ran every Linux call under its process's lock, store calls included, and casd
//! serves one request at a time: under Frigate's load a path resolve took up to 2.86 s and
//! a 32 MiB write 1.6 s, and every other thread of the process waited that long for its
//! own calls and wake-ups (a Reolink's ffmpeg in a segment write did not read its camera;
//! the `slowstore` stress case). A store-file read or write now takes what it needs under
//! the lock (the file, kept open by a clone of the descriptor's pin, the offset, the data),
//! the lock is let go for the store call, and the call completes under the lock again.
//!
//! File positions move once per call, as on Linux: a call reserves its range under the
//! lock (the descriptor's position moves past it at once, so a second call through the
//! same descriptor starts after it), and completion corrects the position only if nothing
//! moved it since (back for an error, to the bytes actually moved for a short read). An
//! O_APPEND write is placed by the store, atomically, and the position follows the size.
//!
//! Opening a store path (resolve, create or truncate, and the descriptor's pin) and fsync
//! run unlocked too; the descriptor is allocated under the lock afterwards.
//!
//! The store call is made by a store worker, not by the serve thread: linuxd serves each
//! CPU's Linux calls on one thread, and a serve thread waiting 2 s for the store held every
//! other thread on its CPU behind it, whatever the task lock (slowstore: a pipe reader of
//! the same process, gaps of 1.9-3.8 s with the lock let go). The calling thread parks
//! (`Wait::Store`); a worker makes the call, completes it under the task lock and resumes
//! the thread with its result. A signal meanwhile waits for the completion.
//!
//! What stays on the locked path: other calls (sendfile loops, stat, rename, unlink), and
//! anything outside a served call. Closing a store file drops its pin (the store's close)
//! after the lock is let go.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use prism_abi::CapSlot;
use prism_rt::{ipc, thread};
use spin::Mutex;

use crate::linux::*;
use crate::remote;
use crate::task::{Action, FdKind, Task};

/// The errno a handler answers with when it left a store call for after the lock (never
/// returned to a program: `handle_syscall_in` runs the call and completes it).
pub const E_DEFER: i64 = 4095;

const SLOTS: usize = 256;

pub enum StoreOp {
    /// `off` u64::MAX appends. `reserved`: the position this call moved the descriptor to
    /// (None: pwrite, or an append, whose position follows the size).
    /// `sync`: the descriptor has O_SYNC/O_DSYNC: durable before the call returns.
    Write { fd: u64, kind: FdKind, ino: u64, off: u64, data: Vec<u8>, reserved: Option<u64>, sync: bool },
    /// `reserved`: as for a write (None: pread).
    Read { fd: u64, kind: FdKind, ino: u64, pos: u64, buf: u64, len: usize, reserved: Option<u64> },
    /// open/openat of a store path: what `open_remote` asks the store, then a descriptor
    /// with `flags`.
    Open { rel: String, flags: u32, oflags: u64, tags: Vec<String> },
    /// fsync/fdatasync of a store file (kept open by `kind`).
    Sync { kind: FdKind, ino: u64 },
    /// Any other store call (stat, unlink, rename, mkdir, statfs, lseek's size): `run`
    /// makes it with no lock held, `done` finishes the call under the task lock with its
    /// result (writes it into the program's memory, moves a position) and gives the
    /// syscall's answer.
    Unlocked { run: UnlockedRun, done: UnlockedDone },
}

pub type UnlockedRun = alloc::boxed::Box<dyn FnOnce() -> alloc::boxed::Box<dyn core::any::Any + Send> + Send>;
pub type UnlockedDone = alloc::boxed::Box<dyn FnOnce(&mut Task, alloc::boxed::Box<dyn core::any::Any + Send>) -> i64 + Send>;

/// Leave a store call for after the lock: `run` makes it (no task, no lock: only what it
/// captured), `done` finishes the call under the task lock again. The handler answers
/// `Err(E_DEFER)` with what this returns.
pub fn defer_unlocked<T: Send + 'static>(run: impl FnOnce() -> T + Send + 'static, done: impl FnOnce(&mut Task, T) -> i64 + Send + 'static) -> i64 {
    let run: UnlockedRun = alloc::boxed::Box::new(move || alloc::boxed::Box::new(run()) as alloc::boxed::Box<dyn core::any::Any + Send>);
    let done: UnlockedDone = alloc::boxed::Box::new(move |t: &mut Task, r: alloc::boxed::Box<dyn core::any::Any + Send>| match r.downcast::<T>() {
        Ok(r) => done(t, *r),
        Err(_) => -EIO,
    });
    *OPS[me()].lock() = Some(StoreOp::Unlocked { run, done });
    E_DEFER
}

/// What an open found: a folder (by its path) or a file and its pin.
pub enum Opened {
    Dir(String),
    File(u64, remote::Pin),
}

pub enum Done {
    /// Bytes written, and the file's size after an append.
    Wrote(Result<(usize, u64), i64>),
    Read(Result<Vec<u8>, i64>),
    Opened(Result<Opened, i64>),
    Synced(Result<(), i64>),
}

static ALLOW: [AtomicBool; SLOTS] = [const { AtomicBool::new(false) }; SLOTS];
static OPS: [Mutex<Option<StoreOp>>; SLOTS] = [const { Mutex::new(None) }; SLOTS];
static DROPS: [Mutex<Vec<FdKind>>; SLOTS] = [const { Mutex::new(Vec::new()) }; SLOTS];

fn me() -> usize {
    (prism_rt::thread_block().thread_index as usize).min(SLOTS - 1)
}

/// The call this thread handles may leave its store call for after the lock (read, write
/// and their p- and v- forms).
pub fn allow(nr: u64) {
    // stat, fstat, lstat, lseek, access, rename, mkdir, unlink, statfs, fstatfs, mkdirat,
    // newfstatat, unlinkat, renameat, faccessat, renameat2, statx, faccessat2 too.
    ALLOW[me()].store(matches!(nr, SYS_READ | SYS_WRITE | SYS_PREAD64 | SYS_PWRITE64 | SYS_WRITEV | SYS_OPEN | SYS_OPENAT | SYS_FSYNC | SYS_FDATASYNC
        | 4 | 5 | 6 | 8 | 9 | 21 | 82 | 83 | 87 | 137 | 138 | 217 | 258 | 262 | 263 | 264 | 269 | 316 | 332 | 439), Ordering::Relaxed);
}

pub fn disallow() {
    ALLOW[me()].store(false, Ordering::Relaxed);
}

/// Can this call's store work run unlocked?
pub fn may_defer() -> bool {
    ALLOW[me()].load(Ordering::Relaxed) && crate::wake::serving_now()
}

/// Leave a write for after the lock: its range is reserved now. The handler answers
/// `Err(E_DEFER)`.
pub fn defer_write(t: &mut Task, fd: u64, ino: u64, off: u64, data: &[u8], set_pos: bool) -> Result<i64, i64> {
    let kind = t.fd(fd)?.kind.clone();
    let sync = t.fd(fd)?.flags() & O_DSYNC != 0;
    // The range is taken from the shared position in one step (not from the position read
    // earlier in the call): another process of the description may have moved it.
    let (off, reserved) = if set_pos && off != u64::MAX {
        let start = t.fd(fd)?.reserve(data.len() as u64);
        (start, Some(start + data.len() as u64))
    } else {
        (off, None)
    };
    *OPS[me()].lock() = Some(StoreOp::Write { fd, kind, ino, off, data: data.to_vec(), reserved, sync });
    Ok(E_DEFER)
}

/// Leave a read for after the lock: its range is reserved now.
pub fn defer_read(t: &mut Task, fd: u64, ino: u64, pos: u64, buf: u64, len: usize, set_pos: bool) -> Result<i64, i64> {
    let kind = t.fd(fd)?.kind.clone();
    let (pos, reserved) = if set_pos {
        let start = t.fd(fd)?.reserve(len as u64);
        (start, Some(start + len as u64))
    } else {
        (pos, None)
    };
    *OPS[me()].lock() = Some(StoreOp::Read { fd, kind, ino, pos, buf, len, reserved });
    Ok(E_DEFER)
}

/// Leave an open of store path `rel` for after the lock.
pub fn defer_open(rel: &str, flags: u32, oflags: u64, tags: Vec<String>) -> i64 {
    *OPS[me()].lock() = Some(StoreOp::Open { rel: String::from(rel), flags, oflags, tags });
    E_DEFER
}

/// Leave an fsync of a store file for after the lock.
pub fn defer_sync(t: &Task, fd: u64, ino: u64) -> Result<i64, i64> {
    let kind = t.fd(fd)?.kind.clone();
    *OPS[me()].lock() = Some(StoreOp::Sync { kind, ino });
    Ok(E_DEFER)
}

/// The store call this thread's handler left, if it left one.
pub fn take() -> Option<StoreOp> {
    OPS[me()].lock().take()
}

/// Does `act` say the handler left a store call?
pub fn is_deferred(act: &Action) -> bool {
    matches!(act, Action::Ret(v) if *v == -E_DEFER)
}

/// The store call itself, with no lock held.
pub fn run(op: &StoreOp) -> Done {
    match op {
        StoreOp::Unlocked { .. } => Done::Synced(Err(EIO)),
        StoreOp::Write { ino, off, data, sync, .. } => Done::Wrote(remote::write(*ino, *off, data).and_then(|k| {
            if *sync {
                remote::fsync(*ino)?;
            }
            let size = if *off == u64::MAX { remote::fstat(*ino).map(|s| s.size)? } else { 0 };
            Ok((k, size))
        })),
        StoreOp::Read { ino, pos, len, .. } => {
            let mut v = vec![0u8; *len];
            Done::Read(remote::read(*ino, *pos, &mut v).map(|k| {
                v.truncate(k);
                v
            }))
        }
        StoreOp::Open { rel, flags, oflags, tags } => Done::Opened((|| {
            let existing = remote::stat(rel);
            let is_dir = existing.as_ref().map(|s| s.is_dir).unwrap_or(false);
            if flags & O_DIRECTORY != 0 || is_dir {
                if !is_dir {
                    // Not a directory, or the stat's own error (a share that refuses the node
                    // answers EACCES, not "no such directory").
                    return Err(match &existing { Ok(_) => ENOTDIR, Err(e) => *e });
                }
                if flags & O_ACCMODE != O_RDONLY {
                    return Err(EISDIR);
                }
                return Ok(Opened::Dir(rel.clone()));
            }
            let (ino, _) = remote::open(rel, *oflags, tags)?;
            Ok(Opened::File(ino, remote::Pin::new(ino)))
        })()),
        StoreOp::Sync { ino, .. } => Done::Synced(if crate::share::is_share_ino(*ino) {
            crate::share::flush(*ino).map(|_| ())
        } else {
            remote::fsync(*ino)
        }),
    }
}

/// Move `fd`'s position from `reserved` to `to`, if it still names the store file and
/// nothing moved it since this call reserved its range.
fn settle_pos(t: &mut Task, fd: u64, ino: u64, reserved: u64, to: u64) {
    if let Ok(f) = t.fd_mut(fd)
        && matches!(f.kind, FdKind::Remote(i, _) if i == ino)
    {
        // Only if nothing moved it since (another descriptor of the description too).
        let _ = f.move_pos(reserved, to);
    }
}

/// Finish the call under the lock again: the result, the descriptor's position, the
/// bytes read into the program's memory.
pub fn complete(t: &mut Task, op: StoreOp, done: Done) -> Action {
    match (op, done) {
        (StoreOp::Write { fd, kind, ino, off, data, reserved, .. }, Done::Wrote(r)) => {
            defer_drop(kind);
            match r {
                Ok((k, size)) => {
                    match reserved {
                        Some(end) if k < data.len() => settle_pos(t, fd, ino, end, off + k as u64),
                        Some(_) => {}
                        // An append: the position follows the file's end (as on Linux).
                        None if off == u64::MAX => {
                            if let Ok(f) = t.fd_mut(fd)
                                && matches!(f.kind, FdKind::Remote(i, _) if i == ino)
                            {
                                f.set_pos(size);
                            }
                        }
                        None => {}
                    }
                    Action::Ret(k as i64)
                }
                Err(e) => {
                    if let Some(end) = reserved {
                        settle_pos(t, fd, ino, end, off);
                    }
                    Action::Ret(-e)
                }
            }
        }
        (StoreOp::Read { fd, kind, ino, pos, buf, reserved, .. }, Done::Read(r)) => {
            defer_drop(kind);
            let r = r.and_then(|v| t.mm.write_bytes(buf, &v).map(|_| v.len()));
            match r {
                Ok(k) => {
                    if let Some(end) = reserved {
                        settle_pos(t, fd, ino, end, pos + k as u64);
                    }
                    Action::Ret(k as i64)
                }
                Err(e) => {
                    if let Some(end) = reserved {
                        settle_pos(t, fd, ino, end, pos);
                    }
                    Action::Ret(-e)
                }
            }
        }
        (StoreOp::Open { flags, .. }, Done::Opened(r)) => match r {
            Ok(Opened::Dir(rel)) => match t.alloc_fd(FdKind::RemoteDir(rel), flags) {
                Ok(fd) => Action::Ret(fd as i64),
                Err(e) => Action::Ret(-e),
            },
            Ok(Opened::File(ino, pin)) => match t.alloc_fd(FdKind::Remote(ino, pin), flags) {
                Ok(fd) => Action::Ret(fd as i64),
                Err(e) => Action::Ret(-e),
            },
            Err(e) => Action::Ret(-e),
        },
        (StoreOp::Sync { kind, .. }, Done::Synced(r)) => {
            defer_drop(kind);
            match r {
                Ok(()) => Action::Ret(0),
                Err(e) => Action::Ret(-e),
            }
        }
        // A result of the other kind cannot come back for an operation.
        _ => Action::Ret(-EIO),
    }
}

/// Drop `kind` (a store file's pin: the store's close when it is the last) once this
/// thread has let its task go, when it serves a call; at once otherwise.
pub fn defer_drop(kind: FdKind) {
    if crate::wake::serving_now() {
        DROPS[me()].lock().push(kind);
    } else {
        drop(kind);
    }
}

/// The pins left for after the lock: dropped now (no task lock held).
pub fn run_drops() {
    let list = core::mem::take(&mut *DROPS[me()].lock());
    drop(list);
}

// --- store workers ---------------------------------------------------------------------------

/// A store call for a worker: whose (task, thread index, owner) and what.
struct Job {
    kpid: u64,
    index: u32,
    owner: u64,
    op: StoreOp,
}

static QUEUE: Mutex<VecDeque<Job>> = Mutex::new(VecDeque::new());
const WORKERS: usize = 2;
static WORKER_NTF: [AtomicU64; WORKERS] = [const { AtomicU64::new(0) }; WORKERS];

/// Start the store workers (at linuxd's start).
pub fn start(priority: u64) {
    for i in 0..WORKERS {
        let ntf = ipc::notification_create().expect("store worker notification");
        WORKER_NTF[i].store(ntf as u64, Ordering::Relaxed);
        let w = thread::spawn(worker, ntf as u64).expect("store worker");
        let _ = thread::set_priority(w, priority);
    }
}

/// Hand the call to a worker; the calling thread parks (`Wait::Store`).
pub fn submit(kpid: u64, index: u32, owner: u64, op: StoreOp) {
    QUEUE.lock().push_back(Job { kpid, index, owner, op });
    for n in &WORKER_NTF {
        let _ = ipc::signal(n.load(Ordering::Relaxed) as CapSlot, 1);
    }
}

extern "C" fn worker(ntf: u64) -> ! {
    loop {
        let job = QUEUE.lock().pop_front();
        let Some(job) = job else {
            let _ = ipc::wait(ntf as CapSlot);
            continue;
        };
        crate::remote::act_as(job.owner);
        crate::wake::enter(job.kpid);
        crate::wake::serving(true);
        if let StoreOp::Unlocked { run: call, done } = job.op {
            let result = call();
            if let Some(cell) = crate::state::read_state().cell(job.kpid) {
                let mut t = cell.lock();
                if let Some(ti) = t.thread_by_index(job.index)
                    && !t.exited
                    && matches!(t.threads[ti].wait, Some(crate::task::Wait::Store))
                {
                    t.threads[ti].wait = None;
                    let v = done(&mut t, result);
                    crate::resume_thread(&mut t, ti, v);
                    crate::after_settle(&cell, &mut t);
                }
            }
            crate::wake::leave();
            run_drops();
            crate::run_deferred();
            crate::wake::serving(false);
            continue;
        }
        let done = run(&job.op);
        let cell = crate::state::read_state().cell(job.kpid);
        if let Some(cell) = cell {
            let mut t = cell.lock();
            match t.thread_by_index(job.index) {
                Some(ti) if !t.exited && matches!(t.threads[ti].wait, Some(crate::task::Wait::Store)) => {
                    t.threads[ti].wait = None;
                    let v = match complete(&mut t, job.op, done) {
                        Action::Ret(v) => v,
                        _ => -EIO,
                    };
                    crate::resume_thread(&mut t, ti, v);
                    crate::after_settle(&cell, &mut t);
                }
                // The thread or its process ended meanwhile: the call ends with it.
                _ => drop(job.op),
            }
        } else {
            drop(job.op);
        }
        crate::wake::leave();
        run_drops();
        crate::run_deferred();
        crate::wake::serving(false);
    }
}
