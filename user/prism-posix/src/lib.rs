//! The bottom half of the native libc (docs/proposals/2026-11-29-native-node.md, M1).
//!
//! musl funnels everything it asks of an operating system through `__syscall(n, ...)`. In a
//! PrismOS build that is a call to [`__prism_call`] here, in the same program: a `match` on
//! musl's internal call numbers (the x86_64 Linux ones, because that is how musl's upper
//! half names them) that does the work with PrismOS means. The numbers never reach the
//! kernel and nothing goes through linuxd.
//!
//! What a call can reach is what the program's own capabilities reach: the console it was
//! started on, the store as its principal sees it (`services = ["store"]`), its own memory
//! pool. A call this half does not implement returns `-ENOSYS` and is logged once; nothing
//! pretends to have worked.
//!
#![no_std]

extern crate alloc;

mod app;
mod fork;
mod fs;
mod local;
mod lock;
mod mm;
mod net;
pub mod proc;
pub mod signal;
mod random;
mod stats;
mod sysv;
pub mod thread;
mod tty;
mod unix;
mod watch;

use core::sync::atomic::{AtomicU64, Ordering};

use prism_rt::{dprintln, sys};

pub use fs::Files;

// --- errno (the values musl's headers give them) ------------------------------------------

pub const EPERM: i64 = 1;
pub const ENOENT: i64 = 2;
pub const EIO: i64 = 5;
pub const EBADF: i64 = 9;
pub const EAGAIN: i64 = 11;
pub const ENOMEM: i64 = 12;
pub const EACCES: i64 = 13;
pub const EFAULT: i64 = 14;
pub const EEXIST: i64 = 17;
pub const ENODEV: i64 = 19;
pub const ENOTDIR: i64 = 20;
pub const EROFS: i64 = 30;
pub const EISDIR: i64 = 21;
pub const EINVAL: i64 = 22;
pub const EMFILE: i64 = 24;
pub const ENOTTY: i64 = 25;
pub const ESPIPE: i64 = 29;
pub const EDOM: i64 = 33;
pub const ERANGE: i64 = 34;
pub const ENOSYS: i64 = 38;
pub const ENOTEMPTY: i64 = 39;
pub const ELOOP: i64 = 40;
pub const ENAMETOOLONG: i64 = 36;
pub const ETIMEDOUT: i64 = 110;

pub type R = Result<i64, i64>;

// --- call numbers (musl's, x86_64) -----------------------------------------------------------

pub mod nr {
    pub const READ: i64 = 0;
    pub const WRITE: i64 = 1;
    pub const OPEN: i64 = 2;
    pub const CLOSE: i64 = 3;
    pub const STAT: i64 = 4;
    pub const FSTAT: i64 = 5;
    pub const LSTAT: i64 = 6;
    pub const POLL: i64 = 7;
    pub const SELECT: i64 = 23;
    pub const SENDMSG: i64 = 46;
    pub const RECVMSG: i64 = 47;
    pub const PSELECT6: i64 = 270;
    pub const LSEEK: i64 = 8;
    pub const MMAP: i64 = 9;
    pub const MPROTECT: i64 = 10;
    pub const MUNMAP: i64 = 11;
    pub const MSYNC: i64 = 26;
    pub const FLOCK: i64 = 73;
    pub const LINK: i64 = 86;
    pub const SYMLINK: i64 = 88;
    pub const SYMLINKAT: i64 = 266;
    pub const READLINK: i64 = 89;
    pub const CHMOD: i64 = 90;
    pub const FCHMOD: i64 = 91;
    pub const CHOWN: i64 = 92;
    pub const FCHOWN: i64 = 93;
    pub const LCHOWN: i64 = 94;
    pub const UMASK: i64 = 95;
    pub const FCHOWNAT: i64 = 260;
    pub const READLINKAT: i64 = 267;
    pub const FCHMODAT: i64 = 268;
    pub const FACCESSAT: i64 = 269;
    pub const STATFS: i64 = 137;
    pub const FSTATFS: i64 = 138;
    pub const UTIMENSAT: i64 = 280;
    pub const BRK: i64 = 12;
    pub const RT_SIGACTION: i64 = 13;
    pub const RT_SIGPROCMASK: i64 = 14;
    pub const PAUSE: i64 = 34;
    pub const GETITIMER: i64 = 36;
    pub const ALARM: i64 = 37;
    pub const SETITIMER: i64 = 38;
    pub const RT_SIGPENDING: i64 = 127;
    pub const RT_SIGTIMEDWAIT: i64 = 128;
    pub const RT_SIGSUSPEND: i64 = 130;
    pub const SIGALTSTACK: i64 = 131;
    pub const TKILL: i64 = 200;
    pub const TGKILL: i64 = 234;
    pub const IOCTL: i64 = 16;
    pub const PREAD64: i64 = 17;
    pub const PWRITE64: i64 = 18;
    pub const READV: i64 = 19;
    pub const WRITEV: i64 = 20;
    pub const ACCESS: i64 = 21;
    pub const PIPE: i64 = 22;
    pub const SCHED_YIELD: i64 = 24;
    pub const MADVISE: i64 = 28;
    pub const MREMAP: i64 = 25;
    pub const PRCTL: i64 = 157;
    pub const SYNC: i64 = 162;
    pub const FADVISE64: i64 = 221;
    pub const SYNCFS: i64 = 306;
    pub const NANOSLEEP: i64 = 35;
    pub const GETPID: i64 = 39;
    pub const DUP: i64 = 32;
    pub const DUP2: i64 = 33;
    pub const SHMGET: i64 = 29;
    pub const SHMAT: i64 = 30;
    pub const SHMCTL: i64 = 31;
    pub const SEMGET: i64 = 64;
    pub const SEMOP: i64 = 65;
    pub const SEMCTL: i64 = 66;
    pub const SHMDT: i64 = 67;
    pub const SEMTIMEDOP: i64 = 220;
    pub const FORK: i64 = 57;
    pub const EXECVE: i64 = 59;
    pub const SETPGID: i64 = 109;
    pub const GETPGRP: i64 = 111;
    pub const SETSID: i64 = 112;
    pub const GETPGID: i64 = 121;
    pub const GETSID: i64 = 124;
    pub const VFORK: i64 = 58;
    pub const WAIT4: i64 = 61;
    pub const KILL: i64 = 62;
    pub const GETPPID: i64 = 110;
    pub const DUP3: i64 = 292;
    /// Not musl's: `posix_spawn` as the overlay's C side asks for it (`proc::spawn`).
    pub const PRISM_SPAWN: i64 = 0x1000;
    /// Not musl's, for tests: try to map the frame of the installed library open on a
    /// descriptor writable. 0: no writable page came of it (as it must be); 1: one did.
    pub const PRISM_LIB_PROBE: i64 = 0x1001;
    /// Not musl's, for diagnosis: the signal state of every thread, to the kernel log.
    pub const PRISM_SIGNAL_DUMP: i64 = 0x1002;
    pub const ARCH_PRCTL: i64 = 158;
    pub const SOCKET: i64 = 41;
    pub const CONNECT: i64 = 42;
    pub const ACCEPT: i64 = 43;
    pub const SENDTO: i64 = 44;
    pub const RECVFROM: i64 = 45;
    pub const SHUTDOWN: i64 = 48;
    pub const BIND: i64 = 49;
    pub const LISTEN: i64 = 50;
    pub const GETSOCKNAME: i64 = 51;
    pub const GETPEERNAME: i64 = 52;
    pub const SOCKETPAIR: i64 = 53;
    pub const SETSOCKOPT: i64 = 54;
    pub const GETSOCKOPT: i64 = 55;
    pub const EPOLL_WAIT: i64 = 232;
    pub const EPOLL_CTL: i64 = 233;
    pub const PPOLL: i64 = 271;
    pub const EPOLL_PWAIT: i64 = 281;
    pub const TIMERFD_CREATE: i64 = 283;
    pub const TIMERFD_SETTIME: i64 = 286;
    pub const TIMERFD_GETTIME: i64 = 287;
    pub const ACCEPT4: i64 = 288;
    pub const EVENTFD2: i64 = 290;
    pub const SENDFILE: i64 = 40;
    pub const INOTIFY_INIT: i64 = 253;
    pub const INOTIFY_ADD_WATCH: i64 = 254;
    pub const INOTIFY_RM_WATCH: i64 = 255;
    pub const INOTIFY_INIT1: i64 = 294;
    pub const EPOLL_CREATE1: i64 = 291;
    pub const PIPE2: i64 = 293;
    pub const EXIT: i64 = 60;
    pub const FCNTL: i64 = 72;
    pub const FSYNC: i64 = 74;
    pub const FDATASYNC: i64 = 75;
    pub const FTRUNCATE: i64 = 77;
    pub const TRUNCATE: i64 = 76;
    pub const FCHDIR: i64 = 81;
    pub const LINKAT: i64 = 265;
    pub const FACCESSAT2: i64 = 439;
    pub const TIMES: i64 = 100;
    pub const WAITID: i64 = 247;
    pub const FALLOCATE: i64 = 285;
    pub const GETCWD: i64 = 79;
    pub const UNAME: i64 = 63;
    pub const GETRUSAGE: i64 = 98;
    pub const GETRLIMIT: i64 = 97;
    pub const SETRLIMIT: i64 = 160;
    pub const PRLIMIT64: i64 = 302;
    pub const SYSINFO: i64 = 99;
    pub const SCHED_GETAFFINITY: i64 = 204;
    pub const CHDIR: i64 = 80;
    pub const RENAME: i64 = 82;
    pub const MKDIR: i64 = 83;
    pub const RMDIR: i64 = 84;
    pub const UNLINK: i64 = 87;
    pub const GETTIMEOFDAY: i64 = 96;
    pub const GETUID: i64 = 102;
    pub const SETUID: i64 = 105;
    pub const SETGID: i64 = 106;
    pub const SETREUID: i64 = 113;
    pub const SETREGID: i64 = 114;
    pub const SETRESUID: i64 = 117;
    pub const GETRESUID: i64 = 118;
    pub const SETRESGID: i64 = 119;
    pub const GETRESGID: i64 = 120;
    pub const GETPRIORITY: i64 = 140;
    pub const COPY_FILE_RANGE: i64 = 326;
    pub const FCHMODAT2: i64 = 452;
    pub const GETGID: i64 = 104;
    pub const GETGROUPS: i64 = 115;
    pub const GETEUID: i64 = 107;
    pub const GETEGID: i64 = 108;
    pub const GETTID: i64 = 186;
    pub const FUTEX: i64 = 202;
    pub const TIME: i64 = 201;
    pub const GETDENTS64: i64 = 217;
    pub const SET_TID_ADDRESS: i64 = 218;
    pub const CLOCK_GETTIME: i64 = 228;
    pub const CLOCK_GETRES: i64 = 229;
    pub const CLOCK_NANOSLEEP: i64 = 230;
    pub const EXIT_GROUP: i64 = 231;
    pub const OPENAT: i64 = 257;
    pub const MKDIRAT: i64 = 258;
    pub const NEWFSTATAT: i64 = 262;
    pub const UNLINKAT: i64 = 263;
    pub const RENAMEAT: i64 = 264;
    pub const RENAMEAT2: i64 = 316;
    pub const GETRANDOM: i64 = 318;
}

// --- the program's state -----------------------------------------------------------------------

/// One lock for the descriptor table and the memory map: a C program's threads call in from
/// anywhere (M2), and each call here is short or an IPC the caller waits for anyway.
pub(crate) struct State {
    pub files: fs::Files,
    pub mm: mm::Map,
}

/// The lock on the file layer's state. A call holds it while it waits for the store or the
/// network service, so a thread that finds it taken must not spin: it tries a few times
/// and then sleeps on the word (a futex) until the holder lets go. (As a spin lock, Node's
/// worker threads burned whole CPUs while the main thread wrote files: on one CPU every
/// store call then took a time slice.)
pub(crate) struct StateLock<T> {
    /// 0 free, 1 held, 2 held with a thread waiting (or about to).
    word: core::sync::atomic::AtomicU32,
    value: core::cell::UnsafeCell<T>,
}

// SAFETY: the value is reached only through a guard, and one guard exists at a time.
unsafe impl<T: Send> Sync for StateLock<T> {}

pub(crate) struct StateGuard<'a, T>(&'a StateLock<T>);

impl<T> StateLock<T> {
    const fn new(value: T) -> Self {
        StateLock { word: core::sync::atomic::AtomicU32::new(0), value: core::cell::UnsafeCell::new(value) }
    }

    fn try_lock(&self) -> Option<StateGuard<'_, T>> {
        self.word.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).ok().map(|_| StateGuard(self))
    }

    fn lock(&self) -> StateGuard<'_, T> {
        // A short call is over in less than a sleep costs.
        for _ in 0..64 {
            if let Some(guard) = self.try_lock() {
                return guard;
            }
            core::hint::spin_loop();
        }
        // Waiting is marked in the word, so the holder knows to wake someone.
        while self.word.swap(2, Ordering::Acquire) != 0 {
            let _ = prism_rt::thread::futex_wait(&self.word, 2, 0);
        }
        StateGuard(self)
    }

    /// `lock`, giving up after `ms` (the holder may be a thread that will not come back).
    fn lock_within(&self, ms: u64) -> Option<StateGuard<'_, T>> {
        if let Some(guard) = self.try_lock() {
            return Some(guard);
        }
        let end = prism_rt::sys::uptime_us() + ms * 1000;
        while self.word.swap(2, Ordering::Acquire) != 0 {
            let now = prism_rt::sys::uptime_us();
            if now >= end {
                // (The word stays at 2: the holder's release then wakes nobody, which
                // costs it one call.)
                return None;
            }
            let _ = prism_rt::thread::futex_wait(&self.word, 2, end - now);
        }
        Some(StateGuard(self))
    }
}

impl<T> core::ops::Deref for StateGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: this guard holds the lock.
        unsafe { &*self.0.value.get() }
    }
}

impl<T> core::ops::DerefMut for StateGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: this guard holds the lock, and it is borrowed mutably.
        unsafe { &mut *self.0.value.get() }
    }
}

impl<T> Drop for StateGuard<'_, T> {
    fn drop(&mut self) {
        if self.0.word.swap(0, Ordering::Release) == 2 {
            let _ = prism_rt::thread::futex_wake(0, &self.0.word as *const _ as u64, 1);
        }
    }
}

static STATE: StateLock<Option<State>> = StateLock::new(None);

impl State {
    /// The files of shared mappings that were unmapped are let go of.
    fn let_go(&mut self) {
        for desc in self.mm.take_released() {
            let _ = self.files.release(desc);
        }
    }
}

/// A fork, spawn or exec lists the descriptors the child gets and then asks procd; a
/// descriptor another thread closed in between was no longer this process's to hand
/// over, and procd refused the start (EINVAL from `fork` in CPython's test runner, whose
/// threads each start workers and close pipes; 2026-12-19). The start holds this for
/// writing from its list to procd's answer; `close`, `dup2` and `dup3` (which close)
/// hold it for reading.
pub(crate) static FORK_GATE: spin::RwLock<()> = spin::RwLock::new(());

/// In a forked child (`fork.rs`), on its first thread before the program runs again:
/// everything the library keeps about the process is its parent's. Each file forgets
/// what names the parent's capabilities and threads; then the descriptors are built
/// from the child's own start block and the mapped regions are mapped again from its own
/// copy of the parent's memory. `index`: the parent's thread that forked.
pub(crate) fn after_fork(index: u64, arena: bool) {
    // SAFETY: the parent's forking thread held it; this is the child's only thread.
    unsafe { FORK_GATE.force_write_unlock() };
    STATE.word.store(0, Ordering::Release);
    signal::after_fork(index);
    proc::after_fork();
    fs::after_fork();
    net::after_fork();
    lock::after_fork();
    local::after_fork();
    unix::after_fork();
    watch::after_fork();
    tty::after_fork();
    app::after_fork();
    random::after_fork();
    sysv::after_fork();
    let mut guard = STATE.lock();
    let mut mm = match guard.take() {
        Some(State { files, mm }) => {
            // (Never dropped: closing them would close the parent's. The start block
            // names the ones the child makes again from them.)
            proc::keep_old(files);
            mm
        }
        None => mm::Map::new(),
    };
    if !mm.after_fork(arena) {
        dprintln!("prism-posix: a forked child could not map all of its parent's memory");
        drop(guard);
        proc::report_exit(127 << 8);
        let _ = prism_rt::thread::process_destroy(prism_abi::slots::SELF_PROCESS);
        prism_rt::sys::thread_exit()
    }
    *guard = Some(State { files: proc::initial_files(), mm });
}

pub(crate) fn with<T>(f: impl FnOnce(&mut State) -> T) -> T {
    let mut guard = STATE.lock();
    let st = guard.get_or_insert_with(|| State { files: proc::initial_files(), mm: mm::Map::new() });
    f(st)
}

/// Calls nobody implements, logged once each (the first 512 numbers).
static UNKNOWN: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

fn unknown(n: i64) -> R {
    let (word, bit) = ((n as usize / 64) % 8, 1u64 << (n as u64 % 64));
    if UNKNOWN[word].fetch_or(bit, Ordering::Relaxed) & bit == 0 {
        dprintln!("prism-posix: call {n} is not implemented (ENOSYS)");
    }
    Err(ENOSYS)
}

// --- memory the caller hands us ---------------------------------------------------------------

/// # Safety
/// `p..p+len` is the caller's own readable memory (the C library passes its buffers).
pub(crate) unsafe fn bytes<'a>(p: i64, len: i64) -> Result<&'a [u8], i64> {
    if len < 0 || (p == 0 && len != 0) {
        return Err(EFAULT);
    }
    // (Nothing, at whatever address: a C program may pass NULL with a length of 0.)
    if len == 0 {
        return Ok(Default::default());
    }
    // SAFETY: the caller's contract; same address space, so a bad pointer is the program's
    // own fault (it faults, as it would in the C library itself).
    Ok(unsafe { core::slice::from_raw_parts(p as *const u8, len as usize) })
}

/// # Safety
/// As [`bytes`], writable.
pub(crate) unsafe fn bytes_mut<'a>(p: i64, len: i64) -> Result<&'a mut [u8], i64> {
    if len < 0 || (p == 0 && len != 0) {
        return Err(EFAULT);
    }
    // (Nothing, at whatever address: a C program may pass NULL with a length of 0.)
    if len == 0 {
        return Ok(Default::default());
    }
    // SAFETY: as `bytes`.
    Ok(unsafe { core::slice::from_raw_parts_mut(p as *mut u8, len as usize) })
}

/// # Safety
/// `p` is a NUL-terminated string of the caller's.
pub(crate) unsafe fn cstr<'a>(p: i64) -> Result<&'a str, i64> {
    if p == 0 {
        return Err(EFAULT);
    }
    // SAFETY: the caller's contract.
    unsafe { core::ffi::CStr::from_ptr(p as *const core::ffi::c_char) }.to_str().map_err(|_| EINVAL)
}

// --- time -------------------------------------------------------------------------------------------

const CLOCK_REALTIME: i64 = 0;
const CLOCK_MONOTONIC: i64 = 1;
const CLOCK_PROCESS_CPUTIME_ID: i64 = 2;
const CLOCK_MONOTONIC_RAW: i64 = 4;
const CLOCK_REALTIME_COARSE: i64 = 5;
const CLOCK_MONOTONIC_COARSE: i64 = 6;
const CLOCK_BOOTTIME: i64 = 7;

/// (seconds, nanoseconds) of a clock.
fn clock(id: i64) -> Result<(i64, i64), i64> {
    match id {
        // The wall clock is in milliseconds; the microseconds below come from the uptime
        // counter so that two readings in one millisecond still differ in order.
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE => {
            let ms = sys::wall_ms();
            Ok(((ms / 1000) as i64, (ms % 1000) as i64 * 1_000_000 + (sys::uptime_us() % 1000) as i64 * 1000))
        }
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE | CLOCK_BOOTTIME => {
            let us = sys::uptime_us();
            Ok(((us / 1_000_000) as i64, (us % 1_000_000) as i64 * 1000))
        }
        // The process's CPU time as the kernel accounts it (what `ps` shows): all its
        // threads, the ended ones too. A thread's own share is added when it leaves its
        // CPU, so a reading inside one uninterrupted run can lag by up to a time slice.
        // One thread's CPU time (clock 3) is not something the kernel tells: EINVAL.
        CLOCK_PROCESS_CPUTIME_ID => {
            let (us, _) = prism_rt::thread::process_stats(0).map_err(|_| EINVAL)?;
            Ok(((us / 1_000_000) as i64, (us % 1_000_000) as i64 * 1000))
        }
        _ => Err(EINVAL),
    }
}

/// `uname`: six fields of 65 bytes. There is no host name a program can ask for; the
/// node name field says "prismos".
fn uname(at: i64) -> R {
    // SAFETY: the C library's `struct utsname`.
    let out = unsafe { bytes_mut(at, 6 * 65)? };
    out.fill(0);
    for (i, text) in ["PrismOS", "prismos", env!("CARGO_PKG_VERSION"), "PrismOS", "x86_64", ""].iter().enumerate() {
        out[i * 65..i * 65 + text.len()].copy_from_slice(text.as_bytes());
    }
    Ok(0)
}

/// `sysinfo`: uptime, and the memory this program may use: its budget and what is left of
/// it (the budget of its principal's programs together, where they share one), or the
/// node's physical memory where that is less. linuxd answers the same way. With the node's
/// memory here, a program sized itself by 4 GiB inside a 1 GiB budget and ended by SIGSEGV
/// at the page past it (Node's test-buffer-tostring-rangeerror, which asks `os.totalmem`
/// whether it may fill 2 GiB). Load averages, swap and the process count stay 0.
fn sysinfo(at: i64) -> R {
    // SAFETY: the C library's `struct sysinfo` (its named fields end at byte 108).
    let out = unsafe { bytes_mut(at, 112)? };
    out.fill(0);
    let (mut free, mut total, _) = sys::mem_stats();
    if let Ok((left, limit)) = prism_rt::mem::pool_info()
        && limit != 0
    {
        (free, total) = (free.min(left), total.min(limit));
    }
    out[..8].copy_from_slice(&(sys::uptime_us() / 1_000_000).to_le_bytes());
    out[32..40].copy_from_slice(&total.to_le_bytes());
    out[40..48].copy_from_slice(&free.to_le_bytes());
    out[104..108].copy_from_slice(&4096u32.to_le_bytes());
    Ok(0)
}

/// The limits a process has (`getrlimit`, `setrlimit`, `prlimit` for the process itself):
/// the ones this library holds to, as (now, at most). The first thread's stack is 8 MiB
/// (prism-crt), there are 1024 descriptors, no core file is written. Nothing else is
/// limited for one process: memory is the workload's budget, which is not a process's
/// limit. None can be changed: a limit can be set to what it is, any other value is
/// refused (EPERM), since nothing would hold the process to it.
fn limit(resource: i64) -> Result<[u64; 2], i64> {
    Ok(match resource {
        3 => [8 << 20; 2],
        4 => [0; 2],
        7 => [1024; 2],
        0..=15 => [u64::MAX; 2],
        _ => return Err(EINVAL),
    })
}

fn prlimit(pid: i64, resource: i64, new: i64, old: i64) -> R {
    if pid != 0 && pid != proc::pid() as i64 {
        return Err(EPERM);
    }
    let now = limit(resource)?;
    if old != 0 {
        // SAFETY: the caller's `struct rlimit`.
        let out = unsafe { bytes_mut(old, 16)? };
        out[..8].copy_from_slice(&now[0].to_le_bytes());
        out[8..].copy_from_slice(&now[1].to_le_bytes());
    }
    if new != 0 {
        // SAFETY: the caller's `struct rlimit`.
        let want = unsafe { bytes(new, 16)? };
        if want[..8] != now[0].to_le_bytes() || want[8..] != now[1].to_le_bytes() {
            return Err(EPERM);
        }
    }
    Ok(0)
}

/// `getrusage` for the process itself: its CPU time (all of it as user time; the kernel
/// does not split it). The other fields are 0: nothing counts them. A thread's or the
/// children's usage is not something the kernel tells: EINVAL.
fn getrusage(who: i64, at: i64) -> R {
    if who != 0 {
        return Err(EINVAL);
    }
    let (sec, nsec) = clock(CLOCK_PROCESS_CPUTIME_ID)?;
    // SAFETY: the C library's `struct rusage` (two timevals and fourteen words).
    let out = unsafe { bytes_mut(at, 144)? };
    out.fill(0);
    out[..8].copy_from_slice(&sec.to_le_bytes());
    out[8..16].copy_from_slice(&(nsec / 1000).to_le_bytes());
    Ok(0)
}

/// `times`: the process's own processor time in clock ticks (100 a second, what
/// `sysconf(_SC_CLK_TCK)` says), all of it counted as user time; its children's times are
/// not kept and read 0. Returns the ticks since the machine started.
fn times(at: i64) -> R {
    let (sec, nsec) = clock(CLOCK_PROCESS_CPUTIME_ID)?;
    if at != 0 {
        // SAFETY: the C library's `struct tms` (four longs).
        let out = unsafe { bytes_mut(at, 32)? };
        out.fill(0);
        out[..8].copy_from_slice(&(sec * 100 + nsec / 10_000_000).to_le_bytes());
    }
    let (sec, nsec) = clock(CLOCK_MONOTONIC)?;
    Ok(sec * 100 + nsec / 10_000_000)
}

/// `sched_getaffinity` of the caller: one bit for each of the node's CPUs (a thread may
/// run on any). Returns the bytes written, as the Linux call the C library expects does.
fn cpu_set(pid: i64, size: i64, at: i64) -> R {
    if pid != 0 && pid as u64 != proc::pid() && pid != thread::tid() as i64 {
        return Err(EINVAL);
    }
    let len = (size.max(0) as usize).min(32) & !7;
    if len == 0 {
        return Err(EINVAL);
    }
    // SAFETY: the C library's CPU set of `size` bytes.
    let out = unsafe { bytes_mut(at, len as i64)? };
    out.fill(0);
    for cpu in 0..(sys::cpu_count() as usize).min(len * 8) {
        out[cpu / 8] |= 1 << (cpu % 8);
    }
    Ok(len as i64)
}

fn put_timespec(at: i64, (sec, nsec): (i64, i64)) -> R {
    // SAFETY: the C library's `struct timespec` (two 64-bit words).
    let out = unsafe { bytes_mut(at, 16)? };
    out[..8].copy_from_slice(&sec.to_le_bytes());
    out[8..].copy_from_slice(&nsec.to_le_bytes());
    Ok(0)
}

/// Sleep for a `struct timespec`'s time.
/// `clock_nanosleep(clock, TIMER_ABSTIME, until, _)`: sleep until `clock` shows `until`; at
/// once if it does already. A signal ends it with EINTR and nothing is written back (the
/// caller asks again with the same time).
fn sleep_until(id: i64, ts: i64) -> R {
    if !matches!(id, CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME) {
        return Err(EINVAL);
    }
    // SAFETY: the C library's `struct timespec`.
    let t = unsafe { bytes(ts, 16)? };
    let (sec, nsec) = (i64::from_le_bytes(t[..8].try_into().unwrap()), i64::from_le_bytes(t[8..].try_into().unwrap()));
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(EINVAL);
    }
    let (now_sec, now_nsec) = clock(id)?;
    let left = (sec as i128 - now_sec as i128) * 1_000_000_000 + (nsec as i128 - now_nsec as i128);
    if left <= 0 {
        return Ok(0);
    }
    match thread::sleep_us_or_signal((left as u128).div_ceil(1000).min(u64::MAX as u128) as u64) {
        Ok(()) => Ok(0),
        Err(_) => Err(signal::EINTR),
    }
}

fn sleep(ts: i64, rem: i64) -> R {
    // SAFETY: the C library's `struct timespec`.
    let t = unsafe { bytes(ts, 16)? };
    let (sec, nsec) = (i64::from_le_bytes(t[..8].try_into().unwrap()), i64::from_le_bytes(t[8..].try_into().unwrap()));
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(EINVAL);
    }
    match thread::sleep_us_or_signal(sec as u64 * 1_000_000 + (nsec as u64).div_ceil(1000)) {
        Ok(()) => Ok(0),
        // A signal: what is left of the time, for a caller that wants to sleep on.
        Err(left) => {
            if rem != 0 {
                put_timespec(rem, ((left / 1_000_000) as i64, (left % 1_000_000) as i64 * 1000))?;
            }
            Err(signal::EINTR)
        }
    }
}

// --- random bytes ---------------------------------------------------------------------------------

fn getrandom(at: i64, len: i64) -> R {
    // SAFETY: the C library's buffer.
    __random(unsafe { bytes_mut(at, len)? })
}

/// Random bytes for the start-up code (the auxiliary vector's AT_RANDOM).
pub fn random(out: &mut [u8]) {
    random::fill(out);
}

pub(crate) fn __random(out: &mut [u8]) -> R {
    random::fill(out);
    Ok(out.len() as i64)
}

// --- the call ----------------------------------------------------------------------------------------

/// What musl's `__syscall` is in a PrismOS program. Returns the result, or `-errno`.
///
/// # Safety
/// The arguments are what the call `n` takes; pointers among them are the caller's own
/// valid memory, as the C library guarantees for its own calls.
/// What this half keeps free in its own heap (not the program's `malloc`, which is the C
/// library's and has its own memory): the allocations in here have no way to fail, so
/// one that found no memory ended the program with a panic, although the program itself
/// handled `malloc`'s NULL. The heap has its first quarter megabyte from the start; a
/// call that makes something lasting is refused with ENOMEM when less than this is
/// free and no more can be had, and the reserve serves what a read, a write, a close,
/// an exit or a signal's delivery needs for a moment. It is a reserve, not a proof: a
/// program that goes on for long with no memory at all can still use it up in calls
/// that are not refused, and the allocation that then fails ends it as before.
const RESERVE: usize = 64 << 10;

/// The calls that leave something lasting in this half's heap.
const LASTING: [i64; 24] = [
    nr::OPEN, nr::OPENAT, nr::PIPE, nr::PIPE2, nr::DUP, nr::DUP2, nr::DUP3, nr::SOCKET, nr::SOCKETPAIR, nr::ACCEPT, nr::ACCEPT4,
    nr::EPOLL_CREATE1, nr::EVENTFD2, nr::TIMERFD_CREATE, nr::INOTIFY_INIT, nr::INOTIFY_INIT1, nr::SHMGET, nr::SEMGET, nr::FORK,
    nr::VFORK, nr::EXECVE, nr::PRISM_SPAWN, nr::MKDIR, nr::MKDIRAT,
];

/// Whether this half's heap is short of its reserve with no memory to refill it. Looked
/// at as every call comes in, so the reserve is refilled whenever there is memory, not
/// only when a lasting call happens by; after a refusal the kernel is asked again only
/// every ten milliseconds.
pub(crate) fn short() -> bool {
    static REFUSED_AT: AtomicU64 = AtomicU64::new(0);
    let refused = REFUSED_AT.load(Ordering::Relaxed);
    let now = if refused != 0 { sys::uptime_us() } else { 0 };
    let ask = refused == 0 || now.saturating_sub(refused) >= 10_000;
    let ok = prism_rt::mem::heap::spare(RESERVE, ask);
    if ok {
        if refused != 0 {
            REFUSED_AT.store(0, Ordering::Relaxed);
        }
    } else if ask {
        REFUSED_AT.store(sys::uptime_us().max(1), Ordering::Relaxed);
    }
    !ok
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __prism_call(n: i64, a: i64, b: i64, c: i64, d: i64, e: i64, f: i64) -> i64 {
    loop {
        // (No handler runs on this thread from an interrupt while it is in here: the
        // library's locks may be held. Signals are looked at below, at the edge.)
        signal::enter();
        // A cancellation point of a thread that was cancelled meanwhile (the request may
        // have come, and its signal been taken, between the C library's look at it and
        // this call): the call is not made. `close` always is.
        if n != nr::CLOSE && signal::cancelled() {
            signal::leave();
            return -signal::EINTR;
        }
        // A call that makes something lasting (a descriptor, a process, a segment) is
        // refused when this half's own heap could not keep its reserve: see `short`.
        // SAFETY: the caller's contract.
        let r = if short() && LASTING.contains(&n) { Err(ENOMEM) } else { unsafe { call(n, a, b, c, d, e, f) } };
        signal::leave();
        // Signals that arrived, or that this call made deliverable, are handled before it
        // returns: handlers run here, as calls on this thread.
        let (ran, restart) = if signal::waiting() { signal::run_pending(None) } else { (false, true) };
        // A call a signal ended starts again if its handlers say so (SA_RESTART), or if no
        // handler ran on this thread at all (another thread took the signal).
        // (Not for a cancelled thread at a cancellation point: the C library acts on it.)
        if r == Err(signal::EINTR) && RESTARTS.contains(&n) && (!ran || restart) && !signal::cancelled() {
            continue;
        }
        return match r {
            Ok(v) => v,
            Err(e) => -e,
        };
    }
}

/// A call that is a cancellation point (musl's `__syscall_cp`; the overlay's
/// `src/thread/syscall_cp_asm.c`): `cancel` is the calling thread's cancellation flag.
/// While the call runs, a signal that finds the flag set ends it with EINTR and it is not
/// started again; the C library then ends the thread.
///
/// # Safety
/// As `__prism_call`; `cancel` points to the thread's own flag (an `int`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __prism_call_cp(cancel: *const i32, n: i64, a: i64, b: i64, c: i64, d: i64, e: i64, f: i64) -> i64 {
    signal::cancel_point(cancel as u64);
    // SAFETY: the caller's contract.
    let r = unsafe { __prism_call(n, a, b, c, d, e, f) };
    signal::cancel_point(0);
    r
}

/// `sendfile(out, from, offset, count)` into a socket or a pipe: the file is read in
/// pieces and written as `write` would, so a socket that does not block takes a part (the
/// count sent, or EAGAIN when it took nothing). What was read and not sent does not
/// count: the offset, or the file's own position when there is none, moves by what went.
fn send_file(out: i64, from: i64, offset: i64, count: i64) -> R {
    if !with(|st| st.files.get(from).map(|d| matches!(d.lock().kind, fs::Kind::File { .. } | fs::Kind::App { .. })))? {
        return Err(EINVAL);
    }
    let file = |n: i64, args: [i64; 6]| with(|st| fs::call(&mut st.files, n, args));
    let own = offset == 0;
    // SAFETY: the caller's off_t.
    let mut at = if own { file(nr::LSEEK, [from, 0, 1, 0, 0, 0])? as u64 } else { u64::from_le_bytes(unsafe { bytes(offset, 8) }?.try_into().unwrap()) };
    let mut left = usize::try_from(count).map_err(|_| EINVAL)?;
    let mut buf = alloc::vec![0u8; left.min(64 << 10)];
    let (mut done, mut stopped) = (0usize, None);
    while left != 0 && stopped.is_none() {
        let want = left.min(buf.len());
        let n = file(nr::PREAD64, [from, buf.as_mut_ptr() as i64, want as i64, at as i64, 0, 0])? as usize;
        if n == 0 {
            break;
        }
        let mut put = 0;
        while put < n {
            match net::try_call(nr::WRITE, [out, buf[put..].as_ptr() as i64, (n - put) as i64, 0, 0, 0]) {
                Some(Ok(w)) if w > 0 => put += w as usize,
                Some(Ok(_)) => stopped = Some(EAGAIN),
                Some(Err(e)) => stopped = Some(e),
                None => return Err(EINVAL),
            }
            if stopped.is_some() {
                break;
            }
        }
        at += put as u64;
        done += put;
        left -= put;
    }
    if own {
        file(nr::LSEEK, [from, at as i64, 0, 0, 0, 0])?;
    } else {
        // SAFETY: the caller's off_t.
        unsafe { bytes_mut(offset, 8) }?.copy_from_slice(&at.to_le_bytes());
    }
    match stopped {
        Some(e) if done == 0 => Err(e),
        _ => Ok(done as i64),
    }
}

/// The calls that start again after a handler with SA_RESTART (the sleeps, `poll`,
/// `epoll_wait` and the signal waits never do).
const RESTARTS: [i64; 14] = [nr::WAITID, nr::READ, nr::WRITE, nr::READV, nr::WRITEV, nr::RECVFROM, nr::SENDTO, nr::SENDMSG, nr::RECVMSG, nr::ACCEPT, nr::ACCEPT4, nr::CONNECT, nr::WAIT4, nr::FUTEX];

/// One call, without the signal handling at its edge.
unsafe fn call(n: i64, a: i64, b: i64, c: i64, d: i64, e: i64, f: i64) -> R {
    stats::call(n);
    if cfg!(feature = "stats") && n == 141 {
        stats::dump();
    }
    // Sockets, eventfds and epoll instances first: they may sleep, and must not do so
    // under the lock the file layer takes.
    if let Some(r) = net::try_call(n, [a, b, c, d, e, f]) {
        return r;
    }
    match n {
        // File locks may wait for another holder: not under the file layer's lock.
        nr::FLOCK => lock::flock(a, b),
        nr::FCNTL if lock::is_lock_command(b) => lock::fcntl(a, b, c),
        nr::UMASK => Ok(fs::umask(a)),
        nr::SENDFILE if with(|st| st.files.get(a).map(|d| matches!(d.lock().kind, fs::Kind::Net(_)))).unwrap_or(false) => send_file(a, b, c, d),
        nr::READ | nr::WRITE | nr::OPEN | nr::CLOSE | nr::STAT | nr::FSTAT | nr::LSTAT | nr::LSEEK | nr::IOCTL | nr::PREAD64
        | nr::PWRITE64 | nr::READV | nr::WRITEV | nr::ACCESS | nr::FCNTL | nr::FSYNC | nr::FDATASYNC | nr::SYNC | nr::SYNCFS | nr::FADVISE64 | nr::FTRUNCATE | nr::FALLOCATE | nr::GETCWD
        | nr::CHDIR | nr::FCHDIR | nr::TRUNCATE | nr::LINKAT | nr::FACCESSAT2 | nr::RENAME | nr::MKDIR | nr::RMDIR | nr::UNLINK | nr::GETDENTS64 | nr::OPENAT | nr::MKDIRAT | nr::NEWFSTATAT
        | nr::UNLINKAT | nr::RENAMEAT | nr::RENAMEAT2 | nr::DUP | nr::DUP2 | nr::DUP3 | nr::UTIMENSAT | nr::STATFS | nr::FSTATFS | nr::LINK
        | nr::READLINK | nr::READLINKAT | nr::SYMLINK | nr::SYMLINKAT | nr::INOTIFY_ADD_WATCH | nr::INOTIFY_RM_WATCH | nr::SENDFILE | nr::COPY_FILE_RANGE | nr::FCHMODAT2 | nr::CHMOD | nr::FCHMOD | nr::FCHMODAT | nr::CHOWN | nr::FCHOWN | nr::LCHOWN | nr::FCHOWNAT | nr::FACCESSAT => {
            let _gate = matches!(n, nr::CLOSE | nr::DUP2 | nr::DUP3).then(|| FORK_GATE.read());
            with(|st| fs::call(&mut st.files, n, [a, b, c, d, e, f]))
        }
        // MAP_ANONYMOUS (0x20), or a file's contents.
        nr::MMAP if d & 0x20 != 0 => with(|st| {
            let r = st.mm.map(a as u64, b as u64, c as u32, d as u32, e);
            st.let_go();
            r
        }),
        nr::MMAP => with(|st| st.mm.map_file(&st.files, a as u64, b as u64, c as u32, d as u32, e, f)),
        nr::MUNMAP => with(|st| {
            let r = st.mm.unmap(a as u64, b as u64);
            st.let_go();
            r
        }),
        nr::MSYNC => with(|st| st.mm.sync(a as u64, b as u64, c as u32)),
        nr::MPROTECT => with(|st| st.mm.protect(a as u64, b as u64, c as u32)),
        nr::MADVISE => with(|st| st.mm.advise(a as u64, b as u64, c as u32)),
        nr::MREMAP => with(|st| {
            let r = st.mm.remap(a as u64, b as u64, c as u64, d as u32);
            st.let_go();
            r
        }),
        nr::PRCTL => thread::prctl(a, b),
        // No program break: musl's malloc takes its memory with mmap when brk fails.
        nr::BRK => Err(ENOMEM),
        nr::RT_SIGACTION => signal::sigaction(a, b, c),
        nr::RT_SIGPROCMASK => signal::sigprocmask(a, b, c),
        nr::RT_SIGPENDING => signal::sigpending(a),
        nr::RT_SIGSUSPEND => signal::sigsuspend(a),
        nr::PAUSE => signal::sigsuspend(0),
        nr::RT_SIGTIMEDWAIT => signal::sigtimedwait(a, b, c),
        nr::SIGALTSTACK => signal::sigaltstack(a, b),
        nr::SETITIMER => signal::itimer(a, b, c),
        nr::GETITIMER => signal::itimer(a, 0, b),
        nr::TKILL => signal::send_thread(a, b as u32),
        nr::TGKILL if a as u64 == proc::pid() => signal::send_thread(b, c as u32),
        nr::TGKILL => Err(EINVAL),
        nr::SCHED_YIELD => {
            sys::yield_now();
            Ok(0)
        }
        nr::NANOSLEEP => sleep(a, b),
        // Relative sleeps on the clocks we have; an absolute deadline is not done yet.
        nr::CLOCK_NANOSLEEP if b == 0 && clock(a).is_ok() => sleep(c, d),
        // TIMER_ABSTIME: until the clock shows that time (CPython's `time.sleep` asks this way).
        nr::CLOCK_NANOSLEEP if b == 1 => sleep_until(a, c),
        nr::CLOCK_NANOSLEEP => Err(EINVAL),
        nr::CLOCK_GETTIME => clock(a).and_then(|t| put_timespec(b, t)),
        nr::CLOCK_GETRES => clock(a).and_then(|_| if b == 0 { Ok(0) } else { put_timespec(b, (0, 1000)) }),
        nr::GETTIMEOFDAY => clock(CLOCK_REALTIME).and_then(|(s, ns)| if a == 0 { Ok(0) } else { put_timespec(a, (s, ns / 1000)) }),
        nr::TIME => clock(CLOCK_REALTIME).and_then(|(s, _)| {
            if a != 0 {
                // SAFETY: the C library's `time_t`.
                unsafe { bytes_mut(a, 8)? }.copy_from_slice(&s.to_le_bytes());
            }
            Ok(s)
        }),
        nr::UNAME => uname(a),
        nr::SYSINFO => sysinfo(a),
        nr::GETRUSAGE => getrusage(a, b),
        nr::TIMES => times(a),
        nr::GETRLIMIT => prlimit(0, a, 0, b),
        nr::SETRLIMIT => prlimit(0, a, b, 0),
        nr::PRLIMIT64 => prlimit(a, b, c, d),
        nr::SCHED_GETAFFINITY => cpu_set(a, b, c),
        nr::GETPID => Ok(proc::pid() as i64),
        nr::GETPPID => Ok(proc::ppid() as i64),
        // SAFETY: the C library's own arguments (libc/musl/src/process/posix_spawn.c).
        nr::PRISM_SPAWN => unsafe { proc::spawn(a, b, c, d, e, f) },
        nr::PRISM_LIB_PROBE => with(|st| st.files.library_writable(a)),
        nr::PRISM_SIGNAL_DUMP => {
            signal::dump();
            Ok(0)
        }
        // (`vfork` is `fork`: the child's memory is not copied until it is written anyway.)
        nr::FORK | nr::VFORK => fork::fork(),
        nr::SHMGET => sysv::shmget(a, b, c),
        nr::SHMAT => sysv::shmat(a, b, c),
        nr::SHMDT => sysv::shmdt(a),
        nr::SHMCTL => sysv::shmctl(a, b, c),
        nr::SEMGET => sysv::semget(a, b, c),
        nr::SEMOP => sysv::semop(a, b, c, 0),
        nr::SEMTIMEDOP => sysv::semop(a, b, c, d),
        nr::SEMCTL => sysv::semctl(a, b, c, d),
        nr::WAIT4 => proc::wait4(a, b, c, d),
        nr::WAITID => proc::waitid(a, b, c, d),
        nr::KILL if !(0..=64).contains(&b) => Err(EINVAL),
        // The program itself (its process group is itself), or a child.
        nr::KILL if a as u64 == proc::pid() => {
            signal::send_process(b as u32);
            Ok(0)
        }
        nr::KILL if a > 0 => proc::kill_child(a, b),
        nr::KILL => proc::kill_group(if a == -1 { 0 } else { a.unsigned_abs() }, a == -1, b),
        nr::SETPGID => proc::group(prism_abi::link::GROUP_SET, a, b),
        nr::GETPGID => proc::group(prism_abi::link::GROUP_GET, a, 0),
        nr::GETPGRP => proc::group(prism_abi::link::GROUP_GET, 0, 0),
        nr::GETSID => proc::group(prism_abi::link::GROUP_SESSION, a, 0),
        nr::SETSID => proc::group(prism_abi::link::GROUP_NEW_SESSION, 0, 0),
        // SAFETY: the C library's arguments.
        nr::EXECVE => unsafe { proc::exec(a, b, c) },
        // ARCH_SET_FS: the C library's thread pointer (the kernel keeps it with the thread).
        nr::ARCH_PRCTL if a == 0x1002 => prism_rt::thread::set_fs_base(b as u64).map(|_| 0).map_err(|_| EINVAL),
        nr::ARCH_PRCTL => Err(EINVAL),
        nr::GETTID => Ok(thread::tid()),
        nr::SET_TID_ADDRESS => thread::set_clear_address(a),
        nr::FUTEX => thread::futex(a, b, c, d, e, f),
        // The program is its principal; a C program asking for a user id gets the one
        // unprivileged answer there is. (Who it is to the system is its badge, not this.)
        nr::GETUID | nr::GETGID | nr::GETEUID | nr::GETEGID => Ok(1000),
        // Real, effective and saved ids are that one.
        nr::GETRESUID | nr::GETRESGID => {
            for at in [a, b, c] {
                // SAFETY: the caller's `uid_t`/`gid_t`.
                unsafe { bytes_mut(at, 4)? }.copy_from_slice(&1000u32.to_le_bytes());
            }
            Ok(0)
        }
        // Setting an id to the one the program has (or leaving it, -1) changes nothing and
        // succeeds, as for any unprivileged process; any other id is refused.
        nr::SETUID | nr::SETGID => if a as u32 == 1000 { Ok(0) } else { Err(EPERM) },
        nr::SETREUID | nr::SETREGID => if [a, b].iter().all(|id| matches!(*id as u32, 1000 | u32::MAX)) { Ok(0) } else { Err(EPERM) },
        nr::SETRESUID | nr::SETRESGID => if [a, b, c].iter().all(|id| matches!(*id as u32, 1000 | u32::MAX)) { Ok(0) } else { Err(EPERM) },
        // `getpriority` of the program itself: nice 0 (the call's answer is 20 - nice).
        // There is no other process, group or user whose priority it may ask.
        nr::GETPRIORITY => if a == 0 && (b == 0 || b == proc::pid() as i64) { Ok(20) } else { Err(3) },
        // (No further groups: a program is its one user and group.)
        nr::GETGROUPS => Ok(0),
        nr::GETRANDOM => getrandom(a, b),
        // `exit` ends the calling thread (the first thread's is the program's end too:
        // the C library calls `exit_group` for that); `exit_group` ends the program.
        nr::EXIT if thread::tid() != 1 => thread::exit_thread(),
        nr::EXIT | nr::EXIT_GROUP => exit(a as i32),
        _ => unknown(n),
    }
}

/// End the program: its open files are closed (what they hold reaches the store), then the
/// thread ends. The exit status goes to the kernel log when it is not 0; procd does not
/// carry a status yet.
pub fn exit(status: i32) -> ! {
    if status != 0 && !proc::linked() {
        dprintln!("prism-posix: exit status {status}");
    }
    end((status as u64 & 0xff) << 8)
}

const END_WAIT_MS: u64 = 500;

/// End the program with a wait status: an exit code in bits 8 to 15, or the signal that
/// ended it. A signal may end it while another thread is inside the file layer: that
/// thread's call is waited for, since what is not closed here stays open in netd and
/// the store until the workload ends (a killed server's port stayed taken for the
/// programs started after it: libuv's tcp_write tests, 2026-12-18). The wait is bounded
/// for the case that the holder is this thread (a fault inside the file layer) or will
/// not come back; then the files are not closed, as before.
pub(crate) fn end(wait_status: u64) -> ! {
    if let Some(mut guard) = STATE.lock_within(END_WAIT_MS)
        && let Some(st) = guard.as_mut()
    {
        // What shared mappings changed reaches their files, then every file is closed.
        st.mm.sync_all();
        st.files.close_all();
    } else {
        dprintln!("prism-posix: the program ends without closing its files (their lock stayed held)");
    }
    proc::report_exit(wait_status);
    // With other threads still alive the process must be ended as a whole.
    let _ = prism_rt::thread::process_destroy(prism_abi::slots::SELF_PROCESS);
    sys::thread_exit()
}

/// The program's arguments as C wants them: the words of the command line it was started
/// with, after its own name. NUL-terminated strings that live for the program's life, and
/// a NULL-terminated array of pointers to them.
pub fn argv(name: &str) -> (i32, *const *const u8) {
    use alloc::vec::Vec;
    thread::program_name(name);
    let info = prism_abi::ProgramInfo::current();
    let mut strings: Vec<Vec<u8>> = Vec::new();
    // A spawned program: what its parent passed, argv[0] included.
    let given = proc::args().map(|(argv, _)| argv).filter(|a| !a.is_empty());
    let words: Vec<&[u8]> = match &given {
        Some(argv) => argv.clone(),
        None => core::iter::once(name).chain(info.args().split_whitespace()).map(str::as_bytes).collect(),
    };
    for word in words {
        let mut s = Vec::from(word);
        s.push(0);
        strings.push(s);
    }
    let mut pointers: Vec<*const u8> = strings.iter().map(|s| s.as_ptr()).collect();
    pointers.push(core::ptr::null());
    let argc = strings.len() as i32;
    let argv = pointers.as_ptr();
    core::mem::forget(strings);
    core::mem::forget(pointers);
    (argc, argv)
}

/// The environment as C wants it: `NAME=value` strings that live for the program's life.
/// A spawned program's is what its parent passed. A service's first process has `HOME`,
/// its home in the store, and `TMPDIR`, the `tmp` folder in it; any other program's is
/// empty.
pub fn environ() -> alloc::vec::Vec<*const u8> {
    use alloc::vec::Vec;
    let strings: Vec<Vec<u8>> = match proc::args() {
        Some((_, envp)) => envp.into_iter().map(Vec::from).collect(),
        None => match fs::service_home() {
            Some(home) => alloc::vec![alloc::format!("HOME={home}").into_bytes(), alloc::format!("TMPDIR={home}/tmp").into_bytes()],
            None => Vec::new(),
        },
    };
    strings
        .into_iter()
        .map(|s| {
            let mut owned = s;
            owned.push(0);
            alloc::boxed::Box::leak(owned.into_boxed_slice()).as_ptr()
        })
        .collect()
}
