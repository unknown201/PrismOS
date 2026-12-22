//! The Linux syscall subset (spec Section 4.2). Every function takes the task and the
//! calling thread; errors are negative errno values.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::console;
use prism_abi::foreign::*;
use prism_rt::{ipc, sys};

use crate::linux::*;
use crate::remote;
use crate::signal;
use crate::task::{Action, Fd, FdKind, Regs, Task, Timer, Wait};
use crate::vfs::{Dev, Kind};

const EXDEV: i64 = 18;

type R = Result<i64, i64>;

pub fn now_us() -> u64 {
    sys::uptime_us()
}

/// Match native services' machine clock. Only a missing RTC uses the development
/// epoch. A fixed offset also keeps realtime absolute waits on the uptime clock.
pub fn realtime_epoch_us() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    static EPOCH: AtomicU64 = AtomicU64::new(0);
    let value = EPOCH.load(Ordering::Relaxed);
    if value != 0 { return value; }
    let wall = sys::wall_ms();
    let epoch = if wall == 0 { EPOCH_BASE_S * 1_000_000 } else { (wall * 1000).saturating_sub(now_us()) };
    match EPOCH.compare_exchange(0, epoch, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => epoch,
        Err(old) => old,
    }
}

/// Write to the PrismOS console in protocol-sized chunks.
pub fn console_write(con: prism_abi::CapSlot, data: &[u8]) {
    for chunk in data.chunks(console::MAX_BYTES) {
        let _ = ipc::Message::new(console::WRITE).bytes(chunk).call(con);
    }
}

fn ret(r: R) -> Action {
    Action::Ret(match r {
        Ok(v) => v,
        Err(e) => -e,
    })
}

pub fn dispatch(t: &mut Task, ti: usize, regs: &mut Regs) -> Action {
    let nr = regs.nr();
    let a = [regs.arg(0), regs.arg(1), regs.arg(2), regs.arg(3), regs.arg(4), regs.arg(5)];
    t.syscalls += 1;
    {
        let th = &mut t.threads[ti];
        th.recent[(th.recent_n % 8) as usize] = nr as u16;
        th.recent_n = th.recent_n.wrapping_add(1);
    }
    let act = match nr {
        SYS_CLONE if crate::process::is_thread_clone(nr, a[0]) => ret(crate::process::clone_thread(t, ti, regs, a)),
        prism_abi::linux::gpu_buffer::SYSCALL => ret(crate::gpu::syscall(t, a)),
        prism_abi::linux::gpu_detect::SYSCALL => ret(crate::detect::syscall(t, a)),
        SYS_EXIT => {
            if t.threads.len() <= 1 {
                t.exited = true;
                t.exit_code = a[0] as i32;
            }
            return Action::Kill;
        }
        SYS_EXIT_GROUP => {
            t.exited = true;
            t.exit_code = a[0] as i32;
            return Action::Kill;
        }
        SYS_ARCH_PRCTL => match a[0] {
            ARCH_SET_FS => {
                regs.0[R_FS_BASE] = a[1];
                regs.0[R_RAX] = 0;
                Action::Regs
            }
            ARCH_GET_FS => ret(t.mm.write_u64(a[1], regs.0[R_FS_BASE]).map(|_| 0)),
            _ => ret(Err(EINVAL)),
        },
        SYS_SET_TID_ADDRESS => {
            t.threads[ti].clear_child_tid = a[0];
            ret(Ok(t.threads[ti].tid as i64))
        }
        SYS_SET_ROBUST_LIST | SYS_RSEQ | SYS_MEMBARRIER => ret(Ok(0)),
        SYS_BRK => ret(Ok(t.mm.set_brk(a[0]) as i64)),
        SYS_MMAP => ret(mmap(t, a)),
        SYS_MUNMAP => {
            t.mm.unmap(a[0], a[1]);
            ret(Ok(0))
        }
        SYS_MPROTECT => ret(t.mm.protect(a[0], a[1], a[2] as u32).map(|_| 0)),
        SYS_MREMAP => ret(Err(ENOMEM)),
        SYS_MADVISE => ret(t.mm.advise(a[0], a[1], a[2] as u32).map(|_| 0)),
        SYS_MSYNC => ret(crate::filemap::sync(&mut t.mm, a[0], a[1], a[2])),
        SYS_GETPID => ret(Ok(t.pid as i64)),
        SYS_GETTID => ret(Ok(t.threads[ti].tid as i64)),
        SYS_GETPPID => ret(Ok(t.ppid as i64)),
        SYS_GETUID | SYS_GETGID | SYS_GETEUID | SYS_GETEGID => ret(Ok(0)),
        SYS_SETUID | SYS_SETGID | SYS_SETGROUPS => ret(Ok(0)),
        SYS_GETGROUPS => ret(Ok(0)),
        SYS_GETPGRP => ret(Ok(t.pgid as i64)),
        SYS_GETSID => ret(Ok(t.sid as i64)),
        SYS_SETSID => {
            if t.pid == t.pgid {
                ret(Err(EPERM)) // already a group leader
            } else {
                t.pgid = t.pid;
                t.sid = t.pid;
                ret(Ok(t.pid as i64))
            }
        }
        SYS_UMASK => {
            let old = t.umask;
            t.umask = a[0] as u32 & 0o777;
            ret(Ok(old as i64))
        }
        SYS_UNAME => ret(uname(t, a[0])),
        SYS_RT_SIGACTION => ret(sigaction(t, a)),
        SYS_RT_SIGPROCMASK => ret(signal::sigprocmask(t, ti, a[0], a[1], a[2])),
        SYS_RT_SIGRETURN => match signal::sigreturn(t, ti, regs) {
            Ok(()) => Action::Regs,
            Err(e) => ret(Err(e)),
        },
        SYS_RT_SIGPENDING => ret(signal::sigpending(t, ti, a[0])),
        SYS_RT_SIGTIMEDWAIT => sigtimedwait(t, ti, a),
        SYS_SIGALTSTACK => ret(signal::sigaltstack(t, ti, a[0], a[1])),
        SYS_PRCTL => ret(prctl(t, a)),
        SYS_SCHED_GETPARAM => ret(if sched_target(t, a[0]) { t.mm.write_u32(a[1], 0).map(|_| 0) } else { Err(ESRCH) }),
        SYS_SCHED_GETSCHEDULER => ret(if sched_target(t, a[0]) { Ok(0) } else { Err(ESRCH) }),
        SYS_SCHED_SETPARAM | SYS_SCHED_SETSCHEDULER => ret((|| {
            if !sched_target(t, a[0]) { return Err(ESRCH); }
            if nr == SYS_SCHED_SETSCHEDULER && a[1] != 0 { return Err(EPERM); }
            let pointer = if nr == SYS_SCHED_SETPARAM { a[1] } else { a[2] };
            let priority = i32::from_le_bytes(t.mm.slice(pointer, 4)?.try_into().unwrap());
            if priority != 0 { return Err(EINVAL); }
            // Normal Linux scheduling maps to the workload's manifest priority;
            // applications cannot promote themselves into a real-time class.
            Ok(0)
        })()),
        SYS_SCHED_GET_PRIORITY_MAX | SYS_SCHED_GET_PRIORITY_MIN => ret(match a[0] {
            0 | 3 | 5 => Ok(0),
            1 | 2 => Ok(if nr == SYS_SCHED_GET_PRIORITY_MIN { 1 } else { 99 }),
            _ => Err(EINVAL),
        }),
        SYS_SCHED_GETAFFINITY => ret(if a[1] >= 8 {
            // Every CPU of the node in the mask (glibc/musl count the bits for
            // sysconf(_SC_NPROCESSORS_ONLN); thread pools size themselves by it).
            let cpus = cpu_count();
            t.mm.output_slice(a[2], 8).map(|s| {
                s.fill(0);
                let mask: u64 = if cpus >= 64 { u64::MAX } else { (1u64 << cpus) - 1 };
                s.copy_from_slice(&mask.to_le_bytes());
                8
            })
        } else {
            Err(EINVAL)
        }),
        // Pinning is the scheduler's business here: the request is accepted and ignored.
        SYS_SCHED_SETAFFINITY => ret(if a[1] == 0 { Err(EINVAL) } else { t.mm.slice(a[2], a[1].min(8)).map(|_| 0) }),
        SYS_PAUSE => Action::Park(Wait::Suspend { old_mask: t.threads[ti].sigmask }),
        SYS_RT_SIGSUSPEND => match t.mm.read_u64(a[0]) {
            Ok(mask) => {
                // The mask applies while waiting; the handler's return restores the old one.
                let old_mask = t.threads[ti].sigmask;
                t.threads[ti].sigmask = mask & !((1 << 8) | (1 << 18));
                Action::Park(Wait::Suspend { old_mask })
            }
            Err(e) => ret(Err(e)),
        },
        SYS_SCHED_YIELD => ret(Ok(0)),
        SYS_GETRLIMIT => ret(write_rlimit(t, a[0], a[1])),
        SYS_SETRLIMIT => ret(set_rlimit(t, a[0], a[1])),
        // prlimit64 on itself (pid 0 or its own): the old limit first, then the new.
        SYS_PRLIMIT64 => ret((|| {
            if a[3] != 0 { write_rlimit(t, a[1], a[3])?; }
            if a[2] != 0 { set_rlimit(t, a[1], a[2])?; }
            Ok(0)
        })()),
        SYS_GETRUSAGE => ret(t.mm.output_slice(a[1], 144).map(|s| {
            s.fill(0);
            0
        })),
        SYS_SYSINFO => ret(sysinfo(t, a[0])),
        SYS_TIMES => ret(Ok((now_us() / 10_000) as i64)),
        SYS_CLOCK_GETTIME => ret(clock_gettime(t, a[0], a[1])),
        SYS_CLOCK_GETRES => ret(write_timespec(t, a[1], 0, 1000)),
        SYS_GETTIMEOFDAY => ret(gettimeofday(t, a[0])),
        SYS_TIME => {
            let s = ((realtime_epoch_us() + now_us()) / 1_000_000) as i64;
            if a[0] != 0 {
                let _ = t.mm.write_u64(a[0], s as u64);
            }
            ret(Ok(s))
        }
        SYS_NANOSLEEP => match read_timespec(t, a[0]) {
            Ok(us) => Action::Park(Wait::Sleep(now_us() + us)),
            Err(e) => ret(Err(e)),
        },
        SYS_CLOCK_NANOSLEEP => match read_timespec(t, a[2]) {
            Ok(us) => {
                // TIMER_ABSTIME = 1
                let deadline = if a[1] & 1 != 0 { us.saturating_sub(if a[0] == CLOCK_REALTIME { realtime_epoch_us() } else { 0 }) } else { now_us() + us };
                Action::Park(Wait::Sleep(deadline))
            }
            Err(e) => ret(Err(e)),
        },
        SYS_GETRANDOM => ret(getrandom(t, a[0], a[1])),
        SYS_FUTEX => futex(t, ti, a),
        SYS_EXECVE => crate::process::execve(t, ti, regs, a),
        SYS_WAIT4 => crate::process::wait4(t, a),

        // --- files
        SYS_READ => read(t, ti, a[0], a[1], a[2]),
        SYS_WRITE => match t.mm.slice(a[1], a[2]) {
            Ok(data) => {
                let data = data.to_vec();
                write_action(t, ti, a[0], &data)
            }
            Err(e) => ret(Err(e)),
        },
        SYS_READV => readv(t, ti, a),
        SYS_WRITEV => match gather(t, a[1], a[2]) {
            Ok(data) => write_action(t, ti, a[0], &data),
            Err(e) => ret(Err(e)),
        },
        SYS_PREAD64 => ret(pread(t, a[0], a[1], a[2], Some(a[3]))),
        SYS_PWRITE64 => ret(pwrite(t, a[0], a[1], a[2], Some(a[3]))),
        // nginx writes its proxy cache with pwritev (/tmp/nginx_cache): ENOSYS failed every
        // cached answer, Frigate's /api/logs among them (200 with no body).
        SYS_PWRITEV => ret(gather(t, a[1], a[2]).and_then(|data| node_write(t, a[0], &data, Some(a[3])))),
        SYS_PREADV => ret(preadv(t, a[0], a[1], a[2], a[3])),
        SYS_OPEN => ret(openat(t, AT_FDCWD as u64, a[0], a[1] as u32, a[2] as u32)),
        SYS_CREAT => ret(openat(t, AT_FDCWD as u64, a[0], O_WRONLY | O_CREAT | O_TRUNC, a[1] as u32)),
        SYS_OPENAT => ret(openat(t, a[0], a[1], a[2] as u32, a[3] as u32)),
        SYS_CLOSE => ret(close(t, a[0])),
        // close_range(first, last, flags): CLOSE_RANGE_CLOEXEC (4) marks instead of closing;
        // CLOSE_RANGE_UNSHARE (2) is implied (descriptor tables are per process here).
        SYS_CLOSE_RANGE => ret((|| {
            let (first, last, flags) = (a[0], a[1], a[2]);
            if first > last || flags & !6 != 0 {
                return Err(EINVAL);
            }
            let end = last.min(t.fds.len().saturating_sub(1) as u64);
            for fd in first..=end {
                if t.fds.get(fd as usize).is_some_and(|f| f.is_some()) {
                    if flags & 4 != 0 {
                        if let Some(f) = t.fds[fd as usize].as_mut() { f.or_flags(O_CLOEXEC); }
                    } else {
                        let _ = close(t, fd);
                    }
                }
            }
            Ok(0)
        })()),
        SYS_LSEEK => ret(lseek(t, a[0], a[1] as i64, a[2] as u32)),
        SYS_FSTAT => ret(fstat(t, a[0], a[1])),
        SYS_STAT => ret(stat_path(t, AT_FDCWD as u64, a[0], a[1], true)),
        SYS_LSTAT => ret(stat_path(t, AT_FDCWD as u64, a[0], a[1], false)),
        SYS_NEWFSTATAT => ret(fstatat(t, a)),
        SYS_STATX => ret(statx(t, a)),
        SYS_ACCESS => ret(access(t, AT_FDCWD as u64, a[0])),
        SYS_FACCESSAT | SYS_FACCESSAT2 => ret(access(t, a[0], a[1])),
        SYS_READLINK => ret(readlink(t, AT_FDCWD as u64, a[0], a[1], a[2])),
        SYS_READLINKAT => ret(readlink(t, a[0], a[1], a[2], a[3])),
        SYS_GETCWD => ret(getcwd(t, a[0], a[1])),
        SYS_CHDIR => ret(chdir(t, a[0])),
        SYS_FCHDIR => ret(fchdir(t, a[0])),
        SYS_MKDIR => ret(mkdirat(t, AT_FDCWD as u64, a[0], a[1] as u32)),
        SYS_MKDIRAT => ret(mkdirat(t, a[0], a[1], a[2] as u32)),
        SYS_RMDIR => ret(unlinkat(t, AT_FDCWD as u64, a[0], AT_REMOVEDIR)),
        SYS_UNLINK => ret(unlinkat(t, AT_FDCWD as u64, a[0], 0)),
        SYS_UNLINKAT => ret(unlinkat(t, a[0], a[1], a[2] as u32)),
        SYS_LINK => ret(linkat(t, AT_FDCWD as u64, a[0], AT_FDCWD as u64, a[1], 0)),
        SYS_LINKAT => ret(linkat(t, a[0], a[1], a[2], a[3], a[4])),
        SYS_SYMLINK => ret(symlink(t, a[0], AT_FDCWD as u64, a[1])),
        SYS_SYMLINKAT => ret(symlink(t, a[0], a[1], a[2])),
        SYS_RENAME => ret(renameat(t, AT_FDCWD as u64, a[0], AT_FDCWD as u64, a[1])),
        SYS_RENAMEAT => ret(renameat(t, a[0], a[1], a[2], a[3])),
        SYS_CHMOD => ret(chmod(t, a[0], a[1] as u32)),
        SYS_FCHMOD => ret(fchmod(t, a[0], a[1] as u32)),
        SYS_FSYNC | SYS_FDATASYNC => ret(t.fd(a[0]).map(|f| f.kind.clone()).and_then(|kind| match kind {
            // Deferred: answered as `Err(E_DEFER)` like every deferral (an `Ok` here returned
            // 4095 to the program: SQLite's fsync failed with SQLITE_IOERR_FSYNC).
            FdKind::Remote(ino, _) if crate::storeop::may_defer() => crate::storeop::defer_sync(t, a[0], ino).and_then(Err),
            FdKind::Remote(ino, _) if crate::share::is_share_ino(ino) => crate::share::flush(ino).map(|_| 0),
            FdKind::Remote(ino, _) => remote::fsync(ino).map(|_| 0),
            // A store directory: its entries' changes (create, rename, unlink) durable.
            FdKind::RemoteDir(_) => remote::sync_all().map(|_| 0),
            // Pipes, sockets, eventfds and the like have nothing to make durable: EINVAL, as
            // on Linux (it answered 0).
            FdKind::Pipe(..) | FdKind::Socket(_) | FdKind::Unix(_) | FdKind::Local(..) | FdKind::EventFd(_) | FdKind::Epoll(_) | FdKind::TimerFd(_) | FdKind::Netlink(_) | FdKind::Inotify(_) => Err(EINVAL),
            _ => Ok(0),
        })),
        // sync(2) and syncfs(2): everything written to the store durable.
        SYS_SYNC | SYS_SYNCFS => ret(remote::sync_all().map(|_| 0)),
        SYS_SYNC_FILE_RANGE => ret(t.fd(a[0]).map(|f| f.kind.clone()).and_then(|kind| match kind {
            FdKind::Remote(ino, _) => remote::fsync(ino).map(|_| 0),
            _ => Ok(0),
        })),
        // posix_fadvise: advice about how a file will be read. Nothing here reads ahead
        // or keeps pages on such advice, and Linux too may ignore every kind: a known
        // kind for an open file is accepted and changes nothing. A pipe is ESPIPE, an
        // unknown kind or a negative length EINVAL. (redis asks for POSIX_FADV_DONTNEED
        // after a save and logged "Unable to reclaim page cache" at ENOSYS.)
        SYS_FADVISE64 => ret(t.fd(a[0]).map(|f| f.kind.clone()).and_then(|kind| match kind {
            _ if a[3] > 5 || (a[1] as i64) < 0 || (a[2] as i64) < 0 => Err(EINVAL),
            FdKind::Pipe(..) => Err(ESPIPE),
            _ => Ok(0),
        })),
        SYS_CHOWN | SYS_FCHOWN => ret(Ok(0)),
        SYS_FLOCK => flock(t, a[0], a[1]),
        SYS_TRUNCATE | SYS_FTRUNCATE => ret(truncate(t, nr == SYS_FTRUNCATE, a[0], a[1])),
        SYS_GETDENTS64 => ret(getdents64(t, a[0], a[1], a[2])),
        SYS_FCNTL if matches!(a[1], 5..=7) => record_lock(t, a[0], a[1], a[2]),
        SYS_FCNTL => ret(fcntl(t, a[0], a[1] as u32, a[2])),
        SYS_DUP => ret(dup(t, a[0], None, 0)),
        SYS_DUP2 => ret(dup(t, a[0], Some(a[1]), 0)),
        SYS_DUP3 => ret(dup(t, a[0], Some(a[1]), a[2] as u32)),
        SYS_IOCTL => ret(ioctl(t, a[0], a[1], a[2])),
        SYS_STATFS | SYS_FSTATFS => ret(statfs(t, nr == SYS_FSTATFS, a[0], a[1])),
        // A full send buffer blocks a blocking TCP socket's sendfile as it does its write
        // (nothing was sent and no position moved: the call runs again when woken). It
        // answered EAGAIN, which a plain sendfile loop takes for an error: seen once
        // netd stopped kicking the card for every frame and the buffer could fill.
        SYS_SENDFILE => match sendfile(t, a) {
            Err(EAGAIN) if crate::net::is_stream(t, a[0]) && t.fd(a[0]).is_ok_and(|f| f.flags() & O_NONBLOCK == 0) => Action::Park(Wait::Socket { deadline: None }),
            r => ret(r),
        },
        SYS_PIPE => ret(crate::pipe::pipe2(t, a[0], 0)),
        SYS_PIPE2 => ret(crate::pipe::pipe2(t, a[0], a[1] as u32)),

        // --- sockets (stage 4b)
        SYS_SOCKET | SYS_BIND | SYS_LISTEN | SYS_ACCEPT | SYS_ACCEPT4 | SYS_CONNECT | SYS_SENDTO | SYS_RECVFROM | SYS_SENDMSG
        | SYS_RECVMSG | SYS_SHUTDOWN | SYS_GETSOCKNAME | SYS_GETPEERNAME | SYS_SETSOCKOPT | SYS_GETSOCKOPT | SYS_SOCKETPAIR
        | SYS_EPOLL_CREATE | SYS_EPOLL_CREATE1 | SYS_EPOLL_CTL | SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT | SYS_POLL | SYS_PPOLL
        | SYS_SELECT | SYS_PSELECT6 | SYS_SENDMMSG | SYS_RECVMMSG => crate::net::syscall(t, ti, nr, a, regs),
        SYS_INOTIFY_INIT => ret(crate::inotify::init(t, 0)),
        SYS_INOTIFY_INIT1 => ret(crate::inotify::init(t, a[0])),
        SYS_INOTIFY_ADD_WATCH => ret(crate::inotify::add_watch(t, a[0], a[1], a[2] as u32)),
        SYS_INOTIFY_RM_WATCH => ret(crate::inotify::rm_watch(t, a[0], a[1] as i32)),
        SYS_CAPGET => ret(capget(t, ti, a[0], a[1])),
        // Capabilities cannot be changed (there is nothing to drop them from).
        SYS_CAPSET => ret(Err(EPERM)),
        SYS_EVENTFD2 | SYS_EVENTFD => ret(eventfd(t, a[0], if nr == SYS_EVENTFD2 { a[1] as u32 } else { 0 })),

        // --- timers (clone/fork/execve/wait4/kill live in process.rs)
        SYS_SETITIMER => ret(setitimer(t, a[0], a[1], a[2])),
        SYS_GETITIMER => {
            let it = t.itimer;
            ret(if a[0] == 0 { write_itimerval(t, a[1], &it) } else { Ok(0) })
        }
        SYS_ALARM => {
            let left = t.itimer.deadline.map(|d| d.saturating_sub(now_us()).div_ceil(1_000_000)).unwrap_or(0);
            t.itimer = Timer { deadline: if a[0] > 0 { Some(now_us() + a[0] * 1_000_000) } else { None }, interval: 0, expirations: 0, realtime: false };
            if let Some(d) = t.itimer.deadline { crate::wake::note_deadline(t.kpid, d); }
            ret(Ok(left as i64))
        }
        SYS_TIMERFD_CREATE => ret(timerfd_create(t, a[0], a[1] as u32)),
        SYS_TIMERFD_SETTIME => ret(timerfd_settime(t, a)),
        SYS_TIMERFD_GETTIME => ret(timerfd_gettime(t, a[0], a[1])),
        // glibc probes clone3 for each pthread, then falls back to clone on ENOSYS.
        SYS_CLONE3 => ret(Err(ENOSYS)),
        // libnuma/ONNX Runtime probe NUMA policy once; no NUMA here.
        SYS_MBIND => ret(Err(ENOSYS)),
        // Go's os.Process probes pidfd_open and waitid(P_PID, WNOWAIT) and falls back to wait4.
        SYS_PIDFD_OPEN | SYS_WAITID => ret(Err(ENOSYS)),
        // Extended attributes: none anywhere (as a file system without them answers;
        // shutil.copystat lists them and accepts ENODATA/ENOTSUP, not ENOSYS).
        // utimensat: times are not kept (stat reports the store's mtime or now); the file
        // must exist (shutil.copystat sets the copy's times after copying).
        280 => ret(utimensat(t, a[0], a[1], a[2])),
        188..=190 => ret(Err(EOPNOTSUPP)),
        191..=193 => ret(Err(61)),
        194..=196 => ret(Ok(0)),
        _ => {
            prism_rt::dprintln!("linuxd: {}: unsupported syscall {nr} ({})", t.name, name(nr));
            ret(Err(ENOSYS))
        }
    };
    if matches!(nr, SYS_MMAP | SYS_MUNMAP) { crate::filemap::collect(); }
    if t.trace && !matches!(act, Action::Park(_)) || t.trace && t.threads[ti].wait.is_none() {
        let v = match &act {
            Action::Ret(v) => alloc::format!("{v}"),
            Action::Regs => String::from("regs"),
            Action::Kill => String::from("kill"),
            Action::Park(w) => alloc::format!("park {w:?}"),
        };
        prism_rt::dprintln!("linuxd: {} {}[{}] {}({:#x}, {:#x}, {:#x}) = {v}", now_us(), t.name, t.threads[ti].tid, name(nr), a[0], a[1], a[2]);
    }
    act
}

/// capget(2), for the caller itself. A program here is root in a world of its own, as in a
/// container, and holds what that lets it do: change owners and modes of its files, signal
/// its own processes, bind ports below 1024, change its ids. Nothing of a machine's
/// administration (no CAP_SYS_ADMIN, CAP_NET_ADMIN, CAP_NET_RAW, CAP_SYS_PTRACE ...).
fn capget(t: &mut Task, ti: usize, header: u64, data: u64) -> R {
    const V1: u32 = 0x1998_0330;
    const V3: u32 = 0x2008_0522;
    // CAP_CHOWN 0, DAC_OVERRIDE 1, FOWNER 3, KILL 5, SETGID 6, SETUID 7, NET_BIND_SERVICE 10.
    const HELD: u32 = 1 | 1 << 1 | 1 << 3 | 1 << 5 | 1 << 6 | 1 << 7 | 1 << 10;
    let h = t.mm.slice(header, 8)?;
    let (version, pid) = (u32::from_le_bytes([h[0], h[1], h[2], h[3]]), i32::from_le_bytes([h[4], h[5], h[6], h[7]]));
    // _LINUX_CAPABILITY_VERSION_2 (deprecated) has version 3's layout.
    let sets = match version {
        V1 => 1,
        0x2007_1026 | V3 => 2,
        _ => {
            // An unknown version: the one to use is written back (how libcap asks).
            t.mm.write_u32(header, V3)?;
            return if data == 0 { Ok(0) } else { Err(EINVAL) };
        }
    };
    if pid < 0 {
        return Err(EINVAL);
    }
    if pid != 0 && pid as u32 != t.pid && pid as u32 != t.threads[ti].tid {
        return Err(ESRCH);
    }
    if data == 0 {
        return Ok(0);
    }
    // Per set of 32: effective, permitted, inheritable.
    let out = t.mm.output_slice(data, 12 * sets)?;
    out.fill(0);
    out[0..4].copy_from_slice(&HELD.to_le_bytes());
    out[4..8].copy_from_slice(&HELD.to_le_bytes());
    Ok(0)
}

fn eventfd(t: &mut Task, initial: u64, flags: u32) -> R {
    const EFD_SEMAPHORE: u32 = 1;
    let e = crate::eventfd::create(initial, flags & EFD_SEMAPHORE != 0);
    match t.alloc_fd(FdKind::EventFd(e), flags & (O_NONBLOCK | O_CLOEXEC)) {
        Ok(fd) => Ok(fd as i64),
        Err(err) => {
            crate::eventfd::release(e);
            Err(err)
        }
    }
}

// --- memory ---------------------------------------------------------------------------------

fn sched_target(t: &Task, pid: u64) -> bool {
    pid as i32 == 0 || t.threads.iter().any(|th| th.tid as u64 == pid)
}

/// Private mappings of stored files at least this long (the file) are read a chunk at a time as
/// they are touched (`ANON_MEM`); smaller ones are read whole.
const LAZY_FILE_MIN: u64 = crate::bytes::CHUNKED_MIN;

/// The stored file a private mapping of `fd` would read lazily, if it would.
fn lazy_stored(t: &Task, fd: i64, len: u64, flags: u32) -> Option<alloc::sync::Arc<crate::bytes::StoredFile>> {
    if !crate::mm::ANON_MEM || flags & (MAP_ANONYMOUS | MAP_SHARED) != 0 || len == 0 {
        return None;
    }
    let f = t.fd(fd as u64).ok()?;
    let FdKind::Node(n) = f.kind else { return None };
    match &*t.vfs.nodes[n].data {
        // A file read whole already maps its frames (no second copy).
        crate::bytes::Bytes::Stored(s) if matches!(t.vfs.nodes[n].kind, Kind::File) && s.len() as u64 >= LAZY_FILE_MIN && !s.loaded() => Some(s.clone()),
        _ => None,
    }
}

fn mmap(t: &mut Task, a: [u64; 6]) -> R {
    let (addr, len, prot, flags, fd, off) = (a[0], a[1], a[2] as u32, a[3] as u32, a[4] as i64, a[5]);
    let lazy_file = lazy_stored(t, fd, len, flags);
    if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 { return Err(EINVAL); }
    if len == 0 {
        return Err(EINVAL);
    }
    if flags & (MAP_SHARED | MAP_PRIVATE) != MAP_SHARED && flags & (MAP_SHARED | MAP_PRIVATE) != MAP_PRIVATE {
        return Err(EINVAL);
    }
    // A file of the program's file system mapped for the first time (a library ld.so
    // maps): its frames are filled once for every process (vfs::IMAGES), with the task
    // unlocked; the mmap then runs again and finds them.
    if flags & MAP_ANONYMOUS == 0
        && crate::storeop::may_defer()
        && let Ok(f) = t.fd(fd as u64)
        && let FdKind::Node(n) = f.kind
        && matches!(t.vfs.nodes[n].kind, Kind::File)
        && t.vfs.nodes[n].data.size() != 0
        && !crate::vfs::is_cached(&t.vfs.nodes[n].data)
        && lazy_file.is_none()
    {
        let data = t.vfs.nodes[n].data.clone();
        return Err(crate::storeop::defer_unlocked(move || crate::vfs::fill_image(data).map(|_| 0), move |t, r| answer(r.and_then(|_| mmap(t, a)))));
    }
    if flags & MAP_ANONYMOUS == 0 {
        let f = t.fd(fd as u64)?;
        if let FdKind::Shm(object) = &f.kind {
            if f.flags() & O_ACCMODE == O_WRONLY || (flags & MAP_SHARED != 0 && prot & PROT_WRITE != 0 && f.flags() & O_ACCMODE != O_RDWR) { return Err(EACCES); }
            let object = object.clone();
            return object.map(&mut t.mm, if flags & MAP_FIXED != 0 { Some(addr) } else { None }, len, off, prot, flags & MAP_SHARED != 0).map(|v| v as i64);
        }
        if flags & MAP_SHARED != 0 {
            if let FdKind::Remote(ino, _) = f.kind {
                // Shared mappings of share files are not supported (a mapping holds a store
                // handle); Linux answers ENODEV for a file system without mmap.
                if crate::share::is_share_ino(ino) { return Err(ENODEV); }
                if f.flags() & O_ACCMODE == O_WRONLY || prot & PROT_WRITE != 0 && f.flags() & O_ACCMODE != O_RDWR { return Err(EACCES); }
                let writable = f.flags() & O_ACCMODE == O_RDWR;
                return crate::filemap::map(&mut t.mm, ino, writable,
                    if flags & MAP_FIXED != 0 { Some(addr) } else { None }, off, len, prot).map(|v| v as i64);
            }
            if prot & PROT_WRITE != 0 { return Err(ENOSYS); }
            if f.flags() & O_ACCMODE == O_WRONLY { return Err(EACCES); }
            let node = match f.kind { FdKind::Node(n) if matches!(t.vfs.nodes[n].kind, Kind::File) => n, _ => return Err(ENOSYS) };
            if !off.is_multiple_of(4096) { return Err(EINVAL); }
            let rounded = len.checked_add(4095).ok_or(EINVAL)? & !4095;
            let backing = t.vfs.nodes[node].read_mapping()?;
            if off.checked_add(rounded).is_none_or(|end| end > backing.len) { return Err(EINVAL); }
            let start = t.mm.shared_range(if flags & MAP_FIXED != 0 { Some(addr) } else { None }, rounded)?;
            t.mm.map_readonly_file(start, &backing, off, rounded, prot)?;
            return Ok(start as i64);
        }
    }
    let fixed = flags & MAP_FIXED != 0;
    let at = if fixed { Some(addr) } else { None };
    if prot == 0 && flags & MAP_ANONYMOUS != 0 && flags & MAP_PRIVATE != 0 {
        return t.mm.reserve_anon(at, len).map(|v| v as i64);
    }
    // A private mapping of a file held in memory (an executable's libraries, mapped by
    // ld.so): the file's page cache, copy-on-write, instead of a zeroed copy per process.
    if let Some(file) = lazy_file
        && off.is_multiple_of(4096)
        && let Some(rounded) = len.checked_add(4095).map(|l| l & !4095)
        && off.checked_add(rounded).is_some_and(|end| end <= (file.len() as u64).div_ceil(4096) * 4096)
    {
        let start = t.mm.shared_range(at, rounded)?;
        t.mm.map_stored_lazy(start, file, off, rounded, prot)?;
        return Ok(start as i64);
    }
    if flags & MAP_ANONYMOUS == 0 && off.is_multiple_of(4096)
        && let Ok(f) = t.fd(fd as u64)
        && let FdKind::Node(n) = f.kind
        && matches!(t.vfs.nodes[n].kind, Kind::File)
        && let Ok(backing) = t.vfs.nodes[n].read_mapping()
    {
        let rounded = len.checked_add(4095).ok_or(EINVAL)? & !4095;
        if off.checked_add(rounded).is_some_and(|end| end <= backing.len) {
            let start = t.mm.shared_range(at, rounded)?;
            t.mm.map_private_file(start, &backing, off, rounded, prot)?;
            return Ok(start as i64);
        }
    }
    // Private anonymous memory is populated on first touch; shared memory, a populated
    // mapping and a file's private copy get their frames now.
    const MAP_POPULATE: u32 = 0x8000;
    let lazy = flags & MAP_ANONYMOUS != 0 && flags & MAP_SHARED == 0 && flags & MAP_POPULATE == 0;
    // MAP_SHARED anonymous memory keeps frames (a fork shares them, `mark_shared`).
    let shared_anon = flags & MAP_ANONYMOUS != 0 && flags & MAP_SHARED != 0;
    // With ANON_MEM, shared anonymous memory is a kernel object filled on first touch too.
    let shared_lazy = shared_anon && crate::mm::ANON_MEM && flags & MAP_POPULATE == 0;
    let map = |m: &mut crate::mm::Mm, at: Option<u64>| if lazy { m.map_lazy(at, len, prot) } else if shared_lazy { m.map_shared_anon(at, len, prot) } else if shared_anon { m.map_frames(at, len, prot) } else { m.map_anon(at, len, prot) };
    let start = if !fixed && addr != 0 && addr.is_multiple_of(4096) && t.mm.range_free(addr, len) {
        // Honour the hint when free (only then: a map at an address replaces what is
        // there, as for MAP_FIXED, and a hint over live memory zeroed it).
        match map(&mut t.mm, Some(addr)) {
            Ok(s) => s,
            Err(_) => map(&mut t.mm, None)?,
        }
    } else {
        map(&mut t.mm, at)?
    };
    if flags & MAP_ANONYMOUS == 0 {
        // File mapping: copy the file contents in (private copy semantics).
        let node = match t.fd(fd as u64)?.kind {
            FdKind::Node(n) => n,
            _ => {
                t.mm.unmap(start, len);
                return Err(EACCES);
            }
        };
        let data = &t.vfs.nodes[node].data;
        let from = (off as usize).min(data.len());
        let n = (data.len() - from).min(len as usize);
        let dst = t.mm.mapping_slice(start, n as u64)?;
        dst.copy_from_slice(&data[from..from + n]);
    }
    if flags & MAP_ANONYMOUS != 0 && flags & MAP_SHARED != 0 {
        t.mm.mark_shared(start, len);
        // Mapped so far (not less what was unmapped since): a diagnostic of what
        // programs ask for as shared anonymous memory, which has its frames up front.
        let total = SHARED_ANON_BYTES.fetch_add(len, core::sync::atomic::Ordering::Relaxed) + len;
        if len >= 4 << 20 {
            prism_rt::dprintln!("linuxd: {} maps {} MiB of shared anonymous memory ({} MiB so far)", t.name, len >> 20, total >> 20);
        }
    }
    Ok(start as i64)
}


/// MAP_SHARED anonymous bytes mapped since start (`mmap`).
pub static SHARED_ANON_BYTES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
// --- process info -------------------------------------------------------------------------

fn put_str(dst: &mut [u8], s: &str) {
    dst.fill(0);
    let n = s.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&s.as_bytes()[..n]);
}

fn uname(t: &mut Task, addr: u64) -> R {
    let s = t.mm.output_slice(addr, 65 * 6)?;
    put_str(&mut s[0..65], "Linux");
    put_str(&mut s[65..130], "prism");
    put_str(&mut s[130..195], "6.1.0-prism");
    put_str(&mut s[195..260], "PrismOS linuxd");
    put_str(&mut s[260..325], "x86_64");
    put_str(&mut s[325..390], "(none)");
    Ok(0)
}

fn sigaction(t: &mut Task, a: [u64; 6]) -> R {
    let sig = a[0] as usize;
    if sig == 0 || sig >= NSIG {
        return Err(EINVAL);
    }
    if a[2] != 0 {
        let old = t.sigactions[sig];
        let s = t.mm.output_slice(a[2], 32)?;
        for (i, w) in old.iter().enumerate() {
            s[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
    }
    if a[1] != 0 {
        let s = t.mm.slice(a[1], 32)?;
        let mut v = [0u64; 4];
        for (i, w) in v.iter_mut().enumerate() {
            *w = u64::from_le_bytes(s[i * 8..i * 8 + 8].try_into().unwrap());
        }
        t.sigactions[sig] = v;
    }
    Ok(0)
}

/// rt_sigtimedwait(set, info, timeout, sigsetsize): a pending signal from `set` is taken
/// as the result (it never runs a handler).
fn sigtimedwait(t: &mut Task, ti: usize, a: [u64; 6]) -> Action {
    let set = match t.mm.read_u64(a[0]) {
        Ok(s) => s,
        Err(e) => return Action::Ret(-e),
    };
    if let Some((sig, si)) = signal::dequeue_from_set(t, ti, set) {
        if a[1] != 0
            && let Err(e) = signal::write_siginfo(t, a[1], sig, &si)
        {
            return Action::Ret(-e);
        }
        return Action::Ret(sig as i64);
    }
    let deadline = match read_timespec(t, a[2]) {
        Ok(0) if a[2] == 0 => None,
        Ok(0) => return Action::Ret(-EAGAIN),
        Ok(us) => Some(now_us() + us),
        Err(e) => return Action::Ret(-e),
    };
    Action::Park(Wait::Sigset { set, info: a[1], deadline })
}

// --- interval timers ------------------------------------------------------------------------

/// A `struct timeval *` that may be NULL (select's "wait forever").
pub fn read_timeval_opt(t: &mut Task, addr: u64) -> Result<Option<u64>, i64> {
    if addr == 0 { Ok(None) } else { read_timeval(t, addr).map(Some) }
}

fn read_timeval(t: &mut Task, addr: u64) -> Result<u64, i64> {
    let sec = t.mm.read_u64(addr)?;
    let usec = t.mm.read_u64(addr + 8)?;
    if (sec as i64) < 0 || usec >= 1_000_000 {
        return Err(EINVAL);
    }
    Ok(sec.saturating_mul(1_000_000).saturating_add(usec))
}

fn write_itimerval(t: &mut Task, addr: u64, timer: &Timer) -> R {
    if addr == 0 {
        return Ok(0);
    }
    let left = timer.deadline.map(|d| d.saturating_sub(now_us())).unwrap_or(0);
    for (i, v) in [timer.interval, left].iter().enumerate() {
        t.mm.write_u64(addr + i as u64 * 16, v / 1_000_000)?;
        t.mm.write_u64(addr + i as u64 * 16 + 8, v % 1_000_000)?;
    }
    Ok(0)
}

/// setitimer(ITIMER_REAL): SIGALRM when it expires. Virtual and profiling timers are accepted
/// and never fire.
fn setitimer(t: &mut Task, which: u64, new: u64, old: u64) -> R {
    if which != 0 {
        return Ok(0);
    }
    let prev = t.itimer;
    if new != 0 {
        let interval = read_timeval(t, new)?;
        let value = read_timeval(t, new + 16)?;
        t.itimer = Timer { deadline: if value > 0 { Some(now_us() + value) } else { None }, interval, expirations: 0, realtime: false };
        if let Some(d) = t.itimer.deadline { crate::wake::note_deadline(t.kpid, d); }
    }
    write_itimerval(t, old, &prev)
}

fn timerfd_create(t: &mut Task, clock: u64, flags: u32) -> R {
    if !matches!(clock, CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME) {
        return Err(EINVAL);
    }
    let i = t.timerfds.len();
    t.timerfds.push(Timer { realtime: clock == CLOCK_REALTIME, ..Timer::default() });
    Ok(t.alloc_fd(FdKind::TimerFd(i), flags & (O_NONBLOCK | O_CLOEXEC))? as i64)
}

fn timerfd_of(t: &Task, fd: u64) -> Result<usize, i64> {
    match t.fd(fd)?.kind {
        FdKind::TimerFd(i) => Ok(i),
        _ => Err(EINVAL),
    }
}

fn write_itimerspec(t: &mut Task, addr: u64, timer: &Timer) -> R {
    if addr == 0 {
        return Ok(0);
    }
    let left = timer.deadline.map(|d| d.saturating_sub(now_us())).unwrap_or(0);
    for (i, v) in [timer.interval, left].iter().enumerate() {
        t.mm.write_u64(addr + i as u64 * 16, v / 1_000_000)?;
        t.mm.write_u64(addr + i as u64 * 16 + 8, (v % 1_000_000) * 1000)?;
    }
    Ok(0)
}

/// timerfd_settime(fd, flags, new, old): `new` is an itimerspec (interval, then value);
/// TFD_TIMER_ABSTIME (1) makes the value a CLOCK_REALTIME/MONOTONIC instant.
fn timerfd_settime(t: &mut Task, a: [u64; 6]) -> R {
    let i = timerfd_of(t, a[0])?;
    let prev = t.timerfds[i];
    let interval = read_timespec(t, a[2])?;
    let value = read_timespec(t, a[2] + 16)?;
    let deadline = if value == 0 {
        None
    } else if a[1] & 1 != 0 {
        Some(if prev.realtime { value.saturating_sub(realtime_epoch_us()) } else { value })
    } else {
        Some(now_us() + value)
    };
    t.timerfds[i] = Timer { deadline, interval, expirations: 0, realtime: prev.realtime };
    if let Some(d) = deadline { crate::wake::note_deadline(t.kpid, d); }
    write_itimerspec(t, a[3], &prev)
}

fn timerfd_gettime(t: &mut Task, fd: u64, cur: u64) -> R {
    let i = timerfd_of(t, fd)?;
    let timer = t.timerfds[i];
    write_itimerspec(t, cur, &timer)
}

/// setrlimit: RLIMIT_DATA is kept (and limits the anonymous memory of the program the
/// process execs next, `Mm::data_limit`); other limits are accepted and not enforced, as
/// before.
fn set_rlimit(t: &mut Task, res: u64, addr: u64) -> R {
    if res == 2 {
        let cur = t.mm.read_u64(addr)?;
        t.mm.data_limit = (cur != u64::MAX).then_some(cur);
    }
    Ok(0)
}

fn write_rlimit(t: &mut Task, res: u64, addr: u64) -> R {
    let data = t.mm.data_limit.unwrap_or(u64::MAX);
    let (cur, max): (u64, u64) = match res {
        2 => (data, data),                                  // RLIMIT_DATA
        3 => (crate::mm::STACK_LIMIT, crate::mm::STACK_SIZE), // RLIMIT_STACK (soft, hard)
        7 => (1024, 1024),                                  // RLIMIT_NOFILE
        _ => (u64::MAX, u64::MAX),
    };
    t.mm.write_u64(addr, cur)?;
    t.mm.write_u64(addr + 8, max)?;
    Ok(0)
}

fn sysinfo(t: &mut Task, addr: u64) -> R {
    let s = t.mm.output_slice(addr, 112)?;
    s.fill(0);
    // The program's memory is its budget (its owner's: an instance's own, or the one procd
    // gave the node-wide linuxd), as a container sees its cgroup's.
    let (free, total) = prism_rt::mem::pool_info_in(t.mm.pool).map_err(|_| EIO)?;
    let (total, free) = (total * 4096, free * 4096);
    s[0..8].copy_from_slice(&((now_us() / 1_000_000) as i64).to_le_bytes());
    s[32..40].copy_from_slice(&total.to_le_bytes());
    s[40..48].copy_from_slice(&free.to_le_bytes());
    // struct sysinfo on x86_64: uptime, loads[3], totalram, freeram, sharedram, bufferram,
    // totalswap, freeswap (8 bytes each, 0..80), procs (u16 at 80), totalhigh, freehigh
    // (88, 96), mem_unit (u32 at 104). (procs and mem_unit were at 72 and 96: freeswap and
    // freehigh; a mem_unit of 0 made glibc's free page count 0.)
    s[80..82].copy_from_slice(&1u16.to_le_bytes()); // procs
    s[104..108].copy_from_slice(&1u32.to_le_bytes()); // mem_unit
    Ok(0)
}

fn statfs(t: &mut Task, by_fd: bool, what: u64, output: u64) -> R {
    // A share mount: the server's volume (Frigate deletes recordings by this free space).
    let share = if by_fd {
        match &t.fd(what)?.kind {
            FdKind::Remote(ino, _) if crate::share::is_share_ino(*ino) => Some(Err(*ino)),
            FdKind::RemoteDir(p) if crate::share::is_share(p) => Some(Ok(p.clone())),
            _ => None,
        }
    } else {
        let path = t.mm.cstr(what)?;
        remote_path(t, AT_FDCWD as u64, &path)?.filter(|rel| crate::share::is_share(rel)).map(Ok)
    };
    if let Some(on) = share {
        let run = move || match &on {
            Ok(path) => crate::share::statfs(path),
            Err(ino) => crate::share::fstatfs(*ino),
        };
        if crate::storeop::may_defer() {
            return Err(crate::storeop::defer_unlocked(run, move |t, r| answer(r.and_then(|(total, free)| write_statfs_as(t, output, CIFS_MAGIC, total, free)))));
        }
        let (total, free) = run()?;
        return write_statfs_as(t, output, CIFS_MAGIC, total, free);
    }
    let mounted = if by_fd {
        matches!(t.fd(what)?.kind, FdKind::Remote(..) | FdKind::RemoteDir(_))
    } else {
        let path = t.mm.cstr(what)?;
        if let Some(rel) = remote_path(t, AT_FDCWD as u64, &path)? {
            remote::stat(&rel)?;
            true
        } else {
            t.vfs.resolve(t.cwd, &path, true)?.2.ok_or(ENOENT)?;
            false
        }
    };
    if mounted && crate::storeop::may_defer() {
        return Err(crate::storeop::defer_unlocked(remote::filesystem_bytes, move |t, r| answer(r.and_then(|(total, free)| write_statfs(t, output, true, total, free)))));
    }
    // A memory mount: its size limit and what it holds (tmpfs's statfs).
    if !mounted && !by_fd {
        let path = t.mm.cstr(what)?;
        if let Some(abs) = local_path(t, AT_FDCWD as u64, &path)? {
            let name = match t.vfs.memory_name(&abs) {
                Some(n) => n.ok(),
                None => t.vfs.memory_mount_at(&abs).map(|ns| alloc::format!("\u{1}{ns}:")),
            };
            if let Some(name) = name {
                let owner = prism_abi::auth::principal_of(t.owner);
                let limit = t.vfs.memory_limit(&name);
                crate::shm::set_limit(owner, &name, limit);
                let (used, limit) = crate::shm::usage(owner, &name).unwrap_or((0, limit));
                return write_statfs(t, output, false, limit, limit.saturating_sub(used));
            }
        }
    }
    let (total, free) = if mounted { remote::filesystem_bytes()? } else {
        let (free, total) = prism_rt::mem::pool_info().map_err(|_| EIO)?;
        (total * 4096, free * 4096)
    };
    write_statfs(t, output, mounted, total, free)
}

/// f_type of a share mount (Linux's CIFS_SUPER_MAGIC, as `stat -f` names an SMB mount).
const CIFS_MAGIC: u64 = 0xFF53_4D42;

fn write_statfs(t: &mut Task, output: u64, mounted: bool, total: u64, free: u64) -> R {
    write_statfs_as(t, output, if mounted { 0x7072_6973u64 } else { 0x0102_1994 }, total, free)
}

fn write_statfs_as(t: &mut Task, output: u64, magic: u64, total: u64, free: u64) -> R {
    let out = t.mm.output_slice(output, 120)?;
    out.fill(0);
    for (offset, value) in [(0, magic),
        (8, 4096), (16, total / 4096), (24, free / 4096), (32, free / 4096), (64, 255), (72, 4096)] {
        out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    Ok(0)
}

/// A deferred store call's result as the syscall's answer.
fn answer(r: R) -> i64 {
    match r {
        Ok(v) => v,
        Err(e) => -e,
    }
}

fn write_timespec(t: &mut Task, addr: u64, sec: u64, nsec: u64) -> R {
    if addr == 0 {
        return Ok(0);
    }
    t.mm.write_u64(addr, sec)?;
    t.mm.write_u64(addr + 8, nsec)?;
    Ok(0)
}

pub fn read_timespec(t: &mut Task, addr: u64) -> Result<u64, i64> {
    if addr == 0 {
        return Ok(0);
    }
    let sec = t.mm.read_u64(addr)?;
    let nsec = t.mm.read_u64(addr + 8)?;
    if (sec as i64) < 0 || nsec >= 1_000_000_000 {
        return Err(EINVAL);
    }
    Ok(sec.saturating_mul(1_000_000).saturating_add(nsec / 1000))
}

fn clock_gettime(t: &mut Task, clock: u64, addr: u64) -> R {
    let us = now_us() + if matches!(clock, CLOCK_REALTIME | CLOCK_REALTIME_COARSE) { realtime_epoch_us() } else { 0 };
    write_timespec(t, addr, us / 1_000_000, (us % 1_000_000) * 1000)
}

fn gettimeofday(t: &mut Task, addr: u64) -> R {
    let us = realtime_epoch_us() + now_us();
    write_timespec(t, addr, us / 1_000_000, us % 1_000_000)
}

fn getrandom(t: &mut Task, addr: u64, len: u64) -> R {
    let s = t.mm.output_slice(addr, len)?;
    fill_random(s);
    Ok(len as i64)
}

pub fn fill_random(s: &mut [u8]) {
    // xorshift seeded from the clock: not cryptographic, fine for hash seeds.
    static SEED: spin::Mutex<u64> = spin::Mutex::new(0x9E37_79B9_7F4A_7C15);
    let mut x = {
        let mut g = SEED.lock();
        *g ^= now_us();
        *g
    };
    for b in s.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
    *SEED.lock() = x;
}

/// futex calls the kernel passed on, by operation (0-15) and, for waits, why: [16] a
/// signal was pending, [17] the word or the timeout was not mapped yet (diagnostics; the
/// 30 s summary).
pub static FUTEX_BOUNCED: [core::sync::atomic::AtomicU64; 18] = [const { core::sync::atomic::AtomicU64::new(0) }; 18];

fn futex(t: &mut Task, ti: usize, a: [u64; 6]) -> Action {
    let (addr, op, val) = (a[0], a[1] as u32 & FUTEX_CMD_MASK, a[2] as u32);
    FUTEX_BOUNCED[(op & 15) as usize].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    if op == FUTEX_WAIT || op == 9 {
        let unmapped = !t.mm.is_populated(addr & !3, 4) || (a[3] != 0 && !t.mm.is_populated(a[3], 16));
        FUTEX_BOUNCED[if unmapped { 17 } else { 16 }].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    if !addr.is_multiple_of(4) { return Action::Ret(-EINVAL); }
    if !t.mm.check(addr, 4) { return Action::Ret(-EFAULT); }
    // A wait's timeout the kernel could not read: populated here when it is mapped (the
    // program's next wait finds it), else EFAULT as on Linux (the kernel passes such a wait
    // on without reading past the page it found missing).
    if (op == FUTEX_WAIT || op == 9) && a[3] != 0 && !t.mm.check(a[3], 16) { return Action::Ret(-EFAULT); }
    let bitset = if op == 9 || op == 10 { a[5] as u32 } else { u32::MAX };
    if bitset == 0 { return Action::Ret(-EINVAL); }
    let _ = ti;
    match op {
        // The kernel holds futex waits (kernel futex.rs). A wait reaches us only when a
        // signal is pending for the thread: `with_signals` delivers it around this
        // answer, and the program checks the word and waits again.
        FUTEX_WAIT | 9 => Action::Ret(-EAGAIN),
        // Wakes are the kernel's too; one that arrives here goes on to it.
        FUTEX_WAKE | 10 => {
            if bitset != u32::MAX {
                return Action::Ret(-ENOSYS);
            }
            Action::Ret(prism_rt::thread::futex_wake(t.process, addr, val).map(|n| n as i64).unwrap_or(-EINVAL))
        }
        _ => Action::Ret(-ENOSYS),
    }
}

/// Wake up to `max` threads parked in FUTEX_WAIT on `addr` (the kernel's list).
pub fn futex_wake(t: &mut Task, addr: u64, max: u32) -> u32 {
    prism_rt::thread::futex_wake(t.process, addr, max).unwrap_or(0) as u32
}

/// Readiness helpers kept for `Wait::Futex` entries still in flight (none are made
/// any more: the kernel holds futex waits).
pub fn futex_cancel(_tid: u32) {}
pub fn futex_ready(_tid: u32) -> bool { false }

// --- file descriptors ---------------------------------------------------------------------

fn fd_node_read(t: &Task, kind: &FdKind, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
    match kind {
        FdKind::Shm(object) => Ok(object.read(pos, out)),
        FdKind::Node(n) => match &t.vfs.nodes[*n].kind {
            Kind::File => {
                let data = &t.vfs.nodes[*n].data;
                if let crate::bytes::Bytes::Stored(s) = &**data
                    && let Some(k) = s.read_at(pos as usize, out)
                {
                    return Ok(k);
                }
                let from = (pos as usize).min(data.len());
                let k = (data.len() - from).min(out.len());
                out[..k].copy_from_slice(&data[from..from + k]);
                Ok(k)
            }
            Kind::Char(Dev::Null) => Ok(0),
            Kind::Char(Dev::Zero) => {
                out.fill(0);
                Ok(out.len())
            }
            Kind::Char(Dev::Urandom) => {
                fill_random(out);
                Ok(out.len())
            }
            Kind::Char(Dev::Tty) => Err(EAGAIN),
            Kind::Dir => Err(EISDIR),
            Kind::Symlink(_) => Err(EINVAL),
        },
        FdKind::Dir(_) => Err(EISDIR),
        _ => Err(EINVAL),
    }
}

fn read(t: &mut Task, _ti: usize, fd: u64, buf: u64, len: u64) -> Action {
    let f = match t.fd(fd) {
        Ok(f) => f,
        Err(e) => return Action::Ret(-e),
    };
    let kind = f.kind.clone();
    let pos = f.pos();
    let flags = f.flags();
    if matches!(kind, FdKind::Shm(_)) && flags & O_ACCMODE == O_WRONLY { return Action::Ret(-EBADF); }
    match kind {
        FdKind::Console => {
            if len == 0 {
                return Action::Ret(0);
            }
            if t.mm.check(buf, len) {
                // Try once without blocking.
                match console_read(t.console, len as usize) {
                    Some(data) if !data.is_empty() => {
                        let _ = t.mm.write_bytes(buf, &data);
                        Action::Ret(data.len() as i64)
                    }
                    _ => {
                        if flags & O_NONBLOCK != 0 {
                            return Action::Ret(-EAGAIN);
                        }
                        Action::Park(Wait::Stdin { buf, len })
                    }
                }
            } else {
                Action::Ret(-EFAULT)
            }
        }
        FdKind::Socket(_) | FdKind::Unix(_) => crate::net::read(t, _ti, fd, buf, len),
        FdKind::Netlink(s) => crate::netlink::read(t, &s, fd, buf, len),
        FdKind::Inotify(i) => crate::inotify::read(t, &i, fd, buf, len),
        FdKind::Local(p, e) => {
            let out = match t.mm.output_slice(buf, len) {
                Ok(s) => s,
                Err(e) => return Action::Ret(-e),
            };
            match crate::local::read(p, e, out) {
                Ok(Some((n, fds))) => {
                    for (fp, fe) in fds {
                        crate::local::release(fp, fe); // read(2) drops passed descriptors
                    }
                    Action::Ret(n as i64)
                }
                Ok(None) => {
                    if flags & O_NONBLOCK != 0 {
                        Action::Ret(-EAGAIN)
                    } else {
                        Action::Park(Wait::Socket { deadline: None })
                    }
                }
                Err(e) => Action::Ret(-e),
            }
        }
        FdKind::Pipe(p, end) => {
            if end != 0 {
                return Action::Ret(-EBADF);
            }
            let out = match t.mm.output_slice(buf, len) {
                Ok(s) => s,
                Err(e) => return Action::Ret(-e),
            };
            match crate::pipe::read(p, out) {
                Ok(Some(n)) => Action::Ret(n as i64),
                Ok(None) => {
                    if flags & O_NONBLOCK != 0 {
                        Action::Ret(-EAGAIN)
                    } else {
                        Action::Park(Wait::Socket { deadline: None })
                    }
                }
                Err(e) => Action::Ret(-e),
            }
        }
        FdKind::TimerFd(i) => {
            if len < 8 || !t.mm.check(buf, 8) {
                return Action::Ret(-EINVAL);
            }
            let n = t.timerfds[i].expirations;
            if n == 0 {
                return if flags & O_NONBLOCK != 0 { Action::Ret(-EAGAIN) } else { Action::Park(Wait::Socket { deadline: None }) };
            }
            t.timerfds[i].expirations = 0;
            let _ = t.mm.write_u64(buf, n);
            Action::Ret(8)
        }
        FdKind::Epoll(_) => Action::Ret(-EINVAL),
        FdKind::Remote(ino, _) => {
            // A write-only descriptor reads nothing (as on Linux; it returned the file's bytes).
            if flags & O_ACCMODE == O_WRONLY {
                return Action::Ret(-EBADF);
            }
            if crate::storeop::may_defer() && t.mm.check(buf, len) {
                return Action::Ret(-crate::storeop::defer_read(t, fd, ino, pos, buf, len as usize, true).unwrap_or(-EBADF).abs());
            }
            let out = match t.mm.output_slice(buf, len) {
                Ok(s) => s,
                Err(e) => return Action::Ret(-e),
            };
            match remote::read(ino, pos, out) {
                Ok(k) => {
                    if let Ok(f) = t.fd_mut(fd) {
                        f.add_pos(k as u64);
                    }
                    Action::Ret(k as i64)
                }
                Err(e) => Action::Ret(-e),
            }
        }
        FdKind::RemoteDir(_) => Action::Ret(-EISDIR),
        FdKind::EventFd(e) => {
            if len < 8 || !t.mm.check(buf, 8) {
                return Action::Ret(-EINVAL);
            }
            match crate::eventfd::read(e) {
                Ok(Some(v)) => {
                    let _ = t.mm.write_u64(buf, v);
                    Action::Ret(8)
                }
                Ok(None) if flags & O_NONBLOCK != 0 => Action::Ret(-EAGAIN),
                Ok(None) => Action::Park(Wait::Socket { deadline: None }),
                Err(err) => Action::Ret(-err),
            }
        }
        _ => {
            let out = match t.mm.output_slice(buf, len) {
                Ok(s) => s,
                Err(e) => return Action::Ret(-e),
            };
            match fd_node_read(t, &kind, pos, out) {
                Ok(k) => {
                    if let Ok(f) = t.fd_mut(fd) {
                        f.add_pos(k as u64);
                    }
                    Action::Ret(k as i64)
                }
                Err(e) => Action::Ret(-e),
            }
        }
    }
}

/// One non-blocking read from the console.
pub fn console_read(con: prism_abi::CapSlot, max: usize) -> Option<Vec<u8>> {
    let r = ipc::Message::new(console::READ).word(max.min(console::MAX_BYTES) as u64).call(con).ok()?;
    let mut buf = [0u8; console::MAX_BYTES];
    let n = r.bytes_at(0, &mut buf);
    Some(buf[..n.min(max)].to_vec())
}

fn pread(t: &mut Task, fd: u64, buf: u64, len: u64, at: Option<u64>) -> R {
    let f = t.fd(fd)?;
    if matches!(f.kind, FdKind::Shm(_) | FdKind::Remote(..)) && f.flags() & O_ACCMODE == O_WRONLY { return Err(EBADF); }
    let kind = f.kind.clone();
    let pos = at.unwrap_or(f.pos());
    if let FdKind::Remote(ino, _) = kind
        && crate::storeop::may_defer()
        && t.mm.check(buf, len)
    {
        return Err(crate::storeop::defer_read(t, fd, ino, pos, buf, len as usize, at.is_none())?);
    }
    let out = t.mm.output_slice(buf, len)?;
    let k = match kind {
        FdKind::Remote(ino, _) => remote::read(ino, pos, out)?,
        _ => fd_node_read(t, &kind, pos, out)?,
    };
    if at.is_none() {
        t.fd_mut(fd)?.add_pos(k as u64);
    }
    Ok(k as i64)
}

fn node_write(t: &mut Task, fd: u64, data: &[u8], at: Option<u64>) -> R {
    let f = t.fd(fd)?;
    let (kind, flags, pos) = (f.kind.clone(), f.flags(), f.pos());
    match kind {
        FdKind::Console => {
            console_write(t.console, data);
            Ok(data.len() as i64)
        }
        FdKind::Shm(object) => {
            if flags & O_ACCMODE == O_RDONLY { return Err(EBADF); }
            let (n, end) = object.write(at.unwrap_or(pos), data, flags & O_APPEND != 0)?;
            if at.is_none() { t.fd_mut(fd)?.set_pos(end); }
            Ok(n as i64)
        }
        FdKind::Node(n) => match &t.vfs.nodes[n].kind {
            Kind::File => {
                if flags & O_ACCMODE == O_RDONLY {
                    return Err(EBADF);
                }
                let node = &mut t.vfs.nodes[n];
                if data.is_empty() { return Ok(0); }
                node.writable()?;
                let p = if flags & O_APPEND != 0 { node.data.len() } else { at.unwrap_or(pos) as usize };
                let bytes = alloc::sync::Arc::make_mut(&mut node.data);
                if bytes.len() < p + data.len() {
                    bytes.resize(p + data.len(), 0);
                }
                bytes[p..p + data.len()].copy_from_slice(data);
                if at.is_none() {
                    t.fd_mut(fd)?.set_pos((p + data.len()) as u64);
                }
                Ok(data.len() as i64)
            }
            Kind::Char(Dev::Tty) => {
                console_write(t.console, data);
                Ok(data.len() as i64)
            }
            Kind::Char(_) => Ok(data.len() as i64),
            Kind::Dir => Err(EISDIR),
            Kind::Symlink(_) => Err(EINVAL),
        },
        FdKind::Socket(_) | FdKind::Unix(_) => crate::net::write(t, fd, data),
        FdKind::Local(p, e) => crate::local::write(p, e, data, Vec::new()),
        FdKind::Remote(ino, _) => {
            if flags & O_ACCMODE == O_RDONLY {
                return Err(EBADF);
            }
            let off = if flags & O_APPEND != 0 { u64::MAX } else { at.unwrap_or(pos) };
            if crate::storeop::may_defer() {
                return Err(crate::storeop::defer_write(t, fd, ino, off, data, at.is_none())?);
            }
            let k = remote::write(ino, off, data)?;
            if t.fd(fd)?.flags() & O_DSYNC != 0 {
                remote::fsync(ino)?;
            }
            if at.is_none() {
                let new_pos = if off == u64::MAX { remote::fstat(ino).map(|s| s.size).unwrap_or(0) } else { off + k as u64 };
                t.fd_mut(fd)?.set_pos(new_pos);
            }
            Ok(k as i64)
        }
        FdKind::RemoteDir(_) => Err(EISDIR),
        FdKind::EventFd(e) => {
            if data.len() < 8 {
                return Err(EINVAL);
            }
            match crate::eventfd::write(e, u64::from_le_bytes(data[..8].try_into().unwrap()))? {
                true => Ok(8),
                false => Err(EAGAIN),
            }
        }
        _ => Err(EBADF),
    }
}

/// write/writev: a pipe may block (the event thread re-runs the call) and a write with no
/// reader raises SIGPIPE in the writer, as does a closed socket pair.
fn write_action(t: &mut Task, ti: usize, fd: u64, data: &[u8]) -> Action {
    let f = match t.fd(fd) {
        Ok(f) => f,
        Err(e) => return Action::Ret(-e),
    };
    let (kind, nonblock) = (f.kind.clone(), f.flags() & O_NONBLOCK != 0);
    let r = match kind {
        FdKind::Unix(_) => match crate::net::write(t, fd, data) {
            Err(EAGAIN) if !crate::unix::nonblocking(t, fd) => return Action::Park(Wait::Socket { deadline: None }),
            r => r,
        },
        // A socketpair end blocks like a named Unix socket: multiprocessing's Connection
        // loops on short writes but treats EAGAIN as an error.
        FdKind::Local(..) => match crate::net::write(t, fd, data) {
            Err(EAGAIN) if !nonblock => return Action::Park(Wait::Socket { deadline: None }),
            r => r,
        },
        FdKind::Socket(_) if crate::net::is_stream(t, fd) => match crate::net::write(t, fd, data) {
            Err(EAGAIN) if !nonblock => return Action::Park(Wait::Socket { deadline: None }),
            r => r,
        },
        FdKind::Pipe(p, end) => {
            if end != 1 {
                return Action::Ret(-EBADF);
            }
            match crate::pipe::write(p, data) {
                Ok(Some(n)) => Ok(n as i64),
                Ok(None) => return if nonblock { Action::Ret(-EAGAIN) } else { Action::Park(Wait::Socket { deadline: None }) },
                Err(e) => Err(e),
            }
        }
        FdKind::Netlink(s) => crate::netlink::write(t, &s, data),
        FdKind::Inotify(_) => Err(EBADF),
        _ => node_write(t, fd, data, None),
    };
    socket_result(t, ti, r, 0)
}

pub fn socket_result(t: &mut Task, ti: usize, r: R, flags: u64) -> Action {
    if r == Err(EPIPE) && flags & 0x4000 == 0 { // MSG_NOSIGNAL
        let info = signal::SigInfo { code: signal::SI_KERNEL, ..Default::default() };
        if let signal::Outcome::Terminate(sig) = signal::send(t, Some(ti), signal::SIGPIPE, info) {
            t.exited = true;
            t.exit_signal = sig as i32;
            return Action::Kill;
        }
    }
    ret(r)
}

/// The bytes of an iovec array.
fn gather(t: &mut Task, iov: u64, n: u64) -> Result<Vec<u8>, i64> {
    let mut data = Vec::new();
    for i in 0..n.min(1024) {
        let base = t.mm.read_u64(iov + i * 16)?;
        let len = t.mm.read_u64(iov + i * 16 + 8)?;
        data.extend_from_slice(t.mm.slice(base, len)?);
    }
    Ok(data)
}

/// preadv(2): the vectors filled in turn from `at`, as preads; a short one ends it.
fn preadv(t: &mut Task, fd: u64, iov: u64, n: u64, at: u64) -> R {
    let mut done = 0u64;
    for (base, len) in iovecs(t, iov, n)? {
        if len == 0 {
            continue;
        }
        let k = pread(t, fd, base, len, Some(at + done))? as u64;
        done += k;
        if k < len {
            break;
        }
    }
    Ok(done as i64)
}

fn pwrite(t: &mut Task, fd: u64, buf: u64, len: u64, at: Option<u64>) -> R {
    let data = t.mm.slice(buf, len)?.to_vec();
    node_write(t, fd, &data, at)
}

fn iovecs(t: &mut Task, iov: u64, n: u64) -> Result<Vec<(u64, u64)>, i64> {
    let n = n.min(1024);
    let s = t.mm.slice(iov, n * 16)?;
    Ok((0..n as usize)
        .map(|i| (u64::from_le_bytes(s[i * 16..i * 16 + 8].try_into().unwrap()), u64::from_le_bytes(s[i * 16 + 8..i * 16 + 16].try_into().unwrap())))
        .collect())
}

#[allow(dead_code)]
fn writev(t: &mut Task, fd: u64, iov: u64, n: u64) -> R {
    let mut data = Vec::new();
    for (base, len) in iovecs(t, iov, n)? {
        data.extend_from_slice(t.mm.slice(base, len)?);
    }
    node_write(t, fd, &data, None)
}

fn readv(t: &mut Task, ti: usize, a: [u64; 6]) -> Action {
    let vecs = match iovecs(t, a[1], a[2]) {
        Ok(v) => v,
        Err(e) => return Action::Ret(-e),
    };
    // Only the first non-empty vector is filled per call; readers loop. A reader that took
    // the shorter count for a drained socket (nginx's readv chain) is told again
    // (`net::short_read`).
    let total: u64 = vecs.iter().map(|(_, l)| *l).sum();
    match vecs.into_iter().find(|(_, l)| *l > 0) {
        Some((base, len)) => {
            let r = read(t, ti, a[0], base, len);
            if let Action::Ret(n) = r
                && n >= 0
                && (n as u64) < total
            {
                crate::net::short_read(t, a[0]);
            }
            r
        }
        None => Action::Ret(0),
    }
}

/// symlink(2)/symlinkat(2) in the private file view (store mounts have no symlinks).
fn symlink(t: &mut Task, target: u64, dirfd: u64, linkpath: u64) -> R {
    let target = t.mm.cstr(target)?;
    let path = t.mm.cstr(linkpath)?;
    if target.is_empty() || path.is_empty() {
        return Err(ENOENT);
    }
    if remote_path(t, dirfd, &path)?.is_some() || shm_name(t, dirfd, &path)?.is_some() {
        return Err(EPERM);
    }
    let base = dir_of(t, dirfd, &path)?;
    let (parent, name, node) = t.vfs.resolve(base, &path, false)?;
    if node.is_some() {
        return Err(EEXIST);
    }
    t.vfs.create(parent, &name, Kind::Symlink(target), 0o777)?;
    Ok(0)
}

pub(crate) fn dir_of(t: &Task, dirfd: u64, path: &str) -> Result<usize, i64> {
    if path.starts_with('/') {
        return Ok(crate::vfs::ROOT);
    }
    // Linux int arguments may arrive zero-extended (glibc) or sign-extended (musl).
    if dirfd as i32 as i64 == AT_FDCWD {
        return Ok(t.cwd);
    }
    match t.fd(dirfd)?.kind {
        FdKind::Dir(n) => Ok(n),
        _ => Err(ENOTDIR),
    }
}

pub(crate) fn local_path(t: &Task, dirfd: u64, path: &str) -> Result<Option<String>, i64> {
    if !path.starts_with('/') && t.fd(dirfd).is_ok_and(|f| matches!(f.kind, FdKind::RemoteDir(_))) { return Ok(None); }
    // Relative to a memory mount's directory (shutil.rmtree works through its descriptors).
    if !path.starts_with('/')
        && dirfd as i32 as i64 != AT_FDCWD
        && let Ok(f) = t.fd(dirfd)
        && let FdKind::Shm(object) = &f.kind
    {
        if !object.dir {
            return Err(ENOTDIR);
        }
        let name = crate::shm::name_of(prism_abi::auth::principal_of(t.owner), object).ok_or(ENOENT)?;
        let dir = t.vfs.memory_path(&name).ok_or(ENOENT)?;
        return Ok(Some(crate::unix::normalize(&alloc::format!("{dir}/{path}"))));
    }
    let base = dir_of(t, dirfd, path)?;
    let absolute = if path.starts_with('/') { String::from(path) } else { alloc::format!("{}/{}", t.vfs.path_of(base), path) };
    Ok(Some(crate::unix::normalize(&absolute)))
}

/// Opens of a /dev/shm name that was not there.
static SHM_MISSES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub(crate) fn shm_name(t: &Task, dirfd: u64, path: &str) -> Result<Option<String>, i64> {
    let Some(path) = local_path(t, dirfd, path)? else { return Ok(None) };
    // A file of a memory mount (`memory:<ns>`) is a shared-memory object of its own namespace.
    if let Some(name) = t.vfs.memory_name(&path) {
        let name = name?;
        crate::shm::set_limit(prism_abi::auth::principal_of(t.owner), &name, t.vfs.memory_limit(&name));
        return Ok(Some(name));
    }
    Ok(crate::shm::name(&path)?.map(String::from))
}

fn unix_inode(t: &Task, dirfd: u64, path: &str) -> Result<Option<(u64, u32)>, i64> {
    Ok(local_path(t, dirfd, path)?.and_then(|p| crate::unix::stat(prism_abi::auth::principal_of(t.owner), &p)))
}

/// A path on the shared file system, when `path` relative to `dirfd` is under the mount.
pub(crate) fn remote_path(t: &Task, dirfd: u64, path: &str) -> Result<Option<String>, i64> {
    // Absolute *at paths ignore dirfd, including invalid descriptors.
    if path.starts_with('/') {
        return Ok(t.vfs.mount_rel(crate::vfs::ROOT, path));
    }
    if dirfd as i32 as i64 != AT_FDCWD
        && let Ok(f) = t.fd(dirfd)
        && let FdKind::RemoteDir(dir) = &f.kind
    {
        // Relative to a directory already on the shared file system.
        let mut parts: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
        for p in path.split('/') {
            match p {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                x => parts.push(x),
            }
        }
        return Ok(Some(alloc::format!("/{}", parts.join("/"))));
    }
    let base = dir_of(t, dirfd, path)?;
    Ok(t.vfs.mount_rel(base, path))
}

fn open_remote(t: &mut Task, rel: &str, flags: u32) -> R {
    // Unlocked (storeop.rs): the whole open, folder or file, is the store's work.
    if crate::storeop::may_defer() {
        let mut oflags = 0;
        if flags & O_CREAT != 0 {
            oflags |= remote::OPEN_CREATE;
        }
        if flags & O_TRUNC != 0 && flags & O_ACCMODE != O_RDONLY {
            oflags |= remote::OPEN_TRUNC;
        }
        if flags & O_EXCL != 0 {
            oflags |= remote::OPEN_EXCL;
        }
        if flags & O_ACCMODE != O_RDONLY {
            oflags |= remote::OPEN_WRITE;
        }
        let mut tags = alloc::vec![String::from("linux"), alloc::format!("linux:{}", t.name)];
        tags.extend(t.vfs.tags_for(rel));
        return Err(crate::storeop::defer_open(rel, flags, oflags, tags));
    }
    let existing = remote::stat(rel);
    let is_dir = existing.as_ref().map(|s| s.is_dir).unwrap_or(false);
    if flags & O_DIRECTORY != 0 || is_dir {
        if !is_dir {
            return Err(if existing.is_ok() { ENOTDIR } else { ENOENT });
        }
        if flags & O_ACCMODE != O_RDONLY {
            return Err(EISDIR);
        }
        let fd = t.alloc_fd(FdKind::RemoteDir(String::from(rel)), flags)?;
        return Ok(fd as i64);
    }
    let mut oflags = 0;
    if flags & O_CREAT != 0 {
        oflags |= remote::OPEN_CREATE;
    }
    if flags & O_TRUNC != 0 && flags & O_ACCMODE != O_RDONLY {
        oflags |= remote::OPEN_TRUNC;
    }
    if flags & O_EXCL != 0 {
        oflags |= remote::OPEN_EXCL;
    }
    if flags & O_ACCMODE != O_RDONLY {
        oflags |= remote::OPEN_WRITE;
    }
    // Files Linux programs make are tagged as theirs (CasFS proposal Section 9).
    let mut tags = alloc::vec![String::from("linux"), alloc::format!("linux:{}", t.name)];
    tags.extend(t.vfs.tags_for(rel));
    let (ino, _) = remote::open(rel, oflags, &tags)?;
    let fd = t.alloc_fd(FdKind::Remote(ino, remote::Pin::new(ino)), flags)?;
    Ok(fd as i64)
}

/// The descriptor a path names on Linux by way of /proc: `/dev/stdin`, `/dev/stdout`,
/// `/dev/stderr`, `/dev/fd/N`, `/proc/self/fd/N`.
fn fd_path(path: &str) -> Option<u64> {
    match path {
        "/dev/stdin" => Some(0),
        "/dev/stdout" => Some(1),
        "/dev/stderr" => Some(2),
        _ => path.strip_prefix("/dev/fd/").or_else(|| path.strip_prefix("/proc/self/fd/")).and_then(|n| n.parse().ok()),
    }
}

/// The slowest open of the last 30 s under a task lock (microseconds, path, result): the
/// longest task holder in soaks 92-93 (68-93 ms on average); the 30 s summary says which.
pub static SLOWEST_OPEN: spin::Mutex<(u64, String, i64)> = spin::Mutex::new((0, String::new(), 0));

fn openat(t: &mut Task, dirfd: u64, path: u64, flags: u32, mode: u32) -> R {
    let started = now_us();
    let r = openat_in(t, dirfd, path, flags, mode);
    let took = now_us().saturating_sub(started);
    if took > SLOWEST_OPEN.lock().0 {
        let p = t.mm.cstr(path).unwrap_or_default();
        *SLOWEST_OPEN.lock() = (took, p, match r { Ok(v) => v, Err(e) => -e });
    }
    r
}

fn openat_in(t: &mut Task, dirfd: u64, path: u64, flags: u32, mode: u32) -> R {
    let path = t.mm.cstr(path)?;
    // Opening a descriptor by its /proc name opens what it refers to: FFmpeg reading
    // `-i /dev/stdin` fed by a pipe got the console device instead, whose read answers
    // EAGAIN for ever (Frigate's ffmpeg retried it every few ms and never saw a frame).
    // The new descriptor takes this open's O_NONBLOCK and O_CLOEXEC, as a reopen does.
    if let Some(n) = fd_path(&path)
        && let Ok(f) = t.fd(n)
        && !matches!(f.kind, FdKind::Console)
    {
        // dup takes the references the object needs; the descriptor then gets an open file
        // description of its own (position, status flags), as an open does: its
        // O_NONBLOCK must not change the original's.
        let new = dup(t, n, None, 0)? as u64;
        if let Ok(nf) = t.fd_mut(new) {
            let fl = (nf.flags() & !(O_NONBLOCK | O_CLOEXEC)) | (flags & (O_NONBLOCK | O_CLOEXEC));
            *nf = Fd::new(nf.kind.clone(), fl, 0);
        }
        return Ok(new as i64);
    }
    // /proc/prism-io is made when opened (tools/bench_io.py reads it around each case).
    if path == "/proc/prism-io" {
        let report = remote::io_report();
        t.vfs.put_file("/proc/prism-io", report.as_bytes());
    }
    if unix_inode(t, dirfd, &path)?.is_some() { return Err(if flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL) { EEXIST } else if flags & O_DIRECTORY != 0 { ENOTDIR } else { 6 }); }
    if let Some(name) = shm_name(t, dirfd, &path)? {
        let object = match crate::shm::open(prism_abi::auth::principal_of(t.owner), &name, flags, mode & !t.umask) {
            Ok(object) => object,
            Err(e) => {
                // A /dev/shm name that is not there (VM 136, 2026-11-17: one of Frigate's
                // frames was gone after 34 hours, and Frigate kept no recording for days).
                // A name that was made here before and is gone now is said the first three
                // times it is missed, with who took it away if that is known. (Counting all
                // misses and saying the 1st, 2nd, 4th, ... lost it among the names programs
                // merely probe for: nothing was said when it happened again, 2026-11-22 and
                // 2026-11-28.) Other misses: the 1st, 2nd, 4th, ... time.
                if e == ENOENT && crate::shm::is_dev_shm(&name) {
                    let owner = prism_abi::auth::principal_of(t.owner);
                    let n = SHM_MISSES.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
                    match crate::shm::missed(owner, &name) {
                        Some(times) if times <= 3 => prism_rt::dprintln!(
                            "linuxd: {} pid {}: /dev/shm/{name}, which was made here {} s ago, is not there (miss {times} of it); {}",
                            t.name, t.pid, crate::shm::made_ago(owner, &name), crate::shm::removal_of(owner, &name)
                        ),
                        Some(_) => {}
                        None if n.is_power_of_two() => prism_rt::dprintln!("linuxd: {} pid {}: /dev/shm/{name} is not there (miss {n}); {}", t.name, t.pid, crate::shm::removal_of(owner, &name)),
                        None => {}
                    }
                }
                return Err(e);
            }
        };
        if flags & O_DIRECTORY != 0 && !object.dir { return Err(ENOTDIR); }
        if object.dir && (flags & O_ACCMODE != O_RDONLY || flags & O_TRUNC != 0) { return Err(EISDIR); }
        return Ok(t.alloc_fd(FdKind::Shm(object), flags)? as i64);
    }
    if let Some(rel) = remote_path(t, dirfd, &path)? {
        return open_remote(t, &rel, flags);
    }
    let base = dir_of(t, dirfd, &path)?;
    let (parent, name, node) = t.vfs.resolve(base, &path, true)?;
    let node = match node {
        Some(n) => {
            if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                return Err(EEXIST);
            }
            n
        }
        None => {
            if flags & O_CREAT == 0 {
                if path.starts_with("/proc/") {
                    // A process view that psutil expected (diagnostic for the /proc model).
                    prism_rt::dprintln!("linuxd: {}: {} missing under /proc", t.name, path);
                }
                return Err(ENOENT);
            }
            t.vfs.create(parent, &name, Kind::File, mode & !t.umask & 0o777)?
        }
    };
    let is_dir = t.vfs.nodes[node].is_dir();
    if flags & O_DIRECTORY != 0 && !is_dir {
        return Err(ENOTDIR);
    }
    if is_dir {
        if flags & O_ACCMODE != O_RDONLY {
            return Err(EISDIR);
        }
        let fd = t.alloc_fd(FdKind::Dir(node), flags)?;
        return Ok(fd as i64);
    }
    if flags & O_TRUNC != 0 && matches!(t.vfs.nodes[node].kind, Kind::File) {
        t.vfs.nodes[node].writable()?;
        t.vfs.nodes[node].data = alloc::sync::Arc::new(Vec::new().into());
    }
    let fd = t.alloc_fd(FdKind::Node(node), flags)?;
    Ok(fd as i64)
}

pub fn close(t: &mut Task, fd: u64) -> R {
    let f = t.fds.get_mut(fd as usize).and_then(|f| f.take()).ok_or(EBADF)?;
    if let Some(file) = lock_identity(t.pid, &f.kind) { FILE_LOCKS.lock().close(t.pid, file); }
    // A store file's pin (the store's close, when it is the last) goes once the task is let go.
    if matches!(f.kind, FdKind::Remote(..)) {
        crate::storeop::defer_drop(f.kind.clone());
    }
    match f.kind {
        FdKind::Socket(s) => crate::net::close_socket(t, s),
        FdKind::Local(p, e) => crate::local::release(p, e),
        FdKind::Pipe(p, e) => crate::pipe::release(p, e),
        FdKind::EventFd(i) => crate::eventfd::release(i),
        _ => {}
    }
    // A closed descriptor leaves every epoll set it was in (as on Linux).
    crate::net::forget_fd(t, fd);
    Ok(0)
}

fn lseek(t: &mut Task, fd: u64, off: i64, whence: u32) -> R {
    let f = t.fd(fd)?;
    // A store file's size is asked for only when the seek is from the end (SEEK_SET and
    // SEEK_CUR asked the store every time), and then with the task unlocked: the new
    // position is set afterwards, if the descriptor still names that file and nothing
    // moved its position meanwhile.
    if let FdKind::Remote(ino, _) = &f.kind
        && whence == 2
        && crate::storeop::may_defer()
    {
        let (ino, kind, before) = (*ino, f.kind.clone(), f.pos());
        return Err(crate::storeop::defer_unlocked(move || { let _keep = &kind; remote::fstat(ino).map(|s| s.size) }, move |t, r| answer(r.and_then(|size| {
            // Writes through the description are made after their range is taken (S3):
            // the store's size can lag behind a position already past it. The end is then
            // that position (Linux's size never lags its writes), so a seek to the end
            // never moves into a range another write has taken.
            let end = if before > size { before } else { size };
            let new = end as i64 + off;
            if new < 0 {
                return Err(EINVAL);
            }
            if let Ok(f) = t.fd_mut(fd)
                && matches!(f.kind, FdKind::Remote(i, _) if i == ino)
            {
                let _ = f.move_pos(before, new as u64);
            }
            Ok(new)
        }))));
    }
    let size = match &f.kind {
        FdKind::Shm(object) => object.len() as i64,
        FdKind::Node(n) => t.vfs.nodes[*n].data.size() as i64,
        FdKind::Dir(n) => t.vfs.nodes[*n].children.len() as i64,
        FdKind::Remote(ino, _) if whence == 2 => remote::fstat(*ino)?.size as i64,
        FdKind::Remote(..) => 0,
        FdKind::RemoteDir(_) => 0,
        _ => return Err(ESPIPE),
    };
    let cur = f.pos() as i64;
    let new = match whence {
        0 => off,
        1 => cur + off,
        2 => size + off,
        _ => return Err(EINVAL),
    };
    if new < 0 {
        return Err(EINVAL);
    }
    t.fd_mut(fd)?.set_pos(new as u64);
    Ok(new)
}

fn write_stat(t: &mut Task, addr: u64, mode: u32, size: u64, ino: u64) -> R {
    let s = t.mm.output_slice(addr, 144)?;
    s.fill(0);
    s[0..8].copy_from_slice(&1u64.to_le_bytes()); // st_dev
    s[8..16].copy_from_slice(&ino.to_le_bytes());
    s[16..24].copy_from_slice(&1u64.to_le_bytes()); // st_nlink
    s[24..28].copy_from_slice(&mode.to_le_bytes());
    s[40..48].copy_from_slice(&(if mode & S_IFMT == S_IFCHR { 0x0501u64 } else { 0 }).to_le_bytes()); // st_rdev
    s[48..56].copy_from_slice(&size.to_le_bytes());
    s[56..64].copy_from_slice(&4096u64.to_le_bytes());
    s[64..72].copy_from_slice(&size.div_ceil(512).to_le_bytes());
    let now = (realtime_epoch_us() + now_us()) / 1_000_000;
    for o in [72, 88, 104] {
        s[o..o + 8].copy_from_slice(&now.to_le_bytes());
    }
    Ok(0)
}

fn stat_node(t: &mut Task, node: usize, addr: u64) -> R {
    let n = &t.vfs.nodes[node];
    let (mode, size) = (n.mode_bits(), match &n.kind {
        Kind::Dir => 4096,
        Kind::Symlink(s) => s.len() as u64,
        _ => n.data.size() as u64,
    });
    write_stat(t, addr, mode, size, node as u64 + 2)
}

fn fstat(t: &mut Task, fd: u64, addr: u64) -> R {
    let kind = t.fd(fd)?.kind.clone();
    match kind {
        FdKind::Console => write_stat(t, addr, S_IFCHR | 0o620, 0, 1),
        FdKind::Shm(object) => write_stat(t, addr, object.mode_bits(), object.len(), object.ino),
        FdKind::Node(n) | FdKind::Dir(n) => stat_node(t, n, addr),
        // The descriptor's store file stays open for the call (its pin is in `kind`, dropped
        // after the call: a close or dup2 over it meanwhile answers with the file the call
        // was made on, as on Linux).
        FdKind::Remote(ino, _) if crate::storeop::may_defer() => Err(crate::storeop::defer_unlocked(move || { let _keep = &kind; remote::fstat(ino) }, move |t, r| answer(r.and_then(|s| write_remote_stat(t, addr, &s))))),
        FdKind::Remote(ino, _) => {
            let s = remote::fstat(ino)?;
            write_remote_stat(t, addr, &s)
        }
        FdKind::RemoteDir(p) if crate::storeop::may_defer() => Err(crate::storeop::defer_unlocked(move || remote::stat(&p), move |t, r| answer(r.and_then(|s| write_remote_stat(t, addr, &s))))),
        FdKind::RemoteDir(p) => {
            let s = remote::stat(&p)?;
            write_remote_stat(t, addr, &s)
        }
        FdKind::Unix(socket) => write_stat(t, addr, S_IFSOCK | 0o777, 0, socket.id),
        FdKind::Socket(_) | FdKind::Local(..) => write_stat(t, addr, S_IFSOCK | 0o777, 0, 1),
        _ => write_stat(t, addr, S_IFIFO | 0o600, 0, 1),
    }
}

/// chmod(2): kept for files in the store (`posix.mode`); a no-op in the private tree.
fn chmod(t: &mut Task, path: u64, mode: u32) -> R {
    let path = t.mm.cstr(path)?;
    if let Some(rel) = t.vfs.mount_rel(t.cwd, &path) {
        let st = remote::stat(&rel)?;
        if !st.is_dir {
            remote::chmod(st.ino, mode)?;
        }
    }
    Ok(0)
}

fn fchmod(t: &mut Task, fd: u64, mode: u32) -> R {
    if let FdKind::Remote(ino, _) = t.fd(fd)?.kind {
        remote::chmod(ino, mode)?;
    }
    Ok(0)
}

fn write_remote_stat(t: &mut Task, addr: u64, s: &remote::Stat) -> R {
    let mode = if s.is_dir { S_IFDIR | 0o755 } else if s.mode != 0 { S_IFREG | (s.mode & 0o7777) } else { S_IFREG | 0o644 };
    write_stat(t, addr, mode, if s.is_dir { 4096 } else { s.size }, 0x1_0000 + s.ino)?;
    // mtime from the file system rather than "now".
    let b = t.mm.output_slice(addr, 144)?;
    for o in [72, 88, 104] {
        b[o..o + 8].copy_from_slice(&s.mtime.to_le_bytes());
    }
    Ok(0)
}

/// The paths stat'ed most (the stat family and access), by process: linuxd's 30 s summary
/// prints the top ones (Frigate's API process made 270 store stats a second).
pub static STATS_BY_PATH: spin::Mutex<alloc::vec::Vec<(u32, String, u32)>> = spin::Mutex::new(alloc::vec::Vec::new());

fn note_stat(t: &Task, path: &str) {
    let mut v = STATS_BY_PATH.lock();
    if let Some(e) = v.iter_mut().find(|(p, s, _)| *p == t.pid && s == path) {
        e.2 += 1;
    } else if v.len() < 512 {
        v.push((t.pid, String::from(path), 1));
    }
}

/// The `n` most stat'ed (pid, path, count) since the last call, and a reset.
pub fn take_stat_report(n: usize) -> alloc::vec::Vec<(u32, String, u32)> {
    let mut v = core::mem::take(&mut *STATS_BY_PATH.lock());
    v.sort_by(|a, b| b.2.cmp(&a.2));
    v.truncate(n);
    v
}

fn stat_path(t: &mut Task, dirfd: u64, path: u64, addr: u64, follow: bool) -> R {
    let path = t.mm.cstr(path)?;
    note_stat(t, &path);
    if let Some((ino, mode)) = unix_inode(t, dirfd, &path)? { return write_stat(t, addr, S_IFSOCK | mode, 0, ino); }
    if let Some(name) = shm_name(t, dirfd, &path)? {
        let object = crate::shm::open(prism_abi::auth::principal_of(t.owner), &name, 0, 0)?;
        return write_stat(t, addr, object.mode_bits(), object.len(), object.ino);
    }
    if let Some(rel) = remote_path(t, dirfd, &path)? {
        if crate::storeop::may_defer() {
            return Err(crate::storeop::defer_unlocked(move || remote::stat(&rel), move |t, r| answer(r.and_then(|s| write_remote_stat(t, addr, &s)))));
        }
        let s = remote::stat(&rel)?;
        return write_remote_stat(t, addr, &s);
    }
    let base = dir_of(t, dirfd, &path)?;
    let node = t.vfs.resolve(base, &path, follow)?.2.ok_or(ENOENT)?;
    stat_node(t, node, addr)
}

fn fstatat(t: &mut Task, a: [u64; 6]) -> R {
    let flags = a[3] as u32;
    if flags & AT_EMPTY_PATH != 0 && t.mm.cstr(a[1]).map(|s| s.is_empty()).unwrap_or(false) {
        return fstat(t, a[0], a[2]);
    }
    stat_path(t, a[0], a[1], a[2], flags & AT_SYMLINK_NOFOLLOW == 0)
}

fn statx(t: &mut Task, a: [u64; 6]) -> R {
    // Fill a stat into a scratch buffer, then translate to struct statx (256 bytes).
    let flags = a[2] as u32;
    let path = t.mm.cstr(a[1])?;
    if !path.is_empty() { note_stat(t, &path); }
    let (mode, size, ino) = if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
        match t.fd(a[0])?.kind.clone() {
            FdKind::Shm(object) => (object.mode_bits(), object.len(), object.ino),
            FdKind::Unix(socket) => (S_IFSOCK | 0o777, 0, socket.id),
            FdKind::Node(n) | FdKind::Dir(n) => (t.vfs.nodes[n].mode_bits(), t.vfs.nodes[n].data.size() as u64, n as u64 + 2),
            FdKind::Console => (S_IFCHR | 0o620, 0, 1),
            FdKind::Remote(ino, _) => {
                let s = remote::fstat(ino)?;
                (S_IFREG | if s.mode != 0 { s.mode & 0o7777 } else { 0o644 }, s.size, 0x1_0000 + s.ino)
            }
            FdKind::RemoteDir(p) => {
                let s = remote::stat(&p)?;
                (S_IFDIR | 0o755, 4096, 0x1_0000 + s.ino)
            }
            _ => (S_IFSOCK | 0o777, 0, 1),
        }
    } else if let Some((ino, mode)) = unix_inode(t, a[0], &path)? {
        (S_IFSOCK | mode, 0, ino)
    } else if let Some(name) = shm_name(t, a[0], &path)? {
        let object = crate::shm::open(prism_abi::auth::principal_of(t.owner), &name, 0, 0)?;
        (object.mode_bits(), object.len(), object.ino)
    } else if let Some(rel) = remote_path(t, a[0], &path)? {
        let s = remote::stat(&rel)?;
        (if s.is_dir { S_IFDIR | 0o755 } else { S_IFREG | 0o644 }, if s.is_dir { 4096 } else { s.size }, 0x1_0000 + s.ino)
    } else {
        let base = dir_of(t, a[0], &path)?;
        let n = t.vfs.resolve(base, &path, flags & AT_SYMLINK_NOFOLLOW == 0)?.2.ok_or(ENOENT)?;
        (t.vfs.nodes[n].mode_bits(), t.vfs.nodes[n].data.size() as u64, n as u64 + 2)
    };
    let s = t.mm.output_slice(a[4], 256)?;
    s.fill(0);
    s[0..4].copy_from_slice(&0x7ffu32.to_le_bytes()); // stx_mask
    s[4..8].copy_from_slice(&4096u32.to_le_bytes()); // blksize
    s[16..20].copy_from_slice(&1u32.to_le_bytes()); // nlink
    s[28..30].copy_from_slice(&(mode as u16).to_le_bytes());
    s[32..40].copy_from_slice(&ino.to_le_bytes());
    s[40..48].copy_from_slice(&size.to_le_bytes());
    Ok(0)
}

/// utimensat(2) and futimens: a store file's modification time is kept
/// (`remote::set_mtime`); elsewhere times are not kept and the file only has to exist.
/// The access time is never kept.
fn utimensat(t: &mut Task, dirfd: u64, path: u64, times: u64) -> R {
    // times[1] is the modification time; NULL and UTIME_NOW mean now, UTIME_OMIT leaves it.
    let set = if times == 0 {
        None
    } else {
        let ts = t.mm.slice(times + 16, 16)?;
        let (sec, nsec) = (i64::from_le_bytes(ts[0..8].try_into().unwrap()), i64::from_le_bytes(ts[8..16].try_into().unwrap()));
        (nsec != 0x3fff_ffff && nsec != 0x3fff_fffe && sec >= 0).then(|| sec as u64 * 1000 + (nsec.clamp(0, 999_999_999) / 1_000_000) as u64)
    };
    if path == 0 {
        let kind = t.fd(dirfd)?.kind.clone();
        if let (FdKind::Remote(ino, _), Some(ms)) = (kind, set) {
            remote::set_mtime(ino, ms)?;
        }
        return Ok(0);
    }
    if let Some(ms) = set {
        let name = t.mm.cstr(path)?;
        if let Some(rel) = remote_path(t, dirfd, &name)? {
            let st = remote::stat(&rel)?;
            if !st.is_dir {
                remote::set_mtime(st.ino, ms)?;
            }
            return Ok(0);
        }
    }
    access(t, dirfd, path)
}

fn access(t: &mut Task, dirfd: u64, path: u64) -> R {
    let path = t.mm.cstr(path)?;
    note_stat(t, &path);
    if unix_inode(t, dirfd, &path)?.is_some() { return Ok(0); }
    if let Some(name) = shm_name(t, dirfd, &path)? {
        let _ = crate::shm::open(prism_abi::auth::principal_of(t.owner), &name, 0, 0)?;
        return Ok(0);
    }
    if let Some(rel) = remote_path(t, dirfd, &path)? {
        if crate::storeop::may_defer() {
            return Err(crate::storeop::defer_unlocked(move || remote::stat(&rel).map(|_| 0), |_, r| answer(r)));
        }
        remote::stat(&rel)?;
        return Ok(0);
    }
    let base = dir_of(t, dirfd, &path)?;
    t.vfs.resolve(base, &path, true)?.2.ok_or(ENOENT)?;
    Ok(0)
}

fn readlink(t: &mut Task, dirfd: u64, path: u64, buf: u64, len: u64) -> R {
    let path = t.mm.cstr(path)?;
    let base = dir_of(t, dirfd, &path)?;
    let node = t.vfs.resolve(base, &path, false)?.2.ok_or(ENOENT)?;
    match &t.vfs.nodes[node].kind {
        Kind::Symlink(target) => {
            let target = target.clone();
            let n = target.len().min(len as usize);
            t.mm.write_bytes(buf, &target.as_bytes()[..n])?;
            Ok(n as i64)
        }
        _ => Err(EINVAL),
    }
}

fn getcwd(t: &mut Task, buf: u64, len: u64) -> R {
    let p = t.vfs.path_of(t.cwd);
    if (p.len() + 1) as u64 > len {
        return Err(ERANGE);
    }
    t.mm.write_bytes(buf, p.as_bytes())?;
    t.mm.write_bytes(buf + p.len() as u64, &[0])?;
    Ok((p.len() + 1) as i64)
}

fn fchdir(t: &mut Task, fd: u64) -> R {
    match t.fd(fd)?.kind {
        FdKind::Dir(n) => {
            t.cwd = n;
            Ok(0)
        }
        // A store folder opened through a mount: its Linux path, as chdir.
        FdKind::RemoteDir(ref rel) => {
            let path = t.vfs.linux_path(rel).ok_or(EACCES)?;
            t.cwd = t.vfs.mkdir_p(&path)?;
            Ok(0)
        }
        _ => Err(ENOTDIR),
    }
}

fn chdir(t: &mut Task, path: u64) -> R {
    let path = t.mm.cstr(path)?;
    if let Some(rel) = t.vfs.mount_rel(t.cwd, &path)
        && rel != "/"
    {
        // A folder of a store or share mount (Redis's `dir /data`, a shell's `cd`). The
        // working directory is a node of the private tree, so the folder gets a placeholder
        // there; paths relative to it resolve through the mount, which every call asks first.
        if !remote::stat(&rel)?.is_dir {
            return Err(ENOTDIR);
        }
        t.cwd = t.vfs.mkdir_p(&t.vfs.abs_path(t.cwd, &path))?;
        return Ok(0);
    }
    let node = t.vfs.resolve(t.cwd, &path, true)?.2.ok_or(ENOENT)?;
    if !t.vfs.nodes[node].is_dir() {
        return Err(ENOTDIR);
    }
    t.cwd = node;
    Ok(0)
}

fn mkdirat(t: &mut Task, dirfd: u64, path: u64, mode: u32) -> R {
    let path = t.mm.cstr(path)?;
    if unix_inode(t, dirfd, &path)?.is_some() { return Err(EEXIST); }
    if let Some(abs) = local_path(t, dirfd, &path)?
        && let Some(name) = t.vfs.memory_name(&abs)
    {
        crate::shm::mkdir(prism_abi::auth::principal_of(t.owner), &name?, mode & !t.umask)?;
        return Ok(0);
    }
    if let Some(rel) = remote_path(t, dirfd, &path)? {
        if crate::storeop::may_defer() {
            return Err(crate::storeop::defer_unlocked(move || remote::mkdir(&rel).map(|_| 0), |_, r| answer(r)));
        }
        remote::mkdir(&rel)?;
        return Ok(0);
    }
    let base = dir_of(t, dirfd, &path)?;
    let (parent, name, node) = t.vfs.resolve(base, &path, true)?;
    if node.is_some() {
        return Err(EEXIST);
    }
    t.vfs.create(parent, &name, Kind::Dir, mode & !t.umask & 0o777)?;
    Ok(0)
}

fn unlinkat(t: &mut Task, dirfd: u64, path: u64, flags: u32) -> R {
    let path = t.mm.cstr(path)?;
    if unix_inode(t, dirfd, &path)?.is_some() {
        if flags & AT_REMOVEDIR != 0 { return Err(ENOTDIR); }
        if let Some(path) = local_path(t, dirfd, &path)? { crate::unix::unlink(prism_abi::auth::principal_of(t.owner), &path); }
        return Ok(0);
    }
    if let Some(name) = shm_name(t, dirfd, &path)? {
        if flags & AT_REMOVEDIR != 0 {
            // A memory mount's directory (/dev/shm has none: ENOTDIR there).
            crate::shm::rmdir(prism_abi::auth::principal_of(t.owner), &name)?;
        } else {
            crate::shm::unlink(prism_abi::auth::principal_of(t.owner), &name)?;
            crate::shm::note_removal(prism_abi::auth::principal_of(t.owner), &name, "unlinked", &t.name, t.pid as u64);
        }
        return Ok(0);
    }
    if let Some(rel) = remote_path(t, dirfd, &path)? {
        let dir = flags & AT_REMOVEDIR != 0;
        if crate::storeop::may_defer() {
            return Err(crate::storeop::defer_unlocked(move || remote::unlink(&rel, dir).map(|_| 0), |_, r| answer(r)));
        }
        remote::unlink(&rel, dir)?;
        return Ok(0);
    }
    let base = dir_of(t, dirfd, &path)?;
    let (parent, name, _) = t.vfs.resolve(base, &path, false)?;
    t.vfs.unlink(parent, &name, flags & AT_REMOVEDIR != 0)?;
    Ok(0)
}

fn renameat(t: &mut Task, fromfd: u64, from: u64, tofd: u64, to: u64) -> R {
    let (from, to) = (t.mm.cstr(from)?, t.mm.cstr(to)?);
    if unix_inode(t, fromfd, &from)?.is_some() || unix_inode(t, tofd, &to)?.is_some() { return Err(EOPNOTSUPP); }
    match (shm_name(t, fromfd, &from)?, shm_name(t, tofd, &to)?) {
        (Some(f), Some(d)) => {
            crate::shm::rename(prism_abi::auth::principal_of(t.owner), &f, &d)?;
            crate::shm::note_removal(prism_abi::auth::principal_of(t.owner), &f, "renamed away", &t.name, t.pid as u64);
            return Ok(0);
        }
        (Some(_), None) | (None, Some(_)) => return Err(EXDEV),
        (None, None) => {}
    }
    match (remote_path(t, fromfd, &from)?, remote_path(t, tofd, &to)?) {
        (Some(f), Some(d)) => {
            if crate::storeop::may_defer() {
                return Err(crate::storeop::defer_unlocked(move || remote::rename(&f, &d).map(|_| 0), |_, r| answer(r)));
            }
            remote::rename(&f, &d)?;
            return Ok(0);
        }
        (None, None) => {}
        _ => return Err(EXDEV),
    }
    let (fb, tb) = (dir_of(t, fromfd, &from)?, dir_of(t, tofd, &to)?);
    let (fp, fname, _) = t.vfs.resolve(fb, &from, false)?;
    let (tp, tname, _) = t.vfs.resolve(tb, &to, false)?;
    t.vfs.rename(fp, &fname, tp, &tname)?;
    Ok(0)
}

fn linkat(t: &mut Task, fromfd: u64, from: u64, tofd: u64, to: u64, flags: u64) -> R {
    if flags != 0 { return Err(EINVAL); }
    let (from, to) = (t.mm.cstr(from)?, t.mm.cstr(to)?);
    match (shm_name(t, fromfd, &from)?, shm_name(t, tofd, &to)?) {
        (Some(f), Some(d)) => { crate::shm::link(prism_abi::auth::principal_of(t.owner), &f, &d)?; Ok(0) }
        (Some(_), None) | (None, Some(_)) => Err(EXDEV),
        (None, None) => Err(ENOSYS),
    }
}

fn truncate(t: &mut Task, by_fd: bool, what: u64, len: u64) -> R {
    if (len as i64) < 0 { return Err(EINVAL); }
    if by_fd && let FdKind::Shm(object) = &t.fd(what)?.kind {
        if t.fd(what)?.flags() & O_ACCMODE != O_RDWR { return Err(EBADF); }
        object.resize(len)?;
        return Ok(0);
    }
    if !by_fd {
        let path = t.mm.cstr(what)?;
        if let Some(name) = shm_name(t, AT_FDCWD as u64, &path)? {
            crate::shm::open(prism_abi::auth::principal_of(t.owner), &name, O_RDWR, 0)?.resize(len)?;
            return Ok(0);
        }
    }
    let node = if by_fd {
        match t.fd(what)?.kind {
            FdKind::Node(n) => n,
            FdKind::Remote(ino, _) => {
                remote::truncate(ino, len)?;
                return Ok(0);
            }
            _ => return Err(EINVAL),
        }
    } else {
        let path = t.mm.cstr(what)?;
        if let Some(rel) = t.vfs.mount_rel(t.cwd, &path) {
            let (ino, _) = remote::open(&rel, 0, &[])?;
            remote::truncate(ino, len)?;
            return Ok(0);
        }
        t.vfs.resolve(t.cwd, &path, true)?.2.ok_or(ENOENT)?
    };
    match t.vfs.nodes[node].kind {
        Kind::File => {
            if t.vfs.nodes[node].data.len() as u64 == len { return Ok(0); }
            t.vfs.nodes[node].writable()?;
            alloc::sync::Arc::make_mut(&mut t.vfs.nodes[node].data).resize(len as usize, 0);
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

fn getdents64(t: &mut Task, fd: u64, buf: u64, len: u64) -> R {
    let f = t.fd(fd)?;
    // A store folder's listing is the store's work: made with the task unlocked, the
    // entries then written under the lock again (Frigate's API and recording maintainer
    // list recording folders; each call held the process 220 ms on average with casd
    // busy, soak 90). The position moves only if the descriptor still names that folder
    // and nothing moved it meanwhile.
    // A folder of the store or a share is listed once, when reading it begins (position
    // 0: a new open, or rewinddir), and read on from that listing: entries removed or
    // made meanwhile do not move the ones still to come.
    if let FdKind::RemoteDir(_) = &f.kind
        && f.pos() != 0
        && let Some(listing) = f.listing()
    {
        let (written, pos) = write_dirents(t, buf, len, &listing, f.pos() as usize)?;
        t.fd_mut(fd)?.set_pos(pos as u64);
        return Ok(written as i64);
    }
    if let FdKind::RemoteDir(p) = &f.kind
        && crate::storeop::may_defer()
    {
        let (path, before) = (p.clone(), f.pos());
        return Err(crate::storeop::defer_unlocked(move || remote::readdir(&path).map(|l| (path, l)), move |t, r| answer(r.and_then(|(path, listing)| {
            let mut v = alloc::vec![(String::from("."), DT_DIR, 0x1_0000), (String::from(".."), DT_DIR, 1)];
            for (k, (is_dir, _, name)) in listing.into_iter().enumerate() {
                v.push((name, if is_dir { DT_DIR } else { DT_REG }, 0x2_0000 + k as u64));
            }
            let (written, pos) = write_dirents(t, buf, len, &v, before as usize)?;
            if let Ok(f) = t.fd_mut(fd)
                && matches!(&f.kind, FdKind::RemoteDir(q) if *q == path)
                && f.pos() == before
            {
                f.set_listing(alloc::sync::Arc::new(v));
                f.set_pos(pos as u64);
            }
            Ok(written as i64)
        }))));
    }
    let pos = f.pos() as usize;
    // "." and ".." first, then the children.
    let entries: Vec<(String, u8, u64)> = match &f.kind {
        FdKind::Dir(dir) => {
            let mut v = alloc::vec![(String::from("."), DT_DIR, *dir as u64 + 2), (String::from(".."), DT_DIR, 1)];
            v.extend(crate::unix::listing(prism_abi::auth::principal_of(t.owner), &t.vfs.path_of(*dir)).into_iter().map(|(name, ino)| (name, 12, ino)));
            let dir_path = t.vfs.path_of(*dir);
            if let Some(ns) = t.vfs.memory_mount_at(&dir_path) {
                // A memory mount lists its namespace's objects.
                let top = alloc::format!("\u{1}{ns}:");
                v.extend(crate::shm::children(prism_abi::auth::principal_of(t.owner), &top).into_iter()
                    .map(|(name, dir, ino)| (name, if dir { DT_DIR } else { DT_REG }, ino)));
                v
            } else if dir_path == "/dev/shm" {
                // Only /dev/shm's own names (not memory mounts' objects).
                v.extend(crate::shm::listing(prism_abi::auth::principal_of(t.owner)).into_iter()
                    .filter(|(name, _)| !name.starts_with('\u{1}')).map(|(name, ino)| (name, DT_REG, ino)));
                v
            } else {
            for (name, idx) in &t.vfs.nodes[*dir].children {
                v.push((name.clone(), t.vfs.nodes[*idx].dtype(), *idx as u64 + 2));
            }
            v
            }
        }
        FdKind::RemoteDir(p) => {
            let mut v = alloc::vec![(String::from("."), DT_DIR, 0x1_0000), (String::from(".."), DT_DIR, 1)];
            for (k, (is_dir, _, name)) in remote::readdir(p)?.into_iter().enumerate() {
                v.push((name, if is_dir { DT_DIR } else { DT_REG }, 0x2_0000 + k as u64));
            }
            v
        }
        FdKind::Shm(object) if object.dir => {
            // A memory mount's directory (removed meanwhile: empty).
            let owner = prism_abi::auth::principal_of(t.owner);
            let mut v = alloc::vec![(String::from("."), DT_DIR, object.ino), (String::from(".."), DT_DIR, 1)];
            if let Some(name) = crate::shm::name_of(owner, object) {
                v.extend(crate::shm::children(owner, &name).into_iter().map(|(n, dir, ino)| (n, if dir { DT_DIR } else { DT_REG }, ino)));
            }
            v
        }
        _ => return Err(ENOTDIR),
    };
    let (written, pos) = write_dirents(t, buf, len, &entries, pos)?;
    let f = t.fd_mut(fd)?;
    if matches!(f.kind, FdKind::RemoteDir(_)) {
        f.set_listing(alloc::sync::Arc::new(entries));
    }
    f.set_pos(pos as u64);
    Ok(written as i64)
}

/// struct linux_dirent64 records of `entries` from `pos` on, as many as fit in `len` bytes
/// at `buf`: (bytes written, the position after them).
fn write_dirents(t: &mut Task, buf: u64, len: u64, entries: &[(String, u8, u64)], mut pos: usize) -> Result<(usize, usize), i64> {
    let out = t.mm.output_slice(buf, len)?;
    let mut written = 0usize;
    while pos < entries.len() {
        let (name, dtype, ino) = &entries[pos];
        let reclen = (19 + name.len() + 1).next_multiple_of(8);
        if written + reclen > out.len() {
            if written == 0 {
                return Err(EINVAL);
            }
            break;
        }
        let d = &mut out[written..written + reclen];
        d.fill(0);
        d[0..8].copy_from_slice(&ino.to_le_bytes());
        d[8..16].copy_from_slice(&((pos + 1) as u64).to_le_bytes());
        d[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
        d[18] = *dtype;
        d[19..19 + name.len()].copy_from_slice(name.as_bytes());
        written += reclen;
        pos += 1;
    }
    Ok((written, pos))
}

static FILE_LOCKS: spin::Mutex<crate::file_locks::Table> = spin::Mutex::new(crate::file_locks::Table::new());

fn lock_identity(pid: u32, kind: &FdKind) -> Option<crate::file_locks::File> {
    use crate::file_locks::File;
    match kind {
        FdKind::Remote(ino, _) => Some(File::Store(*ino)),
        FdKind::Node(node) => Some(File::Private(pid, *node)),
        FdKind::Shm(object) => Some(File::Shm(object.ino)),
        _ => None,
    }
}

pub fn release_file_locks(pid: u32) { FILE_LOCKS.lock().exit(pid); }
pub fn has_file_locks(pid: u32) -> bool { FILE_LOCKS.lock().holds(pid) }

pub fn retry_file_lock(file: crate::file_locks::File, lock: crate::file_locks::Lock) -> Option<i64> {
    match FILE_LOCKS.lock().set(file, lock, false) {
        Ok(()) => Some(0),
        Err(crate::file_locks::Error::Conflict) => None,
        Err(crate::file_locks::Error::Full) => Some(-37), // ENOLCK
        Err(crate::file_locks::Error::Invalid) => Some(-EINVAL),
    }
}

/// flock(2) on the same table as fcntl locks: a whole-file lock owned by the process.
/// Differences from Linux: the owner is the process, not the open file description (two
/// descriptors of one process share the lock, closing any of them releases it, and a forked
/// child does not inherit it), and an flock and an fcntl lock of the same process on the
/// same file merge. A lock on something that is not a file (a pipe, a
/// socket) succeeds as before: nothing but the holders of that descriptor can reach it.
fn flock(t: &mut Task, fd: u64, op: u64) -> Action {
    use crate::file_locks::{Error, Lock, Range};
    const LOCK_SH: u64 = 1;
    const LOCK_EX: u64 = 2;
    const LOCK_NB: u64 = 4;
    const LOCK_UN: u64 = 8;
    let f = match t.fd(fd) { Ok(f) => f, Err(e) => return Action::Ret(-e) };
    let (write, unlock) = match op & !LOCK_NB {
        LOCK_SH => (false, false),
        LOCK_EX => (true, false),
        LOCK_UN => (false, true),
        _ => return Action::Ret(-EINVAL),
    };
    let Some(file) = lock_identity(t.pid, &f.kind) else { return Action::Ret(0) };
    let backing = f.kind.clone();
    let lock = Lock { owner: t.pid, range: Range { start: 0, end: None }, write };
    match FILE_LOCKS.lock().set(file, lock, unlock) {
        Ok(()) => Action::Ret(0),
        Err(Error::Conflict) if op & LOCK_NB == 0 => Action::Park(Wait::FileLock { file, lock, _file: backing }),
        Err(Error::Conflict) => Action::Ret(-EAGAIN), // EWOULDBLOCK
        Err(Error::Full) => Action::Ret(-37),          // ENOLCK
        Err(Error::Invalid) => Action::Ret(-EINVAL),
    }
}

/// prctl(2): the options PrismOS honours or that are true by construction answer as Linux
/// does; any other option is EINVAL, as on a Linux kernel built without it, so a program
/// that asks for a protection it would not get (seccomp, a parent-death signal, a
/// subreaper) learns that instead of believing it.
fn prctl(t: &mut Task, a: [u64; 6]) -> R {
    const PR_SET_PDEATHSIG: u64 = 1;
    const PR_GET_PDEATHSIG: u64 = 2;
    const PR_GET_DUMPABLE: u64 = 3;
    const PR_SET_DUMPABLE: u64 = 4;
    const PR_SET_NAME: u64 = 15;
    const PR_GET_NAME: u64 = 16;
    const PR_GET_SECCOMP: u64 = 21;
    const PR_CAPBSET_READ: u64 = 23;
    const PR_CAPBSET_DROP: u64 = 24;
    const PR_SET_TIMERSLACK: u64 = 29;
    const PR_GET_TIMERSLACK: u64 = 30;
    const PR_GET_CHILD_SUBREAPER: u64 = 37;
    const PR_SET_NO_NEW_PRIVS: u64 = 38;
    const PR_GET_NO_NEW_PRIVS: u64 = 39;
    const PR_SET_THP_DISABLE: u64 = 41;
    const PR_GET_THP_DISABLE: u64 = 42;
    const CAP_LAST_CAP: u64 = 40;
    match a[0] {
        // No parent-death signal is delivered; clearing one is all that is true.
        PR_SET_PDEATHSIG => if a[1] == 0 { Ok(0) } else { Err(EINVAL) },
        PR_GET_PDEATHSIG => t.mm.write_u32(a[1], 0).map(|_| 0),
        // Nothing can trace or dump another program's memory, whatever the flag says.
        PR_GET_DUMPABLE => Ok(1),
        PR_SET_DUMPABLE => if a[1] <= 1 { Ok(0) } else { Err(EINVAL) },
        // Thread names are cosmetic here; the pointer is still checked.
        PR_SET_NAME => t.mm.slice(a[1], 1).map(|_| 0),
        PR_GET_NAME => {
            let out = t.mm.output_slice(a[1], 16)?;
            out.fill(0);
            let comm = t.name.rsplit('/').next().unwrap_or(&t.name).as_bytes();
            let n = comm.len().min(15);
            out[..n].copy_from_slice(&comm[..n]);
            Ok(0)
        }
        // No seccomp: mode 0 (disabled). PR_SET_SECCOMP falls to EINVAL below.
        PR_GET_SECCOMP => Ok(0),
        // No Linux capabilities exist to hold or drop.
        PR_CAPBSET_READ => if a[1] <= CAP_LAST_CAP { Ok(0) } else { Err(EINVAL) },
        PR_CAPBSET_DROP => if a[1] <= CAP_LAST_CAP { Ok(0) } else { Err(EINVAL) },
        PR_SET_TIMERSLACK => Ok(0),
        PR_GET_TIMERSLACK => Ok(50_000),
        PR_GET_CHILD_SUBREAPER => t.mm.write_u32(a[1], 0).map(|_| 0),
        // execve never raises privileges here (no set-user-ID, no file capabilities), so
        // the flag is always in force.
        PR_SET_NO_NEW_PRIVS => if a[1] == 1 && a[2..5].iter().all(|&v| v == 0) { Ok(0) } else { Err(EINVAL) },
        PR_GET_NO_NEW_PRIVS => Ok(1),
        // No transparent huge pages to disable.
        PR_SET_THP_DISABLE => if a[1] <= 1 { Ok(0) } else { Err(EINVAL) },
        PR_GET_THP_DISABLE => Ok(0),
        _ => Err(EINVAL),
    }
}

fn record_lock(t: &mut Task, fd: u64, cmd: u64, arg: u64) -> Action {
    use crate::file_locks::{Error, Lock, Range};
    let mut prepare = || -> Result<_, i64> {
        let data = t.mm.slice(arg, 32)?;
        let f = t.fd(fd)?;
        let file = lock_identity(t.pid, &f.kind).ok_or(EBADF)?;
        let kind = i16::from_le_bytes(data[0..2].try_into().unwrap());
        let whence = i16::from_le_bytes(data[2..4].try_into().unwrap());
        let start = i64::from_le_bytes(data[8..16].try_into().unwrap());
        let length = i64::from_le_bytes(data[16..24].try_into().unwrap());
        if !(0..=2).contains(&kind) || (cmd == 5 && kind == 2) { return Err(EINVAL); }
        if cmd != 5 && ((kind == 0 && f.flags() & O_ACCMODE == O_WRONLY) || (kind == 1 && f.flags() & O_ACCMODE == O_RDONLY)) { return Err(EBADF); }
        let base = match whence {
            0 => 0,
            1 => f.pos(),
            2 => match &f.kind {
                FdKind::Remote(ino, _) => remote::fstat(*ino)?.size,
                FdKind::Node(n) => t.vfs.nodes[*n].data.size() as u64,
                FdKind::Shm(object) => object.len(),
                _ => return Err(EBADF),
            },
            _ => return Err(EINVAL),
        };
        let range = Range::from_offsets(base, start, length).map_err(|_| EINVAL)?;
        Ok((file, Lock { owner: t.pid, range, write: kind == 1 }, kind == 2, f.kind.clone()))
    };
    let (file, lock, unlock, backing) = match prepare() { Ok(v) => v, Err(e) => return Action::Ret(-e) };
    if cmd == 5 {
        let conflict = FILE_LOCKS.lock().conflict(file, lock);
        let out = match t.mm.output_slice(arg, 32) { Ok(v) => v, Err(e) => return Action::Ret(-e) };
        if let Some(conflict) = conflict {
            out.fill(0);
            out[0..2].copy_from_slice(&(if conflict.write { 1i16 } else { 0i16 }).to_le_bytes());
            out[8..16].copy_from_slice(&(conflict.range.start as i64).to_le_bytes());
            out[16..24].copy_from_slice(&conflict.range.end.map(|end| (end - conflict.range.start) as i64).unwrap_or(0).to_le_bytes());
            out[24..28].copy_from_slice(&(conflict.owner as i32).to_le_bytes());
        } else { out[0..2].copy_from_slice(&2i16.to_le_bytes()); }
        return Action::Ret(0);
    }
    let result = FILE_LOCKS.lock().set(file, lock, unlock);
    match result {
        Ok(()) => Action::Ret(0),
        Err(Error::Conflict) if cmd == 7 => Action::Park(Wait::FileLock { file, lock, _file: backing }),
        Err(Error::Conflict) => Action::Ret(-EAGAIN),
        Err(Error::Full) => Action::Ret(-37),
        Err(Error::Invalid) => Action::Ret(-EINVAL),
    }
}

fn fcntl(t: &mut Task, fd: u64, cmd: u32, arg: u64) -> R {
    match cmd {
        F_DUPFD => dup_min(t, fd, arg, 0),
        F_DUPFD_CLOEXEC => {
            dup_min(t, fd, arg, O_CLOEXEC)
        }
        F_GETFD => Ok((t.fd(fd)?.flags() & O_CLOEXEC != 0) as i64),
        F_SETFD => {
            let f = t.fd_mut(fd)?;
            if arg as u32 & FD_CLOEXEC != 0 {
                f.or_flags(O_CLOEXEC);
            } else {
                f.and_flags(!O_CLOEXEC);
            }
            Ok(0)
        }
        F_GETFL => {
            let f = t.fd(fd)?;
            let fl = if let FdKind::Unix(socket) = &f.kind { (f.flags() & !O_NONBLOCK) | if socket.nonblocking() { O_NONBLOCK } else { 0 } } else { f.flags() };
            Ok((fl & !O_CLOEXEC) as i64)
        }
        F_SETFL => {
            if let FdKind::Unix(socket) = &t.fd(fd)?.kind { socket.set_nonblocking(arg as u32 & O_NONBLOCK != 0); }
            let f = t.fd_mut(fd)?;
            f.set_flags((f.flags() & (O_ACCMODE | O_CLOEXEC)) | (arg as u32 & (O_NONBLOCK | O_APPEND)));
            Ok(0)
        }
        _ => Ok(0),
    }
}

fn dup_min(t: &mut Task, fd: u64, min: u64, flags: u32) -> R {
    if min >= 1024 { return Err(EINVAL); }
    let slot = (min as usize..1024).find(|&i| t.fds.get(i).is_none_or(|f| f.is_none())).ok_or(EMFILE)?;
    dup(t, fd, Some(slot as u64), flags)
}

fn dup(t: &mut Task, fd: u64, to: Option<u64>, flags: u32) -> R {
    let f = t.fd(fd)?;
    if let Some(n) = to {
        if n >= 1024 { return Err(EBADF); }
        if n == fd { return Ok(n as i64); }
    }
    // The new descriptor shares the open file description (position, status flags), as on
    // Linux; close-on-exec is its own (dup: off; F_DUPFD_CLOEXEC, dup3(O_CLOEXEC): on).
    let new = f.dup(flags & O_CLOEXEC != 0);
    let kind = new.kind.clone();
    match kind {
        FdKind::Socket(s) => crate::net::socket_dup(t, s),
        FdKind::Local(p, e) => crate::local::retain(p, e),
        FdKind::Pipe(p, e) => crate::pipe::retain(p, e),
        FdKind::EventFd(i) => crate::eventfd::retain(i),
        _ => {}
    }
    match to {
        None => Ok(t.place_fd(new)? as i64),
        Some(n) => {
            if n == fd {
                return Ok(n as i64);
            }
            if n >= 1024 {
                return Err(EBADF);
            }
            while t.fds.len() <= n as usize {
                t.fds.push(None);
            }
            let _ = close(t, n);
            t.fds[n as usize] = Some(new);
            Ok(n as i64)
        }
    }
}

/// The node's online CPUs (at least one).
pub fn cpu_count() -> u64 {
    let mut n = 0;
    while n < 256 && prism_rt::sys::cpu_info(n as u32).is_some() {
        n += 1;
    }
    n.max(1)
}

fn ioctl(t: &mut Task, fd: u64, req: u64, arg: u64) -> R {
    let f = t.fd(fd)?;
    let kind = f.kind.clone();
    match (kind, req) {
        (FdKind::Console, TIOCGWINSZ) => {
            let s = t.mm.output_slice(arg, 8)?;
            s[0..2].copy_from_slice(&25u16.to_le_bytes());
            s[2..4].copy_from_slice(&80u16.to_le_bytes());
            s[4..8].fill(0);
            Ok(0)
        }
        (FdKind::Console, TCGETS) => {
            // TCGETS uses the kernel's 36-byte termios (NCCS=19), not libc's
            // larger struct. Writing 60 bytes corrupts glibc tcgetattr's stack.
            let s = t.mm.output_slice(arg, 36)?;
            s.fill(0);
            s[12..16].copy_from_slice(&0x8a3bu32.to_le_bytes()); // c_lflag: ICANON|ECHO|ISIG...
            Ok(0)
        }
        (FdKind::Socket(_) | FdKind::Unix(_) | FdKind::Local(..) | FdKind::Pipe(..), FIOASYNC) => Ok(0),
        (FdKind::Inotify(i), FIONREAD) => {
            t.mm.write_u32(arg, crate::inotify::readable(&i) as u32)?;
            Ok(0)
        }
        (FdKind::Pipe(p, _), FIONREAD) => {
            t.mm.write_u32(arg, crate::pipe::readable(p) as u32)?;
            Ok(0)
        }
        (FdKind::Unix(socket), FIONBIO) => {
            let on = u32::from_le_bytes(t.mm.slice(arg, 4)?.try_into().unwrap()) != 0;
            socket.set_nonblocking(on);
            Ok(0)
        }
        // Any other descriptor (sockets, pairs, pipes, eventfds, timerfds, files): the
        // flag lives on the descriptor, as fcntl(F_SETFL) sets it.
        (_, FIONBIO) => {
            let on = u32::from_le_bytes(t.mm.slice(arg, 4)?.try_into().unwrap()) != 0;
            let f = t.fd_mut(fd)?;
            if on {
                f.or_flags(O_NONBLOCK);
            } else {
                f.and_flags(!O_NONBLOCK);
            }
            Ok(0)
        }
        (_, FIOCLEX) | (_, FIONCLEX) => {
            let f = t.fd_mut(fd)?;
            if req == FIOCLEX {
                f.or_flags(O_CLOEXEC);
            } else {
                f.and_flags(!O_CLOEXEC);
            }
            Ok(0)
        }
        (FdKind::Socket(s), FIONREAD) => {
            let n = crate::net::readable_bytes(t, s);
            t.mm.write_u32(arg, n as u32)?;
            Ok(0)
        }
        (FdKind::Local(p, e), FIONREAD) => {
            t.mm.write_u32(arg, crate::local::readable(p, e) as u32)?;
            Ok(0)
        }
        (FdKind::Unix(socket), FIONREAD) => {
            let (p, e) = socket.end()?;
            t.mm.write_u32(arg, crate::local::readable(p, e) as u32)?;
            Ok(0)
        }
        (FdKind::Node(_), _) | (FdKind::Dir(_), _) => Err(ENOTTY),
        _ => Err(ENOTTY),
    }
}

fn sendfile(t: &mut Task, a: [u64; 6]) -> R {
    let (out_fd, in_fd, off_ptr, count) = (a[0], a[1], a[2], a[3]);
    let off = if off_ptr != 0 { Some(t.mm.read_u64(off_ptr)?) } else { None };
    let f = t.fd(in_fd)?;
    // A descriptor opened write-only gives nothing to read (Linux: EBADF; review 3, L14).
    if f.flags() & O_ACCMODE == O_WRONLY {
        return Err(EBADF);
    }
    let pos = off.unwrap_or(f.pos());
    // A store file to a socket goes frame to frame; a share file (sharefsd has no frame
    // read for this path) is copied through a buffer below, as nginx's sendfile of a clip.
    if let (FdKind::Remote(ino, _), Ok(FdKind::Socket(_))) = (&f.kind, t.fd(out_fd).map(|o| &o.kind))
        && !crate::share::is_share_ino(*ino)
    {
        let ino = *ino;
        let written = crate::net::sendfile_store(t, out_fd, ino, pos, count)?;
        if off_ptr != 0 {
            t.mm.write_u64(off_ptr, pos + written as u64)?;
        } else {
            t.fd_mut(in_fd)?.set_pos(pos + written as u64);
        }
        return Ok(written);
    }
    let chunk = match f.kind {
        FdKind::Node(n) => {
            // At most 64 KiB a call, as the store and share arms: a blocking sendfile that
            // finds the socket full parks and runs again when woken, and copied the whole
            // file each time (review 3, M7).
            let data = &t.vfs.nodes[n].data;
            let from = (pos as usize).min(data.len());
            let k = (data.len() - from).min(count as usize).min(64 * 1024);
            data[from..from + k].to_vec()
        }
        FdKind::Remote(ino, _) => {
            let mut buf = alloc::vec![0u8; (count as usize).min(64 * 1024)];
            let k = remote::read(ino, pos, &mut buf)?;
            buf.truncate(k);
            buf
        }
        FdKind::Shm(ref object) if !object.dir => {
            let mut buf = alloc::vec![0u8; (count as usize).min(1 << 20)];
            let k = object.read(pos, &mut buf);
            buf.truncate(k);
            buf
        }
        _ => return Err(EINVAL),
    };
    let written = node_write(t, out_fd, &chunk, None)?;
    if off_ptr != 0 {
        t.mm.write_u64(off_ptr, pos + written as u64)?;
    } else {
        t.fd_mut(in_fd)?.set_pos(pos + written as u64);
    }
    Ok(written)
}
