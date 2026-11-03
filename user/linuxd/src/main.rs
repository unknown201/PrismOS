//! `linuxd`: the Linux ABI personality (spec Section 4.2, Milestone 4).
//!
//! `procd` creates a `FOREIGN_ABI` process whose supervisor endpoint is ours and asks us
//! to `EXEC` a static Linux ELF in it. From then on every `syscall` the process makes
//! arrives here as an IPC message carrying its registers; we answer with a return value,
//! new registers, a kill, or park the thread and finish the call later from the event
//! thread (`ForeignResume`). Signals ride on the same replies (`signal.rs`).

#![no_std]
#![no_main]

extern crate alloc;

mod linux;
mod loader;
mod local;
mod migrate;
mod mm;
mod net;
mod pipe;
mod process;
mod remote;
mod signal;
mod sys;
mod task;
mod vfs;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use prism_abi::foreign::*;
use prism_abi::{CapSlot, Rights, linux as proto, slots};
use prism_rt::{cap, dprintln, ipc, mem, thread};
use spin::Mutex;

use signal::{Delivered, SigInfo};
use task::{Action, Fd, FdKind, LThread, Regs, Task, Timer, Wait};

prism_rt::entry!(main);

pub struct State {
    pub tasks: Vec<Option<Task>>,
    /// Next Linux pid/tid (one namespace, as on Linux).
    pub next_pid: u32,
}

static STATE: Mutex<State> = Mutex::new(State { tasks: Vec::new(), next_pid: 100 });

/// The task table. Syscall handlers hold it across IPC calls to other services (fsd, netd,
/// the console), so a contender yields the CPU instead of spinning: a spinning thread at
/// the services' priority would starve the very service the holder is waiting for and turn
/// a millisecond write into seconds.
fn lock_state() -> spin::MutexGuard<'static, State> {
    loop {
        if let Some(g) = STATE.try_lock() {
            return g;
        }
        prism_rt::sys::yield_now();
    }
}
static EVENT_NTF: AtomicU32 = AtomicU32::new(0);
/// Notification bits: a kick from the main loop, or a readiness change from netd.
pub const BIT_KICK: u64 = 1;
pub const BIT_NET: u64 = 2;

pub fn event_ntf() -> CapSlot {
    EVENT_NTF.load(Ordering::Relaxed)
}

/// Wake the event thread (something parked or a wake-up condition changed).
pub fn kick() {
    let _ = ipc::signal(event_ntf(), BIT_KICK);
}

fn main(_arg: u64) {
    lock_state().tasks.resize_with(mm::MAX_TASKS, || None);
    let ntf = ipc::notification_create().expect("event notification");
    EVENT_NTF.store(ntf, Ordering::Relaxed);
    thread::spawn(event_thread, ntf as u64).expect("event thread");
    net::init();
    dprintln!("linuxd: up (Linux x86_64 personality, build {})", option_env!("PRISM_BUILD").unwrap_or("dev"));
    serve(slots::ARG0);
}

// --- EXEC ---------------------------------------------------------------------------------

/// Copy a frame's contents out and drop the capability.
fn take_frame(frame: CapSlot, len: usize) -> Option<Vec<u8>> {
    let pages = (len as u64).div_ceil(4096).max(1);
    let va = match mem::map_frame(frame, pages, Rights::READ) {
        Ok(va) => va,
        Err(e) => {
            dprintln!("linuxd: mapping a {len}-byte frame failed: {e:?}");
            return None;
        }
    };
    // SAFETY: pages read-only pages mapped at va holding len bytes.
    let data = unsafe { core::slice::from_raw_parts(va as *const u8, len) }.to_vec();
    let _ = mem::unmap_from(0, va, pages);
    let _ = cap::delete(frame);
    Some(data)
}

fn exec(msg: &ipc::Reply) -> Result<u32, String> {
    let caps = msg.caps().to_vec();
    if caps.len() < 3 {
        return Err(String::from("EXEC needs process, console and ELF capabilities"));
    }
    let (process, console, elf_cap) = (caps[0], caps[1], caps[2]);
    let (elf_len, rootfs_len, priority, flags, owner) = (msg.word(0) as usize, msg.word(1) as usize, msg.word(2), msg.word(3), msg.word(4));
    let trace = flags & prism_abi::linux::EXEC_TRACE != 0;
    let rootfs_cap = if rootfs_len > 0 { caps.get(3).copied() } else { None };
    let net_cap = if flags & prism_abi::linux::EXEC_NET != 0 { caps.get(3 + rootfs_cap.is_some() as usize).copied() } else { None };
    let mut scratch = [0u8; 1024];
    let n = msg.bytes_at(5, &mut scratch);
    let mut fields = scratch[..n].split(|&b| b == 0).map(|f| String::from(core::str::from_utf8(f).unwrap_or("")));
    let argc: usize = fields.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let argv: Vec<String> = fields.by_ref().take(argc).collect();
    let (mounts, envp): (Vec<String>, Vec<String>) = fields.filter(|s| !s.is_empty()).partition(|s| s.starts_with("mount="));
    let mounts: Vec<(String, String)> = mounts
        .iter()
        .filter_map(|m| m.strip_prefix("mount=").and_then(|m| m.split_once('=')).map(|(l, f)| (String::from(l), String::from(f))))
        .collect();
    let name = argv.first().cloned().unwrap_or_else(|| String::from("linux"));
    // The store folders the manifest maps (not tag queries) exist before the program looks
    // (where its owner may make them).
    remote::act_as(owner);
    for (_, target) in &mounts {
        let folder = target.split_whitespace().next().unwrap_or("");
        if !folder.starts_with('?') && folder != "/" {
            remote::ensure_folder(folder);
        }
    }

    let elf = take_frame(elf_cap, elf_len).ok_or_else(|| {
        let kinds: Vec<String> = caps.iter().map(|&c| alloc::format!("{:?}", cap::identify(c).map(|(k, _)| k))).collect();
        alloc::format!("cannot map the ELF frame ({} bytes; caps {})", elf_len, kinds.join(", "))
    })?;
    let rootfs = rootfs_cap.and_then(|c| take_frame(c, rootfs_len));

    let mut st = lock_state();
    reclaim_dead(&mut st);
    let slot = st.tasks.iter().position(|t| t.is_none()).ok_or("too many Linux processes")?;
    let kpid = thread::process_kernel_pid(process).map_err(|e| alloc::format!("process pid: {e:?}"))?;
    let pid = st.next_pid;
    st.next_pid += 1;

    let mut vfs = vfs::Vfs::with_mounts(&mounts);
    if let Some(tar) = &rootfs {
        let files = vfs.load_tar(tar);
        if trace {
            dprintln!("linuxd: {name}: rootfs with {files} files");
        }
    }
    let mut m = mm::Mm::new(slot, process);
    let mut random = [0u8; 16];
    sys::fill_random(&mut random);
    let loaded = loader::load(&mut m, &elf, &argv, &envp, &random)?;
    let priority = priority.clamp(1, 11);
    let (tcap, index) = process::new_thread(process, loaded.entry, loaded.rsp, priority).map_err(|e| alloc::format!("thread: errno {e}"))?;

    let mut fds = Vec::new();
    for _ in 0..3 {
        fds.push(Some(Fd { kind: FdKind::Console, flags: 0, pos: 0 }));
    }
    let cwd = vfs.lookup("/").unwrap_or(vfs::ROOT);
    st.tasks[slot] = Some(Task {
        kpid,
        pid,
        ppid: 1,
        pgid: pid,
        sid: pid,
        name: name.clone(),
        process,
        console,
        net: net_cap.unwrap_or(0),
        mm: m,
        vfs,
        fds,
        cwd,
        umask: 0o022,
        threads: alloc::vec![LThread::new(index, pid, tcap, 0)],
        exited: false,
        exit_code: 0,
        exit_signal: 0,
        sigactions: alloc::vec![[0u64; 4]; linux::NSIG],
        pending: Vec::new(),
        itimer: Timer::default(),
        timerfds: Vec::new(),
        sockets: Vec::new(),
        epolls: Vec::new(),
        eventfds: Vec::new(),
        trace,
        exporting: false,
        syscalls: 0,
        priority,
        children: Vec::new(),
        zombies: Vec::new(),
        exe: Arc::new(elf),
        owner,
    });
    drop(st);
    thread::start(tcap).map_err(|e| alloc::format!("start: {e:?}"))?;
    if trace {
        dprintln!("linuxd: {name}: started pid {pid} (kernel pid {kpid}) entry {:#x} rsp {:#x}", loaded.entry, loaded.rsp);
    }
    Ok(pid)
}

/// Tasks whose process died behind our back (killed through `procd`) are released.
fn reclaim_dead(st: &mut State) {
    for slot in 0..st.tasks.len() {
        let dead = match &st.tasks[slot] {
            Some(t) => thread::process_info(t.process).map(|(threads, _)| threads == 0).unwrap_or(true),
            None => false,
        };
        if dead {
            finish(st, slot, "killed");
        }
    }
}

/// End a task with signal `sig` (its default action, or SIGKILL): destroy the kernel process
/// and account for it.
pub fn terminate(st: &mut State, slot: usize, sig: u64) {
    if let Some(t) = st.tasks[slot].as_mut() {
        t.exited = true;
        t.exit_signal = sig as i32;
        let _ = thread::process_destroy(t.process);
        finish(st, slot, "signalled");
    }
}

/// A task ended: `how` is "exited" (exit/exit_group), "faulted", "signalled" (a signal's
/// default action) or "killed" (its kernel process died behind our back, e.g. `kill` on the
/// shell). Its parent gets the wait status and SIGCHLD; its children are orphaned, or taken
/// down with it when it was killed from outside, so `kill nginx` ends the workers too.
pub fn finish(st: &mut State, slot: usize, how: &str) {
    let Some(mut t) = st.tasks[slot].take() else { return };
    if how == "killed" && t.exit_signal == 0 {
        t.exit_signal = signal::SIGKILL as i32;
    }
    if t.trace || how != "exited" {
        dprintln!("linuxd: {} pid {} {how} (code {}, signal {}, {} syscalls)", t.name, t.pid, t.exit_code, t.exit_signal, t.syscalls);
    }
    if t.threads.len() > 1 || how == "signalled" {
        // exit_group with other threads alive: take the whole process down.
        let _ = thread::process_destroy(t.process);
    }
    t.release();
    let child_slots: Vec<usize> = (0..st.tasks.len()).filter(|&i| st.tasks[i].as_ref().is_some_and(|c| c.ppid == t.pid)).collect();
    for cs in child_slots {
        let c = st.tasks[cs].as_mut().unwrap();
        if how == "killed" {
            let _ = thread::process_destroy(c.process);
            finish(st, cs, "killed");
        } else {
            c.ppid = 1;
        }
    }
    let status = if t.exit_signal != 0 { t.exit_signal } else { (t.exit_code & 0xff) << 8 };
    let Some(ps) = st.tasks.iter().position(|p| p.as_ref().is_some_and(|p| p.pid == t.ppid)) else { return };
    let p = st.tasks[ps].as_mut().unwrap();
    p.children.retain(|&(c, _)| c != t.pid);
    // A parent that ignores SIGCHLD (or asks for SA_NOCLDWAIT) does not collect children.
    let reaps = p.sigactions[signal::SIGCHLD as usize][0] != signal::SIG_IGN && signal::flags(p, signal::SIGCHLD) & signal::SA_NOCLDWAIT == 0;
    if reaps {
        p.zombies.push((t.pid, t.pgid, status));
        kick();
    }
    let info = SigInfo {
        code: if t.exit_signal != 0 { signal::CLD_KILLED } else { signal::CLD_EXITED },
        pid: t.pid,
        status: if t.exit_signal != 0 { t.exit_signal } else { t.exit_code & 0xff },
        addr: 0,
    };
    if let signal::Outcome::Terminate(sig) = signal::send(p, None, signal::SIGCHLD, info) {
        terminate(st, ps, sig);
    }
}

// --- the supervisor loop ----------------------------------------------------------------------

fn reply_for(act: &Action, regs: &Regs) -> ipc::Message<'static> {
    match act {
        Action::Ret(v) => ipc::Message::new(REPLY_RETURN).word(*v as u64),
        Action::Regs => {
            let mut m = ipc::Message::new(REPLY_REGISTERS);
            for w in regs.0 {
                m = m.word(w);
            }
            m
        }
        Action::Kill => ipc::Message::new(REPLY_KILL),
        Action::Park(_) => ipc::Message::new(REPLY_PARK),
    }
}

/// Before thread `ti` returns to user mode: take a pending signal, if one is deliverable.
/// `act` is how its syscall ended; the returned action is what the reply carries.
fn with_signals(t: &mut Task, ti: usize, regs: &mut Regs, act: Action) -> Action {
    let interrupted = match &act {
        Action::Ret(v) => {
            regs.0[R_RAX] = *v as u64;
            None
        }
        Action::Regs => None,
        Action::Park(w) => Some(signal::Interrupted::for_wait(regs, w)),
        Action::Kill => return act,
    };
    match signal::deliver(t, ti, regs, interrupted) {
        Delivered::None => act,
        Delivered::Frame => Action::Regs,
        Delivered::Terminate(sig) => {
            t.exited = true;
            t.exit_signal = sig as i32;
            Action::Kill
        }
    }
}

fn handle_syscall(msg: &ipc::Reply) -> ipc::Message<'static> {
    let badge = msg.badge();
    let (kpid, index) = (badge >> 16, (badge & 0xFFFF) as u32);
    let mut regs = Regs::from_msg(msg);
    let mut st = lock_state();
    let Some(slot) = st.tasks.iter().position(|t| t.as_ref().is_some_and(|t| t.kpid == kpid)) else {
        dprintln!("linuxd: syscall from unknown process {kpid}; killed");
        return ipc::Message::new(REPLY_KILL);
    };
    let t = st.tasks[slot].as_mut().unwrap();
    let Some(ti) = t.thread_by_index(index) else {
        dprintln!("linuxd: {}: syscall from unknown thread {index}; killed", t.name);
        return ipc::Message::new(REPLY_KILL);
    };
    t.threads[ti].in_syscall = true;
    remote::act_as(t.owner);
    let act = if process::handles(regs.nr()) {
        process::dispatch(&mut st, slot, ti, &mut regs)
    } else {
        sys::dispatch(st.tasks[slot].as_mut().unwrap(), ti, &mut regs)
    };
    // The task may be gone (a signal sent to itself ended it) or the thread may have left.
    let Some(t) = st.tasks[slot].as_mut() else { return ipc::Message::new(REPLY_KILL) };
    let Some(ti) = t.thread_by_index(index) else { return ipc::Message::new(REPLY_KILL) };
    let act = with_signals(t, ti, &mut regs, act);
    t.threads[ti].in_syscall = false;
    match &act {
        Action::Park(w) => {
            t.threads[ti].wait = Some(w.clone());
            t.threads[ti].regs = regs;
            kick();
        }
        Action::Kill => {
            if t.exited {
                let how = if t.exit_signal != 0 { "signalled" } else { "exited" };
                finish(&mut st, slot, how);
            } else {
                process::thread_exit(t, ti);
            }
        }
        _ => {}
    }
    reply_for(&act, &regs)
}

/// The kernel interrupted a running thread for us (`ForeignInterrupt`): deliver what is
/// pending, or let it continue unchanged.
fn handle_interrupt(msg: &ipc::Reply) -> ipc::Message<'static> {
    let badge = msg.badge();
    let (kpid, index) = (badge >> 16, (badge & 0xFFFF) as u32);
    let mut regs = Regs::from_msg(msg);
    let mut st = lock_state();
    let Some(slot) = st.tasks.iter().position(|t| t.as_ref().is_some_and(|t| t.kpid == kpid)) else { return ipc::Message::new(REPLY_KILL) };
    let t = st.tasks[slot].as_mut().unwrap();
    let Some(ti) = t.thread_by_index(index) else { return ipc::Message::new(REPLY_KILL) };
    let act = with_signals(t, ti, &mut regs, Action::Regs);
    if matches!(act, Action::Kill) {
        finish(&mut st, slot, "signalled");
    }
    reply_for(&act, &regs)
}

fn handle_fault(msg: &ipc::Reply) -> ipc::Message<'static> {
    let badge = msg.badge();
    let (kpid, index) = (badge >> 16, (badge & 0xFFFF) as u32);
    let (vector, code, addr, rip) = (msg.word(FAULT_VECTOR), msg.word(FAULT_CODE), msg.word(FAULT_ADDR), msg.word(R_RIP));
    let mut regs = Regs::from_msg(msg);
    let mut st = lock_state();
    if let Some(slot) = st.tasks.iter().position(|t| t.as_ref().is_some_and(|t| t.kpid == kpid)) {
        let t = st.tasks[slot].as_mut().unwrap();
        let (what, sig) = match vector {
            14 => ("segmentation fault", signal::SIGSEGV),
            13 => ("general protection fault", signal::SIGSEGV),
            6 => ("illegal instruction", signal::SIGILL),
            0 | 16 | 19 => ("arithmetic fault", signal::SIGFPE),
            17 => ("alignment fault", signal::SIGBUS),
            _ => ("fault", signal::SIGSEGV),
        };
        // A handler for the fault's signal gets the registers of the faulting instruction.
        if let Some(ti) = t.thread_by_index(index)
            && signal::has_handler(t, sig)
        {
            t.threads[ti].pending.push((sig, SigInfo { code: signal::SEGV_MAPERR, pid: 0, status: 0, addr }));
            if let Delivered::Frame = signal::deliver(t, ti, &mut regs, None) {
                if t.trace {
                    dprintln!("linuxd: {}: {what} at {rip:#x} (addr {addr:#x}) delivered as signal {sig}", t.name);
                }
                return reply_for(&Action::Regs, &regs);
            }
        }
        let line = alloc::format!("{}: {what} at {rip:#x} (addr {addr:#x}, err {code:#x})\n", t.name);
        sys::console_write(t.console, line.as_bytes());
        dprintln!("linuxd: {}", line.trim_end());
        t.exited = true;
        t.exit_code = 128 + sig as i32;
        t.exit_signal = sig as i32;
        finish(&mut st, slot, "faulted");
    }
    ipc::Message::new(REPLY_KILL)
}

fn serve(ep: CapSlot) -> ! {
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        // Capabilities handed out with the reply: ours go once it carried a copy.
        let mut handed: Vec<CapSlot> = Vec::new();
        let reply = match msg.label() {
            proto::EXPORT => {
                let r = migrate::export(&mut lock_state(), msg.word(0));
                match r {
                    Ok(blob) => match mem::alloc_mapped((blob.len() as u64).div_ceil(4096).max(1)) {
                        Ok((frame, va)) => {
                            // SAFETY: the frame was just mapped with room for the blob.
                            unsafe { core::ptr::copy_nonoverlapping(blob.as_ptr(), va as *mut u8, blob.len()) };
                            let _ = mem::unmap_from(0, va, (blob.len() as u64).div_ceil(4096).max(1));
                            handed.push(frame);
                            ipc::Message::new(0).word(blob.len() as u64).cap(frame)
                        }
                        Err(e) => {
                            migrate::export_end(&mut lock_state(), msg.word(0), false);
                            ipc::Message::new(1).bytes(alloc::format!("blob frame: {e:?}").as_bytes())
                        }
                    },
                    Err(e) if e.starts_with("busy") => ipc::Message::new(2),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            proto::EXPORT_END => {
                let found = migrate::export_end(&mut lock_state(), msg.word(0), msg.word(1) != 0);
                ipc::Message::new(if found { 0 } else { 1 })
            }
            proto::IMPORT => {
                let (len, flags) = (msg.word(0) as usize, msg.word(1));
                let caps = msg.caps().to_vec();
                let net = if flags & proto::EXEC_NET != 0 { caps.get(2).copied().unwrap_or(0) } else { 0 };
                let r = match (caps.first(), caps.get(1)) {
                    (Some(&frame), Some(&console)) => match take_frame(frame, len) {
                        Some(blob) => migrate::import(&mut lock_state(), &blob, console, net),
                        None => Err(String::from("cannot map the blob")),
                    },
                    _ => Err(String::from("IMPORT needs the blob and a console")),
                };
                for c in caps.iter().skip(1) {
                    let _ = cap::delete(*c);
                }
                match r {
                    Ok((pid, process)) => {
                        handed.push(process);
                        ipc::Message::new(0).word(pid as u64).cap(process)
                    }
                    Err(e) => {
                        dprintln!("linuxd: import failed: {e}");
                        ipc::Message::new(1).bytes(e.as_bytes())
                    }
                }
            }
            SYSCALL => handle_syscall(&msg),
            INTERRUPT => handle_interrupt(&msg),
            FAULT => handle_fault(&msg),
            proto::EXEC => match exec(&msg) {
                Ok(pid) => ipc::Message::new(0).word(pid as u64),
                Err(e) => {
                    dprintln!("linuxd: exec failed: {e}");
                    ipc::Message::new(1).bytes(e.as_bytes())
                }
            },
            proto::LIST => {
                let st = lock_state();
                let mut m = ipc::Message::new(0);
                let mut text = String::new();
                for t in st.tasks.iter().flatten() {
                    // One line per task: name pid ppid kernel-pid threads fds pages syscalls.
                    text.push_str(&alloc::format!("{} {} {} {} {} {} {} {}\n", t.name.rsplit('/').next().unwrap_or("?"), t.pid, t.ppid, t.kpid, t.threads.len(), t.fds.iter().flatten().count(), t.mm.mapped_pages(), t.syscalls));
                }
                m = m.bytes(text.as_bytes());
                m
            }
            other => {
                dprintln!("linuxd: unknown request {other}");
                ipc::Message::new(1)
            }
        };
        // A reply to a thread that died meanwhile fails; fall back to a plain receive.
        msg = match reply.reply_recv(ep) {
            Ok(m) => m,
            Err(_) => ipc::recv(ep).expect("recv"),
        };
        for c in handed {
            let _ = cap::delete(c);
        }
    }
}

// --- resuming parked threads --------------------------------------------------------------------

/// Resume a parked thread with full registers (a signal frame, or a result with a frame on top).
pub fn resume_regs(capslot: CapSlot, regs: &Regs) {
    let mut m = ipc::Message::new(REPLY_REGISTERS);
    for w in regs.0 {
        m = m.word(w);
    }
    let _ = m;
    if let Err(e) = thread::foreign_resume(capslot) {
        dprintln!("linuxd: resume failed: {e:?}");
    }
}

/// A parked syscall of thread `ti` finished with `v`: resume the thread, through a signal
/// handler first when one is due. The caller has cleared `wait`.
pub fn resume_thread(t: &mut Task, ti: usize, v: i64) {
    let mut regs = t.threads[ti].regs;
    regs.0[R_RAX] = v as u64;
    match signal::deliver(t, ti, &mut regs, None) {
        Delivered::Frame => resume_regs(t.threads[ti].cap, &regs),
        Delivered::Terminate(sig) => {
            // The default action ends the process; `reclaim_dead` accounts for it.
            t.exited = true;
            t.exit_signal = sig as i32;
            let _ = thread::process_destroy(t.process);
        }
        Delivered::None => {
            let _ = ipc::Message::new(REPLY_RETURN).word(v as u64);
            if let Err(e) = thread::foreign_resume(t.threads[ti].cap) {
                dprintln!("linuxd: resume failed: {e:?}");
            }
        }
    }
}

/// Can thread `ti`'s wait complete now? Returns the syscall result if so; `next` collects the
/// earliest deadline to wake for otherwise.
pub fn check_thread(t: &mut Task, ti: usize, now: u64) -> Option<i64> {
    let mut unused = u64::MAX;
    check_thread_next(t, ti, now, &mut unused)
}

fn check_thread_next(t: &mut Task, ti: usize, now: u64, next: &mut u64) -> Option<i64> {
    let w = t.threads[ti].wait.clone()?;
    let track = |d: Option<u64>, next: &mut u64| {
        if let Some(d) = d {
            *next = (*next).min(d);
        }
    };
    match w {
        Wait::Sleep(d) => {
            if now >= d {
                Some(0)
            } else {
                track(Some(d), next);
                None
            }
        }
        Wait::Stdin { buf, len } => match sys::console_read(t.console, len as usize) {
            Some(data) if !data.is_empty() => {
                let _ = t.mm.write_bytes(buf, &data);
                Some(data.len() as i64)
            }
            _ => {
                track(Some(now + 50_000), next);
                None
            }
        },
        Wait::Futex { deadline, .. } => {
            if deadline.is_some_and(|d| now >= d) {
                Some(-linux::ETIMEDOUT)
            } else {
                track(deadline, next);
                None
            }
        }
        Wait::Socket { .. } | Wait::Epoll { .. } | Wait::Poll { .. } => {
            let (r, d) = net::check_wait(t, ti, &w, now);
            track(d, next);
            r
        }
        Wait::Child => {
            let a = t.threads[ti].regs.args();
            match process::wait4(t, a) {
                Action::Ret(v) => Some(v),
                _ => None,
            }
        }
        Wait::Suspend { .. } => None,
        Wait::Sigset { set, info, deadline } => {
            if let Some((sig, si)) = signal::dequeue_from_set(t, ti, set) {
                if info != 0 {
                    let _ = signal::write_siginfo(t, info, sig, &si);
                }
                Some(sig as i64)
            } else if deadline.is_some_and(|d| now >= d) {
                Some(-linux::EAGAIN)
            } else {
                track(deadline, next);
                None
            }
        }
    }
}

/// Interval timers of a task: fire what is due (SIGALRM, timerfd expirations) and report the
/// next deadline. Returns the signal to terminate with when SIGALRM's default action applies.
fn check_timers(t: &mut Task, now: u64, next: &mut u64) -> Option<u64> {
    let mut term = None;
    if let Some(d) = t.itimer.deadline {
        if now >= d {
            t.itimer.deadline = if t.itimer.interval > 0 { Some(d + t.itimer.interval) } else { None };
            if let signal::Outcome::Terminate(sig) = signal::send(t, None, signal::SIGALRM, SigInfo { code: signal::SI_KERNEL, ..SigInfo::default() }) {
                term = Some(sig);
            }
        }
        if let Some(d) = t.itimer.deadline {
            *next = (*next).min(d);
        }
    }
    let mut fired = false;
    for tf in t.timerfds.iter_mut() {
        if let Some(d) = tf.deadline {
            if now >= d {
                fired = true;
                if let Some(elapsed) = (now - d).checked_div(tf.interval) {
                    let periods = elapsed + 1;
                    tf.expirations += periods;
                    tf.deadline = Some(d + periods * tf.interval);
                } else {
                    tf.expirations += 1;
                    tf.deadline = None;
                }
            }
            if let Some(d) = tf.deadline {
                *next = (*next).min(d);
            }
        }
    }
    if fired {
        kick();
    }
    term
}

extern "C" fn event_thread(ntf: u64) -> ! {
    let ntf = ntf as CapSlot;
    loop {
        let _ = ipc::wait(ntf);
        let now = sys::now_us();
        let mut next = u64::MAX;
        let mut st = lock_state();
        let mut any_task = false;
        for slot in 0..st.tasks.len() {
            if st.tasks[slot].is_none() {
                continue;
            }
            any_task = true;
            // On its way to another node: nothing here wakes it.
            if st.tasks[slot].as_ref().unwrap().exporting {
                continue;
            }
            if let Some(sig) = check_timers(st.tasks[slot].as_mut().unwrap(), now, &mut next) {
                terminate(&mut st, slot, sig);
                continue;
            }
            let t = st.tasks[slot].as_mut().unwrap();
            remote::act_as(t.owner);
            let mut ti = 0;
            while ti < t.threads.len() {
                if let Some(v) = check_thread_next(t, ti, now, &mut next) {
                    t.threads[ti].wait = None;
                    resume_thread(t, ti, v);
                }
                ti += 1;
            }
        }
        if any_task {
            // Reclaim processes killed behind our back, once a second.
            next = next.min(now + 1_000_000);
            reclaim_dead(&mut st);
        }
        drop(st);
        if next != u64::MAX {
            let ms = (next.saturating_sub(now)).div_ceil(1000).max(1);
            let _ = ipc::timer_set(ntf, ms, 1);
        }
    }
}
