//! `linuxd`: the Linux ABI personality (spec Section 4.2, Milestone 4).
//!
//! `procd` creates a `FOREIGN_ABI` process whose supervisor endpoint is ours and asks us
//! to `EXEC` a static Linux ELF in it. From then on every `syscall` the process makes
//! arrives here as an IPC message carrying its registers; we answer with a return value,
//! new registers, a kill, or park the thread and finish the call later from the event
//! thread (`ForeignResume`).

#![no_std]
#![no_main]

extern crate alloc;

mod linux;
mod loader;
mod local;
mod mm;
mod net;
mod process;
mod remote;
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

use task::{Action, Fd, FdKind, LThread, Regs, Task, Wait};

prism_rt::entry!(main);

pub struct State {
    pub tasks: Vec<Option<Task>>,
    /// Next Linux pid/tid (one namespace, as on Linux).
    pub next_pid: u32,
}

static STATE: Mutex<State> = Mutex::new(State { tasks: Vec::new(), next_pid: 100 });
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
    STATE.lock().tasks.resize_with(mm::MAX_TASKS, || None);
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
    let va = mem::map_frame(frame, pages, Rights::READ).ok()?;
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
    let rootfs_cap = caps.get(3).copied();
    let (elf_len, rootfs_len, priority, trace) = (msg.word(0) as usize, msg.word(1) as usize, msg.word(2), msg.word(3) != 0);
    let mut scratch = [0u8; 1024];
    let n = msg.bytes_at(4, &mut scratch);
    let mut fields = scratch[..n].split(|&b| b == 0).map(|f| String::from(core::str::from_utf8(f).unwrap_or("")));
    let argc: usize = fields.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let argv: Vec<String> = fields.by_ref().take(argc).collect();
    let envp: Vec<String> = fields.filter(|s| !s.is_empty()).collect();
    let name = argv.first().cloned().unwrap_or_else(|| String::from("linux"));

    let elf = take_frame(elf_cap, elf_len).ok_or("cannot map the ELF frame")?;
    let rootfs = rootfs_cap.and_then(|c| take_frame(c, rootfs_len));

    let mut st = STATE.lock();
    reclaim_dead(&mut st);
    let slot = st.tasks.iter().position(|t| t.is_none()).ok_or("too many Linux processes")?;
    let kpid = thread::process_kernel_pid(process).map_err(|e| alloc::format!("process pid: {e:?}"))?;
    let pid = st.next_pid;
    st.next_pid += 1;

    let mut vfs = vfs::Vfs::new();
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
        name: name.clone(),
        process,
        console,
        mm: m,
        vfs,
        fds,
        cwd,
        umask: 0o022,
        threads: alloc::vec![LThread { index, tid: pid, cap: tcap, clear_child_tid: 0, wait: None, regs: Regs::default() }],
        exited: false,
        exit_code: 0,
        exit_signal: 0,
        sigmask: 0,
        sigactions: alloc::vec![[0u64; 4]; linux::NSIG],
        sockets: Vec::new(),
        epolls: Vec::new(),
        eventfds: Vec::new(),
        trace,
        syscalls: 0,
        priority,
        children: Vec::new(),
        zombies: Vec::new(),
        exe: Arc::new(elf),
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

/// A task ended: `how` is "exited" (exit/exit_group), "faulted", "signalled" (kill from a
/// Linux process) or "killed" (its kernel process died behind our back, e.g. `kill` on the
/// shell). Its parent gets the wait status; its children are orphaned, or taken down with it
/// when it was killed from outside, so `kill nginx` ends the workers too.
pub fn finish(st: &mut State, slot: usize, how: &str) {
    let Some(mut t) = st.tasks[slot].take() else { return };
    if how == "killed" && t.exit_signal == 0 {
        t.exit_signal = process::SIGKILL;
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
    if let Some(p) = st.tasks.iter_mut().flatten().find(|p| p.pid == t.ppid) {
        p.children.retain(|&c| c != t.pid);
        p.zombies.push((t.pid, status));
        kick();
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

fn handle_syscall(msg: &ipc::Reply) -> ipc::Message<'static> {
    let badge = msg.badge();
    let (kpid, index) = (badge >> 16, (badge & 0xFFFF) as u32);
    let mut regs = Regs::from_msg(msg);
    let mut st = STATE.lock();
    let Some(slot) = st.tasks.iter().position(|t| t.as_ref().is_some_and(|t| t.kpid == kpid)) else {
        dprintln!("linuxd: syscall from unknown process {kpid}; killed");
        return ipc::Message::new(REPLY_KILL);
    };
    let t = st.tasks[slot].as_mut().unwrap();
    let Some(ti) = t.thread_by_index(index) else {
        dprintln!("linuxd: {}: syscall from unknown thread {index}; killed", t.name);
        return ipc::Message::new(REPLY_KILL);
    };
    let act = if process::handles(regs.nr()) {
        process::dispatch(&mut st, slot, ti, &mut regs)
    } else {
        sys::dispatch(st.tasks[slot].as_mut().unwrap(), ti, &mut regs)
    };
    let t = st.tasks[slot].as_mut().unwrap();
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

fn handle_fault(msg: &ipc::Reply) -> ipc::Message<'static> {
    let badge = msg.badge();
    let kpid = badge >> 16;
    let (vector, code, addr, rip) = (msg.word(FAULT_VECTOR), msg.word(FAULT_CODE), msg.word(FAULT_ADDR), msg.word(R_RIP));
    let mut st = STATE.lock();
    if let Some(slot) = st.tasks.iter().position(|t| t.as_ref().is_some_and(|t| t.kpid == kpid)) {
        let t = st.tasks[slot].as_mut().unwrap();
        let what = match vector {
            14 => "segmentation fault",
            13 => "general protection fault",
            6 => "illegal instruction",
            0 => "divide error",
            _ => "fault",
        };
        let line = alloc::format!("{}: {what} at {rip:#x} (addr {addr:#x}, err {code:#x})\n", t.name);
        sys::console_write(t.console, line.as_bytes());
        dprintln!("linuxd: {}", line.trim_end());
        t.exited = true;
        t.exit_code = 128 + 11;
        t.exit_signal = process::SIGSEGV;
        finish(&mut st, slot, "faulted");
    }
    ipc::Message::new(REPLY_KILL)
}

fn serve(ep: CapSlot) -> ! {
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        let reply = match msg.label() {
            SYSCALL => handle_syscall(&msg),
            FAULT => handle_fault(&msg),
            proto::EXEC => match exec(&msg) {
                Ok(pid) => ipc::Message::new(0).word(pid as u64),
                Err(e) => {
                    dprintln!("linuxd: exec failed: {e}");
                    ipc::Message::new(1).bytes(e.as_bytes())
                }
            },
            proto::LIST => {
                let st = STATE.lock();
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
    }
}

// --- the event thread: timers, console input, network readiness ------------------------------

fn resume_with(capslot: CapSlot, v: i64) {
    let _ = ipc::Message::new(REPLY_RETURN).word(v as u64);
    if let Err(e) = thread::foreign_resume(capslot) {
        dprintln!("linuxd: resume failed: {e:?}");
    }
}

extern "C" fn event_thread(ntf: u64) -> ! {
    let ntf = ntf as CapSlot;
    loop {
        let _ = ipc::wait(ntf);
        let now = sys::now_us();
        let mut next = u64::MAX;
        let mut st = STATE.lock();
        let mut any_task = false;
        for slot in 0..st.tasks.len() {
            let Some(t) = st.tasks[slot].as_mut() else { continue };
            any_task = true;
            for ti in 0..t.threads.len() {
                let Some(w) = t.threads[ti].wait.clone() else { continue };
                let track = |d: Option<u64>, next: &mut u64| {
                    if let Some(d) = d {
                        *next = (*next).min(d);
                    }
                };
                let result: Option<i64> = match w {
                    Wait::Sleep(d) => {
                        if now >= d {
                            Some(0)
                        } else {
                            track(Some(d), &mut next);
                            None
                        }
                    }
                    Wait::Stdin { buf, len } => match sys::console_read(t.console, len as usize) {
                        Some(data) if !data.is_empty() => {
                            let _ = t.mm.write_bytes(buf, &data);
                            Some(data.len() as i64)
                        }
                        _ => {
                            track(Some(now + 50_000), &mut next);
                            None
                        }
                    },
                    Wait::Futex { deadline, .. } => {
                        if deadline.is_some_and(|d| now >= d) {
                            Some(-linux::ETIMEDOUT)
                        } else {
                            track(deadline, &mut next);
                            None
                        }
                    }
                    Wait::Socket { .. } | Wait::Epoll { .. } | Wait::Poll { .. } => {
                        let (r, d) = net::check_wait(t, ti, &w, now);
                        track(d, &mut next);
                        r
                    }
                    Wait::Child => {
                        let a = t.threads[ti].regs.args();
                        match process::wait4(t, a) {
                            Action::Ret(v) => Some(v),
                            _ => None,
                        }
                    }
                };
                if let Some(v) = result {
                    t.threads[ti].wait = None;
                    resume_with(t.threads[ti].cap, v);
                }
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
