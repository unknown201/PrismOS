//! Processes and threads (spec Section 4.2): `clone` threads, `fork`, `execve`, `wait4`
//! and `kill`.
//!
//! A Linux thread is another kernel thread of the same `FOREIGN_ABI` process: we create it
//! suspended, load the parent's registers into it with `ForeignResume` and start it. A
//! forked child is a new `FOREIGN_ABI` process supervised by us, with a copy of the
//! parent's memory and a snapshot of its descriptor table. Children stay inside the
//! personality: `procd` sees only the program it started, and killing that program takes
//! its descendants down with it.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use prism_abi::foreign::*;
use prism_abi::{CapSlot, ProcFlags, Rights, slots};
use prism_rt::{cap, dprintln, ipc, mem, thread};

use crate::linux::*;
use crate::task::{Action, LThread, Regs, Task, Wait};
use crate::{State, finish, loader, net, remote, sys};

// clone(2)
const CLONE_VM: u64 = 0x100;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_SETTLS: u64 = 0x8_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;

const WNOHANG: u64 = 1;
const E2BIG: i64 = 7;
const ENOEXEC: i64 = 8;

// signals
pub const SIGKILL: i32 = 9;
pub const SIGSEGV: i32 = 11;
const SIGSTOP: u64 = 19;
const SIGTSTP: u64 = 20;
const SIGCHLD: u64 = 17;
const SIGCONT: u64 = 18;
const SIGURG: u64 = 23;
const SIGWINCH: u64 = 28;
const SIG_IGN: u64 = 1;

/// The syscalls handled here (they may touch more than the calling task).
pub fn handles(nr: u64) -> bool {
    matches!(nr, SYS_CLONE | SYS_FORK | SYS_VFORK | SYS_EXECVE | SYS_WAIT4 | SYS_KILL | SYS_TGKILL)
}

fn ret(r: Result<i64, i64>) -> Action {
    Action::Ret(match r {
        Ok(v) => v,
        Err(e) => -e,
    })
}

pub fn dispatch(st: &mut State, slot: usize, ti: usize, regs: &mut Regs) -> Action {
    let nr = regs.nr();
    let a = regs.args();
    st.tasks[slot].as_mut().unwrap().syscalls += 1;
    let act = match nr {
        SYS_CLONE if a[0] & CLONE_VM != 0 && a[0] & CLONE_THREAD != 0 => ret(clone_thread(st, slot, regs, a)),
        // fork, vfork and clone without a shared address space all copy the process.
        SYS_CLONE | SYS_FORK | SYS_VFORK => ret(fork(st, slot, regs)),
        SYS_EXECVE => execve(st.tasks[slot].as_mut().unwrap(), ti, regs, a),
        SYS_WAIT4 => wait4(st.tasks[slot].as_mut().unwrap(), a),
        SYS_KILL => kill(st, slot, a[0] as i32 as i64, a[1]),
        SYS_TGKILL => kill(st, slot, a[0] as i32 as i64, a[2]),
        _ => Action::Ret(-ENOSYS),
    };
    let t = st.tasks[slot].as_mut().unwrap();
    if t.trace && (!matches!(act, Action::Park(_)) || t.threads.get(ti).is_some_and(|th| th.wait.is_none())) {
        let v = match &act {
            Action::Ret(v) => alloc::format!("{v}"),
            Action::Regs => String::from("regs"),
            Action::Kill => String::from("kill"),
            Action::Park(w) => alloc::format!("park {w:?}"),
        };
        let tid = t.threads.get(ti).map(|th| th.tid).unwrap_or(0);
        dprintln!("linuxd: {}[{}] {}({:#x}, {:#x}, {:#x}) = {v}", t.name, tid, name(nr), a[0], a[1], a[2]);
    }
    act
}

// --- threads ---------------------------------------------------------------------------------

/// Create a suspended kernel thread in `process` at the task's priority. Returns its
/// capability and its index within the process (the low half of its badge).
pub fn new_thread(process: CapSlot, rip: u64, rsp: u64, priority: u64) -> Result<(CapSlot, u32), i64> {
    let ipc_frame = mem::alloc_frames(1).map_err(|_| ENOMEM)?;
    let r = thread::create_indexed(process, rip, rsp, 0, ipc_frame);
    // The kernel keeps the frame alive as the thread's IPC page.
    let _ = cap::delete(ipc_frame);
    let (tcap, index) = r.map_err(|_| EAGAIN)?;
    let _ = thread::set_priority(tcap, priority);
    Ok((tcap, index))
}

/// Load a not-yet-started foreign thread's registers (`ForeignResume` with REPLY_REGISTERS).
fn load_registers(tcap: CapSlot, regs: &Regs) -> Result<(), i64> {
    let mut m = ipc::Message::new(REPLY_REGISTERS);
    for w in regs.0 {
        m = m.word(w);
    }
    let _ = m;
    thread::foreign_resume(tcap).map_err(|_| EAGAIN)
}

fn clone_thread(st: &mut State, slot: usize, regs: &Regs, a: [u64; 6]) -> Result<i64, i64> {
    let (flags, stack, ptid, ctid, tls) = (a[0], a[1], a[2], a[3], a[4]);
    let t = st.tasks[slot].as_mut().unwrap();
    if stack == 0 || !t.mm.check(stack - 8, 8) {
        return Err(EINVAL);
    }
    if t.threads.len() >= 64 {
        return Err(EAGAIN);
    }
    let tid = st.next_pid;
    let t = st.tasks[slot].as_mut().unwrap();
    let (tcap, index) = new_thread(t.process, regs.0[R_RIP], stack, t.priority)?;
    // The child returns from the syscall like the parent, on its own stack, with 0 in rax.
    let mut child = *regs;
    child.0[R_RAX] = 0;
    child.0[R_RSP] = stack;
    if flags & CLONE_SETTLS != 0 {
        child.0[R_FS_BASE] = tls;
    }
    load_registers(tcap, &child)?;
    if flags & CLONE_PARENT_SETTID != 0 {
        t.mm.write_u32(ptid, tid)?;
    }
    if flags & CLONE_CHILD_SETTID != 0 {
        t.mm.write_u32(ctid, tid)?;
    }
    t.threads.push(LThread {
        index,
        tid,
        cap: tcap,
        clear_child_tid: if flags & CLONE_CHILD_CLEARTID != 0 { ctid } else { 0 },
        wait: None,
        regs: Regs::default(),
    });
    st.next_pid += 1;
    thread::start(tcap).map_err(|_| EAGAIN)?;
    Ok(tid as i64)
}

/// A thread (not the last one) called `exit`: clear its tid word for `pthread_join` and
/// drop our handle. The kernel thread dies with the `REPLY_KILL` the caller sends.
pub fn thread_exit(t: &mut Task, ti: usize) {
    let th = t.threads.remove(ti);
    if th.clear_child_tid != 0 {
        let _ = t.mm.write_u32(th.clear_child_tid, 0);
        sys::futex_wake(t, th.clear_child_tid, 1);
    }
    let _ = cap::delete(th.cap);
}

// --- fork ---------------------------------------------------------------------------------------

fn fork(st: &mut State, slot: usize, regs: &Regs) -> Result<i64, i64> {
    let new_slot = st.tasks.iter().position(|t| t.is_none()).ok_or(EAGAIN)?;
    let pid = st.next_pid;
    let parent = st.tasks[slot].as_mut().unwrap();
    let process = thread::process_create(ProcFlags::FOREIGN_ABI).map_err(|_| EAGAIN)?;
    let child = match make_child(parent, new_slot, pid, process, regs) {
        Ok(c) => c,
        Err(e) => {
            let _ = thread::process_destroy(process);
            let _ = cap::delete(process);
            return Err(e);
        }
    };
    st.next_pid += 1;
    parent.children.push(pid);
    let tcap = child.threads[0].cap;
    st.tasks[new_slot] = Some(child);
    thread::start(tcap).map_err(|_| EAGAIN)?;
    Ok(pid as i64)
}

fn make_child(parent: &mut Task, slot: usize, pid: u32, process: CapSlot, regs: &Regs) -> Result<Task, i64> {
    let _ = thread::process_set_name(process, &parent.name);
    thread::process_set_supervisor(process, slots::ARG0).map_err(|_| EAGAIN)?;
    let kpid = thread::process_kernel_pid(process).map_err(|_| EAGAIN)?;
    let console = cap::copy(0, parent.console, 0, Rights::SEND).map_err(|_| EAGAIN)?;
    let mm = match parent.mm.fork(slot, process) {
        Ok(m) => m,
        Err(e) => {
            let _ = cap::delete(console);
            return Err(e);
        }
    };
    let (tcap, index) = new_thread(process, regs.0[R_RIP], regs.0[R_RSP], parent.priority)?;
    let mut child_regs = *regs;
    child_regs.0[R_RAX] = 0;
    load_registers(tcap, &child_regs)?;
    Ok(Task {
        kpid,
        pid,
        ppid: parent.pid,
        name: parent.name.clone(),
        process,
        console,
        mm,
        vfs: parent.vfs.clone(),
        fds: parent.fork_fds(),
        cwd: parent.cwd,
        umask: parent.umask,
        threads: alloc::vec![LThread { index, tid: pid, cap: tcap, clear_child_tid: 0, wait: None, regs: Regs::default() }],
        exited: false,
        exit_code: 0,
        exit_signal: 0,
        sigmask: parent.sigmask,
        sigactions: parent.sigactions.clone(),
        sockets: net::fork_sockets(&parent.sockets),
        epolls: parent.epolls.clone(),
        eventfds: parent.eventfds.clone(),
        trace: parent.trace,
        syscalls: 0,
        priority: parent.priority,
        children: Vec::new(),
        zombies: Vec::new(),
        exe: parent.exe.clone(),
    })
}

// --- wait4 and kill ---------------------------------------------------------------------------

pub fn wait4(t: &mut Task, a: [u64; 6]) -> Action {
    let (pid, status, options, rusage) = (a[0] as i32 as i64, a[1], a[2], a[3]);
    // pid 0 and pid < -1 select process groups, which are not modelled: any child.
    let wanted = |c: u32| pid <= 0 || c as i64 == pid;
    if let Some(i) = t.zombies.iter().position(|z| wanted(z.0)) {
        let (zpid, st) = t.zombies.remove(i);
        if status != 0
            && let Err(e) = t.mm.write_u32(status, st as u32)
        {
            return Action::Ret(-e);
        }
        if rusage != 0
            && let Ok(s) = t.mm.slice(rusage, 144)
        {
            s.fill(0);
        }
        return Action::Ret(zpid as i64);
    }
    if !t.children.iter().any(|&c| wanted(c)) {
        return Action::Ret(-ECHILD);
    }
    if options & WNOHANG != 0 {
        return Action::Ret(0);
    }
    Action::Park(Wait::Child)
}

/// `kill`/`tgkill`: signals are not delivered yet (spec 5.5), so a terminating signal ends the
/// target; signals ignored by default are dropped.
fn kill(st: &mut State, slot: usize, pid: i64, sig: u64) -> Action {
    if pid <= 0 {
        return Action::Ret(0); // process groups: not modelled
    }
    let Some(target) = st.tasks.iter().position(|t| t.as_ref().is_some_and(|t| t.pid as i64 == pid)) else {
        return Action::Ret(-ESRCH);
    };
    if sig == 0 {
        return Action::Ret(0);
    }
    if sig >= NSIG as u64 {
        return Action::Ret(-EINVAL);
    }
    let tt = st.tasks[target].as_mut().unwrap();
    let handler = tt.sigactions[sig as usize][0];
    let ignored_by_default = matches!(sig, SIGCHLD | SIGCONT | SIGURG | SIGWINCH | SIGSTOP | SIGTSTP);
    if handler == SIG_IGN || (handler == 0 && ignored_by_default) {
        return Action::Ret(0);
    }
    if handler > SIG_IGN && sig != SIGKILL as u64 {
        dprintln!("linuxd: {} pid {pid}: signal {sig} has a handler, which cannot run yet; the process ends", tt.name);
    }
    tt.exited = true;
    tt.exit_signal = sig as i32;
    if target == slot {
        // Ourselves: the caller's Kill reply ends the thread and `finish` takes the rest.
        return Action::Kill;
    }
    let _ = thread::process_destroy(tt.process);
    finish(st, target, "signalled");
    Action::Ret(0)
}

// --- execve -------------------------------------------------------------------------------------

fn read_strv(t: &Task, mut at: u64) -> Result<Vec<String>, i64> {
    let mut out = Vec::new();
    if at == 0 {
        return Ok(out);
    }
    loop {
        let p = t.mm.read_u64(at)?;
        if p == 0 {
            return Ok(out);
        }
        out.push(t.mm.cstr(p)?);
        if out.len() > 1024 {
            return Err(E2BIG);
        }
        at += 8;
    }
}

/// The bytes of an executable: the process's own image, a file of its root file system or a
/// file on the shared file system.
fn read_file(t: &Task, path: &str) -> Result<Arc<Vec<u8>>, i64> {
    if path == "/proc/self/exe" {
        return Ok(t.exe.clone());
    }
    if let Some(rel) = t.vfs.mount_rel(t.cwd, path) {
        let (ino, size) = remote::open(&rel, 0)?;
        let mut data = alloc::vec![0u8; size as usize];
        let n = remote::read(ino, 0, &mut data)?;
        data.truncate(n);
        return Ok(Arc::new(data));
    }
    let (_, _, node) = t.vfs.resolve(t.cwd, path, true)?;
    let node = node.ok_or(ENOENT)?;
    match t.vfs.nodes[node].kind {
        crate::vfs::Kind::File => Ok(Arc::new(t.vfs.nodes[node].data.clone())),
        crate::vfs::Kind::Dir => Err(EACCES),
        _ => Err(ENOEXEC),
    }
}

fn execve(t: &mut Task, ti: usize, regs: &mut Regs, a: [u64; 6]) -> Action {
    match do_execve(t, ti, regs, a) {
        Ok(()) => Action::Regs,
        Err(e) if e > 0 => Action::Ret(-e),
        Err(_) => {
            // The old image is gone and the new one did not load: nothing to return to.
            t.exited = true;
            t.exit_signal = SIGKILL;
            Action::Kill
        }
    }
}

/// Positive errors are errno values returned to the caller; a negative one means the address
/// space was already torn down.
fn do_execve(t: &mut Task, ti: usize, regs: &mut Regs, a: [u64; 6]) -> Result<(), i64> {
    let path = t.mm.cstr(a[0])?;
    let argv = read_strv(t, a[1])?;
    let envp = read_strv(t, a[2])?;
    let image = read_file(t, &path)?;
    let elf = prism_elf::Elf::parse(&image).map_err(|_| ENOEXEC)?;
    if elf.pie {
        return Err(ENOEXEC);
    }
    // Other threads must be gone. Parked ones can be killed here; a running one cannot yet.
    if t.threads.iter().enumerate().any(|(i, th)| i != ti && th.wait.is_none()) {
        return Err(EBUSY);
    }
    let others: Vec<usize> = (0..t.threads.len()).filter(|&i| i != ti).collect();
    for &i in others.iter().rev() {
        let _ = ipc::Message::new(REPLY_KILL);
        let _ = thread::foreign_resume(t.threads[i].cap);
        let _ = cap::delete(t.threads[i].cap);
        t.threads.remove(i);
    }
    let ti = 0;

    // Point of no return.
    t.mm.clear();
    let mut random = [0u8; 16];
    sys::fill_random(&mut random);
    let loaded = loader::load(&mut t.mm, &image, &argv, &envp, &random).map_err(|e| {
        dprintln!("linuxd: {}: execve {path}: {e}", t.name);
        -1
    })?;
    t.exe = image;
    for fd in 0..t.fds.len() {
        if t.fds[fd].as_ref().is_some_and(|f| f.flags & O_CLOEXEC != 0) {
            let _ = sys::close(t, fd as u64);
        }
    }
    for s in t.sigactions.iter_mut() {
        if s[0] > SIG_IGN {
            *s = [0; 4];
        }
    }
    t.name = argv.first().cloned().unwrap_or(path);
    t.threads[ti].clear_child_tid = 0;
    *regs = Regs::default();
    regs.0[R_RIP] = loaded.entry;
    regs.0[R_RSP] = loaded.rsp;
    Ok(())
}
