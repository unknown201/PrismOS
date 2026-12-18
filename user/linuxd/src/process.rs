//! Processes and threads (spec Section 4.2): `clone` threads, `fork`, `execve`, `wait4`,
//! `kill` and process groups.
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
use crate::signal::{self, SigInfo};
use crate::task::{Action, LThread, Regs, Task, Wait};
use crate::{State, TaskCell, loader, net, remote, sys, terminate};

// clone(2)
const CLONE_VM: u64 = 0x100;
const CLONE_VFORK: u64 = 0x4000;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_SETTLS: u64 = 0x8_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;

const WNOHANG: u64 = 1;
/// Free pages an exec leaves beyond its image (its stack, page tables, the first faults).
const EXEC_SPARE_PAGES: u64 = 8192;
const E2BIG: i64 = 7;
const ENOEXEC: i64 = 8;

pub const SIGKILL: i32 = signal::SIGKILL as i32;

/// The syscalls handled here (they may touch more than the calling task).
pub fn handles(nr: u64, flags: u64) -> bool {
    // execve, wait4 and the forks touch their own task only (the store round trips of an
    // exec, or the page tables of a fork of a large process, held every other process's
    // syscalls for seconds): they take the task lock. A new thread needs the table.
    // A new thread needs only its own task (it was taken here with the whole table, and
    // waited for its task's lock while holding it: every other syscall and the event
    // thread stood still behind a sibling's slow call, 47 s at worst in soak 51).
    let _ = flags;
    matches!(nr, SYS_KILL | SYS_TGKILL | SYS_TKILL | SYS_SETPGID | SYS_GETPGID)
}

/// clone(CLONE_VM | CLONE_THREAD): a new thread in the caller's task (under its lock).
pub fn is_thread_clone(nr: u64, flags: u64) -> bool {
    nr == SYS_CLONE && flags & CLONE_VM != 0 && flags & CLONE_THREAD != 0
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
    st.at(slot).unwrap().lock().syscalls += 1;
    // Each arm locks the caller's cell for as long as it needs it, never across a call
    // that may lock other cells (a kill's targets include the caller itself).
    let act = match nr {
        SYS_EXECVE => {
            let cell = st.at(slot).unwrap();
            let mut t = cell.lock();
            execve(&mut t, ti, regs, a)
        }
        SYS_WAIT4 => {
            let cell = st.at(slot).unwrap();
            let mut t = cell.lock();
            wait4(&mut t, a)
        }
        // Signals that end or dump a program are named on the console (Frigate died in
        // Python's traceback dump with nothing else to show what started it).
        SYS_KILL | SYS_TGKILL | SYS_TKILL if {
            let sig = if nr == SYS_TGKILL { a[2] } else { a[1] };
            matches!(sig, 3 | 4 | 5 | 6 | 7 | 8 | 10 | 11 | 12 | 31)
        } => {
            let (sig, target) = if nr == SYS_TGKILL { (a[2], a[1] as i32) } else { (a[1], a[0] as i32) };
            if let Some(cell) = st.at(slot) {
                let t = cell.lock();
                dprintln!("linuxd: {} pid {} (thread {}) sends signal {sig} to {} {target}", t.name, t.pid, t.threads.get(ti).map_or(0, |th| th.tid),
                    if nr == SYS_KILL { "pid" } else { "thread" });
            }
            match nr {
                SYS_KILL => kill(st, slot, ti, a[0] as i32 as i64, a[1]),
                SYS_TGKILL => tgkill(st, slot, ti, a[0] as i32 as i64, a[1] as i32 as i64, a[2]),
                _ => tgkill(st, slot, ti, -1, a[0] as i32 as i64, a[1]),
            }
        }
        SYS_KILL => kill(st, slot, ti, a[0] as i32 as i64, a[1]),
        SYS_TGKILL => tgkill(st, slot, ti, a[0] as i32 as i64, a[1] as i32 as i64, a[2]),
        SYS_TKILL => tgkill(st, slot, ti, -1, a[0] as i32 as i64, a[1]),
        SYS_SETPGID => ret(setpgid(st, slot, a[0] as i32 as i64, a[1] as i32 as i64)),
        SYS_GETPGID => ret(getpgid(st, slot, a[0] as i32 as i64)),
        _ => Action::Ret(-ENOSYS),
    };
    let Some(cell) = st.at(slot) else { return act };
    let t = cell.lock();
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

/// Says why a fork or thread create was refused: at most one line a second, with how many
/// were refused since the last line.
fn refused(why: &str) {
    use core::sync::atomic::{AtomicU64, Ordering};
    static LAST_MS: AtomicU64 = AtomicU64::new(0);
    static SINCE: AtomicU64 = AtomicU64::new(0);
    let now = prism_rt::sys::uptime_us() / 1000;
    let last = LAST_MS.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < 1000 {
        SINCE.fetch_add(1, Ordering::Relaxed);
        return;
    }
    LAST_MS.store(now.max(1), Ordering::Relaxed);
    let more = SINCE.swap(0, Ordering::Relaxed);
    prism_rt::dprintln!("linuxd: {why}{}", if more > 0 { alloc::format!(" ({more} more refused since the last line)") } else { String::new() });
}

// --- threads ---------------------------------------------------------------------------------

/// Create a suspended kernel thread in `process` at the task's priority. Returns its
/// capability and its index within the process (the low half of its badge).
pub fn new_thread(process: CapSlot, rip: u64, rsp: u64, priority: u64) -> Result<(CapSlot, u32), i64> {
    let ipc_frame = mem::alloc_frames(1).map_err(|_| ENOMEM)?;
    let r = thread::create_indexed(process, rip, rsp, 0, ipc_frame);
    // The kernel keeps the frame alive as the thread's IPC page.
    let _ = cap::delete(ipc_frame);
    let (tcap, index) = r.map_err(|e| { refused(&alloc::format!("thread create refused (EAGAIN): {e:?}")); EAGAIN })?;
    let _ = thread::set_priority(tcap, priority);
    Ok((tcap, index))
}

/// Load a not-yet-started foreign thread's registers (`ForeignResume` with REPLY_REGISTERS).
pub fn load_registers(tcap: CapSlot, regs: &Regs) -> Result<(), i64> {
    let _ = regs.reply();
    thread::foreign_resume(tcap).map_err(|_| EAGAIN)
}

pub fn clone_thread(t: &mut Task, ti: usize, regs: &Regs, a: [u64; 6]) -> Result<i64, i64> {
    let (flags, stack, ptid, ctid, tls) = (a[0], a[1], a[2], a[3], a[4]);
    if stack == 0 || !t.mm.check(stack - 8, 8) {
        return Err(EINVAL);
    }
    // The kernel's limit (prism_abi::MAX_THREADS_PER_PROCESS) less a margin; 64 here
    // was below what five cameras take in Frigate's processes.
    if t.threads.len() >= 240 {
        prism_rt::dprintln!("linuxd: {} pid {}: clone refused: {} threads", t.name, t.pid, t.threads.len());
        return Err(EAGAIN);
    }
    let tid = crate::state::next_pid();
    let (tcap, index) = new_thread(t.process, regs.0[R_RIP], stack, t.priority).inspect_err(|e| {
        prism_rt::dprintln!("linuxd: {} pid {}: clone failed ({e}) with {} threads", t.name, t.pid, t.threads.len());
    })?;
    // A thread of ours the kernel no longer has may still hold this index (indices are
    // reused now): the new one takes its place below (in place: callers hold positions).
    let stale = t.thread_by_index(index);
    if let Some(i) = stale {
        prism_rt::dprintln!("linuxd: {} pid {}: thread index {index} reused while tid {} was still listed", t.name, t.pid, t.threads[i].tid);
    }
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
    let mut th = LThread::new(index, tid, tcap, t.threads[ti].sigmask);
    th.clear_child_tid = if flags & CLONE_CHILD_CLEARTID != 0 { ctid } else { 0 };
    match stale {
        Some(i) => {
            let _ = prism_rt::cap::delete(t.threads[i].cap);
            t.threads[i] = th;
        }
        None => t.threads.push(th),
    }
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

/// A child built by `fork`, to go into the table once the parent's lock is let go.
pub struct PendingChild {
    slot: usize,
    task: Task,
    tcap: CapSlot,
}

static PENDING: spin::Mutex<Vec<PendingChild>> = spin::Mutex::new(Vec::new());

/// Is this syscall a fork (a new process: fork, vfork, clone without a shared space)?
pub fn is_fork(nr: u64, flags: u64) -> bool {
    matches!(nr, SYS_FORK | SYS_VFORK) || (nr == SYS_CLONE && !(flags & CLONE_VM != 0 && flags & CLONE_THREAD != 0))
}

/// fork/vfork/clone: the child is built here, under the parent's lock alone (the page
/// tables of a large parent take a while; the table stays free for everyone else), and
/// `insert_children` puts it in the table and starts it once the parent's lock is gone.
/// Is this fork a vfork: plain `vfork`, or `clone` with CLONE_VM and CLONE_VFORK for a new
/// process (glibc's posix_spawn, CPython's `_posixsubprocess`)? The child runs on the
/// parent's memory until it execs or ends (`Task::vfork`).
fn is_vfork(regs: &Regs) -> bool {
    let flags = regs.args()[0];
    regs.nr() == SYS_VFORK || (regs.nr() == SYS_CLONE && flags & CLONE_VM != 0 && flags & CLONE_VFORK != 0 && flags & CLONE_THREAD == 0)
}

pub fn fork(reserved: Option<usize>, cell: &Arc<TaskCell>, parent: &mut Task, ti: usize, regs: &Regs) -> Action {
    let Some(new_slot) = reserved else {
        refused(&alloc::format!("{} pid {}: fork refused (EAGAIN): no free task slot", parent.name, parent.pid));
        return Action::Ret(-EAGAIN);
    };
    let pid = crate::state::next_pid();
    crate::wake::phase("fork: creating the process");
    // The child is charged where its parent is: the owner's budget (an instance's own, or
    // the one procd gave the node-wide linuxd), never linuxd's.
    let process = match thread::process_create_charged(ProcFlags::FOREIGN_ABI, 0, parent.mm.pool) {
        Ok(p) => p,
        Err(e) => {
            refused(&alloc::format!("{} pid {}: fork refused (EAGAIN): process_create {:?}", parent.name, parent.pid, e));
            crate::state::release_slot(new_slot);
            return Action::Ret(-EAGAIN);
        }
    };
    let started = sys::now_us();
    let vfork = is_vfork(regs);
    let child = match make_child(parent, new_slot, pid, ti, process, regs, vfork.then(|| cell.clone())) {
        Ok(c) => c,
        Err(e) => {
            let _ = thread::process_destroy(process);
            let _ = cap::delete(process);
            crate::state::release_slot(new_slot);
            return Action::Ret(-e);
        }
    };
    let took = sys::now_us().saturating_sub(started);
    if took >= 100_000 {
        dprintln!("linuxd: fork of {} ({} pages, {} threads) took {} ms", parent.name, parent.mm.mapped_pages(), parent.threads.len(), took / 1000);
    }
    parent.children.push((pid, child.pgid));
    let tcap = child.threads[0].cap;
    if vfork {
        // The child's thread runs in this process: its calls arrive under our kernel pid.
        crate::state::add_route(parent.kpid, child.threads[0].index, child.kpid);
        if parent.trace {
            dprintln!("linuxd: {} pid {}: vfork child pid {} (kernel pid {}) runs as thread {} of kernel pid {}", parent.name, parent.pid, pid, child.kpid, child.threads[0].index, parent.kpid);
        }
    }
    PENDING.lock().push(PendingChild { slot: new_slot, task: child, tcap });
    if vfork {
        // This thread waits for the child to exec or end (`state::vfork_release`).
        return Action::Park(Wait::Vfork { child: pid });
    }
    Action::Ret(pid as i64)
}

/// Children built since the last call: into the table, then started. Called with no
/// task lock held.
pub fn insert_children() {
    let pending: Vec<PendingChild> = core::mem::take(&mut *PENDING.lock());
    if pending.is_empty() {
        return;
    }
    let mut starts = Vec::new();
    {
        crate::wake::phase("fork: waiting for the table");
        let mut st = crate::write_state();
        for c in pending {
            st.tasks[c.slot] = Some(alloc::sync::Arc::new(TaskCell::new(c.task)));
            crate::state::release_slot(c.slot);
            starts.push(c.tcap);
        }
    }
    for tcap in starts {
        let _ = thread::start(tcap);
    }
}

fn make_child(parent: &mut Task, slot: usize, pid: u32, ti: usize, process: CapSlot, regs: &Regs, vfork: Option<Arc<TaskCell>>) -> Result<Task, i64> {
    let _ = thread::process_set_name(process, &parent.name);
    let why = |what: &'static str| { let (n, p) = (parent.name.clone(), parent.pid); move |e| { refused(&alloc::format!("{n} pid {p}: fork refused (EAGAIN): {what} {e:?}")); EAGAIN } };
    thread::process_set_supervisor(process, crate::syscall_fallback()).map_err(why("process_set_supervisor"))?;
    crate::wake::phase("fork: supervisors");
    crate::attach_supervisors(process);
    let kpid = thread::process_kernel_pid(process).map_err(why("process_kernel_pid"))?;
    let console = cap::copy(0, parent.console, 0, Rights::SEND).map_err(why("console cap copy"))?;
    let net = if parent.net != 0 { cap::copy(0, parent.net, 0, Rights::SEND | Rights::GRANT).unwrap_or(0) } else { 0 };
    crate::wake::phase("fork: memory");
    // A vfork child's memory is its parent's (borrowed per call); its own record stays
    // empty, for its own process, until execve fills it.
    let mm = match if vfork.is_some() { Ok(crate::mm::Mm::new(slot, process)) } else { parent.mm.fork(slot, process) } {
        Ok(m) => m,
        Err(e) => {
            let _ = cap::delete(console);
            if net != 0 {
                let _ = cap::delete(net);
            }
            return Err(e);
        }
    };
    // clone's arguments for a new process (fork and vfork have none): a stack of its own,
    // its TLS, and where the parent's and the child's memory get the child's tid. glibc's
    // fork asks for the child's thread block to get it (CLONE_CHILD_SETTID); without it
    // the child's glibc took itself for the parent's thread.
    let a = regs.args();
    let (flags, stack, ptid, ctid, tls) = if regs.nr() == SYS_CLONE { (a[0], a[1], a[2], a[3], a[4]) } else { (0, 0, 0, 0, 0) };
    let mut mm = mm;
    mm.pool = parent.mm.pool;
    let shared = vfork.is_some();
    let child_memory = if shared { &mut parent.mm } else { &mut mm };
    if flags & CLONE_CHILD_SETTID != 0 && child_memory.write_u32(ctid, pid).is_err() {
        dprintln!("linuxd: {}: fork could not set the child's tid at {ctid:#x}", parent.name);
    }
    if flags & CLONE_PARENT_SETTID != 0 {
        let _ = parent.mm.write_u32(ptid, pid);
    }
    crate::wake::phase("fork: thread");
    let rsp = if stack != 0 { stack } else { regs.0[R_RSP] };
    // A vfork child's thread runs in the parent's process, on its page tables.
    let (tcap, index) = new_thread(if shared { parent.process } else { process }, regs.0[R_RIP], rsp, parent.priority)?;
    let mut child_regs = *regs;
    child_regs.0[R_RAX] = 0;
    child_regs.0[R_RSP] = rsp;
    if flags & CLONE_SETTLS != 0 {
        child_regs.0[R_FS_BASE] = tls;
    }
    load_registers(tcap, &child_regs)?;
    // The child's one thread is the forking thread: same mask and alternate stack.
    let mut th = LThread::new(index, pid, tcap, parent.threads[ti].sigmask);
    th.altstack = parent.threads[ti].altstack;
    th.clear_child_tid = if flags & CLONE_CHILD_CLEARTID != 0 { ctid } else { 0 };
    crate::wake::phase("fork: task");
    Ok(Task {
        argv: parent.argv.clone(),
        started_us: sys::now_us(),
        kpid,
        pid,
        ppid: parent.pid,
        pgid: parent.pgid,
        sid: parent.sid,
        name: parent.name.clone(),
        owner: parent.owner,
        vfork: vfork.map(|parent_cell| crate::task::Vfork { parent: parent_cell, parent_kpid: parent.kpid }),
        borrowed: false,
        process,
        console,
        net,
        no_network: parent.no_network,
        nets: parent.nets.clone(),
        watching: parent.watching.clone(),
        route_hint: 0,
        gpu: parent.gpu.as_ref().map(crate::gpu::Access::fork),
        detect: parent.detect.as_ref().map(crate::detect::Access::fork),
        mm,
        vfs: parent.vfs.clone(),
        fds: parent.fork_fds(),
        cwd: parent.cwd,
        umask: parent.umask,
        threads: alloc::vec![th],
        exited: false,
        exit_code: 0,
        exit_signal: 0,
        sigactions: parent.sigactions.clone(),
        pending: Vec::new(),
        itimer: Default::default(), // interval timers are not inherited
        timerfds: parent.timerfds.clone(),
        sockets: net::fork_sockets(&parent.sockets),
        epolls: parent.epolls.clone(),
        trace: parent.trace,
        exporting: false,
        syscalls: 0,
        faults: 0,
        syscalls_reported: 0,
        faults_reported: 0,
        last_fault: (0, 0, 0),
        proc_at: (0, 0),
        ready_streak: 0,
        attend_us: 0,
        hist: Default::default(),
        hist_fds: Default::default(),
        priority: parent.priority,
        children: Vec::new(),
        zombies: Vec::new(),
        exe: parent.exe.clone(),
    })
}

// --- wait4 ----------------------------------------------------------------------------------------

pub fn wait4(t: &mut Task, a: [u64; 6]) -> Action {
    let (pid, status, options, rusage) = (a[0] as i32 as i64, a[1], a[2], a[3]);
    // pid > 0: that child; -1: any; 0: our process group; < -1: that process group.
    let own = t.pgid;
    let wanted = move |c: u32, pg: u32| match pid {
        -1 => true,
        0 => pg == own,
        p if p > 0 => c as i64 == p,
        p => pg as i64 == -p,
    };
    if let Some(i) = t.zombies.iter().position(|z| wanted(z.0, z.1)) {
        let (zpid, _, st) = t.zombies.remove(i);
        if status != 0
            && let Err(e) = t.mm.write_u32(status, st as u32)
        {
            return Action::Ret(-e);
        }
        if rusage != 0
            && let Ok(s) = t.mm.output_slice(rusage, 144)
        {
            s.fill(0);
        }
        return Action::Ret(zpid as i64);
    }
    if !t.children.iter().any(|&(c, pg)| wanted(c, pg)) {
        return Action::Ret(-ECHILD);
    }
    if options & WNOHANG != 0 {
        return Action::Ret(0);
    }
    Action::Park(Wait::Child)
}

// --- signals between processes ---------------------------------------------------------------------

/// Send `sig` to the task in `target` from the caller in `slot` (thread `ti`). The caller's
/// own process ending is reported through `Action::Kill` so its reply ends the thread.
fn signal_task(st: &mut State, slot: usize, ti: usize, target: usize, thread: Option<usize>, sig: u64, info: SigInfo) -> Option<Action> {
    let cell = st.at(target)?;
    let outcome = {
        let mut tt = cell.lock();
        signal::send(&mut tt, thread, sig, info)
    };
    match outcome {
        signal::Outcome::Done => None,
        signal::Outcome::Terminate(sig) => {
            if target == slot {
                let mut tt = cell.lock();
                tt.exited = true;
                tt.exit_signal = sig as i32;
                let _ = ti;
                Some(Action::Kill)
            } else {
                terminate(st, target, sig);
                None
            }
        }
    }
}

/// kill(2): pid > 0 one process, 0 the caller's process group, -1 every process but the
/// caller, < -1 that process group.
///
/// Only processes of the caller's own principal (`owner`, the badge of whom the program
/// acts for) may be signalled (ADR-018 step 1): the node-wide linuxd runs every person's
/// programs, and Linux's uid check is no help, all of them are root inside. Another
/// principal's process is EPERM; kill(-1) skips them (ESRCH when none is left), as Linux
/// skips the processes a caller may not signal.
fn kill(st: &mut State, slot: usize, ti: usize, pid: i64, sig: u64) -> Action {
    if sig >= NSIG as u64 {
        return Action::Ret(-EINVAL);
    }
    // Under the table's write lock: a pid is matched without locking any task (one busy
    // in a long call held every Linux syscall behind this scan); only a process-group
    // match reads the (changeable) group under each task's lock.
    let (my_pid, my_owner) = { let c = st.at(slot).unwrap(); (c.pid, c.owner) };
    // pid 1 is the container's init under Docker: Frigate's restart button signals it to
    // be started again ("Error restarting Frigate: process PID not found (pid=1)" here).
    // With no pid 1 of our own, the signal goes to the program's first process (the one
    // whose parent is none of the program's), the workload's supervisor.
    let pid = if pid == 1 && !(0..st.tasks.len()).any(|i| st.at(i).is_some_and(|c| c.pid == 1)) {
        let mine: Vec<(u32, u32)> = (0..st.tasks.len())
            .filter_map(|i| st.at(i).filter(|c| c.owner == my_owner).map(|c| (c.pid, c.ppid.load(core::sync::atomic::Ordering::Relaxed))))
            .collect();
        mine.iter().filter(|(_, pp)| !mine.iter().any(|(p, _)| p == pp)).map(|(p, _)| *p as i64).min().unwrap_or(pid)
    } else {
        pid
    };
    let my_pgid = if pid <= 0 && pid != -1 { st.at(slot).unwrap().lock().pgid } else { 0 };
    let matched: Vec<usize> = (0..st.tasks.len())
        .filter(|&i| {
            st.at(i).is_some_and(|c| match pid {
                p if p > 0 => c.pid as i64 == p,
                -1 => c.pid != my_pid && c.owner == my_owner,
                0 => c.lock().pgid == my_pgid,
                p => c.lock().pgid as i64 == -p,
            })
        })
        .collect();
    if matched.is_empty() {
        return Action::Ret(-ESRCH);
    }
    let targets: Vec<usize> = matched.into_iter().filter(|&i| st.at(i).is_some_and(|c| c.owner == my_owner)).collect();
    if targets.is_empty() {
        return Action::Ret(-EPERM);
    }
    if sig == 0 {
        return Action::Ret(0);
    }
    let info = SigInfo { code: signal::SI_USER, pid: my_pid, status: 0, addr: 0 };
    let mut act = Action::Ret(0);
    // Ourselves last, so the others are signalled even when we end.
    for target in targets.iter().filter(|&&t| t != slot).chain(targets.iter().filter(|&&t| t == slot)) {
        if let Some(a) = signal_task(st, slot, ti, *target, None, sig, info) {
            act = a;
        }
    }
    act
}

/// tgkill(tgid, tid, sig) and tkill(tid, sig) (tgid -1): a signal for one thread.
fn tgkill(st: &mut State, slot: usize, ti: usize, tgid: i64, tid: i64, sig: u64) -> Action {
    if sig >= NSIG as u64 || tid <= 0 {
        return Action::Ret(-EINVAL);
    }
    let (my_pid, my_owner) = { let c = st.at(slot).unwrap(); (c.pid, c.owner) };
    // A thread group named: only that task is locked (see `kill`).
    let Some((target, th)) = (0..st.tasks.len()).find_map(|i| {
        let c = st.at(i)?;
        if tgid > 0 && c.pid as i64 != tgid {
            return None;
        }
        let t = c.lock();
        t.thread_by_tid(tid as u32).map(|th| (i, th))
    }) else {
        return Action::Ret(-ESRCH);
    };
    // Another principal's thread: not ours to signal (see `kill`).
    if st.at(target).is_none_or(|c| c.owner != my_owner) {
        return Action::Ret(-EPERM);
    }
    if sig == 0 {
        return Action::Ret(0);
    }
    let info = SigInfo { code: signal::SI_TKILL, pid: my_pid, status: 0, addr: 0 };
    signal_task(st, slot, ti, target, Some(th), sig, info).unwrap_or(Action::Ret(0))
}

// --- process groups ----------------------------------------------------------------------------------

fn setpgid(st: &mut State, slot: usize, pid: i64, pgid: i64) -> Result<i64, i64> {
    if pgid < 0 {
        return Err(EINVAL);
    }
    let (my_pid, my_owner) = { let c = st.at(slot).unwrap(); (c.pid, c.owner) };
    let pid = if pid == 0 { my_pid as i64 } else { pid };
    let pgid = if pgid == 0 { pid } else { pgid };
    let target = st.tasks.iter().position(|t| t.as_ref().is_some_and(|c| c.lock().pid as i64 == pid)).ok_or(ESRCH)?;
    let (tt_pid, tt_ppid, sid) = {
        let c = st.at(target).unwrap();
        // Another principal's process is never ours to regroup (see `kill`).
        if c.owner != my_owner {
            return Err(EPERM);
        }
        let tt = c.lock();
        (tt.pid, tt.ppid, tt.sid)
    };
    // Only ourselves or a child of ours (one that has not called exec is the POSIX rule; we
    // do not track that).
    if tt_pid != my_pid && tt_ppid != my_pid {
        return Err(ESRCH);
    }
    if tt_pid == sid {
        return Err(EPERM); // a session leader
    }
    // The group must exist in this session among our principal's processes (or be a new
    // one named after the process): never joined to another principal's group, whose
    // kill(-pgid) would then reach us.
    if pgid != pid && !st.tasks.iter().flatten().any(|c| c.owner == my_owner && { let t = c.lock(); t.pgid as i64 == pgid && t.sid == sid }) {
        return Err(EPERM);
    }
    let (tpid, ppid) = {
        let c = st.at(target).unwrap();
        let mut tt = c.lock();
        tt.pgid = pgid as u32;
        (tt.pid, tt.ppid)
    };
    if let Some(pc) = st.tasks.iter().flatten().find(|c| c.lock().pid == ppid) {
        let mut p = pc.lock();
        if let Some(c) = p.children.iter_mut().find(|c| c.0 == tpid) {
            c.1 = pgid as u32;
        }
    }
    Ok(0)
}

fn getpgid(st: &State, slot: usize, pid: i64) -> Result<i64, i64> {
    if pid == 0 {
        return Ok(st.at(slot).unwrap().lock().pgid as i64);
    }
    st.tasks.iter().flatten().find_map(|c| {
        let t = c.lock();
        (t.pid as i64 == pid).then_some(t.pgid as i64)
    }).ok_or(ESRCH)
}

// --- execve -------------------------------------------------------------------------------------

fn read_strv(t: &mut Task, mut at: u64) -> Result<Vec<String>, i64> {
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
/// The page cache of an executable held in the in-memory file system (None for a file
/// read from a store): its image maps from these frames copy-on-write.
fn file_backing(t: &mut Task, path: &str) -> Option<Arc<crate::mm::SharedFrame>> {
    if path == "/proc/self/exe" || t.vfs.mount_rel(t.cwd, path).is_some() {
        return None;
    }
    let (_, _, node) = t.vfs.resolve(t.cwd, path, true).ok()?;
    let node = node?;
    if !matches!(t.vfs.nodes[node].kind, crate::vfs::Kind::File) {
        return None;
    }
    t.vfs.nodes[node].read_mapping().ok()
}

fn read_file(t: &Task, path: &str) -> Result<Arc<crate::bytes::Bytes>, i64> {
    if path == "/proc/self/exe" {
        return Ok(t.exe.clone());
    }
    if let Some(rel) = t.vfs.mount_rel(t.cwd, path) {
        let (ino, size) = remote::open(&rel, 0, &[])?;
        let mut data = alloc::vec![0u8; size as usize];
        let n = remote::read(ino, 0, &mut data)?;
        data.truncate(n);
        return Ok(Arc::new(data.into()));
    }
    let (_, _, node) = t.vfs.resolve(t.cwd, path, true)?;
    let node = node.ok_or(ENOENT)?;
    match t.vfs.nodes[node].kind {
        crate::vfs::Kind::File => Ok(t.vfs.nodes[node].data.clone()),
        crate::vfs::Kind::Dir => Err(EACCES),
        _ => Err(ENOEXEC),
    }
}

pub fn execve(t: &mut Task, ti: usize, regs: &mut Regs, a: [u64; 6]) -> Action {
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
    let (path, argv, envp) = exec_args(t, a)?;
    exec_with(t, ti, regs, path, argv, envp)
}

/// execve's path, argv and envp, from the program's memory (a vfork child reads them from
/// its parent's, borrowed: `main::ParentMemory`).
pub fn exec_args(t: &mut Task, a: [u64; 6]) -> Result<(String, Vec<String>, Vec<String>), i64> {
    let path = t.mm.cstr(a[0])?;
    if t.trace { dprintln!("linuxd: {}: execve path {path}", t.name); }
    let argv = read_strv(t, a[1])?;
    let envp = read_strv(t, a[2])?;
    Ok((path, argv, envp))
}

/// execve in a vfork child, its arguments read from the parent's memory: the image goes
/// into the child's own kernel process (empty until now), whose main thread starts with
/// the new registers; the thread that ran in the parent's process ends with this call's
/// reply, and the parent's waiting thread is released. Nothing of the parent's memory is
/// copied or unmapped.
pub fn execve_vfork(t: &mut Task, ti: usize, regs: &mut Regs, args: (String, Vec<String>, Vec<String>)) -> Action {
    let (path, argv, envp) = args;
    match exec_with(t, ti, regs, path, argv, envp) {
        Ok(()) => {}
        Err(e) if e > 0 => return Action::Ret(-e),
        Err(_) => {
            t.exited = true;
            t.exit_signal = SIGKILL;
            return Action::Kill;
        }
    }
    let Some(v) = t.vfork.take() else { return Action::Regs };
    let old = (t.threads[ti].index, t.threads[ti].cap);
    let started = new_thread(t.process, regs.0[R_RIP], regs.0[R_RSP], t.priority).and_then(|(tcap, index)| {
        load_registers(tcap, regs)?;
        Ok((tcap, index))
    });
    crate::state::remove_route(v.parent_kpid, old.0);
    crate::state::vfork_release(t.pid, v.parent_kpid);
    match started {
        Ok((tcap, index)) => {
            t.threads[ti].index = index;
            t.threads[ti].cap = tcap;
            let _ = cap::delete(old.1);
            if thread::start(tcap).is_err() {
                t.exited = true;
                t.exit_signal = SIGKILL;
            }
        }
        Err(_) => {
            // The old image is gone and the new one has no thread: nothing to return to.
            t.exited = true;
            t.exit_signal = SIGKILL;
        }
    }
    // The calling thread (in the parent's process) is no longer the task's: it ends with
    // the reply (`settle` finds no thread of this index).
    Action::Kill
}

fn exec_with(t: &mut Task, ti: usize, regs: &mut Regs, path: String, argv: Vec<String>, envp: Vec<String>) -> Result<(), i64> {
    let image = read_file(t, &path)?;
    let backing = file_backing(t, &path);
    let elf = prism_elf::linux::Image::parse(&image).map_err(|_| ENOEXEC)?;
    let interpreter = elf.interpreter.map(|path| read_file(t, path)).transpose()?;
    let prepared = loader::Prepared::new(&image, interpreter.as_deref().map(|v| v.as_slice())).map_err(|_| ENOEXEC)?;
    // The new image's frames must be there before the old address space goes: past that
    // point a failure kills the program (a camera's ffmpeg restarted by Frigate's watchdog
    // died that way when memory ran short, and the camera stayed at 0 fps). With too
    // little free the caller gets ENOMEM and can try again.
    let need = prepared.frames_needed(backing.is_some());
    // The smaller of linuxd's budget and the machine's free frames: the budget can show
    // room the machine no longer has (soak 90: 65,706 pages in the budget, the copy failed
    // at 36,164).
    let free_now = || prism_rt::mem::pool_remaining().unwrap_or(u64::MAX).min(prism_rt::sys::mem_stats().0);
    let mut free = free_now();
    if free < need + EXEC_SPARE_PAGES && crate::vfs::drop_unused_images() > 0 {
        free = free_now();
    }
    if free < need + EXEC_SPARE_PAGES {
        dprintln!("linuxd: {}: execve {path}: {need} pages needed, {free} free: ENOMEM", t.name);
        return Err(ENOMEM);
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
    if let Some(gpu) = &mut t.gpu { gpu.reset(); }
    t.mm.clear(false);
    crate::filemap::collect();
    let mut random = [0u8; 16];
    sys::fill_random(&mut random);
    let loaded = loader::load(&mut t.mm, &prepared, backing.as_ref(), &argv, &envp, &random).map_err(|e| {
        dprintln!("linuxd: {}: execve {path}: {e}", t.name);
        -1
    })?;
    if path != "/proc/self/exe" {
        let executable = if path.starts_with('/') { path.clone() } else { alloc::format!("{}/{}", t.vfs.path_of(t.cwd), path) };
        t.vfs.set_exe_path(&executable);
    }
    t.exe = image;
    for fd in 0..t.fds.len() {
        if t.fds[fd].as_ref().is_some_and(|f| f.flags() & O_CLOEXEC != 0) {
            let _ = sys::close(t, fd as u64);
        }
    }
    // Handlers reset to the default, ignored signals stay ignored, the mask and pending
    // signals survive, the alternate stack does not (as on Linux).
    for s in t.sigactions.iter_mut() {
        if s[0] > signal::SIG_IGN {
            *s = [0; 4];
        }
    }
    t.threads[ti].altstack = (0, 0, true);
    t.name = argv.first().cloned().unwrap_or(path);
    t.argv = argv;
    t.threads[ti].clear_child_tid = 0;
    *regs = Regs::default();
    regs.0[R_RIP] = loaded.entry;
    regs.0[R_RSP] = loaded.rsp;
    Ok(())
}
