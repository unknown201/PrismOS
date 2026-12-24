//! `linuxd`: the Linux ABI personality (spec Section 4.2, Milestone 4).
//!
//! `procd` creates a `FOREIGN_ABI` process whose supervisor endpoint is ours and asks us
//! to `EXEC` a Linux ELF (and, when present, its rootfs interpreter) in it. Every `syscall`
//! arrives here as an IPC message carrying its registers; we answer with a return value,
//! new registers, a kill, or park the thread and finish the call later from the event
//! thread (`ForeignResume`). Signals ride on the same replies (`signal.rs`).

#![no_std]
#![no_main]

extern crate alloc;

mod bytes;
mod eventfd;
mod file_locks;
mod filemap;
mod detect;
mod gpu;
mod inotify;
mod linux;
mod loader;
mod local;
mod migrate;
mod mm;
mod net;
mod netlink;
mod netsel;
mod pipe;
mod process;
mod procfs;
mod remote;
mod signal;
mod share;
mod shm;
mod state;
mod storeop;
mod sys;
mod task;
mod vfs;
mod unix;
mod wake;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use prism_abi::foreign::*;
use prism_abi::{CapSlot, Rights, linux as proto, slots};
use prism_rt::{cap, dprintln, ipc, mem, thread};


use signal::{Delivered, SigInfo};
use task::{Action, Fd, FdKind, LThread, Regs, Task, Timer, Wait};

prism_rt::entry!(main);

pub use state::{State, TaskCell, read_state, write_state};
static EVENT_NTF: AtomicU32 = AtomicU32::new(0);
/// Notification bits: a kick from the main loop, or a readiness change from netd.
pub const BIT_KICK: u64 = 1;
pub const BIT_NET: u64 = 2;

pub fn event_ntf() -> CapSlot {
    EVENT_NTF.load(Ordering::Relaxed)
}

/// Wake the event thread for every task: something changed that no one task can be
/// named for. Changes to one object name its waiters instead (`wake`).
pub fn kick() {
    wake::kick_all();
}

/// When this linuxd started (an instance's start-up is reported with its program's start).
static STARTED_US: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// An instance's own cost when its program starts or turns busy: threads and pages mapped
/// in linuxd itself (stacks, heap, image), not in the program's processes.
fn report_instance(what: &str) {
    if let Ok((threads, pages)) = thread::process_info(slots::SELF_PROCESS) {
        dprintln!("linuxd: instance: {what}: {threads} threads, {} KiB of its own, {} ms after start", pages * 4, sys::now_us().saturating_sub(STARTED_US.load(Ordering::Relaxed)) / 1000);
    }
}

fn main(_arg: u64) {
    STARTED_US.store(sys::now_us(), Ordering::Relaxed);
    let info = prism_abi::ProgramInfo::current();
    let args = core::str::from_utf8(&info.args[..info.args_len as usize]).unwrap_or("");
    if args.split_whitespace().next() == Some(proto::INSTANCE_ARG) {
        state::INSTANCE.store(true, Ordering::Relaxed);
    }
    // What init gave it in the store, fabric and sharefsd slots, before anything of its own
    // can land there (reported once it is up).
    let held_at_start: Vec<CapSlot> = [slots::ARG2, slots::ARG3, slots::ARG4].into_iter().filter(|&s| cap::identify(s).is_ok()).collect();
    if state::instance() {
        // What procd gave this program (N12: the store and the network only as its manifest
        // declares them, with the host's linux-declared).
        // (A store without the fabric: its root file system only, read as `auth::P_READER`.)
        let no = |held: bool| if held { "" } else { "no " };
        let (store, fabric, net) = (cap::identify(slots::ARG2).is_ok(), cap::identify(slots::ARG3).is_ok(), cap::identify(slots::ARG1).is_ok());
        dprintln!("linuxd: instance holds {}store, {}fabric, {}network", no(store), no(fabric), no(net));
    }
    remote::act_as(0);
    write_state().tasks.resize_with(mm::MAX_TASKS, || None);
    let ntf = ipc::notification_create().expect("event notification");
    EVENT_NTF.store(ntf, Ordering::Relaxed);
    let event = thread::spawn(event_thread, ntf as u64).expect("event thread");
    // linuxd's threads run at the Linux programs' priority (8). Above it, a thread
    // spinning on one of linuxd's spinlocks never lets a preempted holder on its CPU run:
    // all of linuxd at 10 starved the programs (soaks 56-60), and the event thread alone
    // at 9 wedged every CPU in the frame-pipe stress case.
    storeop::start(SUPERVISOR_PRIORITY);
    if let Err(e) = thread::set_priority(event, SUPERVISOR_PRIORITY) {
        dprintln!("linuxd: event thread priority: {e:?}");
    }
    net::init();
    // One supervisor endpoint per CPU, served by a thread pinned there: a Linux syscall
    // is then handled on the CPU that made it, and the kernel's idle CPUs can spread
    // Linux threads over the machine without every syscall pulling them back.
    let cpus = prism_rt::sys::cpu_count().min(MAX_SERVE_CPUS as u32);
    // An instance on a node of many CPUs starts with the fallback endpoint alone (a quiet
    // program costs one serve thread, not one per CPU) and adds the per-CPU ones once
    // its calls say it is busy (`grow_serving`). Up to `EAGER_SERVE_CPUS` it serves on
    // every CPU from the start: the fallback endpoint belongs to one CPU, and a quiet
    // program's every call went there and waited behind the node's services (priority
    // 12) while another CPU stood idle: a stat took up to 0.55 s while other programs
    // started (the isolation test's beat; 0.5 MiB more per instance on two CPUs).
    let eager = !state::instance() || cpus as usize <= EAGER_SERVE_CPUS;
    if eager {
        CPU_SERVING.store(true, Ordering::Release);
        start_cpu_serving(cpus);
    }
    if state::instance() {
        let ep = ipc::endpoint_create().expect("syscall endpoint");
        SYSCALL_EP.store(ep, Ordering::Release);
        let t = thread::spawn(serve_syscalls, ep as u64).expect("syscall serve thread");
        let _ = thread::set_priority(t, SUPERVISOR_PRIORITY);
    }
    // Every CPU's endpoint exists before the first process (which gets them all).
    let waiting_since = sys::now_us();
    let mut said = false;
    while eager && (0..cpus).any(|c| SUPERVISORS[c as usize].load(Ordering::Acquire) == 0) {
        prism_rt::sys::yield_now();
        // Start-up that never finished (2 of 6 boots on VM 135 after perf-cameras): which
        // CPUs' pinned serve threads have not run yet.
        if !said && sys::now_us().saturating_sub(waiting_since) > 5_000_000 {
            said = true;
            let missing: Vec<u32> = (0..cpus).filter(|&c| SUPERVISORS[c as usize].load(Ordering::Acquire) == 0).collect();
            dprintln!("linuxd: start-up waiting 5 s for the serve threads of CPUs {missing:?}");
        }
    }
    dprintln!("linuxd: up (Linux x86_64 personality, build {}, {cpus} CPUs)", option_env!("PRISM_BUILD").unwrap_or("dev"));
    if !state::instance() {
        // The node-wide linuxd acts as each owner only through capabilities procd gives it
        // (`linux::OWNER`): it holds no store, fabric or sharefsd capability of its own.
        let own = &held_at_start;
        if own.is_empty() {
            dprintln!("linuxd: node-wide, with no store, fabric or sharefsd capability of its own");
        } else {
            dprintln!("linuxd: node-wide, and it holds capabilities in slots {own:?} it should not");
        }
    }
    // The fallback endpoint (EXEC, LIST, migration, a process's calls before its CPU
    // endpoints are attached) is served at the same priority as every other linuxd thread:
    // served by this first thread at the default priority, it could hold one of linuxd's
    // spin locks while the eight priority-10 serve threads spun for it on every CPU, and
    // nothing below priority 10 (the console included) ran again (soaks 56-59).
    let fallback = thread::spawn(serve_fallback, 0).expect("fallback serve thread");
    if let Err(e) = thread::set_priority(fallback, SUPERVISOR_PRIORITY) {
        dprintln!("linuxd: fallback serve thread priority: {e:?}");
    }
    let idle = ipc::notification_create().expect("idle notification");
    loop {
        let _ = ipc::wait(idle);
    }
}

extern "C" fn serve_fallback(_: u64) -> ! {
    serve(slots::ARG0);
}

/// An instance's endpoint for its processes' calls on CPUs without one of their own; ARG0
/// then carries control only (EXEC, LIST, EXPORT, IMPORT, NETWORKS), so `ps`, `stop` and
/// moves are answered while every serve thread is in a Linux call. 0 until made.
static SYSCALL_EP: AtomicU32 = AtomicU32::new(0);

/// The supervisor endpoint a new Linux process gets (per-CPU ones are added to it).
pub fn syscall_fallback() -> CapSlot {
    match SYSCALL_EP.load(Ordering::Acquire) {
        0 => slots::ARG0,
        ep => ep,
    }
}

extern "C" fn serve_syscalls(ep: u64) -> ! {
    remote::act_as(0);
    serve(ep as CapSlot);
}

fn start_cpu_serving(cpus: u32) {
    for cpu in 0..cpus {
        let serve = thread::spawn(serve_cpu, cpu as u64).expect("serve thread");
        let _ = thread::set_priority(serve, SUPERVISOR_PRIORITY);
    }
}

/// Calls through the fallback endpoint in a second past which an instance serves on every
/// CPU (a busy program: each syscall then answered on the CPU that made it).
const BUSY_CALLS_PER_S: u64 = 2000;
static FALLBACK_WINDOW: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static FALLBACK_CALLS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static CPU_SERVING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// A call came in on an instance's fallback endpoint: count it, and past
/// `BUSY_CALLS_PER_S` start the per-CPU serve threads and give every process their
/// endpoints (new processes get them at fork and exec).
fn grow_serving() {
    if !state::instance() || CPU_SERVING.load(Ordering::Relaxed) {
        return;
    }
    let now = sys::now_us();
    let start = FALLBACK_WINDOW.load(Ordering::Relaxed);
    if now.saturating_sub(start) > 1_000_000 {
        FALLBACK_WINDOW.store(now, Ordering::Relaxed);
        FALLBACK_CALLS.store(0, Ordering::Relaxed);
        return;
    }
    if FALLBACK_CALLS.fetch_add(1, Ordering::Relaxed) + 1 < BUSY_CALLS_PER_S || CPU_SERVING.swap(true, Ordering::AcqRel) {
        return;
    }
    let cpus = prism_rt::sys::cpu_count().min(MAX_SERVE_CPUS as u32);
    start_cpu_serving(cpus);
    let since = sys::now_us();
    while (0..cpus).any(|c| SUPERVISORS[c as usize].load(Ordering::Acquire) == 0) && sys::now_us() - since < 1_000_000 {
        prism_rt::sys::yield_now();
    }
    // A task busy in a call keeps the fallback for now (it still works, on any CPU).
    let processes: Vec<CapSlot> = read_state().tasks.iter().flatten().filter_map(|c| c.try_lock().map(|t| t.process)).collect();
    for p in &processes {
        attach_supervisors(*p);
    }
    dprintln!("linuxd: instance: busy, serving on {cpus} CPUs ({} processes)", processes.len());
    report_instance("serving on every CPU");
}

/// An instance on a node of at most this many CPUs serves on each from its start (a serve
/// thread is a 256 KiB stack; see `init`).
const EAGER_SERVE_CPUS: usize = 8;
/// CPUs that get a supervisor endpoint of their own.
const MAX_SERVE_CPUS: usize = 64;
/// Each CPU's supervisor endpoint, 0 until its serve thread made it.
static SUPERVISORS: [AtomicU32; MAX_SERVE_CPUS] = [const { AtomicU32::new(0) }; MAX_SERVE_CPUS];

/// A serve thread pinned to CPU `cpu` with an endpoint that CPU owns.
extern "C" fn serve_cpu(cpu: u64) -> ! {
    remote::act_as(0);
    if let Err(e) = prism_rt::sys::cpu_pin(cpu as u32) {
        dprintln!("linuxd: cannot pin a serve thread to CPU {cpu}: {e:?}");
    }
    let ep = ipc::endpoint_create().expect("supervisor endpoint");
    SUPERVISORS[cpu as usize].store(ep, Ordering::Release);
    serve(ep)
}

/// Give a new Linux process the supervisor endpoint of every CPU (its fallback, ARG0,
/// is set by whoever created it).
pub fn attach_supervisors(process: CapSlot) {
    for (cpu, ep) in SUPERVISORS.iter().enumerate() {
        let ep = ep.load(Ordering::Acquire);
        if ep != 0 && let Err(e) = thread::process_set_supervisor_on(process, ep, cpu as u32) {
            dprintln!("linuxd: supervisor for CPU {cpu}: {e:?}");
        }
    }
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
    let mut caps = msg.caps().to_vec();
    // An instance makes its program's root process itself (EXEC_CREATE): the kernel then
    // ends the program with the instance.
    if msg.word(3) & proto::EXEC_CREATE != 0 {
        if !state::instance() || state::STARTED.load(Ordering::Acquire) {
            return Err(String::from("EXEC_CREATE: only a fresh linuxd instance starts its own program"));
        }
        let process = thread::process_create(prism_abi::ProcFlags::FOREIGN_ABI).map_err(|e| alloc::format!("process: {e:?}"))?;
        thread::process_set_supervisor(process, syscall_fallback()).map_err(|e| alloc::format!("supervisor: {e:?}"))?;
        caps.insert(0, process);
    } else if state::instance() {
        return Err(String::from("a linuxd instance starts its program with EXEC_CREATE"));
    }
    if caps.len() < 3 {
        return Err(String::from("EXEC needs process, console and ELF capabilities"));
    }
    let (process, console, elf_cap) = (caps[0], caps[1], caps[2]);
    let (elf_len, rootfs_len, priority, flags, owner) = (msg.word(0) as usize, msg.word(1) as usize, msg.word(2), msg.word(3), msg.word(4));
    // A program instance starts: if its principal has no process left here, whatever shared
    // memory it held (an earlier instance's /dev/shm and memory mounts, possibly not yet
    // dropped when procd restarted it) is not this instance's to inherit.
    {
        let principal = prism_abi::auth::principal_of(owner);
        let alive = read_state().tasks.iter().flatten().any(|c| prism_abi::auth::principal_of(c.owner) == principal);
        if !alive {
            let n = shm::drop_owner(principal);
            if n > 0 {
                dprintln!("linuxd: a new instance of principal {principal}: {n} shared-memory name(s) of an earlier one dropped");
            }
        }
    }
    let trace = flags & prism_abi::linux::EXEC_TRACE != 0;
    let stored_rootfs = flags & proto::EXEC_ROOTFS_STORE != 0;
    let rootfs_cap = if rootfs_len > 0 && !stored_rootfs { caps.get(3).copied() } else { None };
    // Where the capabilities after the rootfs frame start.
    let rootfs_caps = usize::from(rootfs_cap.is_some());
    let net_cap = if flags & prism_abi::linux::EXEC_NET != 0 { caps.get(3 + rootfs_caps).copied() } else { None };
    let gpu = if flags & proto::EXEC_GPU_BUFFER != 0 {
        let index = 3 + rootfs_caps + usize::from(flags & proto::EXEC_NET != 0);
        let endpoint = caps.get(index).copied().ok_or("EXEC missing authorized GPU buffer endpoint")?;
        // procd's permit: BIND only, for the program's principal, without DERIVE.
        if cap::identify(endpoint).is_ok_and(|(_, r)| r.contains(Rights::DERIVE)) {
            return Err(String::from("the GPU buffer capability carries DERIVE: refused"));
        }
        Some(gpu::Access::authorized(endpoint, owner))
    } else { None };
    let detect = if flags & proto::EXEC_GPU_DETECT != 0 {
        let index = 3 + rootfs_caps + usize::from(flags & proto::EXEC_NET != 0) + usize::from(flags & proto::EXEC_GPU_BUFFER != 0);
        let endpoint = caps.get(index).copied().ok_or("EXEC missing authorized detection endpoint")?;
        // procd sends it badged with the program's principal and without DERIVE: one that
        // could mint other badges would let this linuxd (an instance is only as trusted as
        // its program) be any owner at detectd. Refused.
        if cap::identify(endpoint).is_ok_and(|(_, r)| r.contains(Rights::DERIVE)) {
            return Err(String::from("the detect capability carries DERIVE: refused"));
        }
        Some(detect::Access::authorized(endpoint))
    } else {
        None
    };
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
        if share::is_share(folder) {
            share::ensure_folder(folder);
        } else if !folder.starts_with('?') && folder != "/" {
            remote::ensure_folder(folder);
        }
    }

    let elf: Arc<bytes::Bytes> = Arc::new(take_frame(elf_cap, elf_len).ok_or_else(|| {
        let kinds: Vec<String> = caps.iter().map(|&c| alloc::format!("{:?}", cap::identify(c).map(|(k, _)| k))).collect();
        alloc::format!("cannot map the ELF frame ({} bytes; caps {})", elf_len, kinds.join(", "))
    })?.into());
    let rootfs = match rootfs_cap {
        Some(c) => Some(bytes::ArchiveBytes::take_at(c, (flags >> prism_abi::linux::EXEC_ROOTFS_SHIFT) as usize * 512, rootfs_len).ok_or("cannot map rootfs frame")?),
        None if rootfs_len != 0 && !stored_rootfs => return Err(String::from("missing rootfs frame")),
        None => None,
    };

    // The root file system index and the ELF are prepared before the table is taken: a
    // large root file system takes a while, and every running program's syscalls wait
    // behind a writer.
    let mut vfs = vfs::Vfs::with_mounts(&mounts);
    if stored_rootfs {
        let node = flags >> proto::EXEC_ROOTFS_SHIFT;
        let files = vfs.load_stored_tar(node, rootfs_len as u64).map_err(|e| alloc::format!("root file system node #{node}: {e}"))?;
        if trace {
            dprintln!("linuxd: {name}: rootfs with {files} files, read from the store as they are used");
        }
    }
    if let Some(tar) = rootfs {
        let files = vfs.load_tar(tar);
        if trace {
            dprintln!("linuxd: {name}: rootfs with {files} files");
        }
    }
    let exe_path = if name.starts_with('/') { name.clone() } else { alloc::format!("/bin/{name}") };
    vfs.set_exe_path(&exe_path);
    // The program is a file at the path /proc/self/exe names, as on Linux: a program that
    // starts itself again finds it there (Node's child_process.spawn(process.execPath)
    // got ENOENT). The node shares the image's bytes; a root file system that has a file
    // at that path keeps its own.
    vfs.expose_exe(&exe_path, &elf);
    let mut random = [0u8; 16];
    sys::fill_random(&mut random);
    let parsed = prism_elf::linux::Image::parse(&elf).map_err(|e| alloc::format!("ELF: {e:?}"))?;
    let interpreter = if let Some(path) = parsed.interpreter {
        let node = vfs.lookup(path).map_err(|e| alloc::format!("interpreter {path}: errno {e}"))?;
        if !matches!(vfs.nodes[node].kind, vfs::Kind::File) { return Err(alloc::format!("interpreter {path} is not a file")); }
        Some(vfs.nodes[node].data.clone())
    } else { None };
    let prepared = loader::Prepared::new(&elf, interpreter.as_ref().map(|v| v.as_slice()))?;
    let kpid = thread::process_kernel_pid(process).map_err(|e| alloc::format!("process pid: {e:?}"))?;

    let mut st = write_state();
    reclaim_dead(&mut st);
    let slot = st.free_slot_now().ok_or("too many Linux processes")?;
    let pid = state::next_pid();
    let mut m = mm::Mm::new(slot, process);
    m.pool = remote::pool_of(owner);
    let loaded = loader::load(&mut m, &prepared, None, &argv, &envp, &random)?;
    let priority = priority.clamp(1, 11);
    attach_supervisors(process);
    let (tcap, index) = process::new_thread(process, loaded.entry, loaded.rsp, priority).map_err(|e| alloc::format!("thread: errno {e}"))?;

    let mut fds = Vec::new();
    // Open for reading and writing, as a terminal's three descriptors are on Linux: libuv
    // (Node.js) takes a terminal whose F_GETFL says O_RDONLY as not writable, and every
    // console.log failed with EPIPE without a write being tried.
    for _ in 0..3 {
        fds.push(Some(Fd::new(FdKind::Console, crate::linux::O_RDWR, 0)));
    }
    let cwd = vfs.lookup("/").unwrap_or(vfs::ROOT);
    st.tasks[slot] = Some(alloc::sync::Arc::new(TaskCell::new(Task {
        argv,
        started_us: sys::now_us(),
        kpid,
        pid,
        ppid: 1,
        pgid: pid,
        sid: pid,
        name: name.clone(),
        process,
        console,
        net: net_cap.unwrap_or(0),
        no_network: flags & proto::EXEC_NO_NET != 0,
        nets: netsel::take_pending(kpid).or_else(|| if state::instance() { netsel::take_pending(0) } else { None }),
        route_hint: 0,
        watching: Default::default(),
        gpu,
        detect,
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
        trace,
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
        priority,
        children: Vec::new(),
        zombies: Vec::new(),
        exe: elf,
        owner,
        vfork: None,
        borrowed: false,
    })));
    drop(st);
    thread::start(tcap).map_err(|e| alloc::format!("start: {e:?}"))?;
    if trace {
        dprintln!("linuxd: {name}: started pid {pid} (kernel pid {kpid}) entry {:#x} rsp {:#x}", loaded.entry, loaded.rsp);
    }
    Ok(pid)
}

/// Tasks whose process died behind our back (killed through `procd`) are released.
/// Has the task's kernel process died behind our back (no threads left)? Never for a
/// vfork child before exec: its own process is empty by design, its thread runs in the
/// parent's (it ends through its exit or a signal, or with its parent: `finish`).
fn process_gone(t: &Task) -> bool {
    t.vfork.is_none() && thread::process_info(t.process).map(|(threads, _)| threads == 0).unwrap_or(true)
}

fn reclaim_dead(st: &mut State) {
    for slot in 0..st.tasks.len() {
        let dead = match st.at(slot) {
            Some(c) => process_gone(&c.lock()),
            None => false,
        };
        if dead {
            finish(st, slot, "killed");
        }
    }
}

/// End a task with signal `sig` (its default action, or SIGKILL): destroy the kernel process
/// and account for it.
/// `linux::TERMINATE`: ask a program to stop, from outside (procd, before it ends the
/// program): the signal goes to every process of it, the first one first, as a service
/// manager stops a service. To the first alone is not enough: a shell that started the
/// others and waits for them takes its signal only when they have ended. `kpid` 0: the
/// program of this instance (every process here); else the process with that kernel pid
/// and its descendants. True when a process was signalled.
fn terminate_request(st: &mut State, kpid: u64, sig: u64) -> bool {
    let sig = if sig == 0 { signal::SIGTERM } else { sig };
    // (Linux pid, parent's pid, slot) of every process, lowest pid first.
    let mut all: Vec<(u32, u32, usize)> =
        st.tasks.iter().enumerate().filter_map(|(i, c)| c.as_ref().map(|c| (c.pid, c.ppid.load(core::sync::atomic::Ordering::Relaxed), i))).collect();
    all.sort();
    let slots: Vec<usize> = if kpid == 0 {
        all.iter().map(|p| p.2).collect()
    } else {
        let Some(root) = st.tasks.iter().flatten().find(|c| c.kpid == kpid).map(|c| c.pid) else { return false };
        let mut family = alloc::vec![root];
        // Children have higher pids than their parents here, so one pass in order finds
        // every descendant.
        for (pid, ppid, _) in &all {
            if family.contains(ppid) && !family.contains(pid) {
                family.push(*pid);
            }
        }
        all.iter().filter(|p| family.contains(&p.0)).map(|p| p.2).collect()
    };
    let mut signalled = 0;
    for slot in slots {
        let Some(cell) = st.at(slot) else { continue };
        let outcome = {
            let mut t = cell.lock();
            if t.exited {
                continue;
            }
            if signalled == 0 {
                dprintln!("linuxd: {} (pid {}) and its processes are asked to stop (signal {sig})", t.name, t.pid);
            }
            signalled += 1;
            signal::send(&mut t, None, sig, SigInfo { code: signal::SI_USER, ..SigInfo::default() })
        };
        // No handler: the signal's default ends it, as it would under Linux.
        if let signal::Outcome::Terminate(sig) = outcome {
            terminate(st, slot, sig);
        }
    }
    signalled != 0
}

pub fn terminate(st: &mut State, slot: usize, sig: u64) {
    if let Some(cell) = st.at(slot) {
        {
            let mut t = cell.lock();
            t.exited = true;
            t.exit_signal = sig as i32;
        }
        finish(st, slot, "signalled");
    }
}

/// A task ended: `how` is "exited" (exit/exit_group), "faulted", "signalled" (a signal's
/// default action) or "killed" (its kernel process died behind our back, e.g. `kill` on the
/// shell). Its parent gets the wait status and SIGCHLD; its children are orphaned, or taken
/// down with it when it was killed from outside, so `kill nginx` ends the workers too.
pub fn finish(st: &mut State, slot: usize, how: &str) {
    let Some(cell) = st.tasks[slot].take() else { return };
    state::TABLE_GEN.fetch_add(1, Ordering::Relaxed);
    // Its owner's last process: the owner's shared memory and memory mounts go with it.
    let principal = prism_abi::auth::principal_of(cell.owner);
    if !st.tasks.iter().flatten().any(|c| prism_abi::auth::principal_of(c.owner) == principal) {
        let n = shm::drop_owner(principal);
        if n > 0 {
            dprintln!("linuxd: the last process of principal {principal} ended: {n} shared-memory name(s) dropped");
        }
    }
    let (pid, ppid, pgid, exit_code, exit_signal) = {
        let mut t = cell.lock();
        if how == "killed" && t.exit_signal == 0 {
            t.exit_signal = signal::SIGKILL as i32;
        }
        t.exited = true;
        // A vfork child that ends before it execs: its parent's thread goes on, and its own
        // thread (in the parent's process) ends: with the reply to its exit when that is
        // what ended it, with REPLY_KILL when parked, through an interrupt when running.
        // Its route goes now in every case (an exit's reply sends no message after it, and
        // the parent may give the index to a new thread at once): an interrupt still to
        // come reaches the parent's task, which has no such thread and answers REPLY_KILL.
        if let Some(v) = t.vfork.take() {
            state::vfork_release(t.pid, v.parent_kpid);
            if let Some(th) = t.threads.first() {
                state::remove_route(v.parent_kpid, th.index);
                if th.wait.is_some() {
                    let _ = ipc::Message::new(REPLY_KILL);
                    let _ = thread::foreign_resume(th.cap);
                } else if how != "exited" {
                    let _ = thread::foreign_interrupt(th.cap);
                }
            }
        }
        if t.trace || how != "exited" {
            dprintln!("linuxd: {} pid {} {how} (code {}, signal {}, {} syscalls)", t.name, t.pid, t.exit_code, t.exit_signal, t.syscalls);
        }
        (t.pid, t.ppid, t.pgid, t.exit_code, t.exit_signal)
    };
    wake::report(sys::now_us());
    // Its kernel process, memory and descriptors go once the table is free (`teardown`,
    // from the graveyard): that is the slow part, and it held every other process's
    // syscalls for seconds.
    wake::phase("finish: children and parent");
    // Under the table's write lock: children and parent are found from their cells' pids
    // without locking each task (one busy in a long call held every Linux syscall behind
    // this scan, at every exit of one of Frigate's many ffmpeg children).
    let child_slots: Vec<usize> = (0..st.tasks.len()).filter(|&i| st.at(i).is_some_and(|c| c.ppid.load(core::sync::atomic::Ordering::Acquire) == pid)).collect();
    for cs in child_slots {
        // A vfork child still on this task's memory had its thread in this task's process:
        // it ends with it (an exit leaves no child of ours running on freed memory).
        let in_vfork = st.at(cs).is_some_and(|c| c.try_lock().is_some_and(|ct| ct.vfork.as_ref().is_some_and(|v| v.parent_kpid == cell.kpid)));
        if how == "killed" || in_vfork {
            finish(st, cs, "killed");
        } else if let Some(c) = st.at(cs) {
            c.ppid.store(1, core::sync::atomic::Ordering::Release);
            c.lock().ppid = 1;
        }
    }
    let status = if exit_signal != 0 { exit_signal } else { (exit_code & 0xff) << 8 };
    let Some(ps) = st.tasks.iter().position(|p| p.as_ref().is_some_and(|p| p.pid == ppid)) else {
        state::bury(cell, slot);
        return;
    };
    let pcell = st.at(ps).unwrap();
    let exit = (pid, pgid, status, exit_code, exit_signal);
    // The parent's lock is not waited for here, with the table held: a parent busy in a
    // long call (Frigate's main process forking or reading /proc while one of its ffmpegs
    // ended) held every Linux call of the node for that long (soak 83 on VM 135: an
    // exit_group holding the table 782 ms). A busy parent gets the end in its mailbox.
    let outcome = match pcell.try_lock() {
        Some(mut p) => deliver_exit(&mut p, exit),
        None => {
            pcell.post_exit(exit);
            wake::kick_task(pcell.kpid);
            signal::Outcome::Done
        }
    };
    state::bury(cell, slot);
    if let signal::Outcome::Terminate(sig) = outcome {
        terminate(st, ps, sig);
    }
}

/// A child's end, to its parent (under the parent's lock): the zombie wait4 collects, and
/// SIGCHLD.
fn deliver_exit(p: &mut Task, (pid, pgid, status, exit_code, exit_signal): (u32, u32, i32, i32, i32)) -> signal::Outcome {
    p.children.retain(|&(c, _)| c != pid);
    // A parent that ignores SIGCHLD (or asks for SA_NOCLDWAIT) does not collect children.
    let reaps = p.sigactions[signal::SIGCHLD as usize][0] != signal::SIG_IGN && signal::flags(p, signal::SIGCHLD) & signal::SA_NOCLDWAIT == 0;
    if reaps {
        p.zombies.push((pid, pgid, status));
        wake::kick_task(p.kpid);
    }
    let info = SigInfo {
        code: if exit_signal != 0 { signal::CLD_KILLED } else { signal::CLD_EXITED },
        pid,
        status: if exit_signal != 0 { exit_signal } else { exit_code & 0xff },
        addr: 0,
    };
    signal::send(p, None, signal::SIGCHLD, info)
}

/// Children's ends posted while the task was busy (`finish`), delivered by its lock holder.
fn deliver_exits(cell: &TaskCell, t: &mut Task) {
    for exit in cell.take_exits() {
        if let signal::Outcome::Terminate(sig) = deliver_exit(t, exit) {
            // SIGCHLD's action ends the process (as `resume_thread` does for a signal).
            t.exited = true;
            t.exit_signal = sig as i32;
            let _ = thread::process_destroy(t.process);
            return;
        }
    }
}

/// A task that left the table: its kernel process, memory and descriptors go now (with
/// no table lock held; a handler still in flight for it finishes first).
pub fn teardown(cell: alloc::sync::Arc<TaskCell>) {
    let mut t = cell.lock();
    wake::phase("teardown: destroying the process");
    let _ = thread::process_destroy(t.process);
    wake::phase("teardown: unmapping");
    t.mm.clear(true);
    wake::phase("teardown: writing shared files back");
    filemap::collect();
    wake::phase("teardown: releasing descriptors");
    t.release();
}

// --- the supervisor loop ----------------------------------------------------------------------

fn reply_for(act: &Action, regs: &Regs) -> ipc::Message<'static> {
    match act {
        Action::Ret(v) => ipc::Message::new(REPLY_RETURN).word(*v as u64),
        Action::Regs => regs.reply(),
        Action::Kill => ipc::Message::new(REPLY_KILL),
        Action::Park(_) => ipc::Message::new(REPLY_PARK),
    }
}

/// Before thread `ti` returns to user mode: take a pending signal, if one is deliverable.
/// `act` is how its syscall ended; the returned action is what the reply carries.
fn with_signals(t: &mut Task, ti: usize, regs: &mut Regs, act: Action) -> Action {
    let interrupted = match &act {
        // A store call in flight is not interrupted: its signals wait for the result.
        Action::Park(Wait::Store | Wait::Vfork { .. }) => return act,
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

/// A vfork child's call, fault or interrupt runs on its parent's memory: the parent's
/// cell is locked and its memory record swapped into the child for as long as this guard
/// lives (child's lock first, then the parent's; nothing locks a child while holding its
/// parent). A no-op for any other task.
pub struct ParentMemory<'a> {
    guard: Option<state::TaskGuard<'a>>,
    child: *mut Task,
}

impl<'a> ParentMemory<'a> {
    pub fn borrow(parent: Option<&'a alloc::sync::Arc<TaskCell>>, child: &mut Task) -> ParentMemory<'a> {
        // Already borrowed by an enclosing call (a re-check or a signal inside it).
        let parent = if child.borrowed { None } else { parent };
        let child: *mut Task = child;
        let guard = parent.map(|p| {
            let asked = sys::now_us();
            wake::phase("vfork: waiting for the parent");
            let mut g = p.lock();
            let waited = sys::now_us() - asked;
            PARENT_WAIT[0].fetch_add(1, Ordering::Relaxed);
            PARENT_WAIT[1].fetch_add(waited, Ordering::Relaxed);
            PARENT_WAIT[2].fetch_max(waited, Ordering::Relaxed);
            wake::phase("handling (on the parent's memory)");
            // SAFETY: `child` is the caller's locked task, alive and not otherwise touched
            // while this swap is made (and undone in `drop`).
            unsafe {
                core::mem::swap(&mut (*child).mm, &mut g.mm);
                (*child).borrowed = true;
            }
            g
        });
        ParentMemory { guard, child }
    }
}

impl Drop for ParentMemory<'_> {
    fn drop(&mut self) {
        if let Some(g) = &mut self.guard {
            // SAFETY: as in `borrow`; the caller's task outlives this guard.
            unsafe {
                core::mem::swap(&mut (*self.child).mm, &mut g.mm);
                (*self.child).borrowed = false;
            }
        }
    }
}

/// vfork children's borrows of their parents' memory: count, total and longest wait for
/// the parent's lock (us; the 30 s summary). A child's call waits for whatever its parent
/// is doing, and so does the serve thread handling it.
static PARENT_WAIT: [core::sync::atomic::AtomicU64; 3] = [const { core::sync::atomic::AtomicU64::new(0) }; 3];

/// The parent cell of a vfork child (None for any other task).
fn vfork_parent(t: &Task) -> Option<alloc::sync::Arc<TaskCell>> {
    t.vfork.as_ref().map(|v| v.parent.clone())
}

/// The task a kernel thread's message is for: (its task's kernel pid, the badge's kernel
/// pid, thread index), through the vfork routes (a vfork child's thread runs in its
/// parent's process).
fn target(badge: u64) -> (u64, u64, u32) {
    let (kpid, index) = (badge >> 16, (badge & 0xFFFF) as u32);
    (state::route(kpid, index), kpid, index)
}

/// A message from a thread whose task is gone: a vfork child's route goes with it.
fn gone(original: u64, routed: u64, index: u32) -> ipc::Message<'static> {
    if routed != original {
        state::remove_route(original, index);
    }
    ipc::Message::new(REPLY_KILL)
}

fn handle_syscall(msg: &ipc::Reply) -> ipc::Message<'static> {
    let kpid = target(msg.badge()).0;
    wake::enter(kpid);
    wake::serving(true);
    let r = handle_syscall_in(msg);
    wake::leave();
    // The reply is built in the IPC buffer: what follows makes IPC of its own. Store files
    // this call closed are closed first (as this task's owner), then woken calls run.
    ipc::keep_message(|| {
        storeop::run_drops();
        run_deferred();
    });
    wake::serving(false);
    r
}

/// Run the wake-ups this serve thread's call made (S0 of the waiting-core proposal): each
/// woken task's threads waiting on what changed are re-checked here, on this CPU, not by
/// the event thread. A task busy in another call gets them in its mailbox (its holder runs
/// them before letting go) and, should that holder have looked already, the event thread.
pub fn run_deferred() {
    let mut rounds = 0;
    loop {
        let list = wake::take_deferred();
        if list.is_empty() {
            return;
        }
        rounds += 1;
        if rounds > 32 {
            wake::to_event_thread(&list);
            return;
        }
        let mut by: alloc::collections::BTreeMap<u64, Vec<u64>> = alloc::collections::BTreeMap::new();
        for &(k, key) in &list {
            let e = by.entry(k).or_default();
            if !e.contains(&key) {
                e.push(key);
            }
        }
        for (kpid, keys) in by {
            let Some(cell) = read_state().cell(kpid) else { continue };
            let Some(mut t) = cell.try_lock() else {
                for &key in &keys {
                    wake::trace(kpid, key, b'B');
                    cell.post_wake(key);
                }
                let back: Vec<(u64, u64)> = keys.iter().map(|&key| (kpid, key)).collect();
                wake::to_event_thread(&back);
                continue;
            };
            if t.exited || t.exporting {
                continue;
            }
            wake::enter(kpid);
            let mut keys = keys;
            for key in cell.take_wakes() {
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
            let keys = (!keys.contains(&wake::KEY_ANY)).then_some(keys);
            let mut next = u64::MAX;
            let started = sys::now_us();
            recheck_by().store(b'W', Ordering::Relaxed);
            recheck_keys(&mut t, sys::now_us(), &mut next, keys.as_deref(), false);
            recheck_by().store(b'E', Ordering::Relaxed);
            after_settle(&cell, &mut t);
            t.attend_us += sys::now_us().saturating_sub(started);
            if next != u64::MAX {
                wake::note_deadline(kpid, next);
            }
            wake::leave();
        }
    }
}

fn handle_syscall_in(msg: &ipc::Reply) -> ipc::Message<'static> {
    let (kpid, original_kpid, index) = target(msg.badge());
    let _ = original_kpid;
    let mut regs = Regs::from_msg(msg);
    let nr = regs.nr();
    wake::doing(nr);
    // Syscalls that reach across processes (fork, kill, process groups, wait) own the
    // whole table; every other one shares it and locks just its task, so the syscalls of
    // different processes are handled in parallel, each on the CPU that made it.
    if process::handles(nr, regs.args()[0]) {
        wake::phase("waiting for the table");
        let mut st = write_state();
        wake::phase("holding the table");
        let Some(slot) = st.slot_of(kpid) else {
            dprintln!("linuxd: syscall {nr} from unknown process {kpid} (badge kpid {original_kpid}, thread {index}); killed");
            return ipc::Message::new(REPLY_KILL);
        };
        let cell = st.at(slot).unwrap();
        let ti = {
            let mut t = cell.lock();
            let Some(ti) = t.thread_by_index(index) else {
                dprintln!("linuxd: {}: syscall from unknown thread {index}; killed", t.name);
                return ipc::Message::new(REPLY_KILL);
            };
            t.threads[ti].in_syscall = true;
            remote::act_as(t.owner);
            ti
        };
        // No task lock across the dispatch: a kill may end other tasks, which locks
        // their cells, and this one's own cell if it is among them.
        let act = process::dispatch(&mut st, slot, ti, &mut regs);
        // The task may be gone (a signal sent to itself ended it).
        let Some(cell) = st.at(slot) else { return ipc::Message::new(REPLY_KILL) };
        let (act, ended) = {
            let mut t = cell.lock();
            let r = settle(&mut t, index, &mut regs, act);
            after_settle(&cell, &mut t);
            r
        };
        if let Some(how) = ended {
            finish(&mut st, slot, how);
        }
        // The table guard's drop tears down tasks that ended (store calls through the
        // IPC buffer): before the reply is built.
        drop(st);
        return reply_for(&act, &regs);
    }
    // A look at /proc shows the other tasks: the view is refreshed with the whole table.
    let proc_fds = {
        let st = read_state();
        let Some(cell) = st.cell(kpid) else {
            dprintln!("linuxd: syscall {nr} from unknown process {kpid} (badge kpid {original_kpid}, thread {index}); killed");
            return ipc::Message::new(REPLY_KILL);
        };
        drop(st);
        let mut t = cell.lock();
        procfs::requested(&mut t, nr, regs.args())
    };
    if let Some((fds, scope)) = proc_fds {
        // The view is built from the table, not written to it (only the viewer's own /proc,
        // under its lock): a shared hold. Under the write lock, each open under /proc (ffmpeg
        // and psutil open many) stood every other Linux syscall behind a 0.4-1.4 s rebuild.
        // The table is held only to take the cells; the walk runs with it let go.
        let (cells, viewer) = {
            let st = read_state();
            let viewer = st.slot_of(kpid).and_then(|slot| st.at(slot));
            let cells: Vec<alloc::sync::Arc<TaskCell>> = st.tasks.iter().flatten().cloned().collect();
            (cells, viewer)
        };
        if let Some(viewer) = viewer {
            let started = sys::now_us();
            procfs::refresh(&cells, &viewer, fds, scope);
            state::note_refresh(sys::now_us() - started);
        }
    }
    let (reply, ended) = {
        wake::phase("waiting to read the table");
        // The table is held just long enough to find the task (and reserve a fork's
        // slot); the handler runs under the task's own lock, so a slow syscall of one
        // process (a store read, an exec) delays no other.
        let is_fork = process::is_fork(nr, regs.args()[0]);
        let (cell, reserved) = {
            let st = read_state();
            let Some(cell) = st.cell(kpid) else { return ipc::Message::new(REPLY_KILL) };
            (cell, if is_fork { st.free_slot() } else { None })
        };
        wake::phase("waiting for the task");
        let mut t = cell.lock();
        wake::phase("handling");
        // Children's ends posted while another call held the task go in first: a wait4 or
        // waitid now (WNOHANG too) sees every child that has ended.
        deliver_exits(&cell, &mut t);
        if t.exited {
            if let Some(slot) = reserved {
                state::release_slot(slot);
            }
            return ipc::Message::new(REPLY_KILL);
        }
        if net::resolv_requested(&mut t, nr, regs.args()) {
            net::refresh_resolv(&mut t);
        }
        let Some(ti) = t.thread_by_index(index) else {
            dprintln!("linuxd: {}: syscall from unknown thread {index}; killed", t.name);
            if let Some(slot) = reserved {
                state::release_slot(slot);
            }
            return ipc::Message::new(REPLY_KILL);
        };
        t.threads[ti].in_syscall = true;
        remote::act_as(t.owner);
        storeop::allow(nr);
        // A vfork child runs on its parent's memory, the call's end (signal frames) too;
        // its execve reads the arguments there and loads the image into its own process.
        let parent = vfork_parent(&t);
        if parent.is_some() {
            // Its store calls are made here, on the borrowed memory: a store worker would
            // complete a read into the child's own, empty memory record.
            storeop::disallow();
        }
        let mut memory = ParentMemory::borrow(parent.as_ref(), &mut t);
        // What the call will have changed for the program's inotify watches, if it has any.
        let note = if parent.is_none() { inotify::before(&mut t, nr, regs.args()) } else { None };
        let act = if parent.is_some() && nr == linux::SYS_EXECVE {
            let args = process::exec_args(&mut t, regs.args());
            drop(memory);
            memory = ParentMemory::borrow(None, &mut t);
            match args {
                Ok(args) => process::execve_vfork(&mut t, ti, &mut regs, args),
                Err(e) => Action::Ret(-e),
            }
        } else if parent.is_some() && (nr == 322 || nr == linux::SYS_CLONE || is_fork) {
            // execveat, a thread, or a process of its own, from a vfork child: not supported
            // (glibc's fexecve falls back to execve of /proc/self/fd/N). Said once per program,
            // to see if anything real does it.
            if !t.hist.contains_key(&(nr as u16)) {
                dprintln!("linuxd: {} pid {}: {} in a vfork child before exec: ENOSYS", t.name, t.pid, linux::name(nr));
            }
            Action::Ret(-linux::ENOSYS)
        } else if is_fork {
            process::fork(reserved, &cell, &mut t, ti, &regs)
        } else {
            sys::dispatch(&mut t, ti, &mut regs)
        };
        storeop::disallow();
        // A store call left for a store worker (storeop.rs): the thread parks, and this
        // serve thread goes back to the other calls of its CPU.
        let act = match storeop::is_deferred(&act).then(storeop::take).flatten() {
            Some(op) => {
                storeop::submit(t.kpid, index, t.owner, op);
                Action::Park(Wait::Store)
            }
            None => {
                // A store call left by a path that did not answer "deferred" (a bug): never
                // run by a later call.
                if storeop::take().is_some() {
                    dprintln!("linuxd: {}: a store call was left behind by {}; dropped", t.name, linux::name(nr));
                }
                act
            }
        };
        if let Some(note) = note {
            match &act {
                Action::Ret(v) => inotify::after(&t, note, *v),
                // A store worker completes the call: `resume_thread` queues the events then.
                Action::Park(Wait::Store) => {
                    if let Some(ti) = t.thread_by_index(index) {
                        t.threads[ti].watch_note = Some(note);
                    }
                }
                _ => {}
            }
        }
        let (act, ended) = settle(&mut t, index, &mut regs, act);
        after_settle(&cell, &mut t);
        drop(memory);
        (reply_for(&act, &regs), ended)
    };
    // A child built by a fork goes into the table now, with no task lock held, and
    // starts; its parent learns the pid from the reply after that.
    ipc::keep_message(|| {
        process::insert_children();
        if let Some(how) = ended {
            finish_by_kpid(kpid, how);
        }
    });
    reply
}

/// A thread parked: what ends its wait, for the event thread. A deadline is noted; a
/// network wait registers the task with the network's wake-ups; pipes, socket pairs and
/// futexes registered the task themselves when they found nothing to do.
fn note_wait(t: &mut Task, ti: usize, regs: &Regs, w: &Wait, now: u64) {
    let deadline = match w {
        Wait::Sleep(d) => Some(*d),
        Wait::Stdin { .. } => Some(now + 50_000),
        Wait::FileLock { .. } => Some(now + 10_000),
        Wait::Futex { deadline, .. } | Wait::Socket { deadline } | Wait::Epoll { deadline } | Wait::Poll { deadline } | Wait::Sigset { deadline, .. } => *deadline,
        Wait::Child | Wait::Suspend { .. } | Wait::Store | Wait::Vfork { .. } => None,
    };
    if let Some(d) = deadline {
        wake::note_deadline(t.kpid, d);
    }
    let on_net = match w {
        Wait::Epoll { .. } | Wait::Poll { .. } => true,
        Wait::Socket { .. } => {
            let nr = regs.nr();
            if matches!(nr, linux::SYS_READ | linux::SYS_WRITE | linux::SYS_READV | linux::SYS_WRITEV | linux::SYS_PREAD64 | linux::SYS_PWRITE64) {
                t.fd(regs.args()[0]).is_ok_and(|f| matches!(f.kind, FdKind::Socket(_) | FdKind::Unix(_)))
            } else {
                true
            }
        }
        _ => false,
    };
    t.threads[ti].on_net = on_net;
    if on_net {
        wake::net_wait_new(t.kpid);
    }
}

/// The syscall just handled woke a thread of its own task (a futex, a pipe between
/// threads): finish those waits now, on this CPU, instead of through the event thread.
pub fn after_settle(cell: &TaskCell, t: &mut Task) {
    if t.exited {
        return;
    }
    deliver_exits(cell, t);
    if t.exited {
        return;
    }
    // Wake-ups other calls posted while this one held the task (`run_deferred`).
    let posted = cell.take_wakes();
    if !posted.is_empty() {
        let mut next = u64::MAX;
        let keys = (!posted.contains(&wake::KEY_ANY)).then_some(posted);
        let was = recheck_by().swap(b'M', Ordering::Relaxed);
        recheck_keys(t, sys::now_us(), &mut next, keys.as_deref(), false);
        recheck_by().store(was, Ordering::Relaxed);
        if next != u64::MAX {
            wake::note_deadline(t.kpid, next);
        }
    }
    let mut rounds = 0;
    while rounds < 4 && let Some(keys) = wake::take_self() {
        rounds += 1;
        let mut next = u64::MAX;
        // Only the threads waiting on what this call changed (a pipe or eventfd between
        // two threads of the task): every parked thread was re-checked here, by the serve
        // thread, after each such call.
        let keys = (!keys.contains(&wake::KEY_ANY)).then_some(keys);
        recheck_keys(t, sys::now_us(), &mut next, keys.as_deref(), false);
        if next != u64::MAX {
            wake::note_deadline(t.kpid, next);
        }
    }
}

/// After a syscall's action is known: deliver pending signals, park or end the thread.
/// Returns the action to reply with and, when the whole process ended, how (`finish`
/// needs the table, which the caller takes).
fn settle(t: &mut Task, index: u32, regs: &mut Regs, act: Action) -> (Action, Option<&'static str>) {
    {
        let nr = regs.nr() as u16;
        let e = t.hist.entry(nr).or_insert((0, 0, 0));
        e.0 += 1;
        if let Action::Ret(v) = act && v < 0 {
            e.1 += 1;
            e.2 = v;
        }
        if matches!(nr as u64, linux::SYS_READ | linux::SYS_WRITE | linux::SYS_RECVFROM | linux::SYS_SENDTO | linux::SYS_POLL | linux::SYS_EPOLL_WAIT | linux::SYS_FUTEX) {
            *t.hist_fds.entry((nr, regs.args()[0])).or_insert(0) += 1;
        }
    }
    // The thread may have left (a signal ended it).
    let Some(ti) = t.thread_by_index(index) else { return (Action::Kill, None) };
    let act = with_signals(t, ti, regs, act);
    t.threads[ti].in_syscall = false;
    match &act {
        Action::Park(w) => {
            t.threads[ti].wait = Some(w.clone());
            t.threads[ti].regs = *regs;
            let now = sys::now_us();
            t.threads[ti].parked_at = now;
            t.threads[ti].reported_at = 0;
            note_wait(t, ti, regs, w, now);
        }
        Action::Kill => {
            if t.exited {
                let how = if t.exit_signal != 0 { "signalled" } else { "exited" };
                return (act, Some(how));
            }
            process::thread_exit(t, ti);
        }
        _ => {}
    }
    (act, None)
}

/// End the task with kernel pid `kpid`, if it is still in the table.
fn finish_by_kpid(kpid: u64, how: &str) {
    let mut st = write_state();
    if let Some(slot) = st.slot_of(kpid) {
        finish(&mut st, slot, how);
    }
}

/// The kernel interrupted a running thread for us (`ForeignInterrupt`): deliver what is
/// pending, or let it continue unchanged.
fn handle_interrupt(msg: &ipc::Reply) -> ipc::Message<'static> {
    let kpid = target(msg.badge()).0;
    let r = handle_interrupt_in(msg);
    ipc::keep_message(|| drain_mailbox(kpid));
    r
}

fn handle_interrupt_in(msg: &ipc::Reply) -> ipc::Message<'static> {
    let (kpid, original_kpid, index) = target(msg.badge());
    let mut regs = Regs::from_msg(msg);
    let (reply, ended) = {
        let st = read_state();
        let Some(cell) = st.cell(kpid) else { return gone(original_kpid, kpid, index) };
        drop(st);
        let mut t = cell.lock();
        let Some(ti) = t.thread_by_index(index) else { return ipc::Message::new(REPLY_KILL) };
        remote::act_as(t.owner);
        let parent = vfork_parent(&t);
        let memory = ParentMemory::borrow(parent.as_ref(), &mut t);
        let act = with_signals(&mut t, ti, &mut regs, Action::Regs);
        drop(memory);
        (reply_for(&act, &regs), matches!(act, Action::Kill))
    };
    if ended {
        ipc::keep_message(|| finish_by_kpid(kpid, "signalled"));
    }
    reply
}

/// Wake-ups posted to `kpid`'s mailbox while a fault or an interrupt held it: run now, if
/// the task can be taken (else its holder runs them). Faults hold a task as calls do (a
/// 460 KB frame copied into fresh pages faults page after page), but only a call's end ran
/// the mailbox: a wake-up posted meanwhile waited for the task's next call (329 ms in the
/// frame-pipe stress case).
fn drain_mailbox(kpid: u64) {
    let Some(cell) = read_state().cell(kpid) else { return };
    if !cell.has_wakes() {
        return;
    }
    let Some(mut t) = cell.try_lock() else { return };
    if t.exited {
        return;
    }
    wake::enter(kpid);
    after_settle(&cell, &mut t);
    wake::leave();
}

fn handle_fault(msg: &ipc::Reply) -> ipc::Message<'static> {
    let kpid = target(msg.badge()).0;
    let r = handle_fault_in(msg);
    ipc::keep_message(|| drain_mailbox(kpid));
    r
}

fn handle_fault_in(msg: &ipc::Reply) -> ipc::Message<'static> {
    let (kpid, original_kpid, index) = target(msg.badge());
    let (vector, code, addr, rip) = (msg.word(FAULT_VECTOR), msg.word(FAULT_CODE), msg.word(FAULT_ADDR), msg.word(R_RIP));
    let mut regs = Regs::from_msg(msg);
    let st = read_state();
    let Some(cell) = st.cell(kpid) else { return gone(original_kpid, kpid, index) };
    drop(st);
    let mut t = cell.lock();
    // Found before its end and locked after it: its process and frames may be gone and
    // their capability slots reused by another task (a populate would map into that one).
    if t.exited {
        return ipc::Message::new(REPLY_KILL);
    }
    remote::act_as(t.owner);
    // A vfork child faults on its parent's memory.
    let parent = vfork_parent(&t);
    let _memory = ParentMemory::borrow(parent.as_ref(), &mut t);
    t.faults += 1;
    // A task faulting at a power-of-ten count says where (a fault answered "run again"
    // that never stops is a CPU at 100 % and a program that goes nowhere).
    let traced = t.faults.is_power_of_two() && t.faults >= 1024;
    let note = |t: &Task, outcome: &str| if traced {
        dprintln!("linuxd: {} pid {}: fault #{} vector {vector} code {code:#x} addr {addr:#x} rip {rip:#x}: {outcome}", t.name, t.pid, t.faults);
    };
    // A write to a copy-on-write page (error code bit 1): give it a frame of its own
    // and run the instruction again.
    if vector == 14 {
        let write = code & 2 != 0;
        // Memory mapped but not populated yet (error code bit 0 clear: the page was not
        // present) gets its frames and the instruction runs again.
        // A present-page fault on such memory too: a stale entry on this CPU for a page
        // unmapped and mapped again lazily meanwhile.
        if code & 1 == 0 || t.mm.unpopulated(addr) {
            match t.mm.populate(addr, false) {
                Ok(true) => {
                    note(&t, "populated (or already populated): run again");
                    t.last_fault = (0, 0, 0);
                    return reply_for(&Action::Regs, &regs);
                }
                Ok(false) => {}
                Err(e) => dprintln!("linuxd: {}: populating {addr:#x} failed: errno {e}", t.name),
            }
        }
        if write {
            match t.mm.break_cow(addr) {
                Ok(true) => {
                    note(&t, "copy-on-write broken: run again");
                    t.last_fault = (0, 0, 0);
                    return reply_for(&Action::Regs, &regs);
                }
                Ok(false) => {}
                Err(e) => dprintln!("linuxd: {}: copy-on-write at {addr:#x} failed: errno {e}", t.name),
            }
        }
        // Another thread's fault, fork or mprotect remapped this page between the
        // fault and now (unmap then map): the mapping permits the access, so run the
        // instruction again.
        // An instruction fetch (error code bit 4) needs an executable mapping: one from a
        // page mapped no-execute was answered "run again" for ever instead of SIGSEGV.
        if t.mm.permits(addr, write, code & 0x10 != 0) {
            note(&t, "mapping permits it: run again");
            // The same fault again and again: the page tables do not hold what linuxd's
            // record says, or the CPU walks tables they no longer are. Say what each holds;
            // when they disagree the program cannot go on correctly (its memory is not what
            // linuxd thinks), so it gets the fault's signal instead of running on.
            let page = addr & !0xFFF;
            // Per thread: sibling threads (and one spurious fault per CPU after a fork)
            // must not add up to a count that looks like a loop.
            let key = code | (index as u64) << 32;
            t.last_fault = if t.last_fault.0 == page && t.last_fault.1 == key { (page, key, t.last_fault.2.saturating_add(1)) } else { (page, key, 1) };
            let n = t.last_fault.2;
            if n == 3 || (n > 3 && n.is_power_of_two()) {
                let (what, differs) = t.mm.audit(addr);
                dprintln!("linuxd: {} pid {}: fault at {addr:#x} code {code:#x} rip {rip:#x} came back {n} times although the mapping permits it: {what}", t.name, t.pid);
                if differs || n >= 1 << 16 {
                    dprintln!("linuxd: {} pid {}: its memory is not what linuxd's record says: SIGSEGV", t.name, t.pid);
                    t.last_fault = (0, 0, 0);
                } else {
                    return reply_for(&Action::Regs, &regs);
                }
            } else {
                return reply_for(&Action::Regs, &regs);
            }
        }
    }
    let (what, sig) = match vector {
        14 => ("segmentation fault", signal::SIGSEGV),
        13 => ("general protection fault", signal::SIGSEGV),
        6 => ("illegal instruction", signal::SIGILL),
        0 | 16 | 19 => ("arithmetic fault", signal::SIGFPE),
        17 => ("alignment fault", signal::SIGBUS),
        // The kernel could not fill or copy an anonymous page (pool or frames used up):
        // the thread gets SIGBUS now (running it again would fault again).
        prism_abi::foreign::FAULT_NO_MEMORY => ("out of memory (anonymous page)", signal::SIGBUS),
        _ => ("fault", signal::SIGSEGV),
    };
    // A handler for the fault's signal gets the registers of the faulting instruction.
    let mut why = "no handler";
    if let Some(ti) = t.thread_by_index(index)
        && signal::has_handler(&t, sig)
    {
        t.threads[ti].pending.push((sig, SigInfo { code: signal::SEGV_MAPERR, pid: 0, status: 0, addr }));
        let delivered = signal::deliver(&mut t, ti, &mut regs, None);
        why = match delivered {
            Delivered::Frame => "",
            Delivered::Terminate(_) => "its handler's frame could not be written",
            Delivered::None => "the signal was blocked",
        };
        if let Delivered::Frame = delivered {
            // Always said: a program's own fault handler (Python's faulthandler in Frigate)
            // may crash in turn, and only its fault would be seen otherwise.
            let audit = if vector == 14 { t.mm.audit(addr).0 } else { String::new() };
            dprintln!("linuxd: {} pid {}: {what} at {rip:#x} (addr {addr:#x}, err {code:#x}) delivered as signal {sig} to its handler {audit}", t.name, t.pid);
            return reply_for(&Action::Regs, &regs);
        }
    }
    let line = alloc::format!("{}: {what} at {rip:#x} (addr {addr:#x}, err {code:#x})\n", t.name);
    sys::console_write(t.console, line.as_bytes());
    let audit = if vector == 14 { t.mm.audit(addr).0 } else { String::new() };
    dprintln!("linuxd: {} (pid {}, thread {index}, {why}) {audit}", line.trim_end(), t.pid);
    t.exited = true;
    t.exit_code = 128 + sig as i32;
    t.exit_signal = sig as i32;
    drop(t);
    finish_by_kpid(kpid, "faulted");
    ipc::Message::new(REPLY_KILL)
}

fn serve(ep: CapSlot) -> ! {
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        // Capabilities handed out with the reply: ours go once it carried a copy.
        let mut handed: Vec<CapSlot> = Vec::new();
        let reply = match msg.label() {
            proto::EXPORT => {
                let r = migrate::export(&mut write_state(), msg.word(0));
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
                            migrate::export_end(&mut write_state(), msg.word(0), false);
                            ipc::Message::new(1).bytes(alloc::format!("blob frame: {e:?}").as_bytes())
                        }
                    },
                    Err(e) if e.starts_with("busy") => ipc::Message::new(2),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            proto::TERMINATE => {
                let signalled = terminate_request(&mut write_state(), msg.word(0), msg.word(1));
                ipc::Message::new(0).word(signalled as u64)
            }
            proto::EXPORT_END => {
                let found = migrate::export_end(&mut write_state(), msg.word(0), msg.word(1) != 0);
                ipc::Message::new(if found { 0 } else { 1 })
            }
            proto::IMPORT => {
                let (len, flags, owner) = (msg.word(0) as usize, msg.word(1), msg.word(2));
                let caps = msg.caps().to_vec();
                let net = if flags & proto::EXEC_NET != 0 { caps.get(2).copied().unwrap_or(0) } else { 0 };
                let r = match (caps.first(), caps.get(1)) {
                    (Some(&frame), Some(&console)) => match take_frame(frame, len) {
                        Some(blob) => migrate::import(&mut write_state(), &blob, console, net, owner, flags & proto::EXEC_NO_NET != 0),
                        None => Err(String::from("cannot map the blob")),
                    },
                    _ => Err(String::from("IMPORT needs the blob and a console")),
                };
                for c in caps.iter().skip(1) {
                    let _ = cap::delete(*c);
                }
                match r {
                    Ok((pid, process)) => {
                        // An instance that took a program in ends when it ends.
                        state::STARTED.store(true, Ordering::Release);
                        handed.push(process);
                        ipc::Message::new(0).word(pid as u64).cap(process)
                    }
                    Err(e) => {
                        dprintln!("linuxd: import failed: {e}");
                        ipc::Message::new(1).bytes(e.as_bytes())
                    }
                }
            }
            SYSCALL => {
                if ep == syscall_fallback() {
                    grow_serving();
                }
                handle_syscall(&msg)
            }
            INTERRUPT => handle_interrupt(&msg),
            FAULT => handle_fault(&msg),
            // procd's capabilities for an owner's programs (the node-wide linuxd only).
            proto::OWNER if msg.badge() == 0 && !state::instance() => {
                let caps = msg.caps().to_vec();
                // N12: an owner whose programs declare no store use comes without store and
                // fabric capabilities (linuxd then reaches the store for it not at all).
                let (no_store, rootfs_only) = (msg.word(1) & proto::OWNER_NO_STORE != 0, msg.word(1) & proto::OWNER_ROOTFS_ONLY != 0);
                // (Root file system only: the store capability alone, badged as a reader.)
                let given = if no_store { 0 } else if rootfs_only { 1 } else { 2 };
                let services = caps.get(..given);
                let budget_and_share = caps.get(given..).unwrap_or(&[]);
                match (services.is_some(), budget_and_share) {
                    (true, [pool, rest @ ..]) if rest.len() <= 1 => {
                        // (The budget may be split (RLIMIT_DATA): DERIVE on it hands out
                        // part of the owner's own memory, nothing else.)
                        let refused = caps.iter().filter(|&c| c != pool).any(|&c| cap::identify(c).is_ok_and(|(_, r)| r.contains(Rights::DERIVE)));
                        if refused {
                            for c in caps {
                                let _ = cap::delete(c);
                            }
                            ipc::Message::new(1).bytes(b"an owner's capability carries DERIVE: refused")
                        } else {
                            match services {
                                Some(&[store, fabric]) => remote::adopt_owner(msg.word(0), store, fabric),
                                Some(&[store]) => remote::adopt_owner(msg.word(0), store, CapSlot::MAX),
                                _ => {}
                            }
                            remote::adopt_pool(msg.word(0), *pool);
                            if let Some(&share) = rest.first() {
                                share::adopt_owner(msg.word(0), share);
                            }
                            ipc::Message::new(0)
                        }
                    }
                    _ => {
                        for c in caps {
                            let _ = cap::delete(c);
                        }
                        ipc::Message::new(1).bytes(b"OWNER needs the store, fabric and memory budget capabilities")
                    }
                }
            }
            proto::NETWORKS if msg.badge() == 0 => match netsel::add_pending(&msg) {
                Ok(()) => ipc::Message::new(0),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            proto::EXEC => match exec(&msg) {
                Ok(pid) => {
                    state::STARTED.store(true, Ordering::Release);
                    if state::instance() {
                        report_instance("program started");
                    }
                    ipc::Message::new(0).word(pid as u64)
                }
                Err(e) => {
                    dprintln!("linuxd: exec failed: {e}");
                    ipc::Message::new(1).bytes(e.as_bytes())
                }
            },
            proto::LIST => {
                let mut text = String::new();
                match state::try_read_state() {
                    Some(st) => {
                        for cell in st.tasks.iter().flatten() {
                            // Never wait for a cell while holding the table.
                            let Some(t) = cell.try_lock() else {
                                text.push_str(&alloc::format!("busy ? ? {} ? ? ? ?\n", cell.kpid));
                                continue;
                            };
                            // One line per task: name pid ppid kernel-pid threads fds pages syscalls.
                            text.push_str(&alloc::format!("{} {} {} {} {} {} {} {}\n", t.name.rsplit('/').next().unwrap_or("?"), t.pid, t.ppid, t.kpid, t.threads.len(), t.fds.iter().flatten().count(), t.mm.mapped_pages(), t.syscalls));
                        }
                        // A serve thread in one request for over a second is news (a hung
                        // store read, a lock it waits for): say so with every listing.
                        let slow = wake::where_are_we_over(sys::now_us(), 1_000_000);
                        if !slow.is_empty() {
                            dprintln!("linuxd: slow threads: {slow}");
                        }
                    }
                    None => {
                        dprintln!("linuxd: the task table is held; {}", wake::where_are_we(sys::now_us()).replace('\n', "; "));
                    }
                }
                ipc::Message::new(0).bytes(text.as_bytes())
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
    let _ = regs.reply();
    if let Err(e) = thread::foreign_resume(capslot) {
        dprintln!("linuxd: resume failed: {e:?}");
    }
}

/// A parked syscall of thread `ti` finished with `v`: resume the thread, through a signal
/// handler first when one is due. The caller has cleared `wait`.
pub fn resume_thread(t: &mut Task, ti: usize, v: i64) {
    if let Some(note) = t.threads[ti].watch_note.take() {
        inotify::after(t, note, v);
    }
    sys::futex_cancel(t.threads[ti].tid);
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
    // A parked vfork child's call completes on its parent's memory (a read's bytes go there).
    let parent = vfork_parent(t);
    let _memory = ParentMemory::borrow(parent.as_ref(), t);
    let mut unused = u64::MAX;
    check_thread_next(t, ti, now, &mut unused)
}

fn check_thread_next(t: &mut Task, ti: usize, now: u64, next: &mut u64) -> Option<i64> {
    // What the check finds not ready registers this task, whichever task this thread of
    // ours is handling: a signal's check (a child's exit raising SIGCHLD in its parent)
    // registered the child, and the parent, off the pipe's list, waited for the full pass.
    let before = wake::register_as(t.kpid);
    let r = check_thread_inner(t, ti, now, next);
    wake::register_as(before);
    r
}

fn check_thread_inner(t: &mut Task, ti: usize, now: u64, next: &mut u64) -> Option<i64> {
    let w = t.threads[ti].wait.clone()?;
    let track = |d: Option<u64>, next: &mut u64| {
        if let Some(d) = d {
            *next = (*next).min(d);
        }
    };
    match w {
        // Completed by its store worker, never by a re-check.
        Wait::Store => None,
        // The child exec'd or ended: vfork returns its pid.
        Wait::Vfork { child } => crate::state::take_released(child).then_some(child as i64),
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
            if sys::futex_ready(t.threads[ti].tid) { Some(0) }
            else if deadline.is_some_and(|d| now >= d) {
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
        Wait::FileLock { file, lock, .. } => {
            let result = sys::retry_file_lock(file, lock);
            if result.is_none() { track(Some(now + 10_000), next); }
            result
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
        wake::kick_task(t.kpid);
    }
    term
}

/// How often linuxd prints its summary lines (per task, wake-ups, the event thread,
/// store calls, long futex waits): short enough that a stall shows within a minute.
const SUMMARY_US: u64 = 30_000_000;
/// PRISM_MEMSCAN=1 (build time): when the next memory scan is due (uptime us; 0: not
/// set yet, the first comes about 60 s after linuxd starts, then every 5 minutes).
static MEMSCAN_AT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// MiB with one decimal, from 4 KiB pages.
fn mib(pages: u64) -> alloc::string::String {
    alloc::format!("{}.{}", pages / 256, pages % 256 * 10 / 256)
}

/// Step 0 of the forked-memory proposal: per process and in total, what private memory
/// linuxd holds against what was written (the page tables' dirty bits), and what 4 KiB
/// granularity would save. Each task is locked on its own (a busy one is tried again once
/// after the others); the table is let go before any task is scanned.
fn memscan_report(now: u64) {
    let at = MEMSCAN_AT.load(Ordering::Relaxed);
    if at == 0 {
        MEMSCAN_AT.store(now + 60_000_000, Ordering::Relaxed);
        return;
    }
    if now < at {
        return;
    }
    MEMSCAN_AT.store(now + 300_000_000, Ordering::Relaxed);
    let started = sys::now_us();
    let cells: Vec<alloc::sync::Arc<TaskCell>> = read_state().tasks.iter().flatten().cloned().collect();
    let (mut seen, mut total, mut counted) = (alloc::collections::BTreeSet::new(), mm::MemScan::default(), 0);
    let mut busy: Vec<alloc::sync::Arc<TaskCell>> = Vec::new();
    let line = |t: &Task, m: &mm::MemScan| {
        dprintln!(
            "linuxd: MEMSCAN {} pid {}: fresh {} MiB held / {} dirty / {} read only; cow copies {} held / {} dirty / {} read only; still shared cow {} held / {} read; anonymous objects {} held ({} shared with relatives, {} counted once) / {} dirty; 4 KiB would save ~{} MiB",
            t.name, t.pid, mib(m.fresh[0]), mib(m.fresh[1]), mib(m.fresh[2]), mib(m.copied[0]), mib(m.copied[1]), mib(m.copied[2]),
            mib(m.cow[0]), mib(m.cow[1] + m.cow[2]), mib(m.anon[0]), mib(m.anon[1]), mib(m.anon[2]), mib(m.anon[3]), mib(m.would_save())
        );
    };
    let mut scan = |cells: Vec<alloc::sync::Arc<TaskCell>>, busy: &mut Vec<alloc::sync::Arc<TaskCell>>| {
        for cell in cells {
            let Some(t) = cell.try_lock() else {
                busy.push(cell);
                continue;
            };
            let mut m = mm::MemScan::default();
            t.mm.mem_scan(&mut seen, &mut m);
            line(&t, &m);
            total.add(&m);
            counted += 1;
        }
    };
    scan(cells, &mut busy);
    let mut still = Vec::new();
    scan(core::mem::take(&mut busy), &mut still);
    let busy = still;
    let m = &total;
    dprintln!(
        "linuxd: MEMSCAN total over {counted} processes ({} busy, not counted, {} ms): fresh {} MiB held / {} dirty / {} read only; cow copies {} held / {} dirty / {} read only; still shared cow {} held / {} read; anonymous objects {} held ({} shared with relatives, {} counted once) / {} dirty; 4 KiB would save ~{} MiB",
        busy.len(), sys::now_us().saturating_sub(started) / 1000,
        mib(m.fresh[0]), mib(m.fresh[1]), mib(m.fresh[2]), mib(m.copied[0]), mib(m.copied[1]), mib(m.copied[2]),
        mib(m.cow[0]), mib(m.cow[1] + m.cow[2]), mib(m.anon[0]), mib(m.anon[1]), mib(m.anon[2]), mib(m.anon[3]), mib(m.would_save())
    );
}

static LAST_SUMMARY: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Event thread passes in the summary period: full (count, total us, max us), then named.
static PASSES: [core::sync::atomic::AtomicU64; 6] = [const { core::sync::atomic::AtomicU64::new(0) }; 6];
static ATTEND_MAX: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static ATTEND_MAX_TASK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Can any of task `t`'s parked threads go on? Resume those that can; `next` collects
/// the earliest deadline among the rest.
/// Threads resumed by a full pass that no targeted wake-up had re-checked (with their wait
/// not timed out): each names a missing notification source. Reported in the summary.
static FULL_PASS_WAKES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The first few of them since the last summary: task, syscall, keys.
static FULL_PASS_WHO: spin::Mutex<Vec<String>> = spin::Mutex::new(Vec::new());
/// Parked threads a targeted pass skipped and ones it re-checked (30 s, summary).
static TARGETED: [core::sync::atomic::AtomicU64; 2] = [const { core::sync::atomic::AtomicU64::new(0) }; 2];

/// The deadline of a parked thread's wait, if it has one.
fn wait_deadline(w: &Wait) -> Option<u64> {
    match w {
        Wait::Sleep(d) => Some(*d),
        Wait::Futex { deadline, .. } | Wait::Socket { deadline } | Wait::Epoll { deadline } | Wait::Poll { deadline } | Wait::Sigset { deadline, .. } => *deadline,
        _ => None,
    }
}

/// Re-check the parked threads of `t`. `keys`: what changed (None: anything, a full pass
/// or a deadline); a thread whose wait involves none of them, and whose deadline has not
/// come, is left alone.
/// Each task's last targeted re-check (uptime us, keys): diagnostics for a wake-up only
/// the full pass made.
static LAST_PASS: spin::Mutex<alloc::collections::BTreeMap<u64, (u64, Vec<u64>)>> = spin::Mutex::new(alloc::collections::BTreeMap::new());

/// Who runs the re-checks that follow (trace): b'W' the waker, b'E' the event thread,
/// b'M' a holder draining the mailbox, b'A' a call's own kicks.
static RECHECK_BY: [core::sync::atomic::AtomicU8; 256] = [const { core::sync::atomic::AtomicU8::new(b'E') }; 256];

fn recheck_by() -> &'static core::sync::atomic::AtomicU8 {
    &RECHECK_BY[(prism_rt::thread_block().thread_index as usize).min(255)]
}

/// The kicks the event thread's current full pass carries for the task it attends.
static PASS_KICKED: spin::Mutex<Vec<u64>> = spin::Mutex::new(Vec::new());

fn recheck_keys(t: &mut Task, now: u64, next: &mut u64, keys: Option<&[u64]>, full: bool) {
    // Parked calls of a vfork child complete on its parent's memory, signal frames too.
    let parent = vfork_parent(t);
    let _memory = ParentMemory::borrow(parent.as_ref(), t);
    recheck_keys_in(t, now, next, keys, full);
}

fn recheck_keys_in(t: &mut Task, now: u64, next: &mut u64, keys: Option<&[u64]>, full: bool) {
    remote::act_as(t.owner);
    {
        let who = if full { b'F' } else { recheck_by().load(Ordering::Relaxed) as u8 };
        match keys {
            Some(k) if !k.is_empty() => {
                for &key in k {
                    wake::trace(t.kpid, key, who);
                }
            }
            Some(_) => wake::trace(t.kpid, 0, who),
            None => wake::trace(t.kpid, wake::KEY_ANY, who),
        }
    }
    if !full {
        LAST_PASS.lock().insert(t.kpid, (sys::now_us(), keys.map_or_else(|| alloc::vec![wake::KEY_ANY], |k| k.to_vec())));
    }
    let mut ti = 0;
    while ti < t.threads.len() {
        if let (Some(keys), Some(w)) = (keys, &t.threads[ti].wait) {
            let deadline = wait_deadline(w);
            let due = deadline.is_some_and(|d| d <= now);
            if !due && let Some(wk) = net::wait_keys(t, ti) && !wk.iter().any(|k| keys.contains(k)) {
                if let Some(d) = deadline {
                    *next = (*next).min(d);
                }
                TARGETED[0].fetch_add(1, Ordering::Relaxed);
                ti += 1;
                continue;
            }
            TARGETED[1].fetch_add(1, Ordering::Relaxed);
        }
        let timed_out = t.threads[ti].wait.as_ref().and_then(wait_deadline).is_some_and(|d| d <= now);
        // A re-run that blocks is named by the slow-thread line.
        if t.threads[ti].wait.is_some() {
            wake::doing(t.threads[ti].regs.nr());
            wake::phase("recheck");
        }
        // Before the check re-registers it: was the task still on each object's waiter
        // list? (Yes: a kick never came; no: one took the list and no re-check followed.)
        let before: Option<(Vec<u64>, Vec<Option<String>>)> = if full && !timed_out && t.threads[ti].wait.is_some() {
            let kicked = PASS_KICKED.lock().clone();
            net::wait_keys(t, ti).filter(|k| !k.is_empty() && !kicked.contains(&wake::KEY_ANY) && !k.iter().any(|x| kicked.contains(x))).map(|k| {
                let r = k.iter().map(|&key| wake::registered(key, t.kpid)).collect();
                (k, r)
            })
        } else {
            None
        };
        if let Some(v) = check_thread_next(t, ti, now, next) {
            if let Some((k, reg)) = before {
                FULL_PASS_WAKES.fetch_add(1, Ordering::Relaxed);
                let mut who = FULL_PASS_WHO.lock();
                if who.len() < 6 {
                    let reg: Vec<&str> = reg.iter().map(|r| r.as_deref().unwrap_or("gone")).collect();
                    let last = LAST_PASS.lock().get(&t.kpid).map(|(at, keys)| alloc::format!("{} ms ago for {:x?}", now.saturating_sub(*at) / 1000, keys)).unwrap_or_else(|| String::from("never"));
                    let trail = if reg.iter().any(|r| r.starts_with("unlisted")) { wake::trace_of(t.kpid, 3000) } else { String::new() };
                    who.push(alloc::format!("{} pid {} (task {}) {} keys {:x?} {:?} parked {} ms, last targeted re-check {last}; trace{trail}", t.name.rsplit('/').next().unwrap_or(""), t.pid, t.kpid, linux::name(t.threads[ti].regs.nr()), k, reg, now.saturating_sub(t.threads[ti].parked_at) / 1000));
                }
            }
            t.threads[ti].wait = None;
            resume_thread(t, ti, v);
        } else if let Some(w) = &t.threads[ti].wait
            && now.saturating_sub(t.threads[ti].parked_at) >= if ti == 0 { 10_000_000 } else { 120_000_000 }
            && now.saturating_sub(t.threads[ti].reported_at) >= if ti == 0 { 30_000_000 } else { 120_000_000 }
        {
            // A long wait is normal for a server; a line every two minutes (every thirty
            // seconds for a process's main thread, after ten) names the syscall and its
            // wait so a hang can be told from a quiet socket. A poll or read names what
            // it waits on.
            let what = waited_on(t, ti);
            dprintln!("linuxd: {} pid {} tid {}: {} waiting {} s ({:?}){}", t.name, t.pid, t.threads[ti].tid,
                linux::name(t.threads[ti].regs.nr()), now.saturating_sub(t.threads[ti].parked_at) / 1_000_000, w, what);
            t.threads[ti].reported_at = now;
        }
        ti += 1;
    }
    // A network pass consumed the task's registration: a thread still waiting there
    // registers it again.
    if t.threads.iter().any(|th| th.wait.is_some() && th.on_net) {
        wake::net_wait(t.kpid);
    } else {
        wake::net_unwait(t.kpid);
    }
}

/// What a parked poll or read waits on: " on fd N <kind>, ..." (diagnostics).
fn waited_on(t: &Task, ti: usize) -> String {
    let regs = t.threads[ti].regs;
    let a = regs.args();
    let kind = |fd: u64| -> String {
        match t.fd(fd) {
            Ok(f) => match &f.kind {
                FdKind::Pipe(p, e) => match pipe::queued(*p) {
                    Some((bytes, writers)) => alloc::format!("pipe {p}/{e} ({bytes} B queued, {writers} writer(s))"),
                    None => alloc::format!("pipe {p}/{e} (gone)"),
                },
                FdKind::Local(p, e) => match local::queued(*p, *e) {
                    Some((msgs, bytes, peer)) => alloc::format!("socketpair {p}/{e} ({msgs} msg(s) {bytes} B queued, peer {})", if peer { "open" } else { "closed" }),
                    None => alloc::format!("socketpair {p}/{e} (gone)"),
                },
                FdKind::Socket(_) => String::from("socket"),
                FdKind::Unix(s) => match s.queued() {
                    Some((msgs, bytes, peer)) => alloc::format!("unix socket ({msgs} msg(s) {bytes} B queued, peer {})", if peer { "open" } else { "closed" }),
                    None => String::from("unix socket (not connected)"),
                },
                FdKind::Console => String::from("console"),
                FdKind::Remote(ino, _) => alloc::format!("file {ino}"),
                FdKind::Node(_) => String::from("node"),
                FdKind::EventFd(_) => String::from("eventfd"),
                FdKind::Epoll(_) => String::from("epoll"),
                _ => String::from("other"),
            },
            Err(_) => String::from("closed"),
        }
    };
    let mut out = String::new();
    match regs.nr() {
        linux::SYS_POLL | linux::SYS_PPOLL => {
            let n = a[1].min(8) as usize;
            if let Ok(bytes) = t.mm.peek(a[0], (n * 8) as u64) {
                for i in 0..n {
                    let fd = i32::from_le_bytes(bytes[i * 8..i * 8 + 4].try_into().unwrap());
                    if fd >= 0 {
                        out.push_str(&alloc::format!("{} fd {} {}", if out.is_empty() { " on" } else { "," }, fd, kind(fd as u64)));
                    }
                }
            }
        }
        linux::SYS_READ | linux::SYS_RECVFROM | linux::SYS_WRITE => {
            out.push_str(&alloc::format!(" on fd {} {}", a[0], kind(a[0])));
        }
        // Which items, what they want, what was last reported (the edge emulation) and
        // what is ready now: a wait with a ready item whose report was eaten shows here.
        linux::SYS_EPOLL_WAIT | linux::SYS_EPOLL_PWAIT => out.push_str(&net::describe_epoll(t, a[0])),
        _ => {}
    }
    out
}

/// One task's turn with the event thread: its timers, its parked threads, and (on a full
/// pass) whether its kernel process is still there. Returns the task's next deadline.
/// One task's turn with the event thread: its next deadline, or None when its cell was
/// busy (a handler has it and rechecks it when done; the event thread tries again soon).
fn attend(cell: &TaskCell, slot: usize, now: u64, full: bool, summary: bool, keys: Option<&[u64]>, ended: &mut Vec<(usize, u64, u64)>, dead: &mut Vec<(usize, u64)>) -> Option<u64> {
    let mut next = u64::MAX;
    let mut t = cell.try_lock()?;
    // On its way to another node: nothing here wakes it.
    if t.exporting {
        return Some(next);
    }
    if full && process_gone(&t) {
        dead.push((slot, cell.kpid));
        return Some(next);
    }
    wake::enter(cell.kpid);
    if let Some(sig) = check_timers(&mut t, now, &mut next) {
        ended.push((slot, cell.kpid, sig));
        wake::leave();
        return Some(next);
    }
    let mut rounds = 0;
    let recheck_started = sys::now_us();
    let mut own: Option<Vec<u64>> = None;
    loop {
        // The first round for what changed; a round after the task's own work kicked it,
        // for what that work changed.
        let round_keys = if rounds == 0 { keys } else { own.as_deref() };
        recheck_keys(&mut t, now, &mut next, round_keys, full);
        rounds += 1;
        let Some(more) = wake::take_self() else { break };
        if rounds >= 4 {
            wake::put_back_self(more);
            break;
        }
        own = (!more.contains(&wake::KEY_ANY)).then_some(more);
    }
    // Wake-ups other calls posted while the event thread had the task.
    after_settle(cell, &mut t);
    t.attend_us += sys::now_us().saturating_sub(recheck_started);
    wake::leave();
    if summary && !t.exited {
        let parked = t.threads.iter().filter(|th| th.wait.is_some()).count();
        let cpu_ms = prism_rt::thread::process_stats(t.process).map(|s| s.0 / 1000).unwrap_or(0);
        let last = t.threads.first().map(|th| linux::name(th.regs.nr())).unwrap_or("-");
        let recent: Vec<&str> = t.threads.first().map(|th| {
            let n = th.recent_n.min(8) as usize;
            (0..n).map(|k| linux::name(th.recent[(th.recent_n as usize + 8 - n + k) % 8] as u64)).collect()
        }).unwrap_or_default();
        let (dsys, dfault) = (t.syscalls - t.syscalls_reported, t.faults - t.faults_reported);
        t.syscalls_reported = t.syscalls;
        t.faults_reported = t.faults;
        let fds = t.fds.iter().flatten().count();
        let sockets = t.sockets.iter().flatten().count();
        let epoll_items: usize = t.epolls.iter().flatten().map(|e| e.len()).sum();
        let attend_ms = core::mem::take(&mut t.attend_us) / 1000;
        dprintln!("linuxd: {} pid {}: {} thread(s), {} parked, cpu {} ms, {} pages ({} private), {} syscalls and {} faults in 30 s, main thread last {} (recent {}); {fds} fds, {sockets} sockets, {epoll_items} epoll items, re-checked for {attend_ms} ms", t.name, t.pid, t.threads.len(), parked, cpu_ms, t.mm.mapped_pages(), t.mm.private_pages(), dsys, dfault, last, recent.join(","));
        // A busy process: which calls, how many failed and with what, on which descriptors.
        let hist = core::mem::take(&mut t.hist);
        let fds = core::mem::take(&mut t.hist_fds);
        if dsys >= 2_500 {
            let mut top: Vec<(u16, (u64, u64, i64))> = hist.into_iter().collect();
            top.sort_by(|a, b| b.1.0.cmp(&a.1.0));
            let calls: Vec<String> = top.iter().take(6).map(|(nr, (n, e, last))| alloc::format!("{} {}{}", linux::name(*nr as u64), n, if *e > 0 { alloc::format!(" ({} failed, last {})", e, last) } else { String::new() })).collect();
            let mut by_fd: Vec<((u16, u64), u64)> = fds.into_iter().collect();
            by_fd.sort_by(|a, b| b.1.cmp(&a.1));
            let fdl: Vec<String> = by_fd.iter().take(4).map(|((nr, fd), n)| {
                let kind = match t.fd(*fd).map(|f| &f.kind) {
                    Ok(FdKind::Pipe(p, e)) => alloc::format!("pipe {p}/{e}"),
                    Ok(FdKind::Local(p, e)) => alloc::format!("socketpair {p}/{e}"),
                    Ok(FdKind::Socket(_)) => String::from("socket"),
                    Ok(FdKind::Unix(_)) => String::from("unix socket"),
                    Ok(FdKind::EventFd(_)) => String::from("eventfd"),
                    Ok(FdKind::Epoll(_)) => String::from("epoll"),
                    Ok(FdKind::Console) => String::from("console"),
                    Ok(FdKind::Remote(..)) => String::from("file"),
                    Ok(_) => String::from("other"),
                    Err(_) => String::from("-"),
                };
                alloc::format!("{} {} ({kind}) x{n}", linux::name(*nr as u64), fd)
            }).collect();
            dprintln!("linuxd: {} pid {}: busiest calls {}; by descriptor {}", t.name, t.pid, calls.join(", "), fdl.join(", "));
        }
    }
    Some(next)
}

/// The event thread's time in 30 s: waiting for the table (total, longest), attending tasks.
static PASS_LOCK: [core::sync::atomic::AtomicU64; 3] = [const { core::sync::atomic::AtomicU64::new(0) }; 3];

/// linuxd's event and serve threads: the programs' own priority (8). Above them (10, as
/// d1d6178 had it) a busy linuxd took every CPU for its serve threads and starved the
/// programs it served and the console with them (soaks 56-60); the event thread's long
/// passes it was meant to cure came from the held task table, fixed since.
const SUPERVISOR_PRIORITY: u64 = prism_abi::PRIORITY_DEFAULT;

extern "C" fn event_thread(ntf: u64) -> ! {
    let ntf = ntf as CapSlot;
    remote::act_as(0);
    // Each task's next deadline, kept between wake-ups.
    let mut deadlines: alloc::collections::BTreeMap<u64, u64> = alloc::collections::BTreeMap::new();
    let mut full_at = 0u64;
    loop {
        let bits = ipc::wait(ntf).unwrap_or(0);
        let now = sys::now_us();
        let late = wake::woke_late(now);
        if late >= 200_000 {
            dprintln!("linuxd: the event thread woke {} ms after its timer was due (bits {bits:#x})", late / 1000);
        }
        let due = wake::take(bits);
        for (k, d) in due.deadlines {
            let e = deadlines.entry(k).or_insert(d);
            *e = (*e).min(d);
        }
        // Every task once a second: processes killed from outside are noticed, and a
        // wake-up nobody named is caught. Every two minutes one line per Linux process
        // says what it does with its time (a diagnostic for workloads that go quiet).
        let full = due.all || now >= full_at;
        let summary = now.saturating_sub(LAST_SUMMARY.load(Ordering::Relaxed)) >= SUMMARY_US;
        let mut ended: Vec<(usize, u64, u64)> = Vec::new();
        let mut dead: Vec<(usize, u64)> = Vec::new();
        let mut any_task = false;
        let mut busy: Vec<u64> = Vec::new();
        let pass_started = sys::now_us();
        {
            // The cells are taken from the table and the table let go before any task is
            // attended: re-running a parked call can block (a store or netd request),
            // and a reader held meanwhile stood every writer (fork, exit) and then every
            // other reader still behind it, for as long as that call took.
            let lock_started = sys::now_us();
            let cells: Vec<(usize, alloc::sync::Arc<TaskCell>)> = {
                let st = read_state();
                let waited = sys::now_us().saturating_sub(lock_started);
                PASS_LOCK[0].fetch_add(waited, Ordering::Relaxed);
                PASS_LOCK[1].fetch_max(waited, Ordering::Relaxed);
                (0..st.tasks.len()).filter_map(|slot| st.at(slot).map(|c| (slot, c))).collect()
            };
            if full {
                full_at = now + 1_000_000;
                deadlines.clear();
            }
            for (slot, cell) in &cells {
                let (slot, cell) = (*slot, cell.as_ref());
                any_task = true;
                let k = cell.kpid;
                let deadline_due = deadlines.get(&k).is_some_and(|&d| d <= now);
                if deadline_due && let Some(&d) = deadlines.get(&k) {
                    wake::WAKE_LATENCY[3].fetch_max(now.saturating_sub(d), Ordering::Relaxed);
                }
                let wanted = full || due.tasks.contains(&k) || deadline_due;
                if !wanted {
                    continue;
                }
                // Only what changed, unless this is a full pass, a deadline came or anything
                // may have changed.
                // A deadline alone: only the threads whose deadline came (an empty key set).
                let keys: Option<&[u64]> = if full {
                    None
                } else {
                    match due.keys.get(&k) {
                        Some(v) if v.contains(&wake::KEY_ANY) => None,
                        Some(v) => Some(v.as_slice()),
                        None if deadline_due => Some(&[]),
                        None => None,
                    }
                };
                let attend_started = sys::now_us();
                // A full pass that also carries this task's kicks: what those wake is not the
                // full pass's doing (see FULL_PASS_WAKES).
                if full {
                    *PASS_KICKED.lock() = due.keys.get(&k).cloned().unwrap_or_default();
                }
                let attended = attend(cell, slot, now, full, summary, keys, &mut ended, &mut dead);
                PASS_LOCK[2].fetch_add(sys::now_us().saturating_sub(attend_started), Ordering::Relaxed);
                let Some(next) = attended else {
                    // A handler has the task. The wake-up goes to its mailbox: the next call
                    // of the task to finish runs it before letting go (after_settle). A busy
                    // process's threads, calling back to back, kept its lock taken for
                    // seconds (soak 71: 1-2 s) and the event thread's deadlines and network
                    // readiness for it waited all that time. Requeued as well, as a backstop.
                    match keys {
                        Some(ks) if !ks.is_empty() => {
                            for &key in ks {
                                cell.post_wake(key);
                            }
                        }
                        _ => cell.post_wake(wake::KEY_ANY),
                    }
                    busy.push(k);
                    continue;
                };
                let took = sys::now_us().saturating_sub(attend_started);
                if took > ATTEND_MAX.load(Ordering::Relaxed) {
                    ATTEND_MAX.store(took, Ordering::Relaxed);
                    ATTEND_MAX_TASK.store(k, Ordering::Relaxed);
                }
                if next == u64::MAX {
                    deadlines.remove(&k);
                } else {
                    deadlines.insert(k, next);
                }
            }
        }
        {
            let took = sys::now_us().saturating_sub(pass_started);
            let i = if full { 0 } else { 3 };
            PASSES[i].fetch_add(1, Ordering::Relaxed);
            PASSES[i + 1].fetch_add(took, Ordering::Relaxed);
            PASSES[i + 2].fetch_max(took, Ordering::Relaxed);
        }
        if summary {
            LAST_SUMMARY.store(now, Ordering::Relaxed);
            let s: Vec<u64> = wake::STATS.iter().map(|c| c.swap(0, Ordering::Relaxed)).collect();
            dprintln!("linuxd: wake-ups in 30 s: {} inline, {} named, {} run by the waker, {} every task, {} net passes", s[0], s[1], s[3], s[2], s[4]);
            let p: Vec<u64> = PASSES.iter().map(|c| c.swap(0, Ordering::Relaxed)).collect();
            let attend_max = ATTEND_MAX.swap(0, Ordering::Relaxed);
            let l: Vec<u64> = PASS_LOCK.iter().map(|c| c.swap(0, Ordering::Relaxed)).collect();
            dprintln!("linuxd: targeted re-checks in 30 s: {} parked threads left alone, {} looked at; {} woken only by a full pass; waiters registered for a task checked from another's call {}, with no task {}; kicks waited for the event thread up to {} ms; waits registered after a network signal and looked at again {}",
                TARGETED[0].swap(0, Ordering::Relaxed), TARGETED[1].swap(0, Ordering::Relaxed), FULL_PASS_WAKES.swap(0, Ordering::Relaxed),
                wake::REGISTER_ODD[0].swap(0, Ordering::Relaxed), wake::REGISTER_ODD[1].swap(0, Ordering::Relaxed), wake::KICK_WAIT_MAX.swap(0, Ordering::Relaxed) / 1000, wake::NET_LATE.swap(0, Ordering::Relaxed));
            let lat: Vec<u64> = wake::WAKE_LATENCY.iter().map(|c| c.swap(0, Ordering::Relaxed) / 1000).collect();
            dprintln!("linuxd: wake-up latency in 30 s: run by the waker up to {} ms, from a busy task's mailbox up to {} ms, through the event thread up to {} ms; deadlines late up to {} ms", lat[0], lat[1], lat[2], lat[3]);
            let f: Vec<u64> = net::FETCHES.iter().map(|c| c.swap(0, Ordering::Relaxed)).collect();
            dprintln!("linuxd: socket reads in 30 s: {} fetches from netd ({} KiB, {} bytes avg), {} reads served from read-ahead, {} with a frame of their own",
                f[0], f[1] >> 10, if f[0] > 0 { f[1] / f[0] } else { 0 }, f[2], f[3]);
            let c: Vec<u64> = prism_rt::mem::CALLS.iter().map(|c| c.swap(0, Ordering::Relaxed)).collect();
            let sites: Vec<alloc::string::String> = mm::SITES.iter().zip(mm::SITE_NAMES).filter_map(|(c, n)| {
                let v = c.swap(0, Ordering::Relaxed);
                (v > 0).then(|| alloc::format!("{n} {v}"))
            }).collect();
            let (heap_used, heap_size) = prism_rt::sys::kernel_heap();
            dprintln!("linuxd: memory calls in 30 s: {} maps, {} unmaps, {} lazy unmaps, {} protects; mm by site: {}; kernel heap {} of {} KiB in use", c[0], c[1], c[2], c[3], sites.join(", "), heap_used >> 10, heap_size >> 10);
            // Children's ends not yet delivered to their parents (soak 89: a parent polled
            // wait4 for ever for one): how many, and how long the oldest has waited.
            let (pending, oldest) = {
                let st = read_state();
                let now = sys::now_us();
                st.tasks.iter().flatten().map(|c| c.pending_exits()).fold((0, 0u64), |(n, o), (k, since)| {
                    (n + k, if k > 0 && since > 0 { o.max(now.saturating_sub(since)) } else { o })
                })
            };
            dprintln!("linuxd: children's ends waiting for their parents: {pending}, the oldest {} ms", oldest / 1000);
            let (open_us, open_path, open_r) = core::mem::take(&mut *sys::SLOWEST_OPEN.lock());
            if open_us > 0 {
                dprintln!("linuxd: slowest open in 30 s: {} ms, {open_path} ({open_r})", open_us / 1000);
            }
            // Root file system files nobody maps or reads any more give their frames back.
            let (dropped, dropped_pages, why) = crate::bytes::drop_idle();
            let (kept, kept_pages) = crate::bytes::stored_kept();
            if dropped != 0 || kept != 0 {
                dprintln!("linuxd: root file system files: {dropped} nobody used lately let go of ({} MiB); {kept} kept whole, {} MiB with the chunks read for mappings ({} chunks read; {} lazy mappings, {} faults filled): {} looked at lately, {} mapped, {} busy", dropped_pages / 256, kept_pages / 256,
                    crate::bytes::CHUNKS_READ.load(Ordering::Relaxed), mm::LAZY_FILE_MAPS.load(Ordering::Relaxed), mm::LAZY_FILE_FAULTS.load(Ordering::Relaxed), why[0], why[1], why[2]);
            }
            let (images, image_pages) = vfs::image_cache();
            let (stored, stored_pages) = bytes::stored_kept();
            dprintln!("linuxd: program images: {images} cached, {} MiB; files of stored root file systems held: {stored}, {} MiB", image_pages / 256, stored_pages / 256);
            // What the programs hold, each frame counted once (a task busy right now is
            // left out and said so).
            {
                let (mut seen, mut pages, mut counted, mut busy) = (alloc::collections::BTreeSet::new(), [0u64; 3], 0, 0);
                let st = read_state();
                for cell in st.tasks.iter().flatten() {
                    match cell.try_lock() {
                        Some(t) => {
                            t.mm.account(&mut seen, &mut pages);
                            counted += 1;
                        }
                        None => busy += 1,
                    }
                }
                dprintln!(
                    "linuxd: memory of {counted} processes ({busy} busy, not counted): {} MiB their own, {} MiB held with relatives since a fork, {} MiB shared (program images, shared memory); shared memory objects {} MiB",
                    pages[2] / 256,
                    pages[1] / 256,
                    pages[0] / 256,
                    mm::SHARED_BYTES.load(Ordering::Relaxed) >> 20
                );
                let k = |i: usize| mm::SHARED_BY_KIND[i].load(Ordering::Relaxed) >> 20;
                dprintln!(
                    "linuxd: shared memory objects by kind: root file system files {} MiB ({} files read, {} MiB), /dev/shm and memory mounts {} MiB, shared file mappings {} MiB, program images {} MiB, other {} MiB; shared anonymous mappings {} MiB",
                    k(mm::SHARED_STORED), crate::bytes::STORED_READ[1].load(Ordering::Relaxed), crate::bytes::STORED_READ[0].load(Ordering::Relaxed) >> 20,
                    k(mm::SHARED_SHM), k(mm::SHARED_FILEMAP), k(mm::SHARED_IMAGE), k(mm::SHARED_OTHER), crate::sys::SHARED_ANON_BYTES.load(Ordering::Relaxed) >> 20
                );
            }
            if option_env!("PRISM_MEMSCAN") == Some("1") {
                memscan_report(now);
            }
            let slabs = prism_rt::mem::heap::small_slabs();
            dprintln!("linuxd: small heap blocks: 64 KiB slabs by size 16..4096: {:?} ({} KiB kept)", slabs, slabs.iter().sum::<usize>() * 64);
            let fb: Vec<u64> = sys::FUTEX_BOUNCED.iter().map(|c| c.swap(0, Ordering::Relaxed)).collect();
            let ops: Vec<alloc::string::String> = fb[..16].iter().enumerate().filter(|(_, n)| **n > 0).map(|(op, n)| alloc::format!("op {op} x{n}")).collect();
            dprintln!("linuxd: futex calls passed on by the kernel in 30 s: {}; waits with a signal pending {}, with the word or timeout not mapped yet {}", ops.join(", "), fb[16], fb[17]);
            let pw: Vec<u64> = PARENT_WAIT.iter().map(|c| c.swap(0, Ordering::Relaxed)).collect();
            dprintln!("linuxd: vfork children in 30 s: {} calls on their parent's memory, {} ms waiting for the parent's lock in all, longest {} ms", pw[0], pw[1] / 1000, pw[2] / 1000);
            let tb: Vec<u64> = state::TABLE_STATS.iter().map(|c| c.swap(0, Ordering::Relaxed)).collect();
            dprintln!("linuxd: the table in 30 s: writers waited up to {} ms, longest write hold {} ms ({}); {} /proc refreshes ({} ms in all, longest {} ms)",
                tb[0] / 1000, tb[1] / 1000, if tb[2] == u64::MAX || tb[2] == 0 && tb[1] == 0 { "not a call" } else { linux::name(tb[2]) }, tb[4], tb[5] / 1000, tb[3] / 1000);
            let who = core::mem::take(&mut *FULL_PASS_WHO.lock());
            if !who.is_empty() {
                dprintln!("linuxd: woken only by a full pass: {}", who.join("; "));
            }
            dprintln!("linuxd: event thread in 30 s: {} full passes ({} ms avg, {} ms max), {} named passes ({} ms avg, {} ms max), longest attend {} ms (task {}); {} ms waiting for the table ({} ms max), {} ms attending",
                p[0], if p[0] > 0 { p[1] / p[0] / 1000 } else { 0 }, p[2] / 1000, p[3], if p[3] > 0 { p[4] / p[3] / 1000 } else { 0 }, p[5] / 1000, attend_max / 1000, ATTEND_MAX_TASK.load(Ordering::Relaxed),
                l[0] / 1000, l[1] / 1000, l[2] / 1000);
            // Threads blocked in a futex wait for over a minute (invisible here: the
            // kernel holds those waits), with what their word holds now.
            let _ = prism_rt::thread::futex_report(20);
            let top = sys::take_stat_report(20);
            if !top.is_empty() {
                let line: alloc::vec::Vec<String> = top.iter().map(|(p, s, n)| alloc::format!("pid {p} {s} x{n}")).collect();
                dprintln!("linuxd: most stat'ed paths in 30 s: {}", line.join("; "));
            }
            let store = prism_store::take_latency_report();
            let (to_store, to_memory) = (crate::remote::WRITTEN.swap(0, Ordering::Relaxed), crate::shm::WRITTEN.swap(0, Ordering::Relaxed));
            if !store.is_empty() || to_memory > 0 {
                dprintln!("linuxd: programs wrote {} KiB to the store, {} KiB to shared memory and memory mounts in 30 s; store calls: {store}", to_store >> 10, to_memory >> 10);
            }
        }
        if !ended.is_empty() || !dead.is_empty() {
            wake::enter(u64::MAX);
            wake::phase("event thread: waiting for the table");
            let mut st = write_state();
            wake::phase("event thread: ending tasks");
            for (slot, kpid, sig) in ended {
                if st.tasks[slot].as_ref().is_some_and(|c| c.kpid == kpid) {
                    terminate(&mut st, slot, sig);
                }
            }
            for (slot, kpid) in dead {
                if st.tasks[slot].as_ref().is_some_and(|c| c.kpid == kpid) {
                    finish(&mut st, slot, "killed");
                }
            }
            drop(st);
            wake::leave();
        }
        if !busy.is_empty() {
            wake::requeue(&busy);
        }
        // Armed first, then the deadlines noted meanwhile are looked at once more: one
        // noted between that look and the arming saw the last pass's (past) deadline
        // armed, did not signal, and was slept through until the once-a-second pass.
        let mut next;
        loop {
            next = deadlines.values().copied().min().unwrap_or(u64::MAX);
            if any_task {
                next = next.min(full_at);
            }
            if !busy.is_empty() {
                next = next.min(now + 1_000);
            }
            wake::arm(next);
            let noted = wake::pending_deadlines();
            if noted.is_empty() {
                break;
            }
            for (k, d) in noted {
                let e = deadlines.entry(k).or_insert(d);
                *e = (*e).min(d);
            }
        }
        if next != u64::MAX {
            let ms = (next.saturating_sub(now)).div_ceil(1000).max(1);
            let _ = ipc::timer_set(ntf, ms, BIT_KICK);
        }
    }
}
