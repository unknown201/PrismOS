//! Native processes that start children (`prism_abi::link`; the native-node proposal,
//! "Processes"): who is whose child, the status a child ended with, and the pipes
//! processes share.
//!
//! A program whose manifest lists `spawn`, and every child of one, holds an endpoint
//! capability at `slots::LINK` whose badge is its own process id: procd mints it, the
//! program cannot, so each request here is known to come from that process. A process can
//! start a child only as its own principal and only with services it holds itself; it can
//! wait for and end only its own children; it can hand a child only pipe ends it holds.
//!
//! A shared pipe's bytes are in a frame its holders map; procd keeps who holds which end
//! (the header's `readers` and `writers` are procd's to write), passes wake-ups between
//! the holders, and takes a process that ended out of every pipe it held.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use prism_abi::link::{self, PipeHeader};
use prism_abi::{CapSlot, Rights, procd, slots};
use prism_rt::{cap, dprintln, ipc, mem};
use spin::Mutex;

use crate::loader::Grant;

const ESRCH: u64 = 3;
const ECHILD: u64 = 10;
const EAGAIN: u64 = 11;
const ENOMEM: u64 = 12;
const EACCES: u64 = 13;
const EINVAL: u64 = 22;
const ENOENT: u64 = 2;
const SIGKILL: u64 = 9;

struct Linked {
    pid: u64,
    /// 0: started by procd itself, or its parent ended.
    parent: u64,
    /// Signalled when something of its changed (procd's capability to its notification).
    ntf: CapSlot,
    running: bool,
    /// What it said it ended with (`link::EXIT`), or what its parent ended it with.
    status: Option<u64>,
    /// Signals its parent sent that it has not taken yet (`link::SIGNALS`).
    signals: u64,
}

struct Pipe {
    id: u64,
    frame: CapSlot,
    header: u64,
    /// (process, the ends it holds)
    holders: Vec<(u64, u64)>,
}

impl Pipe {
    fn header(&self) -> &PipeHeader {
        // SAFETY: the pipe's first page, mapped here for as long as the record lives.
        unsafe { &*(self.header as *const PipeHeader) }
    }

    /// The header's counts from the holders, and a word to everyone but `but`.
    fn recount(&self, procs: &[Linked], but: u64) {
        let count = |end: u64| self.holders.iter().filter(|(_, e)| e & end != 0).count() as u32;
        self.header().readers.store(count(link::END_READ), Ordering::Release);
        self.header().writers.store(count(link::END_WRITE), Ordering::Release);
        self.wake(procs, but);
    }

    fn wake(&self, procs: &[Linked], but: u64) {
        for (pid, _) in self.holders.iter().filter(|(p, _)| *p != but) {
            if let Some(p) = procs.iter().find(|p| p.pid == *pid && p.running) {
                let _ = ipc::signal(p.ntf, link::NTF_PIPE);
            }
        }
    }
}

struct Links {
    endpoint: CapSlot,
    procs: Vec<Linked>,
    pipes: Vec<Pipe>,
    next_pipe: u64,
}

static LINKS: Mutex<Links> = Mutex::new(Links { endpoint: 0, procs: Vec::new(), pipes: Vec::new(), next_pipe: 1 });

/// What a child is started with.
pub struct Start {
    pub parent: u64,
    /// The start block's frame (procd's received copy).
    pub block: CapSlot,
    /// The pipes handed over: (id, ends).
    pub pipes: Vec<(u64, u64)>,
}

/// A process is about to start with a link: its record, and the capabilities it gets
/// (the link badged with `pid`, its notification, a child's start block and pipes).
/// Copies made for it are listed in `made` for the caller to drop after the spawn.
pub fn start(pid: u64, child: Option<&Start>, made: &mut Vec<CapSlot>) -> Result<Vec<Grant>, String> {
    let mut l = LINKS.lock();
    let ntf = ipc::notification_create().map_err(|e| alloc::format!("link notification: {e:?}"))?;
    let badged = match cap::mint(0, l.endpoint, 0, Rights::SEND | Rights::GRANT, pid) {
        Ok(c) => c,
        Err(e) => {
            let _ = cap::delete(ntf);
            return Err(alloc::format!("link capability: {e:?}"));
        }
    };
    made.push(badged);
    let mut grants = alloc::vec![Grant(badged, slots::LINK, Rights::SEND | Rights::GRANT), Grant(ntf, slots::LINK_NTF, Rights::RECV)];
    if let Some(start) = child {
        grants.push(Grant(start.block, slots::SPAWN_BLOCK, Rights::READ | Rights::MAP));
        for (i, (id, ends)) in start.pipes.iter().enumerate() {
            let Some(pipe) = l.pipes.iter_mut().find(|p| p.id == *id) else { continue };
            pipe.holders.push((pid, *ends));
            grants.push(Grant(pipe.frame, slots::PIPE0 + i as CapSlot, Rights::READ | Rights::WRITE | Rights::MAP));
        }
        let Links { procs, pipes, .. } = &*l;
        for (id, _) in &start.pipes {
            if let Some(pipe) = pipes.iter().find(|p| p.id == *id) {
                pipe.recount(procs, pid);
            }
        }
    }
    l.procs.push(Linked { pid, parent: child.map_or(0, |s| s.parent), ntf, running: true, status: None, signals: 0 });
    Ok(grants)
}

/// A process ended (it exited, was killed, or never started): out of its pipes, its
/// parent told, its children on their own. Called with procd's table locked or not; takes
/// only this module's lock.
pub fn gone(pid: u64) {
    let mut l = LINKS.lock();
    let Some(at) = l.procs.iter().position(|p| p.pid == pid) else { return };
    l.procs[at].running = false;
    let _ = cap::delete(core::mem::take(&mut l.procs[at].ntf));
    let parent = l.procs[at].parent;
    let Links { procs, pipes, .. } = &mut *l;
    pipes.retain_mut(|pipe| {
        let Some(h) = pipe.holders.iter().position(|(p, _)| *p == pid) else { return true };
        pipe.holders.swap_remove(h);
        // It may have ended in the middle of moving bytes.
        let _ = pipe.header().lock.compare_exchange(pid as u32, 0, Ordering::AcqRel, Ordering::Acquire);
        pipe.recount(procs, pid);
        if pipe.holders.is_empty() {
            let _ = mem::unmap_from(0, pipe.header, 1);
            let _ = cap::delete(pipe.frame);
        }
        !pipe.holders.is_empty()
    });
    // Its children have nobody to wait for them any more; the ended ones are forgotten.
    procs.retain_mut(|p| {
        if p.parent == pid {
            p.parent = 0;
        }
        p.parent != 0 || p.running
    });
    // Its parent learns of it (and keeps the record until it asks); without one, forgotten.
    match procs.iter().find(|p| p.pid == parent && p.running) {
        Some(p) if parent != 0 => {
            let _ = ipc::signal(p.ntf, link::NTF_CHILD);
        }
        _ => procs.retain(|p| p.pid != pid),
    }
}

fn error(errno: u64) -> ipc::Message<'static> {
    ipc::Message::new(1).word(errno)
}

/// The services a child gets: those its manifest lists that are inheritable and that its
/// parent holds, as the parent's principal.
fn child_services(listed: &[String], parent: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in listed {
        let s = s.strip_suffix('?').unwrap_or(s);
        if link::INHERIT.contains(&s) && parent.iter().any(|p| p == s) && !out.iter().any(|o| o == s) {
            out.push(s.to_string());
        }
    }
    out.extend(parent.iter().filter(|p| p.starts_with("principal=")).cloned());
    out
}

fn spawn(caller: u64, program: &str, pipes: Vec<(u64, u64)>, block: CapSlot, console: Option<CapSlot>) -> Result<u64, (u64, String)> {
    // Who asks, from procd's own table: nothing the caller says about itself is used.
    let parent = {
        let t = crate::TABLE.lock();
        t.procs.iter().find(|p| p.pid == caller && p.state == procd::STATE_RUNNING).map(|p| (p.badge, p.services.clone(), p.console_ref.clone(), p.priority, p.label.clone()))
    };
    let (badge, services, console_ref, priority, label) = parent.ok_or((ESRCH, String::from("no such process")))?;
    if !services.iter().any(|s| s == "spawn") {
        return Err((EACCES, alloc::format!("{label} may not start programs (its manifest does not list `spawn`)")));
    }
    if program.is_empty() || program.contains(['/', '\\', ' ']) {
        return Err((ENOENT, alloc::format!("`{program}` is not a program's name")));
    }
    let manifest = crate::load_manifest(program, "").map_err(|e| (ENOENT, e))?;
    let [component] = manifest.components.as_slice() else {
        return Err((EINVAL, alloc::format!("{program} is not a single native program")));
    };
    if manifest.singleton || !manifest.network.is_empty() || !manifest.networks.is_empty() || manifest.machine || component.services.iter().any(|s| s == "linux" || s == "endpoint") {
        return Err((EINVAL, alloc::format!("{program} is a workload or a Linux program, not something a program starts as its child")));
    }
    // Another program than its own: its principal must be allowed to run that one.
    if label.split('/').next() != Some(program) && badge != 0 {
        prism_rt::auth::check(crate::AUTHD, badge, "run", &alloc::format!("program:{program}")).map_err(|e| (EACCES, alloc::format!("not allowed: {e}")))?;
    }
    // Only ends the caller holds.
    {
        let l = LINKS.lock();
        for (id, ends) in &pipes {
            let held = l.pipes.iter().find(|p| p.id == *id).and_then(|p| p.holders.iter().find(|(p, _)| *p == caller)).map_or(0, |(_, e)| *e);
            if *ends == 0 || ends & !held != 0 {
                return Err((EINVAL, alloc::format!("pipe {id}: not the caller's to hand over")));
            }
        }
    }
    let services = child_services(&component.services, &services);
    let start = Start { parent: caller, block, pipes };
    // The console the parent handed over (its own); the spawn takes this copy and drops it.
    let console = console.and_then(|c| cap::copy(0, c, 0, Rights::SEND | Rights::GRANT).ok());
    crate::spawn_local_with(&component.binary, "", &console_ref, &manifest.name, &alloc::format!("child of {caller}"), priority, false, &services, true, console, Some(&start)).map_err(|e| (if e.contains("budget") || e.contains("limit") { EAGAIN } else { ENOMEM }, e))
}

/// The thread that answers `slots::LINK` requests.
pub extern "C" fn serve(_arg: u64) -> ! {
    let ep = LINKS.lock().endpoint;
    let mut scratch = [0u8; 256];
    let mut msg = ipc::recv(ep).expect("link recv");
    loop {
        // Everything of the request is read before any other call reuses the buffer.
        let (caller, label) = (msg.badge(), msg.label());
        let words: [u64; 3] = [msg.word(0), msg.word(1), msg.word(2)];
        let caps: Vec<CapSlot> = msg.caps().to_vec();
        let reply = match label {
            link::WHOAMI => {
                let l = LINKS.lock();
                match l.procs.iter().find(|p| p.pid == caller) {
                    Some(p) => ipc::Message::new(0).word(caller).word(p.parent),
                    None => error(ESRCH),
                }
            }
            link::SPAWN => {
                let n = (words[0] as usize).min(link::SPAWN_PIPES);
                let pipes: Vec<(u64, u64)> = (0..n).map(|i| msg.word(1 + i)).map(|w| (w & 0xffff_ffff, w >> 32)).collect();
                let len = msg.bytes_at(1 + n, &mut scratch);
                let program = core::str::from_utf8(&scratch[..len]).unwrap_or("").to_string();
                match caps.first() {
                    Some(&block) if words[0] as usize <= link::SPAWN_PIPES => match spawn(caller, &program, pipes, block, caps.get(1).copied()) {
                        Ok(pid) => ipc::Message::new(0).word(pid),
                        Err((errno, why)) => {
                            dprintln!("procd: {caller} could not start {program}: {why}");
                            error(errno)
                        }
                    },
                    _ => error(EINVAL),
                }
            }
            link::EXIT => {
                let mut l = LINKS.lock();
                if let Some(p) = l.procs.iter_mut().find(|p| p.pid == caller) {
                    p.status.get_or_insert(words[0] & 0xffff);
                }
                ipc::Message::new(0)
            }
            link::WAIT => {
                let mut l = LINKS.lock();
                let mine = |p: &Linked| p.parent == caller && (words[0] == 0 || p.pid == words[0]);
                match l.procs.iter().position(|p| mine(p) && !p.running) {
                    Some(at) => {
                        let p = l.procs.swap_remove(at);
                        ipc::Message::new(0).word(p.pid).word(p.status.unwrap_or(SIGKILL))
                    }
                    None if l.procs.iter().any(mine) => ipc::Message::new(2),
                    None => error(ECHILD),
                }
            }
            link::KILL => {
                let child = {
                    let mut l = LINKS.lock();
                    // (Signal 0 only asks whether the child is there.)
                    l.procs.iter_mut().find(|p| p.pid == words[0] && p.parent == caller).map(|p| {
                        if p.running && words[1] != 0 {
                            p.status.get_or_insert(words[1] & 0x7f);
                        }
                        p.running && words[1] != 0
                    })
                };
                match child {
                    Some(true) => {
                        crate::kill_local(words[0]);
                        ipc::Message::new(0)
                    }
                    // Ended already and not waited for yet: there is nothing left to end.
                    Some(false) => ipc::Message::new(0),
                    None => error(ESRCH),
                }
            }
            link::SIGNAL => {
                let mut l = LINKS.lock();
                match l.procs.iter_mut().find(|p| p.pid == words[0] && p.parent == caller) {
                    Some(p) if (1..=64).contains(&words[1]) => {
                        if p.running {
                            p.signals |= 1 << (words[1] - 1);
                            let _ = ipc::signal(p.ntf, link::NTF_SIGNAL);
                        }
                        ipc::Message::new(0)
                    }
                    Some(_) => error(EINVAL),
                    None => error(ESRCH),
                }
            }
            link::SIGNALS => {
                let mut l = LINKS.lock();
                let signals = l.procs.iter_mut().find(|p| p.pid == caller).map_or(0, |p| core::mem::take(&mut p.signals));
                ipc::Message::new(0).word(signals)
            }
            link::PIPE_SHARE => {
                let mut l = LINKS.lock();
                let known = l.procs.iter().any(|p| p.pid == caller && p.running);
                match caps.first().copied() {
                    Some(frame) if known && words[0] != 0 && words[0] & !(link::END_READ | link::END_WRITE) == 0 => match mem::map_frame(frame, 1, Rights::RW) {
                        Ok(header) => {
                            let id = l.next_pipe;
                            l.next_pipe += 1;
                            let pipe = Pipe { id, frame, header, holders: alloc::vec![(caller, words[0])] };
                            pipe.recount(&l.procs, caller);
                            l.pipes.push(pipe);
                            // The frame is kept: not dropped with the other capabilities below.
                            let reply = ipc::Message::new(0).word(id);
                            drop(l);
                            for c in caps.iter().skip(1) {
                                let _ = cap::delete(*c);
                            }
                            msg = reply.reply_recv(ep).expect("link reply");
                            continue;
                        }
                        Err(_) => error(ENOMEM),
                    },
                    _ => error(EINVAL),
                }
            }
            link::PIPE_CLOSE => {
                let mut l = LINKS.lock();
                let Links { procs, pipes, .. } = &mut *l;
                if let Some(at) = pipes.iter().position(|p| p.id == words[0]) {
                    let pipe = &mut pipes[at];
                    if let Some(h) = pipe.holders.iter().position(|(p, _)| *p == caller) {
                        pipe.holders[h].1 &= !words[1];
                        if pipe.holders[h].1 == 0 {
                            pipe.holders.swap_remove(h);
                        }
                        pipe.recount(procs, caller);
                        if pipe.holders.is_empty() {
                            let _ = mem::unmap_from(0, pipe.header, 1);
                            let _ = cap::delete(pipe.frame);
                            pipes.swap_remove(at);
                        }
                    }
                }
                ipc::Message::new(0)
            }
            link::PIPE_WAKE => {
                let l = LINKS.lock();
                if let Some(pipe) = l.pipes.iter().find(|p| p.id == words[0] && p.holders.iter().any(|(p, _)| *p == caller)) {
                    pipe.wake(&l.procs, caller);
                }
                ipc::Message::new(0)
            }
            _ => error(EINVAL),
        };
        for c in caps {
            let _ = cap::delete(c);
        }
        msg = reply.reply_recv(ep).expect("link reply");
    }
}

/// The link endpoint and its thread.
pub fn init() {
    let ep = ipc::endpoint_create().expect("link endpoint");
    LINKS.lock().endpoint = ep;
    prism_rt::thread::spawn(serve, 0).expect("link thread");
}
