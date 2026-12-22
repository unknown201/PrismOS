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
use crate::locks::{Owner, Table};

const EPERM: u64 = 1;
const ENOSYS: u64 = 38;
const ESRCH: u64 = 3;
const ECHILD: u64 = 10;
const EAGAIN: u64 = 11;
const ENOMEM: u64 = 12;
const EACCES: u64 = 13;
const EINVAL: u64 = 22;
const ENOENT: u64 = 2;
const ENOEXEC: u64 = 8;
const EADDRINUSE: u64 = 98;
const ECONNREFUSED: u64 = 111;
const SIGKILL: u64 = 9;
const SIGTERM: u64 = 15;
/// How long the processes of a tree have to leave after SIGTERM, once the tree's first
/// process has ended; what is left then is ended.
const TREE_MS: u64 = 2000;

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
    /// procd made it a holder of the sockets its parent offered (`link::NET_HELD`).
    sockets: bool,
    /// The store took procd's word that it holds the store files its parent offered
    /// (`link::FILES_HELD`).
    files: bool,
    /// The first process of its tree: the one procd started for a workload or a command,
    /// from which it descends by `spawn` (0: it is that process). It stays when a parent
    /// in between ends: a tree ends with its first process, whoever is left in it.
    root: u64,
    /// A first process's label (`program/component`).
    label: String,
    /// Started as one that goes on after its parent (`link::SPAWN_DETACHED`): any
    /// process of its tree may signal it. It ends with the tree like the others.
    detached: bool,
    /// Its process group and session: names within its tree (`link::GROUP`).
    pgid: u64,
    sid: u64,
    /// The id its parent knows it by, if it took another process's place (`link::EXEC`);
    /// 0: its own.
    shown: u64,
}

impl Linked {
    /// Whether `caller`, of the tree `tree`, may signal or end this process: its parent
    /// may, and every process of the same tree while it runs (an ended one is its
    /// parent's to wait for). A tree is one workload or one command: one principal, one
    /// budget; nothing outside it is reached.
    fn reached_by(&self, caller: u64, tree: u64) -> bool {
        self.parent == caller || (self.running && tree != 0 && self.pid != caller && self.tree() == tree)
    }

    fn tree(&self) -> u64 {
        if self.root == 0 { self.pid } else { self.root }
    }

    /// The id its parent knows it by.
    fn id(&self) -> u64 {
        if self.shown != 0 { self.shown } else { self.pid }
    }

    fn is(&self, id: u64) -> bool {
        id != 0 && (self.pid == id || self.shown == id)
    }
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

/// A descriptor on its way from one process to whoever reads a pipe (`link::PASS`).
struct Pass {
    /// The pipe that carries it, and where in the pipe's bytes.
    pipe: u64,
    at: u32,
    from: u64,
    /// The sender's principal and its network at netd (None: it has none).
    badge: Option<u64>,
    net: Option<u64>,
    words: [u64; link::PASS_WORDS],
    /// Who holds it meanwhile: a holder of the pipe ends passed, and of the socket at
    /// netd, that is no process (`FLIGHT` and a number of its own).
    flight: u64,
}

/// Holders that are descriptors on their way, not processes.
const FLIGHT: u64 = 1 << 62;

impl Pass {
    /// The pipe ends it carries: (pipe, end).
    fn ends(&self) -> Vec<(u64, u64)> {
        let w = &self.words;
        match w[0] {
            link::PASS_PIPE_READ => alloc::vec![(w[1], link::END_READ)],
            link::PASS_PIPE_WRITE => alloc::vec![(w[1], link::END_WRITE)],
            link::PASS_PAIR => alloc::vec![(w[1], link::END_READ), (w[2], link::END_WRITE)],
            _ => Vec::new(),
        }
    }
}

/// A file's pages as memory several processes of one principal map (`link::MAP_SHARE`).
struct Mapping {
    id: u64,
    badge: u64,
    file: u64,
    first: u64,
    pages: u64,
    frame: CapSlot,
    /// The processes that map it, once for each mapping they hold.
    holders: Vec<u64>,
}

/// A named stream socket (`link::UNIX_BIND`): a name among one principal's processes.
struct Listener {
    id: u64,
    badge: u64,
    path: String,
    /// The processes that have it open: its maker, and forked children (`UNIX_JOIN`).
    holders: Vec<u64>,
    listening: bool,
    /// Connections nobody accepted yet: (the pipe the listener reads, the one it writes,
    /// the holder that holds those ends until one of them accepts).
    waiting: Vec<(u64, u64, u64)>,
}

/// An installed shared object some process has open (`link::LIB_OPEN`): the file in a
/// frame nobody has writable, from which executable pages are mapped (`link::LIB_EXEC`).
struct Library {
    id: u64,
    name: String,
    frame: CapSlot,
    len: u64,
    /// The pages of the file that lie in executable segments: (first, count).
    exec: Vec<(u64, u64)>,
    /// The processes that opened it and still live.
    holders: Vec<u64>,
}

/// Bring an installed shared object into a frame: (frame, length, executable page ranges).
/// The bytes are the store's (the installed node of that name) or the boot volume's:
/// nothing of them comes from the process that asked.
fn load_library(name: &str) -> Result<(CapSlot, u64, Vec<(u64, u64)>), u64> {
    const PAGE: u64 = prism_abi::PAGE_SIZE;
    let (bytes, _) = crate::file_bytes(name).ok_or(ENOENT)?;
    let elf = prism_elf::Elf::parse_shared(&bytes).map_err(|_| ENOEXEC)?;
    if !elf.pie || elf.interp || elf.writable_code() {
        return Err(ENOEXEC);
    }
    let exec: Vec<(u64, u64)> = elf.segments.iter().filter(|s| s.exec).map(|s| (s.offset / PAGE, (s.offset + s.filesz).div_ceil(PAGE) - s.offset / PAGE)).collect();
    let pages = (bytes.len() as u64).div_ceil(PAGE).max(1);
    let (frame, at) = mem::alloc_mapped(pages).map_err(|_| ENOMEM)?;
    // SAFETY: `pages` writable pages just mapped; the file fits.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), at as *mut u8, bytes.len()) };
    // Nobody has it writable from here on.
    let _ = mem::unmap_from(0, at, pages);
    Ok((frame, bytes.len() as u64, exec))
}

/// Bounds on what one program can have procd keep (review 4, M1). A descriptor table's
/// size for the pipes and the shared mappings a process holds; descriptors on their way
/// through one pipe; named sockets of one principal.
const PIPES_MAX: usize = 4096;
const MAPS_MAX: usize = 4096;
const PASSES_MAX: usize = 256;
const LISTENERS_MAX: usize = 256;
/// Attaches of one shared-memory segment, over all the processes of its tree.
const ATTACHES_MAX: usize = 4096;
const EMFILE: u64 = 24;
const ENOBUFS: u64 = 105;

/// How often `sem_undo` yields for sets' lock words in one call, all sets together.
const SEM_TRIES: u32 = 64;

/// Memory the processes of one tree share (`link::SEG_MAKE`).
struct Segment {
    id: u64,
    /// The tree's first process.
    tree: u64,
    /// The System V key (0: none, or removed).
    key: u64,
    cap: CapSlot,
    pages: u64,
    /// A semaphore set (`link::SEG_SEM`): where its page is mapped here, for as long
    /// as the segment lives (0: not a set).
    set: u64,
    /// The processes that have it attached (`link::SEG_TAKE` with 1), once for each
    /// time: `shmctl(IPC_STAT)`'s `shm_nattch`, which tells a starting PostgreSQL
    /// whether processes of a killed one still live.
    attached: Vec<u64>,
}

struct Links {
    libraries: Vec<Library>,
    /// The sockets a process offered its next child (`link::NET_OFFER`).
    offers: Vec<(u64, Vec<u64>)>,
    /// The store handles a process offered its next child (`link::FILE_OFFER`).
    file_offers: Vec<(u64, Vec<u64>)>,
    /// The processes netd knows as holders of shared sockets: told when one ends.
    net_pids: Vec<u64>,
    endpoint: CapSlot,
    procs: Vec<Linked>,
    pipes: Vec<Pipe>,
    /// Descriptors passed and not taken yet, oldest first.
    passes: Vec<Pass>,
    next_pipe: u64,
    locks: Table,
    /// The processes a lock kept waiting: told when one goes.
    lock_waiters: Vec<u64>,
    maps: Vec<Mapping>,
    listeners: Vec<Listener>,
    next_id: u64,
    /// Processes whose tree's first process has ended and that were sent SIGTERM: (pid,
    /// the first process's label, when it is ended if it is still there: uptime ms).
    ending: Vec<(u64, String, u64)>,
    /// Wakes the thread that ends them.
    tree_ntf: CapSlot,
    /// Shared memory of trees (`link::SEG_MAKE`).
    segments: Vec<Segment>,
}

static LINKS: Mutex<Links> = Mutex::new(Links { libraries: Vec::new(), offers: Vec::new(), file_offers: Vec::new(), net_pids: Vec::new(), endpoint: 0, procs: Vec::new(), pipes: Vec::new(), passes: Vec::new(), next_pipe: 1, locks: Table::new(), lock_waiters: Vec::new(), maps: Vec::new(), listeners: Vec::new(), next_id: 1, ending: Vec::new(), tree_ntf: 0, segments: Vec::new() });

impl Links {
    /// The first process of the tree `pid` is in (itself, if it is one); 0: not known.
    fn tree_of(&self, pid: u64) -> u64 {
        self.procs.iter().find(|p| p.pid == pid).map_or(0, |p| if p.root == 0 { p.pid } else { p.root })
    }

    /// The semaphore sets of `pid`'s tree, when `pid` has ended (`heir` None) or became
    /// another process (`execve`): what it took with `SEM_UNDO` is given back, or is the
    /// new process's to give back; a set it held for a moment is free again.
    fn sem_undo(&self, pid: u64, heir: Option<u64>) {
        let tree = self.tree_of(pid);
        // The lock word is the program's to write: one budget of tries for the whole call
        // (a tree has up to SEG_MAX sets, and this runs with procd's locks held; review 4,
        // M11). A set whose lock is not had by then is taken as abandoned by its holder.
        let mut tries = 0;
        for s in self.segments.iter().filter(|s| tree != 0 && s.tree == tree && s.set != 0) {
            let at = s.set;
            // (Its maker may have given the page's memory back since: taken again, or
            // the set is left as it is. A read of a page there is no memory for ends
            // this thread.)
            if mem::touch(0, at, 4096, true).is_err() {
                continue;
            }
            // SAFETY: a page mapped for the segment's life; every field is an atomic, and
            // nothing is read or written outside the page whatever it holds.
            let set = unsafe { &*(at as *const link::SemSet) };
            if set.magic.load(Ordering::Acquire) == link::SEM_MAGIC {
                let _ = set.lock.compare_exchange(pid as u32, 0, Ordering::AcqRel, Ordering::Acquire);
                // (Held by a living process for a few instructions; never waited for long.)
                while set.lock.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_err() && tries < SEM_TRIES {
                    prism_rt::sys::yield_now();
                    tries += 1;
                }
                if tries == SEM_TRIES {
                    // (Once a call: the count stays past the limit from here on.)
                    tries += 1;
                    prism_rt::dprintln!("procd: a semaphore set of process {pid}'s tree stayed locked for {SEM_TRIES} tries: it and the tree's other locked sets are taken as abandoned");
                }
                let mut changed = false;
                for u in set.undo.iter().filter(|u| u.pid.load(Ordering::Acquire) == pid as u32) {
                    match heir {
                        Some(new) => u.pid.store(new as u32, Ordering::Release),
                        None => {
                            let n = u.sem.load(Ordering::Acquire) as usize;
                            if n < link::SEMS_MAX {
                                let v = (set.values[n].load(Ordering::Acquire) as i64 + u.adjust.load(Ordering::Acquire) as i64).clamp(0, link::SEM_VALUE_MAX);
                                set.values[n].store(v as u32, Ordering::Release);
                                set.pids[n].store(pid as u32, Ordering::Release);
                                changed = true;
                            }
                            u.pid.store(0, Ordering::Release);
                        }
                    }
                }
                let _ = set.lock.compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire);
                if changed {
                    set.changes.fetch_add(1, Ordering::AcqRel);
                    let _ = prism_rt::thread::futex_wake(0, &set.changes as *const _ as u64, u32::MAX);
                }
            }
        }
    }

    /// `link::EXEC`: `new` (just started as `old`'s child) is what `old` was to the
    /// others: its parent's child under the id the parent knows, its children's parent,
    /// in its group and session, and its tree's first process if `old` was.
    fn take_place(&mut self, old: u64, new: u64) {
        self.sem_undo(old, Some(new));
        // (What `old` had attached went with its memory.)
        for s in self.segments.iter_mut() {
            s.attached.retain(|p| *p != old);
        }
        let Some(o) = self.procs.iter_mut().find(|p| p.pid == old) else { return };
        let first = o.root == 0;
        let (parent, shown, pgid, sid, detached, signals) = (o.parent, o.id(), o.pgid, o.sid, o.detached, core::mem::take(&mut o.signals));
        let label = if first { core::mem::take(&mut o.label) } else { String::new() };
        // (Nobody waits for the one that goes, and its end is not its tree's.)
        o.parent = 0;
        if first {
            o.root = new;
        }
        for p in self.procs.iter_mut().filter(|p| p.pid != old) {
            if p.pid == new {
                (p.parent, p.shown, p.pgid, p.sid, p.detached, p.signals) = (parent, shown, pgid, sid, detached, signals);
                if first {
                    p.root = 0;
                    p.label = label.clone();
                }
                continue;
            }
            if p.parent == old {
                p.parent = new;
            }
            if first && p.root == old {
                p.root = new;
            }
        }
        if first {
            for s in self.segments.iter_mut().filter(|s| s.tree == old) {
                s.tree = new;
            }
        }
    }

    /// A lock went: whoever waited for one looks again.
    fn wake_lockers(&mut self) {
        for pid in core::mem::take(&mut self.lock_waiters) {
            if let Some(p) = self.procs.iter().find(|p| p.pid == pid && p.running) {
                let _ = ipc::signal(p.ntf, link::NTF_LOCK);
            }
        }
    }

    /// `pid` gives up `ends` of pipe `id`; the pipe goes with its last holder.
    fn close_ends(&mut self, id: u64, pid: u64, ends: u64) {
        let Links { procs, pipes, .. } = self;
        let Some(at) = pipes.iter().position(|p| p.id == id) else { return };
        let pipe = &mut pipes[at];
        let Some(h) = pipe.holders.iter().position(|(p, _)| *p == pid) else { return };
        pipe.holders[h].1 &= !ends;
        if pipe.holders[h].1 == 0 {
            pipe.holders.swap_remove(h);
        }
        pipe.recount(procs, pid);
        if pipe.holders.is_empty() {
            let _ = mem::unmap_from(0, pipe.header, 1);
            let _ = cap::delete(pipe.frame);
            pipes.swap_remove(at);
        }
    }

    /// The ends of pipe `id` that `pid` holds.
    fn held(&self, id: u64, pid: u64) -> u64 {
        self.pipes.iter().find(|p| p.id == id).and_then(|p| p.holders.iter().find(|(p, _)| *p == pid)).map_or(0, |(_, e)| *e)
    }

    /// `who` (a process, or a descriptor on its way) holds `ends` of pipe `id` too.
    fn hold(&mut self, id: u64, who: u64, ends: u64) {
        let Links { procs, pipes, .. } = self;
        let Some(pipe) = pipes.iter_mut().find(|p| p.id == id) else { return };
        match pipe.holders.iter_mut().find(|(p, _)| *p == who) {
            Some(h) => h.1 |= ends,
            None => pipe.holders.push((who, ends)),
        }
        pipe.recount(procs, who);
    }

    /// The header's count of what is on its way on pipe `id`.
    fn count_passes(&self, id: u64) {
        if let Some(pipe) = self.pipes.iter().find(|p| p.id == id) {
            pipe.header().passes.store(self.passes.iter().filter(|p| p.pipe == id).count() as u32, Ordering::Release);
        }
    }

    /// A descriptor on its way is given up: what held it for the pipe lets go.
    fn drop_pass(&mut self, pass: &Pass) {
        for (id, end) in pass.ends() {
            self.close_ends(id, pass.flight, end);
        }
        if matches!(pass.words[0], link::PASS_TCP | link::PASS_UDP) {
            let _ = ipc::Message::new(prism_abi::net::HOLDER_GONE).word(pass.flight).call(crate::NET);
        }
    }

    /// What is on its way on a pipe nobody can read any more is given up (which may
    /// close the last reading end of another pipe: until nothing changes).
    fn sweep(&mut self) {
        while let Some(at) = self.passes.iter().position(|p| !self.pipes.iter().any(|x| x.id == p.pipe && x.holders.iter().any(|(_, e)| e & link::END_READ != 0))) {
            let pass = self.passes.remove(at);
            self.drop_pass(&pass);
            self.count_passes(pass.pipe);
        }
    }

    /// A listener is closed: its name is free, and what waited at it ends.
    fn close_listener(&mut self, at: usize) {
        let listener = self.listeners.swap_remove(at);
        for (reads, writes, by) in listener.waiting {
            self.close_ends(reads, by, link::END_READ);
            self.close_ends(writes, by, link::END_WRITE);
        }
    }

    /// `pid` has listener `at` open no more (`gone`: it ended, and its holds of pipes go
    /// with it elsewhere). The last one closes it; otherwise the connections it held
    /// for the listener are another holder's to keep.
    fn leave_listener(&mut self, at: usize, pid: u64, gone: bool) {
        self.listeners[at].holders.retain(|h| *h != pid);
        let Some(&next) = self.listeners[at].holders.first() else {
            return self.close_listener(at);
        };
        let moved: Vec<(u64, u64)> = self.listeners[at].waiting.iter_mut().filter(|w| w.2 == pid).map(|w| {
            w.2 = next;
            (w.0, w.1)
        }).collect();
        for (reads, writes) in moved {
            for (id, end) in [(reads, link::END_READ), (writes, link::END_WRITE)] {
                self.hold(id, next, end);
                if !gone {
                    self.close_ends(id, pid, end);
                }
            }
        }
    }
}

/// A process's principal and its network at netd (None: it has none; 0: the node's
/// address), from procd's table (taken before this module's lock).
fn who_of(pid: u64) -> (Option<u64>, Option<u64>) {
    let t = crate::TABLE.lock();
    match t.procs.iter().find(|p| p.pid == pid && p.state == procd::STATE_RUNNING) {
        Some(p) => (Some(p.badge), (p.vif.is_some() || p.services.iter().any(|s| s == "net")).then(|| p.vif.map_or(0, |v| v.0))),
        None => (None, None),
    }
}

/// The principal a process runs as, from procd's table (taken before this module's lock).
fn badge_of(pid: u64) -> Option<u64> {
    crate::TABLE.lock().procs.iter().find(|p| p.pid == pid && p.state == procd::STATE_RUNNING).map(|p| p.badge)
}

/// The store handles `caller` offered the child it starts now.
fn take_files(caller: u64) -> Vec<u64> {
    let mut l = LINKS.lock();
    l.file_offers.iter().position(|(p, _)| *p == caller).map(|at| l.file_offers.swap_remove(at).1).unwrap_or_default()
}

/// The store has (or has not) taken procd's word that `pid` holds its parent's files.
pub fn files_held(pid: u64, held: bool) {
    if let Some(p) = LINKS.lock().procs.iter_mut().find(|p| p.pid == pid) {
        p.files = held;
    }
}

/// What a child is started with.
pub struct Start {
    pub parent: u64,
    /// The start block's frame (procd's received copy).
    pub block: CapSlot,
    /// The pipes handed over: (id, ends).
    pub pipes: Vec<(u64, u64)>,
    /// The parent's sockets the child becomes a holder of, on the network (netd's id)
    /// both are on. Empty when the child is not on its parent's network.
    pub sockets: Vec<u64>,
    /// The parent's store handles the child holds with it (`store::SHARE`).
    pub files: Vec<u64>,
    pub net: u64,
    pub detached: bool,
    /// The child is a fork of its parent (`link::FORK`).
    pub fork: Option<Fork>,
}

/// What a forking process handed over for its child (procd's received copies).
pub struct Fork {
    /// The snapshot: an anonymous-memory object, its table first. procd maps its pages
    /// into the child and reads none of them.
    pub snap: CapSlot,
    /// The table once more, in a frame: what procd reads.
    pub table: CapSlot,
    /// A clone of the object the parent's `mmap` regions are ranges of, if it has one.
    pub arena: Option<CapSlot>,
    /// Where the child's thread starts, its stack pointer and its argument.
    pub entry: u64,
    pub stack: u64,
    pub arg: u64,
}

/// A process is about to start with a link: its record, and the capabilities it gets
/// (the link badged with `pid`, its notification, a child's start block and pipes).
/// Copies made for it are listed in `made` for the caller to drop after the spawn.
pub fn start(pid: u64, label: &str, child: Option<&Start>, made: &mut Vec<CapSlot>) -> Result<Vec<Grant>, String> {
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
        if let Some(arena) = start.fork.as_ref().and_then(|f| f.arena) {
            grants.push(Grant(arena, slots::FORK_ARENA, Rights::ALL));
        }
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
    // The parent's sockets: netd is told by procd, not by either process, who holds them.
    let mut sockets = false;
    if let Some(start) = child {
        for handle in &start.sockets {
            let held = ipc::Message::new(prism_abi::net::TCP_HOLD).word(start.net).word(*handle).word(pid).word(start.parent).call(crate::NET).is_ok_and(|r| r.label() == 0);
            sockets |= held;
        }
        if sockets {
            for p in [pid, start.parent] {
                if !l.net_pids.contains(&p) {
                    l.net_pids.push(p);
                }
            }
        }
    }
    let parent = child.map_or(0, |s| s.parent);
    // (A parent that is not known any more cannot be: it asked for this child just now.)
    let root = l.procs.iter().find(|p| p.pid == parent && parent != 0).map_or(parent, |p| if p.root != 0 { p.root } else { p.pid });
    let label = if root == 0 { String::from(label) } else { String::new() };
    // A child is in its parent's group and session; a tree's first process leads its own.
    let (pgid, sid) = l.procs.iter().find(|p| p.pid == parent && parent != 0).map_or((pid, pid), |p| (p.pgid, p.sid));
    l.procs.push(Linked { pid, parent, ntf, running: true, status: None, signals: 0, sockets, files: false, root, label, detached: child.is_some_and(|s| s.detached), pgid, sid, shown: 0 });
    Ok(grants)
}

/// A process ended (it exited, was killed, or never started): out of its pipes, its
/// parent told, its children on their own. Called with procd's table locked or not; takes
/// only this module's lock.
pub fn gone(pid: u64, net: bool) {
    let mut l = LINKS.lock();
    // netd closes what the process held of its sockets: the ones it made (it told netd
    // its id with each) and the ones it was handed. Told for every process that had a
    // network, whatever way it ended.
    let held = l.net_pids.iter().position(|p| *p == pid).map(|n| l.net_pids.swap_remove(n)).is_some();
    if net || held {
        let _ = ipc::Message::new(prism_abi::net::HOLDER_GONE).word(pid).call(crate::NET);
    }
    let Some(at) = l.procs.iter().position(|p| p.pid == pid) else { return };
    l.procs[at].running = false;
    l.sem_undo(pid, None);
    for s in l.segments.iter_mut() {
        s.attached.retain(|p| *p != pid);
    }
    let _ = cap::delete(core::mem::take(&mut l.procs[at].ntf));
    let parent = l.procs[at].parent;
    // A tree ends with its first process: whatever it started, and what those started, is
    // asked to leave (SIGTERM, which a C program takes at its next call or is interrupted
    // for) and ended after TREE_MS if it has not (`tree_thread`).
    l.ending.retain(|e| e.0 != pid);
    if l.procs[at].root == 0 {
        let label = core::mem::take(&mut l.procs[at].label);
        let until = prism_rt::sys::uptime_us() / 1000 + TREE_MS;
        let Links { procs, ending, tree_ntf, .. } = &mut *l;
        let idle = ending.is_empty();
        for p in procs.iter_mut().filter(|p| p.root == pid && p.running) {
            p.signals |= 1 << (SIGTERM - 1);
            let _ = ipc::signal(p.ntf, link::NTF_SIGNAL);
            ending.push((p.pid, label.clone(), until));
        }
        if idle && !ending.is_empty() {
            let _ = ipc::timer_set(*tree_ntf, TREE_MS, 1);
        }
    }
    // A tree's shared memory goes with its last process.
    let tree = l.tree_of(pid);
    if !l.procs.iter().any(|p| p.running && (p.pid == tree || p.root == tree)) {
        l.segments.retain(|s| {
            if s.tree == tree {
                if s.set != 0 {
                    let _ = mem::unmap_from(0, s.set, 1);
                }
                let _ = cap::delete(s.cap);
            }
            s.tree != tree
        });
    }
    l.offers.retain(|(p, _)| *p != pid);
    l.file_offers.retain(|(p, _)| *p != pid);
    if l.locks.drop_process(pid) {
        l.wake_lockers();
    }
    l.lock_waiters.retain(|p| *p != pid);
    l.maps.retain_mut(|m| {
        m.holders.retain(|p| *p != pid);
        if m.holders.is_empty() {
            let _ = cap::delete(m.frame);
        }
        !m.holders.is_empty()
    });
    while let Some(at) = l.listeners.iter().position(|x| x.holders.contains(&pid)) {
        l.leave_listener(at, pid, true);
    }
    l.libraries.retain_mut(|lib| {
        lib.holders.retain(|p| *p != pid);
        if lib.holders.is_empty() {
            let _ = cap::delete(lib.frame);
        }
        !lib.holders.is_empty()
    });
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
    l.sweep();
}

fn error(errno: u64) -> ipc::Message<'static> {
    ipc::Message::new(1).word(errno)
}

/// The services a child gets: those its manifest lists that are inheritable and that its
/// parent holds, as the parent's principal. `net` under a parent with a network
/// interface of its own (a workload's `vif=`) is that interface: the child is the
/// parent's principal, and is put where its parent is (netd shares an interface among
/// its users). Under any other parent it is the node's outbound address, as before.
fn child_services(listed: &[String], parent: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let interface = parent.iter().find(|p| p.starts_with("vif="));
    // A tool with `rights = "caller"` lists nothing: it may hold whatever of the
    // inheritable rights its caller holds.
    let as_caller: Vec<String> = if listed.iter().any(|s| s == crate::manifest::AS_CALLER) { link::INHERIT.iter().map(|s| s.to_string()).collect() } else { Vec::new() };
    for s in listed.iter().chain(as_caller.iter()) {
        let s = s.strip_suffix('?').unwrap_or(s);
        // (`vif=` says which network, `net` grants its endpoint.)
        if s == "net"
            && let Some(vif) = interface
            && parent.iter().any(|p| p == "net")
            && !out.contains(vif)
        {
            out.push(vif.clone());
        }
        if link::INHERIT.contains(&s) && parent.iter().any(|p| p == s) && !out.iter().any(|o| o == s) {
            out.push(s.to_string());
        }
    }
    // (And its workload at the store, with that workload's limit of open files: `store_named`.)
    out.extend(parent.iter().filter(|p| p.starts_with("principal=") || p.starts_with("storegroup=") || p.starts_with("files=")).cloned());
    // Its archive (`/app`): the one its own manifest carries, or else its parent's (it is
    // the parent's principal, and the archive is read-only: nothing the parent could not
    // hand it byte by byte). Node starting itself for a script of the same folder is the case.
    let own = listed.iter().any(|s| s.starts_with("app="));
    let from = if own { listed } else { parent };
    out.extend(from.iter().filter(|s| s.starts_with("app=") || s.starts_with("app-digest=")).cloned());
    out
}

fn spawn(caller: u64, program: &str, pipes: Vec<(u64, u64)>, block: CapSlot, console: Option<CapSlot>, detached: bool) -> Result<u64, (u64, String)> {
    // Who asks, from procd's own table: nothing the caller says about itself is used.
    let parent = {
        let t = crate::TABLE.lock();
        t.procs.iter().find(|p| p.pid == caller && p.state == procd::STATE_RUNNING).map(|p| (p.badge, p.services.clone(), p.console_ref.clone(), p.priority, p.label.clone(), p.vif.map(|v| v.0)))
    };
    let (badge, services, console_ref, priority, label, interface) = parent.ok_or((ESRCH, String::from("no such process")))?;
    let offered = {
        let mut l = LINKS.lock();
        l.offers.iter().position(|(p, _)| *p == caller).map(|at| l.offers.swap_remove(at).1).unwrap_or_default()
    };
    let files = take_files(caller);
    if !services.iter().any(|s| s == "spawn") {
        return Err((EACCES, alloc::format!("{label} may not start programs (its manifest does not list `spawn`)")));
    }
    let (tool, manifest) = child_program(program)?;
    let program = tool.as_str();
    let component = &manifest.components[0];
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
    let parent_net = interface.is_some() || services.iter().any(|s| s == "net");
    let services = child_services(&component.services, &services);
    // On its parent's network (the same interface, or both on the node's outbound
    // address) the child may hold the sockets its parent offered.
    let same_net = parent_net && services.iter().any(|s| s == "net" || s.starts_with("vif="));
    let start = Start { parent: caller, block, pipes, files, sockets: if same_net { offered } else { Vec::new() }, net: interface.unwrap_or(0), detached, fork: None };
    // The console the parent handed over (its own); the spawn takes this copy and drops it.
    let console = console.and_then(|c| cap::copy(0, c, 0, Rights::SEND | Rights::GRANT).ok());
    crate::spawn_local_with(&component.binary, "", &console_ref, &manifest.name, &alloc::format!("child of {caller}"), priority, false, &services, true, console, Some(&start)).map_err(|e| (if e.contains("budget") || e.contains("limit") { EAGAIN } else { ENOMEM }, e))
}

/// The program a process means by `program` when it starts a child (`link::SPAWN`,
/// `link::EXEC`), with its manifest; `link::PROGRAM` asks only whether there is one.
///
/// What a C-library program calls `NAME` (`/bin/NAME`, or by its search path) is the POSIX
/// tool of that name when one is installed, the program `bin-NAME`. The base's own `ls`,
/// `cat` and the rest are console commands with other arguments; a C program never means
/// those.
fn child_program(program: &str) -> Result<(String, crate::manifest::Manifest), (u64, String)> {
    if program.is_empty() || program.contains(['/', '\\', ' ']) {
        return Err((ENOENT, alloc::format!("`{program}` is not a program's name")));
    }
    let tool = alloc::format!("bin-{program}");
    let program = if crate::file_bytes(&alloc::format!("{tool}.manifest.toml")).is_some() { tool } else { String::from(program) };
    let manifest = crate::load_manifest(&program, "").map_err(|e| (ENOENT, e))?;
    let [component] = manifest.components.as_slice() else {
        return Err((EINVAL, alloc::format!("{program} is not a single native program")));
    };
    if manifest.singleton || !manifest.network.is_empty() || !manifest.networks.is_empty() || manifest.machine || component.services.iter().any(|s| s == "linux" || s == "endpoint") {
        return Err((EINVAL, alloc::format!("{program} is a workload or a Linux program, not something a program starts as its child")));
    }
    Ok((program, manifest))
}

/// `link::EXEC` by a tree's first process (a workload's, or a command's): another program
/// of its package in its place. The new process is started with everything the caller
/// was started with: its label, its services (so its grants, its principal, its budget,
/// its interface), its console. Only a program the caller's manifest names may be
/// started this way (`exec = "name"` in the component), and it is a file of an installed
/// package or the boot image, never something the caller supplies.
fn exec_first(caller: u64, program: &str, pipes: Vec<(u64, u64)>, block: CapSlot, console: Option<CapSlot>) -> Result<u64, (u64, String)> {
    let me = {
        let t = crate::TABLE.lock();
        t.procs.iter().find(|p| p.pid == caller && p.state == procd::STATE_RUNNING).map(|p| (p.services.clone(), p.console_ref.clone(), p.priority, p.label.clone(), p.vif.map(|v| v.0), p.quiet))
    };
    let (services, console_ref, priority, label, interface, quiet) = me.ok_or((ESRCH, String::from("no such process")))?;
    if program.is_empty() || program.contains(['/', '\\', ' ']) {
        return Err((ENOENT, alloc::format!("`{program}` is not a program's name")));
    }
    if !services.iter().any(|s| s.strip_prefix("exec=") == Some(program)) {
        return Err((EACCES, alloc::format!("{label} may not become {program} (its manifest does not list `exec = \"{program}\"`)")));
    }
    if !services.iter().any(|s| s == "spawn") {
        return Err((EACCES, alloc::format!("{label} may not start programs (its manifest does not list `spawn`)")));
    }
    let offered = {
        let mut l = LINKS.lock();
        for (id, ends) in &pipes {
            let held = l.held(*id, caller);
            if *ends == 0 || ends & !held != 0 {
                return Err((EINVAL, alloc::format!("pipe {id}: not the caller's to hand over")));
            }
        }
        l.offers.iter().position(|(p, _)| *p == caller).map(|at| l.offers.swap_remove(at).1).unwrap_or_default()
    };
    let files = take_files(caller);
    // Sockets only from a caller on a network (its own interface, or the node's address
    // through `net`), as `spawn` and `fork` have it: a program with neither holds no
    // socket, and what it offered were numbers of somebody else's (review 4, M2).
    let on_net = interface.is_some() || services.iter().any(|s| s == "net" || s.starts_with("vif="));
    if !on_net && !offered.is_empty() {
        prism_rt::dprintln!("procd: {label} offered {} socket(s) to the program it becomes and is on no network: none handed on", offered.len());
    }
    let start = Start { parent: caller, block, pipes, files, sockets: if on_net { offered } else { Vec::new() }, net: interface.unwrap_or(0), detached: false, fork: None };
    let console = console.and_then(|c| cap::copy(0, c, 0, Rights::SEND | Rights::GRANT).ok());
    crate::spawn_local_with(program, "", &console_ref, &label, &alloc::format!("exec by {caller}"), priority, false, &services, quiet, console, Some(&start)).map_err(|e| (if e.contains("budget") || e.contains("OutOfMemory") { ENOMEM } else { ENOENT }, e))
}

/// `link::FORK`: a new process of the caller's own program with the caller's memory. It
/// is made as a spawned child of the same program would be: the caller needs `spawn`, the
/// child has the services of the caller's that a child may have (so the caller's rights
/// or fewer), its principal, its budget and its network interface.
fn fork(caller: u64, pipes: Vec<(u64, u64)>, block: CapSlot, console: Option<CapSlot>, mem: Fork) -> Result<u64, (u64, String)> {
    let parent = {
        let t = crate::TABLE.lock();
        t.procs.iter().find(|p| p.pid == caller && p.state == procd::STATE_RUNNING).map(|p| (p.services.clone(), p.console_ref.clone(), p.priority, p.label.clone(), p.vif.map(|v| v.0), p.binary.clone()))
    };
    let (services, console_ref, priority, label, interface, binary) = parent.ok_or((ESRCH, String::from("no such process")))?;
    let offered = {
        let mut l = LINKS.lock();
        l.offers.iter().position(|(p, _)| *p == caller).map(|at| l.offers.swap_remove(at).1).unwrap_or_default()
    };
    let files = take_files(caller);
    if !services.iter().any(|s| s == "spawn") {
        return Err((EACCES, alloc::format!("{label} may not start programs (its manifest does not list `spawn`)")));
    }
    if services.iter().any(|s| s == "linux") {
        return Err((EINVAL, String::from("not a native program")));
    }
    // Its own program (a spawned child's label is the program alone, a workload's is
    // program/component).
    let program = label.split('/').next().unwrap_or("");
    {
        let l = LINKS.lock();
        for (id, ends) in &pipes {
            let held = l.pipes.iter().find(|p| p.id == *id).and_then(|p| p.holders.iter().find(|(p, _)| *p == caller)).map_or(0, |(_, e)| *e);
            if *ends == 0 || ends & !held != 0 {
                return Err((EINVAL, alloc::format!("pipe {id}: not the caller's to hand over")));
            }
        }
    }
    let parent_net = interface.is_some() || services.iter().any(|s| s == "net");
    let services = child_services(&services, &services);
    let same_net = parent_net && services.iter().any(|s| s == "net" || s.starts_with("vif="));
    let start = Start { parent: caller, block, pipes, files, sockets: if same_net { offered } else { Vec::new() }, net: interface.unwrap_or(0), detached: false, fork: Some(mem) };
    let console = console.and_then(|c| cap::copy(0, c, 0, Rights::SEND | Rights::GRANT).ok());
    let pid = crate::spawn_local_with(&binary, "", &console_ref, program, &alloc::format!("fork of {caller}"), priority, false, &services, true, console, Some(&start)).map_err(|e| (if e.contains("budget") || e.contains("limit") { EAGAIN } else { ENOMEM }, e))?;
    // The libraries its parent has open are its own too: it asks for their code again.
    for lib in LINKS.lock().libraries.iter_mut().filter(|lib| lib.holders.contains(&caller)) {
        lib.holders.push(pid);
    }
    Ok(pid)
}

/// The thread that answers `slots::LINK` requests.
pub extern "C" fn serve(_arg: u64) -> ! {
    let ep = LINKS.lock().endpoint;
    let mut scratch = [0u8; 256];
    let mut msg = ipc::recv(ep).expect("link recv");
    // A capability made for a reply: ours goes once the reply carried a copy.
    let mut minted: Option<CapSlot> = None;
    loop {
        if let Some(c) = minted.take() {
            let _ = cap::delete(c);
        }
        // Everything of the request is read before any other call reuses the buffer.
        let (caller, label) = (msg.badge(), msg.label());
        let words: [u64; 5] = [msg.word(0), msg.word(1), msg.word(2), msg.word(3), msg.word(4)];
        let given = msg.len();
        // The caller's principal, for what is kept by principal (taken before the lock).
        let badge = if (link::LOCK..=link::UNIX_CLOSE).contains(&label) { badge_of(caller) } else { None };
        let caps: Vec<CapSlot> = msg.caps().to_vec();
        let reply = match label {
            link::WHOAMI => {
                let l = LINKS.lock();
                match l.procs.iter().find(|p| p.pid == caller) {
                    // The id the others know it by, its parent's likewise, and procd's own.
                    Some(p) => ipc::Message::new(0).word(p.id()).word(l.procs.iter().find(|q| q.pid == p.parent && p.parent != 0).map_or(p.parent, |q| q.id())).word(caller),
                    None => error(ESRCH),
                }
            }
            link::SPAWN => {
                let (count, detached) = ((words[0] & !link::SPAWN_DETACHED) as usize, words[0] & link::SPAWN_DETACHED != 0);
                let n = count.min(link::SPAWN_PIPES);
                let pipes: Vec<(u64, u64)> = (0..n).map(|i| msg.word(1 + i)).map(|w| (w & 0xffff_ffff, w >> 32)).collect();
                let len = msg.bytes_at(1 + n, &mut scratch);
                let program = core::str::from_utf8(&scratch[..len]).unwrap_or("").to_string();
                match caps.first() {
                    Some(&block) if count <= link::SPAWN_PIPES => match spawn(caller, &program, pipes, block, caps.get(1).copied(), detached) {
                        Ok(pid) => ipc::Message::new(0).word(pid),
                        Err((errno, why)) => {
                            dprintln!("procd: {caller} could not start {program}: {why}");
                            error(errno)
                        }
                    },
                    _ => error(EINVAL),
                }
            }
            link::FORK => {
                let n = words[0] as usize;
                // The block, the console, the snapshot and its table; the clone of its mapped memory if it has any.
                match caps.as_slice() {
                    [block, console, snap, table, rest @ ..] if n <= link::SPAWN_PIPES => {
                        let pipes: Vec<(u64, u64)> = (0..n).map(|i| msg.word(1 + i)).map(|w| (w & 0xffff_ffff, w >> 32)).collect();
                        let mem = Fork { snap: *snap, table: *table, arena: rest.first().copied(), entry: msg.word(1 + n), stack: msg.word(2 + n), arg: msg.word(3 + n) };
                        match fork(caller, pipes, *block, Some(*console), mem) {
                            Ok(pid) => {
                                // The child has what its parent had attached. (Before
                                // the reply, and before any request of the child's.)
                                for s in LINKS.lock().segments.iter_mut() {
                                    let n = s.attached.iter().filter(|p| **p == caller).count();
                                    s.attached.extend(core::iter::repeat_n(pid, n));
                                }
                                ipc::Message::new(0).word(pid)
                            }
                            Err((errno, why)) => {
                                dprintln!("procd: {caller} could not fork: {why}");
                                error(errno)
                            }
                        }
                    }
                    _ => error(EINVAL),
                }
            }
            link::SEG_MAKE => {
                let (key, pages, flags) = (words[0], words[1], words[2]);
                let mut l = LINKS.lock();
                let tree = l.tree_of(caller);
                let there = l.segments.iter().find(|s| key != 0 && s.tree == tree && s.key == key).map(|s| (s.id, s.pages));
                match (there, caps.first()) {
                    _ if tree == 0 => error(ESRCH),
                    (Some(_), _) if flags & link::SEG_CREATE != 0 && flags & link::SEG_EXCLUSIVE != 0 => error(17),
                    // (A segment that is there is at least as large as what is asked for.)
                    (Some((_, has)), _) if pages > has => error(EINVAL),
                    (Some((id, has)), _) => ipc::Message::new(0).word(id).word(has).word(0),
                    (None, _) if flags & link::SEG_CREATE == 0 && key != 0 => error(ENOENT),
                    (None, _) if l.segments.iter().filter(|s| s.tree == tree).count() >= link::SEG_MAX => error(28),
                    // A semaphore set is a page procd reads and writes when a process ends
                    // (`sem_undo`), with its locks held: a frame, whose page is there from
                    // the moment it was made and stays while a capability to it does.
                    // Never anonymous memory: its pages are made at the first touch from
                    // its maker's budget and can be given back by any holder, and a
                    // touch that finds no page ends the thread that made it (review 4, H4).
                    (None, Some(&object)) if pages != 0 && match cap::identify(object) {
                        Ok((prism_abi::ObjectKind::Frame, _)) => flags & link::SEG_SEM != 0 && pages == 1 && mem::frame_info(object).is_ok_and(|(_, n)| n == 1),
                        Ok((prism_abi::ObjectKind::AnonMem, _)) => flags & link::SEG_SEM == 0,
                        _ => false,
                    } => match cap::copy(0, object, 0, Rights::ALL) {
                        Ok(kept) => {
                            let id = l.next_id;
                            l.next_id += 1;
                            // (Mapped once, here: a plain shared page of a workload is never
                            // mapped in procd.)
                            let set = if flags & link::SEG_SEM != 0 { mem::map_anywhere(kept, Rights::RW, 0, 1).unwrap_or(0) } else { 0 };
                            // The set's page is read here when a process of the tree
                            // ends (`sem_undo`): its memory is taken from the maker's
                            // budget now, or the set is not made.
                            if set != 0 && mem::touch(0, set, 4096, true).is_err() {
                                let _ = mem::unmap_from(0, set, 1);
                                let _ = cap::delete(kept);
                                error(ENOMEM)
                            } else {
                                l.segments.push(Segment { id, tree, key, cap: kept, pages, set, attached: Vec::new() });
                                ipc::Message::new(0).word(id).word(pages).word(1)
                            }
                        }
                        Err(_) => error(ENOMEM),
                    },
                    _ => error(EINVAL),
                }
            }
            link::SEG_TAKE => {
                let mut l = LINKS.lock();
                let tree = l.tree_of(caller);
                let how = if given >= 2 { words[1] } else { 0 };
                match l.segments.iter_mut().find(|s| tree != 0 && s.tree == tree && s.id == words[0]) {
                    // The caller detached it.
                    Some(s) if how == 2 => {
                        if let Some(at) = s.attached.iter().position(|p| *p == caller) {
                            s.attached.swap_remove(at);
                        }
                        ipc::Message::new(0).word(s.pages).word(s.attached.len() as u64)
                    }
                    // (An attach is listed until it is detached or its process ends.)
                    Some(s) if how == 1 && s.attached.len() >= ATTACHES_MAX => error(EMFILE),
                    Some(s) => match cap::copy(0, s.cap, 0, Rights::ALL) {
                        Ok(copy) => {
                            if how == 1 {
                                s.attached.push(caller);
                            }
                            minted = Some(copy);
                            ipc::Message::new(0).word(s.pages).word(s.attached.len() as u64).cap(copy)
                        }
                        Err(_) => error(ENOMEM),
                    },
                    None => error(EINVAL),
                }
            }
            link::SEG_DROP => {
                let mut l = LINKS.lock();
                let tree = l.tree_of(caller);
                match l.segments.iter_mut().find(|s| tree != 0 && s.tree == tree && s.id == words[0]) {
                    Some(s) => {
                        s.key = 0;
                        ipc::Message::new(0)
                    }
                    None => error(EINVAL),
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
                let mine = |p: &Linked| p.parent == caller && (words[0] == 0 || p.is(words[0]));
                match l.procs.iter().position(|p| mine(p) && !p.running) {
                    Some(at) => {
                        let p = l.procs.swap_remove(at);
                        ipc::Message::new(0).word(p.id()).word(p.status.unwrap_or(SIGKILL))
                    }
                    None if l.procs.iter().any(mine) => ipc::Message::new(2),
                    None => error(ECHILD),
                }
            }
            link::KILL | link::SIGNAL if label == link::SIGNAL && !(1..=64).contains(&words[1]) => error(EINVAL),
            link::KILL | link::SIGNAL => {
                // KILL ends (signal 0 only asks whether anyone is there); SIGNAL leaves a
                // signal for the process's C library.
                // (Two words: a process, as before there were groups.)
                let (sig, to, hard) = (words[1], if given > 2 { words[2] } else { link::TO_PROCESS }, label == link::KILL);
                let (ended, own, found) = {
                    let mut l = LINKS.lock();
                    let tree = l.tree_of(caller);
                    let group = if words[0] != 0 { words[0] } else { l.procs.iter().find(|p| p.pid == caller).map_or(0, |p| p.pgid) };
                    let own = to == link::TO_ALL || (to == link::TO_GROUP && l.procs.iter().any(|p| p.pid == caller && p.pgid == group));
                    // (A process asked for by an id is not the caller under its other id.)
                    let own = own || (to == link::TO_PROCESS && l.procs.iter().any(|p| p.pid == caller && p.is(words[0])));
                    let (mut ended, mut found) = (Vec::new(), false);
                    for p in l.procs.iter_mut() {
                        let other = p.running && tree != 0 && p.pid != caller && p.tree() == tree;
                        let hit = match to {
                            link::TO_PROCESS => p.is(words[0]) && p.reached_by(caller, tree),
                            link::TO_GROUP => other && p.pgid == group,
                            link::TO_ALL => other,
                            _ => false,
                        };
                        if !hit {
                            continue;
                        }
                        // (Ended already and not waited for yet: there, with nothing left to do.)
                        found = true;
                        if !p.running || sig == 0 {
                            continue;
                        }
                        if hard {
                            p.status.get_or_insert(sig & 0x7f);
                            ended.push(p.pid);
                        } else {
                            p.signals |= 1 << (sig - 1);
                            let _ = ipc::signal(p.ntf, link::NTF_SIGNAL);
                        }
                    }
                    (ended, own, found)
                };
                for pid in ended {
                    crate::kill_local(pid);
                }
                if found || own { ipc::Message::new(0).word(own as u64) } else { error(ESRCH) }
            }
            link::GROUP => {
                let mut l = LINKS.lock();
                let tree = l.tree_of(caller);
                let at = l.procs.iter().position(|p| if words[1] == 0 { p.pid == caller } else { p.is(words[1]) } && p.running && tree != 0 && p.tree() == tree);
                let me = l.procs.iter().position(|p| p.pid == caller);
                match (words[0], at, me) {
                    (link::GROUP_GET, Some(at), _) => ipc::Message::new(0).word(l.procs[at].pgid),
                    (link::GROUP_SESSION, Some(at), _) => ipc::Message::new(0).word(l.procs[at].sid),
                    (link::GROUP_SET, Some(at), Some(me)) => {
                        let (sid, pid) = (l.procs[at].sid, l.procs[at].id());
                        let group = if words[2] == 0 { pid } else { words[2] };
                        // The caller or a child of its, of the caller's session, not a
                        // session's leader; into its own group or one of that session.
                        if l.procs[at].pid != caller && l.procs[at].parent != caller {
                            error(ESRCH)
                        } else if sid != l.procs[me].sid || sid == pid || !(group == pid || l.procs.iter().any(|p| p.running && p.tree() == tree && p.pgid == group && p.sid == sid)) {
                            error(EPERM)
                        } else {
                            l.procs[at].pgid = group;
                            ipc::Message::new(0).word(group)
                        }
                    }
                    (link::GROUP_NEW_SESSION, _, Some(me)) => {
                        // (A group's leader cannot: its group would be in two sessions.)
                        let id = l.procs[me].id();
                        if l.procs.iter().any(|p| p.running && p.tree() == tree && p.pgid == id) {
                            error(EPERM)
                        } else {
                            l.procs[me].pgid = id;
                            l.procs[me].sid = id;
                            ipc::Message::new(0).word(id)
                        }
                    }
                    (link::GROUP_GET | link::GROUP_SESSION | link::GROUP_SET, None, _) => error(ESRCH),
                    _ => error(EINVAL),
                }
            }
            link::EXEC => {
                let n = (words[0] as usize).min(link::SPAWN_PIPES);
                let pipes: Vec<(u64, u64)> = (0..n).map(|i| msg.word(1 + i)).map(|w| (w & 0xffff_ffff, w >> 32)).collect();
                let len = msg.bytes_at(1 + n, &mut scratch);
                let program = core::str::from_utf8(&scratch[..len]).unwrap_or("").to_string();
                let first = LINKS.lock().procs.iter().find(|p| p.pid == caller).map(|p| p.root == 0);
                let started = match (first, caps.first()) {
                    (Some(first), Some(&block)) if words[0] as usize <= link::SPAWN_PIPES => {
                        if first { exec_first(caller, &program, pipes, block, caps.get(1).copied()) } else { spawn(caller, &program, pipes, block, caps.get(1).copied(), false) }.map(|pid| (pid, first))
                    }
                    _ => Err((EINVAL, String::from("a malformed request"))),
                };
                match started {
                    Ok((pid, first)) => {
                        // The new process takes the caller's place among the others.
                        LINKS.lock().take_place(caller, pid);
                        if first {
                            crate::replaced_local(caller, pid);
                        } else {
                            crate::kill_local(caller);
                        }
                        ipc::Message::new(0)
                    }
                    Err((errno, why)) => {
                        dprintln!("procd: {caller} could not become {program}: {why}");
                        error(errno)
                    }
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
                    // A frame, whose memory is there. (Memory filled when first touched is
                    // its maker's to withhold: the header is read here, and with the
                    // maker's budget spent that read ended this thread, with the table held.)
                    Some(frame) if !matches!(cap::identify(frame), Ok((prism_abi::ObjectKind::Frame, _))) => {
                        let _ = frame;
                        error(EINVAL)
                    }
                    Some(_) if known && l.pipes.iter().filter(|p| p.holders.iter().any(|(h, _)| *h == caller)).count() >= PIPES_MAX => error(EMFILE),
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
                l.close_ends(words[0], caller, words[1]);
                l.sweep();
                ipc::Message::new(0)
            }
            link::PASS => {
                let n = words[2] as usize;
                let items: Vec<[u64; link::PASS_WORDS]> = (0..n.min(link::PASS_MAX)).map(|i| core::array::from_fn(|k| msg.word(3 + i * link::PASS_WORDS + k))).collect();
                let (badge, net) = who_of(caller);
                let mut l = LINKS.lock();
                // Only what the caller holds, on a pipe it writes.
                let mine = |l: &Links, w: &[u64; link::PASS_WORDS]| match w[0] {
                    link::PASS_PIPE_READ => l.held(w[1], caller) & link::END_READ != 0,
                    link::PASS_PIPE_WRITE => l.held(w[1], caller) & link::END_WRITE != 0,
                    link::PASS_PAIR => w[1] != w[2] && l.held(w[1], caller) & link::END_READ != 0 && l.held(w[2], caller) & link::END_WRITE != 0,
                    link::PASS_TCP | link::PASS_UDP => net.is_some(),
                    link::PASS_CONSOLE | link::PASS_NULL | link::PASS_FILE | link::PASS_TCP_NEW => true,
                    _ => false,
                };
                if n == 0 || n > link::PASS_MAX || badge.is_none() || l.held(words[0], caller) & link::END_WRITE == 0 || !items.iter().all(|w| mine(&l, w)) {
                    error(EINVAL)
                } else if l.passes.iter().filter(|p| p.pipe == words[0]).count() + n > PASSES_MAX {
                    // (Nobody takes them: the receiver reads, or the pipe goes.)
                    error(ENOBUFS)
                } else {
                    let mut made: Vec<Pass> = Vec::new();
                    let mut refused = false;
                    for w in items {
                        let pass = Pass { pipe: words[0], at: words[1] as u32, from: caller, badge, net, words: w, flight: FLIGHT | l.next_id };
                        l.next_id += 1;
                        for (id, end) in pass.ends() {
                            l.hold(id, pass.flight, end);
                        }
                        // netd is told by procd that the socket is held on (it stays
                        // though the sender closes its own).
                        if matches!(w[0], link::PASS_TCP | link::PASS_UDP) && !ipc::Message::new(prism_abi::net::TCP_HOLD).word(net.unwrap_or(0)).word(at_netd(&w)).word(pass.flight).word(caller).call(crate::NET).is_ok_and(|r| r.label() == 0) {
                            refused = true;
                            break;
                        }
                        made.push(pass);
                    }
                    if refused {
                        // (No such socket on the caller's network: nothing is passed.)
                        for pass in &made {
                            l.drop_pass(pass);
                        }
                        error(EINVAL)
                    } else {
                        if made.iter().any(|p| matches!(p.words[0], link::PASS_TCP | link::PASS_UDP)) && !l.net_pids.contains(&caller) {
                            l.net_pids.push(caller);
                        }
                        l.passes.append(&mut made);
                        l.count_passes(words[0]);
                        ipc::Message::new(0)
                    }
                }
            }
            link::TAKE => {
                let (badge, net) = who_of(caller);
                let mut l = LINKS.lock();
                let upto = words[1] as u32;
                let due = if l.held(words[0], caller) & link::END_READ == 0 { None } else { l.passes.iter().position(|p| p.pipe == words[0] && (upto.wrapping_sub(p.at) as i32) > 0) };
                match due {
                    None => ipc::Message::new(2),
                    Some(at) => {
                        let pass = l.passes.remove(at);
                        l.count_passes(pass.pipe);
                        let mut w = pass.words;
                        let mut frames: Vec<CapSlot> = Vec::new();
                        // The taker is the sender's principal (a pipe is shared among one
                        // principal's processes only: by `spawn` and by a named socket).
                        let same = badge.is_some() && badge == pass.badge;
                        match w[0] {
                            link::PASS_TCP | link::PASS_UDP if same && net.is_some() && net == pass.net => {
                                let held = ipc::Message::new(prism_abi::net::TCP_HOLD).word(net.unwrap_or(0)).word(at_netd(&w)).word(caller).word(pass.from).call(crate::NET).is_ok_and(|r| r.label() == 0);
                                if held {
                                    for p in [caller, pass.from] {
                                        if !l.net_pids.contains(&p) {
                                            l.net_pids.push(p);
                                        }
                                    }
                                } else {
                                    w[0] = link::PASS_LOST;
                                }
                                l.drop_pass(&pass);
                            }
                            link::PASS_PIPE_READ | link::PASS_PIPE_WRITE | link::PASS_PAIR if same => {
                                for (id, end) in pass.ends() {
                                    l.hold(id, caller, end);
                                    frames.extend(l.pipes.iter().find(|p| p.id == id).map(|p| p.frame));
                                }
                                l.drop_pass(&pass);
                            }
                            link::PASS_CONSOLE | link::PASS_NULL | link::PASS_FILE | link::PASS_TCP_NEW if same => {}
                            _ => {
                                l.drop_pass(&pass);
                                w[0] = link::PASS_LOST;
                            }
                        }
                        let mut reply = ipc::Message::new(0);
                        for word in w {
                            reply = reply.word(word);
                        }
                        for frame in frames {
                            reply = reply.cap(frame);
                        }
                        reply
                    }
                }
            }
            link::PIPE_WAKE => {
                let l = LINKS.lock();
                if let Some(pipe) = l.pipes.iter().find(|p| p.id == words[0] && p.holders.iter().any(|(p, _)| *p == caller)) {
                    pipe.wake(&l.procs, caller);
                }
                ipc::Message::new(0)
            }
            link::LOCK | link::LOCK_DROP => match badge {
                Some(space) => {
                    let mut l = LINKS.lock();
                    let owner = Owner { pid: caller, token: words[1] };
                    let (op, test) = (words[2] & 0xff, words[2] & link::LOCK_TEST != 0);
                    let (file, start, end) = (words[0], words[3], words[4]);
                    let outcome = if label == link::LOCK_DROP {
                        if l.locks.drop_owner(space, file, owner) {
                            l.wake_lockers();
                        }
                        Ok(())
                    } else if op > link::LOCK_EXCLUSIVE {
                        Err(None)
                    } else if test {
                        l.locks.conflict(space, file, owner, start, end, op == link::LOCK_EXCLUSIVE).map_or(Ok(()), |o| Err(Some(o)))
                    } else {
                        match l.locks.set(space, file, owner, start, end, (op != link::LOCK_UNLOCK).then_some(op == link::LOCK_EXCLUSIVE)) {
                            // (A lock made weaker or smaller lets others in too.)
                            Ok(()) => {
                                l.wake_lockers();
                                Ok(())
                            }
                            Err(o) => {
                                if !l.lock_waiters.contains(&caller) {
                                    l.lock_waiters.push(caller);
                                }
                                Err(Some(o))
                            }
                        }
                    };
                    match outcome {
                        Ok(()) => ipc::Message::new(0).word(0),
                        Err(Some(o)) => ipc::Message::new(2).word(if o.exclusive { link::LOCK_EXCLUSIVE } else { link::LOCK_SHARED }).word(o.start).word(o.end).word(o.owner.pid),
                        Err(None) => error(EINVAL),
                    }
                }
                None => error(ESRCH),
            },
            link::MAP_SHARE => {
                let (file, first, pages) = (words[0], words[1], words[2]);
                let frame = caps.first().copied().filter(|f| pages != 0 && pages <= link::MAP_PAGES && mem::frame_info(*f).is_ok_and(|(_, count)| count >= pages));
                match (badge, frame) {
                    (Some(_), Some(_)) if LINKS.lock().maps.iter().map(|m| m.holders.iter().filter(|h| **h == caller).count()).sum::<usize>() >= MAPS_MAX => error(EMFILE),
                    (Some(space), Some(frame)) => {
                        let mut l = LINKS.lock();
                        match l.maps.iter().position(|m| m.badge == space && m.file == file && m.first == first && m.pages == pages) {
                            Some(at) => {
                                l.maps[at].holders.push(caller);
                                ipc::Message::new(0).word(l.maps[at].id).word(1).cap(l.maps[at].frame)
                            }
                            None => {
                                let id = l.next_id;
                                l.next_id += 1;
                                l.maps.push(Mapping { id, badge: space, file, first, pages, frame, holders: alloc::vec![caller] });
                                drop(l);
                                // The frame is kept: not dropped with the other capabilities below.
                                for c in caps.iter().skip(1) {
                                    let _ = cap::delete(*c);
                                }
                                msg = ipc::Message::new(0).word(id).word(0).reply_recv(ep).expect("link reply");
                                continue;
                            }
                        }
                    }
                    _ => error(EINVAL),
                }
            }
            link::MAP_UNSHARE => {
                let mut l = LINKS.lock();
                if let Some(at) = l.maps.iter().position(|m| m.id == words[0])
                    && let Some(h) = l.maps[at].holders.iter().position(|p| *p == caller)
                {
                    l.maps[at].holders.swap_remove(h);
                    if l.maps[at].holders.is_empty() {
                        let _ = cap::delete(l.maps.swap_remove(at).frame);
                    }
                }
                ipc::Message::new(0)
            }
            link::UNIX_BIND => {
                let len = msg.bytes_at(0, &mut scratch);
                let path = core::str::from_utf8(&scratch[..len]).unwrap_or("").to_string();
                match badge {
                    Some(space) if path.starts_with('/') => {
                        let mut l = LINKS.lock();
                        if l.listeners.iter().any(|x| x.badge == space && x.path == path) {
                            error(EADDRINUSE)
                        } else if l.listeners.iter().filter(|x| x.badge == space).count() >= LISTENERS_MAX {
                            error(ENOBUFS)
                        } else {
                            let id = l.next_id;
                            l.next_id += 1;
                            l.listeners.push(Listener { id, badge: space, path, holders: alloc::vec![caller], listening: false, waiting: Vec::new() });
                            ipc::Message::new(0).word(id)
                        }
                    }
                    _ => error(EINVAL),
                }
            }
            link::UNIX_LISTEN => {
                let mut l = LINKS.lock();
                match l.listeners.iter_mut().find(|x| x.id == words[0] && x.holders.contains(&caller)) {
                    Some(x) => {
                        x.listening = true;
                        ipc::Message::new(0)
                    }
                    None => error(EINVAL),
                }
            }
            link::UNIX_CONNECT => {
                let len = msg.bytes_at(2, &mut scratch);
                let path = core::str::from_utf8(&scratch[..len]).unwrap_or("");
                let (reads, writes) = (words[0], words[1]);
                let mut l = LINKS.lock();
                // Both pipes are the caller's, with the ends it hands over.
                let holds = |l: &Links, id: u64, end: u64| l.pipes.iter().find(|p| p.id == id).and_then(|p| p.holders.iter().find(|(p, _)| *p == caller)).is_some_and(|(_, e)| e & end != 0);
                let mine = reads != writes && holds(&l, reads, link::END_WRITE) && holds(&l, writes, link::END_READ);
                // (Held, until one accepts, by a holder that is not the caller.)
                let at = l.listeners.iter().position(|x| Some(x.badge) == badge && x.path == path && x.listening && x.holders.iter().any(|h| *h != caller) && x.waiting.len() < link::UNIX_BACKLOG);
                match at {
                    _ if !mine => error(EINVAL),
                    None => error(ECONNREFUSED),
                    Some(at) => {
                        let pid = l.listeners[at].holders.iter().copied().find(|h| *h != caller).unwrap_or(0);
                        let holders = l.listeners[at].holders.clone();
                        // The listener writes what the caller reads, and reads what it writes.
                        l.listeners[at].waiting.push((writes, reads, pid));
                        let Links { procs, pipes, .. } = &mut *l;
                        for (id, end) in [(reads, link::END_WRITE), (writes, link::END_READ)] {
                            if let Some(pipe) = pipes.iter_mut().find(|p| p.id == id) {
                                pipe.holders.push((pid, end));
                                pipe.recount(procs, caller);
                            }
                        }
                        for p in procs.iter().filter(|p| holders.contains(&p.pid) && p.running) {
                            let _ = ipc::signal(p.ntf, link::NTF_UNIX);
                        }
                        ipc::Message::new(0)
                    }
                }
            }
            // (A second word of 1: only asked. 0 if a connection waits, and it stays.)
            link::UNIX_ACCEPT if given >= 2 && words[1] == 1 => {
                let l = LINKS.lock();
                match l.listeners.iter().find(|x| x.id == words[0] && x.holders.contains(&caller)) {
                    Some(x) if !x.waiting.is_empty() => ipc::Message::new(0),
                    Some(_) => ipc::Message::new(2),
                    None => error(EINVAL),
                }
            }
            link::UNIX_ACCEPT => {
                let mut l = LINKS.lock();
                let next = l.listeners.iter_mut().find(|x| x.id == words[0] && x.holders.contains(&caller)).map(|x| if x.waiting.is_empty() { None } else { Some(x.waiting.remove(0)) });
                match next {
                    Some(Some((reads, writes, by))) => {
                        // Another holder kept the ends: they are the accepting one's now.
                        if by != caller {
                            for (id, end) in [(reads, link::END_READ), (writes, link::END_WRITE)] {
                                l.hold(id, caller, end);
                                l.close_ends(id, by, end);
                            }
                        }
                        let frame = |id: u64| l.pipes.iter().find(|p| p.id == id).map(|p| p.frame);
                        match (frame(reads), frame(writes)) {
                            (Some(a), Some(b)) => ipc::Message::new(0).word(reads).word(writes).cap(a).cap(b),
                            _ => error(ECONNREFUSED),
                        }
                    }
                    Some(None) => ipc::Message::new(2),
                    None => error(EINVAL),
                }
            }
            link::NET_OFFER => {
                let n = (words[0] as usize).min(link::SPAWN_SOCKETS);
                let handles: Vec<u64> = (0..n).map(|i| msg.word(1 + i)).collect();
                let mut l = LINKS.lock();
                l.offers.retain(|(p, _)| *p != caller);
                if l.procs.iter().any(|p| p.pid == caller && p.running) && !handles.is_empty() {
                    l.offers.push((caller, handles));
                }
                ipc::Message::new(0)
            }
            link::FILE_OFFER => {
                let n = (words[0] as usize).min(link::FILE_OFFER_MAX);
                let mut l = LINKS.lock();
                if l.procs.iter().any(|p| p.pid == caller && p.running) {
                    let at = match l.file_offers.iter().position(|(p, _)| *p == caller) {
                        Some(at) => at,
                        None => {
                            l.file_offers.push((caller, Vec::new()));
                            l.file_offers.len() - 1
                        }
                    };
                    // (No more than a process's table of descriptors has places.)
                    for i in 0..n {
                        if l.file_offers[at].1.len() < 4096 {
                            let h = msg.word(1 + i);
                            l.file_offers[at].1.push(h);
                        }
                    }
                }
                ipc::Message::new(0)
            }
            link::FILES_HELD => {
                let held = LINKS.lock().procs.iter().any(|p| p.pid == caller && p.files);
                ipc::Message::new(0).word(held as u64)
            }
            link::NET_HELD => {
                let held = LINKS.lock().procs.iter().any(|p| p.pid == caller && p.sockets);
                ipc::Message::new(0).word(held as u64)
            }
            link::LIB_OPEN => {
                let len = msg.bytes_at(0, &mut scratch);
                let name = core::str::from_utf8(&scratch[..len]).unwrap_or("").to_string();
                // A shared object's file name, nothing else.
                let named = !name.is_empty() && !name.contains(['/', '\\', ' ']) && (name.ends_with(".so") || name.contains(".so."));
                let known = LINKS.lock().procs.iter().any(|p| p.pid == caller && p.running);
                let found = if !named || !known {
                    Err(if named { ESRCH } else { ENOENT })
                } else {
                    let have = LINKS.lock().libraries.iter().any(|x| x.name == name);
                    // (Read with the lock free: only this thread adds libraries.)
                    let loaded = if have { Ok(None) } else { load_library(&name).map(Some) };
                    loaded.map(|new| {
                        let mut l = LINKS.lock();
                        if let Some((frame, len, exec)) = new {
                            let id = l.next_id;
                            l.next_id += 1;
                            l.libraries.push(Library { id, name: name.clone(), frame, len, exec, holders: Vec::new() });
                        }
                        let lib = l.libraries.iter_mut().find(|x| x.name == name).expect("the library just found or added");
                        if !lib.holders.contains(&caller) {
                            lib.holders.push(caller);
                        }
                        (lib.id, lib.len, lib.frame)
                    })
                };
                // The process gets the frame to read and map, never to write.
                match found.and_then(|(id, len, frame)| cap::copy(0, frame, 0, Rights::READ | Rights::MAP).map(|ro| (id, len, ro)).map_err(|_| ENOMEM)) {
                    Ok((id, len, ro)) => {
                        minted = Some(ro);
                        ipc::Message::new(0).word(id).word(len).cap(ro)
                    }
                    Err(errno) => error(errno),
                }
            }
            link::APP_OPEN => {
                // Which archive is the caller's manifest's to say, not the request's.
                let app = crate::TABLE.lock().procs.iter().find(|p| p.pid == caller && p.state == procd::STATE_RUNNING).and_then(|p| {
                    let name = p.services.iter().find_map(|s| s.strip_prefix("app="))?;
                    Some((String::from(name), p.services.iter().find_map(|s| s.strip_prefix("app-digest=")).map(String::from), p.badge))
                });
                match app.map(|(name, pin, badge)| crate::app_frame(&name, pin.as_deref(), badge)) {
                    None => error(ENOENT),
                    Some(Err(e)) => {
                        dprintln!("procd: the archive of process {caller}: {e}");
                        error(5)
                    }
                    Some(Ok((frame, offset, len))) => {
                        minted = Some(frame);
                        ipc::Message::new(0).word(offset as u64).word(len as u64).cap(frame)
                    }
                }
            }
            link::ZONES_OPEN => {
                // The one shared file of time zone data, the same frame for every asker.
                let badge = crate::TABLE.lock().procs.iter().find(|p| p.pid == caller && p.state == procd::STATE_RUNNING).map(|p| p.badge);
                match badge.map(|badge| crate::app_frame(link::ZONES_FILE, None, badge)) {
                    None => error(ESRCH),
                    // (Not installed: said to the program, not on the console at every start.)
                    Some(Err(_)) => error(ENOENT),
                    Some(Ok((frame, offset, len))) => {
                        minted = Some(frame);
                        ipc::Message::new(0).word(offset as u64).word(len as u64).cap(frame)
                    }
                }
            }
            link::LIB_EXEC => {
                let (id, first, pages, at) = (words[0], words[1], words[2], words[3]);
                let process = crate::TABLE.lock().procs.iter().find(|p| p.pid == caller && p.state == procd::STATE_RUNNING).map(|p| p.cap);
                let l = LINKS.lock();
                let lib = l.libraries.iter().find(|x| x.id == id && x.holders.contains(&caller));
                match (process, lib) {
                    (Some(process), Some(lib)) => {
                        let inside = pages != 0 && lib.exec.iter().any(|(s, n)| first >= *s && first.saturating_add(pages) <= s + n);
                        if !inside || at % prism_abi::PAGE_SIZE != 0 {
                            error(EACCES)
                        } else {
                            match mem::map_into(process, lib.frame, at, Rights::READ | Rights::EXEC, first, pages) {
                                Ok(()) => ipc::Message::new(0),
                                Err(_) => error(EINVAL),
                            }
                        }
                    }
                    _ => error(ESRCH),
                }
            }
            link::UNIX_CLOSE => {
                let mut l = LINKS.lock();
                if let Some(at) = l.listeners.iter().position(|x| x.id == words[0] && x.holders.contains(&caller)) {
                    l.leave_listener(at, caller, false);
                }
                ipc::Message::new(0)
            }
            link::PROGRAM => {
                let len = msg.bytes_at(0, &mut scratch);
                match child_program(core::str::from_utf8(&scratch[..len]).unwrap_or("")) {
                    Ok(_) => ipc::Message::new(0),
                    Err((errno, _)) => error(errno),
                }
            }
            link::UNIX_JOIN => {
                let mut l = LINKS.lock();
                let tree = l.tree_of(caller);
                let Links { procs, listeners, .. } = &mut *l;
                match listeners.iter_mut().find(|x| x.id == words[0]) {
                    Some(x) if tree != 0 && x.holders.iter().any(|h| procs.iter().any(|p| p.pid == *h && p.running && p.tree() == tree)) => {
                        if !x.holders.contains(&caller) {
                            x.holders.push(caller);
                        }
                        ipc::Message::new(0).word(x.listening as u64)
                    }
                    _ => error(EINVAL),
                }
            }
            _ => error(EINVAL),
        };
        for c in caps {
            let _ = cap::delete(c);
        }
        msg = reply.reply_recv(ep).expect("link reply");
    }
}

/// The processes still leaving from an earlier run of `label` (a workload started again
/// within TREE_MS of its stop): the caller ends them now, so that nothing of the old run
/// is beside the new one.
pub fn left_of(label: &str) -> Vec<u64> {
    let mut l = LINKS.lock();
    let pids = l.ending.iter().filter(|e| e.1 == label).map(|e| e.0).collect();
    l.ending.retain(|e| e.1 != label);
    pids
}

/// Ends what did not leave on SIGTERM within TREE_MS of its tree's first process.
extern "C" fn tree_thread(ntf: u64) -> ! {
    loop {
        let _ = ipc::wait(ntf as CapSlot);
        let now = prism_rt::sys::uptime_us() / 1000;
        let due: Vec<u64> = {
            let mut l = LINKS.lock();
            let due = l.ending.iter().filter(|e| e.2 <= now).map(|e| e.0).collect();
            l.ending.retain(|e| e.2 > now);
            if let Some(next) = l.ending.iter().map(|e| e.2).min() {
                let _ = ipc::timer_set(ntf as CapSlot, next - now, 1);
            }
            due
        };
        for pid in due {
            if crate::kill_local(pid) {
                dprintln!("procd: {pid} had not left {TREE_MS} ms after the process that started its tree: ended");
            }
        }
    }
}

/// The link endpoint and its thread.
pub fn init() {
    let ep = ipc::endpoint_create().expect("link endpoint");
    LINKS.lock().endpoint = ep;
    let ntf = ipc::notification_create().expect("tree notification");
    LINKS.lock().tree_ntf = ntf;
    prism_rt::thread::spawn(tree_thread, ntf as u64).expect("tree thread");
    prism_rt::thread::spawn(serve, 0).expect("link thread");
}

/// A passed socket's handle as `net::TCP_HOLD` names it.
fn at_netd(w: &[u64; link::PASS_WORDS]) -> u64 {
    if w[0] == link::PASS_UDP { w[1] | prism_abi::net::HOLD_UDP } else { w[1] }
}
