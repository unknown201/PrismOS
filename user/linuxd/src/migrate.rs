//! Moving a Linux program to another node (One-machine proposal W3).
//!
//! A Linux program's state lives here, not in its kernel processes: its memory (mirrored),
//! descriptors, sockets, signal state and private file system. `export` writes a task and
//! all its descendants (nginx's master and workers) into a blob while every one of their
//! threads is parked in a syscall, and holds them parked; `import` on the destination builds
//! them again the way `fork` builds a child: fresh processes and frames holding the same
//! bytes, threads loaded with their registers and set to run their syscall again (a parked
//! syscall here is re-run when it wakes anyway, so this is the same thing on another node).
//! Listening sockets listen again on the program's network there; connections are reset
//! (One-machine decision 4). `export_end` then ends the originals, or wakes them when the
//! move failed.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use prism_abi::foreign::*;
use prism_abi::{CapSlot, PAGE_SIZE, ProcFlags, Rights, slots};
use prism_rt::{cap, thread};
use spin::Mutex;

use crate::signal::SigInfo;
use crate::task::{Fd, FdKind, LThread, Regs, Task, Timer, Wait};
use crate::vfs::{Dev, Kind, Node, Vfs};
use crate::{State, TaskCell, local, mm, net, pipe, process, remote, sys};

// Version 2 preserves grow-down VMA attributes in the region protection word.
const MAGIC: u64 = 0x334b_5341_5458_4e4c; // "LNXTASK3": stack, socket, timer clock and process metadata
/// The `syscall` instruction's length: a parked thread starts again on it.
const SYSCALL_LEN: u64 = 2;

/// Exports waiting for `export_end`: the root's kernel pid and the group's Linux pids.
static HELD: Mutex<Vec<(u64, Vec<u32>)>> = Mutex::new(Vec::new());

/// The blob writer. Large byte strings (pages, files, images) are written once: a repeat
/// refers back to the first copy (a forked worker's memory and file system are mostly its
/// master's, so nginx's three tasks travel at about the size of one).
struct W {
    out: Vec<u8>,
    seen: BTreeMap<u64, Vec<(usize, usize)>>,
}

/// Byte strings shorter than this are always written out.
const SHARE_MIN: usize = 64;

fn fnv(b: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &x in b {
        h = (h ^ x as u64).wrapping_mul(0x100_0000_01b3);
    }
    h
}

impl W {
    fn u64(&mut self, v: u64) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }
    /// Bytes, or a reference to the same bytes written earlier: tag 0 len bytes | tag 1
    /// offset len.
    fn data(&mut self, b: &[u8]) {
        let h = if b.len() >= SHARE_MIN { fnv(b) } else { 0 };
        if b.len() >= SHARE_MIN
            && let Some(&(off, len)) = self.seen.get(&h).and_then(|v| v.iter().find(|(o, l)| *l == b.len() && &self.out[*o..*o + *l] == b))
        {
            self.u64(1);
            self.u64(off as u64);
            self.u64(len as u64);
            return;
        }
        self.u64(0);
        self.u64(b.len() as u64);
        let off = self.out.len();
        self.out.extend_from_slice(b);
        if b.len() >= SHARE_MIN {
            self.seen.entry(h).or_default().push((off, b.len()));
        }
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u64(b.len() as u64);
        self.out.extend_from_slice(b);
    }
    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
    fn timer(&mut self, t: &Timer, now: u64) {
        // Deadlines are this node's uptime: they travel as time left.
        self.u64(t.deadline.map(|d| d.saturating_sub(now)).unwrap_or(u64::MAX));
        self.u64(t.interval);
        self.u64(t.expirations);
        self.u64(t.realtime as u64);
    }
}

struct R<'a> {
    b: &'a [u8],
    at: usize,
}

impl R<'_> {
    fn u64(&mut self) -> Result<u64, String> {
        let s = self.b.get(self.at..self.at + 8).ok_or("blob too short")?;
        self.at += 8;
        Ok(u64::from_le_bytes(s.try_into().unwrap()))
    }
    fn n(&mut self) -> Result<usize, String> {
        let v = self.u64()?;
        if v > (1 << 24) {
            return Err(String::from("blob count out of range"));
        }
        Ok(v as usize)
    }
    fn bytes(&mut self) -> Result<Vec<u8>, String> {
        let n = self.n()?;
        let s = self.b.get(self.at..self.at + n).ok_or("blob too short")?;
        self.at += n;
        Ok(s.to_vec())
    }
    fn str(&mut self) -> Result<String, String> {
        String::from_utf8(self.bytes()?).map_err(|_| String::from("blob string not UTF-8"))
    }
    /// `W::data`.
    fn data(&mut self) -> Result<&[u8], String> {
        let (off, len) = match self.u64()? {
            0 => {
                let len = self.n()?;
                let off = self.at;
                self.at += len;
                (off, len)
            }
            _ => (self.n()?, self.n()?),
        };
        self.b.get(off..off + len).ok_or_else(|| String::from("blob too short"))
    }
    fn timer(&mut self, now: u64) -> Result<Timer, String> {
        let left = self.u64()?;
        Ok(Timer { deadline: (left != u64::MAX).then(|| now + left), interval: self.u64()?, expirations: self.u64()?, realtime: self.u64()? != 0 })
    }
}

/// The task with kernel pid `kpid` and every descendant of it.
fn group(st: &State, kpid: u64) -> Option<Vec<usize>> {
    let root = st.tasks.iter().position(|t| t.as_ref().is_some_and(|t| t.kpid == kpid))?;
    let mut g = alloc::vec![root];
    loop {
        let pids: Vec<u32> = g.iter().map(|&s| st.at(s).unwrap().lock().pid).collect();
        let more: Vec<usize> = (0..st.tasks.len()).filter(|s| !g.contains(s) && st.at(*s).is_some_and(|c| pids.contains(&c.lock().ppid))).collect();
        if more.is_empty() {
            return Some(g);
        }
        g.extend(more);
    }
}

fn fd_kind(w: &mut W, k: &FdKind) {
    match k {
        FdKind::Shm(_) => unreachable!("shared-memory descriptors are refused before export"),
        FdKind::Unix(_) => unreachable!("named Unix sockets are refused before export"),
        FdKind::Netlink(_) | FdKind::Inotify(_) => unreachable!("netlink sockets and inotify instances are refused before export"),
        FdKind::Console => w.u64(0),
        FdKind::Node(i) => {
            w.u64(1);
            w.u64(*i as u64);
        }
        FdKind::Dir(i) => {
            w.u64(2);
            w.u64(*i as u64);
        }
        FdKind::Socket(i) => {
            w.u64(3);
            w.u64(*i as u64);
        }
        FdKind::Epoll(i) => {
            w.u64(4);
            w.u64(*i as u64);
        }
        FdKind::EventFd(i) => {
            // The counter's value travels; a counter shared by several descriptors
            // arrives as one counter per descriptor.
            w.u64(5);
            w.u64(crate::eventfd::value(*i));
        }
        FdKind::Remote(ino, _) => {
            w.u64(6);
            w.u64(*ino);
        }
        FdKind::RemoteDir(p) => {
            w.u64(7);
            w.str(p);
        }
        FdKind::Local(p, e) => {
            w.u64(8);
            w.u64(*p as u64);
            w.u64(*e as u64);
        }
        FdKind::Pipe(p, e) => {
            w.u64(9);
            w.u64(*p as u64);
            w.u64(*e as u64);
        }
        FdKind::TimerFd(i) => {
            w.u64(10);
            w.u64(*i as u64);
        }
    }
}

fn vfs_out(w: &mut W, v: &Vfs) {
    w.u64(v.nodes.len() as u64);
    for n in &v.nodes {
        match &n.kind {
            Kind::Dir => w.u64(0),
            Kind::File => w.u64(1),
            Kind::Symlink(t) => {
                w.u64(2);
                w.str(t);
            }
            Kind::Char(d) => {
                w.u64(3);
                w.u64(match d {
                    Dev::Null => 0,
                    Dev::Zero => 1,
                    Dev::Urandom => 2,
                    Dev::Tty => 3,
                });
            }
        }
        w.u64(n.mode as u64);
        w.data(&n.data);
        w.u64(n.children.len() as u64);
        for (name, i) in &n.children {
            w.str(name);
            w.u64(*i as u64);
        }
    }
    w.u64(v.mounts.len() as u64);
    for (a, b) in &v.mounts {
        w.str(a);
        w.str(b);
    }
    w.u64(v.mount_tags.len() as u64);
    for (p, tags) in &v.mount_tags {
        w.str(p);
        w.u64(tags.len() as u64);
        for t in tags {
            w.str(t);
        }
    }
}

fn vfs_in(r: &mut R) -> Result<Vfs, String> {
    let n = r.n()?;
    let mut nodes = Vec::with_capacity(n);
    for _ in 0..n {
        let kind = match r.u64()? {
            0 => Kind::Dir,
            1 => Kind::File,
            2 => Kind::Symlink(r.str()?),
            _ => Kind::Char(match r.u64()? {
                0 => Dev::Null,
                1 => Dev::Zero,
                2 => Dev::Urandom,
                _ => Dev::Tty,
            }),
        };
        let mode = r.u64()? as u32;
        let data = Arc::new(r.data()?.to_vec().into());
        let mut children = Vec::new();
        for _ in 0..r.n()? {
            children.push((r.str()?, r.n()?));
        }
        nodes.push(Node { kind, mode, data, readonly_mapping: None, children });
    }
    let mut mounts = Vec::new();
    for _ in 0..r.n()? {
        mounts.push((r.str()?, r.str()?));
    }
    let mut mount_tags = Vec::new();
    for _ in 0..r.n()? {
        let p = r.str()?;
        let mut tags = Vec::new();
        for _ in 0..r.n()? {
            tags.push(r.str()?);
        }
        mount_tags.push((p, tags));
    }
    Ok(Vfs { nodes, mounts, mount_tags, memory_limits: Vec::new() })
}

fn siginfo_out(w: &mut W, (sig, si): &(u64, SigInfo)) {
    w.u64(*sig);
    w.u64(si.code as i64 as u64);
    w.u64(si.pid as u64);
    w.u64(si.status as i64 as u64);
    w.u64(si.addr);
}

fn siginfo_in(r: &mut R) -> Result<(u64, SigInfo), String> {
    Ok((r.u64()?, SigInfo { code: r.u64()? as i64 as i32, pid: r.u64()? as u32, status: r.u64()? as i64 as i32, addr: r.u64()? }))
}

/// Write the program whose root process has kernel pid `kpid` into a blob and hold it.
/// Fails with "busy" while one of its threads is not parked in a syscall.
pub fn export(st: &mut State, kpid: u64) -> Result<Vec<u8>, String> {
    let g = group(st, kpid).ok_or("not a Linux program of this node")?;
    for &s in &g {
        let cell = st.at(s).unwrap();
        let t = cell.lock();
        if t.exporting {
            return Err(String::from("already moving"));
        }
        if t.gpu.is_some() { return Err(String::from("GPU buffer authority cannot move between nodes yet")); }
        if t.detect.is_some() {
            return Err(String::from("a program that detects on this node's GPU does not move"));
        }
        if crate::sys::has_file_locks(t.pid) || t.threads.iter().any(|th| matches!(th.wait, Some(crate::task::Wait::FileLock { .. }))) {
            return Err(String::from("file-lock workloads cannot move between nodes yet"));
        }
        if t.fds.iter().flatten().any(|f| matches!(f.kind, FdKind::Unix(_))) || crate::unix::has_names(prism_abi::auth::principal_of(t.owner)) {
            return Err(String::from("named Unix sockets cannot move between nodes yet"));
        }
        if t.fds.iter().flatten().any(|f| matches!(f.kind, FdKind::Netlink(_) | FdKind::Inotify(_))) {
            return Err(String::from("netlink sockets and inotify instances cannot move between nodes yet"));
        }
        if t.mm.has_reservations() {
            return Err(String::from("unbacked memory reservations cannot move between nodes yet"));
        }
        if t.mm.has_anon() {
            return Err(String::from("anonymous-object memory (PRISM_ANON_MEM) cannot move between nodes yet"));
        }
        if t.mm.has_cow() {
            return Err(String::from("copy-on-write memory shared with a forked relative cannot move between nodes yet"));
        }
        if t.mm.has_shared() || t.fds.iter().flatten().any(|f| matches!(f.kind, FdKind::Shm(_)))
            || crate::shm::has_names(prism_abi::auth::principal_of(t.owner)) {
            return Err(String::from("shared-memory workloads cannot move between nodes yet"));
        }
        if t.threads.iter().any(|th| th.wait.is_none()) {
            return Err(String::from("busy (a thread is running)"));
        }
        if crate::net::has_read_ahead(&t) {
            return Err(String::from("busy (bytes read ahead of a connection wait for the program)"));
        }
    }
    let now = sys::now_us();
    // Shared objects first: socket pairs (and the pairs passed through them), pipes, images.
    let mut pairs: Vec<usize> = Vec::new();
    let mut pipes: Vec<usize> = Vec::new();
    let mut exes: Vec<Arc<crate::bytes::Bytes>> = Vec::new();
    for &s in &g {
        let cell = st.at(s).unwrap();
        let t = cell.lock();
        for f in t.fds.iter().flatten() {
            match f.kind {
                FdKind::Local(p, _) if !pairs.contains(&p) => pairs.push(p),
                FdKind::Pipe(p, _) if !pipes.contains(&p) => pipes.push(p),
                _ => {}
            }
        }
        if !exes.iter().any(|e| Arc::ptr_eq(e, &t.exe)) {
            exes.push(t.exe.clone());
        }
    }
    let mut states: Vec<(usize, local::PairState)> = Vec::new();
    let mut i = 0;
    while i < pairs.len() {
        if let Some(ps) = local::snapshot(pairs[i]) {
            for end in &ps {
                for (_, fds) in &end.2 {
                    for f in fds {
                        if !pairs.contains(&f.0) {
                            pairs.push(f.0);
                        }
                    }
                }
            }
            states.push((pairs[i], ps));
        }
        i += 1;
    }

    let mut w = W { out: Vec::new(), seen: BTreeMap::new() };
    w.u64(MAGIC);
    w.u64(g.len() as u64);
    w.u64(states.len() as u64);
    for (old, ps) in &states {
        w.u64(*old as u64);
        for (refs, open, msgs) in ps {
            w.u64(*refs as u64);
            w.u64(*open as u64);
            w.u64(msgs.len() as u64);
            for (data, fds) in msgs {
                w.bytes(data);
                w.u64(fds.len() as u64);
                for f in fds {
                    w.u64(f.0 as u64);
                    w.u64(f.1 as u64);
                }
            }
        }
    }
    let pipe_states: Vec<(usize, pipe::PipeState)> = pipes.iter().filter_map(|&p| pipe::snapshot(p).map(|s| (p, s))).collect();
    w.u64(pipe_states.len() as u64);
    for (old, (buf, refs)) in &pipe_states {
        w.u64(*old as u64);
        w.bytes(buf);
        w.u64(refs[0] as u64);
        w.u64(refs[1] as u64);
    }
    w.u64(exes.len() as u64);
    for e in &exes {
        w.data(e);
    }

    for &s in &g {
        let cell = st.at(s).unwrap();
        let mut t = cell.lock();
        w.u64(t.pid as u64);
        w.u64(t.ppid as u64);
        w.u64(t.pgid as u64);
        w.u64(t.sid as u64);
        w.str(&t.name);
        w.u64(t.argv.len() as u64);
        for arg in &t.argv { w.str(arg); }
        w.u64(now.saturating_sub(t.started_us));
        w.u64(t.owner);
        w.u64(t.umask as u64);
        w.u64(t.cwd as u64);
        w.u64(t.priority);
        w.u64(t.trace as u64);
        w.u64(t.syscalls);
        w.u64(exes.iter().position(|e| Arc::ptr_eq(e, &t.exe)).unwrap() as u64);
        w.u64(t.sigactions.len() as u64);
        for a in &t.sigactions {
            for x in a {
                w.u64(*x);
            }
        }
        w.u64(t.pending.len() as u64);
        for p in &t.pending {
            siginfo_out(&mut w, p);
        }
        w.timer(&t.itimer, now);
        w.u64(t.timerfds.len() as u64);
        for tf in &t.timerfds {
            w.timer(tf, now);
        }
        w.u64(t.children.len() as u64);
        for (p, pg) in &t.children {
            w.u64(*p as u64);
            w.u64(*pg as u64);
        }
        w.u64(t.zombies.len() as u64);
        for (p, pg, status) in &t.zombies {
            w.u64(*p as u64);
            w.u64(*pg as u64);
            w.u64(*status as i64 as u64);
        }
        // Memory: every mapping, zero pages left out.
        let (a, b, c) = t.mm.layout();
        w.u64(a);
        w.u64(b);
        w.u64(c);
        let regions = t.mm.regions();
        w.u64(regions.len() as u64);
        for (start, end, prot) in &regions {
            w.u64(*start);
            w.u64(*end);
            w.u64(*prot as u64);
            let mut at = *start;
            while at < *end {
                // Memory never touched moves as zero pages (no need to populate it here).
                if !t.mm.is_populated(at, PAGE_SIZE) {
                    w.u64(0);
                    at += PAGE_SIZE;
                    continue;
                }
                let page = t.mm.mapping_bytes(at, PAGE_SIZE).map_err(|e| alloc::format!("page {at:#x}: errno {e}"))?;
                if page.iter().all(|&b| b == 0) {
                    w.u64(0);
                } else {
                    w.u64(1);
                    w.data(page);
                }
                at += PAGE_SIZE;
            }
        }
        vfs_out(&mut w, &t.vfs);
        w.u64(t.fds.len() as u64);
        for f in &t.fds {
            match f {
                None => w.u64(0),
                Some(f) => {
                    w.u64(1);
                    fd_kind(&mut w, &f.kind);
                    w.u64(f.flags() as u64);
                    w.u64(f.pos());
                }
            }
        }
        w.u64(t.sockets.len() as u64);
        for s in &t.sockets {
            match s {
                None => w.u64(0),
                Some(s) => {
                    let (kind, h, port, refs) = net::sock_parts(s);
                    w.u64(1);
                    w.u64(kind as u64);
                    w.u64(h);
                    w.u64(port);
                    w.u64(refs as u64);
                }
            }
        }
        w.u64(t.epolls.len() as u64);
        for e in &t.epolls {
            match e {
                None => w.u64(0),
                Some(e) => {
                    let items = net::epoll_parts(e);
                    w.u64(1);
                    w.u64(items.len() as u64);
                    for (fd, ev, data) in items {
                        w.u64(fd);
                        w.u64(ev as u64);
                        w.u64(data);
                    }
                }
            }
        }
        w.u64(t.threads.len() as u64);
        for th in &t.threads {
            // It runs its syscall again on the new node: back over the instruction, with the
            // syscall number (still in rax at the park) as it was.
            let mut regs = th.regs;
            regs.0[R_RIP] = regs.0[R_RIP].wrapping_sub(SYSCALL_LEN);
            // rt_sigsuspend swapped the mask in; running it again swaps it in again.
            let mask = match th.wait {
                Some(Wait::Suspend { old_mask }) => old_mask,
                _ => th.sigmask,
            };
            w.u64(th.tid as u64);
            w.u64(th.clear_child_tid);
            for r in regs.0 {
                w.u64(r);
            }
            w.u64(mask);
            w.u64(th.pending.len() as u64);
            for p in &th.pending {
                siginfo_out(&mut w, p);
            }
            w.u64(th.altstack.0);
            w.u64(th.altstack.1);
            w.u64(th.altstack.2 as u64);
        }
    }
    let pids: Vec<u32> = g.iter().map(|&s| st.at(s).unwrap().lock().pid).collect();
    for &s in &g {
        st.at(s).unwrap().lock().exporting = true;
    }
    HELD.lock().push((kpid, pids));
    Ok(w.out)
}

/// After the transfer: end the originals (`commit`), or let them run on here.
pub fn export_end(st: &mut State, kpid: u64, commit: bool) -> bool {
    let Some(i) = HELD.lock().iter().position(|(k, _)| *k == kpid) else { return false };
    let (_, pids) = HELD.lock().remove(i);
    for pid in pids {
        let Some(slot) = st.tasks.iter().position(|t| t.as_ref().is_some_and(|c| c.lock().pid == pid)) else { continue };
        if commit {
            // It lives on elsewhere: no exit, no SIGCHLD (its parent moved with it).
            let cell = st.tasks[slot].take().unwrap();
            let mut t = cell.lock();
            let _ = thread::process_destroy(t.process);
            t.release();
        } else {
            st.at(slot).unwrap().lock().exporting = false;
        }
    }
    crate::kick();
    true
}

/// Build a moved program here. `console` and `net` are this node's (copied per task).
/// Returns the root's Linux pid and a capability to its process (for procd).
/// `owner`: the program's badge as procd gives it; every process in the blob must be that
/// principal's (an exporting linuxd, an instance only as trusted as its program, could
/// write the console's or the system's instead).
pub fn import(st: &mut State, blob: &[u8], console: CapSlot, net_ep: CapSlot, expected: u64, no_network: bool) -> Result<(u32, CapSlot), String> {
    let mut r = R { b: blob, at: 0 };
    if r.u64()? != MAGIC {
        return Err(String::from("not a Linux program blob"));
    }
    let n_tasks = r.n()?;
    let mut pair_states: Vec<(usize, local::PairState)> = Vec::new();
    for _ in 0..r.n()? {
        let old = r.n()?;
        let mut end = || -> Result<local::EndState, String> {
            let refs = r.u64()? as u32;
            let open = r.u64()? != 0;
            let mut msgs = Vec::new();
            for _ in 0..r.n()? {
                let data = r.bytes()?;
                let mut fds = Vec::new();
                for _ in 0..r.n()? {
                    fds.push((r.n()?, r.n()?));
                }
                msgs.push((data, fds));
            }
            Ok((refs, open, msgs))
        };
        let e0 = end()?;
        let e1 = end()?;
        pair_states.push((old, [e0, e1]));
    }
    let mut pipe_states: Vec<(usize, Vec<u8>, [u32; 2])> = Vec::new();
    for _ in 0..r.n()? {
        pipe_states.push((r.n()?, r.bytes()?, [r.u64()? as u32, r.u64()? as u32]));
    }
    let mut exes: Vec<Arc<crate::bytes::Bytes>> = Vec::new();
    for _ in 0..r.n()? {
        exes.push(Arc::new(r.data()?.to_vec().into()));
    }

    let now = sys::now_us();
    let mut built: Vec<(usize, Vec<CapSlot>)> = Vec::new();
    let mut pair_map: Vec<(usize, usize)> = Vec::new();
    let mut pipe_map: Vec<(usize, usize)> = Vec::new();
    // Handles as rebuilt here: (old handle, new handle, its endpoint, sockets sharing it).
    let mut handles: Vec<(u64, u64, CapSlot, u32)> = Vec::new();
    let result = (|| {
        pair_map = local::restore_all(pair_states);
        for (old, buf, refs) in pipe_states {
            pipe_map.push((old, pipe::restore(buf, refs)));
        }
        let pair_of = |p: usize| pair_map.iter().find(|(o, _)| *o == p).map(|(_, n)| *n).ok_or_else(|| String::from("blob names an unknown socket pair"));
        let pipe_of = |p: usize| pipe_map.iter().find(|(o, _)| *o == p).map(|(_, n)| *n).ok_or_else(|| String::from("blob names an unknown pipe"));
        for _ in 0..n_tasks {
            let pid = r.u64()? as u32;
            if st.tasks.iter().flatten().any(|c| c.lock().pid == pid) {
                return Err(alloc::format!("Linux pid {pid} is taken on this node"));
            }
            let slot = st.free_slot_now().ok_or("too many Linux processes")?;
            let (ppid, pgid, sid) = (r.u64()? as u32, r.u64()? as u32, r.u64()? as u32);
            let name = r.str()?;
            let mut argv = Vec::new();
            for _ in 0..r.n()? { argv.push(r.str()?); }
            let started_us = now.saturating_sub(r.u64()?);
            let owner = r.u64()?;
            if prism_abi::auth::principal_of(owner) != prism_abi::auth::principal_of(expected) {
                return Err(alloc::format!("the blob's process {pid} belongs to principal {}, not the program's {}", prism_abi::auth::principal_of(owner), prism_abi::auth::principal_of(expected)));
            }
            // Its files reopen as their owner.
            remote::act_as(owner);
            let (umask, cwd, priority, trace, syscalls) = (r.u64()? as u32, r.n()?, r.u64()?, r.u64()? != 0, r.u64()?);
            let exe = exes.get(r.n()?).cloned().ok_or("blob names an unknown image")?;
            let mut sigactions = Vec::new();
            for _ in 0..r.n()? {
                sigactions.push([r.u64()?, r.u64()?, r.u64()?, r.u64()?]);
            }
            let mut pending = Vec::new();
            for _ in 0..r.n()? {
                pending.push(siginfo_in(&mut r)?);
            }
            let itimer = r.timer(now)?;
            let mut timerfds = Vec::new();
            for _ in 0..r.n()? {
                timerfds.push(r.timer(now)?);
            }
            let mut children = Vec::new();
            for _ in 0..r.n()? {
                children.push((r.u64()? as u32, r.u64()? as u32));
            }
            let mut zombies = Vec::new();
            for _ in 0..r.n()? {
                zombies.push((r.u64()? as u32, r.u64()? as u32, r.u64()? as i64 as i32));
            }

            // Charged to the owner's budget (its processes and memory), not linuxd's.
            let pool = remote::pool_of(owner);
            let process = thread::process_create_charged(ProcFlags::FOREIGN_ABI, 0, pool).map_err(|e| alloc::format!("process: {e:?}"))?;
            built.push((slot, alloc::vec![process]));
            let _ = thread::process_set_name(process, &name);
            thread::process_set_supervisor(process, crate::syscall_fallback()).map_err(|e| alloc::format!("supervisor: {e:?}"))?;
            crate::attach_supervisors(process);
            let kpid = thread::process_kernel_pid(process).map_err(|e| alloc::format!("process pid: {e:?}"))?;
            let mut m = mm::Mm::new(slot, process);
            m.pool = pool;
            let layout = (r.u64()?, r.u64()?, r.u64()?);
            for _ in 0..r.n()? {
                let (start, end, prot) = (r.u64()?, r.u64()?, r.u64()? as u32);
                if end <= start || end > mm::USER_LIMIT || (end - start) > (1 << 32) {
                    return Err(alloc::format!("bad mapping {start:#x}..{end:#x}"));
                }
                m.map_anon(Some(start), end - start, prot).map_err(|e| alloc::format!("map {start:#x}: errno {e}"))?;
                let mut at = start;
                while at < end {
                    if r.u64()? == 1 {
                        let src = r.data()?;
                        if src.len() != PAGE_SIZE as usize {
                            return Err(String::from("blob page of the wrong size"));
                        }
                        m.mapping_slice(at, PAGE_SIZE).map_err(|e| alloc::format!("page {at:#x}: errno {e}"))?.copy_from_slice(src);
                    }
                    at += PAGE_SIZE;
                }
            }
            m.set_layout(layout);
            let vfs = vfs_in(&mut r)?;
            let mut fds = Vec::new();
            for _ in 0..r.n()? {
                if r.u64()? == 0 {
                    fds.push(None);
                    continue;
                }
                let kind = match r.u64()? {
                    0 => FdKind::Console,
                    1 => FdKind::Node(r.n()?),
                    2 => FdKind::Dir(r.n()?),
                    3 => FdKind::Socket(r.n()?),
                    4 => FdKind::Epoll(r.n()?),
                    5 => FdKind::EventFd(crate::eventfd::create(r.u64()?, false)),
                    6 => {
                        let ino = r.u64()?;
                        FdKind::Remote(ino, remote::Pin::new(ino))
                    }
                    7 => FdKind::RemoteDir(r.str()?),
                    8 => {
                        let p = r.n()?;
                        FdKind::Local(pair_of(p)?, r.n()?)
                    }
                    9 => {
                        let p = r.n()?;
                        FdKind::Pipe(pipe_of(p)?, r.n()?)
                    }
                    _ => FdKind::TimerFd(r.n()?),
                };
                let (flags, pos) = (r.u64()? as u32, r.u64()?);
                fds.push(Some(Fd::new(kind, flags, pos)));
            }
            let mut socks: Vec<Option<(u8, u64, u64, u32)>> = Vec::new();
            for _ in 0..r.n()? {
                socks.push(if r.u64()? == 0 { None } else { Some((r.u64()? as u8, r.u64()?, r.u64()?, r.u64()? as u32)) });
            }
            let mut epolls = Vec::new();
            for _ in 0..r.n()? {
                if r.u64()? == 0 {
                    epolls.push(None);
                    continue;
                }
                let mut items = Vec::new();
                for _ in 0..r.n()? {
                    items.push((r.u64()?, r.u64()? as u32, r.u64()?));
                }
                epolls.push(Some(net::epoll_from(items)));
            }
            let mut threads = Vec::new();
            for _ in 0..r.n()? {
                let tid = r.u64()? as u32;
                let clear_child_tid = r.u64()?;
                let mut regs = Regs::default();
                for w in regs.0.iter_mut() {
                    *w = r.u64()?;
                }
                let mask = r.u64()?;
                let mut tpending = Vec::new();
                for _ in 0..r.n()? {
                    tpending.push(siginfo_in(&mut r)?);
                }
                let altstack = (r.u64()?, r.u64()?, r.u64()? != 0);
                let (tcap, index) = process::new_thread(process, regs.0[R_RIP], regs.0[R_RSP], priority).map_err(|e| alloc::format!("thread: errno {e}"))?;
                built.last_mut().unwrap().1.push(tcap);
                process::load_registers(tcap, &regs).map_err(|e| alloc::format!("registers: errno {e}"))?;
                let mut th = LThread::new(index, tid, tcap, mask);
                th.clear_child_tid = clear_child_tid;
                th.pending = tpending;
                th.altstack = altstack;
                threads.push(th);
            }
            let console = cap::copy(0, console, 0, Rights::SEND).map_err(|e| alloc::format!("console: {e:?}"))?;
            let net = if net_ep != 0 { cap::copy(0, net_ep, 0, Rights::SEND | Rights::GRANT).unwrap_or(0) } else { 0 };
            let mut t = Task {
                argv,
                started_us,
                kpid,
                pid,
                ppid,
                pgid,
                sid,
                name,
                owner,
                vfork: None,
                borrowed: false,
                process,
                console,
                net,
                no_network,
                // Several networks never move (procd restarts such a program instead).
                nets: None,
                route_hint: 0,
                watching: Default::default(),
                gpu: None,
                detect: None,
                mm: m,
                vfs,
                fds,
                cwd,
                umask,
                threads,
                exited: false,
                exit_code: 0,
                exit_signal: 0,
                sigactions,
                pending,
                itimer,
                timerfds,
                sockets: Vec::new(),
                epolls,
                trace,
                exporting: false,
                syscalls,
                faults: 0,
                syscalls_reported: syscalls,
                faults_reported: 0,
                last_fault: (0, 0, 0),
                proc_at: (0, 0),
        ready_streak: 0,
        attend_us: 0,
                hist: Default::default(),
                hist_fds: Default::default(),
                priority,
                children,
                zombies,
                exe,
            };
            // With a network of its own, its interface's TCP table came along (netd
            // VIF_IMPORT): the same handles, connections included; they only need our
            // subscription again. Otherwise listeners listen again here and connections are
            // reset. A handle shared by several sockets (fork) shares one endpoint.
            let moved = net::connections_move(&t);
            for s in socks {
                let sock = s.map(|(kind, h, port, refs)| {
                    if kind != 2 && kind != 3 {
                        return net::sock_from(kind, h, port, refs, 0);
                    }
                    if let Some(e) = handles.iter_mut().find(|e| e.0 == h) {
                        e.3 += 1;
                        return net::sock_from(kind, e.1, port, refs, e.2);
                    }
                    let ep = net::task_handle_ep(&t);
                    let new = if moved {
                        net::subscribe(ep, h);
                        h
                    } else if kind == 2 {
                        net::relisten(&t, port, ep).unwrap_or(net::DEAD_HANDLE)
                    } else {
                        net::DEAD_HANDLE
                    };
                    handles.push((h, new, ep, 1));
                    net::sock_from(kind, new, port, refs, ep)
                });
                t.sockets.push(sock);
            }
            st.tasks[slot] = Some(alloc::sync::Arc::new(TaskCell::new(t)));
            crate::state::note_pid(pid + 1);
        }
        Ok(())
    })();
    if let Err(e) = result {
        // Undo what was built.
        for (slot, caps) in built {
            if let Some(cell) = st.tasks[slot].take() {
                let mut t = cell.lock();
                let _ = thread::process_destroy(t.process);
                t.release();
            } else if let Some(&p) = caps.first() {
                let _ = thread::process_destroy(p);
                for c in caps {
                    let _ = cap::delete(c);
                }
            }
        }
        return Err(e);
    }
    for (_, new, ep, users) in &handles {
        if *new != net::DEAD_HANDLE {
            net::share_handle(*ep, *new, *users);
        }
    }
    // Start them all; each thread enters its syscall again.
    let mut root: Option<(u32, CapSlot)> = None;
    for (slot, _) in &built {
        let cell = st.at(*slot).unwrap();
        let t = cell.lock();
        if root.is_none() {
            root = Some((t.pid, t.process));
        }
        for th in &t.threads {
            let _ = thread::start(th.cap);
        }
    }
    let (pid, process) = root.ok_or("no tasks in the blob")?;
    let copy = cap::copy(0, process, 0, Rights::ALL).map_err(|e| alloc::format!("process cap: {e:?}"))?;
    prism_rt::dprintln!("linuxd: {} task(s) arrived (root pid {pid}, {} bytes)", built.len(), blob.len());
    Ok((pid, copy))
}
