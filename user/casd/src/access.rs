//! Who may see and change what in this store (user access U2, spec Section 5.9).
//!
//! The caller is the principal in the badge of the capability a request came through
//! (`prism_abi::auth`): `system` and `console` act for the machine and pass every check; a
//! person is known from the access table this node's `authd` sends (`store::ACCESS`);
//! `node` (a request from another node without an identity) and principals the table does
//! not name are guests.
//!
//! - **Owner.** Every node has one: the principal that created it (the machine for
//!   everything the services make). The owner may read, write, share (tag, untag) and
//!   delete it. Admins (`role:admin`) may do everything.
//! - **Readable by everyone:** nodes tagged `public` and the machine's own files (an
//!   identity tag: `program:`, `manifest:`, `firmware:`, `cuda:`, `rootfs:`, `ui:`,
//!   `package:`, `doc:`).
//! - **Read and write by people:** `shared` (every person), `share:<name>` (that person, or
//!   that group's members), and the tags of `allow read|write tag:<t>` rules; `deny` rules
//!   take any of that away again (not from the owner).
//! - **Services** (workloads, gateway proposal G1) are principals in the table too, read as
//!   people are but without `shared`: their own nodes, public and system files, the tag of
//!   their own name, what their manifest asked for and what rules give them, and
//!   `share:<name>`. Their place is `/var/<name>`, as a person's is `/home/<name>`.
//! - **Invisible otherwise:** absent from FIND and LIST and ENOENT on every lookup, so
//!   neither a node's aliases nor its id leak. A folder shows when it holds something the
//!   caller may read (or leads to the caller's home).
//! - **Places and tags.** A person's aliases live in their home, `/home/<name>` (`~`);
//!   everything else is the machine's to arrange. The tags the machine trusts when it looks
//!   things up (`store::machine_tag`: identity tags, `installed`, `principal`, `policy`,
//!   `workload`, backups, ...) are the machine's and admins' to set.
//! - **Handles** belong to the principal that opened them.
//!
//! Limits (U3), for people other than admins:
//! - **Quotas.** What an owner's nodes hold now (their current size, shared content counted
//!   in full for each) and how many there are, against the person's quota from the access
//!   table (by default a quarter of this store's data partition and 50000 nodes). A write,
//!   truncate or create past it answers EDQUOT; the owner is charged, whoever writes.
//! - **Open handles:** 1024 per workload unless its manifest says (EMFILE), 4096 per
//!   person over all of that person's workloads (ENFILE). Counted, not searched for.
//! - **Scans:** lookups that walk many entries (FIND, LIST and the folder checks behind
//!   them, `@digest`) spend a budget of entries refilled at 50000 a second; an empty budget
//!   answers EAGAIN, so one account cannot keep the store busy walking the tree.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{auth, store as s};

/// A quota as the access table gives it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Limit {
    /// The store's default.
    #[default]
    Default,
    Max(u64),
    Unlimited,
}

fn limit(field: Option<&str>, unit: u64) -> Limit {
    match field.map(str::trim) {
        Some("u") => Limit::Unlimited,
        None | Some("") | Some("0") => Limit::Default,
        Some(v) => v.parse::<u64>().map(|n| Limit::Max(n.saturating_mul(unit))).unwrap_or(Limit::Default),
    }
}

/// Nodes a person may keep by default.
pub const DEFAULT_NODES: u64 = 50_000;
/// Open handles per person, over all the person's workloads.
pub const HANDLES_PER_PERSON: usize = s::OPEN_FILES_MAX as usize;

/// A workload as procd named it (`store::HOLDER`): its limit, what its processes have
/// open, and how many of its processes are known.
/// Who holds an open handle: the process that opened it and every process it was handed
/// to (a forked or started child, the receiver of a descriptor passed over a socket).
/// The handle closes when the last of them closes it or ends, and counts once, in the
/// workload of the process that opened it.
struct Held {
    /// Kernel pids; one with `FLIGHT` set is a descriptor on its way over a socket,
    /// held for whoever receives it on behalf of the sender.
    pids: Vec<u64>,
    workload: Option<u64>,
}

/// Marks a holder entry as "on its way from this process" (`store::LEND`).
const FLIGHT: u64 = 1 << 62;

#[derive(Default)]
struct Workload {
    limit: usize,
    open: usize,
    procs: usize,
}
/// Entries a person's lookups may walk per second, and at once.
const SCAN_RATE: i64 = 50_000;
const SCAN_BURST: i64 = 100_000;

#[derive(Clone, Debug, Default)]
pub struct Person {
    pub id: u32,
    pub name: String,
    pub admin: bool,
    /// The person's name and their groups' (`share:<name>`).
    pub names: Vec<String>,
    pub read: Vec<String>,
    pub read_deny: Vec<String>,
    pub write: Vec<String>,
    pub write_deny: Vec<String>,
    pub store_quota: Limit,
    pub nodes_quota: Limit,
    /// A workload's principal rather than a person's.
    pub service: bool,
    /// A service that reads only (the access table's kind `r`: its writes are `-`): it
    /// writes nothing and makes nothing, not even nodes of its own (detectd, N14).
    pub read_only: bool,
    /// A service's mapped folders (its manifest's mounts): shown even when empty.
    pub folders: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    /// `system` or `console`.
    Machine,
    /// A person with `role:admin`.
    Admin,
    Person,
    /// `node`, or a principal the access table does not know.
    Guest,
}

/// Whose a process named as a holder is (`Access::holder_kind`).
#[derive(PartialEq, Eq, Clone, Copy)]
pub enum Holder {
    /// The caller's: procd named it for the caller's principal.
    Own,
    /// One procd named for another principal.
    Other,
    /// None procd named here.
    Unknown,
}

#[derive(Clone, Copy, Debug)]
pub struct Caller {
    pub class: Class,
    pub principal: u32,
    idx: usize,
}

impl Caller {
    /// May do everything (the machine or an admin).
    pub fn full(&self) -> bool {
        matches!(self.class, Class::Machine | Class::Admin)
    }
}

#[derive(Default)]
pub struct Access {
    people: Vec<Person>,
    staging: Vec<u8>,
    /// Open handles and the principal that opened each.
    handles: BTreeMap<u64, u32>,
    /// The process that opened a handle, where it said: its handles close when it is gone.
    holders: BTreeMap<u64, Held>,
    /// A close that came from a process before procd's word that it holds the handle
    /// (`store::SHARE` is sent as the child starts): (handle, process). The word, when it
    /// comes, is then not taken. Gone with the handle or the process.
    early: Vec<(u64, u64)>,
    /// Nodes removed while open: they are their owner's, counted, until the last handle
    /// closes (then the pool removes them).
    pub removed_open: alloc::collections::BTreeSet<u64>,
    /// The position of a handle that several descriptors share (`store::POS`).
    positions: BTreeMap<u64, u64>,
    /// Open handles per principal (what `handles` holds, counted).
    open: BTreeMap<u32, usize>,
    /// The processes procd named: kernel pid to (workload, principal).
    procs: BTreeMap<u64, (u64, u32)>,
    /// The node-wide linuxd, per principal it opens files for (`store::AGENT`, procd's
    /// word): (kernel pid, principal).
    agents: alloc::collections::BTreeSet<(u64, u32)>,
    /// Handles held by nobody (opened with a holder this store does not know: a request
    /// from another node, or a program's own word): handle to principal. They count
    /// against the principal's limit like any handle, in no workload, and only their
    /// close releases them (review 4, M3: the interim until requests from other nodes
    /// come in on an endpoint of their own).
    loose: BTreeMap<u64, u32>,
    loose_taken: u64,
    loose_said: alloc::collections::BTreeSet<u32>,
    workloads: BTreeMap<u64, Workload>,
    /// Per owner: (bytes of current content, live nodes).
    usage: BTreeMap<u32, (u64, u64)>,
    /// A person's byte quota when the table says "default".
    pub default_bytes: u64,
    /// Per principal: (scan budget left, when it was last refilled, ms).
    scans: BTreeMap<u32, (i64, u64)>,
}

fn list(field: &str) -> Vec<String> {
    field.split(',').map(str::trim).filter(|t| !t.is_empty()).map(String::from).collect()
}

fn has(list: &[String], t: &str) -> bool {
    list.iter().any(|x| x == t || x == "*")
}

impl Access {
    pub fn caller(&self, badge: u64) -> Caller {
        let p = auth::principal_of(badge);
        let class = match p {
            auth::P_SYSTEM | auth::P_CONSOLE => Class::Machine,
            _ => match self.people.iter().position(|x| x.id == p) {
                Some(i) if p >= auth::P_FIRST => {
                    let class = if self.people[i].admin { Class::Admin } else { Class::Person };
                    return Caller { class, principal: p, idx: i };
                }
                _ => Class::Guest,
            },
        };
        Caller { class, principal: p, idx: 0 }
    }

    fn person(&self, c: Caller) -> Option<&Person> {
        matches!(c.class, Class::Admin | Class::Person).then(|| &self.people[c.idx])
    }

    /// The name STAT shows for an owner.
    pub fn name_of(&self, owner: u32) -> String {
        match owner {
            auth::P_SYSTEM | auth::P_CONSOLE => String::from("system"),
            auth::P_NODE => String::from("node"),
            id => self.people.iter().find(|p| p.id == id).map(|p| p.name.clone()).unwrap_or_else(|| alloc::format!("#{id}")),
        }
    }

    /// A person's home folder, or a service's own (`/var/<name>`).
    pub fn home(&self, c: Caller) -> Option<String> {
        self.person(c).map(|p| if p.service { alloc::format!("/var/{}", p.name) } else { alloc::format!("/home/{}", p.name) })
    }

    /// Whether the caller is a service.
    pub fn is_service(&self, c: Caller) -> bool {
        self.person(c).is_some_and(|p| p.service)
    }

    /// `~` at the start of a path is the caller's home (the root for the machine and guests).
    pub fn expand(&self, c: Caller, path: &str) -> String {
        let t = path.trim();
        let Some(rest) = t.strip_prefix('~') else { return String::from(t) };
        if !(rest.is_empty() || rest.starts_with('/')) {
            return String::from(t);
        }
        match self.home(c) {
            Some(h) => alloc::format!("{h}{rest}"),
            None if rest.is_empty() => String::from("/"),
            None => String::from(rest),
        }
    }

    /// Whether the caller may make, move or remove aliases and folders at `path` (normalised).
    pub fn in_area(&self, c: Caller, path: &str) -> bool {
        if c.full() {
            return true;
        }
        match self.home(c) {
            Some(h) => path == h || path.strip_prefix(h.as_str()).is_some_and(|r| r.starts_with('/')),
            None => false,
        }
    }

    /// Whether a folder lies on the way to the caller's home or inside it, or (a service) is
    /// one of the folders it maps or on the way to one (always shown; what they hold is
    /// shown only as far as the caller may read it).
    pub fn toward_home(&self, c: Caller, path: &str) -> bool {
        let Some(h) = self.home(c) else { return false };
        let toward = |f: &str| path == "/" || path == f || f.strip_prefix(path).is_some_and(|r| r.starts_with('/'));
        toward(&h) || self.in_area(c, path) || self.person(c).is_some_and(|p| p.folders.iter().any(|f| toward(f)))
    }

    fn shared_with(p: &Person, t: &str) -> bool {
        (t == s::SHARED && !p.service) || t.strip_prefix(s::SHARE_PREFIX).is_some_and(|n| p.names.iter().any(|x| x == n))
    }

    pub fn can_read(&self, c: Caller, owner: u32, tags: &[String]) -> bool {
        match c.class {
            Class::Machine | Class::Admin => true,
            Class::Guest => tags.iter().any(|t| t == s::PUBLIC) || s::system_file(tags),
            Class::Person => {
                if owner == c.principal {
                    return true;
                }
                let p = &self.people[c.idx];
                if p.read_deny.iter().any(|x| x == "*") || tags.iter().any(|t| has(&p.read_deny, t)) {
                    return false;
                }
                s::system_file(tags)
                    || p.read.iter().any(|x| x == "*")
                    || p.write.iter().any(|x| x == "*")
                    || tags.iter().any(|t| t == s::PUBLIC || Self::shared_with(p, t) || has(&p.read, t) || has(&p.write, t))
            }
        }
    }

    pub fn can_write(&self, c: Caller, owner: u32, tags: &[String]) -> bool {
        match c.class {
            Class::Machine => true,
            // Everything but the system's configuration (system files, machine tags).
            Class::Admin => !s::system_file(tags) && !tags.iter().any(|t| s::machine_tag(t)),
            Class::Guest => false,
            Class::Person => {
                if self.people[c.idx].read_only {
                    return false;
                }
                if owner == c.principal {
                    return true;
                }
                // The machine's files change only by installing packages.
                if s::system_file(tags) {
                    return false;
                }
                let p = &self.people[c.idx];
                if p.write_deny.iter().any(|x| x == "*") || tags.iter().any(|t| has(&p.write_deny, t)) {
                    return false;
                }
                p.write.iter().any(|x| x == "*") || tags.iter().any(|t| Self::shared_with(p, t) || has(&p.write, t))
            }
        }
    }

    /// Tags, aliases elsewhere and deletion: the owner's (and admins').
    pub fn can_share(&self, c: Caller, owner: u32) -> bool {
        c.full() || (c.class == Class::Person && owner == c.principal)
    }

    /// May the caller add or remove this tag (on a node it may share)?
    pub fn may_tag(&self, c: Caller, tag: &str) -> bool {
        if c.class == Class::Machine { return true; }
        // Machine tags mark the system's configuration: the console's, not an admin's.
        if c.class == Class::Admin { return !s::machine_tag(tag); }
        if c.class != Class::Person || self.people[c.idx].read_only { return false; }
        if !s::machine_tag(tag) { return true; }
        self.people.iter().any(|p| {
            p.id == c.principal && p.service && (tag == "backup"
                || (p.name == "gate" && ["web-cert", "web-key", "acme-config"].contains(&tag) && has(&p.write, tag)))
        })
    }

    /// The owner recorded for a node this caller creates.
    pub fn owner_for(&self, c: Caller, machine: u32) -> Option<u32> {
        match c.class {
            Class::Machine => Some(machine),
            Class::Person if self.people[c.idx].read_only => None,
            Class::Admin | Class::Person => Some(c.principal),
            Class::Guest => None,
        }
    }

    /// Is `pid` a process procd named (`store::HOLDER`) for the caller's principal? What
    /// a program says about who holds a handle is taken only then: a handle held by 0 or
    /// by a process that is nobody's is counted in no workload and released by no
    /// process's end (review 4, M3). The machine's own services are not named.
    pub fn is_process_of(&self, pid: u64, c: Caller) -> bool {
        c.class == Class::Machine || self.procs.get(&pid).is_some_and(|&(_, owner)| owner == c.principal) || self.agents.contains(&(pid, c.principal))
    }

    /// Whose the process is that a request names as a holder.
    pub fn holder_kind(&self, pid: u64, c: Caller) -> Holder {
        if self.is_process_of(pid, c) {
            return Holder::Own;
        }
        // One procd named, for another principal (or the node-wide linuxd, for others).
        if self.procs.contains_key(&pid) || self.agents.iter().any(|&(p, _)| p == pid) { Holder::Other } else { Holder::Unknown }
    }

    /// A handle taken with a holder this store does not know (`Holder::Unknown`): held by
    /// nobody. Returns (the principal's such handles now, how many times one was taken
    /// since the start, whether the count has just come near the limit).
    pub fn loose(&mut self, handle: u64, principal: u32) -> (usize, u64, bool) {
        self.loose.insert(handle, principal);
        self.loose_taken += 1;
        let n = self.loose.values().filter(|p| **p == principal).count();
        // Said when the count reaches three quarters of the limit, and again only after
        // it has been below half: a program opening and closing at the mark says it once.
        let near = n == HANDLES_PER_PERSON * 3 / 4 && !self.loose_said.contains(&principal);
        if near {
            self.loose_said.insert(principal);
        }
        (n, self.loose_taken, near)
    }

    pub fn is_loose(&self, handle: u64) -> bool {
        self.loose.contains_key(&handle)
    }

    /// procd's word (`store::AGENT`): the node-wide linuxd, process `pid`, opens files
    /// for `principal`'s Linux programs.
    pub fn agent(&mut self, pid: u64, principal: u32) {
        if pid != 0 && self.agents.len() < 4096 {
            self.agents.insert((pid, principal));
        }
    }

    /// `holder`: the process that opened it, if it said (`store::OPEN`).
    pub fn opened(&mut self, handle: u64, c: Caller, holder: u64) {
        self.handles.insert(handle, c.principal);
        *self.open.entry(c.principal).or_insert(0) += 1;
        if holder != 0 {
            let workload = match self.procs.get(&holder) {
                Some(&(id, owner)) if owner == c.principal => Some(id),
                _ => None,
            };
            if let Some(w) = workload.and_then(|id| self.workloads.get_mut(&id)) {
                w.open += 1;
            }
            self.holders.insert(handle, Held { pids: alloc::vec![holder], workload });
        }
    }

    /// Process `pid` closes `handle` (`store::CLOSE`). True: it was the last to hold it,
    /// and the handle is to be closed. A process that is not among the holders closes
    /// nothing; if procd's word that it holds the handle is still on its way, that word
    /// will not be taken.
    pub fn leave(&mut self, handle: u64, pid: u64) -> bool {
        let Some(h) = self.holders.get_mut(&handle) else { return true };
        match h.pids.iter().position(|&p| p == pid) {
            Some(at) => {
                h.pids.swap_remove(at);
            }
            // (A caller that could not say who it is closes what one process holds.)
            None if pid == 0 && h.pids.len() == 1 => h.pids.clear(),
            None => {
                if pid != 0 && self.early.len() < 4096 {
                    self.early.push((handle, pid));
                }
                return false;
            }
        }
        h.pids.is_empty()
    }

    pub fn holds(&self, handle: u64, pid: u64) -> bool {
        self.holders.get(&handle).is_some_and(|h| h.pids.contains(&pid))
    }

    /// Does more than one process hold `handle` (or has one been told so)?
    pub fn shared(&self, handle: u64) -> bool {
        self.holders.get(&handle).is_some_and(|h| h.pids.len() > 1)
    }

    /// Process `pid` has ended: it holds `handle` no more, nor does anything it had sent
    /// on its way. True: nobody holds the handle now.
    pub fn drop_holder(&mut self, handle: u64, pid: u64) -> bool {
        let Some(h) = self.holders.get_mut(&handle) else { return false };
        h.pids.retain(|&p| p != pid && p != pid | FLIGHT);
        h.pids.is_empty()
    }

    /// procd's word (`store::SHARE`): `child`, started by `parent`, holds `handle` with it.
    pub fn share(&mut self, handle: u64, parent: u64, child: u64) -> bool {
        let Some(h) = self.holders.get_mut(&handle) else { return false };
        if child == 0 || !h.pids.contains(&parent) {
            return false;
        }
        if let Some(at) = self.early.iter().position(|&e| e == (handle, child)) {
            // The child has closed it already.
            self.early.swap_remove(at);
        } else {
            h.pids.push(child);
        }
        true
    }

    /// `store::LEND`: `pid`, a holder, sends the handle over a socket.
    pub fn lend(&mut self, handle: u64, pid: u64) -> bool {
        match self.holders.get_mut(&handle) {
            Some(h) if h.pids.contains(&pid) && h.pids.len() < 4096 => {
                h.pids.push(pid | FLIGHT);
                true
            }
            _ => false,
        }
    }

    /// `store::JOIN`: `pid` received the handle; one that is on its way becomes its own.
    pub fn join(&mut self, handle: u64, pid: u64) -> bool {
        let Some(h) = self.holders.get_mut(&handle) else { return false };
        match h.pids.iter().position(|&p| p & FLIGHT != 0) {
            Some(at) if pid != 0 => {
                h.pids[at] = pid;
                true
            }
            _ => false,
        }
    }

    /// `store::POS`: the position the descriptors of a shared handle have in common.
    /// 0: read it; 1: set it; 2: add to it, and say what it was (a write or a read takes
    /// its range in one step, so two processes never take the same one).
    pub fn pos(&mut self, handle: u64, op: u64, value: u64) -> Option<u64> {
        let at = self.positions.entry(handle).or_insert(0);
        match op {
            0 => Some(*at),
            1 => {
                *at = value;
                Some(value)
            }
            2 => {
                let was = *at;
                *at = was.wrapping_add(value);
                Some(was)
            }
            _ => None,
        }
    }

    pub fn closed(&mut self, handle: u64) {
        if let Some(p) = self.loose.remove(&handle)
            && self.loose.values().filter(|x| **x == p).count() < HANDLES_PER_PERSON / 2
        {
            self.loose_said.remove(&p);
        }
        let Some(principal) = self.handles.remove(&handle) else { return };
        if let Some(n) = self.open.get_mut(&principal) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.open.remove(&principal);
            }
        }
        if let Some(held) = self.holders.remove(&handle)
            && let Some(w) = held.workload.and_then(|id| self.workloads.get_mut(&id))
        {
            w.open = w.open.saturating_sub(1);
        }
        self.positions.remove(&handle);
        self.early.retain(|e| e.0 != handle);
    }

    /// The workload a handle of `principal` opened by process `holder` counts in: the one
    /// procd named for that process, if the process is that principal's (a program that
    /// names a process of somebody else's is counted for its person alone).
    fn workload_of(&mut self, holder: u64, principal: u32) -> Option<&mut Workload> {
        match self.procs.get(&holder) {
            Some(&(id, owner)) if owner == principal => self.workloads.get_mut(&id),
            _ => None,
        }
    }

    /// May the caller open one more file? `EMFILE`: its workload has its limit open;
    /// `ENFILE`: its person has, over every workload. The machine and admins have none,
    /// but for the commands of a console session (a workload procd names by the session,
    /// bit 63 set): the serial console and an admin's web terminal are the only consoles
    /// there are, and what is typed there counts together like any other workload.
    pub fn may_open(&mut self, c: Caller, holder: u64) -> Result<(), u64> {
        if c.full() {
            return match self.procs.get(&holder) {
                Some(&(id, owner)) if id >> 63 == 1 && owner == c.principal => match self.workloads.get(&id) {
                    Some(w) if w.open >= w.limit => Err(s::EMFILE),
                    _ => Ok(()),
                },
                _ => Ok(()),
            };
        }
        if self.handles_of(c.principal) >= HANDLES_PER_PERSON {
            return Err(s::ENFILE);
        }
        match self.workload_of(holder, c.principal) {
            Some(w) if w.open >= w.limit => Err(s::EMFILE),
            _ => Ok(()),
        }
    }

    /// procd's word (`store::HOLDER`): process `holder` of `principal` is of workload `id`.
    /// What it opened before the word came counts from now on.
    pub fn named(&mut self, holder: u64, id: u64, limit: u64, principal: u32) {
        if holder == 0 || self.procs.contains_key(&holder) {
            return;
        }
        let mut held = 0;
        for (h, e) in self.holders.iter_mut() {
            if e.workload.is_none() && e.pids.first() == Some(&holder) && self.handles.get(h) == Some(&principal) {
                e.workload = Some(id);
                held += 1;
            }
        }
        self.procs.insert(holder, (id, principal));
        let w = self.workloads.entry(id).or_default();
        w.limit = (limit.clamp(1, s::OPEN_FILES_MAX)) as usize;
        w.procs += 1;
        w.open += held;
    }

    /// The process is gone (its handles are closed already): its workload goes with its
    /// last process.
    pub fn gone(&mut self, holder: u64) {
        self.early.retain(|e| e.1 != holder);
        if let Some((id, _)) = self.procs.remove(&holder)
            && let Some(w) = self.workloads.get_mut(&id)
        {
            w.procs = w.procs.saturating_sub(1);
            if w.procs == 0 {
                self.workloads.remove(&id);
            }
        }
    }

    /// A process's workload as counted: (open, limit, its processes, handles this process
    /// holds), for the line said at a limit.
    pub fn workload(&self, holder: u64) -> (usize, usize, usize, usize) {
        let own = self.holders.values().filter(|h| h.pids.contains(&holder)).count();
        match self.procs.get(&holder).and_then(|(id, _)| self.workloads.get(id)) {
            Some(w) => (w.open, w.limit, w.procs, own),
            None => (0, 0, 0, own),
        }
    }

    /// (processes named, workloads, handles open): for the periodic line.
    pub fn held(&self) -> (usize, usize, usize) {
        (self.procs.len(), self.workloads.len(), self.handles.len())
    }

    /// The handles a process opened and has not closed.
    pub fn held_by(&self, holder: u64) -> Vec<u64> {
        self.holders.iter().filter(|(_, e)| e.pids.iter().any(|&p| p == holder || p == holder | FLIGHT)).map(|(&h, _)| h).collect()
    }

    /// A handle is used by whoever opened it (and by the machine).
    pub fn may_use(&self, handle: u64, c: Caller) -> bool {
        c.class == Class::Machine || self.handles.get(&handle) == Some(&c.principal)
    }

    /// A piece of the access table; true when the table was complete and replaced.
    pub fn load(&mut self, off: usize, total: usize, piece: &[u8]) -> bool {
        if off == 0 {
            self.staging.clear();
        }
        if self.staging.len() != off {
            // A piece went missing: wait for the next table.
            self.staging.clear();
            return false;
        }
        self.staging.extend_from_slice(piece);
        if self.staging.len() < total {
            return false;
        }
        let text = String::from_utf8_lossy(&self.staging).into_owned();
        self.staging.clear();
        let mut people = Vec::new();
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 8 {
                continue;
            }
            let Ok(id) = f[0].parse::<u32>() else { continue };
            if id < auth::P_FIRST || f[1].is_empty() || f[1].contains('/') {
                continue;
            }
            people.push(Person {
                id,
                name: String::from(f[1]),
                admin: f[2] == "1",
                names: list(f[3]),
                read: list(f[4]),
                read_deny: list(f[5]),
                write: list(f[6]),
                write_deny: list(f[7]),
                store_quota: limit(f.get(8).copied(), 1 << 20),
                nodes_quota: limit(f.get(9).copied(), 1),
                service: f.get(10).is_some_and(|k| matches!(k.trim(), "s" | "r")),
                read_only: f.get(10).is_some_and(|k| k.trim() == "r"),
                folders: f.get(11).map(|v| list(v)).unwrap_or_default(),
            });
        }
        self.people = people;
        true
    }

    pub fn people(&self) -> usize {
        self.people.len()
    }

    // --- limits (U3) -----------------------------------------------------------------------

    pub fn set_usage(&mut self, all: Vec<(u32, u64, u64)>) {
        self.usage = all.into_iter().map(|(o, b, n)| (o, (b, n))).collect();
    }

    /// (bytes, nodes) an owner keeps here.
    pub fn usage(&self, owner: u32) -> (u64, u64) {
        self.usage.get(&owner).copied().unwrap_or((0, 0))
    }

    pub fn total_nodes(&self) -> u64 {
        self.usage.values().map(|u| u.1).sum()
    }

    /// (byte quota, node quota) of an owner: people's; the machine, admins and principals
    /// the table does not name (they cannot write) have none.
    pub fn quota(&self, owner: u32) -> (u64, u64) {
        let Some(p) = self.people.iter().find(|p| p.id == owner) else { return (u64::MAX, u64::MAX) };
        if p.admin {
            return (u64::MAX, u64::MAX);
        }
        let bytes = match p.store_quota {
            Limit::Default => self.default_bytes,
            Limit::Max(n) => n,
            Limit::Unlimited => u64::MAX,
        };
        let nodes = match p.nodes_quota {
            Limit::Default => DEFAULT_NODES,
            Limit::Max(n) => n,
            Limit::Unlimited => u64::MAX,
        };
        (bytes, nodes)
    }

    /// Whether an owner may keep `bytes` and `nodes` more.
    pub fn fits(&self, owner: u32, bytes: u64, nodes: u64) -> Result<(), String> {
        let (qb, qn) = self.quota(owner);
        let (ub, un) = self.usage(owner);
        if bytes > 0 && ub.saturating_add(bytes) > qb {
            return Err(alloc::format!("over {}'s storage quota ({} of {} MiB used here)", self.name_of(owner), ub >> 20, qb >> 20));
        }
        if nodes > 0 && un.saturating_add(nodes) > qn {
            return Err(alloc::format!("over {}'s node quota ({un} of {qn} nodes here)", self.name_of(owner)));
        }
        Ok(())
    }

    pub fn charge(&mut self, owner: u32, bytes: i64, nodes: i64) {
        let e = self.usage.entry(owner).or_default();
        e.0 = (e.0 as i64).saturating_add(bytes).max(0) as u64;
        e.1 = (e.1 as i64).saturating_add(nodes).max(0) as u64;
    }

    /// Every owner's usage and quota, as USAGE's text.
    pub fn usage_text(&self) -> String {
        let mut out = String::new();
        for (&owner, &(b, n)) in &self.usage {
            let (qb, qn) = self.quota(owner);
            out.push_str(&alloc::format!("{}\t{b}\t{n}\t{qb}\t{qn}\n", self.name_of(owner)));
        }
        out
    }

    pub fn handles_of(&self, principal: u32) -> usize {
        self.open.get(&principal).copied().unwrap_or(0)
    }

    /// Whether the caller may start a lookup that walks entries now (its budget refills
    /// with time).
    pub fn scan_ok(&mut self, c: Caller, now_ms: u64) -> bool {
        if c.full() {
            return true;
        }
        let e = self.scans.entry(c.principal).or_insert((SCAN_BURST, now_ms));
        let refill = (now_ms.saturating_sub(e.1) as i64).saturating_mul(SCAN_RATE) / 1000;
        e.0 = e.0.saturating_add(refill).min(SCAN_BURST);
        e.1 = now_ms;
        e.0 > 0
    }

    /// Entries a lookup walked.
    pub fn scan_spend(&mut self, c: Caller, entries: u64) {
        if !c.full()
            && let Some(e) = self.scans.get_mut(&c.principal)
        {
            e.0 = e.0.saturating_sub(entries as i64);
        }
    }
}
