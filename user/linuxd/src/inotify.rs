//! inotify(7), for the programs of one workload.
//!
//! An instance (what `inotify_init1` makes) is an object of its own: its watches and the
//! events not yet read, shared by the descriptors dup and fork make of it. The instances
//! of a program are known to that program alone (`Registry`, which its processes share as
//! they share their networks: fork inherits it); there is no table of them in linuxd, so
//! one program's file changes are never looked up against another's watches, under the
//! node-wide linuxd too.
//!
//! What is seen: the changes the program's own processes make through file calls.
//!   * In a process's private file tree (everything outside its mounts, /tmp included) only
//!     the process that set the watch sees changes, and only its own: that tree is not
//!     shared with its children, so a child's change is not a change of the watched tree.
//!   * Under a mount (the store, a share, a memory mount such as a manifest's /tmp), every
//!     process of the program sees the changes any of them makes.
//! What is not seen: changes made by another program, another node or a person to a
//! mounted folder (the store has no change notices to subscribe to yet); writes through a
//! shared mapping; a share's files written through descriptors (their creation, removal
//! and renaming are seen); /dev/shm (a watch there is refused, EOPNOTSUPP). Events produced: IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_MODIFY,
//! IN_ATTRIB, IN_CLOSE_WRITE, IN_MOVED_FROM, IN_MOVED_TO, IN_MOVE_SELF, with IN_ISDIR,
//! IN_IGNORED and IN_Q_OVERFLOW. The reading events (IN_ACCESS, IN_OPEN,
//! IN_CLOSE_NOWRITE) are not: a watch that asks for nothing else is refused (EINVAL).
//!
//! A file call is looked at before it runs (`before`: what it names, and whether that
//! exists) and its events are queued when it has succeeded (`after`), also when a store
//! worker completes it later. With no instance in the program, `before` is one load.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use spin::Mutex;

use crate::linux::*;
use crate::task::{Action, FdKind, Task, Wait};

const EPOLLIN: u32 = 0x001;

const IN_MODIFY: u32 = 0x2;
const IN_ATTRIB: u32 = 0x4;
const IN_CLOSE_WRITE: u32 = 0x8;
const IN_MOVED_FROM: u32 = 0x40;
const IN_MOVED_TO: u32 = 0x80;
const IN_CREATE: u32 = 0x100;
const IN_DELETE: u32 = 0x200;
const IN_DELETE_SELF: u32 = 0x400;
const IN_MOVE_SELF: u32 = 0x800;
const IN_Q_OVERFLOW: u32 = 0x4000;
const IN_IGNORED: u32 = 0x8000;
const IN_ONLYDIR: u32 = 0x0100_0000;
const IN_DONT_FOLLOW: u32 = 0x0200_0000;
const IN_EXCL_UNLINK: u32 = 0x0400_0000;
const IN_MASK_CREATE: u32 = 0x1000_0000;
const IN_MASK_ADD: u32 = 0x2000_0000;
const IN_ISDIR: u32 = 0x4000_0000;
const IN_ONESHOT: u32 = 0x8000_0000;
/// The events produced here.
const PRODUCED: u32 = IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF;
/// Every bit inotify_add_watch takes (the reading events 0x1, 0x10, 0x20 among them).
const KNOWN: u32 = 0xFFF | IN_ONLYDIR | IN_DONT_FOLLOW | IN_EXCL_UNLINK | IN_MASK_CREATE | IN_MASK_ADD | IN_ONESHOT;

/// Events an instance keeps for a reader that does not read (Linux's default,
/// max_queued_events), and watches per instance.
const QUEUE_MAX: usize = 16384;
const WATCHES_MAX: usize = 8192;

/// A program's inotify instances, shared by its processes.
#[derive(Default)]
pub struct Registry {
    /// Instances alive (0: `before` has nothing to do).
    live: AtomicUsize,
    list: Mutex<Vec<Weak<Instance>>>,
    /// Watches on mounted (shared) paths, in all instances.
    shared: AtomicUsize,
    /// Store files written through descriptors: their names in the store, asked once
    /// (forgotten when the program renames, links or deletes anything there).
    names: Mutex<BTreeMap<u64, Vec<String>>>,
}

#[derive(Clone, PartialEq, Debug)]
enum Target {
    /// A node of process `pid`'s private tree.
    Private { pid: u32, node: usize },
    /// Something on a mount, by its name there (`shared_name`): a store or share path, or
    /// a memory mount's object.
    Shared(String),
}

struct Watch {
    wd: i32,
    mask: u32,
    target: Target,
}

#[derive(PartialEq)]
struct Event {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: String,
}

impl Event {
    /// Its size as read(2) gives it: the 16-byte header, then the name with at least one
    /// NUL, padded to 16 bytes.
    fn size(&self) -> usize {
        16 + if self.name.is_empty() { 0 } else { (self.name.len() + 1).next_multiple_of(16) }
    }
}

struct Inner {
    watches: Vec<Watch>,
    next_wd: i32,
    queue: VecDeque<Event>,
    waiters: crate::wake::Waiters,
}

pub struct Instance {
    registry: Arc<Registry>,
    inner: Mutex<Inner>,
}

impl core::fmt::Debug for Instance {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "inotify")
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        let shared = self.inner.lock().watches.iter().filter(|w| matches!(w.target, Target::Shared(_))).count();
        self.registry.shared.fetch_sub(shared, Ordering::AcqRel);
        self.registry.live.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Inner {
    fn push(&mut self, e: Event) {
        // An event equal to the newest one waiting is not queued again (as on Linux).
        if self.queue.back() == Some(&e) {
            return;
        }
        if self.queue.len() >= QUEUE_MAX {
            let overflow = Event { wd: -1, mask: IN_Q_OVERFLOW, cookie: 0, name: String::new() };
            if self.queue.back() != Some(&overflow) {
                self.queue.push_back(overflow);
            }
            return;
        }
        self.queue.push_back(e);
    }
}

/// inotify_init1(flags).
pub fn init(t: &mut Task, flags: u64) -> Result<i64, i64> {
    if flags & !(0x800 | 0x8_0000) != 0 {
        return Err(EINVAL);
    }
    let registry = t.watching.clone();
    let instance = Arc::new(Instance { registry: registry.clone(), inner: Mutex::new(Inner { watches: Vec::new(), next_wd: 1, queue: VecDeque::new(), waiters: crate::wake::Waiters::new() }) });
    {
        let mut list = registry.list.lock();
        list.retain(|w| w.strong_count() > 0);
        list.push(Arc::downgrade(&instance));
    }
    registry.live.fetch_add(1, Ordering::AcqRel);
    Ok(t.alloc_fd(FdKind::Inotify(instance), flags as u32 & (O_NONBLOCK | O_CLOEXEC))? as i64)
}

fn instance_of(t: &Task, fd: u64) -> Result<Arc<Instance>, i64> {
    match &t.fd(fd)?.kind {
        FdKind::Inotify(i) => Ok(i.clone()),
        _ => Err(EINVAL),
    }
}

/// inotify_add_watch(fd, path, mask).
pub fn add_watch(t: &mut Task, fd: u64, path: u64, mask: u32) -> Result<i64, i64> {
    let instance = instance_of(t, fd)?;
    if mask & !KNOWN != 0 || mask & PRODUCED == 0 || mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0 {
        return Err(EINVAL);
    }
    let path = t.mm.cstr(path)?;
    if path.is_empty() {
        return Err(ENOENT);
    }
    let target = if let Some(name) = shared_name(t, AT_FDCWD as u64, &path)? {
        let dir = shared_kind(t, &name).ok_or(ENOENT)?;
        if mask & IN_ONLYDIR != 0 && !dir {
            return Err(ENOTDIR);
        }
        Target::Shared(name)
    } else {
        let node = t.vfs.resolve(t.cwd, &path, mask & IN_DONT_FOLLOW == 0)?.2.ok_or(ENOENT)?;
        if mask & IN_ONLYDIR != 0 && !t.vfs.nodes[node].is_dir() {
            return Err(ENOTDIR);
        }
        Target::Private { pid: t.pid, node }
    };
    let mut inner = instance.inner.lock();
    if let Some(w) = inner.watches.iter_mut().find(|w| w.target == target) {
        if mask & IN_MASK_CREATE != 0 {
            return Err(EEXIST);
        }
        w.mask = if mask & IN_MASK_ADD != 0 { w.mask | mask } else { mask };
        return Ok(w.wd as i64);
    }
    if inner.watches.len() >= WATCHES_MAX {
        return Err(ENOSPC);
    }
    let wd = inner.next_wd;
    inner.next_wd += 1;
    if matches!(target, Target::Shared(_)) {
        instance.registry.shared.fetch_add(1, Ordering::AcqRel);
    }
    inner.watches.push(Watch { wd, mask, target });
    Ok(wd as i64)
}

/// inotify_rm_watch(fd, wd).
pub fn rm_watch(t: &mut Task, fd: u64, wd: i32) -> Result<i64, i64> {
    let instance = instance_of(t, fd)?;
    let woken = {
        let mut inner = instance.inner.lock();
        let i = inner.watches.iter().position(|w| w.wd == wd).ok_or(EINVAL)?;
        let w = inner.watches.remove(i);
        if matches!(w.target, Target::Shared(_)) {
            instance.registry.shared.fetch_sub(1, Ordering::AcqRel);
        }
        inner.push(Event { wd, mask: IN_IGNORED, cookie: 0, name: String::new() });
        inner.waiters.wake()
    };
    crate::wake::kick_tasks_key(woken, crate::wake::KEY_ANY);
    Ok(0)
}

/// poll(2) readiness (the caller is registered for the next event).
pub fn ready(i: &Instance) -> u32 {
    let mut inner = i.inner.lock();
    inner.waiters.register();
    if inner.queue.is_empty() { 0 } else { EPOLLIN }
}

/// Bytes waiting to be read (FIONREAD).
pub fn readable(i: &Instance) -> usize {
    i.inner.lock().queue.iter().map(Event::size).sum()
}

/// read(2): as many whole events as fit; EINVAL when the first does not.
pub fn read(t: &mut Task, i: &Instance, fd: u64, buf: u64, len: u64) -> Action {
    let out = match t.mm.output_slice(buf, len) {
        Ok(s) => s,
        Err(e) => return Action::Ret(-e),
    };
    let mut inner = i.inner.lock();
    let Some(first) = inner.queue.front() else {
        inner.waiters.register();
        drop(inner);
        return if t.fd(fd).map(|f| f.flags() & O_NONBLOCK != 0).unwrap_or(true) { Action::Ret(-EAGAIN) } else { Action::Park(Wait::Socket { deadline: None }) };
    };
    if first.size() > out.len() {
        return Action::Ret(-EINVAL);
    }
    let mut at = 0;
    while let Some(e) = inner.queue.front() {
        let size = e.size();
        if at + size > out.len() {
            break;
        }
        let e = inner.queue.pop_front().unwrap();
        out[at..at + size].fill(0);
        out[at..at + 4].copy_from_slice(&e.wd.to_le_bytes());
        out[at + 4..at + 8].copy_from_slice(&e.mask.to_le_bytes());
        out[at + 8..at + 12].copy_from_slice(&e.cookie.to_le_bytes());
        out[at + 12..at + 16].copy_from_slice(&((size - 16) as u32).to_le_bytes());
        out[at + 16..at + 16 + e.name.len()].copy_from_slice(e.name.as_bytes());
        at += size;
    }
    Action::Ret(at as i64)
}

// --- what a file call changes ---------------------------------------------------------------

enum Subject {
    /// In the caller's private tree: the directory and name a path call resolved to (None
    /// for a descriptor call), and the node when it exists.
    Private { parent: Option<usize>, name: String, node: Option<usize> },
    /// On a mount: the names the file has there (one for a path call).
    Shared(Vec<String>),
}

struct Change {
    subject: Subject,
    /// The event for a watch on the directory holding it, and for a watch on itself.
    named: u32,
    own: u32,
    cookie: u32,
    dir: bool,
    /// Rename: where a mounted path went (a watch on it follows).
    moved_to: Option<String>,
}

/// What a call will have changed if it succeeds.
pub struct Note {
    changes: Vec<Change>,
    /// A write: no event for 0 bytes.
    positive: bool,
    /// Names in the store changed: the descriptor names kept are stale.
    forget: bool,
}

static COOKIE: AtomicU32 = AtomicU32::new(1);

/// The name of `path` (relative to `dirfd`) on a mount: a store or share path as the mount
/// names it there, or a memory mount's object name (`\u{1}<namespace>:<path below the
/// mount>`; the mount's own directory has nothing after the colon). None: in the private
/// tree.
fn shared_name(t: &Task, dirfd: u64, path: &str) -> Result<Option<String>, i64> {
    if let Some(abs) = crate::sys::local_path(t, dirfd, path)?
        && let Some(ns) = t.vfs.memory_mount_at(&abs)
    {
        return Ok(Some(alloc::format!("\u{1}{ns}:")));
    }
    if let Some(name) = crate::sys::shm_name(t, dirfd, path)? {
        // (/dev/shm's names are not watched.)
        return if name.starts_with('\u{1}') { Ok(Some(name)) } else { Err(EOPNOTSUPP) };
    }
    crate::sys::remote_path(t, dirfd, path)
}

/// Does the mounted thing `name` exist, and is it a directory?
fn shared_kind(t: &Task, name: &str) -> Option<bool> {
    if name.starts_with('\u{1}') {
        if name.ends_with(':') {
            return Some(true);
        }
        return crate::shm::open(prism_abi::auth::principal_of(t.owner), name, 0, 0).ok().map(|o| o.dir);
    }
    crate::remote::stat(name).ok().map(|s| s.is_dir)
}

fn path_subject(t: &mut Task, dirfd: u64, pointer: u64, follow: bool) -> Option<(Subject, bool, bool)> {
    let path = t.mm.cstr(pointer).ok()?;
    if let Some(name) = shared_name(t, dirfd, &path).ok()? {
        // Looked up only when some watch could see it.
        let registry = t.watching.clone();
        if registry.shared.load(Ordering::Acquire) == 0 || !watched(&registry, &name) {
            return None;
        }
        let kind = shared_kind(t, &name);
        return Some((Subject::Shared(alloc::vec![name]), kind.is_some(), kind == Some(true)));
    }
    let base = crate::sys::dir_of(t, dirfd, &path).ok()?;
    let (parent, name, node) = t.vfs.resolve(base, &path, follow).ok()?;
    let dir = node.is_some_and(|n| t.vfs.nodes[n].is_dir());
    Some((Subject::Private { parent: Some(parent), name, node }, node.is_some(), dir))
}

/// Does any watch of the program name the mounted path `rel` or the folder holding it?
fn watched(registry: &Registry, rel: &str) -> bool {
    let parent = parent_of(rel);
    let instances: Vec<Arc<Instance>> = registry.list.lock().iter().filter_map(Weak::upgrade).collect();
    instances.iter().any(|i| i.inner.lock().watches.iter().any(|w| matches!(&w.target, Target::Shared(p) if p == rel || p == parent)))
}

/// The name of the folder holding the mounted thing `name`.
fn parent_of(name: &str) -> &str {
    match name.rsplit_once('/') {
        Some(("", _)) => "/",
        Some((dir, _)) => dir,
        // A memory mount's top level: the mount's own directory.
        None => name.find(':').map_or("/", |i| &name[..i + 1]),
    }
}

/// The last component of the mounted thing `name`.
fn last_of(name: &str) -> &str {
    name.rsplit(['/', ':']).next().unwrap_or(name)
}

fn fd_subject(t: &Task, fd: u64) -> Option<(Subject, u32)> {
    let f = t.fd(fd).ok()?;
    let subject = match &f.kind {
        FdKind::Node(n) => Subject::Private { parent: None, name: String::new(), node: Some(*n) },
        FdKind::Remote(ino, _) => {
            let registry = &t.watching;
            if registry.shared.load(Ordering::Acquire) == 0 {
                return None;
            }
            let mut names = registry.names.lock();
            if names.len() > 4096 {
                names.clear();
            }
            Subject::Shared(names.entry(*ino).or_insert_with(|| crate::remote::aliases(*ino)).clone())
        }
        FdKind::Shm(object) => {
            if t.watching.shared.load(Ordering::Acquire) == 0 {
                return None;
            }
            Subject::Shared(crate::shm::name_of(prism_abi::auth::principal_of(t.owner), object).into_iter().collect())
        }
        _ => return None,
    };
    Some((subject, f.flags()))
}

/// Before a file call runs: what it will have changed. None for every other call, and at
/// once when the program has no inotify instance.
pub fn before(t: &mut Task, nr: u64, a: [u64; 6]) -> Option<Note> {
    if t.watching.live.load(Ordering::Acquire) == 0 {
        return None;
    }
    let at = AT_FDCWD as u64;
    let one = |subject, named, own, dir| Change { subject, named, own, cookie: 0, dir, moved_to: None };
    let mut note = Note { changes: Vec::new(), positive: false, forget: false };
    match nr {
        SYS_OPEN | SYS_OPENAT | SYS_CREAT => {
            let (dirfd, pointer, flags) = match nr {
                SYS_OPEN => (at, a[0], a[1] as u32),
                SYS_CREAT => (at, a[0], O_CREAT | O_TRUNC),
                _ => (a[0], a[1], a[2] as u32),
            };
            if flags & (O_CREAT | O_TRUNC) == 0 {
                return None;
            }
            let (subject, exists, dir) = path_subject(t, dirfd, pointer, true)?;
            if !exists && flags & O_CREAT != 0 {
                note.changes.push(one(subject, IN_CREATE, 0, false));
            } else if exists && !dir && flags & O_TRUNC != 0 && flags & O_ACCMODE != 0 {
                note.changes.push(one(subject, IN_MODIFY, IN_MODIFY, false));
            }
        }
        SYS_WRITE | SYS_PWRITE64 | SYS_WRITEV | SYS_PWRITEV | SYS_FTRUNCATE | SYS_FCHMOD => {
            let (subject, _) = fd_subject(t, a[0])?;
            let event = if nr == SYS_FCHMOD { IN_ATTRIB } else { IN_MODIFY };
            note.positive = !matches!(nr, SYS_FTRUNCATE | SYS_FCHMOD);
            note.changes.push(one(subject, event, event, false));
        }
        SYS_CLOSE => {
            let (subject, flags) = fd_subject(t, a[0])?;
            if flags & O_ACCMODE == 0 {
                return None;
            }
            note.changes.push(one(subject, IN_CLOSE_WRITE, IN_CLOSE_WRITE, false));
        }
        SYS_TRUNCATE | SYS_CHMOD => {
            let (subject, exists, dir) = path_subject(t, at, a[0], true)?;
            let event = if nr == SYS_CHMOD { IN_ATTRIB } else { IN_MODIFY };
            if exists {
                note.changes.push(one(subject, event, event, dir));
            }
        }
        // fchmodat(dirfd, path, mode); utimensat(dirfd, path or NULL, times, flags).
        268 | 280 => {
            let found = if nr == 280 && a[1] == 0 { fd_subject(t, a[0]).map(|(s, _)| (s, true, false)) } else { path_subject(t, a[0], a[1], true) };
            let (subject, exists, dir) = found?;
            if exists {
                note.changes.push(one(subject, IN_ATTRIB, IN_ATTRIB, dir));
            }
        }
        SYS_MKDIR | SYS_MKDIRAT => {
            let (dirfd, pointer) = if nr == SYS_MKDIR { (at, a[0]) } else { (a[0], a[1]) };
            let (subject, exists, _) = path_subject(t, dirfd, pointer, false)?;
            if !exists {
                note.changes.push(one(subject, IN_CREATE, 0, true));
            }
        }
        SYS_LINK | SYS_LINKAT | SYS_SYMLINK | SYS_SYMLINKAT => {
            let (dirfd, pointer) = match nr {
                SYS_LINK | SYS_SYMLINK => (at, a[1]),
                SYS_LINKAT => (a[2], a[3]),
                _ => (a[1], a[2]),
            };
            let (subject, exists, _) = path_subject(t, dirfd, pointer, false)?;
            if !exists {
                note.changes.push(one(subject, IN_CREATE, 0, false));
            }
            note.forget = true;
        }
        SYS_RMDIR | SYS_UNLINK | SYS_UNLINKAT => {
            let (dirfd, pointer) = if nr == SYS_UNLINKAT { (a[0], a[1]) } else { (at, a[0]) };
            let (subject, exists, dir) = path_subject(t, dirfd, pointer, false)?;
            if exists {
                note.changes.push(one(subject, IN_DELETE, IN_DELETE_SELF, dir));
            }
            note.forget = true;
        }
        SYS_RENAME | SYS_RENAMEAT | 316 => {
            let (fromfd, from, tofd, to) = if nr == SYS_RENAME { (at, a[0], at, a[1]) } else { (a[0], a[1], a[2], a[3]) };
            let cookie = COOKIE.fetch_add(1, Ordering::Relaxed);
            let source = path_subject(t, fromfd, from, false);
            let dest = path_subject(t, tofd, to, false);
            let dir = source.as_ref().is_some_and(|s| s.2);
            let moved_to = match &dest {
                Some((Subject::Shared(names), ..)) => names.first().cloned(),
                _ => None,
            };
            if let Some((subject, true, _)) = source {
                note.changes.push(Change { subject, named: IN_MOVED_FROM, own: IN_MOVE_SELF, cookie, dir, moved_to });
            }
            if let Some((subject, ..)) = dest {
                note.changes.push(Change { subject, named: IN_MOVED_TO, own: 0, cookie, dir, moved_to: None });
            }
            note.forget = true;
        }
        _ => return None,
    }
    (!note.changes.is_empty() || note.forget).then_some(note)
}

/// The call succeeded with `result`: queue its events and wake the readers.
pub fn after(t: &Task, note: Note, result: i64) {
    if result < 0 || note.positive && result == 0 {
        return;
    }
    let registry = &t.watching;
    if note.forget {
        registry.names.lock().clear();
    }
    let instances: Vec<Arc<Instance>> = registry.list.lock().iter().filter_map(Weak::upgrade).collect();
    for instance in instances {
        let mut inner = instance.inner.lock();
        let mut events: Vec<Event> = Vec::new();
        let mut gone: Vec<i32> = Vec::new();
        for change in &note.changes {
            let flag = if change.dir { IN_ISDIR } else { 0 };
            for w in inner.watches.iter_mut() {
                // (own: the watch is on the thing itself; named: on the folder holding it.)
                let (own, named): (bool, Option<String>) = match (&w.target, &change.subject) {
                    (Target::Private { pid, node }, Subject::Private { parent, name, node: subject }) if *pid == t.pid => (
                        *subject == Some(*node),
                        match (parent, subject) {
                            (Some(p), _) => (p == node).then(|| name.clone()),
                            (None, Some(s)) => t.vfs.nodes.get(*node).and_then(|n| n.children.iter().find(|(_, c)| c == s)).map(|(n, _)| n.clone()),
                            (None, None) => None,
                        },
                    ),
                    (Target::Shared(path), Subject::Shared(names)) => (
                        names.iter().any(|n| n == path),
                        names.iter().find(|n| parent_of(n) == path && n.as_str() != path).map(|n| String::from(last_of(n))),
                    ),
                    _ => (false, None),
                };
                let mut hit = false;
                if own && change.own & w.mask != 0 {
                    events.push(Event { wd: w.wd, mask: change.own | flag, cookie: 0, name: String::new() });
                    hit = true;
                }
                if let Some(name) = named
                    && change.named & w.mask != 0
                {
                    events.push(Event { wd: w.wd, mask: change.named | flag, cookie: change.cookie, name });
                    hit = true;
                }
                // The watch of something deleted ends (also when it did not ask for the
                // event); one moved goes on under its new name.
                if own && change.own == IN_DELETE_SELF || hit && w.mask & IN_ONESHOT != 0 {
                    gone.push(w.wd);
                } else if own && let Some(to) = &change.moved_to && let Target::Shared(path) = &mut w.target {
                    *path = to.clone();
                }
            }
        }
        for wd in gone {
            if let Some(i) = inner.watches.iter().position(|w| w.wd == wd) {
                let w = inner.watches.remove(i);
                if matches!(w.target, Target::Shared(_)) {
                    registry.shared.fetch_sub(1, Ordering::AcqRel);
                }
                events.push(Event { wd, mask: IN_IGNORED, cookie: 0, name: String::new() });
            }
        }
        if events.is_empty() {
            continue;
        }
        for e in events {
            inner.push(e);
        }
        let woken = inner.waiters.wake();
        drop(inner);
        crate::wake::kick_tasks_key(woken, crate::wake::KEY_ANY);
    }
}
