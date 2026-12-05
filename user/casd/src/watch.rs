//! Change notices: a client names a folder or a file it may see and hands over one of its
//! notifications; every change at that path or to an entry of that folder is queued for
//! it (what happened and the entry's name) and the notification is signalled when the
//! queue stops being empty. The client reads the queue with `WATCH_READ`.
//!
//! Who is told what is decided where the change is made (`Server::changed`): a watcher
//! learns of a change only when it made it itself (its principal), may read the node
//! changed, or may do everything. Nothing here looks at access.
//!
//! A client that ends without `UNWATCH` leaves its watches behind (casd is not told when
//! a process ends). They are bounded: a principal has at most [`PER_PRINCIPAL`]; one more
//! drops the one read longest ago (a watch left behind is never read again, so those go
//! before one a running program reads), whose holder, if it still runs, is signalled and
//! finds the watch gone at its next read (ENOENT).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use prism_abi::{CapSlot, auth};
use prism_rt::{cap, ipc};

/// Watches one principal may hold.
pub const PER_PRINCIPAL: usize = 2048;
/// Notices kept for a client that does not read; then they are dropped and it is told so.
const QUEUE_MAX: usize = 64;

struct Watch {
    id: u64,
    badge: u64,
    path: String,
    ntf: CapSlot,
    bits: u64,
    queue: VecDeque<(u64, String)>,
    lost: bool,
    /// When it was made or last read (TICK), for the eviction.
    read: u64,
}

static WATCHES: spin::Mutex<Vec<Watch>> = spin::Mutex::new(Vec::new());
static LIVE: AtomicUsize = AtomicUsize::new(0);
static NEXT: AtomicU64 = AtomicU64::new(1);
static TICK: AtomicU64 = AtomicU64::new(1);

/// No watch at all: a change has nobody to tell.
pub fn none() -> bool {
    LIVE.load(Ordering::Relaxed) == 0
}

fn same(a: u64, b: u64) -> bool {
    auth::principal_of(a) == auth::principal_of(b)
}

pub fn add(badge: u64, path: String, ntf: CapSlot, bits: u64) -> u64 {
    let mut all = WATCHES.lock();
    if all.iter().filter(|w| same(w.badge, badge)).count() >= PER_PRINCIPAL
        && let Some(at) = (0..all.len()).filter(|&i| same(all[i].badge, badge)).min_by_key(|&i| all[i].read)
    {
        let old = all.remove(at);
        let _ = ipc::signal(old.ntf, old.bits);
        let _ = cap::delete(old.ntf);
    }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    all.push(Watch { id, badge, path, ntf, bits, queue: VecDeque::new(), lost: false, read: TICK.fetch_add(1, Ordering::Relaxed) });
    LIVE.store(all.len(), Ordering::Relaxed);
    id
}

/// False when the caller holds no such watch.
pub fn remove(badge: u64, id: u64) -> bool {
    let mut all = WATCHES.lock();
    let Some(at) = all.iter().position(|w| w.id == id && same(w.badge, badge)) else { return false };
    let old = all.remove(at);
    let _ = cap::delete(old.ntf);
    LIVE.store(all.len(), Ordering::Relaxed);
    true
}

/// The watches a change at `path` concerns: (id, the watcher's badge, the watched path).
pub fn matching(path: &str) -> Vec<(u64, u64, String)> {
    WATCHES
        .lock()
        .iter()
        .filter(|w| {
            path == w.path || (path.starts_with(w.path.as_str()) && (w.path == "/" || path.as_bytes().get(w.path.len()) == Some(&b'/')))
        })
        .map(|w| (w.id, w.badge, w.path.clone()))
        .collect()
}

pub fn push(id: u64, kind: u64, name: &str) {
    let mut all = WATCHES.lock();
    let Some(w) = all.iter_mut().find(|w| w.id == id) else { return };
    // The same thing twice in a row is one notice (a file written in many pieces).
    if w.queue.back().is_some_and(|(k, n)| *k == kind && n == name) {
        return;
    }
    let was_empty = w.queue.is_empty() && !w.lost;
    if w.queue.len() >= QUEUE_MAX {
        w.lost = true;
    } else {
        w.queue.push_back((kind, String::from(name)));
    }
    if was_empty {
        let _ = ipc::signal(w.ntf, w.bits);
    }
}

/// Notices of the caller's watch `id`, as `kind name\0` each, as many as fit in `room`
/// bytes: (how many, some were dropped, more are queued, the bytes). None: no such watch.
pub fn read(badge: u64, id: u64, room: usize) -> Option<(u64, bool, bool, Vec<u8>)> {
    let mut all = WATCHES.lock();
    let w = all.iter_mut().find(|w| w.id == id && same(w.badge, badge))?;
    w.read = TICK.fetch_add(1, Ordering::Relaxed);
    let mut out = Vec::new();
    let mut n = 0;
    while let Some((kind, name)) = w.queue.front() {
        let line = alloc::format!("{kind} {name}\0");
        if out.len() + line.len() > room {
            break;
        }
        out.extend_from_slice(line.as_bytes());
        n += 1;
        w.queue.pop_front();
    }
    let more = !w.queue.is_empty();
    // (With more queued the notification is not signalled again: the reader goes on.)
    Some((n, core::mem::take(&mut w.lost), more, out))
}
