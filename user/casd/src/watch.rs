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
//!
//! casd pays for every watch (a capability slot, the path, the queue), so what all of
//! them together may cost is bounded too, whoever holds them:
//! - [`TOTAL`] watches in all. With that many, a principal that has none of its own to
//!   give up is refused (ENOSPC, as inotify's limit); one that has drops the one it read longest ago.
//! - a queue holds at most [`QUEUE_MAX`] notices and [`QUEUE_BYTES`] bytes, the queues of
//!   one principal [`PRINCIPAL_BYTES`] and all queues [`ALL_BYTES`]. A notice that does
//!   not fit is dropped and the reader is told that some were (`lost`, which the C
//!   library reports as IN_Q_OVERFLOW): a watcher that never reads costs a bounded
//!   amount and then nothing more.
//! - no allocation here may end casd: each is tried, and a failure is a refused watch or
//!   a dropped notice.
//!
//! The worst case is then [`TOTAL`] paths (under 1 KiB each: a request's text), 8 MiB,
//! and what the queues hold. A notice is counted as its name and [`NOTICE_BYTES`], which
//! is its slot in the queue (32 bytes); a queue's storage grows by doubling, so it has
//! at most twice the slots of its notices, and an emptied queue gives its storage back
//! (`read`). With [`ALL_BYTES`] counted, the queues hold at most 8 MiB (every notice a
//! bare slot, every queue half used). About 16 MiB in all, and [`TOTAL`] capability
//! slots. (Before `read` gave storage back, drained queues kept 2 KiB each, uncounted.)

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use prism_abi::{CapSlot, auth};
use prism_rt::{cap, ipc};

/// Watches one principal may hold.
pub const PER_PRINCIPAL: usize = 1024;
/// Watches of all principals together.
pub const TOTAL: usize = 8192;
/// Notices kept for a client that does not read; then they are dropped and it is told so.
const QUEUE_MAX: usize = 64;
/// The same in bytes (a notice counts its name and [`NOTICE_BYTES`]): of one watch, of one
/// principal's watches, of all.
const QUEUE_BYTES: usize = 4096;
const PRINCIPAL_BYTES: usize = 256 * 1024;
const ALL_BYTES: usize = 4 * 1024 * 1024;
const NOTICE_BYTES: usize = 32;

struct Watch {
    id: u64,
    badge: u64,
    /// The process that made it, if it said: the watch ends when it is gone.
    holder: u64,
    path: String,
    ntf: CapSlot,
    bits: u64,
    queue: VecDeque<(u64, String)>,
    /// What the queue counts as ([`QUEUE_BYTES`]).
    bytes: usize,
    lost: bool,
    /// When it was made or last read (TICK), for the eviction.
    read: u64,
}

static WATCHES: spin::Mutex<Vec<Watch>> = spin::Mutex::new(Vec::new());
static LIVE: AtomicUsize = AtomicUsize::new(0);
static NEXT: AtomicU64 = AtomicU64::new(1);
static TICK: AtomicU64 = AtomicU64::new(1);
/// The bytes of all queues ([`ALL_BYTES`]).
static QUEUED: AtomicUsize = AtomicUsize::new(0);
/// The bytes queued for each principal that has any ([`PRINCIPAL_BYTES`]): kept as the
/// queues change, so that a notice costs no pass over every watch. Taken with `WATCHES`
/// held, never the other way round.
static BY_PRINCIPAL: spin::Mutex<Vec<(u32, usize)>> = spin::Mutex::new(Vec::new());

/// `badge`'s principal has `bytes` fewer queued.
fn unqueue(badge: u64, bytes: usize) {
    if bytes == 0 {
        return;
    }
    QUEUED.fetch_sub(bytes, Ordering::Relaxed);
    let mut by = BY_PRINCIPAL.lock();
    let who = auth::principal_of(badge);
    if let Some(at) = by.iter().position(|(p, _)| *p == who) {
        by[at].1 = by[at].1.saturating_sub(bytes);
        if by[at].1 == 0 {
            by.swap_remove(at);
            if by.is_empty() {
                *by = Vec::new();
            }
        }
    }
}

/// (Watches, bytes queued in them): what `store watches` and the tests show.
pub fn totals() -> (usize, usize) {
    (LIVE.load(Ordering::Relaxed), QUEUED.load(Ordering::Relaxed))
}

fn drop_watch(all: &mut Vec<Watch>, at: usize, tell: bool) {
    let old = all.remove(at);
    unqueue(old.badge, old.bytes);
    if tell {
        let _ = ipc::signal(old.ntf, old.bits);
    }
    let _ = cap::delete(old.ntf);
    LIVE.store(all.len(), Ordering::Relaxed);
}

/// No watch at all: a change has nobody to tell.
pub fn none() -> bool {
    LIVE.load(Ordering::Relaxed) == 0
}

fn same(a: u64, b: u64) -> bool {
    auth::principal_of(a) == auth::principal_of(b)
}

/// The new watch's id, or None when there is no room for it ([`TOTAL`], or memory): the
/// caller still holds `ntf` then.
pub fn add(badge: u64, holder: u64, path: String, ntf: CapSlot, bits: u64) -> Option<u64> {
    let mut all = WATCHES.lock();
    let own = all.iter().filter(|w| same(w.badge, badge)).count();
    if (own >= PER_PRINCIPAL || (all.len() >= TOTAL && own > 0))
        && let Some(at) = (0..all.len()).filter(|&i| same(all[i].badge, badge)).min_by_key(|&i| all[i].read)
    {
        drop_watch(&mut all, at, true);
    }
    if all.len() >= TOTAL || all.try_reserve(1).is_err() {
        return None;
    }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    all.push(Watch { id, badge, holder, path, ntf, bits, queue: VecDeque::new(), bytes: 0, lost: false, read: TICK.fetch_add(1, Ordering::Relaxed) });
    LIVE.store(all.len(), Ordering::Relaxed);
    Some(id)
}

/// The watches of a process that is gone end; how many there were.
pub fn holder_gone(holder: u64) -> usize {
    let mut all = WATCHES.lock();
    let mut n = 0;
    while let Some(at) = all.iter().position(|w| w.holder == holder && holder != 0) {
        drop_watch(&mut all, at, false);
        n += 1;
    }
    n
}

/// False when the caller holds no such watch.
pub fn remove(badge: u64, id: u64) -> bool {
    let mut all = WATCHES.lock();
    let Some(at) = all.iter().position(|w| w.id == id && same(w.badge, badge)) else { return false };
    drop_watch(&mut all, at, false);
    true
}

/// The watches a change at `path` concerns: (id, the watcher's badge, the watched path).
/// Without memory for the list, each of them is told that it lost a notice instead.
pub fn matching(path: &str) -> Vec<(u64, u64, String)> {
    let mut all = WATCHES.lock();
    let hit = |w: &Watch| path == w.path || (path.starts_with(w.path.as_str()) && (w.path == "/" || path.as_bytes().get(w.path.len()) == Some(&b'/')));
    let mut out = Vec::new();
    let (count, bytes) = all.iter().filter(|w| hit(w)).fold((0, 0), |(n, b), w| (n + 1, b + w.path.len()));
    let mut text = String::new();
    // (One try for the paths together: the copies below then take what is known to be there
    // or fail one at a time into `lose`.)
    if out.try_reserve(count).is_err() || text.try_reserve(bytes).is_err() {
        for w in all.iter_mut().filter(|w| hit(w)) {
            lose(w);
        }
        return Vec::new();
    }
    drop(text);
    for w in all.iter_mut().filter(|w| hit(w)) {
        match copy(&w.path) {
            Some(p) => out.push((w.id, w.badge, p)),
            None => lose(w),
        }
    }
    out
}

fn copy(text: &str) -> Option<String> {
    let mut s = String::new();
    s.try_reserve_exact(text.len()).ok()?;
    s.push_str(text);
    Some(s)
}

/// A notice for `w` is dropped: its reader is told at its next read.
fn lose(w: &mut Watch) {
    let was_empty = w.queue.is_empty() && !w.lost;
    w.lost = true;
    if was_empty {
        let _ = ipc::signal(w.ntf, w.bits);
    }
}

pub fn push(id: u64, kind: u64, name: &str) {
    let mut all = WATCHES.lock();
    let Some(at) = all.iter().position(|w| w.id == id) else { return };
    // The same thing twice in a row is one notice (a file written in many pieces).
    if all[at].queue.back().is_some_and(|(k, n)| *k == kind && n == name) {
        return;
    }
    let cost = name.len() + NOTICE_BYTES;
    let badge = all[at].badge;
    let mut by = BY_PRINCIPAL.lock();
    let who = auth::principal_of(badge);
    // Its principal's total: an entry is made for the first notice (and no notice is
    // queued without memory for the entry).
    let mine = match by.iter().position(|(p, _)| *p == who) {
        Some(at) => Some(at),
        None if by.try_reserve(1).is_ok() => {
            by.push((who, 0));
            Some(by.len() - 1)
        }
        None => None,
    };
    let w = &mut all[at];
    let fits = w.queue.len() < QUEUE_MAX
        && w.bytes + cost <= QUEUE_BYTES
        && QUEUED.load(Ordering::Relaxed) + cost <= ALL_BYTES
        && mine.is_some_and(|m| by[m].1 + cost <= PRINCIPAL_BYTES);
    let was_empty = w.queue.is_empty() && !w.lost;
    match copy(name).filter(|_| fits && w.queue.try_reserve(1).is_ok()) {
        Some(name) => {
            w.queue.push_back((kind, name));
            w.bytes += cost;
            QUEUED.fetch_add(cost, Ordering::Relaxed);
            by[mine.unwrap()].1 += cost;
        }
        None => {
            w.lost = true;
            if let Some(m) = mine.filter(|&m| by[m].1 == 0) {
                by.swap_remove(m);
            }
        }
    }
    drop(by);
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
    let mut taken = 0;
    // (Without memory for the answer nothing is taken: the reader asks again.)
    let room = if out.try_reserve(room.min(w.bytes + 1)).is_ok() { room } else { 0 };
    while let Some((kind, name)) = w.queue.front() {
        // `kind name\0`, the kind in decimal.
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        let mut k = *kind;
        loop {
            at -= 1;
            digits[at] = b'0' + (k % 10) as u8;
            k /= 10;
            if k == 0 {
                break;
            }
        }
        let len = digits.len() - at + 1 + name.len() + 1;
        if out.len() + len > room || out.try_reserve(len).is_err() {
            break;
        }
        out.extend_from_slice(&digits[at..]);
        out.push(b' ');
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        n += 1;
        let cost = name.len() + NOTICE_BYTES;
        w.bytes -= cost;
        taken += cost;
        w.queue.pop_front();
    }
    let more = !w.queue.is_empty();
    // An emptied queue gives its memory back: a VecDeque keeps its capacity (up to
    // QUEUE_MAX slots, 2 KiB) when it is drained, which nothing here counts.
    if !more {
        w.queue = VecDeque::new();
    }
    let badge = w.badge;
    let lost = core::mem::take(&mut w.lost);
    unqueue(badge, taken);
    // (With more queued the notification is not signalled again: the reader goes on.)
    Some((n, lost, more, out))
}
