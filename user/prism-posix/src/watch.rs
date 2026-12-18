//! inotify, on the store's change notices (`prism_abi::store::WATCH`).
//!
//! An instance (`inotify_init1`) is one of the program's own waitable things (`local.rs`):
//! its watches and the events not yet read. A watch is a watch in the store on the path's
//! real name; the store queues what changes there and signals the one notification this
//! program keeps for it, on which a thread of the library sleeps. That thread reads the
//! store's queue, turns the notices into events and wakes the instance's readers.
//!
//! What is seen: every change made through the store to the watched path or to an entry
//! of the watched folder, by this program or any other, that the store lets this program
//! know of (its own principal's changes, and changes to files it may read). Events
//! produced: IN_CREATE, IN_DELETE, IN_MODIFY, IN_ATTRIB, IN_CLOSE_WRITE, IN_MOVED_FROM,
//! IN_MOVED_TO, IN_DELETE_SELF, IN_MOVE_SELF, with IN_ISDIR, IN_IGNORED and
//! IN_Q_OVERFLOW. Not built: the reading events (IN_ACCESS, IN_OPEN, IN_CLOSE_NOWRITE);
//! a watch that asks for nothing else is refused with ENOSYS. A watch in the program's
//! archive (/app, read-only) or on a device file is taken and never has an event.
//! Writes through a shared mapping are not seen. A watch follows the name, not the file:
//! after the watched path is renamed, the watch is on whatever has the old name.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use prism_abi::CapSlot;
use prism_abi::store as s;
use prism_rt::{ipc, thread};
use spin::Mutex;

use crate::local::Wake;
use crate::signal::EINTR;
use crate::{EAGAIN, EINVAL, ENOENT, ENOMEM, ENOSYS, ENOTDIR, R};

const EEXIST: i64 = 17;
const ENOSPC: i64 = 28;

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
const IN_MASK_CREATE: u32 = 0x1000_0000;
const IN_MASK_ADD: u32 = 0x2000_0000;
const IN_ISDIR: u32 = 0x4000_0000;
const IN_ONESHOT: u32 = 0x8000_0000;
const PRODUCED: u32 = IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF;

/// Events an instance keeps for a reader that does not read (Linux's default).
const QUEUE_MAX: usize = 16384;
/// Watches of one program (the store bounds a principal's: casd `watch.rs`).
const WATCHES_MAX: usize = 1024;

struct Watch {
    wd: i32,
    path: String,
    /// The store's watch (0: none, a path outside the store).
    store: u64,
    mask: u32,
}

struct Event {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: String,
}

#[derive(Default)]
struct State {
    last_wd: i32,
    watches: Vec<Watch>,
    queue: VecDeque<Event>,
}

pub struct Instance {
    st: Mutex<State>,
    pub(crate) wake: Wake,
}

/// Every instance of the program, for the thread that reads the store's notices.
static ALL: Mutex<Vec<Weak<Instance>>> = Mutex::new(Vec::new());
/// The notification the store signals (0 until the first instance).
static NTF: AtomicU64 = AtomicU64::new(0);
static WATCHES: AtomicU32 = AtomicU32::new(0);
static COOKIE: AtomicU32 = AtomicU32::new(0);

/// In a forked child (`fork.rs`): the watches, their notification and the thread that
/// reads the store's notices are its parent's.
pub(crate) fn after_fork() {
    // SAFETY: the one thread of a new process; a lock its copy shows held is nobody's.
    unsafe { ALL.force_unlock() };
    core::mem::forget(core::mem::take(&mut *ALL.lock()));
    NTF.store(0, Ordering::Release);
    WATCHES.store(0, Ordering::Release);
}

/// The bit a watch is signalled with: the thread reads only the watches of the bits set.
fn bit(wd: i32) -> u64 {
    1 << (wd as u64 % 64)
}

fn store() -> prism_store::Store {
    crate::fs::store()
}

fn errno(e: prism_store::Error) -> i64 {
    if e.errno == 0 { crate::EIO } else { e.errno as i64 }
}

extern "C" fn pump(ntf: u64) -> ! {
    loop {
        let bits = ipc::wait(ntf as CapSlot).unwrap_or(0);
        let all: Vec<Arc<Instance>> = {
            let mut all = ALL.lock();
            all.retain(|w| w.strong_count() != 0);
            all.iter().filter_map(Weak::upgrade).collect()
        };
        for i in all {
            i.take(bits, ntf as CapSlot);
        }
    }
}

impl Instance {
    pub fn new() -> Result<Arc<Instance>, i64> {
        static START: Mutex<()> = Mutex::new(());
        {
            let _one = START.lock();
            if NTF.load(Ordering::Acquire) == 0 {
                let ntf = ipc::notification_create().map_err(|_| ENOMEM)?;
                thread::spawn(pump, ntf as u64).map_err(|_| ENOMEM)?;
                NTF.store(ntf as u64, Ordering::Release);
            }
        }
        let i = Arc::new(Instance { st: Mutex::new(State::default()), wake: Wake::new() });
        ALL.lock().push(Arc::downgrade(&i));
        Ok(i)
    }

    pub fn readable(&self) -> bool {
        !self.st.lock().queue.is_empty()
    }

    /// `inotify_add_watch`: `path` is absolute.
    pub fn add(&self, path: &str, mask: u32) -> R {
        if mask & PRODUCED == 0 {
            // Only the reading events, which are not built (or nothing at all).
            return Err(if mask & 0xFFF == 0 { EINVAL } else { ENOSYS });
        }
        if mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0 {
            return Err(EINVAL);
        }
        let path = crate::fs::real(path, mask & IN_DONT_FOLLOW == 0)?;
        let app = crate::app::lookup(&path);
        let in_store = app.is_none() && !path.starts_with("/dev/");
        if in_store {
            let found = store().resolve(&path).map_err(errno)?;
            if mask & IN_ONLYDIR != 0 && !matches!(found.entry, prism_store::Entry::Folder(_)) {
                return Err(ENOTDIR);
            }
        } else if matches!(app, Some(None)) {
            return Err(ENOENT);
        }
        let mut st = self.st.lock();
        if let Some(w) = st.watches.iter_mut().find(|w| w.path == path) {
            if mask & IN_MASK_CREATE != 0 {
                return Err(EEXIST);
            }
            w.mask = if mask & IN_MASK_ADD != 0 { w.mask | mask } else { mask };
            return Ok(w.wd as i64);
        }
        if WATCHES.load(Ordering::Relaxed) as usize >= WATCHES_MAX {
            return Err(ENOSPC);
        }
        let wd = st.last_wd + 1;
        let id = if in_store { store().watch(&path, NTF.load(Ordering::Acquire) as CapSlot, bit(wd)).map_err(errno)? } else { 0 };
        st.last_wd = wd;
        st.watches.push(Watch { wd, path, store: id, mask });
        WATCHES.fetch_add(1, Ordering::Relaxed);
        Ok(wd as i64)
    }

    /// `inotify_rm_watch`.
    pub fn remove(&self, wd: i32) -> R {
        let mut st = self.st.lock();
        let at = st.watches.iter().position(|w| w.wd == wd).ok_or(EINVAL)?;
        Self::end(&mut st, at);
        drop(st);
        self.wake.notify();
        Ok(0)
    }

    /// Ends the watch at `at`, with the IN_IGNORED that says so.
    fn end(st: &mut State, at: usize) {
        let w = st.watches.remove(at);
        WATCHES.fetch_sub(1, Ordering::Relaxed);
        if w.store != 0 {
            let _ = store().unwatch(w.store);
        }
        st.queue.push_back(Event { wd: w.wd, mask: IN_IGNORED, cookie: 0, name: String::new() });
    }

    /// Its last descriptor was closed.
    pub fn close(&self) {
        let mut st = self.st.lock();
        for w in st.watches.drain(..) {
            WATCHES.fetch_sub(1, Ordering::Relaxed);
            if w.store != 0 {
                let _ = store().unwatch(w.store);
            }
        }
        st.queue.clear();
    }

    /// The store signalled `bits`: its notices for the watches of those bits become events.
    fn take(&self, bits: u64, ntf: CapSlot) {
        let wanted: Vec<(i32, u64, String)> =
            self.st.lock().watches.iter().filter(|w| w.store != 0 && bits & bit(w.wd) != 0).map(|w| (w.wd, w.store, w.path.clone())).collect();
        let mut woke = false;
        for (wd, id, path) in wanted {
            let (notices, lost) = match store().watch_read(id) {
                Ok(r) => r,
                // The store ended the watch (this principal holds too many): once more,
                // and what happened in between is lost.
                Err(e) if e.errno as i64 == ENOENT => {
                    let again = store().watch(&path, ntf, bit(wd)).unwrap_or(0);
                    if let Some(w) = self.st.lock().watches.iter_mut().find(|w| w.wd == wd && w.store == id) {
                        w.store = again;
                    } else if again != 0 {
                        let _ = store().unwatch(again);
                    }
                    (Vec::new(), true)
                }
                Err(_) => continue,
            };
            let mut st = self.st.lock();
            if lost {
                Self::queue(&mut st, Event { wd: -1, mask: IN_Q_OVERFLOW, cookie: 0, name: String::new() });
                woke = true;
            }
            let mut moved = 0;
            for (kind, name) in notices {
                // (A watch removed meanwhile has no more events.)
                let Some(at) = st.watches.iter().position(|w| w.wd == wd && (w.store == id || lost)) else { break };
                let itself = name.is_empty();
                let mut mask = 0;
                for (change, event, own) in [
                    (s::CHANGE_CREATED, IN_CREATE, 0),
                    (s::CHANGE_REMOVED, IN_DELETE, IN_DELETE_SELF),
                    (s::CHANGE_MODIFIED, IN_MODIFY, IN_MODIFY),
                    (s::CHANGE_ATTR, IN_ATTRIB, IN_ATTRIB),
                    (s::CHANGE_MOVED_FROM, IN_MOVED_FROM, IN_MOVE_SELF),
                    (s::CHANGE_MOVED_TO, IN_MOVED_TO, 0),
                    (s::CHANGE_CLOSED, IN_CLOSE_WRITE, IN_CLOSE_WRITE),
                ] {
                    if kind & change != 0 {
                        mask |= if itself { own } else { event };
                    }
                }
                // A rename's two halves carry one cookie.
                let cookie = if mask & IN_MOVED_FROM != 0 {
                    moved = COOKIE.fetch_add(1, Ordering::Relaxed) + 1;
                    moved
                } else if mask & IN_MOVED_TO != 0 {
                    if moved == 0 { COOKIE.fetch_add(1, Ordering::Relaxed) + 1 } else { core::mem::take(&mut moved) }
                } else {
                    moved = 0;
                    0
                };
                let asked = st.watches[at].mask;
                if mask & asked != 0 {
                    let folder = if kind & s::CHANGE_FOLDER != 0 { IN_ISDIR } else { 0 };
                    Self::queue(&mut st, Event { wd, mask: (mask & asked) | folder, cookie, name });
                    woke = true;
                }
                // Gone itself: the watch ends. So does one that was for one event.
                if mask & IN_DELETE_SELF != 0 || (mask & asked != 0 && asked & IN_ONESHOT != 0) {
                    Self::end(&mut st, at);
                    woke = true;
                    break;
                }
            }
        }
        if woke {
            self.wake.notify();
        }
    }

    fn queue(st: &mut State, e: Event) {
        if st.queue.len() < QUEUE_MAX {
            st.queue.push_back(e);
        } else if st.queue.back().is_none_or(|l| l.mask != IN_Q_OVERFLOW) {
            st.queue.push_back(Event { wd: -1, mask: IN_Q_OVERFLOW, cookie: 0, name: String::new() });
        }
    }

    /// `read`: whole `struct inotify_event`s, as many as fit.
    pub fn read(&self, nonblock: bool, out: &mut [u8]) -> R {
        loop {
            let seen = self.wake.version();
            {
                let mut st = self.st.lock();
                let mut at = 0;
                while let Some(e) = st.queue.front() {
                    // The name, ended by a zero and padded to the next 16 bytes.
                    let name = if e.name.is_empty() { 0 } else { (e.name.len() + 16) & !15 };
                    if at + 16 + name > out.len() {
                        if at == 0 {
                            return Err(EINVAL);
                        }
                        break;
                    }
                    out[at..at + 4].copy_from_slice(&e.wd.to_le_bytes());
                    out[at + 4..at + 8].copy_from_slice(&e.mask.to_le_bytes());
                    out[at + 8..at + 12].copy_from_slice(&e.cookie.to_le_bytes());
                    out[at + 12..at + 16].copy_from_slice(&(name as u32).to_le_bytes());
                    out[at + 16..at + 16 + name].fill(0);
                    out[at + 16..at + 16 + e.name.len()].copy_from_slice(e.name.as_bytes());
                    at += 16 + name;
                    st.queue.pop_front();
                }
                if at != 0 {
                    return Ok(at as i64);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if self.wake.sleep(seen, 0) {
                return Err(EINTR);
            }
        }
    }
}
