//! Stream sockets with names (AF_UNIX): `bind`, `listen`, `accept`, `connect`.
//!
//! A connection is a socket pair (`local.rs`): two pipes. Inside one program it is made
//! here and queued at the listener. Between two processes the meeting point is procd's
//! link (`prism_abi::link::UNIX_*`), as for the pipes a child inherits: the connecting
//! side makes the two pipes shared, procd makes the listening process a holder of their
//! other ends, and `accept` maps their frames. So a name is known among the processes of
//! one principal that procd links (programs with `spawn`, and their children); a program
//! procd does not link has its names to itself.
//!
//! A name is not a file: nothing appears in the store at the path, `stat` does not find
//! it, and it is free again when the listener is closed or its process ends (no `unlink`
//! is needed, and one of the path finds nothing). Datagram sockets (SOCK_DGRAM), abstract
//! names and peer credentials are not done. Descriptors are passed over any socket pair,
//! a connection made here included (SCM_RIGHTS: `net.rs` `message`, `local.rs`, and
//! between processes `link::PASS`).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use prism_abi::link;
use prism_rt::{ipc, sys};
use spin::Mutex;

use crate::local::{Obj, Wake};
use crate::signal::EINTR;
use crate::{EAGAIN, R, proc};

const EADDRINUSE: i64 = 98;
const ECONNREFUSED: i64 = 111;

pub struct Listener {
    path: String,
    /// Its id at procd, when procd knows the name.
    id: Option<u64>,
    listening: AtomicBool,
    /// Connections made inside this program.
    queue: Mutex<VecDeque<Obj>>,
    /// procd said a connection waits (or might: cleared by asking).
    hint: AtomicBool,
    pub(crate) wake: Wake,
    /// A forked child has it too: a connection made in this program goes through procd,
    /// for whichever of them accepts.
    shared: AtomicBool,
}

/// This program's listeners.
static LISTENERS: Mutex<Vec<Weak<Listener>>> = Mutex::new(Vec::new());

/// In a forked child (`fork.rs`): the listeners are its parent's; the ones among its
/// descriptors are taken again (`again`).
pub(crate) fn after_fork() {
    // SAFETY: the one thread of a new process; a lock its copy shows held is nobody's.
    unsafe { LISTENERS.force_unlock() };
    core::mem::forget(core::mem::take(&mut *LISTENERS.lock()));
}

/// `bind`: the name is this socket's.
pub fn bind(path: String) -> Result<Arc<Listener>, i64> {
    let mut all = LISTENERS.lock();
    all.retain(|w| w.strong_count() != 0);
    if all.iter().filter_map(Weak::upgrade).any(|l| l.path == path) {
        return Err(EADDRINUSE);
    }
    let id = if proc::linked() { Some(proc::ask(ipc::Message::new(link::UNIX_BIND).bytes(path.as_bytes()))?.word(0)) } else { None };
    let listener = Arc::new(Listener { path, id, listening: AtomicBool::new(false), queue: Mutex::new(VecDeque::new()), hint: AtomicBool::new(false), wake: Wake::new(), shared: AtomicBool::new(false) });
    all.push(Arc::downgrade(&listener));
    Ok(listener)
}

/// In a forked child: its parent's listener `old` (as the child's copy of the parent's
/// memory shows it) is this process's too (`link::UNIX_JOIN`). None: procd does not know
/// it, or says no.
pub(crate) fn again(old: &Listener) -> Option<Arc<Listener>> {
    let id = old.id?;
    proc::ask(ipc::Message::new(link::UNIX_JOIN).word(id)).ok()?;
    let listening = old.listening.load(Ordering::Acquire);
    // (The hint: one look at procd for what waited already.)
    let listener = Arc::new(Listener { path: old.path.clone(), id: Some(id), listening: AtomicBool::new(listening), queue: Mutex::new(VecDeque::new()), hint: AtomicBool::new(true), wake: Wake::new(), shared: AtomicBool::new(true) });
    LISTENERS.lock().push(Arc::downgrade(&listener));
    if listening {
        proc::watch();
    }
    Some(listener)
}

/// `connect`: this program's end of a new connection to whoever listens at `path`.
pub fn connect(path: &str) -> Result<Obj, i64> {
    let (mine, theirs) = Obj::pair();
    let here = LISTENERS.lock().iter().filter_map(Weak::upgrade).find(|l| l.path == path && !l.shared.load(Ordering::Acquire));
    if let Some(listener) = here {
        if !listener.listening.load(Ordering::Acquire) {
            return Err(ECONNREFUSED);
        }
        listener.queue.lock().push_back(theirs);
        listener.wake.notify();
        return Ok(mine);
    }
    if !proc::linked() {
        return Err(ECONNREFUSED);
    }
    let Obj::Pair { rx, tx } = &mine else { unreachable!() };
    let done = proc::share_pipe(rx).and_then(|reads| Ok((reads, proc::share_pipe(tx)?))).and_then(|(reads, writes)| proc::ask(ipc::Message::new(link::UNIX_CONNECT).word(reads).word(writes).bytes(path.as_bytes())));
    // The other ends are the listening process's now (or nobody's): not this one's.
    theirs.close();
    match done {
        Ok(_) => {
            proc::watch();
            Ok(mine)
        }
        Err(e) => {
            mine.close();
            Err(e)
        }
    }
}

impl Listener {
    /// A forked child is about to have it too.
    pub(crate) fn share(&self) -> bool {
        self.shared.store(true, Ordering::Release);
        self.id.is_some()
    }

    pub fn listen(&self) -> R {
        if let Some(id) = self.id {
            proc::ask(ipc::Message::new(link::UNIX_LISTEN).word(id))?;
            proc::watch();
        }
        self.listening.store(true, Ordering::Release);
        Ok(0)
    }

    /// Would `accept` find a connection now? Exact, as far as one process can know of a
    /// listener that others accept from too: a program may call a blocking `accept` for
    /// each report of `poll` or epoll (PostgreSQL's postmaster does), and a report with
    /// nothing behind it would leave it there. So a hint is checked with procd (one call,
    /// `link::UNIX_ACCEPT` with a second word of 1: only asked, nothing taken), and is
    /// gone when procd has nothing.
    pub fn pending(&self) -> bool {
        if !self.queue.lock().is_empty() {
            return true;
        }
        let Some(id) = self.id else { return false };
        if !self.hint.load(Ordering::Acquire) {
            return false;
        }
        // Cleared before asking, as `accept` does: a connection that arrives after the
        // answer sets it again.
        self.hint.store(false, Ordering::Release);
        let waits = proc::ask(ipc::Message::new(link::UNIX_ACCEPT).word(id).word(1)).is_ok_and(|r| r.label() == 0);
        if waits {
            self.hint.store(true, Ordering::Release);
        }
        waits
    }

    /// The next connection; `limit_us`: how long a blocking call waits (0: for ever).
    pub fn accept(&self, nonblock: bool, limit_us: u64) -> Result<Obj, i64> {
        let deadline = (limit_us != 0).then(|| sys::uptime_us().saturating_add(limit_us));
        loop {
            let seen = self.wake.version();
            if let Some(o) = self.queue.lock().pop_front() {
                return Ok(o);
            }
            if let Some(id) = self.id {
                // Cleared before asking: a connection that arrives after the answer sets
                // it again.
                self.hint.store(false, Ordering::Release);
                let r = proc::ask(ipc::Message::new(link::UNIX_ACCEPT).word(id))?;
                if r.label() == 0 {
                    self.hint.store(true, Ordering::Release);
                    let (reads, writes) = (r.word(0), r.word(1));
                    let &[a, b] = r.caps() else { return Err(ECONNREFUSED) };
                    let rx = proc::attach_pipe(reads, a, link::END_READ)?;
                    let tx = proc::attach_pipe(writes, b, link::END_WRITE)?;
                    return Ok(Obj::Pair { rx, tx });
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            let left = match deadline {
                Some(d) => match d.saturating_sub(sys::uptime_us()) {
                    0 => return Err(EAGAIN),
                    left => left,
                },
                None => 0,
            };
            if self.wake.sleep(seen, left) {
                return Err(EINTR);
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            let _ = proc::ask(ipc::Message::new(link::UNIX_CLOSE).word(id));
        }
    }
}

/// procd says a connection waits at one of this process's listeners.
pub(crate) fn poke() {
    let all: Vec<Arc<Listener>> = LISTENERS.lock().iter().filter_map(Weak::upgrade).collect();
    for l in all {
        l.hint.store(true, Ordering::Release);
        l.wake.notify();
    }
}
