//! eventfd(2): a 64-bit counter. Every descriptor that refers to it, in any process
//! (after `fork`, or passed over a socket), shares one counter, so it lives in one table
//! with a reference count, like pipes. It used to be a value inside the task, which a
//! fork copied: a write in one process never reached a reader in the other.

use alloc::vec::Vec;

use spin::Mutex;

use crate::linux::*;

pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;

/// The largest value a counter may hold (as on Linux).
const MAX: u64 = u64::MAX - 1;

struct Counter {
    value: u64,
    /// EFD_SEMAPHORE: a read takes one, not all.
    semaphore: bool,
    /// Descriptors referring to it.
    refs: u32,
    /// Tasks parked on (or polling) it.
    waiters: crate::wake::Waiters,
    /// Successful writes so far. On Linux every write is a fresh EPOLLET edge, even
    /// on a counter that is already readable: nginx's thread pool signals each finished
    /// task by writing its notify eventfd and never reads it (ngx_epoll_notify), so an
    /// edge made only from a readiness change reported the first task and no other.
    writes: u64,
}

static COUNTERS: Mutex<Vec<Option<Counter>>> = Mutex::new(Vec::new());

/// A new counter holding `initial`, with one reference.
pub fn create(initial: u64, semaphore: bool) -> usize {
    let mut c = COUNTERS.lock();
    let counter = Counter { value: initial.min(MAX), semaphore, refs: 1, waiters: crate::wake::Waiters::new(), writes: 0 };
    match c.iter().position(|x| x.is_none()) {
        Some(i) => {
            c[i] = Some(counter);
            i
        }
        None => {
            c.push(Some(counter));
            c.len() - 1
        }
    }
}

/// Another descriptor (dup, fork) refers to counter `i`.
pub fn retain(i: usize) {
    if let Some(Some(c)) = COUNTERS.lock().get_mut(i) {
        c.refs += 1;
    }
}

/// A descriptor to counter `i` went away; the last one frees it.
pub fn release(i: usize) {
    let mut cs = COUNTERS.lock();
    let Some(Some(c)) = cs.get_mut(i) else { return };
    c.refs = c.refs.saturating_sub(1);
    if c.refs == 0 {
        cs[i] = None;
    }
}

/// read(2): Ok(Some(v)) took `v` (all of it, or one in semaphore mode); Ok(None) the
/// counter is zero (the caller parks, registered here, or answers EAGAIN).
pub fn read(i: usize) -> Result<Option<u64>, i64> {
    let mut cs = COUNTERS.lock();
    let c = cs.get_mut(i).and_then(|c| c.as_mut()).ok_or(EBADF)?;
    if c.value == 0 {
        c.waiters.register();
        return Ok(None);
    }
    let v = if c.semaphore { 1 } else { c.value };
    c.value -= v;
    // A writer waiting for room may go on.
    let w = c.waiters.wake();
    drop(cs);
    crate::wake::kick_tasks_key(w, crate::wake::key_eventfd(i));
    Ok(Some(v))
}

/// write(2): Ok(true) added `add`; Ok(false) it would overflow (the caller parks,
/// registered here, or answers EAGAIN).
pub fn write(i: usize, add: u64) -> Result<bool, i64> {
    if add == u64::MAX {
        return Err(EINVAL);
    }
    let mut cs = COUNTERS.lock();
    let c = cs.get_mut(i).and_then(|c| c.as_mut()).ok_or(EBADF)?;
    if MAX - c.value < add {
        c.waiters.register();
        return Ok(false);
    }
    c.value += add;
    c.writes = c.writes.wrapping_add(1);
    let w = c.waiters.wake();
    drop(cs);
    crate::wake::kick_tasks_key(w, crate::wake::key_eventfd(i));
    Ok(true)
}

/// Is task `kpid` registered on counter `i` (diagnostics)?
pub fn has_waiter(i: usize, kpid: u64) -> Option<alloc::string::String> {
    COUNTERS.lock().get(i).and_then(|x| x.as_ref()).map(|x| x.waiters.describe(kpid))
}

/// poll(2) readiness (the caller is registered for the next change).
pub fn ready(i: usize) -> u32 {
    let mut cs = COUNTERS.lock();
    let Some(Some(c)) = cs.get_mut(i) else { return 0 };
    c.waiters.register();
    (if c.value > 0 { EPOLLIN } else { 0 }) | (if c.value < MAX { EPOLLOUT } else { 0 })
}

/// How many writes counter `i` has taken (each one an EPOLLET edge).
pub fn writes(i: usize) -> u64 {
    COUNTERS.lock().get(i).and_then(|c| c.as_ref()).map_or(0, |c| c.writes)
}

/// The counter's value (a program moving to another node takes it along).
pub fn value(i: usize) -> u64 {
    COUNTERS.lock().get(i).and_then(|c| c.as_ref()).map_or(0, |c| c.value)
}
