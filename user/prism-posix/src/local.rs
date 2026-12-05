//! The program's own waitable things: eventfds, timerfds, pipes and socket pairs. Nothing
//! here leaves the program: no call to another service, no capability beyond the
//! notifications of the epoll instances (and `poll` calls) that watch them.
//!
//! Each has a [`Wake`]: a version word its blocked readers and writers sleep on (a futex),
//! and the notifications of whoever watches it. Every change bumps the word and signals
//! the watchers.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use prism_abi::CapSlot;
use prism_abi::link::{self, PipeHeader};
use prism_rt::{ipc, sys, thread};
use spin::Mutex;

use crate::signal::EINTR;
use crate::{EAGAIN, EINVAL, R, bytes, bytes_mut};

pub const EPIPE: i64 = 32;
/// The bit a watcher's notification is signalled with (an epoll instance's `BIT_WAKE`).
pub const BIT_WAKE: u64 = 2;

const EPOLLIN: u32 = 1;
const EPOLLOUT: u32 = 4;
const EPOLLERR: u32 = 8;
const EPOLLHUP: u32 = 0x10;
const EPOLLRDHUP: u32 = 0x2000;

/// What a pipe holds before a writer waits (Linux's default).
pub const PIPE_BYTES: usize = 64 << 10;
/// Writes of up to this many bytes go in whole or not at all (POSIX PIPE_BUF).
const PIPE_ATOMIC: usize = 4096;

pub struct Wake {
    version: AtomicU32,
    watchers: Mutex<Vec<CapSlot>>,
}

impl Wake {
    pub(crate) const fn new() -> Wake {
        Wake { version: AtomicU32::new(0), watchers: Mutex::new(Vec::new()) }
    }

    pub fn version(&self) -> u32 {
        self.version.load(Ordering::Acquire)
    }

    /// Something changed: sleepers and watchers look again.
    pub fn notify(&self) {
        self.version.fetch_add(1, Ordering::Release);
        let _ = thread::futex_wake(0, self.version.as_ptr() as u64, u32::MAX);
        for &ntf in self.watchers.lock().iter() {
            let _ = ipc::signal(ntf, BIT_WAKE);
        }
    }

    /// Sleep until the next change after `seen` was read (`timeout_us` 0: no limit), or
    /// until a signal the calling thread would take arrives (`signal.rs`): then true, and
    /// the call that sleeps returns EINTR.
    #[must_use]
    pub(crate) fn sleep(&self, seen: u32, timeout_us: u64) -> bool {
        let _asleep = crate::signal::sleeping(crate::signal::SLEEP_WAKE, self as *const Wake as u64);
        if crate::signal::waiting() {
            return true;
        }
        let _ = thread::futex_wait(&self.version, seen, timeout_us);
        crate::signal::waiting()
    }

    /// The same for a thread of the library's own, which takes no signals.
    pub(crate) fn sleep_plain(&self, seen: u32, timeout_us: u64) {
        let _ = thread::futex_wait(&self.version, seen, timeout_us);
    }

    pub fn watch(&self, ntf: CapSlot) {
        self.watchers.lock().push(ntf);
    }

    pub fn unwatch(&self, ntf: CapSlot) {
        let mut w = self.watchers.lock();
        if let Some(at) = w.iter().position(|&x| x == ntf) {
            w.swap_remove(at);
        }
    }
}

pub struct Event {
    count: Mutex<u64>,
    wake: Wake,
}

pub struct Timer {
    /// (when it next expires, uptime in microseconds, 0: not armed; its interval, 0: once)
    st: Mutex<(u64, u64)>,
    /// On the wall clock: an absolute time given to it is a wall-clock time.
    realtime: bool,
    wake: Wake,
}

pub struct Pipe {
    buf: Mutex<Bytes>,
    /// This program holds its reading end, its writing end.
    reader: AtomicBool,
    writer: AtomicBool,
    wake: Wake,
}

/// Where a pipe's bytes are: in the program, or, once a child was given an end of it, in
/// a frame every holder maps (`prism_abi::link::PipeHeader`, `proc.rs`).
enum Bytes {
    Local(VecDeque<u8>),
    Shared(Shared),
}

pub(crate) struct Shared {
    pub id: u64,
    /// The frame's capability and where it is mapped.
    pub frame: CapSlot,
    pub at: u64,
}

impl Shared {
    fn header(&self) -> &PipeHeader {
        // SAFETY: the frame's first page, mapped for as long as this lives.
        unsafe { &*(self.at as *const PipeHeader) }
    }

    /// Run `f` on the header and the ring with the pipe's lock across its holders taken.
    /// The lock word is the holder's process id: procd frees it if that process dies.
    fn locked<T>(&self, f: impl FnOnce(&PipeHeader, &mut [u8]) -> T) -> T {
        let (h, me) = (self.header(), crate::proc::pid() as u32);
        while h.lock.compare_exchange_weak(0, me, Ordering::AcqRel, Ordering::Relaxed).is_err() {
            sys::yield_now();
        }
        // SAFETY: the pages after the header, mapped writable; one holder at a time.
        let ring = unsafe { core::slice::from_raw_parts_mut((self.at + prism_abi::PAGE_SIZE) as *mut u8, SHARED_BYTES) };
        let r = f(h, ring);
        h.lock.store(0, Ordering::Release);
        r
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let _ = prism_rt::mem::unmap_from(0, self.at, link::PIPE_PAGES);
        let _ = prism_rt::cap::delete(self.frame);
    }
}

const SHARED_BYTES: usize = link::PIPE_BYTES as usize;

impl Bytes {
    fn len(&self) -> usize {
        match self {
            Bytes::Local(q) => q.len(),
            Bytes::Shared(s) => s.header().tail.load(Ordering::Acquire).wrapping_sub(s.header().head.load(Ordering::Acquire)) as usize,
        }
    }

    /// Take up to `out.len()` bytes.
    fn take(&mut self, out: &mut [u8]) -> usize {
        match self {
            Bytes::Local(q) => {
                let n = q.len().min(out.len());
                for (o, b) in out.iter_mut().zip(q.drain(..n)) {
                    *o = b;
                }
                n
            }
            Bytes::Shared(s) => s.locked(|h, ring| {
                let (head, tail) = (h.head.load(Ordering::Acquire), h.tail.load(Ordering::Acquire));
                let n = (tail.wrapping_sub(head) as usize).min(out.len());
                let at = head as usize % SHARED_BYTES;
                let first = n.min(SHARED_BYTES - at);
                out[..first].copy_from_slice(&ring[at..at + first]);
                out[first..n].copy_from_slice(&ring[..n - first]);
                h.head.store(head.wrapping_add(n as u32), Ordering::Release);
                n
            }),
        }
    }

    /// Add what fits of `data`; all of it or nothing when `whole`.
    fn put(&mut self, data: &[u8], whole: bool) -> usize {
        match self {
            Bytes::Local(q) => {
                let room = PIPE_BYTES.saturating_sub(q.len());
                let n = if whole && room < data.len() { 0 } else { room.min(data.len()) };
                q.extend(&data[..n]);
                n
            }
            Bytes::Shared(s) => s.locked(|h, ring| {
                let (head, tail) = (h.head.load(Ordering::Acquire), h.tail.load(Ordering::Acquire));
                let room = SHARED_BYTES - tail.wrapping_sub(head) as usize;
                let n = if whole && room < data.len() { 0 } else { room.min(data.len()) };
                let at = tail as usize % SHARED_BYTES;
                let first = n.min(SHARED_BYTES - at);
                ring[at..at + first].copy_from_slice(&data[..first]);
                ring[..n - first].copy_from_slice(&data[first..n]);
                h.tail.store(tail.wrapping_add(n as u32), Ordering::Release);
                n
            }),
        }
    }

    fn shared(&self) -> Option<u64> {
        match self {
            Bytes::Local(_) => None,
            Bytes::Shared(s) => Some(s.id),
        }
    }
}

/// One end of one of them, as a descriptor holds it.
#[derive(Clone)]
pub enum Obj {
    Event(Arc<Event>),
    Timer(Arc<Timer>),
    PipeRead(Arc<Pipe>),
    PipeWrite(Arc<Pipe>),
    /// One end of a socket pair: what it reads from and what it writes to.
    Pair { rx: Arc<Pipe>, tx: Arc<Pipe> },
    /// What was typed at the program's console (`tty.rs`); never a descriptor's own kind,
    /// only how a wait sees descriptors of the console.
    Console(Arc<crate::tty::Tty>),
    /// A listening stream socket with a name (`unix.rs`).
    Listener(Arc<crate::unix::Listener>),
    /// An inotify instance (`watch.rs`).
    Watch(Arc<crate::watch::Instance>),
}

impl Pipe {
    fn new() -> Arc<Pipe> {
        Arc::new(Pipe { buf: Mutex::new(Bytes::Local(VecDeque::new())), reader: AtomicBool::new(true), writer: AtomicBool::new(true), wake: Wake::new() })
    }

    /// A pipe another process shared, its frame mapped; this program holds `ends` of it.
    pub(crate) fn attached(shared: Shared, ends: u64) -> Arc<Pipe> {
        Arc::new(Pipe { buf: Mutex::new(Bytes::Shared(shared)), reader: AtomicBool::new(ends & link::END_READ != 0), writer: AtomicBool::new(ends & link::END_WRITE != 0), wake: Wake::new() })
    }

    /// The ends this program holds.
    pub(crate) fn ends(&self) -> u64 {
        (if self.reader.load(Ordering::Acquire) { link::END_READ } else { 0 }) | (if self.writer.load(Ordering::Acquire) { link::END_WRITE } else { 0 })
    }

    /// Its id as a shared pipe. A pipe of this program alone becomes one first: its bytes
    /// move into the frame `make` brings (registered with procd for the ends given).
    pub(crate) fn share(&self, make: impl FnOnce(u64) -> Result<Shared, i64>) -> Result<u64, i64> {
        let mut buf = self.buf.lock();
        if let Some(id) = buf.shared() {
            return Ok(id);
        }
        let mut shared = Bytes::Shared(make(self.ends())?);
        if let Bytes::Local(q) = &mut *buf {
            let (a, b) = q.as_slices();
            shared.put(a, false);
            shared.put(b, false);
        }
        let id = shared.shared().unwrap();
        *buf = shared;
        Ok(id)
    }

    /// Somebody can still write to it (in this program, or in another holding that end).
    fn writers(&self, buf: &Bytes) -> bool {
        match buf {
            Bytes::Local(_) => self.writer.load(Ordering::Acquire),
            Bytes::Shared(s) => s.header().writers.load(Ordering::Acquire) != 0,
        }
    }

    fn readers(&self, buf: &Bytes) -> bool {
        match buf {
            Bytes::Local(_) => self.reader.load(Ordering::Acquire),
            Bytes::Shared(s) => s.header().readers.load(Ordering::Acquire) != 0,
        }
    }

    fn writers_open(&self) -> bool {
        self.writers(&self.buf.lock())
    }

    fn readers_open(&self) -> bool {
        self.readers(&self.buf.lock())
    }

    /// Something changed: this program's sleepers and watchers, and the other holders'.
    fn changed(&self, shared: Option<u64>) {
        self.wake.notify();
        if let Some(id) = shared {
            crate::proc::pipe_wake(id);
        }
    }

    /// Another holder changed it (`proc.rs`, on procd's word).
    pub(crate) fn poke(&self) {
        self.wake.notify();
    }

    /// This program's `ends` of it are closed.
    pub(crate) fn close_ends(&self, ends: u64) {
        let mut closed = 0;
        if ends & link::END_READ != 0 && self.reader.swap(false, Ordering::AcqRel) {
            closed |= link::END_READ;
        }
        if ends & link::END_WRITE != 0 && self.writer.swap(false, Ordering::AcqRel) {
            closed |= link::END_WRITE;
        }
        let shared = self.buf.lock().shared();
        if let (Some(id), true) = (shared, closed != 0) {
            crate::proc::pipe_close(id, closed);
        }
        self.wake.notify();
    }

    fn read(&self, nonblock: bool, out: &mut [u8]) -> R {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            let seen = self.wake.version();
            let (n, open, shared) = {
                let mut buf = self.buf.lock();
                // (Asked before the bytes, so that what a writer wrote and then closed
                // after is still read.)
                let open = self.writers(&buf);
                (buf.take(out), open, buf.shared())
            };
            if n > 0 {
                self.changed(shared);
                return Ok(n as i64);
            }
            // Empty: the end of the data once nobody can write any more.
            if !open {
                return Ok(0);
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if self.wake.sleep(seen, 0) {
                return Err(EINTR);
            }
        }
    }

    fn write(&self, nonblock: bool, data: &[u8]) -> R {
        // This end was shut down for writing.
        if !self.writer.load(Ordering::Acquire) {
            return Err(EPIPE);
        }
        let mut sent = 0;
        while sent < data.len() {
            let seen = self.wake.version();
            let (took, open, shared) = {
                let mut buf = self.buf.lock();
                let open = self.readers(&buf);
                (if open { buf.put(&data[sent..], data.len() <= PIPE_ATOMIC) } else { 0 }, open, buf.shared())
            };
            // No signal exists to deliver for a write nobody will read: the error alone.
            if !open {
                return if sent > 0 { Ok(sent as i64) } else { Err(EPIPE) };
            }
            if took > 0 {
                sent += took;
                self.changed(shared);
                continue;
            }
            if nonblock {
                return if sent > 0 { Ok(sent as i64) } else { Err(EAGAIN) };
            }
            if self.wake.sleep(seen, 0) {
                return if sent > 0 { Ok(sent as i64) } else { Err(EINTR) };
            }
        }
        Ok(sent as i64)
    }

    fn readable(&self) -> bool {
        self.buf.lock().len() != 0
    }

    fn room(&self, want: usize) -> bool {
        PIPE_BYTES.saturating_sub(self.buf.lock().len()) >= want
    }
}

impl Timer {
    /// How often it expired since this was last asked; an interval timer is armed on.
    fn take(&self) -> u64 {
        let now = sys::uptime_us();
        let mut st = self.st.lock();
        let (next, interval) = *st;
        if next == 0 || now < next {
            return 0;
        }
        if interval == 0 {
            st.0 = 0;
            return 1;
        }
        let n = 1 + (now - next) / interval;
        st.0 = next + n * interval;
        n
    }

    /// `timerfd_settime(flags, new, old)` on `struct itimerspec` (interval, value; each
    /// seconds and nanoseconds).
    pub fn set(&self, flags: i64, new: i64, old: i64) -> R {
        const ABSTIME: i64 = 1;
        if flags & !ABSTIME != 0 {
            return Err(EINVAL);
        }
        // SAFETY: the C library's `struct itimerspec` (four 64-bit words).
        let b = unsafe { bytes(new, 32)? };
        let word = |i: usize| i64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        let micros = |sec: i64, nsec: i64| -> Result<u64, i64> {
            if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                return Err(EINVAL);
            }
            Ok((sec as u64).saturating_mul(1_000_000).saturating_add((nsec as u64).div_ceil(1000)))
        };
        let (interval, value) = (micros(word(0), word(1))?, micros(word(2), word(3))?);
        let now = sys::uptime_us();
        let next = if value == 0 {
            0
        } else if flags & ABSTIME != 0 {
            // A time on its clock: for the wall clock, by what the wall clock is ahead now.
            let ahead = if self.realtime { (sys::wall_ms() * 1000).saturating_sub(now) } else { 0 };
            value.saturating_sub(ahead).max(1)
        } else {
            now.saturating_add(value)
        };
        if old != 0 {
            self.get(old)?;
        }
        *self.st.lock() = (next, interval);
        self.wake.notify();
        Ok(0)
    }

    /// `timerfd_gettime`: the time until it next expires, and its interval.
    pub fn get(&self, out: i64) -> R {
        let (next, interval) = *self.st.lock();
        let left = if next == 0 { 0 } else { next.saturating_sub(sys::uptime_us()).max(1) };
        // SAFETY: the C library's `struct itimerspec`.
        let b = unsafe { bytes_mut(out, 32)? };
        for (i, v) in [interval / 1_000_000, interval % 1_000_000 * 1000, left / 1_000_000, left % 1_000_000 * 1000].into_iter().enumerate() {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        Ok(0)
    }
}

impl Obj {
    pub fn event(initial: u64) -> Obj {
        Obj::Event(Arc::new(Event { count: Mutex::new(initial), wake: Wake::new() }))
    }

    pub fn timer(realtime: bool) -> Obj {
        Obj::Timer(Arc::new(Timer { st: Mutex::new((0, 0)), realtime, wake: Wake::new() }))
    }

    /// A pipe: (its reading end, its writing end).
    pub fn pipe() -> (Obj, Obj) {
        let p = Pipe::new();
        (Obj::PipeRead(p.clone()), Obj::PipeWrite(p))
    }

    /// The ends of pipes a descriptor of this kind stands for, as a child would be handed
    /// them: (the pipe, the ends).
    pub(crate) fn pipes(&self) -> Vec<(&Arc<Pipe>, u64)> {
        match self {
            Obj::PipeRead(p) => alloc::vec![(p, link::END_READ)],
            Obj::PipeWrite(p) => alloc::vec![(p, link::END_WRITE)],
            Obj::Pair { rx, tx } => alloc::vec![(rx, link::END_READ), (tx, link::END_WRITE)],
            _ => Vec::new(),
        }
    }

    /// Ends of pipes a child was handed, as descriptors hold them.
    pub(crate) fn from_pipes(kind: u32, a: Arc<Pipe>, b: Option<Arc<Pipe>>) -> Option<Obj> {
        match (kind, b) {
            (0, _) => Some(Obj::PipeRead(a)),
            (1, _) => Some(Obj::PipeWrite(a)),
            (2, Some(tx)) => Some(Obj::Pair { rx: a, tx }),
            _ => None,
        }
    }

    /// A connected pair of stream sockets.
    pub fn pair() -> (Obj, Obj) {
        let (a, b) = (Pipe::new(), Pipe::new());
        (Obj::Pair { rx: a.clone(), tx: b.clone() }, Obj::Pair { rx: b, tx: a })
    }

    fn wakes(&self) -> [Option<&Wake>; 2] {
        match self {
            Obj::Event(e) => [Some(&e.wake), None],
            Obj::Timer(t) => [Some(&t.wake), None],
            Obj::PipeRead(p) | Obj::PipeWrite(p) => [Some(&p.wake), None],
            Obj::Pair { rx, tx } => [Some(&rx.wake), Some(&tx.wake)],
            Obj::Console(t) => [Some(&t.wake), None],
            Obj::Listener(l) => [Some(&l.wake), None],
            Obj::Watch(i) => [Some(&i.wake), None],
        }
    }

    pub fn watch(&self, ntf: CapSlot) {
        self.wakes().into_iter().flatten().for_each(|w| w.watch(ntf));
    }

    pub fn unwatch(&self, ntf: CapSlot) {
        self.wakes().into_iter().flatten().for_each(|w| w.unwatch(ntf));
    }

    /// Changes whenever anything about it changed.
    pub fn version(&self) -> u32 {
        self.wakes().into_iter().flatten().fold(0u32, |v, w| v.wrapping_add(w.version()))
    }

    /// What it is now, as epoll event bits.
    pub fn state(&self) -> u32 {
        match self {
            Obj::Event(e) => {
                let count = *e.count.lock();
                (if count != 0 { EPOLLIN } else { 0 }) | (if count < u64::MAX - 1 { EPOLLOUT } else { 0 })
            }
            Obj::Timer(t) => {
                let (next, _) = *t.st.lock();
                if next != 0 && sys::uptime_us() >= next { EPOLLIN } else { 0 }
            }
            Obj::PipeRead(p) => (if p.readable() { EPOLLIN } else { 0 }) | (if p.writers_open() { 0 } else { EPOLLHUP }),
            Obj::PipeWrite(p) => (if p.room(PIPE_ATOMIC) { EPOLLOUT } else { 0 }) | (if p.readers_open() { 0 } else { EPOLLERR }),
            Obj::Pair { rx, tx } => {
                let (peer_writes, peer_reads) = (rx.writers_open(), tx.readers_open());
                (if rx.readable() || !peer_writes { EPOLLIN } else { 0 })
                    | (if tx.room(1) { EPOLLOUT } else { 0 })
                    | (if peer_writes { 0 } else { EPOLLRDHUP })
                    | (if !peer_writes && !peer_reads { EPOLLHUP } else { 0 })
            }
            Obj::Console(t) => EPOLLOUT | (if t.readable() { EPOLLIN } else { 0 }) | (if t.closed() { EPOLLHUP } else { 0 }),
            Obj::Listener(l) => {
                if l.pending() {
                    EPOLLIN
                } else {
                    0
                }
            }
            Obj::Watch(i) => {
                if i.readable() {
                    EPOLLIN
                } else {
                    0
                }
            }
        }
    }

    /// When it will change by itself (a timer's next expiry, uptime in microseconds).
    pub fn deadline(&self) -> Option<u64> {
        match self {
            Obj::Timer(t) => Some(t.st.lock().0).filter(|&next| next != 0),
            _ => None,
        }
    }

    pub fn read(&self, nonblock: bool, out: &mut [u8]) -> R {
        match self {
            Obj::Event(e) => {
                if out.len() < 8 {
                    return Err(EINVAL);
                }
                loop {
                    let seen = e.wake.version();
                    let value = core::mem::take(&mut *e.count.lock());
                    if value != 0 {
                        out[..8].copy_from_slice(&value.to_le_bytes());
                        e.wake.notify();
                        return Ok(8);
                    }
                    if nonblock {
                        return Err(EAGAIN);
                    }
                    if e.wake.sleep(seen, 0) {
                        return Err(EINTR);
                    }
                }
            }
            Obj::Timer(t) => {
                if out.len() < 8 {
                    return Err(EINVAL);
                }
                loop {
                    let seen = t.wake.version();
                    let expired = t.take();
                    if expired != 0 {
                        out[..8].copy_from_slice(&expired.to_le_bytes());
                        return Ok(8);
                    }
                    if nonblock {
                        return Err(EAGAIN);
                    }
                    // Until it expires, or until it is set again.
                    let next = t.st.lock().0;
                    if t.wake.sleep(seen, if next == 0 { 0 } else { next.saturating_sub(sys::uptime_us()).max(1) }) {
                        return Err(EINTR);
                    }
                }
            }
            Obj::PipeRead(p) | Obj::Pair { rx: p, .. } => p.read(nonblock, out),
            Obj::Console(t) => t.read(nonblock, out),
            Obj::PipeWrite(_) => Err(crate::EBADF),
            Obj::Listener(_) => Err(EINVAL),
            Obj::Watch(i) => i.read(nonblock, out),
        }
    }

    pub fn write(&self, nonblock: bool, data: &[u8]) -> R {
        match self {
            Obj::Event(e) => {
                if data.len() < 8 {
                    return Err(EINVAL);
                }
                let add = u64::from_le_bytes(data[..8].try_into().unwrap());
                if add == u64::MAX {
                    return Err(EINVAL);
                }
                loop {
                    let seen = e.wake.version();
                    {
                        let mut c = e.count.lock();
                        if let Some(sum) = c.checked_add(add).filter(|&s| s < u64::MAX) {
                            *c = sum;
                            drop(c);
                            e.wake.notify();
                            return Ok(8);
                        }
                    }
                    if nonblock {
                        return Err(EAGAIN);
                    }
                    if e.wake.sleep(seen, 0) {
                        return Err(EINTR);
                    }
                }
            }
            Obj::Timer(_) | Obj::PipeRead(_) | Obj::Console(_) | Obj::Watch(_) => Err(crate::EBADF),
            Obj::Listener(_) => Err(EINVAL),
            Obj::PipeWrite(p) | Obj::Pair { tx: p, .. } => p.write(nonblock, data),
        }
    }

    /// `shutdown` of one end of a socket pair (0 reading, 1 writing, 2 both).
    pub fn shutdown(&self, how: i64) -> R {
        let Obj::Pair { rx, tx } = self else { return Err(crate::net::ENOTSOCK) };
        if !(0..=2).contains(&how) {
            return Err(EINVAL);
        }
        if how != 1 {
            rx.close_ends(link::END_READ);
        }
        if how != 0 {
            tx.close_ends(link::END_WRITE);
        }
        Ok(0)
    }

    /// Its last descriptor was closed.
    pub fn close(&self) {
        match self {
            // (A listener's name goes when the last holder of it does: `unix.rs`.)
            Obj::Event(_) | Obj::Timer(_) | Obj::Console(_) | Obj::Listener(_) => {}
            Obj::Watch(i) => i.close(),
            Obj::PipeRead(p) => p.close_ends(link::END_READ),
            Obj::PipeWrite(p) => p.close_ends(link::END_WRITE),
            Obj::Pair { .. } => {
                let _ = self.shutdown(2);
            }
        }
    }
}
