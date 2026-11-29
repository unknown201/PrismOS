//! Sockets and waiting for a native program (M4 of docs/proposals/2026-11-29-native-node.md):
//! TCP on the program's own network through netd, `eventfd`, and `epoll`.
//!
//! A socket call is one IPC to netd, with the bytes in the message: a receive is
//! `TCP_RECV`, a send `TCP_SEND` (up to about 950 bytes each; more goes in more calls).
//! Under linuxd the same call is a trap to linuxd and linuxd's IPC to netd.
//!
//! Waiting: an epoll instance owns one kernel notification and, once it holds a socket,
//! one watch set at netd (`TCP_WATCH`). netd lists in the set every socket of it whose
//! readiness changed and signals the notification; an eventfd in the instance signals it
//! when written, and a kernel timer signals it for a timeout. `epoll_wait` takes the
//! changed sockets with their readiness (`TCP_WATCH_TAKE`, one call for up to 59 changes),
//! remembers what each socket is, and reports from the ones that have something to
//! report. So a wait costs one call to netd plus work for what changed and what is ready;
//! sockets that are registered and idle cost nothing. Several threads may wait on one
//! instance (see `epoll_wait`).
//!
//! Edge-triggered items are reported when netd's view of them changes (readable or not,
//! writable or not, open or not): more data arriving on a socket that was readable
//! already is not a new edge, as it would be on Linux. A program that reads until EAGAIN
//! after each report, as edge-triggered programs must, is not affected.
//!
//! A blocking call on a socket (no O_NONBLOCK) waits on a notification of its own and then
//! gives the socket back to its epoll instance, if it is in one.
//!
//! Not here yet: UDP, name lookup, AF_UNIX, timerfd, pipes, `poll`/`select`, sends from a
//! frame for large buffers.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use prism_abi::{CapSlot, net as n, slots};
use prism_rt::{ipc, sys, thread};
use spin::Mutex;

use crate::fs::{Desc, Kind};
use crate::{EAGAIN, EBADF, EINVAL, EIO, EMFILE, ENOMEM, ENOSYS, R, bytes, bytes_mut, nr, with};

pub const EINPROGRESS: i64 = 115;
pub const ENOTCONN: i64 = 107;
pub const EADDRINUSE: i64 = 98;
pub const EAFNOSUPPORT: i64 = 97;
pub const ENOPROTOOPT: i64 = 92;
pub const ENOTSOCK: i64 = 88;
pub const ECONNREFUSED: i64 = 111;
pub const ECONNRESET: i64 = 104;
pub const EPIPE: i64 = 32;
pub const EEXIST: i64 = 17;
pub const ENOENT: i64 = 2;

const O_NONBLOCK: i64 = 0x800;
const O_CLOEXEC: i64 = 0x8_0000;
const AF_INET: i64 = 2;
const SOCK_STREAM: i64 = 1;

const NET: CapSlot = slots::ARG1;
/// Notification bits of an epoll instance.
const BIT_SOCKET: u64 = 1;
const BIT_WAKE: u64 = 2;
const BIT_TIMER: u64 = 4;

pub const EPOLLIN: u32 = 1;
pub const EPOLLOUT: u32 = 4;
pub const EPOLLERR: u32 = 8;
pub const EPOLLHUP: u32 = 0x10;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;

pub enum Sock {
    /// `socket()` made it; `bind` may have named a port and address.
    Fresh { port: u16, addr: u32 },
    Listener { handle: u64, port: u16, addr: u32 },
    Stream { handle: u64 },
    Event(Arc<Event>),
    Epoll(Arc<Epoll>),
}

pub struct Event {
    count: Mutex<u64>,
    /// Changes with every write and read: what a blocking read sleeps on.
    version: AtomicU32,
    /// The epoll instances it is in: written, it wakes them.
    watchers: Mutex<Vec<CapSlot>>,
}

enum Source {
    /// A connection or listener: its handle at netd.
    Socket(u64),
    Event(Arc<Event>),
}

struct Item {
    desc: Arc<Mutex<Desc>>,
    source: Source,
    events: u32,
    data: u64,
    /// What it is now, as epoll event bits: a socket's from netd's last word on it, an
    /// eventfd's asked at each wait.
    state: u32,
    /// What was last reported (edge-triggered: only a change is reported again).
    last: u32,
    disabled: bool,
}

struct Inner {
    /// The registered descriptors.
    items: BTreeMap<i64, Item>,
    /// netd handle to descriptor, for the changes netd tells by handle.
    by_handle: BTreeMap<u64, i64>,
    /// The descriptors a wait has something to report for: all a wait looks at.
    active: BTreeSet<i64>,
    /// The eventfds among the items.
    events: Vec<i64>,
    /// The watch set at netd (made with the first socket).
    set: Option<u64>,
    /// A thread is the poller (see `epoll_wait`).
    polling: bool,
    /// Where the next wait starts looking in `active`.
    cursor: i64,
}

pub struct Epoll {
    ntf: CapSlot,
    inner: Mutex<Inner>,
    /// Changes when the poller leaves: what the other waiting threads sleep on.
    turn: AtomicU32,
}

fn call(m: ipc::Message) -> Result<ipc::Reply, i64> {
    m.call(NET).map_err(|_| EIO)
}

fn handle_of(d: &Desc) -> Option<u64> {
    match &d.kind {
        Kind::Net(Sock::Stream { handle }) | Kind::Net(Sock::Listener { handle, .. }) => Some(*handle),
        _ => None,
    }
}

fn subscribe(handle: u64, ntf: CapSlot, bits: u64) {
    let _ = call(ipc::Message::new(n::TCP_SUBSCRIBE).word(handle).word(bits).cap(ntf));
}

/// The readiness of one handle (READY_*).
fn ready_one(handle: u64) -> u64 {
    call(ipc::Message::new(n::TCP_READY).word(handle)).map(|r| if r.label() == 0 { r.word(0) } else { n::READY_ERROR }).unwrap_or(n::READY_ERROR)
}

/// Sleep until `handle` shows one of `want` (or an error or the peer's close): a blocking
/// socket call. Its epoll instance, if it has one, gets it back afterwards.
fn wait_for(desc: &Arc<Mutex<Desc>>, handle: u64, want: u64) -> Result<(), i64> {
    let ntf = ipc::notification_create().map_err(|_| ENOMEM)?;
    subscribe(handle, ntf, 1);
    loop {
        if ready_one(handle) & (want | n::READY_ERROR | n::READY_FINISHED) != 0 {
            break;
        }
        let _ = ipc::wait(ntf);
    }
    let back = desc.lock().epoll;
    if let Some(set) = back {
        let _ = call(ipc::Message::new(n::TCP_WATCH_ADD).word(set).word(handle));
    }
    let _ = prism_rt::cap::delete(ntf);
    Ok(())
}

fn nonblocking(desc: &Arc<Mutex<Desc>>) -> bool {
    desc.lock().flags & O_NONBLOCK != 0
}

fn install(sock: Sock, flags: i64) -> R {
    let desc = Arc::new(Mutex::new(Desc { kind: Kind::Net(sock), flags: 2 | (flags & O_NONBLOCK), epoll: None }));
    with(|st| st.files.install(desc, flags & O_CLOEXEC != 0, 0))
}

/// (address, port) of a `sockaddr_in`.
fn sockaddr(at: i64, len: i64) -> Result<(u32, u16), i64> {
    if len < 16 {
        return Err(EINVAL);
    }
    // SAFETY: the C library's sockaddr of `len` bytes.
    let b = unsafe { bytes(at, 16)? };
    if u16::from_le_bytes([b[0], b[1]]) as i64 != AF_INET {
        return Err(EAFNOSUPPORT);
    }
    Ok((u32::from_be_bytes([b[4], b[5], b[6], b[7]]), u16::from_be_bytes([b[2], b[3]])))
}

fn put_sockaddr(at: i64, len_at: i64, addr: u32, port: u16) -> Result<(), i64> {
    if at == 0 || len_at == 0 {
        return Ok(());
    }
    // SAFETY: the C library's socklen_t and the buffer it describes.
    let room = u32::from_le_bytes(unsafe { bytes(len_at, 4)? }.try_into().unwrap()) as usize;
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&addr.to_be_bytes());
    // SAFETY: as above.
    unsafe { bytes_mut(at, room.min(16) as i64)? }.copy_from_slice(&sa[..room.min(16)]);
    // SAFETY: as above.
    unsafe { bytes_mut(len_at, 4)? }.copy_from_slice(&16u32.to_le_bytes());
    Ok(())
}

fn recv(desc: &Arc<Mutex<Desc>>, out: &mut [u8]) -> R {
    // (The descriptor's lock is let go before anything that takes it again or sleeps.)
    let event = match &desc.lock().kind {
        Kind::Net(Sock::Stream { handle }) => Err(*handle),
        Kind::Net(Sock::Event(e)) => Ok(e.clone()),
        _ => return Err(ENOTCONN),
    };
    let handle = match event {
        Ok(e) => return event_read(desc, e, out),
        Err(handle) => handle,
    };
    if out.is_empty() {
        return Ok(0);
    }
    loop {
        let r = call(ipc::Message::new(n::TCP_RECV).word(handle).word(out.len().min(n::MAX_BYTES) as u64))?;
        if r.label() != 0 {
            return Err(ECONNRESET);
        }
        let got = r.bytes_at(1, out);
        if got > 0 || r.word(0) == n::TCP_FINISHED {
            return Ok(got as i64);
        }
        if nonblocking(desc) {
            return Err(EAGAIN);
        }
        wait_for(desc, handle, n::READY_RECV)?;
    }
}

fn send(desc: &Arc<Mutex<Desc>>, data: &[u8]) -> R {
    let event = match &desc.lock().kind {
        Kind::Net(Sock::Stream { handle }) => Err(*handle),
        Kind::Net(Sock::Event(e)) => Ok(e.clone()),
        _ => return Err(ENOTCONN),
    };
    let handle = match event {
        Ok(e) => return event_write(&e, data),
        Err(handle) => handle,
    };
    let mut sent = 0;
    while sent < data.len() {
        let piece = &data[sent..(sent + n::MAX_BYTES).min(data.len())];
        let r = call(ipc::Message::new(n::TCP_SEND).word(handle).bytes(piece))?;
        if r.label() != 0 {
            return if sent > 0 { Ok(sent as i64) } else { Err(EPIPE) };
        }
        let queued = r.word(0) as usize;
        sent += queued;
        if queued == piece.len() {
            continue;
        }
        // The send buffer is full.
        if nonblocking(desc) {
            return if sent > 0 { Ok(sent as i64) } else { Err(EAGAIN) };
        }
        wait_for(desc, handle, n::READY_SEND)?;
    }
    Ok(sent as i64)
}

fn event_read(desc: &Arc<Mutex<Desc>>, e: Arc<Event>, out: &mut [u8]) -> R {
    if out.len() < 8 {
        return Err(EINVAL);
    }
    loop {
        let seen = e.version.load(Ordering::Acquire);
        let value = core::mem::take(&mut *e.count.lock());
        if value != 0 {
            out[..8].copy_from_slice(&value.to_le_bytes());
            return Ok(8);
        }
        if nonblocking(desc) {
            return Err(EAGAIN);
        }
        let _ = thread::futex_wait(&e.version, seen, 0);
    }
}

fn event_write(e: &Arc<Event>, data: &[u8]) -> R {
    if data.len() < 8 {
        return Err(EINVAL);
    }
    let add = u64::from_le_bytes(data[..8].try_into().unwrap());
    {
        let mut c = e.count.lock();
        *c = c.saturating_add(add);
    }
    e.version.fetch_add(1, Ordering::Release);
    let _ = thread::futex_wake(0, e.version.as_ptr() as u64, u32::MAX);
    for &ntf in e.watchers.lock().iter() {
        let _ = ipc::signal(ntf, BIT_WAKE);
    }
    Ok(8)
}

/// Close what a descriptor's last reference held.
pub fn close(sock: Sock) {
    match sock {
        Sock::Stream { handle } | Sock::Listener { handle, .. } => {
            let _ = call(ipc::Message::new(n::TCP_CLOSE).word(handle).word(0));
        }
        Sock::Epoll(ep) => {
            if let Ok(ep) = Arc::try_unwrap(ep) {
                if let Some(set) = ep.inner.lock().set {
                    let _ = call(ipc::Message::new(n::TCP_WATCH_CLOSE).word(set));
                }
                let _ = prism_rt::cap::delete(ep.ntf);
            }
        }
        Sock::Fresh { .. } | Sock::Event(_) => {}
    }
}

// --- epoll ------------------------------------------------------------------------------------

fn epoll_bits(bits: u64) -> u32 {
    let mut ev = 0;
    if bits & n::READY_RECV != 0 {
        ev |= EPOLLIN;
    }
    if bits & n::READY_SEND != 0 {
        ev |= EPOLLOUT;
    }
    if bits & n::READY_FINISHED != 0 {
        ev |= EPOLLIN | EPOLLRDHUP;
    }
    if bits & n::READY_ERROR != 0 {
        ev |= EPOLLERR | EPOLLHUP;
    }
    ev
}

impl Item {
    /// Whether a wait has something to report for it.
    fn wants(&self) -> bool {
        // Errors and hang-ups are reported whether asked for or not.
        let ready = self.state & (self.events | EPOLLERR | EPOLLHUP);
        !self.disabled && if self.events & EPOLLET != 0 { ready & !self.last != 0 } else { ready != 0 }
    }
}

impl Inner {
    /// What descriptor `fd` is now; it joins or leaves the items a wait looks at.
    fn update(&mut self, fd: i64, state: u32) {
        let Some(item) = self.items.get_mut(&fd) else { return };
        item.state = state;
        // Edge-triggered: what went away may be reported when it comes back.
        item.last &= state;
        if item.wants() {
            self.active.insert(fd);
        } else {
            self.active.remove(&fd);
        }
    }

    fn forget(&mut self, fd: i64) -> Option<Item> {
        let item = self.items.remove(&fd)?;
        self.active.remove(&fd);
        self.events.retain(|&e| e != fd);
        if let Source::Socket(h) = &item.source {
            self.by_handle.remove(h);
        }
        Some(item)
    }
}

impl Epoll {
    fn new(ntf: CapSlot) -> Epoll {
        Epoll {
            ntf,
            inner: Mutex::new(Inner { items: BTreeMap::new(), by_handle: BTreeMap::new(), active: BTreeSet::new(), events: Vec::new(), set: None, polling: false, cursor: 0 }),
            turn: AtomicU32::new(0),
        }
    }

    /// A descriptor leaves this instance (it is being closed; netd forgets a closed
    /// handle's set by itself).
    pub(crate) fn remove(&self, fd: i64, desc: &Arc<Mutex<Desc>>) {
        let mut g = self.inner.lock();
        if g.items.get(&fd).is_some_and(|i| Arc::ptr_eq(&i.desc, desc)) {
            g.forget(fd);
        }
    }

    /// The instance's watch set at netd, made with its first socket.
    fn set(&self) -> Result<u64, i64> {
        if let Some(set) = self.inner.lock().set {
            return Ok(set);
        }
        let r = call(ipc::Message::new(n::TCP_WATCH).word(BIT_SOCKET).cap(self.ntf))?;
        if r.label() != 0 {
            return Err(EMFILE);
        }
        let made = r.word(0);
        let mut g = self.inner.lock();
        match g.set {
            // Another thread made one meanwhile.
            Some(set) => {
                drop(g);
                let _ = call(ipc::Message::new(n::TCP_WATCH_CLOSE).word(made));
                Ok(set)
            }
            None => {
                g.set = Some(made);
                Ok(made)
            }
        }
    }
}

fn epoll_ctl(ep: &Arc<Epoll>, op: i64, fd: i64, event: i64) -> R {
    let desc = with(|st| st.files.get(fd))?;
    let (events, data) = if op == 2 {
        (0, 0)
    } else {
        // SAFETY: the C library's packed `struct epoll_event` (12 bytes).
        let e = unsafe { bytes(event, 12)? };
        (u32::from_le_bytes(e[..4].try_into().unwrap()), u64::from_le_bytes(e[4..12].try_into().unwrap()))
    };
    let known = ep.inner.lock().items.get(&fd).is_some_and(|i| Arc::ptr_eq(&i.desc, &desc));
    match (op, known) {
        // EPOLL_CTL_ADD
        (1, false) => {
            let source = match &desc.lock().kind {
                Kind::Net(Sock::Stream { handle }) | Kind::Net(Sock::Listener { handle, .. }) => Source::Socket(*handle),
                Kind::Net(Sock::Event(e)) => Source::Event(e.clone()),
                // Files are always ready on Linux too and may not be added (EPERM).
                _ => return Err(crate::EPERM),
            };
            match source {
                Source::Socket(handle) => {
                    let set = ep.set()?;
                    {
                        let mut g = ep.inner.lock();
                        g.items.insert(fd, Item { desc: desc.clone(), source: Source::Socket(handle), events, data, state: 0, last: 0, disabled: false });
                        g.by_handle.insert(handle, fd);
                    }
                    // The item is known before netd lists the handle: what it is now comes
                    // with the next take, and wakes a wait that is asleep.
                    let added = call(ipc::Message::new(n::TCP_WATCH_ADD).word(set).word(handle)).is_ok_and(|r| r.label() == 0);
                    if !added {
                        ep.inner.lock().forget(fd);
                        return Err(EBADF);
                    }
                    desc.lock().epoll = Some(set);
                }
                Source::Event(e) => {
                    e.watchers.lock().push(ep.ntf);
                    let mut g = ep.inner.lock();
                    g.items.insert(fd, Item { desc: desc.clone(), source: Source::Event(e), events, data, state: 0, last: 0, disabled: false });
                    g.events.push(fd);
                    drop(g);
                    let _ = ipc::signal(ep.ntf, BIT_WAKE);
                }
            }
            Ok(0)
        }
        (1, true) => Err(EEXIST),
        // EPOLL_CTL_MOD
        (3, true) => {
            let mut g = ep.inner.lock();
            if let Some(item) = g.items.get_mut(&fd) {
                item.events = events;
                item.data = data;
                item.last = 0;
                item.disabled = false;
                let state = item.state;
                g.update(fd, state);
            }
            drop(g);
            let _ = ipc::signal(ep.ntf, BIT_WAKE);
            Ok(0)
        }
        // EPOLL_CTL_DEL
        (2, true) => {
            let (item, set) = {
                let mut g = ep.inner.lock();
                (g.forget(fd), g.set)
            };
            match item.map(|i| i.source) {
                Some(Source::Socket(handle)) => {
                    desc.lock().epoll = None;
                    if let Some(set) = set {
                        let _ = call(ipc::Message::new(n::TCP_WATCH_REMOVE).word(set).word(handle));
                    }
                }
                Some(Source::Event(e)) => e.watchers.lock().retain(|&w| w != ep.ntf),
                None => {}
            }
            Ok(0)
        }
        (2 | 3, false) => Err(ENOENT),
        _ => Err(EINVAL),
    }
}

/// Ask netd which of the instance's sockets changed since the last time, and remember
/// what each is now. One call for up to `WATCH_PAIRS` changes, however many are registered.
fn take(ep: &Epoll) {
    let Some(set) = ep.inner.lock().set else { return };
    loop {
        let mut pairs = [(0u64, 0u64); n::WATCH_PAIRS];
        let (count, more) = match call(ipc::Message::new(n::TCP_WATCH_TAKE).word(set)) {
            Ok(r) if r.label() == 0 => {
                let count = (r.len().saturating_sub(1) / 2).min(n::WATCH_PAIRS);
                for (k, p) in pairs[..count].iter_mut().enumerate() {
                    *p = (r.word(1 + 2 * k), r.word(2 + 2 * k));
                }
                (count, r.word(0) != 0)
            }
            _ => return,
        };
        let mut g = ep.inner.lock();
        for &(handle, bits) in &pairs[..count] {
            // A handle closed or removed meanwhile is not in the map.
            if let Some(&fd) = g.by_handle.get(&handle) {
                g.update(fd, epoll_bits(bits));
            }
        }
        if !more {
            return;
        }
    }
}

/// Write up to `max` events for the items that have something to report. The search
/// starts after the last descriptor reported, so a busy low descriptor does not starve
/// the others.
fn gather(ep: &Epoll, out: i64, max: usize) -> Result<usize, i64> {
    let mut g = ep.inner.lock();
    // Eventfds are this program's own: asked here (a handful at most).
    for k in 0..g.events.len() {
        let fd = g.events[k];
        let state = match g.items.get(&fd).map(|i| &i.source) {
            Some(Source::Event(e)) => EPOLLOUT | if *e.count.lock() != 0 { EPOLLIN } else { 0 },
            _ => continue,
        };
        g.update(fd, state);
    }
    let start = g.cursor;
    let (mut from, mut wrapped, mut count) = (start, false, 0usize);
    while count < max {
        let fd = match g.active.range(from..).next().copied() {
            Some(fd) if !wrapped || fd < start => fd,
            None if !wrapped => {
                wrapped = true;
                from = i64::MIN;
                continue;
            }
            _ => break,
        };
        from = fd + 1;
        let Some(item) = g.items.get_mut(&fd) else {
            g.active.remove(&fd);
            continue;
        };
        let ready = item.state & (item.events | EPOLLERR | EPOLLHUP);
        let report = if item.events & EPOLLET != 0 { ready & !item.last } else { ready };
        item.last = ready;
        if report != 0 {
            // SAFETY: the C library's array of `max` packed epoll events.
            let slot = unsafe { bytes_mut(out + count as i64 * 12, 12)? };
            slot[..4].copy_from_slice(&report.to_le_bytes());
            slot[4..].copy_from_slice(&item.data.to_le_bytes());
            count += 1;
            if item.events & EPOLLONESHOT != 0 {
                item.disabled = true;
            }
        }
        if !item.wants() {
            g.active.remove(&fd);
        }
    }
    g.cursor = from;
    Ok(count)
}

/// Several threads may wait on one instance. One of them at a time is the poller: it asks
/// netd and sleeps on the instance's notification. The others sleep on `turn` until the
/// poller leaves with its events and wakes one of them to poll next, which finds what the
/// first left over (more ready than it had room for) without sleeping.
fn epoll_wait(ep: &Arc<Epoll>, out: i64, max: i64, timeout_ms: i64) -> R {
    if max <= 0 {
        return Err(EINVAL);
    }
    let max = max as usize;
    let deadline = (timeout_ms > 0).then(|| sys::uptime_us() + timeout_ms as u64 * 1000);
    loop {
        let seen = ep.turn.load(Ordering::Acquire);
        let mine = {
            let mut g = ep.inner.lock();
            !core::mem::replace(&mut g.polling, true)
        };
        if !mine {
            // What the poller has learnt so far, for a caller that will not wait.
            if timeout_ms == 0 {
                return gather(ep, out, max).map(|c| c as i64);
            }
            let left = match deadline {
                Some(d) => match d.checked_sub(sys::uptime_us()) {
                    Some(left) if left > 0 => left,
                    _ => return gather(ep, out, max).map(|c| c as i64),
                },
                None => 0,
            };
            let _ = thread::futex_wait(&ep.turn, seen, left);
            continue;
        }
        let result = (|| {
            loop {
                take(ep);
                let count = gather(ep, out, max)?;
                if count > 0 || timeout_ms == 0 {
                    return Ok(count as i64);
                }
                if let Some(d) = deadline {
                    let now = sys::uptime_us();
                    if now >= d {
                        return Ok(0);
                    }
                    let _ = ipc::timer_set(ep.ntf, (d - now).div_ceil(1000), BIT_TIMER);
                }
                let _ = ipc::wait(ep.ntf);
            }
        })();
        ep.inner.lock().polling = false;
        ep.turn.fetch_add(1, Ordering::Release);
        let _ = thread::futex_wake(0, ep.turn.as_ptr() as u64, 1);
        return result;
    }
}

// --- the calls --------------------------------------------------------------------------------

/// A call on a socket, an eventfd or an epoll instance: Some(result). None: not one of
/// ours (a file's `read`, say), for the file layer.
pub fn try_call(num: i64, a: [i64; 6]) -> Option<R> {
    match num {
        nr::SOCKET => Some(if a[0] != AF_INET {
            Err(EAFNOSUPPORT)
        } else if a[1] & 0xf != SOCK_STREAM {
            // Datagram sockets are not done yet.
            Err(ENOSYS)
        } else {
            install(Sock::Fresh { port: 0, addr: 0 }, a[1])
        }),
        nr::EVENTFD2 => Some(install(Sock::Event(Arc::new(Event { count: Mutex::new(a[0] as u32 as u64), version: AtomicU32::new(0), watchers: Mutex::new(Vec::new()) })), a[1])),
        nr::EPOLL_CREATE1 => Some(match ipc::notification_create() {
            Ok(ntf) => install(Sock::Epoll(Arc::new(Epoll::new(ntf))), a[0]),
            Err(_) => Err(EMFILE),
        }),
        nr::READ | nr::WRITE | nr::RECVFROM | nr::SENDTO | nr::BIND | nr::LISTEN | nr::ACCEPT | nr::ACCEPT4 | nr::CONNECT | nr::SHUTDOWN
        | nr::GETSOCKNAME | nr::GETPEERNAME | nr::SETSOCKOPT | nr::GETSOCKOPT | nr::EPOLL_CTL | nr::EPOLL_WAIT | nr::EPOLL_PWAIT => {
            let desc = match with(|st| st.files.get(a[0])) {
                Ok(d) => d,
                Err(_) => return if matches!(num, nr::READ | nr::WRITE) { None } else { Some(Err(EBADF)) },
            };
            if !matches!(desc.lock().kind, Kind::Net(_)) {
                return if matches!(num, nr::READ | nr::WRITE) { None } else { Some(Err(ENOTSOCK)) };
            }
            Some(on(num, a, &desc))
        }
        _ => None,
    }
}

fn on(num: i64, a: [i64; 6], desc: &Arc<Mutex<Desc>>) -> R {
    match num {
        // SAFETY (here and below): the C library's buffers for the call.
        nr::READ | nr::RECVFROM => recv(desc, unsafe { bytes_mut(a[1], a[2])? }),
        nr::WRITE | nr::SENDTO => send(desc, unsafe { bytes(a[1], a[2])? }),
        nr::BIND => {
            let (addr, port) = sockaddr(a[1], a[2])?;
            match &mut desc.lock().kind {
                Kind::Net(Sock::Fresh { port: p, addr: ad }) => {
                    *p = port;
                    *ad = addr;
                    Ok(0)
                }
                _ => Err(EINVAL),
            }
        }
        nr::LISTEN => {
            let mut d = desc.lock();
            let Kind::Net(Sock::Fresh { port, addr }) = d.kind else { return Err(EINVAL) };
            let backlog = a[1].clamp(1, 4096) as u64;
            let r = call(ipc::Message::new(n::TCP_LISTEN).word(port as u64).word(backlog.min(8)).word(addr as u64).word(backlog))?;
            match r.label() {
                0 => {
                    d.kind = Kind::Net(Sock::Listener { handle: r.word(0), port, addr });
                    Ok(0)
                }
                // A program without a network of its own may connect out but not listen.
                3 => Err(crate::EACCES),
                _ => Err(EADDRINUSE),
            }
        }
        nr::ACCEPT | nr::ACCEPT4 => {
            let Kind::Net(Sock::Listener { handle, .. }) = desc.lock().kind else { return Err(EINVAL) };
            loop {
                let r = call(ipc::Message::new(n::TCP_ACCEPT).word(handle))?;
                match r.label() {
                    0 => {
                        put_sockaddr(a[1], a[2], r.word(1) as u32, r.word(2) as u16)?;
                        return install(Sock::Stream { handle: r.word(0) }, if num == nr::ACCEPT4 { a[3] } else { 0 });
                    }
                    2 if nonblocking(desc) => return Err(EAGAIN),
                    2 => wait_for(desc, handle, n::READY_RECV)?,
                    _ => return Err(EINVAL),
                }
            }
        }
        nr::CONNECT => {
            let (addr, port) = sockaddr(a[1], a[2])?;
            let handle = {
                let mut d = desc.lock();
                if !matches!(d.kind, Kind::Net(Sock::Fresh { .. })) {
                    return Err(EINVAL);
                }
                let r = call(ipc::Message::new(n::TCP_CONNECT).word(addr as u64).word(port as u64))?;
                match r.label() {
                    0 => {}
                    n::E_LIMIT => return Err(EMFILE),
                    _ => return Err(crate::EACCES),
                }
                d.kind = Kind::Net(Sock::Stream { handle: r.word(0) });
                r.word(0)
            };
            if nonblocking(desc) {
                return Err(EINPROGRESS);
            }
            wait_for(desc, handle, n::READY_OPEN | n::READY_SEND)?;
            if ready_one(handle) & n::READY_ERROR != 0 { Err(ECONNREFUSED) } else { Ok(0) }
        }
        nr::SHUTDOWN => match desc.lock().kind {
            Kind::Net(Sock::Stream { handle }) => call(ipc::Message::new(n::TCP_SHUTDOWN).word(handle)).map(|_| 0),
            _ => Err(ENOTCONN),
        },
        nr::GETSOCKNAME | nr::GETPEERNAME => {
            let handle = match desc.lock().kind {
                Kind::Net(Sock::Stream { handle }) => handle,
                Kind::Net(Sock::Listener { port, addr, .. }) | Kind::Net(Sock::Fresh { port, addr }) if num == nr::GETSOCKNAME => {
                    put_sockaddr(a[1], a[2], addr, port)?;
                    return Ok(0);
                }
                _ => return Err(ENOTCONN),
            };
            let r = call(ipc::Message::new(n::TCP_INFO).word(handle))?;
            if r.label() != 0 {
                return Err(ENOTCONN);
            }
            let (addr, port) = if num == nr::GETSOCKNAME { (r.word(1), r.word(2)) } else { (r.word(3), r.word(4)) };
            put_sockaddr(a[1], a[2], addr as u32, port as u16)?;
            Ok(0)
        }
        nr::SETSOCKOPT => {
            const SOL_SOCKET: i64 = 1;
            const SO_REUSEADDR: i64 = 2;
            const IPPROTO_TCP: i64 = 6;
            const TCP_NODELAY: i64 = 1;
            // SAFETY: the C library's option value.
            let on = a[4] >= 4 && i32::from_le_bytes(unsafe { bytes(a[3], 4)? }.try_into().unwrap()) != 0;
            match (a[1], a[2]) {
                // netd holds no port back after a listener is closed: what the option asks
                // for is how it behaves anyway.
                (SOL_SOCKET, SO_REUSEADDR) => Ok(0),
                (IPPROTO_TCP, TCP_NODELAY) => match handle_of(&desc.lock()) {
                    Some(h) => call(ipc::Message::new(n::TCP_NODELAY).word(h).word(on as u64)).map(|_| 0),
                    None => Err(EINVAL),
                },
                _ => Err(ENOPROTOOPT),
            }
        }
        nr::GETSOCKOPT => {
            const SOL_SOCKET: i64 = 1;
            const SO_ERROR: i64 = 4;
            match (a[1], a[2], handle_of(&desc.lock())) {
                // A connect's outcome, as a non-blocking program asks for it.
                (SOL_SOCKET, SO_ERROR, Some(h)) => {
                    let err = if ready_one(h) & n::READY_ERROR != 0 { ECONNREFUSED as i32 } else { 0 };
                    // SAFETY: the C library's int and socklen_t.
                    unsafe { bytes_mut(a[3], 4)? }.copy_from_slice(&err.to_le_bytes());
                    unsafe { bytes_mut(a[4], 4)? }.copy_from_slice(&4u32.to_le_bytes());
                    Ok(0)
                }
                _ => Err(ENOPROTOOPT),
            }
        }
        nr::EPOLL_CTL | nr::EPOLL_WAIT | nr::EPOLL_PWAIT => {
            let ep = match &desc.lock().kind {
                Kind::Net(Sock::Epoll(ep)) => ep.clone(),
                _ => return Err(EINVAL),
            };
            if num == nr::EPOLL_CTL { epoll_ctl(&ep, a[1], a[2], a[3]) } else { epoll_wait(&ep, a[1], a[2], a[3]) }
        }
        _ => Err(ENOSYS),
    }
}
