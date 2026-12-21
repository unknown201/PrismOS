//! Sockets and waiting for a native program (M4 of docs/proposals/2026-11-29-native-node.md):
//! TCP and UDP on the program's own network through netd, the descriptors of the
//! program's own waitable things (`local.rs`: eventfd, timerfd, pipes, socket pairs),
//! `epoll` and `poll`.
//!
//! A TCP call is one IPC to netd, with the bytes in the message: a receive is `TCP_RECV`,
//! a send `TCP_SEND` (up to about 950 bytes each); more than that crosses in a 64 KiB
//! frame both share for the call (`TCP_RECV_FRAME`, `TCP_SEND_FRAME`), as linuxd's do. A datagram
//! goes through a page this program shares with netd for the call. Under linuxd the same
//! call is a trap to linuxd and linuxd's IPC to netd.
//!
//! Waiting: an epoll instance owns one kernel notification and, once it holds a TCP
//! socket, one watch set at netd (`TCP_WATCH`). netd lists in the set every socket of it
//! whose readiness changed and signals the notification; the program's own things signal
//! it when they change, a UDP socket when a datagram arrives, and a kernel timer for a
//! timeout or a timerfd's expiry. `epoll_wait` takes the changed sockets with their
//! readiness (`TCP_WATCH_TAKE`, one call for up to 59 changes), remembers what each socket
//! is, and reports from the ones that have something to report. So a wait costs one call
//! to netd plus work for what changed and what is ready; TCP sockets that are registered
//! and idle cost nothing. The program's own things in the instance are asked at each wait
//! (no call), a UDP socket when it was signalled or was readable (one call each).
//! Several threads may wait on one instance (see `epoll_wait`).
//!
//! Edge-triggered TCP items are reported when netd's view of them changes (readable or
//! not, writable or not, open or not): more data arriving on a socket that was readable
//! already is not a new edge, as it would be on Linux. A program that reads until EAGAIN
//! after each report, as edge-triggered programs must, is not affected: a receive that
//! emptied the socket (EAGAIN, or fewer bytes than it asked for) and a send that filled
//! it say so to the instance (`drained`), so that what comes next is reported even when
//! netd's view went away and came back between two waits (nginx reads once, takes a short
//! count as "empty" and waits for the next edge).
//!
//! `poll`, and a blocking call on a socket (no O_NONBLOCK), wait on a notification of
//! their own: each socket is subscribed to it for the call and given back to its epoll
//! instance afterwards, if it is in one.
//!
//! The console is waited on like the program's own things (`tty.rs`).
//!
//! Not here yet: `select`, `sendmsg`/`recvmsg`, AF_UNIX sockets with names, IPv6, sends
//! from a frame for large buffers. A blocking UDP send into a full buffer retries every
//! millisecond (netd has no signal for room in a UDP socket).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use prism_abi::{CapSlot, net as n, slots};
use prism_rt::{ipc, mem, sys, thread};
use spin::Mutex;

use crate::fs::{Desc, Kind};
use crate::local::{BIT_WAKE, EPIPE, Obj};
use crate::{EAGAIN, EBADF, EINVAL, EIO, EMFILE, ENOMEM, ENOSYS, R, bytes, bytes_mut, nr, with};

pub const EINPROGRESS: i64 = 115;
pub const ENOTCONN: i64 = 107;
pub const ENETUNREACH: i64 = 101;
pub const EADDRINUSE: i64 = 98;
pub const EAFNOSUPPORT: i64 = 97;
pub const EOPNOTSUPP: i64 = 95;
pub const ENOPROTOOPT: i64 = 92;
pub const EMSGSIZE: i64 = 90;
pub const EDESTADDRREQ: i64 = 89;
pub const ENOTSOCK: i64 = 88;
pub const ECONNREFUSED: i64 = 111;
pub const EISCONN: i64 = 106;
pub const EALREADY: i64 = 114;
pub const ECONNRESET: i64 = 104;
pub const EEXIST: i64 = 17;
pub const ENOENT: i64 = 2;

const O_WRONLY: i64 = 1;
const O_RDWR: i64 = 2;
const O_NONBLOCK: i64 = 0x800;
const O_CLOEXEC: i64 = 0x8_0000;
const AF_UNIX: i64 = 1;
const AF_INET: i64 = 2;
const SOCK_STREAM: i64 = 1;
const SOCK_DGRAM: i64 = 2;

const NET: CapSlot = slots::ARG1;
/// Notification bits of an epoll instance (and of a `poll` call).
const BIT_SOCKET: u64 = 1;
const BIT_TIMER: u64 = 4;
const BIT_UDP: u64 = 8;

pub const EPOLLIN: u32 = 1;
pub const EPOLLOUT: u32 = 4;
pub const EPOLLERR: u32 = 8;
pub const EPOLLHUP: u32 = 0x10;
pub const EPOLLNVAL: u32 = 0x20;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;

pub enum Sock {
    /// `socket(SOCK_STREAM)` made it; `bind` may have named a port and address.
    /// `share`: a token every process has that this socket was passed to before it
    /// listened (0: none was). They listen on one listener (`TCP_LISTEN`).
    Fresh { port: u16, addr: u32, share: u64 },
    Listener { handle: u64, port: u16, addr: u32 },
    Stream { handle: u64 },
    Udp(Udp),
    /// An eventfd, a timerfd, an end of a pipe or of a socket pair, a listening socket
    /// with a name.
    Local(Obj),
    /// `socket(AF_UNIX, SOCK_STREAM)` made it; `bind` may have given it a name.
    Unix(Option<Arc<crate::unix::Listener>>),
    Epoll(Arc<Epoll>),
}

/// A datagram socket: bound at netd by `bind`, or to a port netd picks when it first
/// sends or is first waited on.
pub struct Udp {
    handle: Option<u64>,
    port: u16,
    addr: u32,
    /// `connect`: where a plain `send` goes and the only source `recv` takes from.
    peer: Option<(u32, u16)>,
}

/// What an item of an epoll instance (or of a `poll` call) is.
#[derive(Clone)]
enum Source {
    /// A connection or listener: its handle at netd.
    Tcp(u64),
    Udp(u64),
    Local(Obj),
    /// A file, a folder, the console: never waits.
    Always,
    /// A stream socket that neither listens nor is connected yet: writable and hung up,
    /// as Linux shows one, until `listen` or `connect` makes it what it will be (`rebind`).
    Unbound,
}

struct Item {
    desc: Arc<Mutex<Desc>>,
    source: Source,
    events: u32,
    data: u64,
    /// What it is now, as epoll event bits: a TCP socket's from netd's last word on it,
    /// the others' asked at a wait.
    state: u32,
    /// What was last reported (edge-triggered: only a change is reported again).
    last: u32,
    /// One of the program's own things: its version when it was last looked at.
    seen: u32,
    disabled: bool,
}

struct Inner {
    /// The registered descriptors.
    items: BTreeMap<i64, Item>,
    /// netd handle to descriptor, for the changes netd tells by handle.
    by_handle: BTreeMap<u64, i64>,
    /// The descriptors a wait has something to report for: all a wait looks at.
    active: BTreeSet<i64>,
    /// The program's own things among the items, and the UDP sockets.
    locals: Vec<i64>,
    udp: Vec<i64>,
    /// A UDP socket of the instance was signalled (or added): all of them are asked.
    udp_dirty: bool,
    /// The watch set at netd (made with the first TCP socket).
    set: Option<u64>,
    /// A thread is the poller (see `epoll_wait`).
    polling: bool,
    /// Where the next wait starts looking in `active`.
    cursor: i64,
    /// In a forked child: what the parent's instance watched, not yet watched here
    /// (descriptor, events, data, and what the descriptor was at the fork). Made items
    /// by this process's first `epoll_ctl` or `epoll_wait` on the instance (`settle`).
    inherited: Vec<(i64, u32, u64, Arc<Mutex<Desc>>)>,
}

pub struct Epoll {
    ntf: CapSlot,
    inner: Mutex<Inner>,
    /// Changes when the poller leaves: what the other waiting threads sleep on.
    turn: AtomicU32,
}

/// What `wait_ready` is given and fills: a descriptor, what it is, the bits asked of it
/// and what it shows of them.
type Waited = (Arc<Mutex<Desc>>, Source, u32, u32);

fn call(m: ipc::Message) -> Result<ipc::Reply, i64> {
    if cfg!(feature = "stats") {
        let (label, start) = (m.label(), crate::stats::now());
        let r = m.call(NET).map_err(|_| EIO);
        crate::stats::sent(label, crate::stats::now() - start);
        return r;
    }
    m.call(NET).map_err(|_| EIO)
}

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

/// The readiness of one TCP handle (READY_*).
fn ready_one(handle: u64) -> u64 {
    call(ipc::Message::new(n::TCP_READY).word(handle)).map(|r| if r.label() == 0 { r.word(0) } else { n::READY_ERROR }).unwrap_or(n::READY_ERROR)
}

/// What a UDP socket is, as epoll bits (it can always be written to, in this view: a
/// full send buffer shows as EAGAIN at the send).
fn udp_state(handle: u64) -> u32 {
    match call(ipc::Message::new(n::UDP_INFO).word(handle)) {
        Ok(r) if r.label() == 0 => EPOLLOUT | if r.word(0) & n::READY_RECV != 0 { EPOLLIN } else { 0 },
        _ => EPOLLERR,
    }
}

fn source_state(source: &Source) -> u32 {
    match source {
        Source::Tcp(h) => epoll_bits(ready_one(*h)),
        Source::Udp(h) => udp_state(*h),
        Source::Local(o) => o.state(),
        Source::Always => EPOLLIN | EPOLLOUT,
        Source::Unbound => EPOLLOUT | EPOLLHUP,
    }
}

/// What a descriptor is to a wait. A datagram socket is bound now if it was not.
fn source_of(desc: &Arc<Mutex<Desc>>) -> Result<Source, i64> {
    let mut d = desc.lock();
    Ok(match &mut d.kind {
        Kind::Net(Sock::Stream { handle }) | Kind::Net(Sock::Listener { handle, .. }) => Source::Tcp(*handle),
        Kind::Net(Sock::Udp(u)) => Source::Udp(udp_open(u)?),
        Kind::Net(Sock::Local(o)) => Source::Local(o.clone()),
        Kind::Net(Sock::Fresh { .. }) | Kind::Net(Sock::Unix(_)) => Source::Unbound,
        // An epoll instance in another.
        Kind::Net(Sock::Epoll(_)) => return Err(EINVAL),
        // The console: readable when something was typed (a line, in canonical mode).
        Kind::Console => Source::Local(Obj::Console(crate::tty::tty())),
        _ => Source::Always,
    })
}

// --- waiting outside an epoll instance ------------------------------------------------------

/// What each item is now, of what was asked of it (errors and hang-ups always count);
/// how many have something.
fn look(items: &mut [Waited]) -> usize {
    let mut count = 0;
    for (_, source, want, got) in items.iter_mut() {
        *got = source_state(source) & (*want | EPOLLERR | EPOLLHUP);
        count += (*got != 0) as usize;
    }
    count
}

/// Sleep until one of `items` shows one of the bits asked of it, or for `timeout_us`
/// (None: no limit). The number that have something is returned. This is `poll`, and what
/// a blocking socket call sleeps in.
fn wait_ready(items: &mut [Waited], timeout_us: Option<u64>) -> Result<usize, i64> {
    let count = look(items);
    if count > 0 || timeout_us == Some(0) {
        return Ok(count);
    }
    let ntf = ipc::notification_create().map_err(|_| ENOMEM)?;
    let me = maker();
    // A listener may have several waiters (the workers of a server that forked, threads
    // in `accept`): a subscription is one a socket, so each waits with a watch set of
    // its own for the call, of which netd wakes one in turn for a connection.
    let mut sets: Vec<u64> = Vec::new();
    for (desc, source, ..) in items.iter() {
        match source {
            Source::Tcp(h) if matches!(desc.lock().kind, Kind::Net(Sock::Listener { .. })) => {
                match call(ipc::Message::new(n::TCP_WATCH).word(BIT_SOCKET).cap(ntf)).ok().filter(|r| r.label() == 0).map(|r| r.word(0)) {
                    Some(set) => {
                        let _ = call(ipc::Message::new(n::TCP_WATCH_ADD).word(set).word(*h));
                        sets.push(set);
                    }
                    // (The network has no set left: alone at the listener this is as good.)
                    None => drop(call(ipc::Message::new(n::TCP_SUBSCRIBE).word(*h).word(BIT_SOCKET).cap(ntf))),
                }
            }
            Source::Tcp(h) => drop(call(ipc::Message::new(n::TCP_SUBSCRIBE).word(*h).word(BIT_SOCKET).cap(ntf))),
            Source::Udp(h) => drop(call(ipc::Message::new(n::UDP_SUBSCRIBE).word(*h).word(BIT_UDP).word(me).cap(ntf))),
            Source::Local(o) => o.watch(ntf),
            Source::Always | Source::Unbound => {}
        }
    }
    let deadline = timeout_us.map(|t| sys::uptime_us().saturating_add(t));
    let mut interrupted = false;
    let count = loop {
        let count = look(items);
        if count > 0 {
            break count;
        }
        // The call's own limit, or a timerfd among the items expiring.
        let wake = items.iter().filter_map(|(_, s, ..)| if let Source::Local(o) = s { o.deadline() } else { None }).chain(deadline).min();
        if let Some(at) = wake {
            let now = sys::uptime_us();
            if deadline.is_some_and(|d| now >= d) {
                break 0;
            }
            if now >= at {
                continue;
            }
            let _ = ipc::timer_set(ntf, (at - now).div_ceil(1000), BIT_TIMER);
        }
        // A signal for this thread signals the notification: the wait ends with EINTR.
        let _asleep = crate::signal::sleeping(crate::signal::SLEEP_NTF, ntf as u64);
        if crate::signal::waiting() {
            interrupted = true;
            break 0;
        }
        let _ = ipc::wait(ntf);
    };
    for set in sets {
        let _ = call(ipc::Message::new(n::TCP_WATCH_CLOSE).word(set));
    }
    // Each goes back to the epoll instance it is in.
    for (desc, source, ..) in items.iter() {
        let back = desc.lock().epoll.as_ref().and_then(|w| w.upgrade());
        match source {
            Source::Tcp(h) => {
                if let Some(set) = back.and_then(|ep| ep.inner.lock().set) {
                    let _ = call(ipc::Message::new(n::TCP_WATCH_ADD).word(set).word(*h));
                }
            }
            Source::Udp(h) => {
                if let Some(ep) = back {
                    let _ = call(ipc::Message::new(n::UDP_SUBSCRIBE).word(*h).word(BIT_UDP).word(me).cap(ep.ntf));
                    let _ = ipc::signal(ep.ntf, BIT_UDP);
                }
            }
            Source::Local(o) => o.unwatch(ntf),
            Source::Always | Source::Unbound => {}
        }
    }
    let _ = prism_rt::cap::delete(ntf);
    if interrupted { Err(crate::signal::EINTR) } else { Ok(count) }
}

/// Sleep until `desc` shows one of `want` (epoll bits), an error or a hang-up; no longer
/// than the descriptor's receive or send timeout (SO_RCVTIMEO, SO_SNDTIMEO): then EAGAIN.
fn wait_for(desc: &Arc<Mutex<Desc>>, source: Source, want: u32) -> Result<(), i64> {
    let limit = desc.lock().timeouts[(want & EPOLLOUT != 0) as usize];
    match wait_ready(&mut [(desc.clone(), source, want, 0)], (limit != 0).then_some(limit))? {
        0 => Err(EAGAIN),
        _ => Ok(()),
    }
}

/// A read or write of one of the program's own things, with the descriptor's timeout.
fn local_io(desc: &Arc<Mutex<Desc>>, o: &Obj, want: u32, mut io: impl FnMut(bool) -> R) -> R {
    let limit = desc.lock().timeouts[(want & EPOLLOUT != 0) as usize];
    if nonblocking(desc) || limit == 0 {
        return io(nonblocking(desc));
    }
    let deadline = sys::uptime_us().saturating_add(limit);
    loop {
        match io(true) {
            Err(EAGAIN) => {
                let left = deadline.saturating_sub(sys::uptime_us());
                if left == 0 || wait_ready(&mut [(desc.clone(), Source::Local(o.clone()), want, 0)], Some(left))? == 0 {
                    return Err(EAGAIN);
                }
            }
            r => return r,
        }
    }
}

/// The path in a `sockaddr_un`, absolute.
fn unix_path(at: i64, len: i64) -> Result<alloc::string::String, i64> {
    if !(3..=110).contains(&len) {
        return Err(EINVAL);
    }
    // SAFETY: the C library's sockaddr of `len` bytes.
    let b = unsafe { bytes(at, len)? };
    if u16::from_le_bytes([b[0], b[1]]) as i64 != AF_UNIX {
        return Err(EAFNOSUPPORT);
    }
    let name = &b[2..];
    let name = &name[..name.iter().position(|c| *c == 0).unwrap_or(name.len())];
    // (An abstract name starts with a NUL: not done.)
    let name = core::str::from_utf8(name).ok().filter(|n| !n.is_empty()).ok_or(EINVAL)?;
    Ok(with(|st| crate::fs::absolute(st.files.cwd(), name)))
}

/// An address for a socket that has none to tell (a stream socket of AF_UNIX).
fn put_unix_unnamed(at: i64, len_at: i64) -> Result<(), i64> {
    if at == 0 || len_at == 0 {
        return Ok(());
    }
    // SAFETY: the C library's socklen_t and the buffer it describes.
    let room = u32::from_le_bytes(unsafe { bytes(len_at, 4)? }.try_into().unwrap()) as usize;
    // SAFETY: as above.
    unsafe { bytes_mut(at, room.min(2) as i64)? }.copy_from_slice(&(AF_UNIX as u16).to_le_bytes()[..room.min(2)]);
    // SAFETY: as above.
    unsafe { bytes_mut(len_at, 4)? }.copy_from_slice(&2u32.to_le_bytes());
    Ok(())
}

/// `poll(fds, count, timeout)` on `struct pollfd` (descriptor, events, returned events).
fn poll(fds: i64, count: i64, timeout_us: Option<u64>) -> R {
    if !(0..=1024).contains(&count) {
        return Err(EINVAL);
    }
    // SAFETY: the C library's array of `count` pollfd (8 bytes each).
    let raw = unsafe { bytes_mut(fds, count * 8)? };
    let mut items: Vec<Waited> = Vec::new();
    // Where each item's answer goes; a descriptor that is not open is answered at once.
    let mut slots: Vec<usize> = Vec::new();
    let mut invalid = 0;
    for (k, p) in raw.chunks_exact_mut(8).enumerate() {
        let fd = i32::from_le_bytes(p[..4].try_into().unwrap());
        let events = u16::from_le_bytes(p[4..6].try_into().unwrap()) as u32;
        p[6..8].fill(0);
        if fd < 0 {
            continue;
        }
        match with(|st| st.files.get(fd as i64)).and_then(|desc| source_of(&desc).map(|s| (desc, s))) {
            Ok((desc, source)) => {
                items.push((desc, source, events, 0));
                slots.push(k);
            }
            Err(_) => {
                p[6..8].copy_from_slice(&(EPOLLNVAL as u16).to_le_bytes());
                invalid += 1;
            }
        }
    }
    let ready = wait_ready(&mut items, if invalid > 0 { Some(0) } else { timeout_us })?;
    for ((.., got), &k) in items.iter().zip(&slots) {
        raw[k * 8 + 6..k * 8 + 8].copy_from_slice(&(*got as u16).to_le_bytes());
    }
    Ok((ready + invalid) as i64)
}

// --- descriptors ------------------------------------------------------------------------------

fn nonblocking(desc: &Arc<Mutex<Desc>>) -> bool {
    desc.lock().flags & O_NONBLOCK != 0 || (NO_WAITS.load(Ordering::Relaxed) != 0 && NO_WAIT.lock().contains(&crate::thread::tid()))
}

/// The threads inside a `recv` or `send` that said MSG_DONTWAIT: such a call does not
/// wait, whatever its descriptor says (`NoWait`).
static NO_WAIT: Mutex<Vec<i64>> = Mutex::new(Vec::new());
static NO_WAITS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

struct NoWait;

impl NoWait {
    fn new() -> NoWait {
        NO_WAIT.lock().push(crate::thread::tid());
        NO_WAITS.fetch_add(1, Ordering::Relaxed);
        NoWait
    }
}

impl Drop for NoWait {
    fn drop(&mut self) {
        let mut g = NO_WAIT.lock();
        let me = crate::thread::tid();
        if let Some(k) = g.iter().position(|&t| t == me) {
            g.swap_remove(k);
        }
        NO_WAITS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A new descriptor for `sock`: `access` is its O_ access mode, `flags` may hold
/// O_NONBLOCK and O_CLOEXEC (the SOCK_ and EFD_ flags have the same values).
fn install(sock: Sock, access: i64, flags: i64) -> R {
    let desc = Arc::new(Mutex::new(Desc { kind: Kind::Net(sock), flags: access | (flags & O_NONBLOCK), epoll: None, timeouts: [0; 2], tcp: crate::fs::TcpOptions::NEW }));
    with(|st| st.files.install(desc, flags & O_CLOEXEC != 0, 0))
}

/// SO_KEEPALIVE as set on a descriptor, for netd's connection `handle`: a probe after
/// `idle` seconds of silence (and each `idle` seconds again: netd has one interval), the
/// connection given up when the peer has been silent for the idle time and `count`
/// probes `interval` apart, as on Linux.
fn keepalive(handle: u64, options: &crate::fs::TcpOptions) -> R {
    let (idle, limit) = if options.keepalive {
        (options.idle as u64 * 1000, (options.idle as u64 + options.interval as u64 * options.count as u64) * 1000)
    } else {
        (0, 0)
    };
    match call(ipc::Message::new(n::TCP_KEEPALIVE).word(handle).word(idle).word(limit))?.label() {
        0 => Ok(0),
        _ => Err(EINVAL),
    }
}

/// A connection was made for a descriptor (connect, accept): what was set on the
/// descriptor before goes to netd now. (Nothing is said for the defaults.)
fn tcp_options(handle: u64, options: &crate::fs::TcpOptions) {
    if options.nodelay {
        let _ = call(ipc::Message::new(n::TCP_NODELAY).word(handle).word(1));
    }
    if options.keepalive {
        let _ = keepalive(handle, options);
    }
}

/// Two descriptors at once (a pipe, a socket pair), written to the C library's `int[2]`.
fn install_two(a: Sock, b: Sock, access: (i64, i64), flags: i64, out: i64) -> R {
    // SAFETY: the C library's array of two ints.
    let out = unsafe { bytes_mut(out, 8)? };
    let first = install(a, access.0, flags)?;
    let second = match install(b, access.1, flags) {
        Ok(fd) => fd,
        Err(e) => {
            let _ = with(|st| crate::fs::call(&mut st.files, nr::CLOSE, [first, 0, 0, 0, 0, 0]));
            return Err(e);
        }
    };
    out[..4].copy_from_slice(&(first as i32).to_le_bytes());
    out[4..].copy_from_slice(&(second as i32).to_le_bytes());
    Ok(0)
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

// --- TCP --------------------------------------------------------------------------------------

/// Edge-triggered: the socket was just seen empty (`bits` = EPOLLIN) or full (EPOLLOUT),
/// so the next time it is readable or writable is an edge to report, whatever was
/// reported before.
fn drained(desc: &Arc<Mutex<Desc>>, handle: u64, bits: u32) {
    let ep = desc.lock().epoll.as_ref().and_then(|w| w.upgrade());
    let Some(ep) = ep else { return };
    let mut g = ep.inner.lock();
    let Some(&fd) = g.by_handle.get(&handle) else { return };
    let Some(item) = g.items.get_mut(&fd) else { return };
    if item.events & EPOLLET == 0 || item.last & bits == 0 {
        return;
    }
    item.last &= !bits;
    // (Its state is netd's last word and may be stale here: the next wait takes the
    // change before it reports.)
    if item.wants() {
        g.active.insert(fd);
    }
}

/// `recv(MSG_PEEK)`: what is there, left in the socket (at most one message's worth).
fn tcp_peek(desc: &Arc<Mutex<Desc>>, handle: u64, out: &mut [u8]) -> R {
    if out.is_empty() {
        return Ok(0);
    }
    loop {
        let r = call(ipc::Message::new(n::TCP_RECV).word(handle).word(out.len().min(n::MAX_BYTES) as u64).word(1))?;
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
        wait_for(desc, Source::Tcp(handle), EPOLLIN)?;
    }
}

fn tcp_recv(desc: &Arc<Mutex<Desc>>, handle: u64, out: &mut [u8]) -> R {
    if out.is_empty() {
        return Ok(0);
    }
    loop {
        // Room for more than one message carries: everything netd holds, up to 64 KiB, in
        // one call through the bulk frame (a small amount still comes in the reply).
        let bulk = if out.len() > n::MAX_BYTES { tcp_bulk(|frame, bytes| {
            let want = out.len().min(TCP_BULK_BYTES);
            let r = call(ipc::Message::new(n::TCP_RECV_FRAME).word(handle).word(want as u64).word(0).word(0).word(1).cap(frame))?;
            if r.label() != 0 {
                return Err(ECONNRESET);
            }
            let got = (r.word(1) as usize).min(want);
            if r.len() > 2 {
                if r.bytes_at(2, &mut out[..got]) != got {
                    return Err(EIO);
                }
            } else {
                out[..got].copy_from_slice(&bytes[..got]);
            }
            Ok((got, r.word(0) & 0xff))
        }) } else { None };
        let asked = if bulk.is_some() { out.len().min(TCP_BULK_BYTES) } else { out.len().min(n::MAX_BYTES) };
        let (got, state) = match bulk {
            Some(r) => r?,
            None => {
                let r = call(ipc::Message::new(n::TCP_RECV).word(handle).word(out.len().min(n::MAX_BYTES) as u64))?;
                if r.label() != 0 {
                    return Err(ECONNRESET);
                }
                (r.bytes_at(1, out), r.word(0))
            }
        };
        if got > 0 || state == n::TCP_FINISHED {
            // Fewer than asked for: that was all of it.
            if state != n::TCP_FINISHED && got < asked {
                drained(desc, handle, EPOLLIN | EPOLLRDHUP);
            }
            return Ok(got as i64);
        }
        drained(desc, handle, EPOLLIN | EPOLLRDHUP);
        if nonblocking(desc) {
            return Err(EAGAIN);
        }
        wait_for(desc, Source::Tcp(handle), EPOLLIN)?;
    }
}

fn tcp_send(desc: &Arc<Mutex<Desc>>, handle: u64, data: &[u8]) -> R {
    let mut sent = 0;
    while sent < data.len() {
        // More than a few messages' worth goes through the bulk frame, 64 KiB a call (one
        // message carries about 950 bytes: an 8 KiB answer took nine calls to netd, each
        // with a pass of its stack).
        let left = data.len() - sent;
        let bulk = if left > 4 * n::MAX_BYTES { tcp_bulk(|frame, bytes| {
            let piece = left.min(TCP_BULK_BYTES);
            bytes[..piece].copy_from_slice(&data[sent..sent + piece]);
            let r = call(ipc::Message::new(n::TCP_SEND_FRAME).word(handle).word(piece as u64).word(0).cap(frame))?;
            Ok((r.label(), r.word(0) as usize, piece))
        }) } else { None };
        let (label, queued, piece) = match bulk {
            Some(r) => r?,
            None => {
                let piece = &data[sent..(sent + n::MAX_BYTES).min(data.len())];
                let r = call(ipc::Message::new(n::TCP_SEND).word(handle).bytes(piece))?;
                (r.label(), r.word(0) as usize, piece.len())
            }
        };
        if label != 0 {
            return if sent > 0 { Ok(sent as i64) } else { Err(EPIPE) };
        }
        let queued = queued.min(piece);
        sent += queued;
        if queued == piece {
            continue;
        }
        // The send buffer is full.
        drained(desc, handle, EPOLLOUT);
        if nonblocking(desc) {
            return if sent > 0 { Ok(sent as i64) } else { Err(EAGAIN) };
        }
        wait_for(desc, Source::Tcp(handle), EPOLLOUT)?;
    }
    Ok(sent as i64)
}

// --- UDP --------------------------------------------------------------------------------------

/// The frame large TCP reads and writes cross to netd in (`TCP_RECV_FRAME`,
/// `TCP_SEND_FRAME`): one for the program. A thread that finds it taken by another sends
/// or receives in messages instead (None), so no call waits for it.
const TCP_BULK_BYTES: usize = 64 << 10;
static TCP_BULK: Mutex<Option<(CapSlot, u64)>> = Mutex::new(None);

fn tcp_bulk<T>(f: impl FnOnce(CapSlot, &mut [u8]) -> Result<T, i64>) -> Option<Result<T, i64>> {
    let mut bulk = TCP_BULK.try_lock()?;
    let (frame, at) = match *bulk {
        Some(b) => b,
        None => *bulk.insert(mem::alloc_mapped((TCP_BULK_BYTES / 4096) as u64).ok()?),
    };
    // SAFETY: 64 KiB of ours, mapped readable and writable for the program's life; the
    // lock makes this the only reference.
    Some(f(frame, unsafe { core::slice::from_raw_parts_mut(at as *mut u8, TCP_BULK_BYTES) }))
}

/// The page datagrams cross to netd in: one for the program, taken for each call.
static BULK: Mutex<Option<(CapSlot, u64)>> = Mutex::new(None);

fn with_bulk<T>(f: impl FnOnce(CapSlot, &mut [u8]) -> Result<T, i64>) -> Result<T, i64> {
    let mut bulk = BULK.lock();
    let (frame, at) = match *bulk {
        Some(b) => b,
        None => *bulk.insert(mem::alloc_mapped(1).map_err(|_| ENOMEM)?),
    };
    // SAFETY: one page of ours, mapped readable and writable for the program's life; the
    // lock makes this the only reference.
    f(frame, unsafe { core::slice::from_raw_parts_mut(at as *mut u8, 4096) })
}

/// The socket's handle at netd: bound now, to the port `bind` named or one netd picks.
fn udp_open(u: &mut Udp) -> Result<u64, i64> {
    if let Some(h) = u.handle {
        return Ok(h);
    }
    let me = maker();
    let r = call(ipc::Message::new(n::UDP_OPEN).word(u.port as u64).word(u.addr as u64).word(me))?;
    match r.label() {
        0 => {}
        1 => return Err(EADDRINUSE),
        // A program without a network of its own may send from a port netd picks, no more.
        3 => return Err(crate::EACCES),
        n::E_LIMIT => return Err(EMFILE),
        _ => return Err(ENETUNREACH),
    }
    u.handle = Some(r.word(0));
    u.port = r.word(1) as u16;
    Ok(r.word(0))
}

fn udp_of(desc: &Arc<Mutex<Desc>>) -> Result<(u64, Option<(u32, u16)>), i64> {
    match &mut desc.lock().kind {
        Kind::Net(Sock::Udp(u)) => Ok((udp_open(u)?, u.peer)),
        _ => Err(ENOTSOCK),
    }
}

fn udp_send(desc: &Arc<Mutex<Desc>>, data: &[u8], to: Option<(u32, u16)>) -> R {
    let (handle, peer) = udp_of(desc)?;
    let (addr, port) = to.or(peer).ok_or(EDESTADDRREQ)?;
    if data.len() > n::UDP_MAX_BYTES {
        return Err(EMSGSIZE);
    }
    if port == 0 {
        return Err(EINVAL);
    }
    loop {
        let label = with_bulk(|frame, page| {
            page[..data.len()].copy_from_slice(data);
            let r = call(ipc::Message::new(n::UDP_SENDTO).word(handle).word(addr as u64).word(port as u64).word(data.len() as u64).word(0).cap(frame))?;
            Ok(r.label())
        })?;
        match label {
            0 => return Ok(data.len() as i64),
            2 if nonblocking(desc) => return Err(EAGAIN),
            2 => crate::thread::sleep_us(1000),
            _ => return Err(ENETUNREACH),
        }
    }
}

/// One datagram into `out` (a longer one is cut, as on Linux); its source is written to
/// the sockaddr at `from` if there is one.
fn udp_recv(desc: &Arc<Mutex<Desc>>, out: &mut [u8], from: (i64, i64)) -> R {
    let (handle, peer) = udp_of(desc)?;
    loop {
        let got = with_bulk(|frame, page| {
            let r = call(ipc::Message::new(n::UDP_RECVFROM).word(handle).word(4096).word(0).cap(frame))?;
            match r.label() {
                0 => {
                    let len = (r.word(2) as usize).min(out.len()).min(4096);
                    let (addr, port) = (r.word(0) as u32, r.word(1) as u16);
                    out[..len].copy_from_slice(&page[..len]);
                    Ok(Some((len, addr, port)))
                }
                2 => Ok(None),
                _ => Err(EBADF),
            }
        })?;
        match got {
            // A connected socket takes datagrams from its peer only.
            Some((_, addr, port)) if peer.is_some_and(|p| p != (addr, port)) => continue,
            Some((len, addr, port)) => {
                put_sockaddr(from.0, from.1, addr, port)?;
                return Ok(len as i64);
            }
            None if nonblocking(desc) => return Err(EAGAIN),
            None => wait_for(desc, Source::Udp(handle), EPOLLIN)?,
        }
    }
}

/// The TCP sockets this process inherited from its parent (their handles at netd): it
/// is one of their holders, and says which when it closes one (`net::TCP_HOLD`).
static INHERITED: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// In a forked child (`fork.rs`): the frames data crosses to netd in are its parent's
/// (it gets its own at first use), and what it holds of its parent's sockets is said by
/// its start block, read after this.
pub(crate) fn after_fork() {
    // SAFETY: the one thread of a new process; a lock its copy shows held is nobody's.
    unsafe {
        TCP_BULK.force_unlock();
        BULK.force_unlock();
        INHERITED.force_unlock();
    }
    *TCP_BULK.lock() = None;
    *BULK.lock() = None;
    INHERITED.lock().clear();
}

/// A socket a parent handed over (`proc.rs`): a connection, or a listener with its port
/// and address.
pub(crate) fn inherited(handle: u64, listener: Option<(u16, u32)>) -> Sock {
    INHERITED.lock().push(handle);
    match listener {
        Some((port, addr)) => Sock::Listener { handle, port, addr },
        None => Sock::Stream { handle },
    }
}

/// A bound socket that is passed on before it listens: its token, made now if it has
/// none (0: this process does not know who it is, and nothing is shared).
pub(crate) fn share_of(sock: &mut Sock) -> Option<(u16, u32, u64)> {
    static NEXT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
    let Sock::Fresh { port, addr, share } = sock else { return None };
    if *share == 0 {
        let me = maker();
        if me != 0 {
            *share = me << 24 | NEXT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) & 0xff_ffff;
        }
    }
    Some((*port, *addr, *share))
}

/// A datagram socket that goes to another process: (handle, peer, port, address). It is
/// bound now if it was not.
pub(crate) fn udp_passed(sock: &mut Sock) -> Option<Result<[u64; 4], i64>> {
    let Sock::Udp(u) = sock else { return None };
    Some(udp_open(u).map(|h| [h, u.peer.map_or(0, |(a, p)| 1 << 63 | (a as u64) << 16 | p as u64), u.port as u64, u.addr as u64]))
}

/// A datagram socket another process passed: this process holds it too.
pub(crate) fn udp_taken(handle: u64, peer: u64, port: u16, addr: u32) -> Sock {
    INHERITED.lock().push(handle | n::HOLD_UDP);
    Sock::Udp(Udp { handle: Some(handle), port, addr, peer: (peer >> 63 != 0).then_some(((peer >> 16) as u32, peer as u16)) })
}

/// What a child is told of a TCP socket: (handle, its port and address if it listens).
pub(crate) fn tcp_of(sock: &Sock) -> Option<(u64, Option<(u16, u32)>)> {
    match sock {
        Sock::Stream { handle } => Some((*handle, None)),
        Sock::Listener { handle, port, addr } => Some((*handle, Some((*port, *addr)))),
        _ => None,
    }
}

/// This process, as netd is told with every socket it makes, so that netd closes them when
/// procd says the process has ended, however it ended (0: a program without a link to
/// procd does not know its id; its sockets go with its workload's interface).
/// (Asked before a request is put together: finding the id out is a request itself,
/// and a thread has one message buffer.)
fn maker() -> u64 {
    if crate::proc::linked() { crate::proc::real() } else { 0 }
}

/// Close what a descriptor's last reference held.
pub fn close(sock: Sock) {
    match sock {
        Sock::Stream { handle } | Sock::Listener { handle, .. } => {
            // (A socket several processes hold closes at netd with its last holder.)
            let mut held = INHERITED.lock();
            let me = match held.iter().position(|h| *h == handle) {
                Some(at) => {
                    held.swap_remove(at);
                    crate::proc::real()
                }
                None => 0,
            };
            drop(held);
            let _ = call(ipc::Message::new(n::TCP_CLOSE).word(handle).word(0).word(me));
        }
        Sock::Udp(Udp { handle: Some(handle), .. }) => {
            let mut held = INHERITED.lock();
            let me = match held.iter().position(|h| *h == handle | n::HOLD_UDP) {
                Some(at) => {
                    held.swap_remove(at);
                    crate::proc::real()
                }
                None => 0,
            };
            drop(held);
            let _ = call(ipc::Message::new(n::UDP_CLOSE).word(handle).word(me));
        }
        Sock::Local(o) => o.close(),
        Sock::Epoll(ep) => {
            if let Ok(ep) = Arc::try_unwrap(ep) {
                let inner = ep.inner.into_inner();
                if let Some(set) = inner.set {
                    let _ = call(ipc::Message::new(n::TCP_WATCH_CLOSE).word(set));
                }
                for item in inner.items.values() {
                    if let Source::Local(o) = &item.source {
                        o.unwatch(ep.ntf);
                    }
                }
                let _ = prism_rt::cap::delete(ep.ntf);
            }
        }
        // (A name that was bound goes with the listener: `unix.rs`.)
        Sock::Fresh { .. } | Sock::Udp(_) | Sock::Unix(_) => {}
    }
}

/// The first DNS server the program's network was told (its DHCP lease), or None: what
/// `/etc/resolv.conf` reads as when the store has no such file.
pub fn dns_server() -> Option<u32> {
    match ipc::Message::new(n::INFO).call(NET) {
        Ok(r) if r.label() == 0 && r.len() > n::INFO_DNS && r.word(n::INFO_DNS) != 0 => Some(r.word(n::INFO_DNS) as u32),
        _ => None,
    }
}

// --- epoll ------------------------------------------------------------------------------------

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
        match &item.source {
            Source::Tcp(h) => drop(self.by_handle.remove(h)),
            Source::Udp(_) => self.udp.retain(|&e| e != fd),
            Source::Local(_) => self.locals.retain(|&e| e != fd),
            Source::Always | Source::Unbound => {}
        }
        Some(item)
    }
}

impl Epoll {
    fn new(ntf: CapSlot) -> Epoll {
        Epoll {
            ntf,
            inner: Mutex::new(Inner {
                items: BTreeMap::new(),
                by_handle: BTreeMap::new(),
                active: BTreeSet::new(),
                locals: Vec::new(),
                udp: Vec::new(),
                udp_dirty: false,
                set: None,
                polling: false,
                cursor: 0,
                inherited: Vec::new(),
            }),
            turn: AtomicU32::new(0),
        }
    }

    /// A descriptor leaves this instance (it is being closed; netd forgets a closed
    /// handle's set by itself).
    pub(crate) fn remove(&self, fd: i64, desc: &Arc<Mutex<Desc>>) {
        let mut g = self.inner.lock();
        if g.items.get(&fd).is_some_and(|i| Arc::ptr_eq(&i.desc, desc))
            && let Some(Item { source: Source::Local(o), .. }) = g.forget(fd)
        {
            o.unwatch(self.ntf);
        }
    }

    /// The instance's watch set at netd, made with its first TCP socket.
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

/// In a forked child: what its parent's socket-like thing `old` (as the child's copy of
/// the parent's memory shows it) is here, for the kinds a start block does not describe.
/// An epoll instance comes back empty (`epoll_refill` after the other descriptors exist).
pub(crate) fn again(old: &Sock) -> Option<Sock> {
    match old {
        Sock::Local(obj) => obj.again().map(Sock::Local),
        Sock::Unix(None) => Some(Sock::Unix(None)),
        Sock::Unix(Some(l)) => crate::unix::again(l).map(|l| Sock::Unix(Some(l))),
        Sock::Epoll(_) => ipc::notification_create().ok().map(|ntf| Sock::Epoll(Arc::new(Epoll::new(ntf)))),
        _ => None,
    }
}

/// In a forked child: the instance `new` watches what its parent's instance `old`
/// watched, of the descriptors the child has (`files`), with the same events and data.
/// A copy from here on: the two do not see each other's `epoll_ctl`.
///
/// Not at once: when the child first uses the instance (`settle`). A child that never
/// waits on it must not stand among the waiters of its parent's sockets: netd wakes one
/// of a listener's watchers for a connection, and a server whose children close their
/// copies and leave the accepting to it (PostgreSQL's postmaster) would wait for its
/// turn, as would one whose children have not closed them yet.
pub(crate) fn epoll_refill(new: &Arc<Mutex<Desc>>, old: &Arc<Mutex<Desc>>, files: &crate::fs::Files) {
    // SAFETY: `old` is a copy of the parent's memory that nothing else here uses; a lock
    // it shows held was held by a thread of the parent.
    unsafe { old.force_unlock() };
    let (Kind::Net(Sock::Epoll(ep)), Kind::Net(Sock::Epoll(was))) = (&new.lock().kind, &old.lock().kind) else { return };
    let (ep, was) = (ep.clone(), was.clone());
    // SAFETY: as above.
    unsafe { was.inner.force_unlock() };
    // (The parent's own list of what it had not settled yet is the child's too.)
    let mut items: Vec<(i64, u32, u64)> = was.inner.lock().items.iter().map(|(fd, i)| (*fd, i.events, i.data)).collect();
    items.extend(was.inner.lock().inherited.iter().map(|(fd, events, data, _)| (*fd, *events, *data)));
    let mut g = ep.inner.lock();
    for (fd, events, data) in items {
        let Ok(desc) = files.get(fd) else { continue };
        g.inherited.push((fd, events, data, desc));
    }
}

/// The first use of an instance in a forked child: what it inherited becomes its items,
/// for the descriptors that are still what they were at the fork.
fn settle(ep: &Arc<Epoll>) {
    let inherited = {
        let mut g = ep.inner.lock();
        if g.inherited.is_empty() {
            return;
        }
        core::mem::take(&mut g.inherited)
    };
    for (fd, events, data, was) in inherited {
        let Ok(desc) = with(|st| st.files.get(fd)) else { continue };
        if Arc::ptr_eq(&desc, &was) && !ep.inner.lock().items.contains_key(&fd) && attach(ep, fd, &desc, events, data).is_ok() {
            desc.lock().epoll = Some(Arc::downgrade(ep));
        }
    }
}

/// Make `fd` (open on `desc`) an item of the instance: what `EPOLL_CTL_ADD` does, and
/// `rebind` again when a socket has become a listener or a connection.
fn attach(ep: &Arc<Epoll>, fd: i64, desc: &Arc<Mutex<Desc>>, events: u32, data: u64) -> Result<(), i64> {
    let source = match source_of(desc)? {
        // Files are always ready on Linux too and may not be added (EPERM).
        Source::Always => return Err(crate::EPERM),
        s => s,
    };
    let set = if matches!(source, Source::Tcp(_)) { Some(ep.set()?) } else { None };
    {
        let mut g = ep.inner.lock();
        g.items.insert(fd, Item { desc: desc.clone(), source: source.clone(), events, data, state: 0, last: 0, seen: 0, disabled: false });
        match &source {
            Source::Tcp(h) => drop(g.by_handle.insert(*h, fd)),
            Source::Udp(_) => {
                g.udp.push(fd);
                g.udp_dirty = true;
            }
            Source::Local(_) => g.locals.push(fd),
            Source::Always => {}
            Source::Unbound => g.update(fd, source_state(&source)),
        }
    }
    // The item is known before anything can be said about it: what it is now
    // comes with the next wait, and a wait that is asleep is woken for it.
    let me = maker();
    let added = match &source {
        Source::Tcp(h) => call(ipc::Message::new(n::TCP_WATCH_ADD).word(set.unwrap_or(0)).word(*h)).is_ok_and(|r| r.label() == 0),
        Source::Udp(h) => call(ipc::Message::new(n::UDP_SUBSCRIBE).word(*h).word(BIT_UDP).word(me).cap(ep.ntf)).is_ok_and(|r| r.label() == 0),
        Source::Local(o) => {
            o.watch(ep.ntf);
            true
        }
        Source::Always | Source::Unbound => true,
    };
    if !added {
        ep.inner.lock().forget(fd);
        return Err(EBADF);
    }
    Ok(())
}

/// `listen` or `connect` was called on a socket: an epoll instance that watches it waits
/// from now on for what it has become.
fn rebind(desc: &Arc<Mutex<Desc>>) {
    let Some(ep) = desc.lock().epoll.as_ref().and_then(|w| w.upgrade()) else { return };
    let fds: Vec<i64> = ep.inner.lock().items.iter().filter(|(_, i)| Arc::ptr_eq(&i.desc, desc) && matches!(i.source, Source::Unbound)).map(|(fd, _)| *fd).collect();
    for fd in fds {
        let Some(item) = ep.inner.lock().forget(fd) else { continue };
        if matches!(source_of(desc), Ok(Source::Unbound)) || attach(&ep, fd, desc, item.events, item.data).is_err() {
            // Still neither (the call failed), or it cannot be watched: as it was.
            let mut g = ep.inner.lock();
            g.items.insert(fd, item);
            g.update(fd, source_state(&Source::Unbound));
        }
    }
    let _ = ipc::signal(ep.ntf, BIT_WAKE);
}

fn epoll_ctl(ep: &Arc<Epoll>, op: i64, fd: i64, event: i64) -> R {
    settle(ep);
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
            attach(ep, fd, &desc, events, data)?;
            desc.lock().epoll = Some(Arc::downgrade(ep));
            let _ = ipc::signal(ep.ntf, BIT_WAKE);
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
            desc.lock().epoll = None;
            match item.map(|i| i.source) {
                Some(Source::Tcp(handle)) => {
                    if let Some(set) = set {
                        let _ = call(ipc::Message::new(n::TCP_WATCH_REMOVE).word(set).word(handle));
                    }
                }
                Some(Source::Local(o)) => o.unwatch(ep.ntf),
                // A datagram socket's subscription stays at netd until the next one
                // replaces it; a signal for it finds nothing to report.
                Some(Source::Udp(_)) | Some(Source::Always) | Some(Source::Unbound) | None => {}
            }
            Ok(0)
        }
        (2 | 3, false) => Err(ENOENT),
        _ => Err(EINVAL),
    }
}

/// Ask netd which of the instance's TCP sockets changed since the last time, and remember
/// what each is now: one call for up to `WATCH_PAIRS` changes, however many are
/// registered. Before that the UDP sockets that were signalled or were readable, one call
/// each.
fn take(ep: &Epoll) {
    let mut udp: Vec<(i64, u64)> = Vec::new();
    let set = {
        let mut g = ep.inner.lock();
        let dirty = core::mem::take(&mut g.udp_dirty);
        for k in 0..g.udp.len() {
            let fd = g.udp[k];
            if let Some(Item { source: Source::Udp(h), state, .. }) = g.items.get(&fd)
                && (dirty || state & EPOLLIN != 0)
            {
                udp.push((fd, *h));
            }
        }
        g.set
    };
    for (fd, handle) in udp {
        let state = udp_state(handle);
        ep.inner.lock().update(fd, state);
    }
    let Some(set) = set else { return };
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

/// Write up to `max` events for the items that have something to report, and tell when
/// the first timerfd among the items expires. The search starts after the last
/// descriptor reported, so a busy low descriptor does not starve the others.
fn gather(ep: &Epoll, out: i64, max: usize) -> Result<(usize, Option<u64>), i64> {
    let mut g = ep.inner.lock();
    // The program's own things are asked here (no call; a handful at most).
    let mut expiry: Option<u64> = None;
    for k in 0..g.locals.len() {
        let fd = g.locals[k];
        let Some(item) = g.items.get_mut(&fd) else { continue };
        let Source::Local(o) = &item.source else { continue };
        let (state, version, deadline) = (o.state(), o.version(), o.deadline());
        // Anything that happened to it since is an edge, as on Linux.
        if version != item.seen {
            item.seen = version;
            item.last = 0;
        }
        if let Some(d) = deadline.filter(|_| state & EPOLLIN == 0) {
            expiry = Some(expiry.map_or(d, |e| e.min(d)));
        }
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
    Ok((count, expiry))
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
    settle(ep);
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
                return gather(ep, out, max).map(|c| c.0 as i64);
            }
            let left = match deadline {
                Some(d) => match d.checked_sub(sys::uptime_us()) {
                    Some(left) if left > 0 => left,
                    _ => return gather(ep, out, max).map(|c| c.0 as i64),
                },
                None => 0,
            };
            let _asleep = crate::signal::sleeping(crate::signal::SLEEP_FUTEX, ep.turn.as_ptr() as u64);
            if crate::signal::waiting() {
                return Err(crate::signal::EINTR);
            }
            let _ = thread::futex_wait(&ep.turn, seen, left);
            continue;
        }
        let result = (|| {
            loop {
                take(ep);
                let (count, expiry) = gather(ep, out, max)?;
                if count > 0 || timeout_ms == 0 {
                    return Ok(count as i64);
                }
                // The call's own limit, or a timerfd of the instance expiring.
                if let Some(at) = expiry.into_iter().chain(deadline).min() {
                    let now = sys::uptime_us();
                    if deadline.is_some_and(|d| now >= d) {
                        return Ok(0);
                    }
                    if now >= at {
                        continue;
                    }
                    let _ = ipc::timer_set(ep.ntf, (at - now).div_ceil(1000), BIT_TIMER);
                }
                let _asleep = crate::signal::sleeping(crate::signal::SLEEP_NTF, ep.ntf as u64);
                if crate::signal::waiting() {
                    return Err(crate::signal::EINTR);
                }
                let asleep = crate::stats::now();
                if ipc::wait(ep.ntf).is_ok_and(|bits| bits & BIT_UDP != 0) {
                    ep.inner.lock().udp_dirty = true;
                }
                if cfg!(feature = "stats") {
                    crate::stats::slept(crate::stats::now() - asleep);
                }
            }
        })();
        ep.inner.lock().polling = false;
        ep.turn.fetch_add(1, Ordering::Release);
        let _ = thread::futex_wake(0, ep.turn.as_ptr() as u64, 1);
        return result;
    }
}

// --- the calls --------------------------------------------------------------------------------

/// A `struct timespec` as microseconds (None: a null pointer, no limit).
fn timespec_us(at: i64) -> Result<Option<u64>, i64> {
    if at == 0 {
        return Ok(None);
    }
    // SAFETY: the C library's `struct timespec`.
    let t = unsafe { bytes(at, 16)? };
    let (sec, nsec) = (i64::from_le_bytes(t[..8].try_into().unwrap()), i64::from_le_bytes(t[8..].try_into().unwrap()));
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(EINVAL);
    }
    Ok(Some((sec as u64).saturating_mul(1_000_000).saturating_add((nsec as u64).div_ceil(1000))))
}

/// A call on a socket, one of the program's own waitable things or an epoll instance:
/// Some(result). None: not one of ours (a file's `read`, say), for the file layer.
pub fn try_call(num: i64, a: [i64; 6]) -> Option<R> {
    match num {
        nr::SOCKET => Some(match (a[0], a[1] & 0xf) {
            (AF_INET, SOCK_STREAM) => install(Sock::Fresh { port: 0, addr: 0, share: 0 }, O_RDWR, a[1]),
            (AF_INET, SOCK_DGRAM) => install(Sock::Udp(Udp { handle: None, port: 0, addr: 0, peer: None }), O_RDWR, a[1]),
            (AF_INET, _) => Err(EINVAL),
            (AF_UNIX, SOCK_STREAM) => install(Sock::Unix(None), O_RDWR, a[1]),
            // Datagram sockets of AF_UNIX are not done.
            (AF_UNIX, _) => Err(EOPNOTSUPP),
            // IPv6 is not carried by netd.
            _ => Err(EAFNOSUPPORT),
        }),
        nr::SOCKETPAIR => Some(match (a[0], a[1] & 0xf) {
            (AF_UNIX, SOCK_STREAM) => {
                let (x, y) = Obj::pair();
                install_two(Sock::Local(x), Sock::Local(y), (O_RDWR, O_RDWR), a[1], a[3])
            }
            (AF_UNIX, _) => Err(EOPNOTSUPP),
            _ => Err(EAFNOSUPPORT),
        }),
        nr::PIPE | nr::PIPE2 => Some({
            let flags = if num == nr::PIPE2 { a[1] } else { 0 };
            if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
                // O_DIRECT (packet mode) and anything else.
                Err(EINVAL)
            } else {
                let (r, w) = Obj::pipe();
                install_two(Sock::Local(r), Sock::Local(w), (0, O_WRONLY), flags, a[0])
            }
        }),
        // EFD_SEMAPHORE (1) is not done.
        nr::EVENTFD2 if a[1] & !(O_NONBLOCK | O_CLOEXEC) != 0 => Some(Err(EINVAL)),
        nr::EVENTFD2 => Some(install(Sock::Local(Obj::event(a[0] as u32 as u64)), O_RDWR, a[1])),
        nr::INOTIFY_INIT | nr::INOTIFY_INIT1 => {
            let flags = if num == nr::INOTIFY_INIT { 0 } else { a[0] };
            Some(if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 { Err(EINVAL) } else { crate::watch::Instance::new().and_then(|i| install(Sock::Local(Obj::Watch(i)), 0, flags)) })
        }
        nr::TIMERFD_CREATE => Some(match a[0] {
            _ if a[1] & !(O_NONBLOCK | O_CLOEXEC) != 0 => Err(EINVAL),
            // CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_BOOTTIME: all run on the uptime
            // counter; the first takes absolute times as wall-clock times.
            0 | 1 | 7 => install(Sock::Local(Obj::timer(a[0] == 0)), O_RDWR, a[1]),
            _ => Err(EINVAL),
        }),
        nr::EPOLL_CREATE1 => Some(match ipc::notification_create() {
            Ok(ntf) => install(Sock::Epoll(Arc::new(Epoll::new(ntf))), O_RDWR, a[0]),
            Err(_) => Err(EMFILE),
        }),
        // Its timeout is an int of milliseconds; negative: no limit.
        nr::POLL => Some(poll(a[0], a[1], (a[2] as i32 >= 0).then(|| a[2] as i32 as u64 * 1000))),
        nr::PPOLL => Some(timespec_us(a[2]).and_then(|t| poll(a[0], a[1], t))),
        nr::READ | nr::WRITE | nr::RECVFROM | nr::SENDTO | nr::BIND | nr::LISTEN | nr::ACCEPT | nr::ACCEPT4 | nr::CONNECT | nr::SHUTDOWN
        | nr::GETSOCKNAME | nr::GETPEERNAME | nr::SETSOCKOPT | nr::GETSOCKOPT | nr::EPOLL_CTL | nr::EPOLL_WAIT | nr::EPOLL_PWAIT
        | nr::TIMERFD_SETTIME | nr::TIMERFD_GETTIME => {
            let desc = match with(|st| st.files.get(a[0])) {
                Ok(d) => d,
                Err(_) => return if matches!(num, nr::READ | nr::WRITE) { None } else { Some(Err(EBADF)) },
            };
            // A read of the console sleeps until something is typed: not under the file
            // layer's lock.
            if num == nr::READ && matches!(desc.lock().kind, Kind::Console) {
                // SAFETY: the C library's buffer for the call.
                return Some(unsafe { bytes_mut(a[1], a[2]) }.and_then(|out| crate::tty::tty().read(nonblocking(&desc), out)));
            }
            if !matches!(desc.lock().kind, Kind::Net(_)) {
                return match num {
                    nr::READ | nr::WRITE => None,
                    nr::EPOLL_CTL | nr::EPOLL_WAIT | nr::EPOLL_PWAIT | nr::TIMERFD_SETTIME | nr::TIMERFD_GETTIME => Some(Err(EINVAL)),
                    _ => Some(Err(ENOTSOCK)),
                };
            }
            Some(on(num, a, &desc))
        }
        // `select` (a `struct timeval`) and `pselect6` (a `struct timespec`, and a signal
        // mask for the wait): `poll` on the descriptors the three sets name.
        nr::SELECT => Some(
            (|| {
                let limit = match a[4] {
                    0 => None,
                    // SAFETY: the C library's `struct timeval`.
                    at => Some(unsafe { bytes(at, 16) }.and_then(|t| {
                        let (sec, usec) = (i64::from_le_bytes(t[..8].try_into().unwrap()), i64::from_le_bytes(t[8..].try_into().unwrap()));
                        if sec < 0 || usec < 0 { Err(EINVAL) } else { Ok((sec as u64).saturating_mul(1_000_000).saturating_add(usec as u64)) }
                    })?),
                };
                select(a[0], [a[1], a[2], a[3]], limit)
            })(),
        ),
        nr::PSELECT6 => Some(timespec_us(a[4]).and_then(|limit| {
            // The sixth argument is a pointer to (the mask's address, its size).
            let mask = match a[5] {
                0 => 0,
                // SAFETY: the C library's pair of words.
                at => i64::from_le_bytes(unsafe { bytes(at, 8)? }.try_into().unwrap()),
            };
            if mask == 0 {
                return select(a[0], [a[1], a[2], a[3]], limit);
            }
            let mut before = [0u8; 8];
            crate::signal::sigprocmask(2, mask, before.as_mut_ptr() as i64)?;
            let r = select(a[0], [a[1], a[2], a[3]], limit);
            // A signal the wait let in is handled before the old mask is back.
            if crate::signal::waiting() {
                crate::signal::run_pending(Some(u64::from_le_bytes(before)));
            }
            crate::signal::sigprocmask(2, before.as_ptr() as i64, 0)?;
            r
        })),
        // `sendmsg` and `recvmsg`: the pieces as one send or receive, with the address.
        // The one control message there is passes descriptors over a socket pair
        // (SCM_RIGHTS); credentials are not there.
        nr::SENDMSG | nr::RECVMSG => {
            let desc = match with(|st| st.files.get(a[0])) {
                Ok(d) => d,
                Err(e) => return Some(Err(e)),
            };
            if !matches!(desc.lock().kind, Kind::Net(_)) {
                return Some(Err(ENOTSOCK));
            }
            Some(message(num, a, &desc))
        }
        // `readv` and `writev` on a socket, a pipe or the like (the C library's stdio uses
        // them): one read or write of the pieces together, so a pipe's small writes stay
        // whole. Anything else is the file layer's.
        nr::READV | nr::WRITEV => {
            let desc = with(|st| st.files.get(a[0])).ok()?;
            if !matches!(desc.lock().kind, Kind::Net(_)) {
                return None;
            }
            Some(vectored(num, a, &desc))
        }
        _ => None,
    }
}

/// `select(n, read, write, except, limit)` on `fd_set`s (a bit a descriptor).
fn select(n: i64, sets: [i64; 3], timeout_us: Option<u64>) -> R {
    const WANT: [u16; 3] = [0x1, 0x4, 0x2]; // POLLIN, POLLOUT, POLLPRI
    // What makes a descriptor "ready" in each set: for reading also its end or an error.
    const GOT: [u16; 3] = [0x1 | 0x8 | 0x10, 0x4 | 0x8, 0x2];
    if !(0..=1024).contains(&n) {
        return Err(EINVAL);
    }
    let len = (n as usize).div_ceil(8) as i64;
    let mut asked = [[0u8; 128]; 3];
    for (set, at) in asked.iter_mut().zip(sets) {
        if at != 0 {
            // SAFETY: the C library's `fd_set`, at least `n` bits of it.
            set[..len as usize].copy_from_slice(unsafe { bytes(at, len)? });
        }
    }
    let mut fds: Vec<u8> = Vec::new();
    for fd in 0..n as usize {
        let events = (0..3).filter(|&k| asked[k][fd / 8] >> (fd % 8) & 1 != 0).fold(0u16, |e, k| e | WANT[k]);
        if events != 0 {
            fds.extend_from_slice(&(fd as i32).to_le_bytes());
            fds.extend_from_slice(&events.to_le_bytes());
            fds.extend_from_slice(&[0, 0]);
        }
    }
    poll(fds.as_mut_ptr() as i64, (fds.len() / 8) as i64, timeout_us)?;
    let mut answer = [[0u8; 128]; 3];
    let mut count = 0;
    for p in fds.chunks_exact(8) {
        let (fd, got) = (i32::from_le_bytes(p[..4].try_into().unwrap()) as usize, u16::from_le_bytes(p[6..8].try_into().unwrap()));
        if got & EPOLLNVAL as u16 != 0 {
            return Err(EBADF);
        }
        for k in 0..3 {
            if asked[k][fd / 8] >> (fd % 8) & 1 != 0 && got & GOT[k] != 0 {
                answer[k][fd / 8] |= 1 << (fd % 8);
                count += 1;
            }
        }
    }
    for (set, at) in answer.iter().zip(sets) {
        if at != 0 {
            // SAFETY: as above.
            unsafe { bytes_mut(at, len)? }.copy_from_slice(&set[..len as usize]);
        }
    }
    Ok(count)
}

/// `sendmsg` and `recvmsg` on `struct msghdr`: the name and its length, the pieces and
/// their count, the control data and its length, the flags.
fn message(num: i64, a: [i64; 6], desc: &Arc<Mutex<Desc>>) -> R {
    // SAFETY (here and below): the C library's `struct msghdr` and what it points to.
    let header = unsafe { bytes_mut(a[1], 56)? };
    let word = |i: usize| i64::from_le_bytes(header[i..i + 8].try_into().unwrap());
    let (name, name_len, iov, count, control_len) = (word(0), u32::from_le_bytes(header[8..12].try_into().unwrap()) as i64, word(16), word(24), word(40));
    let pieces = crate::fs::iovecs(iov, count)?;
    let total: i64 = pieces.iter().map(|(_, len)| *len).sum();
    let mut all = alloc::vec![0u8; total as usize];
    let control = word(32);
    // The control data's length is a `socklen_t` (the word's upper half is padding).
    let control_len = control_len & 0xFFFF_FFFF;
    // One end of a socket pair: descriptors can go with the bytes (SCM_RIGHTS).
    let pair = match &desc.lock().kind {
        Kind::Net(Sock::Local(o @ Obj::Pair { .. })) => Some(o.clone()),
        _ => None,
    };
    if num == nr::SENDMSG {
        let mut at = 0;
        for (p, len) in &pieces {
            all[at..at + *len as usize].copy_from_slice(unsafe { bytes(*p, *len)? });
            at += *len as usize;
        }
        let fds = if control_len != 0 && control != 0 { rights_sent(control, control_len)? } else { Vec::new() };
        if fds.is_empty() {
            return on(nr::SENDTO, [a[0], all.as_ptr() as i64, total, a[2], name, if name == 0 { 0 } else { name_len }], desc);
        }
        // Passing descriptors is a socket pair's alone (no other AF_UNIX socket exists
        // that carries them, and no TCP or UDP socket does anywhere).
        let Some(o @ Obj::Pair { tx, .. }) = &pair else { return Err(EINVAL) };
        let passed: Vec<Arc<Mutex<Desc>>> = with(|st| fds.iter().map(|fd| st.files.get(*fd)).collect::<Result<_, _>>())?;
        // For a reader in another process: what procd is told (pipes become shared here,
        // before this pipe is held still for the send).
        let items = if tx.shared_id().is_some() { Some(crate::proc::passable(&passed)?) } else { None };
        return local_io(desc, o, EPOLLOUT, |nonblock| {
            tx.send_rights(nonblock || a[2] & MSG_DONTWAIT != 0, &all, &passed, &mut |id, at| match &items {
                Some(items) => crate::proc::pass(id, at, items),
                // (It became shared since it was asked: the caller sends again.)
                None => Err(EAGAIN),
            })
        })
        .inspect_err(|e| {
            if *e == EPIPE && a[2] & 0x4000 == 0 {
                crate::signal::send_self(crate::signal::SIGPIPE);
            }
        });
    }
    if let (Some(o @ Obj::Pair { rx, .. }), true) = (&pair, control != 0 && control_len >= 20 && a[2] & MSG_PEEK == 0) {
        let mut got: Vec<Arc<Mutex<Desc>>> = Vec::new();
        let mut held = None;
        let n = local_io(desc, o, EPOLLIN, |nonblock| rx.recv_rights(nonblock || a[2] & MSG_DONTWAIT != 0, &mut all, &mut got, &mut held))?;
        // What procd holds for this pipe, passed with bytes that have been read now.
        if let Some((id, upto)) = held {
            while let Some(passed) = crate::proc::take(id, upto) {
                got.extend(passed);
            }
        }
        let mut at = 0usize;
        for (p, len) in &pieces {
            let take = (*len as usize).min(n as usize - at);
            unsafe { bytes_mut(*p, take as i64)? }.copy_from_slice(&all[at..at + take]);
            at += take;
        }
        // One SCM_RIGHTS message with a new descriptor for each that fits; the others
        // are closed and the message is marked cut short, as Linux does.
        let out = unsafe { bytes_mut(control, control_len)? };
        let room = (out.len() - 16) / 4;
        let cloexec = a[2] & MSG_CMSG_CLOEXEC != 0;
        let mut count = 0usize;
        let mut cut = false;
        for passed in got {
            let fd = if count < room { with(|st| st.files.install(passed.clone(), cloexec, 0)).ok() } else { None };
            match fd {
                Some(fd) => {
                    out[16 + count * 4..20 + count * 4].copy_from_slice(&(fd as i32).to_le_bytes());
                    count += 1;
                }
                None => {
                    cut = true;
                    let _ = with(|st| st.files.release(passed));
                }
            }
        }
        let used = if count == 0 { 0 } else { 16 + count * 4 };
        if count != 0 {
            out[0..8].copy_from_slice(&(used as u64).to_le_bytes());
            out[8..12].copy_from_slice(&SOL_SOCKET.to_le_bytes());
            out[12..16].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
        }
        header[8..12].fill(0);
        header[40..48].copy_from_slice(&(used.next_multiple_of(8).min(out.len()) as u64).to_le_bytes());
        header[48..52].copy_from_slice(&(if cut { MSG_CTRUNC } else { 0 }).to_le_bytes());
        return Ok(n);
    }
    let mut got_len = (name_len as u32).to_le_bytes();
    let n = on(nr::RECVFROM, [a[0], all.as_mut_ptr() as i64, total, a[2], name, if name == 0 { 0 } else { got_len.as_mut_ptr() as i64 }], desc)?;
    let mut at = 0usize;
    for (p, len) in &pieces {
        let take = (*len as usize).min(n as usize - at);
        unsafe { bytes_mut(*p, take as i64)? }.copy_from_slice(&all[at..at + take]);
        at += take;
    }
    // The address's length as it came back; no control data; no flags.
    header[8..12].copy_from_slice(&(if name == 0 { [0u8; 4] } else { got_len }));
    header[40..48].fill(0);
    header[48..52].fill(0);
    Ok(n)
}

const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const MSG_PEEK: i64 = 0x2;
const MSG_CTRUNC: i32 = 0x8;
const MSG_DONTWAIT: i64 = 0x40;
const MSG_CMSG_CLOEXEC: i64 = 0x4000_0000;

/// The descriptors a `sendmsg` passes: its control data's SCM_RIGHTS messages (`struct
/// cmsghdr`: the length, padding, the level, the type; then the descriptors). Any other
/// control message (credentials) is not there: ENOSYS.
fn rights_sent(control: i64, len: i64) -> Result<Vec<i64>, i64> {
    // SAFETY: the C library's control buffer for the call.
    let c = unsafe { bytes(control, len)? };
    let mut fds = Vec::new();
    let mut at = 0usize;
    while at + 16 <= c.len() {
        let size = u32::from_le_bytes(c[at..at + 4].try_into().unwrap()) as usize;
        if size < 16 || at + size > c.len() {
            return Err(EINVAL);
        }
        let (level, kind) = (i32::from_le_bytes(c[at + 8..at + 12].try_into().unwrap()), i32::from_le_bytes(c[at + 12..at + 16].try_into().unwrap()));
        if level != SOL_SOCKET || kind != SCM_RIGHTS {
            return Err(ENOSYS);
        }
        fds.extend(c[at + 16..at + size].chunks_exact(4).map(|fd| i32::from_le_bytes(fd.try_into().unwrap()) as i64));
        at += size.next_multiple_of(8);
    }
    Ok(fds)
}

fn vectored(num: i64, a: [i64; 6], desc: &Arc<Mutex<Desc>>) -> R {
    let pieces = crate::fs::iovecs(a[1], a[2])?;
    let total: i64 = pieces.iter().map(|(_, len)| *len).sum();
    let mut all = alloc::vec![0u8; total as usize];
    if num == nr::WRITEV {
        let mut at = 0;
        for (p, len) in &pieces {
            // SAFETY: the C library's buffers for the call.
            all[at..at + *len as usize].copy_from_slice(unsafe { bytes(*p, *len)? });
            at += *len as usize;
        }
        return on(nr::WRITE, [a[0], all.as_ptr() as i64, total, 0, 0, 0], desc);
    }
    let n = on(nr::READ, [a[0], all.as_mut_ptr() as i64, total, 0, 0, 0], desc)?;
    let mut at = 0usize;
    for (p, len) in &pieces {
        let take = (*len as usize).min(n as usize - at);
        // SAFETY: as above.
        unsafe { bytes_mut(*p, take as i64)? }.copy_from_slice(&all[at..at + take]);
        at += take;
    }
    Ok(n)
}

/// What a read or a write goes to.
enum Target {
    Tcp(u64),
    Udp,
    Local(Obj),
}

fn target(desc: &Arc<Mutex<Desc>>) -> Result<Target, i64> {
    match &desc.lock().kind {
        Kind::Net(Sock::Stream { handle }) => Ok(Target::Tcp(*handle)),
        Kind::Net(Sock::Udp(_)) => Ok(Target::Udp),
        Kind::Net(Sock::Local(o)) => Ok(Target::Local(o.clone())),
        _ => Err(ENOTCONN),
    }
}

fn on(num: i64, a: [i64; 6], desc: &Arc<Mutex<Desc>>) -> R {
    if matches!(num, nr::LISTEN | nr::CONNECT) {
        let r = on_socket(num, a, desc);
        if desc.lock().epoll.is_some() {
            rebind(desc);
        }
        return r;
    }
    on_socket(num, a, desc)
}

fn on_socket(num: i64, a: [i64; 6], desc: &Arc<Mutex<Desc>>) -> R {
    // `recv` and `send` with MSG_DONTWAIT: this call does not wait.
    let _no_wait = (matches!(num, nr::RECVFROM | nr::SENDTO) && a[3] & MSG_DONTWAIT != 0).then(NoWait::new);
    match num {
        // SAFETY (here and below): the C library's buffers for the call.
        nr::READ | nr::RECVFROM => {
            let out = unsafe { bytes_mut(a[1], a[2])? };
            // (The descriptor's lock is let go before anything that takes it again or sleeps.)
            match target(desc)? {
                Target::Tcp(handle) if num == nr::RECVFROM && a[3] & MSG_PEEK != 0 => tcp_peek(desc, handle, out),
                Target::Tcp(handle) => tcp_recv(desc, handle, out),
                Target::Udp => udp_recv(desc, out, if num == nr::RECVFROM { (a[4], a[5]) } else { (0, 0) }),
                Target::Local(o) => local_io(desc, &o, EPOLLIN, |nonblock| o.read(nonblock, out)),
            }
        }
        nr::WRITE | nr::SENDTO => {
            let data = unsafe { bytes(a[1], a[2])? };
            match target(desc)? {
                Target::Tcp(handle) => tcp_send(desc, handle, data),
                Target::Udp => udp_send(desc, data, if num == nr::SENDTO && a[4] != 0 { Some(sockaddr(a[4], a[5])?) } else { None }),
                // A write nobody will read: SIGPIPE for the writer too, unless the send
                // said not to (MSG_NOSIGNAL).
                Target::Local(o) => local_io(desc, &o, EPOLLOUT, |nonblock| o.write(nonblock, data)).inspect_err(|e| {
                    if *e == EPIPE && !(num == nr::SENDTO && a[3] & 0x4000 != 0) {
                        crate::signal::send_self(crate::signal::SIGPIPE);
                    }
                }),
            }
        }
        nr::BIND if matches!(desc.lock().kind, Kind::Net(Sock::Unix(_))) => {
            let path = unix_path(a[1], a[2])?;
            let mut d = desc.lock();
            match &mut d.kind {
                Kind::Net(Sock::Unix(bound @ None)) => {
                    *bound = Some(crate::unix::bind(path)?);
                    Ok(0)
                }
                _ => Err(EINVAL),
            }
        }
        nr::BIND => {
            let (addr, port) = sockaddr(a[1], a[2])?;
            match &mut desc.lock().kind {
                Kind::Net(Sock::Fresh { port: p, addr: ad, .. }) => {
                    *p = port;
                    *ad = addr;
                    Ok(0)
                }
                Kind::Net(Sock::Udp(u)) if u.handle.is_none() => {
                    (u.port, u.addr) = (port, addr);
                    // Refused, it is as unbound as before.
                    udp_open(u).map(|_| 0).inspect_err(|_| (u.port, u.addr) = (0, 0))
                }
                Kind::Net(Sock::Local(_)) => Err(EOPNOTSUPP),
                _ => Err(EINVAL),
            }
        }
        nr::LISTEN => {
            let mut d = desc.lock();
            match &d.kind {
                Kind::Net(Sock::Unix(Some(listener))) => {
                    let listener = listener.clone();
                    listener.listen()?;
                    d.kind = Kind::Net(Sock::Local(Obj::Listener(listener)));
                    return Ok(0);
                }
                // Listening again changes nothing (so does a process that was passed a
                // listening socket and listens on it, as Node's `server.listen(handle)`).
                Kind::Net(Sock::Local(Obj::Listener(_))) | Kind::Net(Sock::Listener { .. }) => return Ok(0),
                // Not bound: there is no name to listen at.
                Kind::Net(Sock::Unix(None)) => return Err(EINVAL),
                _ => {}
            }
            let Kind::Net(Sock::Fresh { port, addr, share }) = d.kind else { return Err(EOPNOTSUPP) };
            let backlog = a[1].clamp(1, 4096) as u64;
            let me = maker();
            let r = call(ipc::Message::new(n::TCP_LISTEN).word(port as u64).word(backlog.min(8)).word(addr as u64).word(backlog).word(me).word(share))?;
            match r.label() {
                0 => {
                    let handle = r.word(0);
                    // Another process listens on this socket already: one more holder.
                    let joined = r.len() >= 2 && r.word(1) != 0;
                    if joined {
                        INHERITED.lock().push(handle);
                    }
                    let port = if joined { 0 } else { port };
                    // Port 0 asked for any free port: netd chose one, and `getsockname`
                    // must name it (a server on `listen(0)` tells its clients that way).
                    let port = if port != 0 {
                        port
                    } else {
                        call(ipc::Message::new(n::TCP_INFO).word(handle)).ok().filter(|r| r.label() == 0).map_or(0, |r| r.word(2) as u16)
                    };
                    d.kind = Kind::Net(Sock::Listener { handle, port, addr });
                    Ok(0)
                }
                // A program without a network of its own may connect out but not listen.
                3 => Err(crate::EACCES),
                _ => Err(EADDRINUSE),
            }
        }
        nr::ACCEPT | nr::ACCEPT4 => {
            let named = match &desc.lock().kind {
                Kind::Net(Sock::Local(Obj::Listener(l))) => Some(l.clone()),
                _ => None,
            };
            if let Some(listener) = named {
                let limit = desc.lock().timeouts[0];
                let stream = listener.accept(nonblocking(desc), limit)?;
                put_unix_unnamed(a[1], a[2])?;
                return install(Sock::Local(stream), O_RDWR, if num == nr::ACCEPT4 { a[3] } else { 0 });
            }
            let Kind::Net(Sock::Listener { handle, .. }) = desc.lock().kind else { return Err(EINVAL) };
            loop {
                let me = maker();
                let r = call(ipc::Message::new(n::TCP_ACCEPT).word(handle).word(me))?;
                match r.label() {
                    0 => {
                        let (stream, addr, port) = (r.word(0), r.word(1) as u32, r.word(2) as u16);
                        put_sockaddr(a[1], a[2], addr, port)?;
                        // The listener's keep-alive is the connection's, as on Linux
                        // (its TCP_NODELAY netd has given it already).
                        let inherited = desc.lock().tcp;
                        let fd = install(Sock::Stream { handle: stream }, O_RDWR, if num == nr::ACCEPT4 { a[3] } else { 0 })?;
                        if inherited.keepalive {
                            let _ = keepalive(stream, &inherited);
                        }
                        return Ok(fd);
                    }
                    2 if nonblocking(desc) => return Err(EAGAIN),
                    2 => wait_for(desc, Source::Tcp(handle), EPOLLIN)?,
                    _ => return Err(EINVAL),
                }
            }
        }
        nr::CONNECT if matches!(desc.lock().kind, Kind::Net(Sock::Unix(_))) => {
            let stream = crate::unix::connect(&unix_path(a[1], a[2])?)?;
            desc.lock().kind = Kind::Net(Sock::Local(stream));
            Ok(0)
        }
        nr::CONNECT => {
            let (addr, port) = sockaddr(a[1], a[2])?;
            let handle = {
                let mut d = desc.lock();
                match &mut d.kind {
                    Kind::Net(Sock::Fresh { .. }) => {}
                    // A datagram socket only remembers its peer.
                    Kind::Net(Sock::Udp(u)) => {
                        udp_open(u)?;
                        u.peer = Some((addr, port));
                        return Ok(0);
                    }
                    Kind::Net(Sock::Local(_)) => return Err(EOPNOTSUPP),
                    // A connect that a signal interrupted goes on at netd; called again
                    // (the C library restarts it under SA_RESTART) it waits for that one's
                    // end, as Linux's does. On a socket that is connected: EISCONN.
                    Kind::Net(Sock::Stream { handle }) => {
                        let handle = *handle;
                        drop(d);
                        let bits = ready_one(handle);
                        if bits & n::READY_ERROR != 0 {
                            return Err(ECONNREFUSED);
                        }
                        if bits & n::READY_SEND != 0 {
                            return Err(EISCONN);
                        }
                        if nonblocking(desc) {
                            return Err(EALREADY);
                        }
                        wait_for(desc, Source::Tcp(handle), EPOLLOUT)?;
                        return if ready_one(handle) & n::READY_ERROR != 0 { Err(ECONNREFUSED) } else { Ok(0) };
                    }
                    _ => return Err(EINVAL),
                }
                let me = maker();
                let r = call(ipc::Message::new(n::TCP_CONNECT).word(addr as u64).word(port as u64).word(0).word(0).word(me))?;
                match r.label() {
                    0 => {}
                    n::E_LIMIT => return Err(EMFILE),
                    _ => return Err(crate::EACCES),
                }
                let handle = r.word(0);
                d.kind = Kind::Net(Sock::Stream { handle });
                tcp_options(handle, &d.tcp);
                handle
            };
            if nonblocking(desc) {
                return Err(EINPROGRESS);
            }
            wait_for(desc, Source::Tcp(handle), EPOLLOUT)?;
            if ready_one(handle) & n::READY_ERROR != 0 { Err(ECONNREFUSED) } else { Ok(0) }
        }
        nr::SHUTDOWN => {
            let pair = match &desc.lock().kind {
                Kind::Net(Sock::Stream { handle }) => return call(ipc::Message::new(n::TCP_SHUTDOWN).word(*handle)).map(|_| 0),
                Kind::Net(Sock::Local(o)) => o.clone(),
                _ => return Err(ENOTCONN),
            };
            pair.shutdown(a[1])
        }
        nr::GETSOCKNAME | nr::GETPEERNAME => {
            let handle = match &mut desc.lock().kind {
                Kind::Net(Sock::Stream { handle }) => *handle,
                Kind::Net(Sock::Listener { port, addr, .. }) | Kind::Net(Sock::Fresh { port, addr, .. }) if num == nr::GETSOCKNAME => {
                    put_sockaddr(a[1], a[2], *addr, *port)?;
                    return Ok(0);
                }
                Kind::Net(Sock::Udp(u)) => {
                    let (addr, port) = if num == nr::GETSOCKNAME {
                        // Its port, and its network's address unless `bind` named one.
                        let local = match u.handle {
                            Some(h) if u.addr == 0 => call(ipc::Message::new(n::UDP_INFO).word(h)).map(|r| r.word(1) as u32).unwrap_or(0),
                            _ => u.addr,
                        };
                        (local, u.port)
                    } else {
                        u.peer.ok_or(ENOTCONN)?
                    };
                    put_sockaddr(a[1], a[2], addr, port)?;
                    return Ok(0);
                }
                // A socket pair's end, or a local socket: of the local family and without
                // a name, as Linux answers for an unnamed one (libuv asks to tell a pipe
                // to a child from a TCP connection; a bound local socket's path is not
                // given back yet).
                Kind::Net(Sock::Local(Obj::Pair { .. } | Obj::Listener(_)) | Sock::Unix(_)) => {
                    // SAFETY: the C library's socklen_t, then that much of its sockaddr.
                    let room = u32::from_le_bytes(unsafe { bytes(a[2], 4)? }.try_into().unwrap()).min(2);
                    unsafe { bytes_mut(a[1], room as i64)? }.copy_from_slice(&1u16.to_le_bytes()[..room as usize]);
                    unsafe { bytes_mut(a[2], 4)? }.copy_from_slice(&2u32.to_le_bytes());
                    return Ok(0);
                }
                Kind::Net(Sock::Local(_)) => return Err(EOPNOTSUPP),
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
            const SO_RCVTIMEO: i64 = 20;
            const SO_SNDTIMEO: i64 = 21;
            const SO_KEEPALIVE: i64 = 9;
            const IPPROTO_TCP: i64 = 6;
            const TCP_NODELAY: i64 = 1;
            const TCP_KEEPIDLE: i64 = 4;
            const TCP_KEEPINTVL: i64 = 5;
            const TCP_KEEPCNT: i64 = 6;
            // SAFETY: the C library's option value.
            let value = if a[4] >= 4 { i32::from_le_bytes(unsafe { bytes(a[3], 4)? }.try_into().unwrap()) } else { 0 };
            let on = value != 0;
            let tcp = match &desc.lock().kind {
                Kind::Net(Sock::Stream { handle }) | Kind::Net(Sock::Listener { handle, .. }) => Some(*handle),
                _ => None,
            };
            // A TCP socket not connected yet takes these too: they are kept with the
            // descriptor and given to netd when the connection is made (`tcp_options`).
            let fresh = matches!(desc.lock().kind, Kind::Net(Sock::Fresh { .. }));
            let connected = matches!(desc.lock().kind, Kind::Net(Sock::Stream { .. }));
            match (a[1], a[2]) {
                // netd holds no port back after a listener is closed: what the option asks
                // for is how it behaves anyway.
                (SOL_SOCKET, SO_REUSEADDR) => Ok(0),
                // How long a blocking receive (and accept) or send (and connect) waits: a
                // `struct timeval`, nothing for "for ever".
                (SOL_SOCKET, SO_RCVTIMEO | SO_SNDTIMEO) => {
                    if a[4] < 16 {
                        return Err(EINVAL);
                    }
                    // SAFETY: the C library's option value.
                    let t = unsafe { bytes(a[3], 16)? };
                    let (sec, usec) = (i64::from_le_bytes(t[..8].try_into().unwrap()), i64::from_le_bytes(t[8..].try_into().unwrap()));
                    if sec < 0 || !(0..1_000_000).contains(&usec) {
                        return Err(crate::EDOM);
                    }
                    desc.lock().timeouts[(a[2] == SO_SNDTIMEO) as usize] = (sec as u64).saturating_mul(1_000_000).saturating_add(usec as u64);
                    Ok(0)
                }
                (IPPROTO_TCP, TCP_NODELAY) => match tcp {
                    Some(h) => {
                        desc.lock().tcp.nodelay = on;
                        call(ipc::Message::new(n::TCP_NODELAY).word(h).word(on as u64)).map(|_| 0)
                    }
                    None if fresh => {
                        desc.lock().tcp.nodelay = on;
                        Ok(0)
                    }
                    None => Err(EINVAL),
                },
                (SOL_SOCKET, SO_KEEPALIVE) | (IPPROTO_TCP, TCP_KEEPIDLE | TCP_KEEPINTVL | TCP_KEEPCNT) if fresh || tcp.is_some() => {
                    let options = {
                        let mut d = desc.lock();
                        match a[2] {
                            SO_KEEPALIVE if a[1] == SOL_SOCKET => d.tcp.keepalive = on,
                            // (Linux's bounds.)
                            TCP_KEEPIDLE | TCP_KEEPINTVL if !(1..=32767).contains(&value) => return Err(EINVAL),
                            TCP_KEEPCNT if !(1..=127).contains(&value) => return Err(EINVAL),
                            TCP_KEEPIDLE => d.tcp.idle = value as u32,
                            TCP_KEEPINTVL => d.tcp.interval = value as u32,
                            _ => d.tcp.count = value as u32,
                        }
                        d.tcp
                    };
                    // (A listener's are given to the connections it accepts, at `accept`.)
                    match tcp {
                        Some(h) if connected => keepalive(h, &options),
                        _ => Ok(0),
                    }
                }
                _ => Err(ENOPROTOOPT),
            }
        }
        nr::GETSOCKOPT => {
            const SOL_SOCKET: i64 = 1;
            const SO_ERROR: i64 = 4;
            if a[1] == SOL_SOCKET && (a[2] == 20 || a[2] == 21) {
                let us = desc.lock().timeouts[(a[2] == 21) as usize];
                // SAFETY: the C library's `struct timeval` and socklen_t.
                let out = unsafe { bytes_mut(a[3], 16)? };
                out[..8].copy_from_slice(&((us / 1_000_000) as i64).to_le_bytes());
                out[8..].copy_from_slice(&((us % 1_000_000) as i64).to_le_bytes());
                // SAFETY: as above.
                unsafe { bytes_mut(a[4], 4)? }.copy_from_slice(&16u32.to_le_bytes());
                return Ok(0);
            }
            const SO_TYPE: i64 = 3;
            if a[1] == SOL_SOCKET && a[2] == SO_TYPE {
                let kind: i32 = match &desc.lock().kind {
                    Kind::Net(Sock::Udp(_)) => 2,
                    Kind::Net(Sock::Fresh { .. } | Sock::Listener { .. } | Sock::Stream { .. } | Sock::Unix(_)) | Kind::Net(Sock::Local(Obj::Pair { .. } | Obj::Listener(_))) => 1,
                    _ => return Err(ENOTSOCK),
                };
                // SAFETY: the C library's int and socklen_t.
                unsafe { bytes_mut(a[3], 4)? }.copy_from_slice(&kind.to_le_bytes());
                unsafe { bytes_mut(a[4], 4)? }.copy_from_slice(&4u32.to_le_bytes());
                return Ok(0);
            }
            let tcp = match &desc.lock().kind {
                Kind::Net(Sock::Stream { handle }) | Kind::Net(Sock::Listener { handle, .. }) => Some(*handle),
                _ => None,
            };
            match (a[1], a[2], tcp) {
                // A connect's outcome, as a non-blocking program asks for it.
                (SOL_SOCKET, SO_ERROR, Some(h)) => {
                    let err = if ready_one(h) & n::READY_ERROR != 0 { ECONNREFUSED as i32 } else { 0 };
                    // SAFETY: the C library's int and socklen_t.
                    unsafe { bytes_mut(a[3], 4)? }.copy_from_slice(&err.to_le_bytes());
                    unsafe { bytes_mut(a[4], 4)? }.copy_from_slice(&4u32.to_le_bytes());
                    Ok(0)
                }
                // Any other socket has no error kept for later: a local connect fails at
                // the call or not at all (libuv asks after every connect, and reads the
                // answer without looking at what the call returned).
                (SOL_SOCKET, SO_ERROR, None) => {
                    // SAFETY: the C library's int and socklen_t.
                    unsafe { bytes_mut(a[3], 4)? }.copy_from_slice(&0i32.to_le_bytes());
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
        nr::TIMERFD_SETTIME | nr::TIMERFD_GETTIME => {
            let timer = match &desc.lock().kind {
                Kind::Net(Sock::Local(Obj::Timer(t))) => t.clone(),
                _ => return Err(EINVAL),
            };
            if num == nr::TIMERFD_SETTIME { timer.set(a[1], a[2], a[3]) } else { timer.get(a[1]) }
        }
        _ => Err(ENOSYS),
    }
}
