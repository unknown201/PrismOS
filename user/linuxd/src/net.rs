//! BSD sockets, epoll and poll for Linux processes, on top of `netd`'s TCP API.
//!
//! Every socket handle is subscribed to the personality's event notification, so a
//! readiness change in `netd` wakes the event thread, which re-runs the parked syscall
//! (accept, recv, epoll_wait, poll are side-effect free until they succeed).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use prism_abi::{CapSlot, Rights, net, slots};
use prism_rt::{cap, ipc, mem};

use crate::linux::*;
use crate::sys::now_us;
use crate::task::{Action, FdKind, Regs, Task, Wait};

const NETD: CapSlot = slots::ARG1;

const AF_UNIX: u64 = 1;
const AF_INET: u64 = 2;
const AF_INET6: u64 = 10;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_NONBLOCK: u64 = 0x800;
const SOCK_CLOEXEC: u64 = 0x8_0000;

const EPOLL_CTL_ADD: u64 = 1;
const EPOLL_CTL_DEL: u64 = 2;
const EPOLL_CTL_MOD: u64 = 3;
const EPOLLIN: u32 = 0x001;
const EPOLLOUT: u32 = 0x004;
const EPOLLERR: u32 = 0x008;
const EPOLLHUP: u32 = 0x010;
const EPOLLRDHUP: u32 = 0x2000;
const EPOLLET: u32 = 1 << 31;
const EPOLLONESHOT: u32 = 1 << 30;

static MY_IP: AtomicU32 = AtomicU32::new(0);
/// The node's address for connecting out only: the network of programs without one of
/// their own (One-machine proposal W2: inbound is off unless the manifest asks for it).
static OUTBOUND: AtomicU32 = AtomicU32::new(0);

/// A frame for bulk socket transfers (TCP_RECV_FRAME, TCP_SEND_FRAME, sendfile), mapped
/// here and kept: one request per read instead of one per `net::MAX_BYTES`.
const BULK_BYTES: usize = 256 << 10;
static BULK: spin::Mutex<Option<(CapSlot, u64)>> = spin::Mutex::new(None);

/// Runs `f` with the bulk frame (its cap and bytes); with a frame of its own while another
/// thread holds the shared one.
fn with_bulk<T>(f: impl FnOnce(CapSlot, &mut [u8]) -> Result<T, i64>) -> Result<T, i64> {
    let pages = (BULK_BYTES / 4096) as u64;
    // SAFETY (both slices): BULK_BYTES mapped read-write at va while the frame is in use.
    if let Some(mut g) = BULK.try_lock() {
        if g.is_none() {
            *g = Some(mem::alloc_mapped(pages).map_err(|_| ENOMEM)?);
        }
        let (frame, va) = g.unwrap();
        return f(frame, unsafe { core::slice::from_raw_parts_mut(va as *mut u8, BULK_BYTES) });
    }
    let (frame, va) = mem::alloc_mapped(pages).map_err(|_| ENOMEM)?;
    let r = f(frame, unsafe { core::slice::from_raw_parts_mut(va as *mut u8, BULK_BYTES) });
    let _ = mem::unmap_from(0, va, pages);
    let _ = cap::delete(frame);
    r
}

/// The `netd` endpoint a task makes connections and listeners with.
fn netd_of(t: &Task) -> CapSlot {
    if t.net != 0 {
        return t.net;
    }
    let c = OUTBOUND.load(Ordering::Relaxed);
    if c != 0 {
        return c;
    }
    match ipc::Message::new(net::OUTBOUND_CAP).word(0).call(NETD) {
        Ok(r) if r.label() == 0 && !r.caps().is_empty() => {
            let c = r.caps()[0];
            OUTBOUND.store(c, Ordering::Relaxed);
            c
        }
        // Fails closed: a program that cannot get the outbound endpoint gets no network.
        _ => 0,
    }
}

/// The task's own address (its interface's, or the node's).
fn task_ip(t: &Task) -> u32 {
    if t.net == 0 {
        return my_ip();
    }
    match ipc::Message::new(net::INFO).call(t.net) {
        Ok(r) if r.label() == 0 => r.word(1) as u32,
        _ => 0,
    }
}
/// `netd` handles referenced by more than one task (after `fork`): handle -> tasks. A handle
/// that is absent belongs to one task.
/// Keyed by (endpoint, handle): handles are per network in netd.
static HANDLE_REFS: spin::Mutex<BTreeMap<(CapSlot, u64), u32>> = spin::Mutex::new(BTreeMap::new());

fn retain_handle(ep: CapSlot, h: u64) {
    *HANDLE_REFS.lock().entry((ep, h)).or_insert(1) += 1;
}

/// Drop one task's reference; true when it was the last.
fn release_handle(ep: CapSlot, h: u64) -> bool {
    let mut m = HANDLE_REFS.lock();
    match m.get_mut(&(ep, h)) {
        Some(n) if *n > 1 => {
            *n -= 1;
            false
        }
        Some(_) => {
            m.remove(&(ep, h));
            true
        }
        None => true,
    }
}

/// The socket table of a forked child: the same sockets, sharing the `netd` handles.
pub fn fork_sockets(parent: &[Option<Socket>]) -> Vec<Option<Socket>> {
    let v = parent.to_vec();
    for s in v.iter().flatten() {
        if let Some(h) = s.handle() {
            retain_handle(s.ep, h);
        }
    }
    v
}

#[derive(Clone, Copy)]
pub enum SockState {
    Unbound,
    Bound(u16),
    Listening(u64),
    Connected(u64),
}

#[derive(Clone)]
pub struct Socket {
    pub state: SockState,
    pub refs: u32,
    pub bound_port: u16,
    /// The netd endpoint its handle belongs to (handles are per network): ours for the
    /// node's network, else a copy of its task's network endpoint, kept until the last
    /// reference to the handle goes (forked children share it).
    pub ep: CapSlot,
    /// `connect` started and the handshake has not finished yet.
    pub connecting: bool,
}

/// The endpoint for a new handle of task `t`: its own network's (a copy the socket owns),
/// or the node's.
fn handle_ep(t: &Task) -> CapSlot {
    if t.net != 0
        && let Ok(c) = cap::copy(0, t.net, 0, Rights::SEND | Rights::GRANT)
    {
        return c;
    }
    NETD
}

/// Another socket (accept) on the same network as `ep`.
fn same_network(ep: CapSlot) -> CapSlot {
    if ep == NETD {
        return NETD;
    }
    cap::copy(0, ep, 0, Rights::SEND | Rights::GRANT).unwrap_or(NETD)
}

impl Socket {
    fn handle(&self) -> Option<u64> {
        match self.state {
            SockState::Listening(h) | SockState::Connected(h) => Some(h),
            _ => None,
        }
    }

    pub fn close(&mut self) {
        if let Some(h) = self.handle()
            && release_handle(self.ep, h)
        {
            let _ = ipc::Message::new(net::TCP_CLOSE).word(h).call(self.ep);
            if self.ep != NETD {
                let _ = cap::delete(self.ep);
            }
        }
        self.state = SockState::Unbound;
    }
}

#[derive(Clone)]
pub struct EpItem {
    fd: u64,
    events: u32,
    data: u64,
    /// Last readiness reported (edge-trigger emulation).
    last: u32,
}

#[derive(Clone)]
pub struct Epoll {
    items: Vec<EpItem>,
}

pub fn init() {
    if let Ok(r) = ipc::Message::new(net::INFO).call(NETD)
        && r.label() == 0
    {
        MY_IP.store(r.word(1) as u32, Ordering::Relaxed);
    }
}

fn my_ip() -> u32 {
    let ip = MY_IP.load(Ordering::Relaxed);
    if ip == 0 {
        init();
    }
    MY_IP.load(Ordering::Relaxed)
}

/// Let `netd` wake our event thread when `handle` changes readiness.
pub fn subscribe(ep: CapSlot, handle: u64) {
    let ntf = crate::event_ntf();
    if let Ok(copy) = cap::copy(0, ntf, 0, Rights::SEND) {
        let _ = ipc::Message::new(net::TCP_SUBSCRIBE).word(handle).word(crate::BIT_NET).cap(copy).call(ep);
        let _ = cap::delete(copy);
    }
}

fn info(ep: CapSlot, handle: u64) -> Option<[u64; 6]> {
    let r = ipc::Message::new(net::TCP_INFO).word(handle).call(ep).ok()?;
    if r.label() != 0 {
        return None;
    }
    Some([r.word(0), r.word(1), r.word(2), r.word(3), r.word(4), r.word(5)])
}

fn sock_of(t: &Task, fd: u64) -> Result<usize, i64> {
    match t.fd(fd)?.kind {
        FdKind::Socket(s) => Ok(s),
        _ => Err(ENOTSOCK),
    }
}

fn new_socket(t: &mut Task, sock: Socket, flags: u32) -> Result<i64, i64> {
    let si = match t.sockets.iter().position(|s| s.is_none()) {
        Some(i) => {
            t.sockets[i] = Some(sock);
            i
        }
        None => {
            t.sockets.push(Some(sock));
            t.sockets.len() - 1
        }
    };
    Ok(t.alloc_fd(FdKind::Socket(si), flags)? as i64)
}

fn write_sockaddr(t: &Task, addr: u64, lenp: u64, ip: u32, port: u16) -> Result<(), i64> {
    if addr == 0 {
        return Ok(());
    }
    let cap = if lenp != 0 { t.mm.read_u64(lenp)? & 0xFFFF_FFFF } else { 16 };
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&ip.to_be_bytes());
    let n = (cap as usize).min(16);
    t.mm.write_bytes(addr, &sa[..n])?;
    if lenp != 0 {
        t.mm.write_u32(lenp, 16)?;
    }
    Ok(())
}

fn read_sockaddr(t: &Task, addr: u64, len: u64) -> Result<(u32, u16), i64> {
    if len < 8 {
        return Err(EINVAL);
    }
    let s = t.mm.slice(addr, 8)?;
    let family = u16::from_le_bytes([s[0], s[1]]) as u64;
    if family != AF_INET {
        return Err(EAFNOSUPPORT);
    }
    let port = u16::from_be_bytes([s[2], s[3]]);
    let ip = u32::from_be_bytes([s[4], s[5], s[6], s[7]]);
    Ok((ip, port))
}

/// poll(2)-style readiness bits of any fd.
fn ready_bits(t: &Task, fd: u64) -> u32 {
    let Ok(f) = t.fd(fd) else { return 0x20 }; // POLLNVAL
    match &f.kind {
        FdKind::Socket(si) => {
            let Some(Some(s)) = t.sockets.get(*si) else { return EPOLLERR | EPOLLHUP };
            match s.state {
                SockState::Listening(h) => {
                    let i = info(s.ep, h);
                    match i {
                        Some(i) if i[0] & net::READY_RECV != 0 => EPOLLIN,
                        Some(_) => 0,
                        None => EPOLLERR,
                    }
                }
                SockState::Connected(h) => match info(s.ep, h) {
                    Some(i) => {
                        let bits = i[0];
                        let mut r = 0;
                        if bits & net::READY_RECV != 0 {
                            r |= EPOLLIN;
                        }
                        if bits & net::READY_SEND != 0 {
                            r |= EPOLLOUT;
                        }
                        if bits & net::READY_FINISHED != 0 {
                            r |= EPOLLIN | EPOLLRDHUP;
                            if bits & net::READY_OPEN == 0 {
                                r |= EPOLLHUP;
                            }
                        }
                        if bits & net::READY_ERROR != 0 {
                            r |= EPOLLERR | EPOLLHUP;
                        }
                        r
                    }
                    None => EPOLLERR | EPOLLHUP,
                },
                _ => EPOLLOUT,
            }
        }
        FdKind::Console => EPOLLOUT,
        FdKind::Node(_) | FdKind::Dir(_) | FdKind::Remote(..) | FdKind::RemoteDir(_) => EPOLLIN | EPOLLOUT,
        FdKind::EventFd(e) => EPOLLOUT | if t.eventfds.get(*e).copied().unwrap_or(0) > 0 { EPOLLIN } else { 0 },
        FdKind::Local(p, e) => crate::local::ready(*p, *e),
        FdKind::Pipe(p, e) => crate::pipe::ready(*p, *e),
        FdKind::TimerFd(i) => {
            if t.timerfds.get(*i).is_some_and(|tf| tf.expirations > 0) {
                EPOLLIN
            } else {
                0
            }
        }
        FdKind::Epoll(_) => 0,
    }
}

// --- syscalls --------------------------------------------------------------------------------

fn deadline_ms(timeout: i64) -> Option<u64> {
    if timeout < 0 { None } else { Some(now_us() + timeout as u64 * 1000) }
}

pub fn syscall(t: &mut Task, ti: usize, nr: u64, a: [u64; 6], _regs: &mut Regs) -> Action {
    let r: Result<i64, i64> = match nr {
        SYS_SOCKET => socket(t, a[0], a[1], a[2]),
        SYS_SOCKETPAIR => crate::local::socketpair(t, a),
        SYS_BIND => bind(t, a[0], a[1], a[2]),
        SYS_LISTEN => listen(t, a[0], a[1]),
        SYS_ACCEPT => return accept(t, ti, a[0], a[1], a[2], 0),
        SYS_ACCEPT4 => return accept(t, ti, a[0], a[1], a[2], a[3]),
        SYS_CONNECT => return connect(t, a[0], a[1], a[2]),
        SYS_SENDTO => {
            let data = match t.mm.slice(a[1], a[2]) {
                Ok(s) => s.to_vec(),
                Err(e) => return Action::Ret(-e),
            };
            write(t, a[0], &data)
        }
        SYS_SENDMSG => sendmsg(t, a[0], a[1]),
        SYS_RECVFROM => return read(t, ti, a[0], a[1], a[2]),
        SYS_RECVMSG => return recvmsg(t, ti, a[0], a[1]),
        SYS_SHUTDOWN => match t.fd(a[0]).map(|f| f.kind.clone()) {
            Ok(FdKind::Local(..)) => Ok(0),
            _ => shutdown(t, a[0]),
        },
        SYS_GETSOCKNAME => sockname(t, a[0], a[1], a[2], false),
        SYS_GETPEERNAME => sockname(t, a[0], a[1], a[2], true),
        SYS_SETSOCKOPT | SYS_GETSOCKOPT if matches!(t.fd(a[0]).map(|f| &f.kind), Ok(FdKind::Local(..))) => {
            let mut r = Ok(0);
            if nr == SYS_GETSOCKOPT {
                if a[3] != 0 {
                    r = r.and(t.mm.write_u32(a[3], 0).map(|_| 0));
                }
                if a[4] != 0 {
                    r = r.and(t.mm.write_u32(a[4], 4).map(|_| 0));
                }
            }
            r
        }
        SYS_SETSOCKOPT => sock_of(t, a[0]).map(|_| 0),
        SYS_GETSOCKOPT => getsockopt(t, a),
        SYS_EPOLL_CREATE | SYS_EPOLL_CREATE1 => {
            let ei = t.epolls.len();
            t.epolls.push(Some(Epoll { items: Vec::new() }));
            t.alloc_fd(FdKind::Epoll(ei), 0).map(|fd| fd as i64)
        }
        SYS_EPOLL_CTL => epoll_ctl(t, a[0], a[1], a[2], a[3]),
        SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT => return epoll_wait(t, a[0], a[1], a[2], deadline_ms(a[3] as i32 as i64)),
        SYS_POLL => return poll(t, a[0], a[1], deadline_ms(a[2] as i32 as i64)),
        SYS_PPOLL => {
            let deadline = match crate::sys::read_timespec(t, a[2]) {
                Ok(0) if a[2] == 0 => None,
                Ok(us) => Some(now_us() + us),
                Err(e) => return Action::Ret(-e),
            };
            return poll(t, a[0], a[1], deadline);
        }
        SYS_SELECT | SYS_PSELECT6 => Err(ENOSYS),
        _ => Err(ENOSYS),
    };
    Action::Ret(match r {
        Ok(v) => v,
        Err(e) => -e,
    })
}

fn socket(t: &mut Task, domain: u64, stype: u64, _proto: u64) -> Result<i64, i64> {
    match domain {
        AF_INET => {}
        AF_INET6 | AF_UNIX => return Err(EAFNOSUPPORT),
        _ => return Err(EAFNOSUPPORT),
    }
    if stype & 0xFF != SOCK_STREAM {
        if stype & 0xFF == SOCK_DGRAM {
            return Err(EPROTONOSUPPORT);
        }
        return Err(EPROTONOSUPPORT);
    }
    let mut flags = 0;
    if stype & SOCK_NONBLOCK != 0 {
        flags |= O_NONBLOCK;
    }
    if stype & SOCK_CLOEXEC != 0 {
        flags |= O_CLOEXEC;
    }
    new_socket(t, Socket { state: SockState::Unbound, refs: 1, bound_port: 0, ep: NETD, connecting: false }, flags)
}

fn bind(t: &mut Task, fd: u64, addr: u64, len: u64) -> Result<i64, i64> {
    let si = sock_of(t, fd)?;
    let (_, port) = read_sockaddr(t, addr, len)?;
    let s = t.sockets[si].as_mut().ok_or(EBADF)?;
    if !matches!(s.state, SockState::Unbound) {
        return Err(EINVAL);
    }
    s.state = SockState::Bound(port);
    s.bound_port = port;
    Ok(0)
}

fn listen(t: &mut Task, fd: u64, backlog: u64) -> Result<i64, i64> {
    let si = sock_of(t, fd)?;
    let s = t.sockets[si].as_mut().ok_or(EBADF)?;
    let port = match s.state {
        SockState::Bound(p) => p,
        SockState::Listening(_) => return Ok(0),
        _ => return Err(EINVAL),
    };
    // Asked before the request is built: both use this thread's IPC buffer.
    let ep = netd_of(t);
    let r = ipc::Message::new(net::TCP_LISTEN).word(port as u64).word(backlog.clamp(1, 8)).call(ep).map_err(|_| EIO)?;
    match r.label() {
        0 => {}
        // No network of its own: nothing may connect to it (`network = ...` in its manifest).
        3 => return Err(EACCES),
        _ => return Err(EADDRINUSE),
    }
    let h = r.word(0);
    let hep = handle_ep(t);
    let s = t.sockets[si].as_mut().ok_or(EBADF)?;
    s.state = SockState::Listening(h);
    s.ep = hep;
    subscribe(hep, h);
    Ok(0)
}

fn accept(t: &mut Task, _ti: usize, fd: u64, addr: u64, lenp: u64, flags: u64) -> Action {
    let res: Result<Option<i64>, i64> = (|| {
        let si = sock_of(t, fd)?;
        let s = t.sockets[si].as_ref().ok_or(EBADF)?;
        let SockState::Listening(h) = s.state else { return Err(EINVAL) };
        let lep = s.ep;
        let r = ipc::Message::new(net::TCP_ACCEPT).word(h).call(lep).map_err(|_| EIO)?;
        match r.label() {
            0 => {
                let (ch, rip, rport) = (r.word(0), r.word(1) as u32, r.word(2) as u16);
                let cep = same_network(lep);
                subscribe(cep, ch);
                let mut fl = 0;
                if flags & SOCK_NONBLOCK != 0 {
                    fl |= O_NONBLOCK;
                }
                if flags & SOCK_CLOEXEC != 0 {
                    fl |= O_CLOEXEC;
                }
                let nfd = new_socket(t, Socket { state: SockState::Connected(ch), refs: 1, bound_port: 0, ep: cep, connecting: false }, fl)?;
                write_sockaddr(t, addr, lenp, rip, rport)?;
                Ok(Some(nfd))
            }
            2 => {
                rearm(t, fd, EPOLLIN);
                Ok(None)
            }
            _ => Err(EINVAL),
        }
    })();
    match res {
        Ok(Some(v)) => Action::Ret(v),
        Ok(None) => {
            if t.fd(fd).map(|f| f.flags & O_NONBLOCK != 0).unwrap_or(true) {
                Action::Ret(-EAGAIN)
            } else {
                Action::Park(Wait::Socket { deadline: None })
            }
        }
        Err(e) => Action::Ret(-e),
    }
}

/// connect(2): starts the handshake; a blocking socket then waits for it to finish (the
/// syscall runs again when netd signals), a non-blocking one says EINPROGRESS and is
/// writable once connected. (Returning at once let a program write to a socket that was
/// still opening: the first connection to an address, which waits for ARP, lost its request.)
fn connect(t: &mut Task, fd: u64, addr: u64, len: u64) -> Action {
    let res: Result<Option<i64>, i64> = (|| {
        let si = sock_of(t, fd)?;
        let s = t.sockets[si].as_ref().ok_or(EBADF)?;
        let started_now = matches!(s.state, SockState::Unbound | SockState::Bound(_));
        if started_now {
            let (ip, port) = read_sockaddr(t, addr, len)?;
            // Asked before the request is built: both use this thread's IPC buffer.
            let ep = netd_of(t);
            let r = ipc::Message::new(net::TCP_CONNECT).word(ip as u64).word(port as u64).call(ep).map_err(|_| EIO)?;
            if r.label() != 0 {
                return Err(ENETUNREACH);
            }
            let h = r.word(0);
            let hep = handle_ep(t);
            let s = t.sockets[si].as_mut().ok_or(EBADF)?;
            s.state = SockState::Connected(h);
            s.ep = hep;
            s.connecting = true;
            subscribe(hep, h);
        }
        let s = t.sockets[si].as_mut().ok_or(EBADF)?;
        let SockState::Connected(h) = s.state else { return Err(EINVAL) };
        if !s.connecting {
            return Err(EISCONN);
        }
        match info(s.ep, h) {
            Some(i) if i[0] & net::READY_ERROR != 0 => {
                s.connecting = false;
                Err(ECONNREFUSED)
            }
            None => {
                s.connecting = false;
                Err(ECONNREFUSED)
            }
            Some(i) if i[0] & net::READY_SEND != 0 => {
                s.connecting = false;
                Ok(Some(0))
            }
            // Still opening.
            Some(_) if started_now => Ok(None),
            Some(_) => Err(EALREADY),
        }
    })();
    match res {
        Ok(Some(v)) => Action::Ret(v),
        Ok(None) => {
            if t.fd(fd).map(|f| f.flags & O_NONBLOCK != 0).unwrap_or(true) {
                Action::Ret(-EINPROGRESS)
            } else {
                Action::Park(Wait::Socket { deadline: None })
            }
        }
        // A blocking connect woken while still opening waits again.
        Err(EALREADY) if !t.fd(fd).map(|f| f.flags & O_NONBLOCK != 0).unwrap_or(true) => Action::Park(Wait::Socket { deadline: None }),
        Err(e) => Action::Ret(-e),
    }
}

/// Receive into `buf`; Ok(None) = nothing yet (caller blocks or EAGAINs).
fn recv_into(t: &mut Task, si: usize, buf: u64, len: u64) -> Result<Option<i64>, i64> {
    let s = t.sockets[si].as_ref().ok_or(EBADF)?;
    let SockState::Connected(h) = s.state else { return Err(ENOTCONN) };
    let ep = s.ep;
    if len as usize > net::MAX_BYTES {
        // Through the bulk frame: netd takes no more than `want` from the socket.
        let want = (len as usize).min(BULK_BYTES);
        return with_bulk(|frame, b| {
            let r = ipc::Message::new(net::TCP_RECV_FRAME).word(h).word(want as u64).word(0).cap(frame).call(ep).map_err(|_| EIO)?;
            if r.label() != 0 {
                return Err(ECONNRESET);
            }
            let n = (r.word(1) as usize).min(want);
            if n == 0 {
                return Ok((r.word(0) == net::TCP_FINISHED).then_some(0));
            }
            t.mm.write_bytes(buf, &b[..n])?;
            Ok(Some(n as i64))
        });
    }
    let mut got = 0u64;
    let mut scratch = [0u8; net::MAX_BYTES];
    while got < len {
        // Ask for no more than fits: netd takes what it returns from the socket.
        let want = ((len - got) as usize).min(net::MAX_BYTES);
        let r = ipc::Message::new(net::TCP_RECV).word(h).word(want as u64).call(ep).map_err(|_| EIO)?;
        if r.label() != 0 {
            return Err(ECONNRESET);
        }
        let n = r.bytes_at(1, &mut scratch[..]).min(want);
        if n == 0 {
            if got == 0 && r.word(0) == net::TCP_FINISHED {
                return Ok(Some(0));
            }
            break;
        }
        t.mm.write_bytes(buf + got, &scratch[..n])?;
        got += n as u64;
        if n < net::MAX_BYTES {
            break;
        }
    }
    if got == 0 { Ok(None) } else { Ok(Some(got as i64)) }
}

pub fn read(t: &mut Task, _ti: usize, fd: u64, buf: u64, len: u64) -> Action {
    let si = match sock_of(t, fd) {
        Ok(s) => s,
        Err(e) => return Action::Ret(-e),
    };
    if !t.mm.check(buf, len) {
        return Action::Ret(-EFAULT);
    }
    match recv_into(t, si, buf, len) {
        Ok(Some(n)) => Action::Ret(n),
        Ok(None) => {
            rearm(t, fd, EPOLLIN);
            if t.fd(fd).map(|f| f.flags & O_NONBLOCK != 0).unwrap_or(true) {
                Action::Ret(-EAGAIN)
            } else {
                Action::Park(Wait::Socket { deadline: None })
            }
        }
        Err(e) => Action::Ret(-e),
    }
}

/// The fd ran dry (EAGAIN, or a short write): its edge-triggered epoll items report the
/// readiness again next time, as on Linux. Without this a socket whose buffer filled and
/// drained between two epoll_waits never woke a waiting nginx (a download on the same node).
fn rearm(t: &mut Task, fd: u64, bits: u32) {
    for ep in t.epolls.iter_mut().flatten() {
        for item in ep.items.iter_mut().filter(|i| i.fd == fd) {
            item.last &= !bits;
        }
    }
}

pub fn write(t: &mut Task, fd: u64, data: &[u8]) -> Result<i64, i64> {
    let r = write_inner(t, fd, data);
    if !matches!(r, Ok(n) if n as usize == data.len()) {
        rearm(t, fd, EPOLLOUT);
    }
    r
}

fn write_inner(t: &mut Task, fd: u64, data: &[u8]) -> Result<i64, i64> {
    let si = sock_of(t, fd)?;
    let s = t.sockets[si].as_ref().ok_or(EBADF)?;
    let SockState::Connected(h) = s.state else { return Err(ENOTCONN) };
    let ep = s.ep;
    let mut sent = 0usize;
    for chunk in data.chunks(net::MAX_BYTES) {
        let r = ipc::Message::new(net::TCP_SEND).word(h).bytes(chunk).call(ep).map_err(|_| EIO)?;
        if r.label() != 0 {
            return Err(EPIPE);
        }
        let q = r.word(0) as usize;
        sent += q;
        if q < chunk.len() {
            break;
        }
    }
    if sent == 0 && !data.is_empty() {
        return Err(EAGAIN);
    }
    Ok(sent as i64)
}

/// `sendfile` from a store file to a socket: casd fills the bulk frame and netd sends from
/// it. No more is read than the socket can queue now, so no byte is read twice (a server
/// socket queues 16 KiB, sendfile asks for up to 64 KiB at a time).
pub fn sendfile_store(t: &mut Task, fd: u64, ino: u64, pos: u64, count: u64) -> Result<i64, i64> {
    let si = sock_of(t, fd)?;
    let s = t.sockets[si].as_ref().ok_or(EBADF)?;
    let SockState::Connected(h) = s.state else { return Err(ENOTCONN) };
    let ep = s.ep;
    let r = ipc::Message::new(net::TCP_INFO).word(h).call(ep).map_err(|_| EIO)?;
    if r.label() != 0 {
        return Err(EPIPE);
    }
    let want = (count as usize).min(r.word(6) as usize).min(BULK_BYTES);
    if want == 0 {
        if count == 0 {
            return Ok(0);
        }
        rearm(t, fd, EPOLLOUT);
        return Err(EAGAIN);
    }
    let (read, sent) = with_bulk(|frame, _| {
        let n = crate::remote::read_frame(ino, pos, want, frame)?;
        if n == 0 {
            return Ok((0, 0));
        }
        let r = ipc::Message::new(net::TCP_SEND_FRAME).word(h).word(n as u64).word(0).cap(frame).call(ep).map_err(|_| EIO)?;
        if r.label() != 0 {
            return Err(EPIPE);
        }
        Ok((n, r.word(0) as usize))
    })?;
    if sent < want {
        rearm(t, fd, EPOLLOUT);
    }
    if sent == 0 && read != 0 {
        return Err(EAGAIN);
    }
    Ok(sent as i64)
}

fn msghdr_iov(t: &Task, msg: u64) -> Result<Vec<(u64, u64)>, i64> {
    // struct msghdr: name, namelen, iov, iovlen, control, controllen, flags
    let iov = t.mm.read_u64(msg + 16)?;
    let iovlen = t.mm.read_u64(msg + 24)?.min(64);
    let s = t.mm.slice(iov, iovlen * 16)?;
    Ok((0..iovlen as usize)
        .map(|i| (u64::from_le_bytes(s[i * 16..i * 16 + 8].try_into().unwrap()), u64::from_le_bytes(s[i * 16 + 8..i * 16 + 16].try_into().unwrap())))
        .collect())
}

fn sendmsg(t: &mut Task, fd: u64, msg: u64) -> Result<i64, i64> {
    let mut data = Vec::new();
    for (base, len) in msghdr_iov(t, msg)? {
        data.extend_from_slice(t.mm.slice(base, len)?);
    }
    if let FdKind::Local(p, e) = t.fd(fd)?.kind {
        let (control, controllen) = (t.mm.read_u64(msg + 32)?, t.mm.read_u64(msg + 40)?);
        let fds = if control != 0 { crate::local::fds_from_cmsg(t, control, controllen) } else { Vec::new() };
        return crate::local::write(p, e, &data, fds);
    }
    write(t, fd, &data)
}

/// recvmsg on a socket or a pair end. `Ok(None)`: nothing yet (the caller parks or EAGAINs).
fn recvmsg_into(t: &mut Task, fd: u64, msg: u64) -> Result<Option<i64>, i64> {
    let Some((base, len)) = msghdr_iov(t, msg)?.into_iter().find(|(_, l)| *l > 0) else { return Ok(Some(0)) };
    t.mm.write_u32(msg + 48, 0)?; // msg_flags: nothing truncated
    if let FdKind::Local(p, e) = t.fd(fd)?.kind {
        let out = t.mm.slice(base, len)?;
        let Some((n, fds)) = crate::local::read(p, e, out)? else { return Ok(None) };
        let (control, controllen) = (t.mm.read_u64(msg + 32)?, t.mm.read_u64(msg + 40)?);
        let written = crate::local::fds_to_cmsg(t, fds, control, controllen);
        t.mm.write_u64(msg + 40, written)?;
        return Ok(Some(n as i64));
    }
    let si = sock_of(t, fd)?;
    recv_into(t, si, base, len)
}

fn recvmsg(t: &mut Task, _ti: usize, fd: u64, msg: u64) -> Action {
    match recvmsg_into(t, fd, msg) {
        Ok(Some(n)) => Action::Ret(n),
        Ok(None) => {
            if t.fd(fd).map(|f| f.flags & O_NONBLOCK != 0).unwrap_or(true) {
                Action::Ret(-EAGAIN)
            } else {
                Action::Park(Wait::Socket { deadline: None })
            }
        }
        Err(e) => Action::Ret(-e),
    }
}

fn shutdown(t: &mut Task, fd: u64) -> Result<i64, i64> {
    let si = sock_of(t, fd)?;
    let s = t.sockets[si].as_ref().ok_or(EBADF)?;
    if let SockState::Connected(h) = s.state {
        let _ = ipc::Message::new(net::TCP_SHUTDOWN).word(h).call(s.ep);
    }
    Ok(0)
}

fn sockname(t: &mut Task, fd: u64, addr: u64, lenp: u64, peer: bool) -> Result<i64, i64> {
    let si = sock_of(t, fd)?;
    let s = t.sockets[si].as_ref().ok_or(EBADF)?;
    let (ip, port) = match (s.handle(), peer) {
        (Some(h), _) => {
            let i = info(s.ep, h).ok_or(ENOTCONN)?;
            if peer { (i[3] as u32, i[4] as u16) } else { (i[1] as u32, i[2] as u16) }
        }
        (None, true) => return Err(ENOTCONN),
        (None, false) => (0, s.bound_port),
    };
    let ip = if ip == 0 && !peer { task_ip(t) } else { ip };
    write_sockaddr(t, addr, lenp, ip, port)?;
    Ok(0)
}

fn getsockopt(t: &mut Task, a: [u64; 6]) -> Result<i64, i64> {
    let si = sock_of(t, a[0])?;
    let (level, name, val, lenp) = (a[1], a[2], a[3], a[4]);
    let v: u32 = match (level, name) {
        (1, 3) => 1,                                                           // SO_TYPE
        (1, 4) => 0,                                                           // SO_ERROR
        (1, 7) | (1, 8) => 16384,                                              // SO_SNDBUF / SO_RCVBUF
        (1, 30) => matches!(t.sockets[si].as_ref().map(|s| &s.state), Some(SockState::Listening(_))) as u32, // SO_ACCEPTCONN
        _ => 0,
    };
    if val != 0 {
        t.mm.write_u32(val, v)?;
    }
    if lenp != 0 {
        t.mm.write_u32(lenp, 4)?;
    }
    Ok(0)
}

// --- epoll / poll -----------------------------------------------------------------------------

fn epoll_of(t: &mut Task, epfd: u64) -> Result<usize, i64> {
    match t.fd(epfd)?.kind {
        FdKind::Epoll(e) => Ok(e),
        _ => Err(EINVAL),
    }
}

fn epoll_ctl(t: &mut Task, epfd: u64, op: u64, fd: u64, ev: u64) -> Result<i64, i64> {
    let ei = epoll_of(t, epfd)?;
    t.fd(fd)?;
    let (events, data) = if op == EPOLL_CTL_DEL {
        (0, 0)
    } else {
        let s = t.mm.slice(ev, 12)?;
        (u32::from_le_bytes(s[0..4].try_into().unwrap()), u64::from_le_bytes(s[4..12].try_into().unwrap()))
    };
    let ep = t.epolls[ei].as_mut().ok_or(EBADF)?;
    let pos = ep.items.iter().position(|i| i.fd == fd);
    match op {
        EPOLL_CTL_ADD => {
            if pos.is_some() {
                return Err(EEXIST);
            }
            ep.items.push(EpItem { fd, events, data, last: 0 });
        }
        EPOLL_CTL_MOD => {
            let i = pos.ok_or(ENOENT)?;
            ep.items[i].events = events;
            ep.items[i].data = data;
            ep.items[i].last = 0;
        }
        EPOLL_CTL_DEL => {
            let i = pos.ok_or(ENOENT)?;
            ep.items.remove(i);
        }
        _ => return Err(EINVAL),
    }
    Ok(0)
}

fn epoll_wait(t: &mut Task, epfd: u64, events: u64, max: u64, deadline: Option<u64>) -> Action {
    let ei = match epoll_of(t, epfd) {
        Ok(e) => e,
        Err(e) => return Action::Ret(-e),
    };
    let max = max.clamp(1, 64) as usize;
    if !t.mm.check(events, (max * 12) as u64) {
        return Action::Ret(-EFAULT);
    }
    let fds: Vec<(u64, u32)> = match &t.epolls[ei] {
        Some(ep) => ep.items.iter().map(|i| (i.fd, i.events)).collect(),
        None => return Action::Ret(-EBADF),
    };
    let mut out: Vec<(u32, u64)> = Vec::new();
    for (k, (fd, interest)) in fds.iter().enumerate() {
        let bits = ready_bits(t, *fd) & (interest | EPOLLERR | EPOLLHUP);
        let ep = t.epolls[ei].as_mut().unwrap();
        let Some(item) = ep.items.get_mut(k) else { continue };
        let report = if interest & EPOLLET != 0 { bits != 0 && bits != item.last } else { bits != 0 };
        item.last = bits;
        if report {
            out.push((bits, item.data));
            if interest & EPOLLONESHOT != 0 {
                item.events = 0;
            }
            if out.len() == max {
                break;
            }
        }
    }
    if out.is_empty() {
        return match deadline {
            Some(d) if now_us() >= d => Action::Ret(0),
            _ => Action::Park(Wait::Epoll { deadline }),
        };
    }
    for (i, (bits, data)) in out.iter().enumerate() {
        let at = events + (i * 12) as u64;
        let _ = t.mm.write_u32(at, *bits);
        let _ = t.mm.write_bytes(at + 4, &data.to_le_bytes());
    }
    Action::Ret(out.len() as i64)
}

fn poll(t: &mut Task, fds: u64, n: u64, deadline: Option<u64>) -> Action {
    let n = n.min(256);
    let s = match t.mm.slice(fds, n * 8) {
        Ok(s) => s.to_vec(),
        Err(e) => return Action::Ret(-e),
    };
    let mut ready = 0;
    for i in 0..n as usize {
        let fd = i32::from_le_bytes(s[i * 8..i * 8 + 4].try_into().unwrap());
        let want = u16::from_le_bytes(s[i * 8 + 4..i * 8 + 6].try_into().unwrap()) as u32;
        let revents = if fd < 0 { 0 } else { ready_bits(t, fd as u64) & (want | EPOLLERR | EPOLLHUP | 0x20) };
        let _ = t.mm.write_bytes(fds + (i * 8 + 6) as u64, &(revents as u16).to_le_bytes());
        if revents != 0 {
            ready += 1;
        }
    }
    if ready == 0 {
        return match deadline {
            Some(d) if now_us() >= d => Action::Ret(0),
            _ => Action::Park(Wait::Poll { deadline }),
        };
    }
    Action::Ret(ready)
}

// --- fd table hooks -----------------------------------------------------------------------------

pub fn close_socket(t: &mut Task, si: usize) {
    if let Some(Some(s)) = t.sockets.get_mut(si) {
        s.refs = s.refs.saturating_sub(1);
        if s.refs == 0 {
            s.close();
            t.sockets[si] = None;
        }
    }
}

/// Drop `fd` from every epoll interest list.
pub fn forget_fd(t: &mut Task, fd: u64) {
    for ep in t.epolls.iter_mut().flatten() {
        ep.items.retain(|i| i.fd != fd);
    }
}

pub fn socket_dup(t: &mut Task, si: usize) {
    if let Some(Some(s)) = t.sockets.get_mut(si) {
        s.refs += 1;
    }
}

pub fn readable_bytes(t: &Task, si: usize) -> usize {
    match t.sockets.get(si).and_then(|s| s.as_ref()).and_then(|s| s.handle().and_then(|h| info(s.ep, h))) {
        Some(i) => i[5] as usize,
        None => 0,
    }
}

/// A parked network wait: re-run the syscall; still parked means not ready. Returns the
/// result and the deadline to keep watching.
pub fn check_wait(t: &mut Task, ti: usize, w: &Wait, now: u64) -> (Option<i64>, Option<u64>) {
    let deadline = match w {
        Wait::Socket { deadline, .. } | Wait::Epoll { deadline, .. } | Wait::Poll { deadline, .. } => *deadline,
        _ => None,
    };
    if let Some(d) = deadline
        && now >= d
    {
        return (Some(if matches!(w, Wait::Socket { .. }) { -EAGAIN } else { 0 }), None);
    }
    let mut regs = t.threads[ti].regs;
    match crate::sys::dispatch(t, ti, &mut regs) {
        Action::Ret(v) => (Some(v), None),
        Action::Park(_) => (None, deadline),
        Action::Regs | Action::Kill => (Some(0), None),
    }
}

// --- moving to another node (One-machine W3; `migrate.rs`) ----------------------------------------

/// A handle that no netd knows: a connection that did not survive a move (it reads as reset).
pub const DEAD_HANDLE: u64 = u64::MAX;

/// A socket as (kind, handle, bound port, refs): kind 0 unbound, 1 bound, 2 listening,
/// 3 connected.
pub fn sock_parts(s: &Socket) -> (u8, u64, u16, u32) {
    match s.state {
        SockState::Unbound => (0, 0, s.bound_port, s.refs),
        SockState::Bound(p) => (1, p as u64, s.bound_port, s.refs),
        SockState::Listening(h) => (2, h, s.bound_port, s.refs),
        SockState::Connected(h) => (3, h, s.bound_port, s.refs),
    }
}

pub fn sock_from(kind: u8, handle: u64, port: u16, refs: u32, ep: CapSlot) -> Socket {
    let state = match kind {
        1 => SockState::Bound(handle as u16),
        2 => SockState::Listening(handle),
        3 => SockState::Connected(handle),
        _ => SockState::Unbound,
    };
    Socket { state, refs, bound_port: port, ep, connecting: false }
}

/// The endpoint for a moved task's socket handles (its network's, as `handle_ep`).
pub fn task_handle_ep(t: &Task) -> CapSlot {
    handle_ep(t)
}

/// Whether a moved task's connections came along (they did when it has a network of its
/// own: its interface's TCP table moved with it).
pub fn connections_move(t: &Task) -> bool {
    t.net != 0
}

/// Listen on `port` again, on the task's network here (its listener came with it).
pub fn relisten(t: &Task, port: u16, ep: CapSlot) -> Option<u64> {
    let lep = netd_of(t);
    let r = ipc::Message::new(net::TCP_LISTEN).word(port as u64).word(8).call(lep).ok()?;
    if r.label() != 0 {
        return None;
    }
    let h = r.word(0);
    subscribe(ep, h);
    Some(h)
}

/// `users` sockets share netd handle `h` on `ep` (one is the default).
pub fn share_handle(ep: CapSlot, h: u64, users: u32) {
    if users > 1 {
        HANDLE_REFS.lock().insert((ep, h), users);
    }
}

pub fn epoll_parts(e: &Epoll) -> Vec<(u64, u32, u64)> {
    e.items.iter().map(|i| (i.fd, i.events, i.data)).collect()
}

/// An epoll set rebuilt elsewhere: every item reports afresh (`last` = 0).
pub fn epoll_from(items: Vec<(u64, u32, u64)>) -> Epoll {
    Epoll { items: items.into_iter().map(|(fd, events, data)| EpItem { fd, events, data, last: 0 }).collect() }
}
