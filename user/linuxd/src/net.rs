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
use crate::netlink::AF_NETLINK;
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
/// here and kept: one request per read instead of one per `net::MAX_BYTES`. 64 KiB: netd
/// maps the whole frame for each request, and a camera stream brings far less per fetch.
const BULK_BYTES: usize = 64 << 10;
/// Kept frames: a thread takes the first one free. More than linuxd has threads that make
/// socket calls (its serve threads and the event thread): a caller that finds none free
/// allocates, maps, unmaps and frees a frame of its own (counted in FETCHES[3]).
const BULK_FRAMES: usize = 16;
static BULK: [spin::Mutex<Option<(CapSlot, u64)>>; BULK_FRAMES] = [const { spin::Mutex::new(None) }; BULK_FRAMES];

/// Runs `f` with a bulk frame (its cap and bytes); with a frame of its own while other
/// threads hold all the kept ones.
fn with_bulk<T>(f: impl FnOnce(CapSlot, &mut [u8]) -> Result<T, i64>) -> Result<T, i64> {
    let pages = (BULK_BYTES / 4096) as u64;
    // SAFETY (both slices): BULK_BYTES mapped read-write at va while the frame is in use.
    for slot in &BULK {
        let Some(mut g) = slot.try_lock() else { continue };
        if g.is_none() {
            *g = Some(mem::alloc_mapped(pages).map_err(|_| ENOMEM)?);
        }
        let (frame, va) = g.unwrap();
        return f(frame, unsafe { core::slice::from_raw_parts_mut(va as *mut u8, BULK_BYTES) });
    }
    FETCHES[3].fetch_add(1, Ordering::Relaxed);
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
    // Declared no network (N12): not the node's outbound address either. Said once per
    // program, so a manifest that needs the line is easy to find.
    if t.no_network {
        static TOLD: spin::Mutex<alloc::vec::Vec<alloc::string::String>> = spin::Mutex::new(alloc::vec::Vec::new());
        let mut told = TOLD.lock();
        if !told.iter().any(|n| *n == t.name) && told.len() < 256 {
            told.push(t.name.clone());
            prism_rt::dprintln!("linuxd: {}: outbound refused: its manifest declares no network (add \"net\" to its services)", t.name);
        }
        return 0;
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
/// The interfaces a program has, for netlink's dumps: loopback, then one per network of
/// its workload (eth0, eth1, ... in the manifest's order) with what netd says of it now.
/// A program without a network of its own sends from the node's address: it sees that
/// address (as getsockname shows it already) on an eth0 without the node's MAC. One that
/// declared no network sees loopback alone.
pub fn interfaces(t: &Task) -> Vec<crate::netlink::Interface> {
    use crate::netlink::Interface;
    let mut list = alloc::vec![Interface { name: alloc::string::String::from("lo"), loopback: true, mac: [0; 6], ip: 0x7F00_0001, prefix: 8, link_up: true }];
    let mut add = |ep: CapSlot, own: bool| {
        if let Ok(r) = ipc::Message::new(net::INFO).call(ep)
            && r.label() == 0
        {
            let mac = r.word(0).to_be_bytes();
            let mut m = [0u8; 6];
            if own {
                m.copy_from_slice(&mac[2..8]);
            }
            list.push(Interface { name: alloc::format!("eth{}", list.len() - 1), loopback: false, mac: m, ip: r.word(1) as u32, prefix: r.word(2) as u8, link_up: r.word(4) != 0 });
        }
    };
    if let Some(nets) = t.nets.as_deref() {
        for n in &nets.0 {
            add(n.ep, true);
        }
    } else if t.net != 0 {
        add(t.net, true);
    } else if !t.no_network {
        add(NETD, false);
    }
    list
}

/// `netd` handles referenced by more than one task (after `fork`): handle -> tasks. A handle
/// that is absent belongs to one task.
/// Keyed by (endpoint, handle): handles are per network in netd.
static HANDLE_REFS: spin::Mutex<BTreeMap<(CapSlot, u64), u32>> = spin::Mutex::new(BTreeMap::new());

fn retain_handle(ep: CapSlot, h: u64) {
    *HANDLE_REFS.lock().entry((ep, h)).or_insert(1) += 1;
}

/// Drop one task's reference: (it was the last, bytes read ahead that nobody will read).
fn release_handle(ep: CapSlot, h: u64) -> (bool, usize) {
    let mut m = HANDLE_REFS.lock();
    let last = match m.get_mut(&(ep, h)) {
        Some(n) if *n > 1 => {
            *n -= 1;
            false
        }
        Some(_) => {
            m.remove(&(ep, h));
            true
        }
        None => true,
    };
    let unread = if last { RX_AHEAD.lock().remove(&(ep, h)).map_or(0, |q| q.lock().len()) } else { 0 };
    (last, unread)
}

/// Bytes already taken from netd, per connection handle (shared by the tasks that share
/// the handle after `fork`, as the socket buffer is on Linux): the receive buffer on this
/// side of the IPC. A read or a poll that finds it empty takes everything netd holds for
/// the connection in one call (`fetch`); reads and polls are then served from here until
/// it is empty again. FFmpeg's RTSP client reads a camera stream as poll, 4 header bytes,
/// poll, the packet: five round trips to netd for every packet before, each one a trip to
/// netd's CPU and back, which is where a node's CPUs went with a few cameras streaming.
/// Never more than one `fetch` (BULK_BYTES) is held, so a program that does not read
/// still fills netd's buffer and closes the sender's window.
/// Each connection's buffer has its own lock and is allocated once, at the fetch size: the
/// map's lock is held only to find it, so readers of different streams do not wait for
/// each other's copies, and a busy stream does not go through linuxd's heap.
static RX_AHEAD: spin::Mutex<BTreeMap<(CapSlot, u64), Ahead>> = spin::Mutex::new(BTreeMap::new());
type Ahead = alloc::sync::Arc<spin::Mutex<alloc::collections::VecDeque<u8>>>;
/// Fetches from netd, the bytes they brought, reads served from the read-ahead buffer, and
/// fetches that found every kept bulk frame busy (diagnostics; linuxd's 30 s summary).
pub static FETCHES: [core::sync::atomic::AtomicU64; 4] = [const { core::sync::atomic::AtomicU64::new(0) }; 4];

/// The read-ahead buffer of a connection, if it has one.
fn ahead_of(ep: CapSlot, h: u64) -> Option<Ahead> {
    RX_AHEAD.lock().get(&(ep, h)).cloned()
}

/// Take everything netd holds for connection `h` (up to BULK_BYTES) in one call: the
/// first `len` bytes go to the program's buffer at `buf` when `to` names one, the rest is
/// kept in the read-ahead buffer. Returns (bytes given to the program, bytes taken from
/// netd, the connection's state and readiness after the read: `net::TCP_*` in the low
/// byte, `net::READY_*` above it).
fn fetch(ep: CapSlot, h: u64, to: Option<(&mut Task, u64, u64)>) -> Result<(usize, usize, u64), i64> {
    with_bulk(|frame, b| {
        let r = ipc::Message::new(net::TCP_RECV_FRAME).word(h).word(BULK_BYTES as u64).word(0).word(1).word(1).cap(frame).call(ep).map_err(|_| EIO)?;
        if r.label() != 0 {
            return Err(ECONNRESET);
        }
        let n = (r.word(1) as usize).min(BULK_BYTES);
        // A small read arrives in the reply itself (data[4] asked for that): into the
        // frame's mapping here, so the rest is the same either way.
        if r.len() > 2 && r.bytes_at(2, &mut b[..n]) != n {
            return Err(EIO);
        }
        FETCHES[0].fetch_add(1, Ordering::Relaxed);
        FETCHES[1].fetch_add(n as u64, Ordering::Relaxed);
        let mut give = 0;
        let mut failed = None;
        if let Some((t, buf, len)) = to {
            give = n.min(len as usize);
            if let Err(e) = t.mm.write_bytes(buf, &b[..give]) {
                // Taken from netd already: kept for the next read rather than lost.
                give = 0;
                failed = Some(e);
            }
        }
        if give < n {
            let q = ahead_of(ep, h).unwrap_or_else(|| {
                RX_AHEAD.lock().entry((ep, h)).or_insert_with(|| alloc::sync::Arc::new(spin::Mutex::new(alloc::collections::VecDeque::with_capacity(BULK_BYTES)))).clone()
            });
            q.lock().extend(&b[give..n]);
        }
        match failed {
            Some(e) => Err(e),
            None => Ok((give, n, r.word(0))),
        }
    })
}

/// A task with bytes read ahead of one of its connections (they do not travel with a
/// moving task; it moves once its program has read them).
pub fn has_read_ahead(t: &Task) -> bool {
    t.sockets.iter().flatten().any(|s| matches!(s.state, SockState::Connected(h) if !s.dgram && ahead_len(s.ep, h) > 0))
}

/// A new connection under (endpoint slot, handle): nothing read ahead under that key
/// belongs to it. Both numbers are reused (a capability slot freed by a closed socket,
/// a handle netd gave out before), and a read finishing after its socket was closed could
/// leave bytes there: a new RTSP session then began with the old one's ("Invalid data
/// found when processing input" from Frigate's ffmpeg on every reconnect).
fn fresh_connection(ep: CapSlot, h: u64) {
    if RX_AHEAD.lock().remove(&(ep, h)).is_some_and(|q| !q.lock().is_empty()) {
        prism_rt::dprintln!("linuxd: stale read-ahead dropped for a new connection (handle {h})");
    }
    HANDLE_REFS.lock().remove(&(ep, h));
}

fn ahead_len(ep: CapSlot, h: u64) -> usize {
    ahead_of(ep, h).map_or(0, |q| q.lock().len())
}

/// Serve `len` bytes from the read-ahead buffer: the bytes copied, 0 when it is empty.
fn take_ahead(t: &mut Task, ep: CapSlot, h: u64, buf: u64, len: u64) -> Result<usize, i64> {
    let Some(q) = ahead_of(ep, h) else { return Ok(0) };
    let mut q = q.lock();
    let n = q.len().min(len as usize);
    if n == 0 {
        return Ok(0);
    }
    // Straight from the buffer's two halves into the program's memory: a Vec per read put
    // every recvfrom (about 4,500 a second per camera stream) through linuxd's one heap.
    let (a, b) = q.as_slices();
    let first = a.len().min(n);
    t.mm.write_bytes(buf, &a[..first])?;
    if first < n {
        t.mm.write_bytes(buf + first as u64, &b[..n - first])?;
    }
    q.drain(..n);
    FETCHES[2].fetch_add(1, Ordering::Relaxed);
    Ok(n)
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
    pub bound_ip: u32,
    /// The netd endpoint its handle belongs to (handles are per network): ours for the
    /// node's network, else a copy of its task's network endpoint, kept until the last
    /// reference to the handle goes (forked children share it).
    pub ep: CapSlot,
    /// `connect` started and the handshake has not finished yet.
    pub connecting: bool,
    /// A `SOCK_DGRAM` (UDP) socket: `Connected(h)` then holds its netd UDP handle, tagged
    /// with `UDP_TAG` so it never collides with a TCP handle of the same number.
    pub dgram: bool,
    /// The default destination of a connected UDP socket.
    pub peer: Option<(u32, u16)>,
    /// TCP_NODELAY as the program set it (given to netd once the socket has a handle).
    pub nodelay: bool,
}

/// Marks a UDP handle in `SockState::Connected` (netd's UDP handles are a space of their own).
pub const UDP_TAG: u64 = 1 << 48;

impl Socket {
    fn stream(state: SockState, ep: CapSlot) -> Socket {
        Socket { state, refs: 1, bound_port: 0, bound_ip: 0, ep, connecting: false, dgram: false, peer: None, nodelay: false }
    }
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
            && let (true, unread) = release_handle(self.ep, h)
        {
            if self.dgram {
                let _ = ipc::Message::new(net::UDP_CLOSE).word(h & !UDP_TAG).call(self.ep);
            } else {
                // Bytes read ahead that the program never took are unread bytes to netd
                // (it resets such a connection, as Linux does).
                let _ = ipc::Message::new(net::TCP_CLOSE).word(h).word((unread > 0) as u64).call(self.ep);
            }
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
    /// For an eventfd: its write count when last reported. Each write is an edge of its
    /// own, as on Linux, whether or not the readiness changed.
    writes: u64,
}

#[derive(Clone)]
pub struct Epoll {
    items: Vec<EpItem>,
}

impl Epoll {
    /// Descriptors registered with it (diagnostics).
    pub fn len(&self) -> usize { self.items.len() }
}

/// The wake-up key of what descriptor `fd` refers to, or None when no targeted wake-up
/// names it (the thread is then re-checked on every pass, as before).
fn fd_key(t: &Task, fd: u64) -> Option<u64> {
    match &t.fd(fd).ok()?.kind {
        FdKind::Pipe(p, _) => Some(crate::wake::key_pipe(*p)),
        FdKind::Local(p, _) => Some(crate::wake::key_pair(*p)),
        FdKind::Unix(socket) => socket.end().ok().map(|(p, _)| crate::wake::key_pair(p)),
        FdKind::EventFd(e) => Some(crate::wake::key_eventfd(*e)),
        FdKind::Socket(_) => Some(crate::wake::KEY_NET),
        _ => None,
    }
}

/// The wake-up keys a parked poll, epoll_wait or socket/pipe read or write waits on; None
/// when they cannot be told (always re-checked). Deadlines are handled apart.
pub fn wait_keys(t: &Task, ti: usize) -> Option<Vec<u64>> {
    let th = t.threads.get(ti)?;
    let w = th.wait.as_ref()?;
    if let crate::task::Wait::Sleep(_) = w {
        return Some(Vec::new());
    }
    if !matches!(w, crate::task::Wait::Socket { .. } | crate::task::Wait::Poll { .. } | crate::task::Wait::Epoll { .. }) {
        return None;
    }
    let a = th.regs.args();
    match th.regs.nr() {
        SYS_READ | SYS_WRITE | SYS_READV | SYS_WRITEV | SYS_RECVFROM | SYS_SENDTO | SYS_RECVMSG | SYS_SENDMSG
        | SYS_ACCEPT | SYS_ACCEPT4 | SYS_CONNECT | SYS_SENDFILE => fd_key(t, a[0]).map(|k| alloc::vec![k]),
        SYS_POLL | SYS_PPOLL => {
            let n = a[1].min(256);
            let s = t.mm.peek(a[0], n * 8).ok()?;
            let mut keys = Vec::new();
            for i in 0..n as usize {
                let fd = i32::from_le_bytes(s[i * 8..i * 8 + 4].try_into().ok()?);
                if fd < 0 {
                    continue;
                }
                let k = fd_key(t, fd as u64)?;
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
            Some(keys)
        }
        SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT => {
            let FdKind::Epoll(ei) = t.fd(a[0]).ok()?.kind else { return None };
            let ep = t.epolls.get(ei)?.as_ref()?;
            let mut keys = Vec::new();
            for item in &ep.items {
                // A nested epoll set (or anything without a key): no targeting.
                let k = fd_key(t, item.fd)?;
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
            Some(keys)
        }
        _ => None,
    }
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

/// Let `netd` wake our event thread when a datagram arrives on UDP handle `handle`.
fn subscribe_udp(ep: CapSlot, handle: u64) {
    let ntf = crate::event_ntf();
    if let Ok(copy) = cap::copy(0, ntf, 0, Rights::SEND) {
        let _ = ipc::Message::new(net::UDP_SUBSCRIBE).word(handle & !UDP_TAG).word(crate::BIT_NET).cap(copy).call(ep);
        let _ = cap::delete(copy);
    }
}

/// Readiness and addresses of any bound socket, TCP or UDP: [bits, local ip, local port,
/// remote ip, remote port, bytes waiting].
fn sock_info(s: &Socket) -> Option<[u64; 6]> {
    let h = s.handle()?;
    if !s.dgram {
        return info(s.ep, h);
    }
    let r = ipc::Message::new(net::UDP_INFO).word(h & !UDP_TAG).call(s.ep).ok()?;
    if r.label() != 0 {
        return None;
    }
    let (pip, pport) = s.peer.unwrap_or((0, 0));
    Some([r.word(0), r.word(1), r.word(2), pip as u64, pport as u64, r.word(3)])
}

/// The netd UDP handle (untagged) and endpoint of socket `si`, opened on an ephemeral port
/// first if it is not bound yet (`sendto` on a fresh socket does that on Linux too).
fn udp_handle(t: &mut Task, si: usize) -> Result<(u64, CapSlot), i64> {
    let s = t.sockets[si].as_ref().ok_or(EBADF)?;
    if !s.dgram {
        return Err(ENOTSOCK);
    }
    if let SockState::Connected(h) = s.state {
        return Ok((h & !UDP_TAG, s.ep));
    }
    let (port, ip) = (s.bound_port, s.bound_ip);
    udp_open(t, si, port, ip)
}

/// Bind UDP socket `si` in netd: `port` 0 picks an ephemeral one.
fn udp_open(t: &mut Task, si: usize, port: u16, ip: u32) -> Result<(u64, CapSlot), i64> {
    // Asked before the request is built: both use this thread's IPC buffer.
    let ep = crate::netsel::pick_udp(t, ip)?.unwrap_or_else(|| netd_of(t));
    let r = ipc::Message::new(net::UDP_OPEN).word(port as u64).word(ip as u64).call(ep).map_err(|_| EIO)?;
    if r.label() != 0 {
        prism_rt::dprintln!("linuxd: {}: udp bind port {port} refused by netd (label {})", t.name, r.label());
    }
    match r.label() {
        0 => {}
        1 => return Err(EADDRINUSE),
        3 => return Err(EACCES),
        net::E_LIMIT => return Err(EMFILE),
        _ => return Err(ENETUNREACH),
    }
    let (h, bound) = (r.word(0), r.word(1) as u16);
    let hep = crate::netsel::handle(t, ep).unwrap_or_else(|| handle_ep(t));
    let s = t.sockets[si].as_mut().ok_or(EBADF)?;
    s.state = SockState::Connected(h | UDP_TAG);
    s.ep = hep;
    s.bound_port = bound;
    subscribe_udp(hep, h);
    Ok((h, hep))
}

/// Send one datagram from UDP socket `si`.
fn udp_sendto(t: &mut Task, si: usize, ip: u32, port: u16, data: &[u8]) -> Result<i64, i64> {
    if data.len() > net::UDP_MAX_BYTES {
        return Err(EMSGSIZE);
    }
    if port == 0 {
        return Err(EINVAL);
    }
    t.route_hint = ip;
    let (h, ep) = udp_handle(t, si)?;
    with_bulk(|frame, b| {
        b[..data.len()].copy_from_slice(data);
        let r = ipc::Message::new(net::UDP_SENDTO).word(h).word(ip as u64).word(port as u64).word(data.len() as u64).word(0).cap(frame).call(ep).map_err(|_| EIO)?;
        match r.label() {
            0 => Ok(data.len() as i64),
            2 => Err(EAGAIN),
            _ => Err(ENETUNREACH),
        }
    })
}

/// Receive one datagram into `buf` (longer ones are truncated, as on Linux): Ok(None) =
/// nothing waiting. Returns (bytes, source ip, source port).
fn udp_recv(t: &mut Task, si: usize, buf: u64, len: u64) -> Result<Option<(i64, u32, u16)>, i64> {
    let (h, ep) = udp_handle(t, si)?;
    let want = (len as usize).min(BULK_BYTES);
    with_bulk(|frame, b| {
        let r = ipc::Message::new(net::UDP_RECVFROM).word(h).word(want as u64).word(0).cap(frame).call(ep).map_err(|_| EIO)?;
        match r.label() {
            0 => {
                let n = (r.word(2) as usize).min(want);
                t.mm.write_bytes(buf, &b[..n])?;
                Ok(Some((n as i64, r.word(0) as u32, r.word(1) as u16)))
            }
            2 => Ok(None),
            _ => Err(ECONNREFUSED),
        }
    })
}

/// The first DNS server of the task's network (its DHCP lease), or 0.
fn dns_server(t: &Task) -> u32 {
    let ep = crate::netsel::default_ep(t).unwrap_or_else(|| netd_of(t));
    if ep == 0 {
        return 0;
    }
    match ipc::Message::new(net::INFO).call(ep) {
        Ok(r) if r.label() == 0 && r.len() > net::INFO_DNS => r.word(net::INFO_DNS) as u32,
        _ => 0,
    }
}

/// Is this syscall about `/etc/resolv.conf`? The file is then refreshed from the network
/// before the syscall runs, so glibc's resolver asks the servers the lease named.
pub fn resolv_requested(t: &mut Task, nr: u64, a: [u64; 6]) -> bool {
    let pointer = match nr {
        SYS_OPEN | SYS_STAT | SYS_LSTAT | SYS_ACCESS => a[0],
        SYS_OPENAT | SYS_NEWFSTATAT | SYS_FACCESSAT | SYS_FACCESSAT2 | SYS_STATX => a[1],
        _ => return false,
    };
    matches!(t.mm.cstr(pointer).as_deref(), Ok("/etc/resolv.conf"))
}

pub fn refresh_resolv(t: &mut Task) {
    let dns = dns_server(t);
    if dns == 0 {
        return;
    }
    let [a, b, c, d] = dns.to_be_bytes();
    let text = alloc::format!("# From the network's DHCP lease (PrismOS linuxd).\nnameserver {a}.{b}.{c}.{d}\noptions timeout:2 attempts:2\n");
    t.vfs.put_file("/etc/resolv.conf", text.as_bytes());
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
    Ok(t.alloc_fd(FdKind::Socket(si), flags | O_RDWR)? as i64)
}

fn write_sockaddr(t: &mut Task, addr: u64, lenp: u64, ip: u32, port: u16) -> Result<(), i64> {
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

fn read_sockaddr(t: &mut Task, addr: u64, len: u64) -> Result<(u32, u16), i64> {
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

/// The fewest TCP sockets in a set for which `ready_many` asks netd once for all of them.
/// Below it each connection is asked by a `fetch`, which also brings its bytes (a program
/// polling one or two streams before every read: FFmpeg on a camera).
const READY_MANY_FROM: usize = 3;

/// The readiness of every TCP connection and listener among `fds`, in one call per network
/// (`net::TCP_READY`), sorted for `ready_bits`. Asked one by one, a server waiting on 50
/// connections made 50 calls to netd at every epoll_wait and again at every wake-up
/// (redis-benchmark with 50 clients: 1,400 requests a second, 16 ms each). Empty for a
/// small set, or when netd does not answer (the sockets are then asked one by one).
fn ready_many(t: &Task, fds: impl Iterator<Item = u64>) -> Vec<((CapSlot, u64), u64)> {
    let mut keys: Vec<(CapSlot, u64)> = fds
        .filter_map(|fd| match t.fd(fd).ok()?.kind {
            FdKind::Socket(si) => {
                let s = t.sockets.get(si)?.as_ref()?;
                match s.state {
                    SockState::Listening(h) | SockState::Connected(h) if !s.dgram => Some((s.ep, h)),
                    _ => None,
                }
            }
            _ => None,
        })
        .collect();
    if keys.len() < READY_MANY_FROM {
        return Vec::new();
    }
    // Each socket holds its own copy of its network's endpoint. A program with one network
    // of its own has every handle on that network: one call through the task's endpoint.
    // Otherwise (the node's address, several networks) sockets sharing an endpoint share a
    // call.
    let one = (t.net != 0 && t.nets.is_none()).then_some(t.net);
    keys.sort_unstable();
    keys.dedup();
    let mut out = Vec::with_capacity(keys.len());
    let mut at = 0;
    while at < keys.len() {
        let ep = keys[at].0;
        let n = keys[at..].iter().take(prism_abi::IPC_DATA_WORDS).take_while(|k| one.is_some() || k.0 == ep).count();
        let m = keys[at..at + n].iter().fold(ipc::Message::new(net::TCP_READY), |m, k| m.word(k.1));
        if let Ok(r) = m.call(one.unwrap_or(ep))
            && r.label() == 0
            && r.len() >= n
        {
            out.extend(keys[at..at + n].iter().enumerate().map(|(i, k)| (*k, r.word(i))));
        }
        at += n;
    }
    out
}

/// poll(2)-style readiness bits of any fd. `want` is what the caller asked about: a
/// connection asked only whether it can be read is answered from the read-ahead buffer
/// when that holds bytes, and otherwise by taking what netd holds (`fetch`), so that the
/// read that follows needs no call of its own.
///
/// `known` is what `ready_many` learned for the caller's whole set in one call: a socket
/// found there is answered from it.
fn ready_bits(t: &Task, fd: u64, want: u32, known: &[((CapSlot, u64), u64)]) -> u32 {
    let known_bits = |ep: CapSlot, h: u64| known.binary_search_by_key(&(ep, h), |k| k.0).ok().map(|i| known[i].1);
    let Ok(f) = t.fd(fd) else { return 0x20 }; // POLLNVAL
    match &f.kind {
        FdKind::Socket(si) => {
            let Some(Some(s)) = t.sockets.get(*si) else { return EPOLLERR | EPOLLHUP };
            if s.dgram {
                return match s.state {
                    SockState::Connected(_) => match sock_info(s) {
                        Some(i) => (if i[0] & net::READY_RECV != 0 { EPOLLIN } else { 0 }) | if i[0] & net::READY_SEND != 0 { EPOLLOUT } else { 0 },
                        None => EPOLLERR,
                    },
                    _ => EPOLLOUT,
                };
            }
            match s.state {
                SockState::Listening(h) => {
                    let i = known_bits(s.ep, h).map(|bits| [bits, 0, 0, 0, 0, 0]).or_else(|| info(s.ep, h));
                    match i {
                        Some(i) if i[0] & net::READY_RECV != 0 => EPOLLIN,
                        Some(_) => 0,
                        None => EPOLLERR,
                    }
                }
                SockState::Connected(h) => match {
                    let buffered = ahead_len(s.ep, h) > 0;
                    if let Some(bits) = known_bits(s.ep, h) {
                        Some(bits | if buffered { net::READY_RECV } else { 0 })
                    } else if want & EPOLLOUT != 0 {
                        info(s.ep, h).map(|i| i[0] | if buffered { net::READY_RECV } else { 0 })
                    } else if buffered {
                        // Errors and a peer's close are reported once the bytes are read.
                        return EPOLLIN;
                    } else {
                        fetch(s.ep, h, None).ok().map(|(_, n, state)| state >> 8 | if n > 0 { net::READY_RECV } else { 0 })
                    }
                } {
                    Some(bits) => {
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
        FdKind::EventFd(e) => crate::eventfd::ready(*e),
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
        FdKind::Unix(socket) => socket.ready(),
        FdKind::Shm(_) => EPOLLIN | EPOLLOUT,
        FdKind::Netlink(s) => crate::netlink::ready(s),
        FdKind::Inotify(i) => crate::inotify::ready(i),
    }
}

// --- syscalls --------------------------------------------------------------------------------

fn deadline_ms(timeout: i64) -> Option<u64> {
    if timeout < 0 { None } else { Some(now_us() + timeout as u64 * 1000) }
}

pub fn syscall(t: &mut Task, ti: usize, nr: u64, a: [u64; 6], _regs: &mut Regs) -> Action {
    // A netlink socket's calls are its own (netlink.rs).
    if matches!(nr, SYS_BIND | SYS_LISTEN | SYS_ACCEPT | SYS_ACCEPT4 | SYS_CONNECT | SYS_SENDTO | SYS_RECVFROM | SYS_SENDMSG | SYS_RECVMSG | SYS_SHUTDOWN | SYS_GETSOCKNAME | SYS_GETPEERNAME | SYS_SETSOCKOPT | SYS_GETSOCKOPT | SYS_SENDMMSG | SYS_RECVMMSG)
        && let Ok(FdKind::Netlink(s)) = t.fd(a[0]).map(|f| f.kind.clone())
    {
        return crate::netlink::syscall(t, &s, nr, a);
    }
    let r: Result<i64, i64> = match nr {
        SYS_SOCKET => socket(t, a[0], a[1], a[2]),
        SYS_SOCKETPAIR => crate::local::socketpair(t, a),
        SYS_BIND => bind(t, a[0], a[1], a[2]),
        SYS_LISTEN => listen(t, a[0], a[1]),
        SYS_ACCEPT => return accept(t, ti, a[0], a[1], a[2], 0),
        SYS_ACCEPT4 => return accept(t, ti, a[0], a[1], a[2], a[3]),
        SYS_CONNECT => return connect(t, a[0], a[1], a[2]),
        SYS_SENDTO => {
            let unix = matches!(t.fd(a[0]).map(|f| &f.kind), Ok(FdKind::Unix(_) | FdKind::Local(..)));
            let data = match t.mm.slice(a[1], a[2]) {
                Ok(s) => if unix { s[..s.len().min(crate::unix::BUFFER)].to_vec() } else { s.to_vec() },
                Err(e) => return Action::Ret(-e),
            };
            // A datagram to an explicit address.
            if a[4] != 0 && let Ok(si) = sock_of(t, a[0]) && t.sockets[si].as_ref().is_some_and(|s| s.dgram) {
                return Action::Ret(match read_sockaddr(t, a[4], a[5]).and_then(|(ip, port)| udp_sendto(t, si, ip, port, &data)) {
                    Ok(n) => n,
                    Err(e) => -e,
                });
            }
            let r = write(t, a[0], &data);
            if unix || is_stream(t, a[0]) { return unix_send_result(t, ti, a[0], r, a[3]); }
            r
        }
        SYS_SENDMSG => {
            let r = sendmsg(t, a[0], a[1]);
            if matches!(t.fd(a[0]).map(|f| &f.kind), Ok(FdKind::Unix(_) | FdKind::Local(..))) || is_stream(t, a[0]) { return unix_send_result(t, ti, a[0], r, a[2]); }
            r
        }
        SYS_RECVFROM => {
            if matches!(t.fd(a[0]).map(|f| &f.kind), Ok(FdKind::Unix(_) | FdKind::Local(..))) {
                if a[4] != 0 && let Err(e) = sockname(t, a[0], a[4], a[5], true) { return Action::Ret(-e); }
                return unix_read(t, a[0], a[1], a[2], a[3]);
            }
            if let Ok(si) = sock_of(t, a[0]) && t.sockets[si].as_ref().is_some_and(|s| s.dgram) {
                return recvfrom_dgram(t, a[0], si, a[1], a[2], a[3], a[4], a[5]);
            }
            return read(t, ti, a[0], a[1], a[2]);
        }
        SYS_RECVMSG => return recvmsg(t, ti, a[0], a[1], a[2]),
        // glibc's resolver sends the A and AAAA queries in one sendmmsg; each entry is a
        // 64-byte mmsghdr (a msghdr and its msg_len). Entries are sent in turn; an error
        // after the first message is reported by a short count, as on Linux.
        SYS_SENDMMSG => {
            let (fd, vec, vlen) = (a[0], a[1], (a[2] as u32).min(1024) as u64);
            let mut sent = 0u64;
            while sent < vlen {
                let entry = vec + sent * 64;
                let r = sendmsg(t, fd, entry);
                if matches!(t.fd(fd).map(|f| &f.kind), Ok(FdKind::Unix(_) | FdKind::Local(..))) && r == Err(EAGAIN) && sent == 0 {
                    return unix_send_result(t, ti, fd, r, a[3]);
                }
                match r {
                    Ok(n) => {
                        if let Err(e) = t.mm.write_u32(entry + 56, n as u32) {
                            return Action::Ret(-e);
                        }
                        sent += 1;
                    }
                    Err(e) if sent == 0 => return Action::Ret(-e),
                    Err(_) => break,
                }
            }
            Ok(sent as i64)
        }
        SYS_RECVMMSG => {
            // One message per call is enough for the callers seen (no MSG_WAITFORONE
            // batching); the timeout argument is ignored.
            let (fd, vec, vlen) = (a[0], a[1], a[2] as u32);
            if vlen == 0 {
                return Action::Ret(-EINVAL);
            }
            match recvmsg_into(t, fd, vec, a[3]) {
                Ok(Some(n)) => match t.mm.write_u32(vec + 56, n as u32) {
                    Ok(()) => Ok(1),
                    Err(e) => Err(e),
                },
                Ok(None) => {
                    rearm(t, fd, EPOLLIN);
                    if a[3] & 0x40 != 0 || pair_nonblocking(t, fd) {
                        return Action::Ret(-EAGAIN);
                    }
                    return Action::Park(Wait::Socket { deadline: None });
                }
                Err(e) => Err(e),
            }
        }
        SYS_SHUTDOWN => match t.fd(a[0]).map(|f| f.kind.clone()) {
            Ok(FdKind::Local(p, e)) => crate::local::shutdown(p, e, a[1]),
            Ok(FdKind::Unix(socket)) => socket.end().and_then(|(p, e)| crate::local::shutdown(p, e, a[1])),
            _ => shutdown(t, a[0]),
        },
        SYS_GETSOCKNAME => sockname(t, a[0], a[1], a[2], false),
        SYS_GETPEERNAME => sockname(t, a[0], a[1], a[2], true),
        SYS_SETSOCKOPT if matches!(t.fd(a[0]).map(|f| &f.kind), Ok(FdKind::Unix(_))) => crate::unix::setsockopt(t, a),
        SYS_GETSOCKOPT if matches!(t.fd(a[0]).map(|f| &f.kind), Ok(FdKind::Unix(_))) => crate::unix::getsockopt(t, a),
        SYS_SETSOCKOPT | SYS_GETSOCKOPT if matches!(t.fd(a[0]).map(|f| &f.kind), Ok(FdKind::Local(..))) => {
            let mut r = Ok(0);
            if nr == SYS_GETSOCKOPT {
                if a[3] != 0 {
                    let value = match a[2] { 3 | 39 => 1, 7 | 8 => crate::unix::BUFFER as u32, _ => 0 };
                    r = r.and(t.mm.write_u32(a[3], value).map(|_| 0));
                }
                if a[4] != 0 {
                    r = r.and(t.mm.write_u32(a[4], 4).map(|_| 0));
                }
            }
            r
        }
        SYS_SETSOCKOPT => setsockopt(t, a),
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
        SYS_SELECT => {
            let deadline = match crate::sys::read_timeval_opt(t, a[4]) {
                Ok(None) => None,
                Ok(Some(us)) => Some(now_us() + us),
                Err(e) => return Action::Ret(-e),
            };
            return select(t, a[0], a[1], a[2], a[3], deadline);
        }
        SYS_PSELECT6 => {
            let deadline = match crate::sys::read_timespec(t, a[4]) {
                Ok(0) if a[4] == 0 => None,
                Ok(us) => Some(now_us() + us),
                Err(e) => return Action::Ret(-e),
            };
            return select(t, a[0], a[1], a[2], a[3], deadline);
        }
        _ => Err(ENOSYS),
    };
    Action::Ret(match r {
        Ok(v) => v,
        Err(e) => -e,
    })
}

fn socket(t: &mut Task, domain: u64, stype: u64, proto: u64) -> Result<i64, i64> {
    if domain == AF_UNIX { return crate::unix::socket(t, stype, proto); }
    if domain == AF_NETLINK { return crate::netlink::socket(t, stype, proto); }
    match domain {
        AF_INET => {}
        AF_INET6 | AF_UNIX => return Err(EAFNOSUPPORT),
        _ => return Err(EAFNOSUPPORT),
    }
    let dgram = match stype & 0xFF {
        SOCK_STREAM if proto == 0 || proto == 6 => false,
        SOCK_DGRAM if proto == 0 || proto == 17 => true,
        _ => return Err(EPROTONOSUPPORT),
    };
    let mut flags = 0;
    if stype & SOCK_NONBLOCK != 0 {
        flags |= O_NONBLOCK;
    }
    if stype & SOCK_CLOEXEC != 0 {
        flags |= O_CLOEXEC;
    }
    let mut sock = Socket::stream(SockState::Unbound, NETD);
    sock.dgram = dgram;
    new_socket(t, sock, flags)
}

fn bind(t: &mut Task, fd: u64, addr: u64, len: u64) -> Result<i64, i64> {
    if matches!(t.fd(fd)?.kind, FdKind::Unix(_)) { return crate::unix::bind(t, fd, addr, len); }
    let si = sock_of(t, fd)?;
    let (ip, port) = read_sockaddr(t, addr, len)?;
    let s = t.sockets[si].as_mut().ok_or(EBADF)?;
    if !matches!(s.state, SockState::Unbound) {
        return Err(EINVAL);
    }
    if s.dgram {
        // A UDP socket is bound in netd at once: datagrams may arrive before any send.
        udp_open(t, si, port, ip)?;
        let s = t.sockets[si].as_mut().ok_or(EBADF)?;
        s.bound_ip = ip;
        return Ok(0);
    }
    s.state = SockState::Bound(port);
    s.bound_port = port;
    s.bound_ip = ip;
    Ok(0)
}

/// recvfrom(2) on a UDP socket: the datagram and, when asked, where it came from.
#[allow(clippy::too_many_arguments)]
fn recvfrom_dgram(t: &mut Task, fd: u64, si: usize, buf: u64, len: u64, flags: u64, addr: u64, lenp: u64) -> Action {
    if !t.mm.check(buf, len) {
        return Action::Ret(-EFAULT);
    }
    match udp_recv(t, si, buf, len) {
        Ok(Some((n, ip, port))) => {
            if addr != 0 && let Err(e) = write_sockaddr(t, addr, lenp, ip, port) {
                return Action::Ret(-e);
            }
            Action::Ret(n)
        }
        Ok(None) => {
            rearm(t, fd, EPOLLIN);
            if flags & 0x40 != 0 || t.fd(fd).map(|f| f.flags() & O_NONBLOCK != 0).unwrap_or(true) {
                Action::Ret(-EAGAIN)
            } else {
                Action::Park(Wait::Socket { deadline: None })
            }
        }
        Err(e) => Action::Ret(-e),
    }
}

fn listen(t: &mut Task, fd: u64, backlog: u64) -> Result<i64, i64> {
    if matches!(t.fd(fd)?.kind, FdKind::Unix(_)) { return crate::unix::listen(t, fd, backlog); }
    let si = sock_of(t, fd)?;
    let s = t.sockets[si].as_mut().ok_or(EBADF)?;
    if s.dgram {
        return Err(EOPNOTSUPP);
    }
    let port = match s.state {
        SockState::Bound(p) => p,
        SockState::Listening(_) => return Ok(0),
        _ => return Err(EINVAL),
    };
    let ip = s.bound_ip;
    // Asked before the request is built: both use this thread's IPC buffer.
    let ep = crate::netsel::pick_bound(t, ip)?.unwrap_or_else(|| netd_of(t));
    let r = ipc::Message::new(net::TCP_LISTEN).word(port as u64).word(backlog.clamp(1, 8)).word(ip as u64).word((backlog as u32 as i32).clamp(1, 4096) as u64).call(ep).map_err(|_| EIO)?;
    match r.label() {
        0 => {}
        // No network of its own: nothing may connect to it (`network = ...` in its manifest).
        3 => return Err(EACCES),
        _ => return Err(EADDRINUSE),
    }
    let h = r.word(0);
    let hep = crate::netsel::handle(t, ep).unwrap_or_else(|| handle_ep(t));
    let s = t.sockets[si].as_mut().ok_or(EBADF)?;
    s.state = SockState::Listening(h);
    s.ep = hep;
    subscribe(hep, h);
    Ok(0)
}

fn accept(t: &mut Task, _ti: usize, fd: u64, addr: u64, lenp: u64, flags: u64) -> Action {
    if matches!(t.fd(fd).map(|f| &f.kind), Ok(FdKind::Unix(_))) { return crate::unix::accept(t, fd, addr, lenp, flags); }
    let res: Result<Option<i64>, i64> = (|| {
        let si = sock_of(t, fd)?;
        let s = t.sockets[si].as_ref().ok_or(EBADF)?;
        if s.dgram {
            return Err(EOPNOTSUPP);
        }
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
                fresh_connection(cep, ch);
                let nfd = new_socket(t, Socket::stream(SockState::Connected(ch), cep), fl)?;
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
            if t.fd(fd).map(|f| f.flags() & O_NONBLOCK != 0).unwrap_or(true) {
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
    if matches!(t.fd(fd).map(|f| &f.kind), Ok(FdKind::Unix(_))) { return crate::unix::connect(t, fd, addr, len); }
    let res: Result<Option<i64>, i64> = (|| {
        let si = sock_of(t, fd)?;
        let s = t.sockets[si].as_ref().ok_or(EBADF)?;
        if s.dgram {
            // A connected UDP socket: the default destination of later sends.
            let (ip, port) = read_sockaddr(t, addr, len)?;
            t.route_hint = ip;
            udp_handle(t, si)?;
            t.sockets[si].as_mut().ok_or(EBADF)?.peer = Some((ip, port));
            return Ok(Some(0));
        }
        let started_now = matches!(s.state, SockState::Unbound | SockState::Bound(_));
        if started_now {
            let (ip, port) = read_sockaddr(t, addr, len)?;
            // Asked before the request is built: both use this thread's IPC buffer.
            let ep = crate::netsel::pick(t, ip)?.unwrap_or_else(|| netd_of(t));
            let r = ipc::Message::new(net::TCP_CONNECT).word(ip as u64).word(port as u64).call(ep).map_err(|_| EIO)?;
            if r.label() != 0 {
                let [a, b, c, d] = ip.to_be_bytes();
                prism_rt::dprintln!("linuxd: {}: tcp connect {a}.{b}.{c}.{d}:{port} refused by netd (label {})", t.name, r.label());
                return Err(if r.label() == net::E_LIMIT { EMFILE } else { ENETUNREACH });
            }
            let h = r.word(0);
            let hep = crate::netsel::handle(t, ep).unwrap_or_else(|| handle_ep(t));
            fresh_connection(hep, h);
            let s = t.sockets[si].as_mut().ok_or(EBADF)?;
            s.state = SockState::Connected(h);
            s.ep = hep;
            s.connecting = true;
            let nodelay = s.nodelay;
            subscribe(hep, h);
            if nodelay {
                let _ = ipc::Message::new(net::TCP_NODELAY).word(h).word(1).call(hep);
            }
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
            if t.fd(fd).map(|f| f.flags() & O_NONBLOCK != 0).unwrap_or(true) {
                // The handshake's end must show as a fresh writability edge: Go registers
                // the socket with EPOLLET before connecting and waits for exactly that.
                rearm(t, fd, EPOLLOUT);
                Action::Ret(-EINPROGRESS)
            } else {
                Action::Park(Wait::Socket { deadline: None })
            }
        }
        // A blocking connect woken while still opening waits again.
        Err(EALREADY) if !t.fd(fd).map(|f| f.flags() & O_NONBLOCK != 0).unwrap_or(true) => Action::Park(Wait::Socket { deadline: None }),
        Err(EALREADY) => {
            rearm(t, fd, EPOLLOUT);
            Action::Ret(-EALREADY)
        }
        Err(e) => Action::Ret(-e),
    }
}

/// Receive into `buf`; Ok(None) = nothing yet (caller blocks or EAGAINs).
fn recv_into(t: &mut Task, fd: u64, si: usize, buf: u64, len: u64) -> Result<Option<i64>, i64> {
    let s = t.sockets[si].as_ref().ok_or(EBADF)?;
    if s.dgram {
        return Ok(udp_recv(t, si, buf, len)?.map(|(n, _, _)| n));
    }
    let SockState::Connected(h) = s.state else { return Err(ENOTCONN) };
    let ep = s.ep;
    // Bytes fetched ahead come first (a short read is fine for a stream).
    let ahead = take_ahead(t, ep, h, buf, len)?;
    if ahead > 0 {
        drained(t, fd, ep, h);
        return Ok(Some(ahead as i64));
    }
    // Nothing buffered: everything netd holds, in one call; what the caller has no room
    // for waits here for its next read (or poll).
    let (give, n, state) = fetch(ep, h, Some((t, buf, len)))?;
    if n == 0 {
        return Ok((state & 0xff == net::TCP_FINISHED).then_some(0));
    }
    drained(t, fd, ep, h);
    Ok(Some(give as i64))
}

/// A read took the last byte linuxd held for the connection: what netd receives from now
/// on is new data, and on Linux new data is an EPOLLET edge whatever the readiness was.
/// nginx asks FIONREAD, reads exactly that many bytes (no short read, no EAGAIN) and waits
/// for the next edge (ngx_unix_recv's `available`); bytes that came in meanwhile left
/// EPOLLIN set, so no edge followed and Frigate's live view stopped after about 192 KiB
/// (VM 136). The item reports EPOLLIN again at the next epoll_wait if bytes are there.
fn drained(t: &mut Task, fd: u64, ep: CapSlot, h: u64) {
    if ahead_len(ep, h) == 0 {
        rearm(t, fd, EPOLLIN);
    }
}

pub fn read(t: &mut Task, _ti: usize, fd: u64, buf: u64, len: u64) -> Action {
    if matches!(t.fd(fd).map(|f| &f.kind), Ok(FdKind::Unix(_) | FdKind::Local(..))) { return unix_read(t, fd, buf, len, 0); }
    let si = match sock_of(t, fd) {
        Ok(s) => s,
        Err(e) => return Action::Ret(-e),
    };
    if !t.mm.check(buf, len) {
        return Action::Ret(-EFAULT);
    }
    match recv_into(t, fd, si, buf, len) {
        Ok(Some(n)) => {
            if (n as u64) < len {
                short_read(t, fd);
            }
            Action::Ret(n)
        }
        Ok(None) => {
            rearm(t, fd, EPOLLIN);
            if t.fd(fd).map(|f| f.flags() & O_NONBLOCK != 0).unwrap_or(true) {
                Action::Ret(-EAGAIN)
            } else {
                Action::Park(Wait::Socket { deadline: None })
            }
        }
        Err(e) => Action::Ret(-e),
    }
}

/// A read of a connection returned less than the program asked for. A Linux program takes
/// that for a drained socket: nginx under EPOLLET then waits for the next edge before it
/// reads again (`ngx_unix_recv`, `ngx_readv_chain`: `n < size` clears `rev->ready`). Here a
/// read can be short with more waiting (a read is answered from the read-ahead buffer alone;
/// `readv` fills one vector), and no new bytes need come to make an edge: Frigate's
/// /api/config, 33 KB from uvicorn, sat in nginx's receive queue after the first 3.6 KB until
/// nginx's proxy timeout (40-60 s on VM 135). So the edge-triggered items report it again.
pub(crate) fn short_read(t: &mut Task, fd: u64) {
    if is_stream(t, fd) {
        rearm(t, fd, EPOLLIN);
    }
}

/// The fd ran dry (EAGAIN, or a short write): its edge-triggered epoll items report the
/// readiness again next time, as on Linux. Without this a socket whose buffer filled and
/// drained between two epoll_waits never woke a waiting nginx (a download on the same node).
/// An eventfd's write count (0 for other descriptors): see `EpItem::writes`.
fn eventfd_writes(t: &Task, fd: u64) -> u64 {
    match t.fd(fd).map(|f| &f.kind) {
        Ok(FdKind::EventFd(e)) => crate::eventfd::writes(*e),
        _ => 0,
    }
}

pub(crate) fn rearm(t: &mut Task, fd: u64, bits: u32) {
    for ep in t.epolls.iter_mut().flatten() {
        for item in ep.items.iter_mut().filter(|i| i.fd == fd) {
            item.last &= !bits;
        }
    }
}

fn unix_send_result(t: &mut Task, ti: usize, fd: u64, result: Result<i64, i64>, flags: u64) -> Action {
    if result == Err(EAGAIN) && flags & 0x40 == 0 && !pair_nonblocking(t, fd) {
        return Action::Park(Wait::Socket { deadline: None });
    }
    crate::sys::socket_result(t, ti, result, flags)
}

/// A TCP socket (a full send buffer blocks a blocking writer, as on Linux: it returned
/// EAGAIN, which Python's sendall and FFmpeg's RTSP writer take for an error).
pub fn is_stream(t: &Task, fd: u64) -> bool {
    matches!(t.fd(fd).map(|f| &f.kind), Ok(FdKind::Socket(si)) if t.sockets.get(*si).and_then(|s| s.as_ref()).is_some_and(|s| !s.dgram))
}

fn pair_nonblocking(t: &Task, fd: u64) -> bool {
    match t.fd(fd) { Ok(f) => match &f.kind { FdKind::Unix(socket) => socket.nonblocking(), _ => f.flags() & O_NONBLOCK != 0 }, Err(_) => true }
}

fn unix_read(t: &mut Task, fd: u64, buf: u64, len: u64, flags: u64) -> Action {
    let result = (|| {
        if flags & !(2 | 0x40) != 0 { return Err(EOPNOTSUPP); }
        let (p, e) = match &t.fd(fd)?.kind { FdKind::Unix(socket) => socket.end()?, FdKind::Local(p, e) => (*p, *e), _ => return Err(ENOTSOCK) };
        let out = t.mm.output_slice(buf, len)?;
        let Some((n, fds)) = crate::local::read_flags(p, e, out, flags & 2 != 0)? else { return Ok(None) };
        for (p, e) in fds { crate::local::release(p, e); }
        Ok(Some(n as i64))
    })();
    match result {
        Ok(Some(n)) => Action::Ret(n),
        Ok(None) => {
            rearm(t, fd, EPOLLIN);
            if flags & 0x40 != 0 || pair_nonblocking(t, fd) { Action::Ret(-EAGAIN) }
            else { Action::Park(Wait::Socket { deadline: None }) }
        }
        Err(e) => Action::Ret(-e),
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
    if let FdKind::Unix(socket) = &t.fd(fd)?.kind { let (p, e) = socket.end()?; return crate::local::write(p, e, data, Vec::new()); }
    if let FdKind::Local(p, e) = t.fd(fd)?.kind { return crate::local::write(p, e, data, Vec::new()); }
    let si = sock_of(t, fd)?;
    let s = t.sockets[si].as_ref().ok_or(EBADF)?;
    if s.dgram {
        let (ip, port) = s.peer.ok_or(ENOTCONN)?;
        return udp_sendto(t, si, ip, port, data);
    }
    let SockState::Connected(h) = s.state else { return Err(ENOTCONN) };
    let ep = s.ep;
    let mut sent = 0usize;
    // More than a few messages' worth goes through the bulk frame, 64 KiB per call: one
    // message carries 936 bytes, so nginx writing a 256 KiB video segment buffer took 280
    // calls to netd, and VM 136 served any download at 3-6 MB/s over a LAN that carries
    // 50-70 MB/s.
    if data.len() > 4 * net::MAX_BYTES {
        while sent < data.len() {
            let n = (data.len() - sent).min(BULK_BYTES);
            let q = with_bulk(|frame, bytes| {
                bytes[..n].copy_from_slice(&data[sent..sent + n]);
                let r = ipc::Message::new(net::TCP_SEND_FRAME).word(h).word(n as u64).word(0).cap(frame).call(ep).map_err(|_| EIO)?;
                if r.label() != 0 {
                    return Err(EPIPE);
                }
                Ok(r.word(0) as usize)
            })?;
            sent += q;
            if q < n {
                break;
            }
        }
        if sent == 0 {
            return Err(EAGAIN);
        }
        return Ok(sent as i64);
    }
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

pub(crate) fn msghdr_iov(t: &mut Task, msg: u64) -> Result<Vec<(u64, u64)>, i64> {
    // struct msghdr: name, namelen, iov, iovlen, control, controllen, flags
    let iov = t.mm.read_u64(msg + 16)?;
    let iovlen = t.mm.read_u64(msg + 24)?.min(64);
    let s = t.mm.slice(iov, iovlen * 16)?;
    Ok((0..iovlen as usize)
        .map(|i| (u64::from_le_bytes(s[i * 16..i * 16 + 8].try_into().unwrap()), u64::from_le_bytes(s[i * 16 + 8..i * 16 + 16].try_into().unwrap())))
        .collect())
}

fn sendmsg(t: &mut Task, fd: u64, msg: u64) -> Result<i64, i64> {
    let unix = matches!(t.fd(fd)?.kind, FdKind::Unix(_));
    let mut data = Vec::new();
    for (base, len) in msghdr_iov(t, msg)? {
        let len = if unix { len.min((crate::unix::BUFFER - data.len()) as u64) } else { len };
        data.extend_from_slice(t.mm.slice(base, len)?);
        if unix && data.len() == crate::unix::BUFFER { break; }
    }
    if let FdKind::Unix(socket) = &t.fd(fd)?.kind {
        let (p, e) = socket.end()?;
        let (control, controllen) = (t.mm.read_u64(msg + 32)?, t.mm.read_u64(msg + 40)?);
        if control != 0 { crate::local::validate_cmsg(t, control, controllen)?; }
        let fds = if control != 0 { crate::local::fds_from_cmsg(t, control, controllen) } else { Vec::new() };
        let result = crate::local::write(p, e, &data, fds);
        if !matches!(result, Ok(n) if n as usize == data.len()) { rearm(t, fd, EPOLLOUT); }
        return result;
    }
    if let FdKind::Local(p, e) = t.fd(fd)?.kind {
        let (control, controllen) = (t.mm.read_u64(msg + 32)?, t.mm.read_u64(msg + 40)?);
        let fds = if control != 0 { crate::local::fds_from_cmsg(t, control, controllen) } else { Vec::new() };
        return crate::local::write(p, e, &data, fds);
    }
    // A datagram to the address in msg_name.
    let (name, namelen) = (t.mm.read_u64(msg)?, t.mm.read_u64(msg + 8)? & 0xFFFF_FFFF);
    if name != 0 && let Ok(si) = sock_of(t, fd) && t.sockets[si].as_ref().is_some_and(|s| s.dgram) {
        let (ip, port) = read_sockaddr(t, name, namelen)?;
        return udp_sendto(t, si, ip, port, &data);
    }
    write(t, fd, &data)
}

/// recvmsg on a socket or a pair end. `Ok(None)`: nothing yet (the caller parks or EAGAINs).
fn recvmsg_into(t: &mut Task, fd: u64, msg: u64, flags: u64) -> Result<Option<i64>, i64> {
    if let FdKind::Unix(socket) = &t.fd(fd)?.kind {
        if flags & !(2 | 0x40 | 0x4000_0000) != 0 { return Err(EOPNOTSUPP); }
        let (p, e) = socket.end()?;
        let vecs = msghdr_iov(t, msg)?;
        let capacity = vecs.iter().try_fold(0u64, |n, (_, len)| n.checked_add(*len).ok_or(EINVAL))?.min(crate::unix::BUFFER as u64);
        // Writable destinations, checked before the message is taken off the queue.
        for (base, len) in &vecs { t.mm.output_slice(*base, *len)?; }
        let (control, controllen) = (t.mm.read_u64(msg + 32)?, t.mm.read_u64(msg + 40)?);
        if flags & 2 != 0 && controllen != 0 { return Err(EOPNOTSUPP); }
        let name = t.mm.read_u64(msg)?;
        if name != 0 { crate::unix::sockname(t, fd, name, msg + 8, true)?; } else { t.mm.write_u32(msg + 8, 0)?; }
        let mut out = alloc::vec![0; capacity as usize];
        let Some((n, fds)) = crate::local::read_flags(p, e, &mut out, flags & 2 != 0)? else { return Ok(None) };
        let mut copied = 0;
        for (base, len) in vecs {
            let take = (len as usize).min(n - copied);
            t.mm.write_bytes(base, &out[copied..copied + take])?;
            copied += take;
            if copied == n { break; }
        }
        let had_fds = !fds.is_empty();
        let old: Vec<bool> = t.fds.iter().map(|f| f.is_some()).collect();
        let written = crate::local::fds_to_cmsg(t, fds, control, controllen);
        if flags & 0x4000_0000 != 0 {
            for (i, f) in t.fds.iter_mut().enumerate() {
                if !old.get(i).copied().unwrap_or(false) && let Some(f) = f { f.or_flags(O_CLOEXEC); }
            }
        }
        t.mm.write_u64(msg + 40, written)?;
        t.mm.write_u32(msg + 48, if had_fds && written == 0 { 8 } else { 0 })?;
        return Ok(Some(n as i64));
    }
    let Some((base, len)) = msghdr_iov(t, msg)?.into_iter().find(|(_, l)| *l > 0) else { return Ok(Some(0)) };
    t.mm.write_u32(msg + 48, 0)?; // msg_flags: nothing truncated
    if let FdKind::Local(p, e) = t.fd(fd)?.kind {
        let out = t.mm.output_slice(base, len)?;
        let Some((n, fds)) = crate::local::read(p, e, out)? else { return Ok(None) };
        let (control, controllen) = (t.mm.read_u64(msg + 32)?, t.mm.read_u64(msg + 40)?);
        let written = crate::local::fds_to_cmsg(t, fds, control, controllen);
        t.mm.write_u64(msg + 40, written)?;
        return Ok(Some(n as i64));
    }
    let si = sock_of(t, fd)?;
    if t.sockets[si].as_ref().is_some_and(|s| s.dgram) {
        let Some((n, ip, port)) = udp_recv(t, si, base, len)? else { return Ok(None) };
        let (name, namelen) = (t.mm.read_u64(msg)?, msg + 8);
        if name != 0 {
            write_sockaddr(t, name, namelen, ip, port)?;
        }
        return Ok(Some(n));
    }
    recv_into(t, fd, si, base, len)
}

fn recvmsg(t: &mut Task, _ti: usize, fd: u64, msg: u64, flags: u64) -> Action {
    match recvmsg_into(t, fd, msg, flags) {
        Ok(Some(n)) => Action::Ret(n),
        Ok(None) => {
            rearm(t, fd, EPOLLIN);
            let nonblock = pair_nonblocking(t, fd);
            if flags & 0x40 != 0 || nonblock {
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
    if let SockState::Connected(h) = s.state
        && !s.dgram
    {
        let _ = ipc::Message::new(net::TCP_SHUTDOWN).word(h).call(s.ep);
    }
    Ok(0)
}

fn sockname(t: &mut Task, fd: u64, addr: u64, lenp: u64, peer: bool) -> Result<i64, i64> {
    if matches!(t.fd(fd)?.kind, FdKind::Unix(_)) { return crate::unix::sockname(t, fd, addr, lenp, peer); }
    if matches!(t.fd(fd)?.kind, FdKind::Local(..)) { crate::unix::write_address(t, addr, lenp, &[])?; return Ok(0); }
    let si = sock_of(t, fd)?;
    let s = t.sockets[si].as_ref().ok_or(EBADF)?;
    if s.dgram && peer {
        let (ip, port) = s.peer.ok_or(ENOTCONN)?;
        write_sockaddr(t, addr, lenp, ip, port)?;
        return Ok(0);
    }
    let (ip, port) = match (s.handle(), peer) {
        (Some(_), _) => {
            let i = sock_info(s).ok_or(ENOTCONN)?;
            if peer && s.connecting {
                // Not connected until the handshake is done (Go confirms a non-blocking
                // connect with getpeername after every wake-up, spurious ones included).
                if i[0] & net::READY_SEND == 0 || i[0] & net::READY_ERROR != 0 {
                    rearm(t, fd, EPOLLOUT);
                    return Err(ENOTCONN);
                }
                t.sockets[si].as_mut().ok_or(EBADF)?.connecting = false;
            }
            if peer { (i[3] as u32, i[4] as u16) } else { (i[1] as u32, i[2] as u16) }
        }
        (None, true) => return Err(ENOTCONN),
        (None, false) => (s.bound_ip, s.bound_port),
    };
    let ip = if ip == 0 && !peer { task_ip(t) } else { ip };
    write_sockaddr(t, addr, lenp, ip, port)?;
    Ok(0)
}

/// setsockopt(2): TCP_NODELAY reaches netd; every other option is accepted and has no
/// effect. Without it a server that writes a response's header and body apart (nginx with
/// sendfile, every keep-alive connection) had the body wait for the client's delayed
/// acknowledgement of the header: about 40 ms a request whatever the load.
fn setsockopt(t: &mut Task, a: [u64; 6]) -> Result<i64, i64> {
    let si = sock_of(t, a[0])?;
    if (a[1], a[2]) == (6, 1) && a[4] >= 4 {
        let on = u32::from_le_bytes(t.mm.slice(a[3], 4)?.try_into().unwrap()) != 0;
        if let Some(s) = t.sockets[si].as_mut()
            && !s.dgram
        {
            s.nodelay = on;
            if let SockState::Listening(h) | SockState::Connected(h) = s.state {
                let _ = ipc::Message::new(net::TCP_NODELAY).word(h).word(on as u64).call(s.ep);
            }
        }
    }
    Ok(0)
}

fn getsockopt(t: &mut Task, a: [u64; 6]) -> Result<i64, i64> {
    let si = sock_of(t, a[0])?;
    let (level, name, val, lenp) = (a[1], a[2], a[3], a[4]);
    let v: u32 = match (level, name) {
        (1, 3) => if t.sockets[si].as_ref().is_some_and(|s| s.dgram) { 2 } else { 1 }, // SO_TYPE
        (1, 4) => match t.sockets[si].as_ref() {                               // SO_ERROR
            // A failed non-blocking connect reports its error here, once.
            Some(s) if s.connecting && !s.dgram && sock_info(s).is_some_and(|i| i[0] & net::READY_ERROR != 0) => {
                t.sockets[si].as_mut().unwrap().connecting = false;
                ECONNREFUSED as u32
            }
            _ => 0,
        },
        (1, 7) | (1, 8) => 16384,                                              // SO_SNDBUF / SO_RCVBUF
        (6, 1) => t.sockets[si].as_ref().is_some_and(|s| s.nodelay) as u32,       // TCP_NODELAY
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
    let writes = eventfd_writes(t, fd);
    let ep = t.epolls[ei].as_mut().ok_or(EBADF)?;
    let pos = ep.items.iter().position(|i| i.fd == fd);
    match op {
        EPOLL_CTL_ADD => {
            if pos.is_some() {
                return Err(EEXIST);
            }
            ep.items.push(EpItem { fd, events, data, last: 0, writes });
        }
        EPOLL_CTL_MOD => {
            let i = pos.ok_or(ENOENT)?;
            ep.items[i].events = events;
            ep.items[i].data = data;
            ep.items[i].last = 0;
            ep.items[i].writes = writes;
        }
        EPOLL_CTL_DEL => {
            let i = pos.ok_or(ENOENT)?;
            ep.items.remove(i);
        }
        _ => return Err(EINVAL),
    }
    Ok(0)
}

/// Diagnostics for a long epoll_wait: each item's fd, interest, last reported bits, the
/// bits ready now, and for a connection the bytes linuxd holds read ahead and what netd
/// says it holds ([bits, .., bytes waiting]).
pub fn describe_epoll(t: &Task, epfd: u64) -> alloc::string::String {
    use alloc::string::String;
    let Ok(f) = t.fd(epfd) else { return String::from(" (epoll fd closed)") };
    let FdKind::Epoll(ei) = f.kind else { return String::from(" (not an epoll fd)") };
    let Some(Some(ep)) = t.epolls.get(ei) else { return String::from(" (epoll gone)") };
    let mut out = String::from(" items:");
    for item in ep.items.iter().take(12) {
        let now = ready_bits(t, item.fd, item.events, &[]) & (item.events | EPOLLERR | EPOLLHUP);
        out.push_str(&alloc::format!(" fd {} want {:#x} last {:#x} now {:#x}", item.fd, item.events, item.last, now));
        if let Ok(FdKind::Socket(si)) = t.fd(item.fd).map(|f| &f.kind)
            && let Some(Some(s)) = t.sockets.get(*si)
            && let SockState::Connected(h) = s.state
        {
            let i = info(s.ep, h);
            out.push_str(&alloc::format!(" ahead {} netd {:?}", ahead_len(s.ep, h), i.map(|i| (i[0], i[5]))));
        }
        out.push(';');
    }
    out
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
    let known = ready_many(t, fds.iter().map(|f| f.0));
    let mut out: Vec<(u32, u64)> = Vec::new();
    for (k, (fd, interest)) in fds.iter().enumerate() {
        let bits = ready_bits(t, *fd, *interest, &known) & (interest | EPOLLERR | EPOLLHUP);
        let writes = eventfd_writes(t, *fd);
        let ep = t.epolls[ei].as_mut().unwrap();
        let Some(item) = ep.items.get_mut(k) else { continue };
        let report = if interest & EPOLLET != 0 { bits != 0 && (bits != item.last || writes != item.writes) } else { bits != 0 };
        item.last = bits;
        item.writes = writes;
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
        t.ready_streak = 0;
        return match deadline {
            Some(d) if now_us() >= d => Action::Ret(0),
            _ => Action::Park(Wait::Epoll { deadline }),
        };
    }
    t.ready_streak += 1;
    if t.ready_streak >= 4096 && t.ready_streak.is_power_of_two() {
        let what: Vec<alloc::string::String> = out.iter().take(6).map(|(bits, data)| alloc::format!("data {data:#x} bits {bits:#x}")).collect();
        prism_rt::dprintln!("linuxd: {} pid {}: epoll_wait on fd {epfd} ready at once {} times in a row: {}", t.name, t.pid, t.ready_streak, what.join(", "));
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
    // On the stack: FFmpeg polls before every read of a camera stream (thousands of times a
    // second per stream), and linuxd's one heap is shared by every serve thread.
    let mut s = [0u8; 256 * 8];
    match t.mm.slice(fds, n * 8) {
        Ok(src) => s[..src.len()].copy_from_slice(src),
        Err(e) => return Action::Ret(-e),
    }
    let known = ready_many(t, (0..n as usize).filter_map(|i| u64::try_from(i32::from_le_bytes(s[i * 8..i * 8 + 4].try_into().unwrap())).ok()));
    let mut ready = 0;
    let mut hot = [(0i32, 0u32); 6];
    let mut hot_n = 0;
    for i in 0..n as usize {
        let fd = i32::from_le_bytes(s[i * 8..i * 8 + 4].try_into().unwrap());
        let want = u16::from_le_bytes(s[i * 8 + 4..i * 8 + 6].try_into().unwrap()) as u32;
        let revents = if fd < 0 { 0 } else { ready_bits(t, fd as u64, want, &known) & (want | EPOLLERR | EPOLLHUP | 0x20) };
        let _ = t.mm.write_bytes(fds + (i * 8 + 6) as u64, &(revents as u16).to_le_bytes());
        if revents != 0 && hot_n < hot.len() {
            hot[hot_n] = (fd, revents);
            hot_n += 1;
        }
        if revents != 0 {
            ready += 1;
        }
    }
    if ready == 0 {
        t.ready_streak = 0;
        return match deadline {
            Some(d) if now_us() >= d => Action::Ret(0),
            _ => Action::Park(Wait::Poll { deadline }),
        };
    }
    t.ready_streak += 1;
    if t.ready_streak >= 4096 && t.ready_streak.is_power_of_two() {
        let what: Vec<alloc::string::String> = hot[..hot_n].iter().map(|(fd, bits)| alloc::format!("fd {fd} bits {bits:#x}")).collect();
        prism_rt::dprintln!("linuxd: {} pid {}: poll ready at once {} times in a row: {}", t.name, t.pid, t.ready_streak, what.join(", "));
    }
    Action::Ret(ready)
}

/// select(2)/pselect6(2) on the same readiness as poll: fd_set bitmaps in, the ready
/// bits out (written only when the call completes, so a parked call can run again on the
/// unchanged inputs). Exceptional conditions are never reported.
fn select(t: &mut Task, nfds: u64, rfds: u64, wfds: u64, efds: u64, deadline: Option<u64>) -> Action {
    let nfds = nfds.min(1024) as usize;
    let words = nfds.div_ceil(64);
    let read_set = |t: &mut Task, p: u64| -> Result<Vec<u64>, i64> {
        if p == 0 || words == 0 {
            return Ok(alloc::vec![0; words]);
        }
        let s = t.mm.slice(p, (words * 8) as u64)?;
        Ok((0..words).map(|i| u64::from_le_bytes(s[i * 8..i * 8 + 8].try_into().unwrap())).collect())
    };
    let (r, w) = match (read_set(t, rfds), read_set(t, wfds), read_set(t, efds)) {
        (Ok(r), Ok(w), Ok(_)) => (r, w),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return Action::Ret(-e),
    };
    let (mut ro, mut wo) = (alloc::vec![0u64; words], alloc::vec![0u64; words]);
    let mut ready = 0i64;
    for fd in 0..nfds {
        let (word, bit) = (fd / 64, 1u64 << (fd % 64));
        let (want_r, want_w) = (r[word] & bit != 0, w[word] & bit != 0);
        if !want_r && !want_w {
            continue;
        }
        let bits = ready_bits(t, fd as u64, if want_w { EPOLLIN | EPOLLOUT } else { EPOLLIN }, &[]);
        if bits & 0x20 != 0 {
            return Action::Ret(-EBADF);
        }
        if want_r && bits & (EPOLLIN | EPOLLHUP | EPOLLERR) != 0 {
            ro[word] |= bit;
            ready += 1;
        }
        if want_w && bits & (EPOLLOUT | EPOLLERR) != 0 {
            wo[word] |= bit;
            ready += 1;
        }
    }
    if ready == 0 {
        match deadline {
            Some(d) if now_us() >= d => {}
            _ => return Action::Park(Wait::Poll { deadline }),
        }
    }
    for (p, set) in [(rfds, &ro), (wfds, &wo), (efds, &alloc::vec![0u64; words])] {
        if p == 0 {
            continue;
        }
        let bytes: Vec<u8> = set.iter().flat_map(|w| w.to_le_bytes()).collect();
        if let Err(e) = t.mm.write_bytes(p, &bytes) {
            return Action::Ret(-e);
        }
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
    let Some(s) = t.sockets.get(si).and_then(|s| s.as_ref()) else { return 0 };
    let ahead = match s.state {
        SockState::Connected(h) if !s.dgram => ahead_len(s.ep, h),
        _ => 0,
    };
    ahead + sock_info(s).map_or(0, |i| i[5] as usize)
}

/// A parked network wait: re-run the syscall; still parked means not ready. Returns the
/// result and the deadline to keep watching.
pub fn check_wait(t: &mut Task, ti: usize, w: &Wait, now: u64) -> (Option<i64>, Option<u64>) {
    let deadline = match w {
        Wait::Socket { deadline, .. } | Wait::Epoll { deadline, .. } | Wait::Poll { deadline, .. } => *deadline,
        _ => None,
    };
    let expired = deadline.is_some_and(|d| now >= d);
    if expired && matches!(w, Wait::Socket { .. }) {
        return (Some(-EAGAIN), None);
    }
    // Run the call again: it finds what is ready, or (past its deadline) finishes with
    // nothing, writing its result sets as select(2) must.
    let mut regs = t.threads[ti].regs;
    match crate::sys::dispatch(t, ti, &mut regs) {
        Action::Ret(v) => (Some(v), None),
        Action::Park(_) if expired => (Some(0), None),
        Action::Park(_) => (None, deadline),
        Action::Regs | Action::Kill => (Some(0), None),
    }
}

// --- moving to another node (One-machine W3; `migrate.rs`) ----------------------------------------

/// A handle that no netd knows: a connection that did not survive a move (it reads as reset).
pub const DEAD_HANDLE: u64 = u64::MAX;

/// A socket as (kind, handle, bound port, refs): kind 0 unbound, 1 bound, 2 listening,
/// 3 connected, 4 a UDP socket (its netd socket does not travel: it arrives unbound).
pub fn sock_parts(s: &Socket) -> (u8, u64, u64, u32) {
    let address = s.bound_port as u64 | ((s.bound_ip as u64) << 32);
    if s.dgram {
        return (4, 0, address, s.refs);
    }
    match s.state {
        SockState::Unbound => (0, 0, address, s.refs),
        SockState::Bound(p) => (1, p as u64, address, s.refs),
        SockState::Listening(h) => (2, h, address, s.refs),
        SockState::Connected(h) => (3, h, address, s.refs),
    }
}

pub fn sock_from(kind: u8, handle: u64, address: u64, refs: u32, ep: CapSlot) -> Socket {
    let state = match kind {
        1 => SockState::Bound(handle as u16),
        2 => SockState::Listening(handle),
        3 => SockState::Connected(handle),
        _ => SockState::Unbound,
    };
    let mut s = Socket::stream(state, ep);
    s.refs = refs;
    s.bound_port = address as u16;
    s.bound_ip = (address >> 32) as u32;
    s.dgram = kind == 4;
    s
}

/// The endpoint for a moved task's socket handles (its network's, as `handle_ep`).
pub fn task_handle_ep(t: &Task) -> CapSlot {
    handle_ep(t)
}

/// Whether a moved task's connections came along (they did when it has a network of its
/// own: its interface's TCP table moved with it).
pub fn connections_move(t: &Task) -> bool {
    // UDP sockets are not carried between nodes yet: a bound one would arrive deaf.
    t.net != 0 && !t.sockets.iter().flatten().any(|s| s.dgram && s.handle().is_some())
}

/// Listen on `port` again, on the task's network here (its listener came with it).
pub fn relisten(t: &Task, address: u64, ep: CapSlot) -> Option<u64> {
    let lep = netd_of(t);
    let r = ipc::Message::new(net::TCP_LISTEN).word(address as u16 as u64).word(8).word(address >> 32).call(lep).ok()?;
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
    Epoll { items: items.into_iter().map(|(fd, events, data)| EpItem { fd, events, data, last: 0, writes: 0 }).collect() }
}
