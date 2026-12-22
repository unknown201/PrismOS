//! `netd`: the PrismOS network service (ADR-008, ADR-014).
//!
//! Threads: the server loop (this one) answers the `prism_abi::net` protocol on `ARG0`;
//! the poll thread waits on a notification fed by the NIC's MSI-X vector, kernel timers
//! and kicks from the server, and runs smoltcp.
//!
//! Networks (One-machine proposal W2): the node's own interface (the NIC's MAC: the
//! substrate's address, and the address programs without a network of their own connect
//! out from), plus one **virtual interface** per workload with a network: its own MAC, its
//! own smoltcp interface and address (DHCP with that MAC, or static). Received frames go to
//! the interface whose MAC they are for (broadcasts to all); frames between interfaces of
//! this node are looped back here, since the switch does not send a frame back out of the
//! port it came in on. An interface announces a new address with gratuitous ARPs, so the
//! LAN finds it on this node after it moved here. Which network a caller is on comes from
//! the badge of its endpoint (`net::BADGE_*`).

#![no_std]
#![no_main]

extern crate alloc;

mod card;
mod e1000;
mod internal;
mod loopback;
mod virtio;
mod vlan;
use vlan::deliver_looped;
use prism_virtio::pci;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use prism_abi::net::{self, FABRIC_PORT};
use prism_abi::{CapSlot, Rights, slots};
use prism_rt::{cap, dprintln, ipc, mem, sys, thread};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::{dhcpv4, dns, tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{DnsQueryType, EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address, Ipv4Cidr};
use spin::Mutex;

prism_rt::entry!(main);

const BIT_IRQ: u64 = 1 << 0;
const BIT_TIMER: u64 = 1 << 1;
const BIT_KICK: u64 = 1 << 2;

/// Fallback when no DHCP lease arrives: 169.254.<mac4>.<mac5>/16.
const DHCP_WAIT_MS: u64 = 6000;
/// Frames queued for a virtual interface before the oldest are dropped.
const VIF_RX_QUEUE: usize = 256;
/// Gratuitous ARPs sent for a new address.
const ANNOUNCEMENTS: u8 = 3;
/// Rounds of polling every interface per poll while they send each other frames.
const LOOP_ROUNDS: usize = 64;
/// The network id of the node's own interface.
const NODE: u64 = 0;

struct Datagram {
    src_ip: u32,
    src_port: u16,
    data: Vec<u8>,
}

/// A TCP connection or listener owned by some service. Each network keeps its own table and
/// a handle is an index in its caller's network's table, so a workload's handles mean the
/// same on the node its interface moves to (W5).
struct TcpConn {
    handle: SocketHandle,
    subscriber: Option<(CapSlot, u64)>,
    /// The watch set it is in (`net::TCP_WATCH`), and whether that set's list of changed
    /// handles holds it already.
    set: Option<u16>,
    listed: bool,
    /// More watch sets it is in, each with its `listed`: a socket several processes hold
    /// is in the set of each that waits for it. For a listener, `turn` is whose turn it
    /// is to be woken for the next connection, and `pending_ms` when a connection began
    /// to wait for `accept` (uptime ms; 0: none waits).
    also: Vec<(u16, bool)>,
    turn: u8,
    pending_ms: u64,
    /// A listener made from a bound socket that was passed to other processes before it
    /// listened: the token they all have (0: none). The next of them to listen gets
    /// this listener (`TCP_LISTEN`), as on Linux, where they hold one socket.
    share: u64,
    /// The peer's FIN was seen while the connection was up: once it is Closed it ended
    /// in order, which is not an error to whoever still polls it (a reset is).
    finished: bool,
    /// Last state reported, to signal only on change.
    last: (bool, bool, bool), // (can_recv, can_send, open)
    /// Listener this socket was created for (one of its backlog), until accepted.
    listener_of: Option<usize>,
    /// A listener entry: the port, its backlog sockets live in `tcp` with `listener_of`.
    listening_port: Option<u16>,
    listening_ip: u32,
    /// A listener's backlog: sockets kept listening ahead of connections, and the most
    /// connections that may wait for `accept` (`admit_syns` makes sockets up to it).
    backlog_base: u8,
    backlog_limit: u16,
    /// A listener's TCP_NODELAY, given to the connections it accepts.
    nodelay: bool,
    /// Keep-alive (`net::TCP_KEEPALIVE`): (probe after this many ms of silence, reset after
    /// this many ms without the peer); zeros: none.
    keep: (u64, u64),
    /// Closed gracefully; freed once the socket is no longer open.
    closing: bool,
    /// The person who made it (0: the machine), for the per-person limit.
    owner: u32,
    /// The badge of the caller that made it (0: a machine service, or a connection one of
    /// them accepted). On the node's address only that caller's badge, or a machine
    /// service, reaches it by its handle (`foreign`).
    key: u64,
    /// Diagnostics for a traced port: when the connection became acceptable (uptime ms)
    /// and how far its life has been reported (1 acceptable, 2 accepted, 3 read, 4 written).
    trace_ms: u64,
    /// When the program closed it (uptime ms; 0: open): a close the peer never finishes
    /// is aborted after a minute, as Linux's tcp_fin_timeout does.
    closed_ms: u64,
    /// The processes that hold it besides the one that made it (children that inherited
    /// the socket; `net::TCP_HOLD`, told by procd), the id of the one that made it (it
    /// says so when it makes the socket, or procd names it; 0: not known), and whether
    /// that one has closed it. It closes with its last holder, and a holder that ends
    /// (`net::HOLDER_GONE`, told by procd for every process with a network) is one that
    /// has closed it.
    holders: Vec<u64>,
    first_holder: u64,
    first_closed: bool,
    trace_stage: u8,
    /// An RTSP connection (remote port 554), watched for stalls (see `Watch`).
    watch: Option<alloc::boxed::Box<Watch>>,
}

/// Stall diagnostics for a camera stream. Frigate's record ffmpegs lost their Reolink
/// streams ("RTP: bad cseq", then a 5-10 s read timeout) while the same bytes, read the
/// same way from the PC, arrive intact: who went quiet, the camera (nothing arriving
/// while the receive buffer had room) or the reader (the buffer full, nothing read)?
struct Watch {
    /// Receive queue at the last look, and bytes the program took since.
    queued: usize,
    taken: usize,
    total_in: u64,
    last_arrival_ms: u64,
    last_read_ms: u64,
    /// When the receive buffer became full (0: not full).
    full_since_ms: u64,
    max_quiet_ms: u64,
    max_full_ms: u64,
    max_unread_ms: u64,
    started_ms: u64,
    done: bool,
}

/// RTSP connections stalled longer than this are reported as it happens.
const WATCH_REPORT_MS: u64 = 3_000;

/// A watch set (`net::TCP_WATCH`): the handles of one network whose readiness changed
/// since their owner last took them. Each handle is listed once (`TcpConn::listed`), so
/// the list is never longer than the network's table.
struct WatchSet {
    ntf: CapSlot,
    /// The badge of the caller that made it (see `TcpConn::key`).
    key: u64,
    bits: u64,
    changed: VecDeque<u32>,
}

/// Connection `idx`'s readiness changed: its watch set lists it, and with `signal` wakes
/// its owner.
///
/// A socket in several sets (several processes wait for it) is listed in each. A
/// connection's change wakes them all. A listener's wakes **one**, in turn: a connection
/// to accept is work for one process, and waking all of them for it (what Linux does
/// without EPOLLEXCLUSIVE) would have each but one find nothing. The others learn of
/// it when they next take their changes. Should the one that was woken not accept,
/// `nudge` wakes all of them a second later.
fn mark(c: &mut TcpConn, idx: usize, sets: &mut [Option<WatchSet>], signal: bool) {
    mark_with(c, idx, sets, signal, &mut |ntf, bits| {
        let _ = ipc::signal(ntf, bits);
    });
}

/// `mark`, with the wake-ups handed to `send` (a poll pass collects them in `Wakes`).
fn mark_with(c: &mut TcpConn, idx: usize, sets: &mut [Option<WatchSet>], signal: bool, send: &mut dyn FnMut(CapSlot, u64)) {
    let count = c.set.is_some() as usize + c.also.len();
    let one = if signal && count > 1 && c.listening_port.is_some() {
        c.turn = ((c.turn as usize + 1) % count) as u8;
        Some(c.turn as usize)
    } else {
        None
    };
    let mut at = 0;
    let mut each = |id: u16, listed: &mut bool| {
        if let Some(set) = sets.get_mut(id as usize).and_then(|s| s.as_mut()) {
            if !*listed {
                *listed = true;
                set.changed.push_back(idx as u32);
            }
            if signal && one.is_none_or(|k| k == at) {
                send(set.ntf, set.bits);
            }
        }
        at += 1;
    };
    if let Some(id) = c.set {
        each(id, &mut c.listed);
    }
    for (id, listed) in c.also.iter_mut() {
        each(*id, listed);
    }
}

/// Socket `idx` is listed in the one set `id` it is in, and that set's owner woken.
fn mark_in(c: &mut TcpConn, idx: usize, sets: &mut [Option<WatchSet>], id: u16) {
    let listed = if c.set == Some(id) { Some(&mut c.listed) } else { c.also.iter_mut().find(|(s, _)| *s == id).map(|(_, l)| l) };
    if let (Some(listed), Some(set)) = (listed, sets.get_mut(id as usize).and_then(|s| s.as_mut())) {
        if !*listed {
            *listed = true;
            set.changed.push_back(idx as u32);
        }
        let _ = ipc::signal(set.ntf, set.bits);
    }
}

/// A listener several processes wait at, with a connection nobody has accepted for a
/// second: every one of them is woken (the one whose turn it was is busy, or gone).
fn nudge(c: &mut TcpConn, sets: &mut [Option<WatchSet>]) {
    if c.pending_ms == 0 || c.also.is_empty() || !c.last.0 || sys::uptime_ms().saturating_sub(c.pending_ms) < 1000 {
        return;
    }
    c.pending_ms = sys::uptime_ms().max(1);
    for id in c.set.into_iter().chain(c.also.iter().map(|(id, _)| *id)) {
        if let Some(set) = sets.get_mut(id as usize).and_then(|s| s.as_mut()) {
            let _ = ipc::signal(set.ntf, set.bits);
        }
    }
}

impl UdpConn {
    /// `pid` (0: the one that made it) lets go. Whether another still holds it.
    fn release(&mut self, pid: u64) -> bool {
        match self.holders.iter().position(|p| *p == pid) {
            Some(at) if pid != 0 => {
                self.holders.swap_remove(at);
            }
            _ => self.first_closed = true,
        }
        self.unsubscribe(pid);
        !(self.first_closed && self.holders.is_empty())
    }

    fn unsubscribe(&mut self, pid: u64) {
        self.also.retain(|(p, ntf, _)| {
            if *p == pid {
                let _ = cap::delete(*ntf);
            }
            *p != pid
        });
    }

    fn free(self, sockets: &mut SocketSet<'static>) {
        for ntf in self.subscriber.iter().map(|(n, _)| *n).chain(self.also.iter().map(|(_, n, _)| *n)) {
            let _ = cap::delete(ntf);
        }
        sockets.remove(self.handle);
    }
}

impl TcpConn {
    fn in_set(&self, id: u16) -> bool {
        self.set == Some(id) || self.also.iter().any(|(s, _)| *s == id)
    }

    /// Out of watch set `id` (another it is in takes the first place).
    fn leave_set(&mut self, id: u16) {
        if self.set == Some(id) {
            (self.set, self.listed) = match self.also.is_empty() {
                true => (None, false),
                false => {
                    let (s, l) = self.also.remove(0);
                    (Some(s), l)
                }
            };
        } else {
            self.also.retain(|(s, _)| *s != id);
        }
        self.turn = 0;
    }

    fn leave_sets(&mut self) {
        (self.set, self.listed) = (None, false);
        self.also.clear();
    }
}

/// How many processes (and descriptors on their way) may hold one socket: a server's
/// forked workers each hold its listener, so a tree's worth.
const HOLDERS_MAX: usize = 1024;

impl TcpConn {
    fn new(handle: SocketHandle) -> TcpConn {
        TcpConn { handle, key: 0, subscriber: None, set: None, listed: false, also: Vec::new(), turn: 0, pending_ms: 0, share: 0, finished: false, last: (false, false, true), listener_of: None, listening_port: None, listening_ip: 0, backlog_base: 8, backlog_limit: BACKLOG_LIMIT, nodelay: false, keep: (0, 0), closing: false, owner: 0, trace_ms: 0, trace_stage: 0, closed_ms: 0, holders: Vec::new(), first_holder: 0, first_closed: false, watch: None }
    }

    /// A holder closes it (`pid`: which, 0 or unknown: the process that made it). True
    /// if another still holds it: then it stays as it is.
    fn release(&mut self, pid: u64) -> bool {
        match self.holders.iter().position(|p| *p == pid && pid != 0) {
            Some(at) => {
                self.holders.swap_remove(at);
            }
            None => self.first_closed = true,
        }
        !(self.first_closed && self.holders.is_empty())
    }

    /// The process `pid` ended. `None`: it held nothing of this socket; else whether
    /// another still holds it.
    fn gone(&mut self, pid: u64) -> Option<bool> {
        let before = self.holders.len();
        self.holders.retain(|p| *p != pid);
        let made = self.first_holder == pid && !self.first_closed;
        if before == self.holders.len() && !made {
            return None;
        }
        self.first_closed |= made;
        Some(!(self.first_closed && self.holders.is_empty()))
    }
}

/// The process a socket's maker says it is (a word past the request's own; 0 or absent:
/// not said). It is believed within the caller's network only, where every process can
/// close every socket by its handle anyway: a wrong id can undo nothing a right request
/// could not.
fn maker(msg: &ipc::Reply, word: usize) -> u64 {
    if msg.len() > word { msg.word(word) } else { 0 }
}

/// A build with PRISM_NET_HOLD_TRACE=1 says every change of who holds a TCP connection
/// (tools/loop_sock_check.py: a connection that should have outlived a killed process).
const HOLD_TRACE: bool = matches!(option_env!("PRISM_NET_HOLD_TRACE"), Some(v) if v.as_bytes()[0] == b'1');

macro_rules! hold_trace {
    ($($arg:tt)*) => {
        if HOLD_TRACE {
            dprintln!($($arg)*);
        }
    };
}

/// Close connection `h` of a network: its program is done with it.
fn close_tcp(net: &mut Net, h: usize, unread: bool) {
    hold_trace!("netd: hold: tcp {h} closes (unread at the caller: {unread})");
    let Net { tcp, sockets, dirty, .. } = net;
    if let Some(c) = tcp.get_mut(h).and_then(|c| c.take()) {
        // The next poll looks at it: it is freed once it is closed.
        dirty.push(h as u32);
        if let Some((ntf, _)) = c.subscriber {
            let _ = cap::delete(ntf);
        }
        if c.listening_port.is_some() {
            // Free the backlog too.
            sockets.remove(c.handle);
            for slot in tcp.iter_mut() {
                if let Some(k) = slot
                    && k.listener_of == Some(h)
                {
                    sockets.get_mut::<tcp::Socket>(k.handle).abort();
                    sockets.remove(k.handle);
                    *slot = None;
                }
            }
        } else {
            let s = sockets.get_mut::<tcp::Socket>(c.handle);
            if s.is_open() && !matches!(s.state(), tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived) {
                // Let queued data and the FIN go out, also after a shutdown (an
                // HTTP server's reply ends with one): until they are acknowledged
                // the socket must stay to resend them. Freed when closed.
                // Bytes the program never read make it a reset, as on Linux: a
                // camera streaming into a socket nobody reads kept its session (and
                // its place under the camera's session limit) for ever in FIN-WAIT-2.
                if s.recv_queue() > 0 || unread {
                    if TRACE_RST {
                        dprintln!("netd: reset at close of {h}: {} bytes netd holds unread, unread at the caller {unread}, state {}, remote {:?}", s.recv_queue(), s.state(), s.remote_endpoint());
                    }
                    s.abort();
                } else {
                    s.close();
                }
                let mut c = c;
                c.closing = true;
                c.closed_ms = sys::uptime_ms().max(1);
                c.subscriber = None;
                c.leave_sets();
                tcp[h] = Some(c);
            } else {
                // The reset goes out with the next poll: removed now, it never
                // did, and the peer (often our own listener, on localhost) kept
                // a connection nobody would ever finish. Freed once sent.
                if TRACE_RST && s.is_open() {
                    dprintln!("netd: reset at close of {h}: state {}, remote {:?}", s.state(), s.remote_endpoint());
                }
                s.abort();
                let mut c = c;
                c.closing = true;
                c.subscriber = None;
                c.leave_sets();
                tcp[h] = Some(c);
            }
        }
    
    }
}

/// A person at the socket limit: said once a minute (what a service that stops
/// connecting looks like from here).
fn limit_hit(person: u32, used: usize) {
    static LAST: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let now = sys::uptime_ms();
    if now.saturating_sub(LAST.load(core::sync::atomic::Ordering::Relaxed)) > 60_000 {
        LAST.store(now, core::sync::atomic::Ordering::Relaxed);
        dprintln!("netd: person {person} is at the socket limit ({used} of {})", net::SOCKETS_PER_PERSON);
    }
}

/// A connection has been traced since netd started (`TRACE_PORTS`).
static TRACED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Report the next stage of a traced connection's life, once, with the time since it
/// became acceptable.
fn trace_stage(net: u64, h: usize, stage: u8, what: &str) {
    // Called for every send and receive: the stack's lock is taken only if a connection
    // was ever traced (a second taking of it per call was time spent waiting for the poll
    // thread).
    if !TRACED.load(core::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let mut st = STACK.lock();
    let Stack { node, vifs, .. } = &mut *st;
    let Some(Net { tcp, .. }) = net_of(node, vifs, net) else { return };
    let Some(Some(c)) = tcp.get_mut(h) else { return };
    if c.trace_ms != 0 && c.trace_stage < stage {
        c.trace_stage = stage;
        dprintln!("netd: trace {h}: {what} after {} ms", sys::uptime_ms().saturating_sub(c.trace_ms));
    }
}

/// A UDP socket owned by some service (Linux `SOCK_DGRAM`). A handle is an index in its
/// network's `udp` table: a space of its own, apart from the TCP handles.
struct UdpConn {
    handle: SocketHandle,
    subscriber: Option<(CapSlot, u64)>,
    /// Last receive readiness reported, to signal only when a datagram arrives on an empty
    /// socket.
    last: bool,
    port: u16,
    owner: u32,
    /// The badge of the caller that made it (see `TcpConn::key`).
    key: u64,
    /// The process that made it, if it said (`maker`) or procd named it; whether that one
    /// has closed it; and the processes it was handed to (`net::TCP_HOLD` with
    /// `HOLD_UDP`). It closes with its last holder, as a TCP socket does.
    maker: u64,
    first_closed: bool,
    holders: Vec<u64>,
    /// Who else waits for datagrams on it: (process, notification, bits). Every one is
    /// woken for a datagram on an empty socket, and the first to ask gets it.
    also: Vec<(u64, CapSlot, u64)>,
}

fn new_udp_socket() -> udp::Socket<'static> {
    // 64 datagrams in, 32 out: a WebRTC burst or a DNS answer never waits on one read.
    let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; 64 * 1536]);
    let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0u8; 32 * 1536]);
    udp::Socket::new(rx, tx)
}

/// Review 4, M10: what one workload network may hold of netd's memory. A caller on an
/// interface of its own carries no person, so the limit per person never applied to it,
/// and a listener's waiting connections were counted nowhere: a workload connecting to
/// itself in a loop with 1 MiB buffers took all of netd's memory, and everyone's network
/// with it. Until `strict` names `sockets` (init passes the hypervisor's word) nothing is
/// refused: netd says what it would have refused, so the figures can be set from what
/// real workloads use.
const NET_SOCKETS: usize = 512;
const NET_BUFFER_BYTES: usize = 128 << 20;
static STRICT_SOCKETS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// May the workload network `id` have one more socket? (Its sockets and listeners, the
/// connections waiting at them, and the bytes of all their buffers.)
fn net_room(net: &Net, id: u64) -> bool {
    let count = net.tcp.iter().flatten().count() + net.udp.iter().flatten().count();
    let bytes = net.tcp.iter().flatten().map(|c| {
        let s = net.sockets.get::<tcp::Socket>(c.handle);
        s.recv_capacity() + s.send_capacity()
    }).sum::<usize>() + net.udp.iter().flatten().count() * (96 * 1536);
    if count < NET_SOCKETS && bytes < NET_BUFFER_BYTES {
        return true;
    }
    let strict = STRICT_SOCKETS.load(core::sync::atomic::Ordering::Relaxed);
    static LAST: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let now = sys::uptime_ms();
    if LAST.load(core::sync::atomic::Ordering::Relaxed) == 0 || now.saturating_sub(LAST.load(core::sync::atomic::Ordering::Relaxed)) > 60_000 {
        LAST.store(now.max(1), core::sync::atomic::Ordering::Relaxed);
        dprintln!("netd: network {id} holds {count} socket(s) with {} KiB of buffers (the limit for a workload network is {NET_SOCKETS} and {} KiB): one more {}", bytes >> 10, NET_BUFFER_BYTES >> 10, if strict { "is refused" } else { "would be refused with strict = sockets; it is allowed" });
    }
    !strict
}

/// Sockets a person holds on every network of this node (closing ones still hold buffers).
fn sockets_of(st: &Stack, person: u32) -> usize {
    let count = |n: &Net| n.tcp.iter().flatten().filter(|c| c.owner == person).count() + n.udp.iter().flatten().filter(|c| c.owner == person).count();
    st.node.as_ref().map_or(0, count) + st.vifs.iter().map(|v| count(&v.net)).sum::<usize>()
}

fn new_tcp_socket(rx_kib: usize, tx_kib: usize) -> tcp::Socket<'static> {
    let rx = tcp::SocketBuffer::new(vec![0u8; rx_kib * 1024]);
    let tx = tcp::SocketBuffer::new(vec![0u8; tx_kib * 1024]);
    tcp::Socket::new(rx, tx)
}

/// A new entry of a network's TCP table. Its socket is tagged with its place in the table:
/// the stack tells the sockets it worked on by that (`poll_once`).
fn tcp_insert(tcp: &mut Vec<Option<TcpConn>>, sockets: &mut SocketSet<'static>, conn: TcpConn) -> usize {
    let handle = conn.handle;
    let i = match tcp.iter().position(|c| c.is_none()) {
        Some(i) => {
            tcp[i] = Some(conn);
            i
        }
        None => {
            tcp.push(Some(conn));
            tcp.len() - 1
        }
    };
    sockets.set_tag(handle, i as u32);
    i
}

/// `PRISM_NETD_CHECK=1` at build time: every poll also walks every socket and every TCP
/// entry, and reports what the work lists missed (the stack's: a socket with something to
/// send that was not dispatched; netd's: an entry whose readiness changed, or that should
/// have been freed, and was not looked at). For the network stress tests; it costs the
/// walks the lists save.
const CHECK: bool = matches!(option_env!("PRISM_NETD_CHECK"), Some(v) if v.as_bytes()[0] == b'1');

/// The check of netd's own list: what `continue_tcp` would do for entry `i` that has not
/// been done.
fn check_tcp(i: usize, tcp: &[Option<TcpConn>], sockets: &SocketSet<'static>) -> Option<&'static str> {
    let c = tcp[i].as_ref()?;
    let s = sockets.get::<tcp::Socket>(c.handle);
    if c.closing && !s.is_open() {
        return Some("closed and not freed");
    }
    let now = if c.listening_port.is_some() {
        (tcp.iter().flatten().any(|k| k.listener_of == Some(i) && acceptable(sockets.get::<tcp::Socket>(k.handle))), false, true)
    } else {
        (s.can_recv() || peer_finished(s), s.can_send(), s.is_open())
    };
    (now != c.last).then_some("readiness changed and nobody told")
}

/// The send buffer of a connection a server accepts. What is in flight is what this holds:
/// at 16 KiB a server's download (nginx sending a recording or the UI's scripts, VM 136)
/// ran at about 2.3 MB/s over the LAN whatever its source; at 256 KiB the window, not the
/// buffer, sets the pace. Backlog sockets are made ahead (up to 16 per listener), so this
/// is allocated per backlog slot.
const ACCEPTED_TX_KIB: usize = 256;

/// Add one listening socket for listener `lidx` on `port`.
fn add_backlog_socket(sockets: &mut SocketSet<'static>, tcp: &mut Vec<Option<TcpConn>>, lidx: usize, port: u16) -> bool {
    let mut sock = new_tcp_socket(16, ACCEPTED_TX_KIB);
    let ip = tcp[lidx].as_ref().unwrap().listening_ip;
    sock.set_nagle_enabled(!tcp[lidx].as_ref().unwrap().nodelay);
    let endpoint = IpListenEndpoint { addr: (ip != 0).then(|| IpAddress::Ipv4(Ipv4Address::from_bits(ip))), port };
    if sock.listen(endpoint).is_err() {
        return false;
    }
    let handle = sockets.add(sock);
    let mut c = TcpConn::new(handle);
    c.listener_of = Some(lidx);
    tcp_insert(tcp, sockets, c);
    true
}

/// The most connections a listener holds for `accept` (each a socket with its buffers).
const BACKLOG_LIMIT: u16 = 64;

/// A connection request (SYN without ACK) in an Ethernet frame: its destination address
/// and port.
fn syn_of(f: &[u8]) -> Option<(u32, u16)> {
    if f.len() < 54 || f[12..14] != [0x08, 0x00] || f[14] >> 4 != 4 || f[23] != 6 || u16::from_be_bytes([f[20], f[21]]) & 0x1fff != 0 {
        return None;
    }
    let tcp = 14 + (f[14] & 0xf) as usize * 4;
    let flags = *f.get(tcp + 13)?;
    (flags & 0x16 == 0x02).then(|| (u32::from_be_bytes([f[30], f[31], f[32], f[33]]), u16::from_be_bytes([f[tcp + 2], f[tcp + 3]])))
}

/// Before an interface's queued frames reach smoltcp: every connection request to a
/// listener finds a listening socket. smoltcp has no SYN queue: a request that finds none
/// is answered with a reset, so a burst of connections larger than the sockets made ahead
/// (50 clients connecting to Redis at once) lost all but the first few. Here each request
/// claims a listening socket, one is made when none is left (up to the listener's limit),
/// and a request beyond the limit is dropped, as Linux drops it: the peer sends it again.
/// `scanned` frames at the front of the queue were looked at by an earlier call.
fn admit_syns(rx: &mut VecDeque<Vec<u8>>, net: &mut Net, scanned: usize) {
    if rx.len() <= scanned {
        return;
    }
    let Net { tcp, sockets, .. } = net;
    // (listener, listening sockets not yet claimed by a request in this queue)
    let mut free: Vec<(usize, usize)> = Vec::new();
    let mut i = scanned;
    while i < rx.len() {
        let admitted = (|| {
            let Some((ip, port)) = syn_of(&rx[i]) else { return true };
            let Some(l) = tcp.iter().position(|c| c.as_ref().is_some_and(|c| c.listening_port == Some(port) && (c.listening_ip == 0 || c.listening_ip == ip))) else { return true };
            let at = match free.iter().position(|(x, _)| *x == l) {
                Some(at) => at,
                None => {
                    let listening = tcp.iter().flatten().filter(|k| k.listener_of == Some(l) && sockets.get::<tcp::Socket>(k.handle).state() == tcp::State::Listen).count();
                    free.push((l, listening));
                    free.len() - 1
                }
            };
            if free[at].1 > 0 {
                free[at].1 -= 1;
                return true;
            }
            let waiting = tcp.iter().flatten().filter(|k| k.listener_of == Some(l)).count();
            waiting < tcp[l].as_ref().unwrap().backlog_limit as usize && add_backlog_socket(sockets, tcp, l, port)
        })();
        if admitted {
            i += 1;
        } else {
            rx.remove(i);
        }
    }
}

/// A backlog socket that completed its handshake and can be handed out by `accept`.
fn acceptable(s: &tcp::Socket<'_>) -> bool {
    !matches!(s.state(), tcp::State::Listen | tcp::State::SynReceived | tcp::State::SynSent | tcp::State::Closed | tcp::State::TimeWait)
}

/// The peer will send nothing more (and this is not just a handshake in progress).
fn peer_finished(s: &tcp::Socket<'_>) -> bool {
    !s.may_recv() && !matches!(s.state(), tcp::State::SynSent | tcp::State::SynReceived)
}

/// A diagnostic for connections that end by a reset nobody expected: every TCP segment with
/// RST that leaves or arrives is printed with its addresses, and each place netd itself
/// resets a connection says why. A reset that goes out with no such line before it is the
/// stack's own answer to a segment no connection takes.
const TRACE_RST: bool = false;

fn trace_rst(way: &str, frame: &[u8]) {
    let ip = match frame.get(12..14) {
        Some([0x08, 0x00]) => 14,
        Some([0x81, 0x00]) if frame.get(16..18) == Some(&[0x08, 0x00]) => 18,
        _ => return,
    };
    let Some(h) = frame.get(ip..ip + 20) else { return };
    if h[9] != 6 {
        return;
    }
    let t = ip + (h[0] & 15) as usize * 4;
    let Some(x) = frame.get(t..t + 20) else { return };
    if x[13] & 4 == 0 {
        return;
    }
    let word = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    dprintln!("netd: RST {way} {}.{}.{}.{}:{} -> {}.{}.{}.{}:{} seq {} ack {} flags {:#x} at {} ms", h[12], h[13], h[14], h[15], u16::from_be_bytes([x[0], x[1]]), h[16], h[17], h[18], h[19], u16::from_be_bytes([x[2], x[3]]), word(&x[4..8]), word(&x[8..12]), x[13], sys::uptime_ms());
}

/// Queue `data` on a connection: how much was taken (0: its buffer is full, or it is still
/// connecting), or None for a connection that will never send again (reset by its peer,
/// timed out, or shut down for writing). The caller's write then fails; answered with
/// "0 taken", a program writing to a connection its peer had reset waited for room for
/// ever (Node's sequential/test-net-GH-5504: a 64 MiB write to a client that had left).
fn send_some(s: &mut tcp::Socket<'_>, data: &[u8]) -> Option<usize> {
    match s.send_slice(data) {
        Ok(n) => Some(n),
        Err(_) if matches!(s.state(), tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived) => Some(0),
        Err(_) => None,
    }
}

/// Readiness bits (`net::READY_*`) of a connection or listener.
fn readiness(sockets: &mut SocketSet<'static>, tcp: &[Option<TcpConn>], idx: usize) -> u64 {
    let Some(c) = tcp.get(idx).and_then(|c| c.as_ref()) else { return net::READY_ERROR };
    if c.listening_port.is_some() {
        let pending = tcp.iter().flatten().any(|k| k.listener_of == Some(idx) && acceptable(sockets.get::<tcp::Socket>(k.handle)));
        return net::READY_OPEN | if pending { net::READY_RECV } else { 0 };
    }
    let s = sockets.get::<tcp::Socket>(c.handle);
    let mut bits = 0;
    if s.can_recv() {
        bits |= net::READY_RECV;
    }
    if s.can_send() {
        bits |= net::READY_SEND;
    }
    if s.is_open() {
        bits |= net::READY_OPEN;
    }
    if peer_finished(s) {
        bits |= net::READY_FINISHED;
    }
    // Closed without the program's close: a reset or a refusal, unless both sides
    // finished in order (the program shut its side down and the peer sent its FIN), which
    // Linux shows as end of data and hang-up, not as an error.
    if matches!(s.state(), tcp::State::Closed) && !c.closing && !c.finished {
        bits |= net::READY_ERROR;
    }
    bits
}

/// One interface: the node's or a workload's.
struct Net {
    mac: [u8; 6],
    iface: Interface,
    sockets: SocketSet<'static>,
    dhcp: Option<SocketHandle>,
    ip: Option<Ipv4Cidr>,
    gateway: Option<Ipv4Address>,
    configured: bool,
    started_ms: u64,
    /// Gratuitous ARPs still to send for the current address.
    announce: u8,
    /// Its TCP connections and listeners; a handle is an index here.
    tcp: Vec<Option<TcpConn>>,
    /// Its UDP sockets; a handle is an index here (a space apart from `tcp`).
    udp: Vec<Option<UdpConn>>,
    /// Its watch sets (`net::TCP_WATCH`); a set's id is an index here.
    sets: Vec<Option<WatchSet>>,
    /// TCP entries the next poll looks at besides the ones the stack worked on (an accept
    /// leaves its listener to be asked again; a close its entry to be freed), and when
    /// every entry was last looked at (uptime ms; once a second, for what only time
    /// changes: a close the peer never finishes, a camera stream gone quiet).
    dirty: Vec<u32>,
    walked_ms: u64,
    /// The DNS servers its DHCP lease named (the first is told to callers of INFO).
    dns_servers: Vec<Ipv4Address>,
    /// Name lookups (ACME, the CA's and the DNS provider's APIs): a DNS socket once DHCP
    /// named servers, and the queries in flight by the id callers hold.
    dns: Option<SocketHandle>,
    dns_queries: Vec<(u64, dns::QueryHandle)>,
    next_query: u64,
}

impl Net {
    fn new(nic: &mut card::Nic, mac: [u8; 6], dhcp: bool) -> Net {
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
        config.random_seed = sys::uptime_ms() ^ u64::from_be_bytes([0, 0, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]]);
        let mut looped = Vec::new();
        let mut iface = Interface::new(config, &mut QueueDevice { rx: &mut VecDeque::new(), nic, looped: &mut looped, local: &[], vlan: 0 }, now());
        iface.update_ip_addrs(|a| { let _ = a.push(IpCidr::Ipv4(Ipv4Cidr::new(Ipv4Address::LOCALHOST, 8))); });
        let mut sockets = SocketSet::new(Vec::new());
        // The stack keeps lists of the TCP sockets with work instead of walking them all
        // (third_party/smoltcp/PRISMOS.md).
        sockets.set_lazy(true);
        sockets.set_check(CHECK);
        let dhcp = dhcp.then(|| sockets.add(dhcpv4::Socket::new()));
        Net { mac, iface, sockets, dhcp, ip: None, gateway: None, configured: false, started_ms: sys::uptime_ms(), announce: 0, tcp: Vec::new(), udp: Vec::new(), sets: Vec::new(), dirty: Vec::new(), walked_ms: 0, dns_servers: Vec::new(), dns: None, dns_queries: Vec::new(), next_query: 0 }
    }

    /// The DNS servers of this network (from its DHCP lease).
    fn set_dns(&mut self, servers: &[Ipv4Address]) {
        if servers.is_empty() {
            return;
        }
        self.dns_servers = servers.to_vec();
        let addrs: Vec<IpAddress> = servers.iter().map(|s| IpAddress::Ipv4(*s)).collect();
        match self.dns {
            Some(h) => self.sockets.get_mut::<dns::Socket>(h).update_servers(&addrs),
            None => self.dns = Some(self.sockets.add(dns::Socket::new(&addrs, (0..4).map(|_| None).collect::<Vec<_>>()))),
        }
    }

    /// Starts looking `name` up: a query id, or Err(2) without a DNS server.
    fn dns_query(&mut self, name: &str) -> Result<u64, u64> {
        let h = self.dns.ok_or(2u64)?;
        let Net { iface, sockets, dns_queries, next_query, .. } = self;
        let sock = sockets.get_mut::<dns::Socket>(h);
        // Four at a time: the oldest unanswered goes.
        if dns_queries.len() >= 4 {
            let (_, q) = dns_queries.remove(0);
            sock.cancel_query(q);
        }
        let q = sock.start_query(iface.context(), name, DnsQueryType::A).map_err(|_| 1u64)?;
        *next_query += 1;
        dns_queries.push((*next_query, q));
        Ok(*next_query)
    }

    /// A query's answer: Ok(addresses), Err(11) pending, Err(1) none.
    fn dns_result(&mut self, id: u64) -> Result<Vec<u32>, u64> {
        let h = self.dns.ok_or(1u64)?;
        let i = self.dns_queries.iter().position(|(q, _)| *q == id).ok_or(1u64)?;
        let q = self.dns_queries[i].1;
        match self.sockets.get_mut::<dns::Socket>(h).get_query_result(q) {
            Ok(addrs) => {
                self.dns_queries.remove(i);
                Ok(addrs.iter().filter_map(|a| match a {
                    IpAddress::Ipv4(v) => Some(u32::from_be_bytes(v.octets())),
                    #[allow(unreachable_patterns)]
                    _ => None,
                }).collect())
            }
            Err(dns::GetQueryResultError::Pending) => Err(11),
            Err(_) => {
                self.dns_queries.remove(i);
                Err(1)
            }
        }
    }

    fn set_address(&mut self, addr: Ipv4Cidr, gateway: Option<Ipv4Address>) {
        self.iface.update_ip_addrs(|a| {
            a.clear();
            let _ = a.push(IpCidr::Ipv4(addr));
            let _ = a.push(IpCidr::Ipv4(Ipv4Cidr::new(Ipv4Address::LOCALHOST, 8)));
        });
        if let Some(r) = gateway {
            let _ = self.iface.routes_mut().add_default_ipv4_route(r);
        }
        // What a socket can send may have changed with the address and the route.
        self.sockets.mark_all();
        self.ip = Some(addr);
        self.gateway = gateway;
        self.configured = true;
        self.announce = ANNOUNCEMENTS;
    }

    /// DHCP events and the link-local fallback.
    fn lease(&mut self, who: &str) {
        if let Some(h) = self.dhcp {
            let ev = match self.sockets.get_mut::<dhcpv4::Socket>(h).poll() {
                Some(dhcpv4::Event::Configured(c)) => Some(Some((c.address, c.router, c.dns_servers.iter().copied().collect::<Vec<Ipv4Address>>()))),
                Some(dhcpv4::Event::Deconfigured) => Some(None),
                None => None,
            };
            match ev {
                Some(Some((address, router, servers))) => {
                    self.set_address(address, router);
                    self.set_dns(&servers);
                    dprintln!("netd: {who}: dhcp lease {address} via {router:?}");
                }
                Some(None) => dprintln!("netd: {who}: dhcp lease lost"),
                None => {}
            }
        }
        // Fallback address when DHCP stays silent (e.g. QEMUs on a socket network).
        if !self.configured && self.ip.is_none() && sys::uptime_ms().saturating_sub(self.started_ms) > DHCP_WAIT_MS {
            let addr = Ipv4Cidr::new(Ipv4Address::new(169, 254, self.mac[4], self.mac[5]), 16);
            self.set_address(addr, None);
            dprintln!("netd: {who}: no dhcp lease; using link-local {addr}");
        }
    }

    fn info(&self) -> ipc::Message<'static> {
        let m = self.mac;
        let ip = self.ip.map(|c| u32::from_be_bytes(c.address().octets())).unwrap_or(0);
        let prefix = self.ip.map(|c| c.prefix_len() as u64).unwrap_or(0);
        let gw = self.gateway.map(|g| u32::from_be_bytes(g.octets())).unwrap_or(0);
        let dns = self.dns_servers.first().map(|d| u32::from_be_bytes(d.octets())).unwrap_or(0);
        ipc::Message::new(0).word(mac_word(m)).word(ip as u64).word(prefix).word(gw as u64).word(1).word(dns as u64)
    }
}

/// A workload's virtual interface.
struct Vif {
    id: u64,
    name: String,
    users: u32,
    /// Its workload is on its way to another node (`VIF_PAUSE`): it neither receives nor
    /// answers, so the LAN learns the MAC on the destination only.
    paused: bool,
    net: Net,
    rx: VecDeque<Vec<u8>>,
    /// Frames at the front of `rx` that `admit_syns` has looked at.
    rx_scanned: usize,
    /// On the cluster's internal network (G2): never on the LAN.
    internal: Option<internal::Internal>,
    /// Its 802.1Q VLAN (0: the untagged LAN; vlan.rs).
    vlan: u16,
}

struct Stack {
    next_port: u16,
    nic: Option<card::Nic>,
    node: Option<Net>,
    /// Frames for the node from this node's virtual interfaces.
    node_rx: VecDeque<Vec<u8>>,
    vifs: Vec<Vif>,
    next_vif: u64,
    /// The first id this netd hands out. Capabilities for an interface carry its id in
    /// their badge and outlive a netd that crashes (the endpoint is init's): a restarted
    /// netd starts at its generation's base, so an id the old one gave out never names a
    /// new interface, and procd brings the old ones up again under their ids (VIF_RESTORE).
    vif_base: u64,
    udp: Option<SocketHandle>,
    inbound: VecDeque<Datagram>,
    subscribers: Vec<(CapSlot, u64)>,
    /// The internal network's tunnel to other nodes' netd (UDP INTERNAL_PORT on the node).
    tunnel: Option<SocketHandle>,
    int: Option<internal::Fabric>,
}

static STACK: Mutex<Stack> = Mutex::new(Stack {
    next_port: 49152,
    nic: None,
    node: None,
    node_rx: VecDeque::new(),
    vifs: Vec::new(),
    next_vif: 1,
    vif_base: 1,
    udp: None,
    inbound: VecDeque::new(),
    subscribers: Vec::new(),
    tunnel: None,
    int: None,
});
static POLL_NTF: Mutex<CapSlot> = Mutex::new(0);

fn now() -> Instant {
    Instant::from_millis(sys::uptime_ms() as i64)
}

fn mac_word(m: [u8; 6]) -> u64 {
    u64::from_be_bytes([0, 0, m[0], m[1], m[2], m[3], m[4], m[5]])
}

fn mac_bytes(w: u64) -> [u8; 6] {
    let b = w.to_be_bytes();
    [b[2], b[3], b[4], b[5], b[6], b[7]]
}

/// The interface a network id names.
fn net_of<'a>(node: &'a mut Option<Net>, vifs: &'a mut [Vif], id: u64) -> Option<&'a mut Net> {
    if id == NODE { node.as_mut() } else { vifs.iter_mut().find(|v| v.id == id).map(|v| &mut v.net) }
}

/// The network a caller's badge puts it on (its low half; the high half is the person),
/// and whether it may accept connections.
fn caller_net(badge: u64) -> (u64, bool) {
    match badge & 0xffff_ffff {
        0 => (NODE, true),
        net::BADGE_OUTBOUND => (NODE, false),
        b if b >= net::BADGE_VIF => (b - net::BADGE_VIF, true),
        _ => (NODE, false),
    }
}

// --- smoltcp devices over the NIC ---------------------------------------------------------------

/// The node's interface: frames straight from the NIC (and those looped back to it); frames
/// for a virtual interface are copied to its queue on the way.
struct NicDevice<'a> {
    nic: &'a mut card::Nic,
    node_rx: &'a mut VecDeque<Vec<u8>>,
    vifs: &'a mut [Vif],
    looped: &'a mut Vec<Vec<u8>>,
    local: &'a [[u8; 6]],
}

/// A virtual interface: frames from its queue; it transmits on the NIC.
struct QueueDevice<'a> {
    rx: &'a mut VecDeque<Vec<u8>>,
    nic: &'a mut card::Nic,
    looped: &'a mut Vec<Vec<u8>>,
    local: &'a [[u8; 6]],
    vlan: u16,
}

enum RxToken<'a> {
    Nic(&'a mut card::Nic, u16, usize),
    Owned(Vec<u8>),
}

struct TxToken<'a> {
    nic: &'a mut card::Nic,
    looped: &'a mut Vec<Vec<u8>>,
    local: &'a [[u8; 6]],
    vlan: u16,
}

fn capabilities() -> DeviceCapabilities {
    let mut c = DeviceCapabilities::default();
    c.medium = Medium::Ethernet;
    c.max_transmission_unit = virtio::MTU;
    c.max_burst_size = Some(8);
    c
}

impl phy::Device for NicDevice<'_> {
    type RxToken<'b>
        = RxToken<'b>
    where
        Self: 'b;
    type TxToken<'b>
        = TxToken<'b>
    where
        Self: 'b;

    fn capabilities(&self) -> DeviceCapabilities {
        capabilities()
    }

    fn receive(&mut self, _t: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if !self.nic.tx_available() {
            return None;
        }
        if let Some(f) = self.node_rx.pop_front() {
            return Some((RxToken::Owned(f), TxToken { nic: self.nic, looped: self.looped, local: self.local, vlan: 0 }));
        }
        loop {
            let (id, frame) = self.nic.rx_pop()?;
            let len = frame.len();
            if loopback::contains_localhost(frame) {
                self.nic.rx_done(id);
                continue;
            }
            // VLANs (vlan.rs): the node's stack only ever sees untagged frames.
            match vlan::from_wire(frame, self.vifs) {
                vlan::Rx::Node => {}
                vlan::Rx::Taken => {
                    self.nic.rx_done(id);
                    continue;
                }
                vlan::Rx::NodeOwned(f) => {
                    self.nic.rx_done(id);
                    return Some((RxToken::Owned(f), TxToken { nic: self.nic, looped: self.looped, local: self.local, vlan: 0 }));
                }
            }
            // Two disjoint borrows of the same NIC are needed by smoltcp's token model; the
            // RX token only touches its buffer and the TX token only the tx queue.
            // SAFETY: rx and tx state inside Nic are independent and both tokens are
            // consumed before `receive` can be called again.
            let nic2: &mut card::Nic = unsafe { &mut *(self.nic as *mut card::Nic) };
            return Some((RxToken::Nic(self.nic, id, len), TxToken { nic: nic2, looped: self.looped, local: self.local, vlan: 0 }));
        }
    }

    fn transmit(&mut self, _t: Instant) -> Option<Self::TxToken<'_>> {
        if self.nic.tx_available() { Some(TxToken { nic: self.nic, looped: self.looped, local: self.local, vlan: 0 }) } else { None }
    }
}

impl phy::Device for QueueDevice<'_> {
    type RxToken<'b>
        = RxToken<'b>
    where
        Self: 'b;
    type TxToken<'b>
        = TxToken<'b>
    where
        Self: 'b;

    fn capabilities(&self) -> DeviceCapabilities {
        capabilities()
    }

    fn receive(&mut self, _t: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if !self.nic.tx_available() {
            return None;
        }
        let f = self.rx.pop_front()?;
        Some((RxToken::Owned(f), TxToken { nic: self.nic, looped: self.looped, local: self.local, vlan: self.vlan }))
    }

    fn transmit(&mut self, _t: Instant) -> Option<Self::TxToken<'_>> {
        if self.nic.tx_available() { Some(TxToken { nic: self.nic, looped: self.looped, local: self.local, vlan: self.vlan }) } else { None }
    }
}

impl phy::RxToken for RxToken<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        match self {
            RxToken::Nic(nic, id, len) => {
                if TRACE_RST {
                    trace_rst("in", nic.rx_buffer(id, len));
                }
                let r = f(nic.rx_buffer(id, len));
                nic.rx_done(id);
                r
            }
            RxToken::Owned(buf) => {
                if TRACE_RST {
                    trace_rst("in", &buf);
                }
                f(&buf)
            }
        }
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let (looped, local, vid) = (self.looped, self.local, self.vlan);
        let mut frame = vec![0u8; len];
        let out = f(&mut frame);
        if TRACE_RST {
            trace_rst("out", &frame);
        }
        match loopback::outbound(&mut frame) {
            loopback::Route::Reflect => { looped.extend(vlan::looped(frame, vid)); return out; }
            loopback::Route::Drop => return out,
            loopback::Route::Wire => {}
        }
        let group = len >= 14 && frame[0] & 1 != 0;
        let for_us = len >= 14 && local.iter().any(|m| m[..] == frame[..6]);
        // A frame for another interface of this node goes to it here, not on the wire (it
        // would only fill the NIC's ring); a broadcast goes both ways. Either way it stays
        // on its VLAN (vlan.rs).
        if !for_us {
            vlan::send(self.nic, &frame, vid);
        }
        if group || for_us {
            looped.extend(vlan::looped(frame, vid));
        }
        out
    }
}

/// A gratuitous ARP for `ip` from `mac`: the LAN (or the interface's VLAN) learns where
/// the address is now.
fn announce(nic: &mut card::Nic, mac: [u8; 6], ip: Ipv4Address, vid: u16) {
    vlan::send(nic, &vlan::garp(mac, ip.octets()), vid);
}

// --- poll thread -------------------------------------------------------------------------------

/// Returns when to poll again (ms), and whether frames are already waiting in a queue.
/// One poll of the stack, then the card is told of what that queued (`card::Nic::flush`):
/// every send and every receive buffer goes through here.
fn poll_once(st: &mut Stack) -> (Option<u64>, bool) {
    let result = poll_stack(st);
    if let Some(nic) = st.nic.as_mut() {
        nic.flush();
    }
    result
}

fn poll_stack(st: &mut Stack) -> (Option<u64>, bool) {
    let Stack { nic, node, node_rx, vifs, udp, inbound, subscribers, tunnel, int, .. } = st;
    let (Some(nic), Some(node)) = (nic.as_mut(), node.as_mut()) else { return (None, false) };
    let fab = int.get_or_insert_with(internal::Fabric::default);
    let ts = now();
    let mut local: Vec<[u8; 6]> = vec![node.mac];
    local.extend(vifs.iter().filter(|v| !v.paused && v.internal.is_none()).map(|v| v.net.mac));
    let mut looped: Vec<Vec<u8>> = Vec::new();

    // Every interface, then whatever they sent each other, until quiet.
    // Looped frames (between interfaces of this node) are answered in the same poll: a
    // download between them would otherwise move a few segments per millisecond.
    for round in 0..LOOP_ROUNDS {
        {
            let mut dev = NicDevice { nic, node_rx, vifs, looped: &mut looped, local: &local };
            node.iface.poll(ts, &mut dev, &mut node.sockets);
        }
        for v in vifs.iter_mut().filter(|v| !v.paused) {
            poll_vif(v, nic, &mut looped, &local, ts);
        }
        // What internal interfaces sent, to the internal interfaces here and other nodes.
        let routed = route_internal(vifs, node, *tunnel, fab);
        if round == 0 {
            node.lease("node");
            for v in vifs.iter_mut().filter(|v| !v.paused) {
                v.net.lease(&v.name);
            }
        }
        if !deliver_looped(&mut looped, node.mac, node_rx, vifs) && !routed {
            break;
        }
    }
    // An internal interface announces itself on the internal network, not on the LAN.
    for v in vifs.iter_mut().filter(|v| !v.paused) {
        if let Some(i) = v.internal.as_mut()
            && v.net.announce > 0
            && let Some(ip) = v.net.ip
        {
            v.net.announce -= 1;
            i.out.push(internal::garp(v.net.mac, ip.address()));
        }
    }
    for (net, vid) in core::iter::once((&mut *node, 0)).chain(vifs.iter_mut().filter(|v| !v.paused && v.internal.is_none()).map(|v| (&mut v.net, v.vlan))) {
        if net.announce > 0
            && let Some(ip) = net.ip
            && nic.tx_available()
        {
            net.announce -= 1;
            announce(nic, net.mac, ip.address(), vid);
        }
    }

    // Inbound datagrams on the fabric port.
    if let Some(h) = *udp {
        let sock = node.sockets.get_mut::<udp::Socket>(h);
        let mut pushed = false;
        while let Ok((data, meta)) = sock.recv() {
            let IpAddress::Ipv4(src) = meta.endpoint.addr;
            let src_ip = u32::from_be_bytes(src.octets());
            inbound.push_back(Datagram {
                src_ip,
                src_port: meta.endpoint.port,
                data: data.to_vec(),
            });
            pushed = true;
        }
        if pushed {
            for (s, bits) in subscribers.iter() {
                let _ = ipc::signal(*s, *bits);
            }
        }
        // Bound the queue if nobody drains it.
        while inbound.len() > 64 {
            inbound.pop_front();
        }
    }
    // The internal network's frames from other nodes.
    if let Some(h) = *tunnel {
        let mut got: Vec<(u32, Vec<u8>)> = Vec::new();
        let sock = node.sockets.get_mut::<udp::Socket>(h);
        while let Ok((data, meta)) = sock.recv() {
            let IpAddress::Ipv4(src) = meta.endpoint.addr;
            got.push((u32::from_be_bytes(src.octets()), data.to_vec()));
        }
        for (from, d) in got {
            if let Some((principal, frame)) = fab.open(from, &d) {
                let src = [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]];
                let mut targets = internal_targets(vifs);
                internal::deliver(fab, &mut targets, src, principal, &frame);
            }
        }
    }
    // TCP connections: notify owners on readiness changes, free fully closed sockets.
    // Only the entries something happened to: the ones the stack processed a segment for
    // or dispatched (it tells them by their tag, their place in the table), and the ones
    // a call left to be looked at. Once a second every entry, for what only time changes.
    let now_ms = sys::uptime_ms();
    for net in core::iter::once(&mut *node).chain(vifs.iter_mut().map(|v| &mut v.net)) {
        let Net { tcp, sockets, sets, dirty, walked_ms, udp, .. } = net;
        sockets.take_touched(|tag| dirty.push(tag));
        let mut wakes = Wakes(Vec::new());
        if now_ms.saturating_sub(*walked_ms) >= 1000 {
            *walked_ms = now_ms;
            dirty.clear();
            for i in 0..tcp.len() {
                continue_tcp(i, tcp, sockets, sets, &mut wakes);
            }
        } else {
            for i in dirty.drain(..) {
                if (i as usize) < tcp.len() {
                    continue_tcp(i as usize, tcp, sockets, sets, &mut wakes);
                }
            }
        }
        if CHECK {
            static STACK_MISSED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
            for i in 0..tcp.len() {
                if let Some(what) = check_tcp(i, tcp, sockets) {
                    dprintln!("netd: CHECK FAILED: TCP entry {i}: {what}");
                    continue_tcp(i, tcp, sockets, sets, &mut wakes);
                }
            }
            // (One counter for all networks: said when any of them counted more.)
            let missed = sockets.missed();
            if missed != 0 && STACK_MISSED.fetch_max(missed, core::sync::atomic::Ordering::Relaxed) < missed {
                dprintln!("netd: CHECK FAILED: the stack's work lists missed a socket ({missed} so far on this network)");
            }
        }
        wakes.send();
        continue_udp(udp, sockets);
    }
    // A second poll flushes anything the handlers queued (PONGs, DHCP replies).
    let mut delay: Option<u64> = None;
    {
        let mut dev = NicDevice { nic, node_rx, vifs, looped: &mut looped, local: &local };
        node.iface.poll(ts, &mut dev, &mut node.sockets);
    }
    let mut min = |d: Option<u64>| {
        if let Some(d) = d {
            delay = Some(delay.map_or(d, |x: u64| x.min(d)));
        }
    };
    min(node.iface.poll_delay(ts, &node.sockets).map(|d| d.total_millis().max(1)));
    for v in vifs.iter_mut().filter(|v| !v.paused) {
        poll_vif(v, nic, &mut looped, &local, ts);
        min(v.net.iface.poll_delay(ts, &v.net.sockets).map(|d| d.total_millis().max(1)));
    }
    let routed = route_internal(vifs, node, *tunnel, fab);
    // Sealed frames for other nodes go out now.
    if routed || vifs.iter().any(|v| v.internal.is_some()) {
        let mut dev = NicDevice { nic, node_rx, vifs, looped: &mut looped, local: &local };
        node.iface.poll(ts, &mut dev, &mut node.sockets);
    }
    let looped_more = deliver_looped(&mut looped, node.mac, node_rx, vifs);
    let pending = looped_more || routed || !node_rx.is_empty() || vifs.iter().any(|v| !v.paused && !v.rx.is_empty());
    (delay, pending)
}

/// One workload interface's poll: a LAN one through the NIC, an internal one through its
/// queues (internal.rs).
fn poll_vif(v: &mut Vif, nic: &mut card::Nic, looped: &mut Vec<Vec<u8>>, local: &[[u8; 6]], ts: Instant) {
    let Vif { rx, net, internal, vlan, rx_scanned, .. } = v;
    admit_syns(rx, net, *rx_scanned);
    match internal {
        Some(i) => {
            let mut dev = internal::Device { rx, out: &mut i.out };
            net.iface.poll(ts, &mut dev, &mut net.sockets);
            *rx_scanned = rx.len();
            i.out.retain_mut(|frame| match loopback::outbound(frame) {
                loopback::Route::Reflect => { rx.push_back(frame.clone()); false }
                loopback::Route::Drop => false,
                loopback::Route::Wire => true,
            });
        }
        None => {
            let mut dev = QueueDevice { rx, nic, looped, local, vlan: *vlan };
            net.iface.poll(ts, &mut dev, &mut net.sockets);
            *rx_scanned = rx.len();
        }
    }
}

/// This node's internal interfaces, as `internal::deliver` takes them.
fn internal_targets(vifs: &mut [Vif]) -> Vec<internal::Target<'_>> {
    vifs.iter_mut()
        .filter(|v| !v.paused)
        .filter_map(|v| {
            let Vif { name, net, internal, rx, .. } = v;
            let ip = net.ip.map(|c| u32::from_be_bytes(c.address().octets())).unwrap_or(0);
            internal.as_mut().map(|i| (name.as_str(), net.mac, ip, i, rx))
        })
        .collect()
}

/// Frames the internal interfaces sent: each checked to be its interface's own, stamped with
/// its principal, given to the internal interfaces here it is for, and sealed to the other
/// nodes unless it was for one here. Returns whether anything was routed.
fn route_internal(vifs: &mut [Vif], node: &mut Net, tunnel: Option<SocketHandle>, fab: &mut internal::Fabric) -> bool {
    let mut sent: Vec<(u32, [u8; 6], Vec<u8>)> = Vec::new();
    for v in vifs.iter_mut().filter(|v| !v.paused) {
        let ip = v.net.ip.map(|c| u32::from_be_bytes(c.address().octets())).unwrap_or(0);
        let mac = v.net.mac;
        if let Some(i) = v.internal.as_mut() {
            for f in i.out.drain(..) {
                if internal::own_frame(&f, mac, ip) {
                    sent.push((i.principal, mac, f));
                }
            }
        }
    }
    let any = !sent.is_empty();
    for (principal, from, f) in sent {
        let dst = &f[..6];
        let here = dst[0] & 1 == 0 && vifs.iter().any(|v| v.internal.is_some() && !v.paused && v.net.mac == dst);
        let mut targets = internal_targets(vifs);
        internal::deliver(fab, &mut targets, from, principal, &f);
        if !here
            && let Some(h) = tunnel
            && let Some((to, d)) = fab.seal(principal, &f)
        {
            let ep = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from_bits(to)), net::INTERNAL_PORT);
            let _ = node.sockets.get_mut::<udp::Socket>(h).send_slice(&d, ep);
        }
    }
    any
}

/// A listening port whose readiness edges and accepts are traced on the console (a
/// diagnostic for a server that stops answering).
const TRACE_PORTS: [u16; 2] = [5000, 5001];

/// Readiness notifications and cleanup for one TCP entry.
/// Wake-ups a poll pass owes, each (notification, bits) once however many connections
/// changed: one per owner per pass instead of one per connection (a busy pass changed
/// dozens of Frigate's connections, and every signal to another CPU is an interrupt).
struct Wakes(Vec<(CapSlot, u64)>);

impl Wakes {
    fn add(&mut self, ntf: CapSlot, bits: u64) {
        match self.0.iter_mut().find(|(n, _)| *n == ntf) {
            Some((_, b)) => *b |= bits,
            None => self.0.push((ntf, bits)),
        }
    }

    fn send(&mut self) {
        for (ntf, bits) in self.0.drain(..) {
            let _ = ipc::signal(ntf, bits);
        }
    }
}

fn continue_tcp(i: usize, tcp: &mut [Option<TcpConn>], sockets: &mut SocketSet<'static>, sets: &mut [Option<WatchSet>], wakes: &mut Wakes) {
    if let Some(c) = tcp[i].as_mut().filter(|c| c.listening_port.is_some()) {
        nudge(c, sets);
    }
    let Some(c) = &tcp[i] else { return };
    // A backlog socket whose connection was reset before the program accepted it is
    // Closed (one the peer finished is CloseWait and still accepted): it listens again.
    // Left Closed it was never accepted nor replaced, and a listener with every backlog
    // socket Closed refused each new connection (FastAPI on :5001 behind nginx, soak 48).
    if let Some(l) = c.listener_of
        && sockets.get::<tcp::Socket>(c.handle).state() == tcp::State::Closed
        && let Some((ip, port)) = tcp.get(l).and_then(|x| x.as_ref()).and_then(|lc| lc.listening_port.map(|p| (lc.listening_ip, p)))
    {
        let endpoint = IpListenEndpoint { addr: (ip != 0).then(|| IpAddress::Ipv4(Ipv4Address::from_bits(ip))), port };
        if sockets.get_mut::<tcp::Socket>(c.handle).listen(endpoint).is_ok() && TRACE_PORTS.contains(&port) {
            dprintln!("netd: listener :{port}: a backlog socket reset before accept listens again");
        }
    }
    let Some(c) = &tcp[i] else { return };
    // A close the peer has not finished after a minute (FIN-WAIT-2 with a silent peer, or
    // one that keeps sending) is aborted.
    if c.closing && c.closed_ms != 0 && sys::uptime_ms().saturating_sub(c.closed_ms) > 60_000 {
        let s = sockets.get_mut::<tcp::Socket>(c.handle);
        if s.is_open() {
            if TRACE_RST {
                dprintln!("netd: reset of {i}: closed a minute ago and the peer has not finished, state {}", s.state());
            }
            s.abort();
        }
    }
    // The 30 s timeout given at connect is for a peer that never answers the SYN. smoltcp
    // also applies it to a connection whose peer has been quiet that long when there is
    // something to send, so an idle MQTT connection was cut at Frigate's next publish or
    // keep-alive (every 30-60 s); it is cleared once the connection is up.
    // (Looked at without a mutable borrow first: a mutable borrow puts the socket on the
    // stack's dispatch list, a dispatch brings it back here, and so every connected socket
    // went round on every poll for as long as it lived: 500 idle connections cost a
    // dispatch and this look each, a poll.)
    if c.listening_port.is_none() && c.listener_of.is_none() {
        // (With keep-alive the connection has a timeout of its own from then on.)
        let s = sockets.get::<tcp::Socket>(c.handle);
        let want = (c.keep.1 != 0).then(|| smoltcp::time::Duration::from_millis(c.keep.1));
        if s.timeout() != want && s.state() == tcp::State::Established {
            sockets.get_mut::<tcp::Socket>(c.handle).set_timeout(want);
        }
    }
    if let Some(c) = tcp[i].as_mut()
        && c.listening_port.is_none()
        && c.listener_of.is_none()
    {
        watch_rtsp(i, c, sockets.get::<tcp::Socket>(c.handle));
    }
    let Some(c) = &tcp[i] else { return };
    let now = if c.listening_port.is_some() {
        let pending = tcp.iter().flatten().any(|k| k.listener_of == Some(i) && acceptable(sockets.get::<tcp::Socket>(k.handle)));
        (pending, false, true)
    } else {
        let s = sockets.get::<tcp::Socket>(c.handle);
        (s.can_recv() || peer_finished(s), s.can_send(), s.is_open())
    };
    let seen_fin = {
        let s = sockets.get::<tcp::Socket>(tcp[i].as_ref().unwrap().handle);
        matches!(s.state(), tcp::State::CloseWait | tcp::State::LastAck | tcp::State::Closing | tcp::State::TimeWait)
    };
    let c = tcp[i].as_mut().unwrap();
    c.finished |= seen_fin;
    if now != c.last {
        c.last = now;
        if let Some(port) = c.listening_port
            && TRACE_PORTS.contains(&port)
        {
            dprintln!("netd: listener :{port} pending {} subscriber {}", now.0, c.subscriber.is_some());
        }
        if let Some((ntf, bits)) = c.subscriber {
            wakes.add(ntf, bits);
        }
        mark_with(c, i, sets, true, &mut |n, b| wakes.add(n, b));
    }
    // A traced listener's backlog socket: remember when it became acceptable.
    if let Some(l) = c.listener_of
        && c.trace_ms == 0
        && acceptable(sockets.get::<tcp::Socket>(c.handle))
        && tcp.get(l).and_then(|x| x.as_ref()).and_then(|x| x.listening_port).is_some_and(|p| TRACE_PORTS.contains(&p))
    {
        let c = tcp[i].as_mut().unwrap();
        c.trace_ms = sys::uptime_ms().max(1);
        TRACED.store(true, core::sync::atomic::Ordering::Relaxed);
        c.trace_stage = 1;
    }
    let c = tcp[i].as_ref().unwrap();
    // Backlog sockets wake their listener's subscriber, not their own.
    if let Some(l) = c.listener_of
        && now.2
        && acceptable(sockets.get::<tcp::Socket>(c.handle))
        && let Some(Some(lc)) = tcp.get_mut(l)
        && !lc.last.0
    {
        lc.last.0 = true;
        lc.pending_ms = sys::uptime_ms().max(1);
        if let Some((ntf, bits)) = lc.subscriber {
            wakes.add(ntf, bits);
        }
        mark_with(lc, l, sets, true, &mut |n, b| wakes.add(n, b));
    }
    let c = tcp[i].as_ref().unwrap();
    if c.closing && !sockets.get::<tcp::Socket>(c.handle).is_open() {
        sockets.remove(c.handle);
        if let Some((ntf, _)) = c.subscriber {
            let _ = cap::delete(ntf);
        }
        tcp[i] = None;
    }
}

/// Look at an RTSP connection after a poll (see `Watch`).
fn watch_rtsp(h: usize, c: &mut TcpConn, s: &tcp::Socket) {
    let peer = match s.remote_endpoint() {
        Some(IpEndpoint { addr: IpAddress::Ipv4(a), port: 554 }) => a,
        _ => return,
    };
    // The clock only for a watched connection: read first, it was a system call per
    // connection per poll (a million a second with 100 connections under load).
    let now = sys::uptime_ms();
    if c.watch.is_none() {
        if s.state() != tcp::State::Established {
            return;
        }
        c.watch = Some(alloc::boxed::Box::new(Watch { queued: 0, taken: 0, total_in: 0, last_arrival_ms: now, last_read_ms: now, full_since_ms: 0, max_quiet_ms: 0, max_full_ms: 0, max_unread_ms: 0, started_ms: now, done: false }));
    }
    let w = c.watch.as_mut().unwrap();
    if w.done {
        return;
    }
    let queued = s.recv_queue();
    let arrived = (queued + w.taken).saturating_sub(w.queued);
    w.taken = 0;
    w.queued = queued;
    // Less than a segment of room: the window is (about) closed.
    let full = s.recv_capacity().saturating_sub(queued) < 1460;
    if arrived > 0 {
        let quiet = now.saturating_sub(w.last_arrival_ms);
        if w.full_since_ms == 0 && quiet > w.max_quiet_ms {
            w.max_quiet_ms = quiet;
            if quiet >= WATCH_REPORT_MS {
                dprintln!("netd: rtsp {peer} (handle {h}): nothing arrived for {quiet} ms with room in the buffer ({queued} B queued, last read {} ms ago)", now.saturating_sub(w.last_read_ms));
            }
        }
        w.last_arrival_ms = now;
        w.total_in += arrived as u64;
    }
    if full && w.full_since_ms == 0 {
        w.full_since_ms = now;
    } else if !full && w.full_since_ms != 0 {
        let held = now.saturating_sub(w.full_since_ms);
        w.max_full_ms = w.max_full_ms.max(held);
        if held >= WATCH_REPORT_MS {
            dprintln!("netd: rtsp {peer} (handle {h}): receive buffer full for {held} ms (the program's last read {} ms before it drained)", now.saturating_sub(w.last_read_ms));
        }
        w.full_since_ms = 0;
        // Nothing could arrive while full: not the camera's quiet.
        w.last_arrival_ms = now;
    }
    if s.state() != tcp::State::Established {
        w.done = true;
        let unread = now.saturating_sub(w.last_read_ms);
        dprintln!("netd: rtsp {peer} (handle {h}): {:?} after {} s, {} KiB in; longest quiet {} ms, longest full buffer {} ms, longest between reads {} ms (last read {unread} ms ago, {queued} B unread)",
            s.state(), now.saturating_sub(w.started_ms) / 1000, w.total_in / 1024, w.max_quiet_ms, w.max_full_ms, w.max_unread_ms.max(unread));
    }
}

/// The program took `n` bytes from connection `h` (an RTSP stream's `Watch`).
fn watch_read(c: &mut TcpConn, n: usize) {
    if let Some(w) = c.watch.as_mut() {
        let now = sys::uptime_ms();
        w.max_unread_ms = w.max_unread_ms.max(now.saturating_sub(w.last_read_ms));
        w.last_read_ms = now;
        w.taken += n;
    }
}

/// UDP sockets: wake an owner when a datagram arrives on an empty socket.
fn continue_udp(udp: &mut [Option<UdpConn>], sockets: &mut SocketSet<'static>) {
    for c in udp.iter_mut().flatten() {
        let now = sockets.get::<udp::Socket>(c.handle).can_recv();
        if now != c.last {
            c.last = now;
            if now {
                for (ntf, bits) in c.subscriber.iter().copied().chain(c.also.iter().map(|(_, n, b)| (*n, *b))) {
                    let _ = ipc::signal(ntf, bits);
                }
            }
        }
    }
}

/// Polls of the stack by the poll thread and by serve threads (`poll_here`), and the
/// card's interrupts, since the last summary.
static POLLS_THREAD: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static POLLS_HERE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static INTERRUPTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The card's work in the last 30 s, when it had any to speak of: what a send costs in
/// kicks and interrupts (docs/app-compat-status.md, the send path).
fn card_summary(last: &mut u64) {
    use core::sync::atomic::Ordering::Relaxed;
    let now = sys::uptime_ms();
    if now.saturating_sub(*last) < 30_000 {
        return;
    }
    *last = now;
    let take = |c: &core::sync::atomic::AtomicU64| c.swap(0, Relaxed);
    frames_sweep();
    let (kept_hits, kept_maps) = (take(&KEPT_HITS[0]), take(&KEPT_HITS[1]));
    if kept_hits + kept_maps >= 1000 {
        dprintln!("netd: bulk transfers in 30 s: {kept_hits} through a frame kept mapped, {kept_maps} mapped theirs");
    }
    let (sent, tx_kicks, returned, rx_kicks) = (take(&virtio::TX_FRAMES), take(&virtio::TX_KICKS), take(&virtio::RX_RETURNED), take(&virtio::RX_KICKS));
    let (by_thread, here, interrupts) = (take(&POLLS_THREAD), take(&POLLS_HERE), take(&INTERRUPTS));
    let (passes, listed, timers) = (take(&smoltcp::iface::EGRESS_PASSES), take(&smoltcp::iface::EGRESS_LISTED), take(&smoltcp::iface::EGRESS_TIMERS));
    if passes >= 1000 {
        dprintln!("netd: stack in 30 s: {passes} egress passes, {} TCP sockets dispatched and {} timers filed a pass", listed / passes, timers / passes);
        let why: Vec<u64> = smoltcp::iface::KEEP_REASON.iter().map(take).collect();
        dprintln!("netd: stack: sockets kept on the list: {} sent; nothing sent but due now: {} no timestamp, {} closed, {} a segment, {} a window update, {} an acknowledgement, {} a timer; {} passes ended with the device full", why[0], why[1], why[2], why[3], why[4], why[5], why[6], why[7]);
    }
    if sent + returned >= 1000 {
        dprintln!("netd: card in 30 s: {sent} frames sent with {tx_kicks} kicks, {returned} receive buffers given back with {rx_kicks} kicks, {interrupts} interrupts; polls: {by_thread} by the poll thread, {here} in serve threads");
    }
}

extern "C" fn poll_thread(_arg: u64) -> ! {
    let ntf = *POLL_NTF.lock();
    // When the armed timer fires (uptime ms), if one is armed.
    let mut armed: Option<u64> = None;
    let mut reported = sys::uptime_ms();
    loop {
        let bits = ipc::wait(ntf).unwrap_or(0);
        POLLS_THREAD.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if bits & BIT_IRQ != 0 {
            INTERRUPTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        card_summary(&mut reported);
        if bits & BIT_TIMER != 0 && armed.is_some_and(|at| sys::uptime_ms() >= at) {
            armed = None;
            ARMED_AT.store(u64::MAX, core::sync::atomic::Ordering::Relaxed);
        }
        let (delay, pending) = {
            let mut st = STACK.lock();
            if bits & BIT_IRQ != 0
                && let Some(nic) = st.nic.as_mut()
            {
                nic.irq_clear();
            }
            let d = poll_once(&mut st);
            if bits & BIT_IRQ != 0
                && let Some(nic) = st.nic.as_ref()
            {
                let _ = sys::syscall1(prism_abi::Syscall::IrqAck, nic.irq_cap() as u64);
            }
            d
        };
        // Frames waiting in a queue (looped back between this node's interfaces, or for a
        // workload's interface) bring no interrupt: poll again within a millisecond.
        // Always wake within a second to catch the DHCP fallback and lease timers. A sooner
        // deadline than the armed timer's gets a timer of its own (smoltcp's retransmits
        // and delayed ACKs are due in milliseconds).
        let delay = if pending { 1 } else { delay.unwrap_or(1000).min(1000) };
        let due = sys::uptime_ms() + delay;
        if armed.is_none_or(|at| due < at) {
            let _ = ipc::timer_set(ntf, delay, BIT_TIMER);
            armed = Some(due);
            ARMED_AT.store(due, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

fn kick() {
    let _ = ipc::signal(*POLL_NTF.lock(), BIT_KICK);
}

/// When the poll thread's timer fires (uptime ms; u64::MAX: none armed), for `poll_here`.
static ARMED_AT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);

/// Poll in the calling (serve) thread instead of waking the poll thread for it: what a
/// program just queued goes out, and what that delivers to this node's other interfaces
/// arrives, before its call returns. A kick cost a signal, a wake-up of the poll thread on
/// another CPU and its wait for the lock, per send (redis-benchmark between two workloads:
/// 6.5 signals a request). The poll thread is woken only when this poll wants a timer
/// sooner than the one it has armed.
fn poll_here() {
    POLLS_HERE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let (delay, pending) = poll_once(&mut STACK.lock());
    let due = sys::uptime_ms() + if pending { 1 } else { delay.unwrap_or(1000).min(1000) };
    if due < ARMED_AT.load(core::sync::atomic::Ordering::Relaxed) {
        kick();
    }
}

// --- server ------------------------------------------------------------------------------------

fn main(_arg: u64) {
    // Its threads each serve a role (requests, the poll loop): one gone left the node
    // without networking and init none the wiser. A fault or a panic in any of them ends
    // netd, and init restarts it (and gives it the cluster key again).
    prism_rt::thread::end_process_with_any_thread();
    // `generation=N` from init when it restarts netd (the first one has none): ids from
    // N << 24, below 2^32 with the badge's VIF offset (BADGE_VIF + id is the badge's low half).
    let generation = prism_abi::ProgramInfo::current().args().split_whitespace().find_map(|a| a.strip_prefix("generation=")?.parse::<u64>().ok()).unwrap_or(1);
    if prism_abi::ProgramInfo::current().args().split_whitespace().filter_map(|a| a.strip_prefix("strict=")).any(|v| v.split(',').any(|w| w.trim() == "sockets")) {
        STRICT_SOCKETS.store(true, core::sync::atomic::Ordering::Relaxed);
        dprintln!("netd: strict = sockets: a workload network holds at most {NET_SOCKETS} sockets and {} KiB of buffers", NET_BUFFER_BYTES >> 10);
    }
    if generation > 1 {
        let base = (generation & 0xff).max(1) << 24;
        let mut st = STACK.lock();
        st.vif_base = base;
        st.next_vif = base;
        drop(st);
        dprintln!("netd: generation {generation}: interface ids from {base:#x}");
    }
    let poll_ntf = ipc::notification_create().expect("poll notification");
    *POLL_NTF.lock() = poll_ntf;

    let Some(nic) = card::Nic::init(poll_ntf, BIT_IRQ) else {
        dprintln!("netd: no network card a driver here takes; serving without a link");
        serve(slots::ARG0);
    };
    let mac = nic.mac();
    dprintln!(
        "netd: mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} status {:#x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], nic.status()
    );

    {
        let mut st = STACK.lock();
        let mut nic = nic;
        let mut node = Net::new(&mut nic, mac, true);
        let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0u8; 32 * 1536]);
        let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0u8; 32 * 1536]);
        let mut sock = udp::Socket::new(rx, tx);
        sock.bind(FABRIC_PORT).expect("bind fabric port");
        st.udp = Some(node.sockets.add(sock));
        // The internal network's tunnel (G2).
        let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; 64 * 1536]);
        let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; 64 * 1536]);
        let mut sock = udp::Socket::new(rx, tx);
        sock.bind(net::INTERNAL_PORT).expect("bind internal port");
        st.tunnel = Some(node.sockets.add(sock));
        st.nic = Some(nic);
        st.node = Some(node);
    }

    thread::spawn(poll_thread, 0).expect("poll thread");
    kick();
    serve(slots::ARG0);
}

/// Run `f` on connection `h` of network `net` (None: no such connection).
fn with_conn<R>(net: u64, h: usize, f: impl FnOnce(&mut tcp::Socket<'static>) -> R) -> Option<R> {
    let mut st = STACK.lock();
    let Stack { node, vifs, .. } = &mut *st;
    let Net { tcp, sockets, .. } = net_of(node, vifs, net)?;
    let c = tcp.get(h)?.as_ref()?;
    Some(f(sockets.get_mut::<tcp::Socket>(c.handle)))
}

/// Like `with_conn`, for a receive or send: the connection's remembered readiness is
/// refreshed as the caller leaves it, so the next change is an edge its subscriber is
/// told about. (Before, `last` was refreshed only when netd polled: a reader that
/// drained the buffer and parked just before more data came saw no edge and slept until
/// its supervisor's safety pass, a second later, with the buffer full.)
fn with_conn_mut<R>(net: u64, h: usize, f: impl FnOnce(&mut tcp::Socket<'static>) -> R) -> Option<R> {
    let mut st = STACK.lock();
    let Stack { node, vifs, .. } = &mut *st;
    let Net { tcp, sockets, sets, .. } = net_of(node, vifs, net)?;
    let c = tcp.get_mut(h)?.as_mut()?;
    let s = sockets.get_mut::<tcp::Socket>(c.handle);
    let r = f(s);
    if c.listening_port.is_none() {
        let now = (s.can_recv() || peer_finished(s), s.can_send(), s.is_open());
        if now != c.last {
            c.last = now;
            // Its own doing: its watch set learns it with the next take, nobody is woken.
            mark(c, h, sets, false);
        }
    }
    Some(r)
}

/// `with_conn_mut` for a receive: `f` also returns the bytes taken (an RTSP stream's watch).
fn with_conn_recv<R>(net: u64, h: usize, f: impl FnOnce(&mut tcp::Socket<'static>) -> (R, usize)) -> Option<R> {
    let mut st = STACK.lock();
    let Stack { node, vifs, .. } = &mut *st;
    let Net { tcp, sockets, sets, .. } = net_of(node, vifs, net)?;
    let c = tcp.get_mut(h)?.as_mut()?;
    let s = sockets.get_mut::<tcp::Socket>(c.handle);
    let (r, n) = f(s);
    if c.listening_port.is_none() {
        let now = (s.can_recv() || peer_finished(s), s.can_send(), s.is_open());
        if now != c.last {
            c.last = now;
            mark(c, h, sets, false);
        }
    }
    if n > 0 {
        watch_read(c, n);
    }
    Some(r)
}

/// Like `with_udp`, for a receive: the remembered readiness is refreshed (see `with_conn_mut`).
fn with_udp_mut<R>(net: u64, h: usize, f: impl FnOnce(&mut udp::Socket<'static>) -> R) -> Option<R> {
    let mut st = STACK.lock();
    let Stack { node, vifs, .. } = &mut *st;
    let Net { udp, sockets, .. } = net_of(node, vifs, net)?;
    let c = udp.get_mut(h)?.as_mut()?;
    let s = sockets.get_mut::<udp::Socket>(c.handle);
    let r = f(s);
    c.last = s.can_recv();
    Some(r)
}

/// Run `f` on UDP socket `h` of network `net` (None: no such socket).
fn with_udp<R>(net: u64, h: usize, f: impl FnOnce(&mut udp::Socket<'static>) -> R) -> Option<R> {
    let mut st = STACK.lock();
    let Stack { node, vifs, .. } = &mut *st;
    let Net { udp, sockets, .. } = net_of(node, vifs, net)?;
    let c = udp.get(h)?.as_ref()?;
    Some(f(sockets.get_mut::<udp::Socket>(c.handle)))
}

/// A caller's transfer frame, mapped here. A client sends the same frame with every bulk
/// TCP call, and mapping and unmapping it each time was a fifth of this service's CPU time
/// under Frigate (the unmap waits for every CPU to drop the pages): a frame of up to
/// `KEPT_PAGES` stays mapped, with its capability, until `KEPT_IDLE_MS` pass without a
/// call that uses it.
struct KeptFrame {
    /// What the kernel says the frame is; the capability held here keeps that memory from
    /// becoming another frame meanwhile.
    phys: u64,
    pages: u64,
    write: bool,
    va: u64,
    cap: CapSlot,
    /// Calls copying through the mapping now.
    busy: u32,
    /// false: unmapped when its one call ends (a large frame, or the table is full).
    keep: bool,
    used: u64,
}

static KEPT: Mutex<Vec<KeptFrame>> = Mutex::new(Vec::new());
const KEPT_MAX: usize = 32;
const KEPT_PAGES: u64 = 256;
const KEPT_IDLE_MS: u64 = 5000;
/// (calls served by a kept mapping, calls that mapped), for the 30 s summary.
static KEPT_HITS: [core::sync::atomic::AtomicU64; 2] = [const { core::sync::atomic::AtomicU64::new(0) }; 2];

/// The caller's frame mapped for a bulk TCP transfer: (va, pages), given back with
/// `frame_out`. The capability is taken either way. A kept mapping is used only when the
/// capability sent with this call carries the rights the mapping has: another holder of
/// the same memory with fewer rights gets no more through here than the kernel would map
/// for it.
fn frame_in(frame: CapSlot, write: bool) -> Option<(u64, u64)> {
    use core::sync::atomic::Ordering::Relaxed;
    let need = if write { Rights::RW } else { Rights::READ };
    // Before the table and before mapping: the kernel maps with the rights the capability
    // has, silently fewer than asked, so a read-only frame sent for a receive would be
    // mapped read-only and this service would fault writing into it (and the mapping would
    // be kept as a writable one). MAP too: the kernel maps nothing without it, and a kept
    // mapping must not serve a capability that could not have made it.
    let Ok((phys, pages)) = mem::frame_info(frame).and_then(|fp| cap_allows(frame, need).then_some(fp).ok_or(prism_abi::Error::NoRights)) else {
        let _ = cap::delete(frame);
        return None;
    };
    let now = sys::uptime_ms();
    {
        let mut kept = KEPT.lock();
        if let Some(k) = kept.iter_mut().find(|k| k.keep && k.phys == phys && k.pages == pages && k.write == write) {
            let _ = cap::delete(frame);
            k.busy += 1;
            k.used = now;
            KEPT_HITS[0].fetch_add(1, Relaxed);
            return Some((k.va, pages));
        }
    }
    let Ok(va) = mem::map_frame(frame, pages, need) else {
        let _ = cap::delete(frame);
        return None;
    };
    KEPT_HITS[1].fetch_add(1, Relaxed);
    let mut gone = Vec::new();
    {
        let mut kept = KEPT.lock();
        kept.retain(|k| {
            let idle = k.busy == 0 && now.saturating_sub(k.used) >= KEPT_IDLE_MS;
            if idle {
                gone.push((k.va, k.pages, k.cap));
            }
            !idle
        });
        let keep = pages <= KEPT_PAGES && kept.iter().filter(|k| k.keep).count() < KEPT_MAX;
        kept.push(KeptFrame { phys, pages, write, va, cap: frame, busy: 1, keep, used: now });
    }
    for (va, pages, cap) in gone {
        let _ = mem::unmap_from(0, va, pages);
        let _ = cap::delete(cap);
    }
    Some((va, pages))
}

/// The end of a call's use of a `frame_in` mapping.
fn frame_out(va: u64) {
    let mut kept = KEPT.lock();
    let Some(i) = kept.iter().position(|k| k.va == va) else { return };
    kept[i].busy -= 1;
    if !kept[i].keep && kept[i].busy == 0 {
        let k = kept.swap_remove(i);
        drop(kept);
        let _ = mem::unmap_from(0, k.va, k.pages);
        let _ = cap::delete(k.cap);
    }
}

/// Kept frames no call used for a while are let go (from the 30 s summary: a client that
/// ended would otherwise leave its frame here until the next mapping).
fn frames_sweep() {
    let now = sys::uptime_ms();
    let mut gone = Vec::new();
    KEPT.lock().retain(|k| {
        let idle = k.busy == 0 && now.saturating_sub(k.used) >= KEPT_IDLE_MS;
        if idle {
            gone.push((k.va, k.pages, k.cap));
        }
        !idle
    });
    for (va, pages, cap) in gone {
        let _ = mem::unmap_from(0, va, pages);
        let _ = cap::delete(cap);
    }
}

/// Map a caller's frame for a UDP transfer: (va, pages), unmapped by the caller.
fn map_caller_frame(frame: Option<CapSlot>, rights: Rights) -> Option<(u64, u64)> {
    frame.filter(|f| cap_allows(*f, rights)).and_then(|f| mem::frame_info(f).ok().and_then(|(_, pages)| mem::map_frame(f, pages, rights).ok().map(|va| (va, pages))))
}

/// Whether `frame` is a frame of memory (not a device's) whose capability carries `need`
/// and MAP: what the kernel would map for it, with no rights quietly dropped.
fn cap_allows(frame: CapSlot, need: Rights) -> bool {
    // A build for tools/test_vlan.py --netd-fault only (PRISM_NETD_FAULT_TEST=1 at build
    // time): the check is skipped, so the test's read-only frame faults netd as it once did,
    // and the test sees netd restarted and the workloads' networks back.
    // (Since the kernel refuses to map more than a capability carries, skipping the check
    // alone faults nothing: the test build writes where nothing is mapped instead.)
    let allowed = cap::identify(frame).is_ok_and(|(kind, rights)| kind == prism_abi::ObjectKind::Frame && rights.contains(need | Rights::MAP));
    if option_env!("PRISM_NETD_FAULT_TEST") == Some("1") && !allowed {
        // SAFETY: none; the fault is the point (test builds only).
        unsafe { core::ptr::write_volatile(8 as *mut u8, 0) };
    }
    allowed
}

const TCP_BLOB: u64 = 0x5443_5053_4e41_5032; // "TCPSNAP2": bound listener address

fn state_code(s: tcp::State) -> u64 {
    use tcp::State::*;
    match s {
        Closed => 0,
        Listen => 1,
        SynSent => 2,
        SynReceived => 3,
        Established => 4,
        FinWait1 => 5,
        FinWait2 => 6,
        CloseWait => 7,
        Closing => 8,
        LastAck => 9,
        TimeWait => 10,
    }
}

fn state_of(c: u64) -> tcp::State {
    use tcp::State::*;
    [Closed, Listen, SynSent, SynReceived, Established, FinWait1, FinWait2, CloseWait, Closing, LastAck, TimeWait].get(c as usize).copied().unwrap_or(Closed)
}

fn put(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_le_bytes());
}

fn put_ep(b: &mut Vec<u8>, e: Option<IpEndpoint>) {
    match e {
        Some(IpEndpoint { addr: IpAddress::Ipv4(a), port }) => {
            put(b, 1);
            put(b, u32::from_be_bytes(a.octets()) as u64);
            put(b, port as u64);
        }
        _ => put(b, 0),
    }
}

fn put_bytes(b: &mut Vec<u8>, d: &[u8]) {
    put(b, d.len() as u64);
    b.extend_from_slice(d);
}

/// A network's TCP table, to rebuild it on another node (`VIF_EXPORT`): every entry at its
/// handle, each connection with its smoltcp snapshot.
fn export_tcp(net: &Net) -> Vec<u8> {
    let mut b = Vec::new();
    put(&mut b, TCP_BLOB);
    put(&mut b, net.tcp.len() as u64);
    for c in &net.tcp {
        let Some(c) = c else {
            put(&mut b, 0);
            continue;
        };
        put(&mut b, 1);
        put(&mut b, c.listening_port.map(|p| p as u64 + 1).unwrap_or(0));
        put(&mut b, c.listening_ip as u64);
        put(&mut b, c.listener_of.map(|l| l as u64 + 1).unwrap_or(0));
        put(&mut b, c.closing as u64);
        if c.listening_port.is_some() {
            continue;
        }
        let s = net.sockets.get::<tcp::Socket>(c.handle);
        let snap = s.snapshot();
        put(&mut b, s.recv_capacity() as u64);
        put(&mut b, s.send_capacity() as u64);
        put(&mut b, state_code(snap.state));
        put(&mut b, snap.listen_port as u64);
        put_ep(&mut b, snap.local);
        put_ep(&mut b, snap.remote);
        put(&mut b, snap.local_seq_no as u32 as u64);
        put(&mut b, snap.remote_seq_no as u32 as u64);
        put(&mut b, snap.remote_last_ack.map(|a| a as u32 as u64 | 1 << 32).unwrap_or(0));
        put(&mut b, snap.remote_last_win as u64);
        put(&mut b, snap.remote_win_shift as u64);
        put(&mut b, snap.remote_win_len as u64);
        put(&mut b, snap.remote_win_scale.map(|s| s as u64 + 1).unwrap_or(0));
        put(&mut b, snap.remote_has_sack as u64);
        put(&mut b, snap.remote_mss as u64);
        put(&mut b, snap.rx_fin_received as u64);
        put(&mut b, snap.timeout.map(|d| d.total_millis() + 1).unwrap_or(0));
        put(&mut b, snap.keep_alive.map(|d| d.total_millis() + 1).unwrap_or(0));
        put(&mut b, snap.nagle as u64);
        put_bytes(&mut b, &snap.rx);
        put_bytes(&mut b, &snap.tx);
    }
    b
}

struct Rd<'a>(&'a [u8], usize);

impl Rd<'_> {
    fn u(&mut self) -> Result<u64, &'static str> {
        let v = self.0.get(self.1..self.1 + 8).ok_or("short TCP blob")?;
        self.1 += 8;
        Ok(u64::from_le_bytes(v.try_into().unwrap()))
    }
    fn ep(&mut self) -> Result<Option<IpEndpoint>, &'static str> {
        if self.u()? == 0 {
            return Ok(None);
        }
        let ip = Ipv4Address::from_bits(self.u()? as u32);
        Ok(Some(IpEndpoint::new(IpAddress::Ipv4(ip), self.u()? as u16)))
    }
    fn bytes(&mut self) -> Result<Vec<u8>, &'static str> {
        let n = self.u()? as usize;
        let v = self.0.get(self.1..self.1 + n).ok_or("short TCP blob")?.to_vec();
        self.1 += n;
        Ok(v)
    }
}

/// Rebuild a network's TCP table from `export_tcp` (the interface arrived with its
/// workload): the same handles, the connections where they were. Subscriptions are not
/// carried (the program subscribes again). Returns the connections restored.
fn import_tcp(net: &mut Net, blob: &[u8]) -> Result<usize, &'static str> {
    let mut r = Rd(blob, 0);
    if r.u()? != TCP_BLOB {
        return Err("not a TCP blob");
    }
    let n = r.u()? as usize;
    if n > 4096 {
        return Err("TCP blob too large");
    }
    let mut table: Vec<Option<TcpConn>> = Vec::with_capacity(n);
    let mut restored = 0;
    for _ in 0..n {
        if r.u()? == 0 {
            table.push(None);
            continue;
        }
        let listening = r.u()?;
        let listening_ip = r.u()? as u32;
        let listener_of = r.u()?;
        let closing = r.u()? != 0;
        if listening != 0 {
            let handle = net.sockets.add(new_tcp_socket(1, 1));
            let mut c = TcpConn::new(handle);
            c.listening_port = Some((listening - 1) as u16);
            c.listening_ip = listening_ip;
            table.push(Some(c));
            continue;
        }
        let (rx_cap, tx_cap) = (r.u()? as usize, r.u()? as usize);
        let state = state_of(r.u()?);
        let snap = tcp::Snapshot {
            state,
            listen_port: r.u()? as u16,
            local: r.ep()?,
            remote: r.ep()?,
            local_seq_no: r.u()? as u32 as i32,
            remote_seq_no: r.u()? as u32 as i32,
            remote_last_ack: {
                let v = r.u()?;
                (v >> 32 != 0).then_some(v as u32 as i32)
            },
            remote_last_win: r.u()? as u16,
            remote_win_shift: r.u()? as u8,
            remote_win_len: r.u()? as usize,
            remote_win_scale: {
                let v = r.u()?;
                (v != 0).then(|| (v - 1) as u8)
            },
            remote_has_sack: r.u()? != 0,
            remote_mss: r.u()? as usize,
            rx_fin_received: r.u()? != 0,
            timeout: {
                let v = r.u()?;
                (v != 0).then(|| smoltcp::time::Duration::from_millis(v - 1))
            },
            keep_alive: {
                let v = r.u()?;
                (v != 0).then(|| smoltcp::time::Duration::from_millis(v - 1))
            },
            nagle: r.u()? != 0,
            rx: r.bytes()?,
            tx: r.bytes()?,
        };
        let mut sock = tcp::Socket::new(tcp::SocketBuffer::new(vec![0u8; rx_cap.clamp(1024, 1 << 20)]), tcp::SocketBuffer::new(vec![0u8; tx_cap.clamp(1024, 1 << 20)]));
        match state {
            // A backlog socket still waiting for a connection listens again.
            tcp::State::Listen | tcp::State::Closed => {
                if snap.listen_port != 0 {
                    let _ = sock.listen(snap.listen_port);
                }
            }
            _ => {
                if !sock.restore(&snap) {
                    return Err("a connection's bytes do not fit its buffers");
                }
                restored += 1;
            }
        }
        let handle = net.sockets.add(sock);
        let mut c = TcpConn::new(handle);
        c.listener_of = (listener_of != 0).then(|| (listener_of - 1) as usize);
        c.closing = closing;
        table.push(Some(c));
    }
    for c in net.tcp.drain(..).flatten() {
        net.sockets.remove(c.handle);
        if let Some((ntf, _)) = c.subscriber {
            let _ = cap::delete(ntf);
        }
    }
    net.tcp = table;
    for (i, c) in net.tcp.iter().enumerate() {
        if let Some(c) = c {
            net.sockets.set_tag(c.handle, i as u32);
        }
    }
    // Every entry is looked at by the next poll.
    net.walked_ms = 0;
    Ok(restored)
}

/// `VIF_UP`: bring up (or share) the interface with this MAC. Returns its id.
///
/// `restore`: the id it had in a netd that ended (VIF_RESTORE): only an id below this
/// netd's base, not in use; a shared MAC only when it is up under that id.
fn vif_up(st: &mut Stack, mac: [u8; 6], mode: u64, ip: u32, prefix: u8, gw: u32, name: &str, restore: Option<u64>) -> Result<u64, &'static str> {
    if let Some(id) = restore
        && (id == 0 || id >= st.vif_base)
    {
        return Err("not an id of a netd that ended");
    }
    let (mode, vid) = vlan::split_mode(mode)?;
    let paused = mode & net::VIF_PAUSED != 0;
    let mode = mode & !net::VIF_PAUSED;
    // An internal interface: its MAC and address follow from its principal (`ip` here).
    let (name, accept) = name.split_once('\0').unwrap_or((name, ""));
    let internal = (mode == net::VIF_INTERNAL).then(|| {
        if ip < prism_abi::auth::P_FIRST {
            return Err("an internal interface belongs to a service principal");
        }
        let accept = accept.split(',').filter_map(|a| a.trim().parse::<u32>().ok()).collect();
        Ok(internal::Internal::new(ip, accept))
    });
    let internal = match internal {
        Some(r) => Some(r?),
        None => None,
    };
    let mac = match &internal {
        Some(i) => internal::mac(i.principal),
        None => mac,
    };
    if mac[0] & 1 != 0 || mac == [0; 6] {
        return Err("not a unicast MAC");
    }
    if st.node.as_ref().is_some_and(|n| n.mac == mac) {
        return Err("the node's own MAC");
    }
    if let Some(v) = st.vifs.iter_mut().find(|v| v.net.mac == mac) {
        if v.paused {
            return Err("the interface is moving away from this node");
        }
        if v.vlan != vid {
            return Err("the MAC is up on another VLAN");
        }
        if restore.is_some_and(|id| id != v.id) {
            return Err("the MAC is up under another id");
        }
        v.users += 1;
        return Ok(v.id);
    }
    let nic = st.nic.as_mut().ok_or("no link")?;
    let mut net = Net::new(nic, mac, mode == net::VIF_DHCP);
    if let Some(i) = &internal {
        net.set_address(Ipv4Cidr::new(internal::address(i.principal), 16), None);
        if let Some(f) = st.int.as_mut() {
            f.forget_mac(mac);
        }
    }
    if mode == net::VIF_DHCP && ip != 0 && (1..=32).contains(&prefix) {
        // The address it had on its previous node: answer at once, DHCP confirms it.
        let gateway = (gw != 0).then(|| Ipv4Address::from_bits(gw));
        net.set_address(Ipv4Cidr::new(Ipv4Address::from_bits(ip), prefix), gateway);
    }
    if mode == net::VIF_STATIC {
        if ip == 0 || prefix == 0 || prefix > 32 {
            return Err("bad static address");
        }
        let gateway = (gw != 0).then(|| Ipv4Address::from_bits(gw));
        net.set_address(Ipv4Cidr::new(Ipv4Address::from_bits(ip), prefix), gateway);
    }
    let id = match restore {
        Some(id) if st.vifs.iter().any(|v| v.id == id) => return Err("the id is in use"),
        Some(id) => id,
        None => {
            st.next_vif += 1;
            st.next_vif - 1
        }
    };
    let kind = if internal.is_some() { String::from(" (internal)") } else if vid != 0 { alloc::format!(" (vlan {vid})") } else { String::new() };
    st.vifs.push(Vif { id, name: String::from(name), users: 1, paused, net, rx: VecDeque::new(), rx_scanned: 0, internal, vlan: vid });
    dprintln!("netd: {name}: interface {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} up{kind}", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    Ok(id)
}

/// `VIF_DOWN`: one user less; the last one takes the interface and its sockets away.
fn vif_down(st: &mut Stack, id: u64) {
    let Some(i) = st.vifs.iter().position(|v| v.id == id) else { return };
    st.vifs[i].users -= 1;
    if st.vifs[i].users > 0 {
        return;
    }
    let v = st.vifs.remove(i);
    for s in v.net.sets.iter().flatten() {
        let _ = cap::delete(s.ntf);
    }
    for c in v.net.tcp.iter().flatten() {
        if let Some((ntf, _)) = c.subscriber {
            let _ = cap::delete(ntf);
        }
    }
    for c in v.net.udp.iter().flatten() {
        for ntf in c.subscriber.iter().map(|(n, _)| *n).chain(c.also.iter().map(|(_, n, _)| *n)) {
            let _ = cap::delete(ntf);
        }
    }
    dprintln!("netd: {}: interface down", v.name);
}

/// Whether a request from `badge`, a caller on the node's address that is not a machine
/// service, names a socket or a watch set another caller made.
///
/// A handle is an index in the node's table, and every program without a network of its
/// own shares that table with the machine's services: without this, a program that could
/// only connect out read, wrote and closed any connection of the node's (the web
/// interface's, a share's, another person's) by counting handles up from 0. A workload
/// with a network of its own has a table of its own and is not asked.
///
/// A handle nothing is at is not foreign: its request gets the answer it always got.
fn foreign(msg: &ipc::Reply, badge: u64) -> bool {
    let st = STACK.lock();
    let Some(n) = st.node.as_ref() else { return false };
    let tcp = |h: u64| usize::try_from(h).ok().and_then(|h| n.tcp.get(h)).and_then(|c| c.as_ref()).is_some_and(|c| c.key != badge);
    let udp = |h: u64| usize::try_from(h).ok().and_then(|h| n.udp.get(h)).and_then(|c| c.as_ref()).is_some_and(|c| c.key != badge);
    let set = |id: u64| usize::try_from(id).ok().and_then(|id| n.sets.get(id)).and_then(|s| s.as_ref()).is_some_and(|s| s.key != badge);
    match msg.label() {
        net::TCP_SEND
        | net::TCP_RECV
        | net::TCP_RECV_FRAME
        | net::TCP_SEND_FRAME
        | net::TCP_CLOSE
        | net::TCP_SHUTDOWN
        | net::TCP_ACCEPT
        | net::TCP_PEER
        | net::TCP_INFO
        | net::TCP_NODELAY
        | net::TCP_KEEPALIVE
        | net::TCP_SUBSCRIBE => tcp(msg.word(0)),
        net::TCP_READY => (0..msg.len().min(prism_abi::IPC_DATA_WORDS)).any(|i| tcp(msg.word(i))),
        net::TCP_WATCH_ADD | net::TCP_WATCH_REMOVE => set(msg.word(0)) || tcp(msg.word(1)),
        net::TCP_WATCH_TAKE | net::TCP_WATCH_CLOSE => set(msg.word(0)),
        net::UDP_SENDTO | net::UDP_RECVFROM | net::UDP_INFO | net::UDP_CLOSE | net::UDP_SUBSCRIBE => udp(msg.word(0)),
        _ => false,
    }
}

fn serve(ep: CapSlot) -> ! {
    let mut scratch = [0u8; net::MAX_BYTES];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        // A capability we minted for the reply: ours goes once the reply carried a copy.
        let mut minted: Option<CapSlot> = None;
        let (my_net, may_listen) = caller_net(msg.badge());
        let substrate = msg.badge() == 0;
        // The person behind the endpoint (0 for the machine and workloads).
        let person = (msg.badge() >> 32) as u32;
        let reply = match msg.label() {
            // Another caller's socket on the node's address: as if nothing were there.
            _ if my_net == NODE && !substrate && foreign(&msg, msg.badge()) => ipc::Message::new(1),
            net::INFO => {
                let mut st = STACK.lock();
                let Stack { node, vifs, .. } = &mut *st;
                match net_of(node, vifs, my_net) {
                    Some(n) => n.info(),
                    None => ipc::Message::new(0).word(0).word(0).word(0).word(0).word(0),
                }
            }
            net::UDP_SEND if substrate => {
                let dst_ip = msg.word(0) as u32;
                let dst_port = msg.word(1) as u16;
                let n = msg.bytes_at(2, &mut scratch);
                let status = {
                    let mut st = STACK.lock();
                    let Stack { udp, node, .. } = &mut *st;
                    match (*udp, node.as_mut()) {
                        (Some(h), Some(node)) if node.ip.is_some() => {
                            let ep = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from_bits(dst_ip)), dst_port);
                            match node.sockets.get_mut::<udp::Socket>(h).send_slice(&scratch[..n], ep) {
                                Ok(()) => 0,
                                Err(_) => 1,
                            }
                        }
                        _ => 2,
                    }
                };
                kick();
                ipc::Message::new(status)
            }
            net::UDP_RECV if substrate => {
                let d = STACK.lock().inbound.pop_front();
                match d {
                    Some(d) => ipc::Message::new(0).word(d.src_ip as u64).word(d.src_port as u64).bytes(&d.data),
                    None => ipc::Message::new(0).word(0).word(0).bytes(&[]),
                }
            }
            net::DNS_QUERY => {
                let n = msg.bytes_at(0, &mut scratch);
                let name = String::from(core::str::from_utf8(&scratch[..n]).unwrap_or("").trim());
                let r = {
                    let mut st = STACK.lock();
                    let Stack { node, vifs, .. } = &mut *st;
                    match net_of(node, vifs, my_net) {
                        Some(net) if !name.is_empty() => net.dns_query(&name),
                        _ => Err(2),
                    }
                };
                kick();
                match r {
                    Ok(id) => ipc::Message::new(0).word(id),
                    Err(e) => ipc::Message::new(e),
                }
            }
            net::DNS_RESULT => {
                let id = msg.word(0);
                let r = {
                    let mut st = STACK.lock();
                    let Stack { node, vifs, .. } = &mut *st;
                    net_of(node, vifs, my_net).map_or(Err(1), |net| net.dns_result(id))
                };
                match r {
                    Ok(addrs) => {
                        let mut m = ipc::Message::new(0).word(addrs.len() as u64);
                        for a in addrs.iter().take(8) {
                            m = m.word(*a as u64);
                        }
                        m
                    }
                    Err(e) => ipc::Message::new(e),
                }
            }
            net::UDP_OPEN => {
                let (port, bind_ip) = (msg.word(0) as u16, msg.word(1) as u32);
                let mut st = STACK.lock();
                let used = if person >= 16 { sockets_of(&st, person) } else { 0 };
                let result = (|| {
                    if used >= net::SOCKETS_PER_PERSON {
                        return Err(net::E_LIMIT);
                    }
                    // A chosen port is a place to be reached at: not on an outbound-only network.
                    if port != 0 && !may_listen {
                        return Err(3u64);
                    }
                    let Stack { node, vifs, next_port, .. } = &mut *st;
                    let net = net_of(node, vifs, my_net).ok_or(2u64)?;
                    if my_net != NODE && !net_room(net, my_net) {
                        return Err(net::E_LIMIT);
                    }
                    let port = if port != 0 {
                        port
                    } else {
                        let mut p = *next_port;
                        for _ in 0..2000 {
                            *next_port = if *next_port >= 65000 { 49152 } else { *next_port + 1 };
                            if !net.udp.iter().flatten().any(|c| c.port == p) {
                                break;
                            }
                            p = *next_port;
                        }
                        p
                    };
                    if net.udp.iter().flatten().any(|c| c.port == port) {
                        return Err(1);
                    }
                    let mut sock = new_udp_socket();
                    let addr = (bind_ip != 0).then(|| IpAddress::Ipv4(Ipv4Address::from_bits(bind_ip)));
                    sock.bind(IpListenEndpoint { addr, port }).map_err(|_| 1u64)?;
                    let handle = net.sockets.add(sock);
                    let conn = UdpConn { handle, key: msg.badge(), subscriber: None, last: false, port, owner: person, maker: maker(&msg, 2), first_closed: false, holders: Vec::new(), also: Vec::new() };
                    let h = match net.udp.iter().position(|c| c.is_none()) {
                        Some(i) => {
                            net.udp[i] = Some(conn);
                            i
                        }
                        None => {
                            net.udp.push(Some(conn));
                            net.udp.len() - 1
                        }
                    };
                    Ok((h as u64, port))
                })();
                drop(st);
                kick();
                match result {
                    Ok((h, p)) => ipc::Message::new(0).word(h).word(p as u64),
                    Err(e) => ipc::Message::new(e),
                }
            }
            net::UDP_SENDTO => {
                let (h, ip, port) = (msg.word(0) as usize, msg.word(1) as u32, msg.word(2) as u16);
                let (len, off) = (msg.word(3) as usize, msg.word(4) as usize);
                let frame = msg.caps().first().copied();
                let reply = match map_caller_frame(frame, Rights::READ) {
                    Some((va, pages)) if len <= net::UDP_MAX_BYTES && off.checked_add(len).is_some_and(|end| end <= (pages * 4096) as usize) => {
                        // SAFETY: pages read-only pages mapped at va until unmapped below.
                        let data = unsafe { core::slice::from_raw_parts((va as usize + off) as *const u8, len) };
                        let to = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from_bits(ip)), port);
                        let r = with_udp(my_net, h, |s| s.send_slice(data, to));
                        let _ = mem::unmap_from(0, va, pages);
                        kick();
                        match r {
                            Some(Ok(())) => ipc::Message::new(0).word(len as u64),
                            Some(Err(_)) => ipc::Message::new(2),
                            None => ipc::Message::new(1),
                        }
                    }
                    Some((va, pages)) => {
                        let _ = mem::unmap_from(0, va, pages);
                        ipc::Message::new(1)
                    }
                    None => ipc::Message::new(1),
                };
                if let Some(f) = frame {
                    let _ = cap::delete(f);
                }
                reply
            }
            net::UDP_RECVFROM => {
                let (h, max, off) = (msg.word(0) as usize, msg.word(1) as usize, msg.word(2) as usize);
                let frame = msg.caps().first().copied();
                let reply = match map_caller_frame(frame, Rights::RW) {
                    Some((va, pages)) if off < (pages * 4096) as usize => {
                        let room = ((pages * 4096) as usize - off).min(max);
                        // SAFETY: pages writable pages mapped at va until unmapped below.
                        let buf = unsafe { core::slice::from_raw_parts_mut((va as usize + off) as *mut u8, room) };
                        let r = with_udp_mut(my_net, h, |s| match s.recv() {
                            Ok((data, meta)) => {
                                let n = data.len().min(buf.len());
                                buf[..n].copy_from_slice(&data[..n]);
                                let IpAddress::Ipv4(a) = meta.endpoint.addr;
                                Some((u32::from_be_bytes(a.octets()), meta.endpoint.port, n))
                            }
                            Err(_) => None,
                        });
                        let _ = mem::unmap_from(0, va, pages);
                        kick();
                        match r {
                            Some(Some((ip, port, n))) => ipc::Message::new(0).word(ip as u64).word(port as u64).word(n as u64),
                            Some(None) => ipc::Message::new(2),
                            None => ipc::Message::new(1),
                        }
                    }
                    Some((va, pages)) => {
                        let _ = mem::unmap_from(0, va, pages);
                        ipc::Message::new(1)
                    }
                    None => ipc::Message::new(1),
                };
                if let Some(f) = frame {
                    let _ = cap::delete(f);
                }
                reply
            }
            net::UDP_INFO => {
                let h = msg.word(0) as usize;
                let mut st = STACK.lock();
                let Stack { node, vifs, .. } = &mut *st;
                match net_of(node, vifs, my_net) {
                    Some(Net { udp, sockets, ip, .. }) if udp.get(h).is_some_and(|c| c.is_some()) => {
                        let c = udp[h].as_ref().unwrap();
                        let s = sockets.get_mut::<udp::Socket>(c.handle);
                        let mut bits = net::READY_OPEN;
                        if s.can_recv() {
                            bits |= net::READY_RECV;
                        }
                        if s.can_send() {
                            bits |= net::READY_SEND;
                        }
                        let waiting = s.peek().map(|(d, _)| d.len()).unwrap_or(0);
                        let local_ip = ip.map(|c| u32::from_be_bytes(c.address().octets())).unwrap_or(0);
                        ipc::Message::new(0).word(bits).word(local_ip as u64).word(c.port as u64).word(waiting as u64)
                    }
                    _ => ipc::Message::new(1),
                }
            }
            net::UDP_CLOSE => {
                let h = msg.word(0) as usize;
                let mut st = STACK.lock();
                // What it sent and the stack has not put on the wire yet goes out first: a
                // send only queues the datagram, and a socket removed with it queued lost
                // it (a program that sent and closed, or sent and ended, at once).
                let queued = {
                    let Stack { node, vifs, .. } = &mut *st;
                    net_of(node, vifs, my_net).is_some_and(|n| n.udp.get(h).and_then(|c| c.as_ref()).is_some_and(|c| n.sockets.get::<udp::Socket>(c.handle).send_queue() > 0))
                };
                if queued {
                    let _ = poll_once(&mut st);
                }
                let Stack { node, vifs, .. } = &mut *st;
                // (data[1]: the closing process, for a socket several hold.)
                let pid = maker(&msg, 1);
                if let Some(Net { udp, sockets, .. }) = net_of(node, vifs, my_net)
                    && !udp.get_mut(h).and_then(|c| c.as_mut()).is_some_and(|c| c.release(pid))
                    && let Some(c) = udp.get_mut(h).and_then(|c| c.take())
                {
                    c.free(sockets);
                }
                drop(st);
                kick();
                ipc::Message::new(0)
            }
            net::UDP_SUBSCRIBE => {
                let h = msg.word(0) as usize;
                let bits = msg.word(1);
                match msg.caps().first() {
                    Some(&cap) => {
                        let mut st = STACK.lock();
                        let Stack { node, vifs, .. } = &mut *st;
                        match net_of(node, vifs, my_net).and_then(|n| n.udp.get_mut(h)).and_then(|c| c.as_mut()) {
                            Some(c) => {
                                // (data[2]: the process, for a socket several hold: each
                                // has its own place. The one that made it has the first.)
                                let pid = maker(&msg, 2);
                                if c.holders.contains(&pid) && pid != 0 {
                                    c.unsubscribe(pid);
                                    c.also.push((pid, cap, bits));
                                } else if let Some((old, _)) = c.subscriber.replace((cap, bits)) {
                                    let _ = cap::delete(old);
                                }
                                ipc::Message::new(0)
                            }
                            None => {
                                let _ = cap::delete(cap);
                                ipc::Message::new(1)
                            }
                        }
                    }
                    None => ipc::Message::new(1),
                }
            }
            net::TCP_CONNECT => {
                let ip = msg.word(0) as u32;
                let port = msg.word(1) as u16;
                let mut st = STACK.lock();
                let used = if person >= 16 { sockets_of(&st, person) } else { 0 };
                let result = (|| {
                    if used >= net::SOCKETS_PER_PERSON {
                        limit_hit(person, used);
                        return Err(net::E_LIMIT);
                    }
                    let Stack { node, vifs, next_port, .. } = &mut *st;
                    let net = net_of(node, vifs, my_net).ok_or(2u64)?;
                    if my_net != NODE && !net_room(net, my_net) {
                        return Err(net::E_LIMIT);
                    }
                    if net.ip.is_none() && ip != 0x7f00_0001 {
                        return Err(2);
                    }
                    if ip >> 24 == 127 && ip != 0x7f00_0001 { return Err(1); }
                    // Buffer sizes (KiB) the caller asks for: bulk clients (sharefsd's SMB
                    // reads and writes of a MiB) want a window that holds a whole request.
                    let kib = |i: usize, default: usize| if msg.len() > i && msg.word(i) != 0 { (msg.word(i) as usize).clamp(default, 1024) } else { default };
                    let mut sock = new_tcp_socket(kib(3, 128), kib(2, 8));
                    let local = *next_port;
                    *next_port = if *next_port >= 65000 { 49152 } else { *next_port + 1 };
                    let source = IpListenEndpoint { addr: (ip == 0x7f00_0001).then_some(IpAddress::Ipv4(Ipv4Address::LOCALHOST)), port: local };
                    sock.connect(net.iface.context(), (Ipv4Address::from_bits(ip), port), source).map_err(|_| 1u64)?;
                    // A peer that never answers the SYN (a camera on an unreachable VLAN)
                    // fails the connect after a while instead of leaving the caller in
                    // SYN-SENT for ever: Frigate's probe of such a camera hung its whole
                    // start-up. Cleared once established (`continue_tcp`).
                    sock.set_timeout(Some(smoltcp::time::Duration::from_secs(30)));
                    let handle = net.sockets.add(sock);
                    let mut conn = TcpConn::new(handle);
                    conn.owner = person;
                    conn.key = msg.badge();
                    conn.first_holder = maker(&msg, 4);
                    Ok(tcp_insert(&mut net.tcp, &mut net.sockets, conn) as u64)
                })();
                drop(st);
                kick();
                match result {
                    Ok(h) => ipc::Message::new(0).word(h),
                    Err(e) => ipc::Message::new(e),
                }
            }
            net::TCP_SEND => {
                let h = msg.word(0) as usize;
                trace_stage(my_net, h, 4, "first send");
                let n = msg.bytes_at(1, &mut scratch);
                let queued = with_conn_mut(my_net, h, |s| send_some(s, &scratch[..n])).flatten();
                poll_here();
                match queued {
                    Some(q) => ipc::Message::new(0).word(q as u64),
                    None => ipc::Message::new(1),
                }
            }
            net::TCP_RECV => {
                let h = msg.word(0) as usize;
                trace_stage(my_net, h, 3, "first recv");
                // Never take more than the caller keeps: what it drops would be lost.
                let want = if msg.len() >= 2 && msg.word(1) != 0 { (msg.word(1) as usize).min(net::MAX_BYTES) } else { net::MAX_BYTES };
                // As for a small TCP_RECV_FRAME: taking a little opens the window by nothing
                // worth an update, so the poll thread is woken only when the buffer was at
                // least half full (a wake-up per read cost the native libc's servers a
                // signal, a thread on another CPU and its turn at the stack's lock, which
                // the send that follows a request's read then waited for).
                // data[2] != 0: a look only (MSG_PEEK); the bytes stay for the next receive.
                let peek = msg.len() >= 3 && msg.word(2) != 0;
                let got = with_conn_recv(my_net, h, |s| {
                    if peek {
                        let n = if s.can_recv() { s.peek_slice(&mut scratch[..want]).unwrap_or(0) } else { 0 };
                        return ((n, n == 0 && peer_finished(s), false), 0);
                    }
                    let update = s.recv_queue() * 2 >= s.recv_capacity();
                    let n = if s.can_recv() { s.recv_slice(&mut scratch[..want]).unwrap_or(0) } else { 0 };
                    ((n, n == 0 && peer_finished(s), update), n)
                });
                if got.is_none_or(|g| g.2) {
                    kick();
                }
                match got {
                    Some((n, finished, _)) => ipc::Message::new(0).word(if finished { net::TCP_FINISHED } else { net::TCP_OPEN }).bytes(&scratch[..n]),
                    None => ipc::Message::new(1),
                }
            }
            net::TCP_RECV_FRAME => 'reply: {
                let (h, max, off) = (msg.word(0) as usize, msg.word(1) as usize, msg.word(2) as usize);
                let frame = msg.caps().first().copied();
                // data[3] != 0: the caller wants the readiness after the read as well.
                let with_bits = msg.len() >= 4 && msg.word(3) != 0;
                let ready_bits = |s: &tcp::Socket| {
                    (if s.can_recv() { net::READY_RECV } else { 0 })
                        | (if s.can_send() { net::READY_SEND } else { 0 })
                        | (if s.is_open() { net::READY_OPEN } else { 0 })
                        | (if peer_finished(s) { net::READY_FINISHED } else { 0 })
                        | (if matches!(s.state(), tcp::State::Closed) { net::READY_ERROR } else { 0 })
                };
                // Nothing to receive: answered from the socket, without mapping the caller's
                // frame (linuxd asks this way for every poll of a connection it holds no
                // bytes of; a map and an unmap each time cost more than the poll).
                let empty = with_conn_recv(my_net, h, |s| {
                    (if s.can_recv() { None } else { Some((peer_finished(s), if with_bits { ready_bits(s) } else { 0 })) }, 0)
                });
                if let Some(Some((finished, bits))) = empty {
                    if let Some(f) = frame {
                        let _ = cap::delete(f);
                    }
                    break 'reply ipc::Message::new(0).word(if finished { net::TCP_FINISHED } else { net::TCP_OPEN } | bits << 8).word(0);
                }
                // data[4] != 0: a small read may come back in the reply itself (bytes from
                // data[2]) instead of in the frame: mapping and unmapping the caller's frame
                // cost more than a request of a few hundred bytes. Taking so little opens
                // the window by nothing worth an update, so no poll follows unless the
                // buffer was at least half full.
                if msg.len() >= 5 && msg.word(4) != 0 {
                    let small = with_conn_recv(my_net, h, |s| {
                        let queued = s.recv_queue();
                        if queued > net::RECV_INLINE_BYTES.min(max) {
                            return (None, 0);
                        }
                        let update = queued * 2 >= s.recv_capacity();
                        let n = s.recv_slice(&mut scratch[..queued]).unwrap_or(0);
                        (Some((n == 0 && peer_finished(s), n, if with_bits { ready_bits(s) } else { 0 }, update)), n)
                    });
                    if let Some(Some((finished, n, bits, update))) = small {
                        if let Some(f) = frame {
                            let _ = cap::delete(f);
                        }
                        if update {
                            kick();
                        }
                        break 'reply ipc::Message::new(0).word(if finished { net::TCP_FINISHED } else { net::TCP_OPEN } | bits << 8).word(n as u64).bytes(&scratch[..n]);
                    }
                }
                // (`frame_in` takes the capability.)
                match frame.and_then(|f| frame_in(f, true)) {
                    Some((va, pages)) if off < (pages * 4096) as usize => {
                        let len = ((pages * 4096) as usize - off).min(max);
                        // SAFETY: pages writable pages mapped at va until `frame_out` below.
                        let buf = unsafe { core::slice::from_raw_parts_mut((va as usize + off) as *mut u8, len) };
                        let r = with_conn_recv(my_net, h, |s| {
                            let n = if s.can_recv() { s.recv_slice(buf).unwrap_or(0) } else { 0 };
                            let bits = if with_bits { ready_bits(s) } else { 0 };
                            ((n == 0 && peer_finished(s), n, bits), n)
                        });
                        frame_out(va);
                        kick();
                        match r {
                            Some((finished, n, bits)) => ipc::Message::new(0).word(if finished { net::TCP_FINISHED } else { net::TCP_OPEN } | bits << 8).word(n as u64),
                            None => ipc::Message::new(1),
                        }
                    }
                    Some((va, _)) => {
                        frame_out(va);
                        ipc::Message::new(1)
                    }
                    None => ipc::Message::new(1),
                }
            }
            net::TCP_SEND_FRAME => {
                let (h, len, off) = (msg.word(0) as usize, msg.word(1) as usize, msg.word(2) as usize);
                let frame = msg.caps().first().copied();
                // (`frame_in` takes the capability.)
                match frame.and_then(|f| frame_in(f, false)) {
                    Some((va, pages)) if off.checked_add(len).is_some_and(|end| end <= (pages * 4096) as usize) => {
                        // SAFETY: pages read-only pages mapped at va until `frame_out` below.
                        let data = unsafe { core::slice::from_raw_parts((va as usize + off) as *const u8, len) };
                        let queued = with_conn_mut(my_net, h, |s| send_some(s, data)).flatten();
                        frame_out(va);
                        poll_here();
                        match queued {
                            Some(n) => ipc::Message::new(0).word(n as u64),
                            None => ipc::Message::new(1),
                        }
                    }
                    Some((va, _)) => {
                        frame_out(va);
                        ipc::Message::new(1)
                    }
                    None => ipc::Message::new(1),
                }
            }
            net::TCP_CLOSE => {
                let h = msg.word(0) as usize;
                // data[1] != 0: the caller holds bytes of this connection its program never read.
                let unread = msg.len() >= 2 && msg.word(1) != 0;
                let mut st = STACK.lock();
                let Stack { node, vifs, .. } = &mut *st;
                // (data[2]: the closing process, for a connection several hold.)
                let pid = if msg.len() >= 3 { msg.word(2) } else { 0 };
                if let Some(net) = net_of(node, vifs, my_net)
                    && !net.tcp.get_mut(h).and_then(|c| c.as_mut()).is_some_and(|c| {
                        let stays = c.release(pid);
                        hold_trace!("netd: hold: tcp {h} closed by {pid}: holders {:?}, first {} (closed {}), stays {stays}", c.holders, c.first_holder, c.first_closed);
                        stays
                    })
                {
                    close_tcp(net, h, unread);
                }
                drop(st);
                kick();
                ipc::Message::new(0)
            }
            net::TCP_HOLD if substrate => {
                let (id, h, holder, first) = (msg.word(0), msg.word(1) as usize, msg.word(2), msg.word(3));
                let mut st = STACK.lock();
                let Stack { node, vifs, .. } = &mut *st;
                if msg.word(1) & net::HOLD_UDP != 0 {
                    let h = (msg.word(1) & !net::HOLD_UDP) as usize;
                    // (The maker is who made the socket said it was, then: never taken from
                    // this request, which a program's EXEC reaches for any handle it names;
                    // review 4, M2. A holder is listed once, and the list has an end: M1.)
                    let _ = first;
                    let held = net_of(node, vifs, id).and_then(|n| n.udp.get_mut(h)).and_then(|c| c.as_mut()).filter(|c| c.holders.contains(&holder) || c.holders.len() < HOLDERS_MAX).map(|c| {
                        if !c.holders.contains(&holder) {
                            c.holders.push(holder);
                        }
                    });
                    ipc::Message::new(if held.is_some() { 0 } else { 1 })
                } else {
                    match net_of(node, vifs, id).and_then(|n| n.tcp.get_mut(h)).and_then(|c| c.as_mut()).filter(|c| !c.closing && (c.holders.contains(&holder) || c.holders.len() < HOLDERS_MAX)) {
                        Some(c) => {
                            if !c.holders.contains(&holder) {
                                c.holders.push(holder);
                            }
                            hold_trace!("netd: hold: tcp {h} held by {holder} too (said first: {first}): holders {:?}, first {} (closed {})", c.holders, c.first_holder, c.first_closed);
                            ipc::Message::new(0)
                        }
                        None => {
                            hold_trace!("netd: hold: tcp {h} could not be held by {holder} (said first: {first}): not there, or closing");
                            ipc::Message::new(1)
                        }
                    }
                }
            }
            net::HOLDER_GONE if substrate => {
                let pid = msg.word(0);
                hold_trace!("netd: hold: process {pid} is gone");
                let mut st = STACK.lock();
                // (As at a close: the datagrams it queued go out before its sockets do.)
                let queued = {
                    let Stack { node, vifs, .. } = &mut *st;
                    node.iter().chain(vifs.iter().map(|v| &v.net)).any(|n| {
                        n.udp.iter().flatten().any(|c| (c.holders.contains(&pid) || c.maker == pid) && n.sockets.get::<udp::Socket>(c.handle).send_queue() > 0)
                    })
                };
                if queued && pid != 0 {
                    let _ = poll_once(&mut st);
                }
                let Stack { node, vifs, .. } = &mut *st;
                // (No process is 0: that is "not said".)
                for net in node.iter_mut().chain(vifs.iter_mut().map(|v| &mut v.net)).filter(|_| pid != 0) {
                    for h in 0..net.tcp.len() {
                        let Some(c) = net.tcp[h].as_mut().filter(|c| !c.closing) else { continue };
                        // (What it had not read is lost with it: a reset, as for a process
                        // that dies on Linux with unread data.)
                        let left = c.gone(pid);
                        if left.is_some() {
                            hold_trace!("netd: hold: tcp {h} was held by the gone {pid}: holders {:?}, first {} (closed {}), stays {left:?}", c.holders, c.first_holder, c.first_closed);
                        }
                        if left == Some(false) {
                            close_tcp(net, h, true);
                        }
                    }
                    for h in 0..net.udp.len() {
                        let Some(c) = net.udp[h].as_mut() else { continue };
                        let held = c.holders.contains(&pid);
                        if (held || (c.maker == pid && !c.first_closed))
                            && !c.release(if held { pid } else { 0 })
                            && let Some(c) = net.udp[h].take()
                        {
                            c.free(&mut net.sockets);
                        }
                    }
                }
                drop(st);
                kick();
                ipc::Message::new(0)
            }
            net::TCP_SHUTDOWN => {
                let h = msg.word(0) as usize;
                let _ = with_conn(my_net, h, |s| s.close());
                kick();
                ipc::Message::new(0)
            }
            net::TCP_LISTEN if !may_listen => ipc::Message::new(3),
            net::TCP_LISTEN => {
                let port = msg.word(0) as u16;
                let bind_ip = if msg.len() >= 3 { msg.word(2) as u32 } else { 0 };
                let backlog = (msg.word(1) as usize).clamp(1, 16);
                // data[3]: the most connections that may wait for accept (Linux's listen
                // backlog); sockets beyond `backlog` are made as requests arrive.
                let limit = if msg.len() >= 4 { (msg.word(3) as usize).clamp(backlog, BACKLOG_LIMIT as usize) } else { backlog };
                let mut st = STACK.lock();
                let result = (|| {
                    let Stack { node, vifs, next_port, .. } = &mut *st;
                    if my_net != NODE && !net_of(node, vifs, my_net).is_some_and(|n| net_room(n, my_net)) {
                        return Err(net::E_LIMIT);
                    }
                    let Net { tcp, sockets, iface, .. } = net_of(node, vifs, my_net).ok_or(1u64)?;
                    if bind_ip != 0 && !iface.has_ip_addr(Ipv4Address::from_bits(bind_ip)) { return Err(1); }
                    // No address yet is fine (a workload's DHCP lease follows its start).
                    if my_net == NODE && port == FABRIC_PORT {
                        return Err(1);
                    }
                    // A bound socket several processes were passed, listening already for
                    // one of them: the caller holds that listener too (data[5]: the
                    // token; the caller says who it is in data[4]).
                    let (me, share) = (maker(&msg, 4), maker(&msg, 5));
                    if share != 0
                        && me != 0
                        && let Some(at) = tcp.iter().position(|c| c.as_ref().is_some_and(|c| c.share == share && c.listening_port.is_some() && !c.closing))
                    {
                        let l = tcp[at].as_mut().unwrap();
                        if l.first_holder != me && !l.holders.contains(&me) {
                            l.holders.push(me);
                        }
                        return Ok(at as u64 | 1 << 32);
                    }
                    let taken = |tcp: &Vec<Option<TcpConn>>, p: u16| tcp.iter().flatten().any(|c| c.listening_port == Some(p) && (c.listening_ip == 0 || bind_ip == 0 || c.listening_ip == bind_ip));
                    // Port 0: an ephemeral port of the listener's own (paho-mqtt's socketpair
                    // emulation listens on 127.0.0.1:0 and asks getsockname for the port).
                    let port = if port != 0 {
                        port
                    } else {
                        let mut p = *next_port;
                        for _ in 0..2000 {
                            *next_port = if *next_port >= 65000 { 49152 } else { *next_port + 1 };
                            if !taken(tcp, p) {
                                break;
                            }
                            p = *next_port;
                        }
                        p
                    };
                    if taken(tcp, port) {
                        return Err(1);
                    }
                    // The listener entry has a placeholder socket of its own (never used).
                    let handle = sockets.add(new_tcp_socket(1, 1));
                    let mut l = TcpConn::new(handle);
                    l.listening_port = Some(port);
                    l.listening_ip = bind_ip;
                    l.backlog_base = backlog as u8;
                    l.backlog_limit = limit as u16;
                    l.last = (false, false, true);
                    l.first_holder = me;
                    l.share = share;
                    let lidx = tcp_insert(tcp, sockets, l);
                    for _ in 0..backlog {
                        if !add_backlog_socket(sockets, tcp, lidx, port) {
                            return Err(1);
                        }
                    }
                    Ok(lidx as u64)
                })();
                drop(st);
                kick();
                match result {
                    // (data[1] = 1: a listener that was there, now held by the caller too.)
                    Ok(h) => ipc::Message::new(0).word(h & 0xffff_ffff).word(h >> 32),
                    Err(e) => ipc::Message::new(e),
                }
            }
            // Only a caller that may listen has a listener to accept from.
            net::TCP_ACCEPT if !may_listen => ipc::Message::new(3),
            net::TCP_ACCEPT => {
                let lidx = msg.word(0) as usize;
                let mut st = STACK.lock();
                let result = (|| {
                    let Stack { node, vifs, .. } = &mut *st;
                    let Net { tcp, sockets, sets, dirty, .. } = net_of(node, vifs, my_net).ok_or(1u64)?;
                    let port = tcp.get(lidx).and_then(|c| c.as_ref()).and_then(|l| l.listening_port).ok_or(1u64)?;
                    let ready = tcp
                        .iter()
                        .position(|k| k.as_ref().is_some_and(|k| k.listener_of == Some(lidx) && acceptable(sockets.get::<tcp::Socket>(k.handle))));
                    if TRACE_PORTS.contains(&port) {
                        let states: Vec<String> = tcp.iter().flatten().filter(|k| k.listener_of == Some(lidx)).map(|k| alloc::format!("{:?}", sockets.get::<tcp::Socket>(k.handle).state())).collect();
                        let entries = tcp.iter().flatten().count();
                        let closing = tcp.iter().flatten().filter(|k| k.closing).count();
                        let half = tcp.iter().flatten().filter(|k| k.listener_of.is_none() && k.listening_port.is_none() && matches!(sockets.get::<tcp::Socket>(k.handle).state(), tcp::State::CloseWait)).count();
                        dprintln!("netd: accept on :{port} -> {:?}; backlog {}; table {entries} entries, {closing} closing, {half} close-wait", ready, states.join(","));
                    }
                    let ready = ready.ok_or(2u64)?;
                    let c = tcp[ready].as_mut().unwrap();
                    if c.trace_ms != 0 && c.trace_stage < 2 {
                        c.trace_stage = 2;
                        dprintln!("netd: trace {ready}: accepted on :{port} after {} ms", sys::uptime_ms().saturating_sub(c.trace_ms));
                    }
                    c.listener_of = None;
                    c.last = (false, false, true);
                    // (data[1]: the accepting process; the connection is its own.)
                    c.first_holder = maker(&msg, 1);
                    hold_trace!("netd: hold: tcp {ready} accepted on :{port} by {}", c.first_holder);
                    let s = sockets.get::<tcp::Socket>(c.handle);
                    let (rip, rport) = match s.remote_endpoint() {
                        Some(IpEndpoint { addr: IpAddress::Ipv4(a), port }) => (u32::from_be_bytes(a.octets()), port),
                        _ => (0, 0),
                    };
                    // Keep the listener's sockets made ahead, no more: after a burst that
                    // `admit_syns` made sockets for, the accepts bring it back to its base.
                    let base = tcp[lidx].as_ref().map_or(1, |l| l.backlog_base as usize);
                    let listening = tcp.iter().flatten().filter(|k| k.listener_of == Some(lidx) && sockets.get::<tcp::Socket>(k.handle).state() == tcp::State::Listen).count();
                    if listening < base {
                        add_backlog_socket(sockets, tcp, lidx, port);
                    }
                    if let Some(Some(l)) = tcp.get_mut(lidx) {
                        l.last.0 = false;
                        l.pending_ms = 0;
                        // What its watch set remembers of the listener is asked again.
                        mark(l, lidx, sets, false);
                    }
                    // And the next poll looks at it: more may be waiting. At the accepted
                    // connection too: what it is now is not what was just written down.
                    dirty.push(lidx as u32);
                    dirty.push(ready as u32);
                    Ok((ready as u64, rip as u64, rport as u64))
                })();
                drop(st);
                kick();
                match result {
                    Ok((h, ip, port)) => ipc::Message::new(0).word(h).word(ip).word(port),
                    Err(e) => ipc::Message::new(e),
                }
            }
            net::TCP_PEER => {
                let h = msg.word(0) as usize;
                let mut st = STACK.lock();
                let Stack { node, vifs, int, .. } = &mut *st;
                let peer = match net_of(node, vifs, my_net) {
                    Some(Net { tcp, sockets, .. }) if tcp.get(h).is_some_and(|c| c.is_some()) => {
                        match sockets.get::<tcp::Socket>(tcp[h].as_ref().unwrap().handle).remote_endpoint() {
                            Some(IpEndpoint { addr: IpAddress::Ipv4(a), port }) => Some((u32::from_be_bytes(a.octets()), port)),
                            _ => Some((0, 0)),
                        }
                    }
                    _ => None,
                };
                // Only an internal interface's peers are vouched for.
                let internal = my_net != NODE && vifs.iter().any(|v| v.id == my_net && v.internal.is_some());
                match peer {
                    Some((ip, port)) => {
                        let p = if internal { int.as_ref().map_or(0, |f| f.principal_of(ip)) } else { 0 };
                        ipc::Message::new(0).word(p as u64).word(ip as u64).word(port as u64)
                    }
                    None => ipc::Message::new(1),
                }
            }
            net::SET_KEY if substrate => {
                let n = msg.bytes_at(0, &mut scratch);
                let mut st = STACK.lock();
                let f = st.int.get_or_insert_with(internal::Fabric::default);
                f.set_key(&scratch[..n]);
                dprintln!("netd: internal network {}", if f.keyed() { "sealed with the cluster key" } else { "on this node only (no key)" });
                ipc::Message::new(0)
            }
            net::TCP_INFO => {
                let h = msg.word(0) as usize;
                let mut st = STACK.lock();
                let Stack { node, vifs, .. } = &mut *st;
                match net_of(node, vifs, my_net) {
                    Some(Net { tcp, sockets, ip, .. }) if tcp.get(h).is_some_and(|c| c.is_some()) => {
                        let default_ip = ip.map(|c| u32::from_be_bytes(c.address().octets())).unwrap_or(0);
                        let bits = readiness(sockets, tcp, h);
                        let c = tcp[h].as_ref().unwrap();
                        let s = sockets.get::<tcp::Socket>(c.handle);
                        let local_ip = if c.listening_port.is_some() { c.listening_ip } else {
                            s.local_endpoint().map(|e| { let IpAddress::Ipv4(a) = e.addr; u32::from_be_bytes(a.octets()) }).unwrap_or(default_ip)
                        };
                        let lport = c.listening_port.or_else(|| s.local_endpoint().map(|e| e.port)).unwrap_or(0);
                        let (rip, rport) = match s.remote_endpoint() {
                            Some(IpEndpoint { addr: IpAddress::Ipv4(a), port }) => (u32::from_be_bytes(a.octets()), port),
                            _ => (0, 0),
                        };
                        let waiting = if c.listening_port.is_some() { 0 } else { s.recv_queue() };
                        let room = if c.listening_port.is_some() { 0 } else { s.send_capacity() - s.send_queue() };
                        ipc::Message::new(0).word(bits).word(local_ip as u64).word(lport as u64).word(rip as u64).word(rport as u64).word(waiting as u64).word(room as u64)
                    }
                    _ => ipc::Message::new(1),
                }
            }
            net::TCP_NODELAY => {
                let (h, on) = (msg.word(0) as usize, msg.word(1) != 0);
                let mut st = STACK.lock();
                let Stack { node, vifs, .. } = &mut *st;
                match net_of(node, vifs, my_net) {
                    Some(Net { tcp, sockets, .. }) if tcp.get(h).is_some_and(|c| c.is_some()) => {
                        let listener = tcp[h].as_ref().unwrap().listening_port.is_some();
                        if listener {
                            tcp[h].as_mut().unwrap().nodelay = on;
                        }
                        // The connection itself, or a listener's sockets not yet accepted.
                        for (i, c) in tcp.iter().enumerate() {
                            if let Some(c) = c
                                && (i == h && !listener || listener && c.listener_of == Some(h))
                            {
                                sockets.get_mut::<tcp::Socket>(c.handle).set_nagle_enabled(!on);
                            }
                        }
                        drop(st);
                        // What Nagle's algorithm was holding back goes out now.
                        kick();
                        ipc::Message::new(0)
                    }
                    _ => ipc::Message::new(1),
                }
            }
            net::TCP_KEEPALIVE => {
                let (h, idle, timeout) = (msg.word(0) as usize, msg.word(1).min(u32::MAX as u64), msg.word(2).min(u32::MAX as u64));
                let mut st = STACK.lock();
                let Stack { node, vifs, .. } = &mut *st;
                match net_of(node, vifs, my_net) {
                    // A connection, made or being made; not a listener (the C library
                    // gives a listener's setting to what it accepts).
                    Some(Net { tcp, sockets, .. }) if tcp.get(h).is_some_and(|c| c.as_ref().is_some_and(|c| c.listening_port.is_none())) => {
                        let c = tcp[h].as_mut().unwrap();
                        c.keep = if idle != 0 { (idle, timeout) } else { (0, 0) };
                        let s = sockets.get_mut::<tcp::Socket>(c.handle);
                        s.set_keep_alive((idle != 0).then(|| smoltcp::time::Duration::from_millis(idle)));
                        // (Before it is up the connect's own timeout stands; `continue_tcp`
                        // puts this one in its place.)
                        if s.state() == tcp::State::Established {
                            s.set_timeout((c.keep.1 != 0).then(|| smoltcp::time::Duration::from_millis(c.keep.1)));
                        }
                        drop(st);
                        kick();
                        ipc::Message::new(0)
                    }
                    _ => ipc::Message::new(1),
                }
            }
            net::TCP_READY => {
                let mut st = STACK.lock();
                let Stack { node, vifs, .. } = &mut *st;
                match net_of(node, vifs, my_net) {
                    Some(Net { tcp, sockets, .. }) => {
                        // The reply is built in the buffer the request is read from.
                        let n = msg.len().min(prism_abi::IPC_DATA_WORDS);
                        let mut bits = [0u64; prism_abi::IPC_DATA_WORDS];
                        for (i, b) in bits[..n].iter_mut().enumerate() {
                            let h = msg.word(i) as usize;
                            *b = if tcp.get(h).is_some_and(|c| c.is_some()) { readiness(sockets, tcp, h) } else { net::READY_ERROR };
                        }
                        bits[..n].iter().fold(ipc::Message::new(0), |m, b| m.word(*b))
                    }
                    None => ipc::Message::new(1),
                }
            }
            net::TCP_SUBSCRIBE => {
                let h = msg.word(0) as usize;
                let bits = msg.word(1);
                match msg.caps().first() {
                    Some(&cap) => {
                        let mut st = STACK.lock();
                        let Stack { node, vifs, .. } = &mut *st;
                        match net_of(node, vifs, my_net).and_then(|n| n.tcp.get_mut(h)).and_then(|c| c.as_mut()) {
                            Some(c) => {
                                if let Some((old, _)) = c.subscriber.replace((cap, bits)) {
                                    let _ = cap::delete(old);
                                }
                                // Out of its watch set for the call (the caller puts it back).
                                // In several sets, they are several processes' and which
                                // is the caller's is not known: all stay.
                                if c.also.is_empty() {
                                    (c.set, c.listed) = (None, false);
                                }
                                ipc::Message::new(0)
                            }
                            None => {
                                let _ = cap::delete(cap);
                                ipc::Message::new(1)
                            }
                        }
                    }
                    None => ipc::Message::new(1),
                }
            }
            net::TCP_WATCH => match msg.caps().first() {
                Some(&cap) => {
                    let bits = msg.word(0);
                    let mut st = STACK.lock();
                    let Stack { node, vifs, .. } = &mut *st;
                    let slot = net_of(node, vifs, my_net).and_then(|n| {
                        let free = n.sets.iter().position(|s| s.is_none()).or_else(|| {
                            (n.sets.len() < net::WATCH_SETS).then(|| {
                                n.sets.push(None);
                                n.sets.len() - 1
                            })
                        })?;
                        n.sets[free] = Some(WatchSet { ntf: cap, bits, key: msg.badge(), changed: VecDeque::new() });
                        Some(free)
                    });
                    match slot {
                        Some(id) => ipc::Message::new(0).word(id as u64),
                        None => {
                            let _ = cap::delete(cap);
                            ipc::Message::new(net::E_LIMIT)
                        }
                    }
                }
                None => ipc::Message::new(1),
            },
            net::TCP_WATCH_ADD | net::TCP_WATCH_REMOVE => {
                let (id, h) = (msg.word(0) as usize, msg.word(1) as usize);
                let add = msg.label() == net::TCP_WATCH_ADD;
                let mut st = STACK.lock();
                let Stack { node, vifs, .. } = &mut *st;
                let done = net_of(node, vifs, my_net).and_then(|Net { tcp, sets, .. }| {
                    sets.get(id)?.as_ref()?;
                    let c = tcp.get_mut(h)?.as_mut().filter(|c| !c.closing)?;
                    let id = id as u16;
                    if add {
                        if let Some((old, _)) = c.subscriber.take() {
                            let _ = cap::delete(old);
                        }
                        // (A set it is in already keeps its place; another process's set
                        // stays beside this one.)
                        if c.set.is_none() {
                            (c.set, c.listed) = (Some(id), false);
                        } else if !c.in_set(id) && c.also.len() < 64 {
                            c.also.push((id, false));
                        }
                        // Listed at once: its owner learns what it is now, asleep or not.
                        mark_in(c, h, sets, id);
                    } else {
                        c.leave_set(id);
                    }
                    Some(())
                });
                ipc::Message::new(if done.is_some() { 0 } else { 1 })
            }
            net::TCP_WATCH_TAKE => {
                let id = msg.word(0) as usize;
                let mut st = STACK.lock();
                let Stack { node, vifs, .. } = &mut *st;
                match net_of(node, vifs, my_net) {
                    Some(Net { tcp, sockets, sets, .. }) if sets.get(id).is_some_and(|s| s.is_some()) => {
                        let set = sets[id].as_mut().unwrap();
                        let mut pairs = [(0u64, 0u64); net::WATCH_PAIRS];
                        let mut n = 0;
                        while n < net::WATCH_PAIRS
                            && let Some(h) = set.changed.pop_front()
                        {
                            let h = h as usize;
                            // One that left the set or was closed since is not told.
                            let Some(c) = tcp.get_mut(h).and_then(|c| c.as_mut()).filter(|c| c.in_set(id as u16)) else { continue };
                            if c.set == Some(id as u16) {
                                c.listed = false;
                            } else if let Some((_, l)) = c.also.iter_mut().find(|(s, _)| *s == id as u16) {
                                *l = false;
                            }
                            pairs[n] = (h as u64, readiness(sockets, tcp, h));
                            n += 1;
                        }
                        pairs[..n].iter().fold(ipc::Message::new(0).word(set.changed.len() as u64), |m, (h, bits)| m.word(*h).word(*bits))
                    }
                    _ => ipc::Message::new(1),
                }
            }
            net::TCP_WATCH_CLOSE => {
                let id = msg.word(0) as usize;
                let mut st = STACK.lock();
                let Stack { node, vifs, .. } = &mut *st;
                match net_of(node, vifs, my_net).and_then(|n| n.sets.get_mut(id).and_then(|s| s.take()).map(|s| (s, &mut n.tcp))) {
                    Some((set, tcp)) => {
                        let _ = cap::delete(set.ntf);
                        for c in tcp.iter_mut().flatten() {
                            c.leave_set(id as u16);
                        }
                        ipc::Message::new(0)
                    }
                    None => ipc::Message::new(1),
                }
            }
            net::VIF_EXPORT if substrate => {
                let blob = {
                    let st = STACK.lock();
                    st.vifs.iter().find(|v| v.id == msg.word(0)).map(|v| export_tcp(&v.net))
                };
                match blob.and_then(|b| mem::alloc_mapped((b.len() as u64).div_ceil(4096).max(1)).ok().map(|(c, va)| (b, c, va))) {
                    Some((b, frame, va)) => {
                        // SAFETY: the frame was just mapped with room for the blob.
                        unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), va as *mut u8, b.len()) };
                        let _ = mem::unmap_from(0, va, (b.len() as u64).div_ceil(4096).max(1));
                        minted = Some(frame);
                        ipc::Message::new(0).word(b.len() as u64).cap(frame)
                    }
                    None => ipc::Message::new(1),
                }
            }
            net::VIF_IMPORT if substrate => {
                let (id, len) = (msg.word(0), msg.word(1) as usize);
                let frame = msg.caps().first().copied();
                let data = frame.and_then(|f| {
                    let pages = (len as u64).div_ceil(4096).max(1);
                    let va = mem::map_frame(f, pages, Rights::READ).ok()?;
                    // SAFETY: pages read-only pages mapped at va holding len bytes.
                    let d = unsafe { core::slice::from_raw_parts(va as *const u8, len) }.to_vec();
                    let _ = mem::unmap_from(0, va, pages);
                    Some(d)
                });
                if let Some(f) = frame {
                    let _ = cap::delete(f);
                }
                let r = {
                    let mut st = STACK.lock();
                    match (st.vifs.iter_mut().find(|v| v.id == id), data) {
                        (Some(v), Some(d)) => import_tcp(&mut v.net, &d),
                        _ => Err("no such interface or blob"),
                    }
                };
                kick();
                match r {
                    Ok(n) => ipc::Message::new(0).word(n as u64),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            net::SUBSCRIBE if substrate => match msg.caps().first() {
                Some(&slot) => {
                    let bits = msg.word(0);
                    let mut st = STACK.lock();
                    for (old, _) in st.subscribers.drain(..) {
                        let _ = cap::delete(old);
                    }
                    st.subscribers.push((slot, bits));
                    ipc::Message::new(0)
                }
                None => ipc::Message::new(1),
            },
            net::OUTBOUND_CAP if substrate => match cap::mint(0, ep, 0, Rights::SEND | Rights::GRANT, (if msg.is_empty() { 0 } else { msg.word(0) & 0xffff_ffff }) << 32 | net::BADGE_OUTBOUND) {
                Ok(c) => {
                    minted = Some(c);
                    ipc::Message::new(0).cap(c)
                }
                Err(_) => ipc::Message::new(1),
            },
            net::VIF_UP if substrate => {
                let n = msg.bytes_at(5, &mut scratch);
                let name = core::str::from_utf8(&scratch[..n]).unwrap_or("workload");
                let r = vif_up(&mut STACK.lock(), mac_bytes(msg.word(0)), msg.word(1), msg.word(2) as u32, msg.word(3) as u8, msg.word(4) as u32, name, None);
                kick();
                match r.and_then(|id| cap::mint(0, ep, 0, Rights::SEND | Rights::GRANT, net::BADGE_VIF + id).map(|c| (id, c)).map_err(|_| "cannot mint")) {
                    Ok((id, c)) => {
                        minted = Some(c);
                        ipc::Message::new(0).word(id).cap(c)
                    }
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            net::VIF_RESTORE if substrate => {
                let n = msg.bytes_at(6, &mut scratch);
                let name = core::str::from_utf8(&scratch[..n]).unwrap_or("workload");
                let r = vif_up(&mut STACK.lock(), mac_bytes(msg.word(0)), msg.word(1), msg.word(2) as u32, msg.word(3) as u8, msg.word(4) as u32, name, Some(msg.word(5)));
                kick();
                match r {
                    Ok(_) => ipc::Message::new(0),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            net::VIF_PAUSE if substrate => {
                let (id, pause) = (msg.word(0), msg.word(1) != 0);
                let mut st = STACK.lock();
                let found = match st.vifs.iter_mut().find(|v| v.id == id) {
                    Some(v) => {
                        v.paused = pause;
                        v.rx.clear();
                        if !pause {
                            v.net.announce = ANNOUNCEMENTS;
                        }
                        true
                    }
                    None => false,
                };
                drop(st);
                kick();
                ipc::Message::new(if found { 0 } else { 1 })
            }
            net::VIF_DOWN if substrate => {
                vif_down(&mut STACK.lock(), msg.word(0));
                kick();
                ipc::Message::new(0)
            }
            net::VIFS => {
                let st = STACK.lock();
                let mut out = String::new();
                for v in &st.vifs {
                    let m = v.net.mac;
                    let ip = v.net.ip.map(|c| alloc::format!("{c}")).unwrap_or_else(|| String::from("-"));
                    let tag = if v.vlan != 0 { alloc::format!(" vlan={}", v.vlan) } else { String::new() };
                    out.push_str(&alloc::format!(
                        "{} {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} {ip} {}{tag}\n",
                        v.name, m[0], m[1], m[2], m[3], m[4], m[5], v.users
                    ));
                }
                // Connections (for diagnosis): `tcp <net> <handle> <state> rx=<queued> tx=<queued>`.
                let mut nets: Vec<(&str, &Net)> = Vec::new();
                if let Some(n) = st.node.as_ref() {
                    nets.push(("node", n));
                }
                for v in &st.vifs {
                    nets.push((v.name.as_str(), &v.net));
                }
                for (name, n) in nets {
                    for (i, c) in n.tcp.iter().enumerate() {
                        let Some(c) = c else { continue };
                        if c.listening_port.is_some() || c.listener_of.is_some() {
                            continue;
                        }
                        let k = n.sockets.get::<tcp::Socket>(c.handle);
                        let peer = k.remote_endpoint().map(|e| alloc::format!(" {e}")).unwrap_or_default();
                        out.push_str(&alloc::format!("tcp {name} {i} {} rx={} tx={}{peer}\n", k.state(), k.recv_queue(), k.send_queue()));
                    }
                }
                ipc::Message::new(0).bytes(out.as_bytes())
            }
            other => {
                dprintln!("netd: request {other} refused (badge {})", msg.badge());
                ipc::Message::new(u64::MAX)
            }
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
        if let Some(c) = minted {
            let _ = cap::delete(c);
        }
    }
}
