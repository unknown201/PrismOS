//! `netd`: the PrismOS network service (ADR-008, ADR-014).
//!
//! Threads: the server loop (this one) answers the `prism_abi::net` protocol on `ARG0`;
//! the poll thread waits on a notification fed by the NIC's MSI-X vector, kernel timers
//! and kicks from the server, and runs smoltcp.

#![no_std]
#![no_main]

extern crate alloc;

mod virtio;
use prism_virtio::pci;

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use prism_abi::net::{self, FABRIC_PORT};
use prism_abi::{CapSlot, Rights, slots};
use prism_rt::{cap, dprintln, ipc, mem, sys, thread};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::{dhcpv4, tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv4Cidr};
use spin::Mutex;

prism_rt::entry!(main);

const BIT_IRQ: u64 = 1 << 0;
const BIT_TIMER: u64 = 1 << 1;
const BIT_KICK: u64 = 1 << 2;

/// Fallback when no DHCP lease arrives: 169.254.<mac4>.<mac5>/16.
const DHCP_WAIT_MS: u64 = 6000;

struct Datagram {
    src_ip: u32,
    src_port: u16,
    data: Vec<u8>,
}

/// A TCP connection or listener owned by some service.
struct TcpConn {
    handle: SocketHandle,
    subscriber: Option<(CapSlot, u64)>,
    /// Last state reported, to signal only on change.
    last: (bool, bool, bool), // (can_recv, can_send, open)
    /// Listener this socket was created for (one of its backlog), until accepted.
    listener_of: Option<usize>,
    /// A listener entry: the port, its backlog sockets live in `tcp` with `listener_of`.
    listening_port: Option<u16>,
    /// Closed gracefully; freed once the socket is no longer open.
    closing: bool,
}

impl TcpConn {
    fn new(handle: SocketHandle) -> TcpConn {
        TcpConn { handle, subscriber: None, last: (false, false, true), listener_of: None, listening_port: None, closing: false }
    }
}

fn new_tcp_socket(rx_kib: usize, tx_kib: usize) -> tcp::Socket<'static> {
    let rx = tcp::SocketBuffer::new(vec![0u8; rx_kib * 1024]);
    let tx = tcp::SocketBuffer::new(vec![0u8; tx_kib * 1024]);
    tcp::Socket::new(rx, tx)
}

fn tcp_insert(tcp: &mut Vec<Option<TcpConn>>, conn: TcpConn) -> usize {
    match tcp.iter().position(|c| c.is_none()) {
        Some(i) => {
            tcp[i] = Some(conn);
            i
        }
        None => {
            tcp.push(Some(conn));
            tcp.len() - 1
        }
    }
}

/// Add one listening socket for listener `lidx` on `port`.
fn add_backlog_socket(sockets: &mut SocketSet<'static>, tcp: &mut Vec<Option<TcpConn>>, lidx: usize, port: u16) -> bool {
    let mut sock = new_tcp_socket(16, 16);
    if sock.listen(port).is_err() {
        return false;
    }
    let handle = sockets.add(sock);
    let mut c = TcpConn::new(handle);
    c.listener_of = Some(lidx);
    tcp_insert(tcp, c);
    true
}

/// A backlog socket that completed its handshake and can be handed out by `accept`.
fn acceptable(s: &tcp::Socket<'_>) -> bool {
    !matches!(s.state(), tcp::State::Listen | tcp::State::SynReceived | tcp::State::SynSent | tcp::State::Closed | tcp::State::TimeWait)
}

/// The peer will send nothing more (and this is not just a handshake in progress).
fn peer_finished(s: &tcp::Socket<'_>) -> bool {
    !s.may_recv() && !matches!(s.state(), tcp::State::SynSent | tcp::State::SynReceived)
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
    if matches!(s.state(), tcp::State::Closed) && !c.closing {
        bits |= net::READY_ERROR;
    }
    bits
}

struct Stack {
    tcp: Vec<Option<TcpConn>>,
    next_port: u16,
    nic: Option<virtio::Nic>,
    iface: Option<Interface>,
    sockets: Option<SocketSet<'static>>,
    dhcp: Option<SocketHandle>,
    udp: Option<SocketHandle>,
    ip: Option<Ipv4Cidr>,
    gateway: Option<Ipv4Address>,
    dhcp_done: bool,
    inbound: VecDeque<Datagram>,
    subscribers: Vec<(CapSlot, u64)>,
    started_ms: u64,
}

static STACK: Mutex<Stack> = Mutex::new(Stack {
    tcp: Vec::new(),
    next_port: 49152,
    nic: None,
    iface: None,
    sockets: None,
    dhcp: None,
    udp: None,
    ip: None,
    gateway: None,
    dhcp_done: false,
    inbound: VecDeque::new(),
    subscribers: Vec::new(),
    started_ms: 0,
});
static POLL_NTF: Mutex<CapSlot> = Mutex::new(0);

fn now() -> Instant {
    Instant::from_millis(sys::uptime_ms() as i64)
}

// --- smoltcp device over the NIC ------------------------------------------------------------

struct NicDevice<'a>(&'a mut virtio::Nic);

struct RxToken<'a>(&'a mut virtio::Nic, u16, usize);
struct TxToken<'a>(&'a mut virtio::Nic);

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
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ethernet;
        c.max_transmission_unit = virtio::MTU;
        c.max_burst_size = Some(8);
        c
    }

    fn receive(&mut self, _t: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if !self.0.tx_available() {
            return None;
        }
        let (id, frame) = self.0.rx_pop()?;
        let len = frame.len();
        // Two disjoint borrows of the same NIC are needed by smoltcp's token model; the
        // RX token only touches its buffer and the TX token only the tx queue.
        // SAFETY: rx and tx state inside Nic are independent and both tokens are consumed
        // before `receive` can be called again.
        let nic2: &mut virtio::Nic = unsafe { &mut *(self.0 as *mut virtio::Nic) };
        Some((RxToken(self.0, id, len), TxToken(nic2)))
    }

    fn transmit(&mut self, _t: Instant) -> Option<Self::TxToken<'_>> {
        if self.0.tx_available() { Some(TxToken(self.0)) } else { None }
    }
}

impl phy::RxToken for RxToken<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let r = {
            let buf = self.0.rx_buffer(self.1, self.2);
            f(buf)
        };
        self.0.rx_done(self.1);
        r
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut out = None;
        self.0.tx_send(len, |b| out = Some(f(b)));
        out.expect("tx_send had no free descriptor after tx_available")
    }
}

// --- poll thread -------------------------------------------------------------------------------

fn poll_once(st: &mut Stack) -> Option<u64> {
    let Stack { nic, iface, sockets, dhcp, udp, ip, gateway, dhcp_done, inbound, subscribers, started_ms, tcp, .. } = st;
    let (Some(nic), Some(iface), Some(sockets)) = (nic.as_mut(), iface.as_mut(), sockets.as_mut()) else { return None };
    let ts = now();
    let mut dev = NicDevice(nic);
    iface.poll(ts, &mut dev, sockets);

    // DHCP events.
    if let Some(h) = *dhcp {
        let ev = sockets.get_mut::<dhcpv4::Socket>(h).poll();
        match ev {
            Some(dhcpv4::Event::Configured(c)) => {
                iface.update_ip_addrs(|a| {
                    a.clear();
                    let _ = a.push(IpCidr::Ipv4(c.address));
                });
                if let Some(r) = c.router {
                    let _ = iface.routes_mut().add_default_ipv4_route(r);
                }
                *ip = Some(c.address);
                *gateway = c.router;
                *dhcp_done = true;
                dprintln!("netd: dhcp lease {} via {:?}", c.address, c.router);
            }
            Some(dhcpv4::Event::Deconfigured) => {
                dprintln!("netd: dhcp lease lost");
            }
            None => {}
        }
    }
    // Fallback address when DHCP stays silent (e.g. two QEMUs on a multicast socket).
    if !*dhcp_done && ip.is_none() && sys::uptime_ms().saturating_sub(*started_ms) > DHCP_WAIT_MS {
        let mac = dev.0.mac;
        let addr = Ipv4Cidr::new(Ipv4Address::new(169, 254, mac[4], mac[5]), 16);
        iface.update_ip_addrs(|a| {
            a.clear();
            let _ = a.push(IpCidr::Ipv4(addr));
        });
        *ip = Some(addr);
        *dhcp_done = true;
        dprintln!("netd: no dhcp lease; using link-local {addr}");
    }

    // Inbound datagrams on the fabric port.
    if let Some(h) = *udp {
        let sock = sockets.get_mut::<udp::Socket>(h);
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
    // TCP connections: notify owners on readiness changes, free fully closed sockets.
    for i in 0..tcp.len() {
        let Some(c) = &tcp[i] else { continue };
        let now = if c.listening_port.is_some() {
            let pending = tcp.iter().flatten().any(|k| k.listener_of == Some(i) && acceptable(sockets.get::<tcp::Socket>(k.handle)));
            (pending, false, true)
        } else {
            let s = sockets.get::<tcp::Socket>(c.handle);
            (s.can_recv() || peer_finished(s), s.can_send(), s.is_open())
        };
        let c = tcp[i].as_mut().unwrap();
        if now != c.last {
            c.last = now;
            if let Some((ntf, bits)) = c.subscriber {
                let _ = ipc::signal(ntf, bits);
            }
        }
        // Backlog sockets wake their listener's subscriber, not their own.
        if let Some(l) = c.listener_of
            && now.2
            && acceptable(sockets.get::<tcp::Socket>(c.handle))
            && let Some(Some(lc)) = tcp.get_mut(l)
            && !lc.last.0
        {
            lc.last.0 = true;
            if let Some((ntf, bits)) = lc.subscriber {
                let _ = ipc::signal(ntf, bits);
            }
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
    // A second poll flushes anything the handlers queued (PONGs, DHCP replies).
    iface.poll(ts, &mut dev, sockets);
    iface
        .poll_delay(ts, sockets)
        .map(|d| d.total_millis().max(1))
}

extern "C" fn poll_thread(_arg: u64) -> ! {
    let ntf = *POLL_NTF.lock();
    let mut timer_armed = false;
    loop {
        let bits = ipc::wait(ntf).unwrap_or(0);
        if bits & BIT_TIMER != 0 {
            timer_armed = false;
        }
        let delay = {
            let mut st = STACK.lock();
            let d = poll_once(&mut st);
            if bits & BIT_IRQ != 0
                && let Some(nic) = st.nic.as_ref()
            {
                let _ = sys::syscall1(prism_abi::Syscall::IrqAck, nic.irq_cap as u64);
            }
            d
        };
        // Always wake within a second to catch the DHCP fallback and lease timers.
        let delay = delay.unwrap_or(1000).min(1000);
        if !timer_armed {
            let _ = ipc::timer_set(ntf, delay, BIT_TIMER);
            timer_armed = true;
        }
    }
}

// --- server ------------------------------------------------------------------------------------

fn main(_arg: u64) {
    let poll_ntf = ipc::notification_create().expect("poll notification");
    *POLL_NTF.lock() = poll_ntf;

    let Some(nic) = virtio::Nic::init(poll_ntf, BIT_IRQ) else {
        dprintln!("netd: no usable virtio-net device; serving without a link");
        serve(slots::ARG0);
    };
    let mac = nic.mac;
    dprintln!(
        "netd: mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} status {:#x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], nic.status()
    );

    {
        let mut st = STACK.lock();
        st.started_ms = sys::uptime_ms();
        let mut nic = nic;
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
        config.random_seed = sys::uptime_ms() ^ u64::from_be_bytes([0, 0, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]]);
        let iface = Interface::new(config, &mut NicDevice(&mut nic), now());
        st.nic = Some(nic);
        st.iface = Some(iface);
        let mut sockets = SocketSet::new(Vec::new());

        let dhcp = dhcpv4::Socket::new();
        st.dhcp = Some(sockets.add(dhcp));

        let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0u8; 32 * 1536]);
        let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0u8; 32 * 1536]);
        let mut sock = udp::Socket::new(rx, tx);
        sock.bind(FABRIC_PORT).expect("bind fabric port");
        st.udp = Some(sockets.add(sock));
        st.sockets = Some(sockets);
    }

    thread::spawn(poll_thread, 0).expect("poll thread");
    let _ = ipc::signal(poll_ntf, BIT_KICK);
    serve(slots::ARG0);
}

fn serve(ep: CapSlot) -> ! {
    let mut scratch = [0u8; net::MAX_BYTES];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        let reply = match msg.label() {
            net::INFO => {
                let st = STACK.lock();
                let mac = st.nic.as_ref().map(|n| n.mac).unwrap_or([0; 6]);
                let ip = st.ip.map(|c| u32::from_be_bytes(c.address().octets())).unwrap_or(0);
                let prefix = st.ip.map(|c| c.prefix_len() as u64).unwrap_or(0);
                let gw = st.gateway.map(|g| u32::from_be_bytes(g.octets())).unwrap_or(0);
                let link = st.nic.is_some() as u64;
                ipc::Message::new(0)
                    .word(u64::from_be_bytes([0, 0, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]]))
                    .word(ip as u64)
                    .word(prefix)
                    .word(gw as u64)
                    .word(link)
            }
            net::UDP_SEND => {
                let dst_ip = msg.word(0) as u32;
                let dst_port = msg.word(1) as u16;
                let n = msg.bytes_at(2, &mut scratch);
                let status = {
                    let mut st = STACK.lock();
                    let Stack { udp, ip, sockets, .. } = &mut *st;
                    match (*udp, ip.is_some(), sockets.as_mut()) {
                        (Some(h), true, Some(sockets)) => {
                            let ep = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from_bits(dst_ip)), dst_port);
                            match sockets.get_mut::<udp::Socket>(h).send_slice(&scratch[..n], ep) {
                                Ok(()) => 0,
                                Err(_) => 1,
                            }
                        }
                        _ => 2,
                    }
                };
                let _ = ipc::signal(*POLL_NTF.lock(), BIT_KICK);
                ipc::Message::new(status)
            }
            net::UDP_RECV => {
                let d = STACK.lock().inbound.pop_front();
                match d {
                    Some(d) => ipc::Message::new(0).word(d.src_ip as u64).word(d.src_port as u64).bytes(&d.data),
                    None => ipc::Message::new(0).word(0).word(0).bytes(&[]),
                }
            }
            net::TCP_CONNECT => {
                let ip = msg.word(0) as u32;
                let port = msg.word(1) as u16;
                let mut st = STACK.lock();
                let result = (|| {
                    let Stack { iface, sockets, tcp, next_port, ip: my_ip, .. } = &mut *st;
                    let (Some(iface), Some(sockets)) = (iface.as_mut(), sockets.as_mut()) else { return Err(2u64) };
                    if my_ip.is_none() {
                        return Err(2);
                    }
                    let mut sock = new_tcp_socket(128, 8);
                    let local = *next_port;
                    *next_port = if *next_port >= 65000 { 49152 } else { *next_port + 1 };
                    sock.connect(iface.context(), (Ipv4Address::from_bits(ip), port), local).map_err(|_| 1u64)?;
                    let handle = sockets.add(sock);
                    Ok(tcp_insert(tcp, TcpConn::new(handle)) as u64)
                })();
                drop(st);
                let _ = ipc::signal(*POLL_NTF.lock(), BIT_KICK);
                match result {
                    Ok(h) => ipc::Message::new(0).word(h),
                    Err(e) => ipc::Message::new(e),
                }
            }
            net::TCP_SEND => {
                let h = msg.word(0) as usize;
                let n = msg.bytes_at(1, &mut scratch);
                let queued = {
                    let mut st = STACK.lock();
                    let Stack { sockets, tcp, .. } = &mut *st;
                    match (tcp.get(h).and_then(|c| c.as_ref()), sockets.as_mut()) {
                        (Some(c), Some(sockets)) => {
                            let s = sockets.get_mut::<tcp::Socket>(c.handle);
                            s.send_slice(&scratch[..n]).unwrap_or(0)
                        }
                        _ => usize::MAX,
                    }
                };
                let _ = ipc::signal(*POLL_NTF.lock(), BIT_KICK);
                if queued == usize::MAX { ipc::Message::new(1) } else { ipc::Message::new(0).word(queued as u64) }
            }
            net::TCP_RECV => {
                let h = msg.word(0) as usize;
                let mut st = STACK.lock();
                let Stack { sockets, tcp, .. } = &mut *st;
                match (tcp.get(h).and_then(|c| c.as_ref()), sockets.as_mut()) {
                    (Some(c), Some(sockets)) => {
                        let s = sockets.get_mut::<tcp::Socket>(c.handle);
                        let n = if s.can_recv() { s.recv_slice(&mut scratch[..net::MAX_BYTES]).unwrap_or(0) } else { 0 };
                        let finished = n == 0 && peer_finished(s);
                        drop(st);
                        let _ = ipc::signal(*POLL_NTF.lock(), BIT_KICK);
                        ipc::Message::new(0).word(if finished { net::TCP_FINISHED } else { net::TCP_OPEN }).bytes(&scratch[..n])
                    }
                    _ => ipc::Message::new(1),
                }
            }
            net::TCP_RECV_FRAME => {
                let (h, max, off) = (msg.word(0) as usize, msg.word(1) as usize, msg.word(2) as usize);
                let frame = msg.caps().first().copied();
                let mapped = frame.and_then(|f| mem::frame_info(f).ok().and_then(|(_, pages)| mem::map_frame(f, pages, Rights::RW).ok().map(|va| (va, pages))));
                let reply = match mapped {
                    Some((va, pages)) if off < (pages * 4096) as usize => {
                        let len = ((pages * 4096) as usize - off).min(max);
                        // SAFETY: pages writable pages mapped at va until unmapped below.
                        let buf = unsafe { core::slice::from_raw_parts_mut((va as usize + off) as *mut u8, len) };
                        let mut st = STACK.lock();
                        let Stack { sockets, tcp, .. } = &mut *st;
                        let r = match (tcp.get(h).and_then(|c| c.as_ref()), sockets.as_mut()) {
                            (Some(c), Some(sockets)) => {
                                let s = sockets.get_mut::<tcp::Socket>(c.handle);
                                let n = if s.can_recv() { s.recv_slice(buf).unwrap_or(0) } else { 0 };
                                let finished = n == 0 && peer_finished(s);
                                Some((finished, n))
                            }
                            _ => None,
                        };
                        drop(st);
                        let _ = mem::unmap_from(0, va, pages);
                        let _ = ipc::signal(*POLL_NTF.lock(), BIT_KICK);
                        match r {
                            Some((finished, n)) => ipc::Message::new(0).word(if finished { net::TCP_FINISHED } else { net::TCP_OPEN }).word(n as u64),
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
            net::TCP_SEND_FRAME => {
                let (h, len, off) = (msg.word(0) as usize, msg.word(1) as usize, msg.word(2) as usize);
                let frame = msg.caps().first().copied();
                let mapped = frame.and_then(|f| mem::frame_info(f).ok().and_then(|(_, pages)| mem::map_frame(f, pages, Rights::READ).ok().map(|va| (va, pages))));
                let reply = match mapped {
                    Some((va, pages)) if off + len <= (pages * 4096) as usize => {
                        // SAFETY: pages read-only pages mapped at va until unmapped below.
                        let data = unsafe { core::slice::from_raw_parts((va as usize + off) as *const u8, len) };
                        let queued = {
                            let mut st = STACK.lock();
                            let Stack { sockets, tcp, .. } = &mut *st;
                            match (tcp.get(h).and_then(|c| c.as_ref()), sockets.as_mut()) {
                                (Some(c), Some(sockets)) => {
                                    let s = sockets.get_mut::<tcp::Socket>(c.handle);
                                    Some(s.send_slice(data).unwrap_or(0))
                                }
                                _ => None,
                            }
                        };
                        let _ = mem::unmap_from(0, va, pages);
                        let _ = ipc::signal(*POLL_NTF.lock(), BIT_KICK);
                        match queued {
                            Some(n) => ipc::Message::new(0).word(n as u64),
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
            net::TCP_CLOSE => {
                let h = msg.word(0) as usize;
                let mut st = STACK.lock();
                let Stack { sockets, tcp, .. } = &mut *st;
                if let (Some(slot), Some(sockets)) = (tcp.get_mut(h), sockets.as_mut())
                    && let Some(c) = slot.take()
                {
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
                        if s.is_open() && s.may_send() {
                            // Let queued data and the FIN go out; freed when closed.
                            s.close();
                            let mut c = c;
                            c.closing = true;
                            c.subscriber = None;
                            *slot = Some(c);
                        } else {
                            s.abort();
                            sockets.remove(c.handle);
                        }
                    }
                }
                drop(st);
                let _ = ipc::signal(*POLL_NTF.lock(), BIT_KICK);
                ipc::Message::new(0)
            }
            net::TCP_SHUTDOWN => {
                let h = msg.word(0) as usize;
                let mut st = STACK.lock();
                let Stack { sockets, tcp, .. } = &mut *st;
                if let (Some(Some(c)), Some(sockets)) = (tcp.get(h), sockets.as_mut()) {
                    sockets.get_mut::<tcp::Socket>(c.handle).close();
                }
                drop(st);
                let _ = ipc::signal(*POLL_NTF.lock(), BIT_KICK);
                ipc::Message::new(0)
            }
            net::TCP_LISTEN => {
                let port = msg.word(0) as u16;
                let backlog = (msg.word(1) as usize).clamp(1, 8);
                let mut st = STACK.lock();
                let result = (|| {
                    let Stack { sockets, tcp, ip: my_ip, .. } = &mut *st;
                    let Some(sockets) = sockets.as_mut() else { return Err(1u64) };
                    if my_ip.is_none() || port == 0 || port == FABRIC_PORT {
                        return Err(1);
                    }
                    if tcp.iter().flatten().any(|c| c.listening_port == Some(port)) {
                        return Err(1);
                    }
                    // The listener entry has a placeholder socket of its own (never used).
                    let handle = sockets.add(new_tcp_socket(1, 1));
                    let mut l = TcpConn::new(handle);
                    l.listening_port = Some(port);
                    l.last = (false, false, true);
                    let lidx = tcp_insert(tcp, l);
                    for _ in 0..backlog {
                        if !add_backlog_socket(sockets, tcp, lidx, port) {
                            return Err(1);
                        }
                    }
                    Ok(lidx as u64)
                })();
                drop(st);
                let _ = ipc::signal(*POLL_NTF.lock(), BIT_KICK);
                match result {
                    Ok(h) => ipc::Message::new(0).word(h),
                    Err(e) => ipc::Message::new(e),
                }
            }
            net::TCP_ACCEPT => {
                let lidx = msg.word(0) as usize;
                let mut st = STACK.lock();
                let result = (|| {
                    let Stack { sockets, tcp, .. } = &mut *st;
                    let Some(sockets) = sockets.as_mut() else { return Err(1u64) };
                    let port = tcp.get(lidx).and_then(|c| c.as_ref()).and_then(|c| c.listening_port).ok_or(1u64)?;
                    let ready = tcp
                        .iter()
                        .position(|k| k.as_ref().is_some_and(|k| k.listener_of == Some(lidx) && acceptable(sockets.get::<tcp::Socket>(k.handle))))
                        .ok_or(2u64)?;
                    let c = tcp[ready].as_mut().unwrap();
                    c.listener_of = None;
                    c.last = (false, false, true);
                    let s = sockets.get::<tcp::Socket>(c.handle);
                    let (rip, rport) = match s.remote_endpoint() {
                        Some(IpEndpoint { addr: IpAddress::Ipv4(a), port }) => (u32::from_be_bytes(a.octets()), port),
                        _ => (0, 0),
                    };
                    // Keep the backlog full.
                    add_backlog_socket(sockets, tcp, lidx, port);
                    if let Some(Some(l)) = tcp.get_mut(lidx) {
                        l.last.0 = false;
                    }
                    Ok((ready as u64, rip as u64, rport as u64))
                })();
                drop(st);
                let _ = ipc::signal(*POLL_NTF.lock(), BIT_KICK);
                match result {
                    Ok((h, ip, port)) => ipc::Message::new(0).word(h).word(ip).word(port),
                    Err(e) => ipc::Message::new(e),
                }
            }
            net::TCP_INFO => {
                let h = msg.word(0) as usize;
                let mut st = STACK.lock();
                let Stack { sockets, tcp, ip: my_ip, .. } = &mut *st;
                match (tcp.get(h).and_then(|c| c.as_ref()), sockets.as_mut()) {
                    (Some(c), Some(sockets)) => {
                        let bits = readiness(sockets, tcp, h);
                        let s = sockets.get::<tcp::Socket>(c.handle);
                        let local_ip = my_ip.map(|c| u32::from_be_bytes(c.address().octets())).unwrap_or(0);
                        let lport = c.listening_port.or_else(|| s.local_endpoint().map(|e| e.port)).unwrap_or(0);
                        let (rip, rport) = match s.remote_endpoint() {
                            Some(IpEndpoint { addr: IpAddress::Ipv4(a), port }) => (u32::from_be_bytes(a.octets()), port),
                            _ => (0, 0),
                        };
                        let waiting = if c.listening_port.is_some() { 0 } else { s.recv_queue() };
                        ipc::Message::new(0).word(bits).word(local_ip as u64).word(lport as u64).word(rip as u64).word(rport as u64).word(waiting as u64)
                    }
                    _ => ipc::Message::new(1),
                }
            }
            net::TCP_SUBSCRIBE => {
                let h = msg.word(0) as usize;
                let bits = msg.word(1);
                match msg.caps().first() {
                    Some(&cap) => {
                        let mut st = STACK.lock();
                        match st.tcp.get_mut(h).and_then(|c| c.as_mut()) {
                            Some(c) => {
                                if let Some((old, _)) = c.subscriber.replace((cap, bits)) {
                                    let _ = cap::delete(old);
                                }
                                ipc::Message::new(0)
                            }
                            None => ipc::Message::new(1),
                        }
                    }
                    None => ipc::Message::new(1),
                }
            }
            net::SUBSCRIBE => match msg.caps().first() {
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
            other => {
                dprintln!("netd: unknown request {other}");
                ipc::Message::new(u64::MAX)
            }
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}
