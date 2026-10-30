//! `netd`: the PrismOS network service (ADR-008, ADR-014).
//!
//! Threads: the server loop (this one) answers the `prism_abi::net` protocol on `ARG0`;
//! the poll thread waits on a notification fed by the NIC's MSI-X vector, kernel timers
//! and kicks from the server, and runs smoltcp.

#![no_std]
#![no_main]

extern crate alloc;

mod pci;
mod virtio;

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use prism_abi::net::{self, FABRIC_PORT};
use prism_abi::{CapSlot, Rights, slots};
use prism_rt::{cap, dprintln, ipc, sys, thread};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::{dhcpv4, udp};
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

struct Stack {
    nic: Option<virtio::Nic>,
    iface: Option<Interface>,
    sockets: Option<SocketSet<'static>>,
    dhcp: Option<SocketHandle>,
    udp: Option<SocketHandle>,
    ip: Option<Ipv4Cidr>,
    gateway: Option<Ipv4Address>,
    dhcp_done: bool,
    inbound: VecDeque<Datagram>,
    subscribers: Vec<CapSlot>,
    started_ms: u64,
}

static STACK: Mutex<Stack> = Mutex::new(Stack {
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
    let Stack { nic, iface, sockets, dhcp, udp, ip, gateway, dhcp_done, inbound, subscribers, started_ms } = st;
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
        let mut pongs: Vec<(IpEndpoint, Vec<u8>)> = Vec::new();
        while let Ok((data, meta)) = sock.recv() {
            let IpAddress::Ipv4(src) = meta.endpoint.addr;
            let src_ip = u32::from_be_bytes(src.octets());
            if data.len() >= 4 && &data[..4] == b"PING" {
                let mut reply = data.to_vec();
                reply[..4].copy_from_slice(b"PONG");
                pongs.push((meta.endpoint, reply));
                continue;
            }
            inbound.push_back(Datagram {
                src_ip,
                src_port: meta.endpoint.port,
                data: data.to_vec(),
            });
            pushed = true;
        }
        for (ep, reply) in pongs {
            let _ = sock.send_slice(&reply, ep);
        }
        if pushed {
            for s in subscribers.iter() {
                let _ = ipc::signal(*s, 1);
            }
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
            net::SUBSCRIBE => {
                let n = ipc::notification_create().expect("subscriber notification");
                let mine = cap::copy(0, n, 0, Rights::SEND).expect("copy");
                STACK.lock().subscribers.push(mine);
                ipc::Message::new(0).cap(n)
            }
            other => {
                dprintln!("netd: unknown request {other}");
                ipc::Message::new(u64::MAX)
            }
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}
