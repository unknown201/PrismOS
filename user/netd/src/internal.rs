//! The cluster's internal network (gateway proposal G2).
//!
//! A workload whose manifest says `network = "internal"` gets an interface that never
//! appears on the LAN: its address is `100.64.<hi>.<lo>/16` from its service principal's id,
//! its MAC is made from the same id, and its frames never go to the NIC. netd routes them:
//!
//! - **At the source**, a frame must be the interface's own: its sender MAC, and its IPv4
//!   source (or ARP sender) address. Anything else is dropped, so a workload cannot speak
//!   for another's address. Every frame is then stamped with the interface's principal.
//! - **On this node**, frames go to the internal interfaces they are for.
//! - **To other nodes**, frames travel to their netd as UDP datagrams on port 7701 of the
//!   node's address, sealed with a key derived from the cluster secret (init gives it:
//!   `net::SET_KEY`): `PRIN | boot:u32 | counter:u64 | ChaCha20-Poly1305(principal:u32 |
//!   frame) | tag`, the 16-byte header authenticated. Unknown and broadcast destinations go
//!   to every node (a LAN broadcast); netd learns which node holds each MAC from what
//!   arrives. Each sender has a replay window, and boots a sender moved on from are refused.
//!   Without a key frames stay on their node.
//! - **At the destination**, the principal travels with the frame: netd learns which
//!   principal holds each internal address (`net::TCP_PEER` tells a server who connected),
//!   and an interface that admits only some principals (`accept`) drops TCP connection
//!   requests and UDP from any other.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use prism_rt::{dprintln, sys};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::time::Instant;
use smoltcp::wire::Ipv4Address;

const MAGIC: &[u8; 4] = b"PRIN";
const HEADER: usize = 16;
const TAG: usize = 16;
/// Largest frame on an internal interface: what fits a sealed datagram in a 1500-byte LAN
/// packet (IP 20, UDP 8, header 16, principal 4, tag 16).
pub const MTU: usize = 1500 - 20 - 8 - HEADER - 4 - TAG;
/// Frames waiting for an internal interface.
const RX_QUEUE: usize = 256;
/// A learned MAC location is forgotten after this long without a frame.
const MAC_TTL_MS: u64 = 300_000;
/// A refused principal is reported at most this often per interface.
const REPORT_MS: u64 = 30_000;

/// An internal interface's address for a principal: 100.64.<hi>.<lo>.
pub fn address(principal: u32) -> Ipv4Address {
    Ipv4Address::new(100, 64, (principal >> 8) as u8, principal as u8)
}

/// Its MAC: locally administered, `02:49:4e` ("IN") and the principal.
pub fn mac(principal: u32) -> [u8; 6] {
    let p = principal.to_be_bytes();
    [0x02, 0x49, 0x4e, p[1], p[2], p[3]]
}

/// What makes a workload interface internal.
pub struct Internal {
    pub principal: u32,
    /// Principals whose connections it accepts (empty: any on the internal network).
    pub accept: Vec<u32>,
    /// Frames it sent, for `route`.
    pub out: Vec<Vec<u8>>,
    /// When each refused principal was last reported.
    reported: Vec<(u32, u64)>,
}

impl Internal {
    pub fn new(principal: u32, accept: Vec<u32>) -> Internal {
        Internal { principal, accept, out: Vec::new(), reported: Vec::new() }
    }
}

/// The internal network's state in netd: the sealing key, where MACs are, who holds which
/// address, and each sender's replay window.
#[derive(Default)]
pub struct Fabric {
    key: Option<ChaCha20Poly1305>,
    boot: u32,
    counter: u64,
    /// (MAC, node address, last seen ms)
    macs: Vec<([u8; 6], u32, u64)>,
    /// Internal address -> principal, from stamped frames.
    pub peers: BTreeMap<u32, u32>,
    /// Per sending node: (address, its boot, highest counter, window bits, retired boots).
    replay: Vec<(u32, u32, u64, u64, Vec<u32>)>,
}

impl Fabric {
    pub fn set_key(&mut self, secret: &[u8]) {
        if secret.is_empty() {
            self.key = None;
            return;
        }
        let k = blake3::derive_key("PrismOS internal network v1", secret);
        self.key = Some(ChaCha20Poly1305::new((&k).into()));
        // A boot of our own: counters never repeat under the key across restarts.
        let mut h = blake3::Hasher::new();
        // SAFETY: rdtsc has no preconditions.
        h.update(&unsafe { core::arch::x86_64::_rdtsc() }.to_le_bytes());
        h.update(&sys::uptime_us().to_le_bytes());
        self.boot = u32::from_le_bytes(h.finalize().as_bytes()[..4].try_into().unwrap());
        self.counter = 0;
    }

    pub fn keyed(&self) -> bool {
        self.key.is_some()
    }

    /// A frame for other nodes: (destination address or broadcast, the datagram).
    pub fn seal(&mut self, principal: u32, frame: &[u8]) -> Option<(u32, Vec<u8>)> {
        let key = self.key.as_ref()?;
        self.counter += 1;
        let mut d = Vec::with_capacity(HEADER + 4 + frame.len() + TAG);
        d.extend_from_slice(MAGIC);
        d.extend_from_slice(&self.boot.to_le_bytes());
        d.extend_from_slice(&self.counter.to_le_bytes());
        d.extend_from_slice(&principal.to_le_bytes());
        d.extend_from_slice(frame);
        let nonce = nonce(self.boot, self.counter);
        let (head, body) = d.split_at_mut(HEADER);
        let tag = key.encrypt_in_place_detached(Nonce::from_slice(&nonce), head, body).ok()?;
        d.extend_from_slice(&tag);
        let dst = [frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]];
        let now = sys::uptime_ms();
        let to = if dst[0] & 1 != 0 { u32::MAX } else { self.macs.iter().find(|m| m.0 == dst && now < m.2 + MAC_TTL_MS).map_or(u32::MAX, |m| m.1) };
        Some((to, d))
    }

    /// A datagram from node `from`: (principal, frame), if it is sealed with the cluster's
    /// key and not a replay.
    pub fn open(&mut self, from: u32, data: &[u8]) -> Option<(u32, Vec<u8>)> {
        let key = self.key.as_ref()?;
        if data.len() < HEADER + 4 + 14 + TAG || &data[..4] != MAGIC {
            return None;
        }
        let boot = u32::from_le_bytes(data[4..8].try_into().ok()?);
        let counter = u64::from_le_bytes(data[8..16].try_into().ok()?);
        let tag_at = data.len() - TAG;
        let mut body = data[HEADER..tag_at].to_vec();
        key.decrypt_in_place_detached(Nonce::from_slice(&nonce(boot, counter)), &data[..HEADER], &mut body, Tag::from_slice(&data[tag_at..])).ok()?;
        if !self.fresh(from, boot, counter) {
            return None;
        }
        let principal = u32::from_le_bytes(body[..4].try_into().ok()?);
        let frame = body[4..].to_vec();
        // Where this MAC lives now.
        let src = [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]];
        let now = sys::uptime_ms();
        match self.macs.iter_mut().find(|m| m.0 == src) {
            Some(m) => *m = (src, from, now),
            None => self.macs.push((src, from, now)),
        }
        self.macs.retain(|m| now < m.2 + MAC_TTL_MS);
        Some((principal, frame))
    }

    /// The replay window: a 64-counter window per sender, and its earlier boots refused.
    fn fresh(&mut self, from: u32, boot: u32, counter: u64) -> bool {
        let i = match self.replay.iter().position(|r| r.0 == from) {
            Some(i) => i,
            None => {
                self.replay.push((from, boot, counter, 1, Vec::new()));
                return true;
            }
        };
        let r = &mut self.replay[i];
        if r.1 != boot {
            if r.4.contains(&boot) {
                return false;
            }
            // A new boot of that node: the old one never counts again.
            r.4.push(r.1);
            if r.4.len() > 8 {
                r.4.remove(0);
            }
            *r = (from, boot, counter, 1, core::mem::take(&mut r.4));
            return true;
        }
        if counter > r.2 {
            let shift = counter - r.2;
            r.3 = if shift >= 64 { 1 } else { (r.3 << shift) | 1 };
            r.2 = counter;
            return true;
        }
        let back = r.2 - counter;
        if back >= 64 || r.3 & (1 << back) != 0 {
            return false;
        }
        r.3 |= 1 << back;
        true
    }

    /// A MAC now on this node (an interface came here): no longer elsewhere.
    pub fn forget_mac(&mut self, mac: [u8; 6]) {
        self.macs.retain(|m| m.0 != mac);
    }

    /// Who holds `ip` on the internal network (0: nobody known).
    pub fn principal_of(&self, ip: u32) -> u32 {
        self.peers.get(&ip).copied().unwrap_or(0)
    }

    /// Learns the sender's address from a stamped frame.
    fn learn(&mut self, principal: u32, frame: &[u8]) {
        if let Some(ip) = source_ip(frame) {
            self.peers.insert(ip, principal);
        }
    }
}

fn nonce(boot: u32, counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(&boot.to_le_bytes());
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

/// The sender's IPv4 address of an IPv4 or ARP frame.
fn source_ip(f: &[u8]) -> Option<u32> {
    match (f.get(12)?, f.get(13)?) {
        (0x08, 0x00) => Some(u32::from_be_bytes(f.get(26..30)?.try_into().ok()?)),
        (0x08, 0x06) => Some(u32::from_be_bytes(f.get(28..32)?.try_into().ok()?)),
        _ => None,
    }
}

/// Whether a frame an internal interface sent is its own: its MAC, and its address as the
/// IPv4 source or ARP sender. IPv6 and other kinds are not carried.
pub fn own_frame(f: &[u8], mac: [u8; 6], ip: u32) -> bool {
    if f.len() < 14 || f[6..12] != mac {
        return false;
    }
    match (f[12], f[13]) {
        (0x08, 0x00) | (0x08, 0x06) => source_ip(f) == Some(ip) && (f[12..14] != [0x08, 0x06] || f.get(22..28) == Some(&mac[..])),
        _ => false,
    }
}

/// Whether interface `to` (its address, its accept list) takes this frame from `principal`:
/// connection requests (a TCP SYN without ACK) and UDP only from accepted principals.
fn admits(f: &[u8], ip: u32, accept: &[u32], principal: u32) -> bool {
    if accept.is_empty() || accept.contains(&principal) || f.len() < 34 || f[12..14] != [0x08, 0x00] {
        return true;
    }
    let ihl = ((f[14] & 0x0f) as usize) * 4;
    let dst = u32::from_be_bytes(f[30..34].try_into().unwrap());
    if dst != ip {
        return true;
    }
    match f[23] {
        6 => {
            let flags = f.get(14 + ihl + 13).copied().unwrap_or(0);
            !(flags & 0x02 != 0 && flags & 0x10 == 0)
        }
        17 => false,
        _ => true,
    }
}

/// An internal interface as `deliver` sees it: its name, MAC, address, what makes it
/// internal, and its receive queue.
pub type Target<'a> = (&'a str, [u8; 6], u32, &'a mut Internal, &'a mut VecDeque<Vec<u8>>);

/// Delivers a stamped frame to this node's internal interfaces it is for (all of them for a
/// broadcast, except the sender). Returns whether any took it.
pub fn deliver(fab: &mut Fabric, targets: &mut [Target<'_>], from_mac: [u8; 6], principal: u32, frame: &[u8]) -> bool {
    if crate::loopback::contains_localhost(frame) { return false; }
    fab.learn(principal, frame);
    let dst = &frame[..6];
    let group = dst[0] & 1 != 0;
    let mut any = false;
    let now = sys::uptime_ms();
    for (name, mac, ip, int, rx) in targets.iter_mut() {
        if !(group && *mac != from_mac || dst == &mac[..]) {
            continue;
        }
        if !admits(frame, *ip, &int.accept, principal) {
            if !int.reported.iter().any(|(p, at)| *p == principal && now < at + REPORT_MS) {
                int.reported.retain(|(p, _)| *p != principal);
                int.reported.push((principal, now));
                dprintln!("netd: {name}: refused a connection from principal {principal} (it admits {:?})", int.accept);
            }
            continue;
        }
        if rx.len() >= RX_QUEUE {
            rx.pop_front();
        }
        rx.push_back(frame.to_vec());
        any = true;
    }
    any
}

// --- the device smoltcp sees ------------------------------------------------------------

/// An internal interface: frames from its queue; what it sends goes to its `out` list.
pub struct Device<'a> {
    pub rx: &'a mut VecDeque<Vec<u8>>,
    pub out: &'a mut Vec<Vec<u8>>,
}

pub struct Rx(Vec<u8>);

pub struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl phy::Device for Device<'_> {
    type RxToken<'b>
        = Rx
    where
        Self: 'b;
    type TxToken<'b>
        = Tx<'b>
    where
        Self: 'b;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ethernet;
        c.max_transmission_unit = MTU;
        c.max_burst_size = Some(8);
        c
    }

    fn receive(&mut self, _t: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let f = self.rx.pop_front()?;
        Some((Rx(f), Tx(self.out)))
    }

    fn transmit(&mut self, _t: Instant) -> Option<Self::TxToken<'_>> {
        Some(Tx(self.out))
    }
}

impl phy::RxToken for Rx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut frame = vec![0u8; len];
        let r = f(&mut frame);
        self.0.push(frame);
        r
    }
}

/// A gratuitous ARP for an internal interface (it came up or moved here): the other nodes
/// learn where its MAC is.
pub fn garp(mac: [u8; 6], ip: Ipv4Address) -> Vec<u8> {
    let ip = ip.octets();
    let mut b = vec![0u8; 42];
    b[..6].fill(0xff);
    b[6..12].copy_from_slice(&mac);
    b[12..14].copy_from_slice(&[0x08, 0x06]);
    b[14..22].copy_from_slice(&[0, 1, 0x08, 0, 6, 4, 0, 1]);
    b[22..28].copy_from_slice(&mac);
    b[28..32].copy_from_slice(&ip);
    b[38..42].copy_from_slice(&ip);
    b
}
