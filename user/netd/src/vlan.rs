//! 802.1Q interfaces (VLAN proposal V2).
//!
//! A workload interface may be on a VLAN (`VIF_UP` mode bits 16..27, 0 = untagged). Every
//! frame is classified where it enters netd:
//!
//! - from the NIC: untagged frames go where they always went (the node's stack and the
//!   untagged interfaces); a frame tagged `V` loses its tag and goes only to the interfaces
//!   on `V` (by destination MAC, broadcasts to all of them); a frame for a VLAN no interface
//!   here is on, and double-tagged or QinQ frames, are dropped. The node's stack only ever
//!   sees untagged frames.
//! - between interfaces of this node: a VLAN interface's frames are looped tagged, so they
//!   reach only interfaces on the same VLAN (never the node, never another VLAN): netd is
//!   not a router.
//! - to the NIC: a VLAN interface's frames (and its gratuitous ARPs) get the tag inserted.
//!
//! The tag is a property of the interface procd brought up; a workload never builds frames,
//! so it can neither pick nor forge one.

use crate::{VIF_RX_QUEUE, Vif, virtio};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use prism_abi::net;
use prism_netcfg::vlan::{self as q, Class};

/// `VIF_UP`'s mode word without its VLAN bits, and the VLAN (0: untagged).
pub fn split_mode(mode: u64) -> Result<(u64, u16), &'static str> {
    let vid = ((mode & net::VIF_VLAN_MASK) >> net::VIF_VLAN_SHIFT) as u16;
    if vid > q::MAX_VID {
        return Err("bad VLAN id");
    }
    let mode = mode & !net::VIF_VLAN_MASK;
    if vid != 0 && mode & !net::VIF_PAUSED == net::VIF_INTERNAL {
        return Err("an internal interface is on no VLAN");
    }
    Ok((mode, vid))
}

/// Whether this interface takes frames of this VLAN from the LAN side.
fn takes(v: &Vif, vlan: u16) -> bool {
    !v.paused && v.internal.is_none() && v.vlan == vlan
}

fn push(rx: &mut VecDeque<Vec<u8>>, f: Vec<u8>, evict: bool) {
    if rx.len() >= VIF_RX_QUEUE {
        if !evict {
            return;
        }
        rx.pop_front();
    }
    rx.push_back(f);
}

/// What became of a frame from the NIC.
pub enum Rx {
    /// The node's stack takes it as it is.
    Node,
    /// The node's stack takes this copy (a priority tag removed).
    NodeOwned(Vec<u8>),
    /// Given to interfaces only, or dropped.
    Taken,
}

/// A frame from the NIC: copies to the interfaces it is for. A unicast frame for an
/// interface is theirs alone; untagged broadcasts reach the node too.
pub fn from_wire(frame: &[u8], vifs: &mut [Vif]) -> Rx {
    match q::classify(frame) {
        Class::Untagged => {
            if wire_to_vifs(frame, vifs, 0) { Rx::Taken } else { Rx::Node }
        }
        Class::Priority => match q::strip(frame) {
            Some(f) if !wire_to_vifs(&f, vifs, 0) => Rx::NodeOwned(f),
            _ => Rx::Taken,
        },
        Class::Tagged(vid) => {
            if vifs.iter().any(|v| takes(v, vid))
                && let Some(f) = q::strip(frame)
            {
                wire_to_vifs(&f, vifs, vid);
            }
            Rx::Taken
        }
        Class::Drop => Rx::Taken,
    }
}

/// Copies of an untagged frame for the interfaces on `vlan` it is for; true when it was
/// unicast to one of them.
fn wire_to_vifs(frame: &[u8], vifs: &mut [Vif], vlan: u16) -> bool {
    if frame.len() < 14 {
        return false;
    }
    let group = frame[0] & 1 != 0;
    let mut theirs = false;
    for v in vifs.iter_mut().filter(|v| takes(v, vlan)) {
        if group || v.net.mac[..] == frame[..6] {
            push(&mut v.rx, frame.to_vec(), true);
            theirs = !group;
        }
    }
    theirs
}

/// A frame an interface on `vlan` sent, as it is looped to the others here: tagged when
/// on a VLAN, so `deliver_looped` keeps it inside that VLAN.
pub fn looped(frame: Vec<u8>, vlan: u16) -> Option<Vec<u8>> {
    if vlan == 0 { Some(frame) } else { q::insert(&frame, vlan) }
}

/// Transmit an untagged frame of an interface on `vlan` (tagged on the wire).
pub fn send(nic: &mut virtio::Nic, frame: &[u8], vlan: u16) -> bool {
    if vlan == 0 {
        return nic.tx_send(frame.len(), |b| b.copy_from_slice(frame));
    }
    if frame.len() < 14 {
        return false;
    }
    nic.tx_send(frame.len() + q::TAG_LEN, |b| {
        if q::insert_into(frame, vlan, b).is_none() {
            b.fill(0);
        }
    })
}

/// Hand frames sent by one interface of this node to the others they are for: untagged
/// frames to the node and the untagged interfaces, tagged ones (untagged again) to the
/// interfaces on that VLAN only. Returns whether there were any.
pub fn deliver_looped(looped: &mut Vec<Vec<u8>>, node_mac: [u8; 6], node_rx: &mut VecDeque<Vec<u8>>, vifs: &mut [Vif]) -> bool {
    let any = !looped.is_empty();
    for f in looped.drain(..) {
        let (f, vlan) = match q::classify(&f) {
            Class::Untagged => (f, 0),
            Class::Tagged(vid) => match q::strip(&f) {
                Some(s) => (s, vid),
                None => continue,
            },
            Class::Priority | Class::Drop => continue,
        };
        let (dst, src) = (&f[..6], &f[6..12]);
        let group = dst[0] & 1 != 0;
        if vlan == 0 && ((group && src != node_mac) || dst == node_mac) {
            node_rx.push_back(f.clone());
        }
        for v in vifs.iter_mut().filter(|v| takes(v, vlan)) {
            if (group && src != v.net.mac) || dst == v.net.mac {
                push(&mut v.rx, f.clone(), false);
            }
        }
    }
    any
}

/// A gratuitous ARP for `ip` from `mac` (60 bytes, untagged).
pub fn garp(mac: [u8; 6], ip: [u8; 4]) -> [u8; 60] {
    let mut b = [0u8; 60];
    b[..6].fill(0xff);
    b[6..12].copy_from_slice(&mac);
    b[12..14].copy_from_slice(&[0x08, 0x06]);
    b[14..22].copy_from_slice(&[0, 1, 0x08, 0, 6, 4, 0, 1]);
    b[22..28].copy_from_slice(&mac);
    b[28..32].copy_from_slice(&ip);
    b[38..42].copy_from_slice(&ip);
    b
}
