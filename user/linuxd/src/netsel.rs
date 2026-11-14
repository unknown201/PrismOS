//! Several networks per Linux program (VLAN proposal V4).
//!
//! A workload with `[[network]]` tables gives its program one netd endpoint per network.
//! procd hands them to linuxd before `EXEC` (`linux::NETWORKS`, keyed by the process's
//! kernel pid) with a table of `(name, address, prefix, gateway, flags)`; the program's
//! processes share that list (`fork` and `clone` inherit it), so nothing here is node-wide
//! and the same list fits a linuxd per program (ADR-018).
//!
//! The first network stays `Task::net` (DNS, `getsockname` of unbound sockets and moves see
//! it as before); with more than one, the destination picks the endpoint of a new
//! connection or UDP socket (prism-netcfg's route rules: the longest on-link prefix, else
//! the first network with a gateway, else `ENETUNREACH`), a bound address picks its own
//! network, and a wildcard listener is on the listen network only. Addresses from DHCP are
//! asked of netd when needed.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, net};
use prism_netcfg::route::{self, Iface};
use prism_rt::{cap, ipc};
use spin::Mutex;

use crate::linux::{EADDRNOTAVAIL, ENETUNREACH};
use crate::task::Task;

/// One of a program's networks.
pub struct Net {
    pub name: String,
    pub ep: CapSlot,
    /// As procd knew it at the start (`ip` 0: DHCP, asked of netd).
    pub iface: Iface,
}

/// A program's networks, shared by its processes.
pub struct Nets(pub Vec<Net>);

impl Drop for Nets {
    fn drop(&mut self) {
        for n in &self.0 {
            let _ = cap::delete(n.ep);
        }
    }
}

pub type Shared = Option<Arc<Nets>>;

/// Tables procd sent ahead of `EXEC`, by kernel pid.
static PENDING: Mutex<Vec<(u64, Vec<Net>)>> = Mutex::new(Vec::new());

/// `linux::NETWORKS` from procd: data[0] = kernel pid, data[1] = n, then per network
/// ip, prefix, gateway, flags; bytes = the names, NUL separated; caps = the endpoints.
pub fn add_pending(msg: &ipc::Reply) -> Result<(), &'static str> {
    let (kpid, n) = (msg.word(0), msg.word(1) as usize);
    let caps = msg.caps();
    if n == 0 || n > caps.len() {
        return Err("NETWORKS: one endpoint per network");
    }
    let mut names = [0u8; 400];
    let len = msg.bytes_at(2 + 4 * n, &mut names);
    let mut names = names[..len].split(|&b| b == 0).map(|b| String::from(core::str::from_utf8(b).unwrap_or("")));
    let mut list = Vec::new();
    for (i, &ep) in caps.iter().enumerate().take(n) {
        let w = |k| msg.word(2 + 4 * i + k);
        let iface = Iface { ip: w(0) as u32, prefix: w(1) as u8, gw: w(2) as u32, flags: w(3) as u32 };
        list.push(Net { name: names.next().unwrap_or_default(), ep, iface });
    }
    let mut p = PENDING.lock();
    // Never more than a few programs starting at once: an abandoned table goes.
    if p.len() >= 16 {
        let (_, old) = p.remove(0);
        drop(Nets(old));
    }
    match p.iter_mut().find(|(k, _)| *k == kpid) {
        Some((_, l)) => l.extend(list),
        None => p.push((kpid, list)),
    }
    Ok(())
}

/// The table for the process `EXEC` is starting (none for one network or none).
pub fn take_pending(kpid: u64) -> Shared {
    let mut p = PENDING.lock();
    let i = p.iter().position(|(k, _)| *k == kpid)?;
    let (_, list) = p.remove(i);
    if list.len() > 1 {
        Some(Arc::new(Nets(list)))
    } else {
        drop(Nets(list));
        None
    }
}

/// Each network's address now (DHCP ones from netd).
fn current(nets: &Nets) -> Vec<Iface> {
    nets.0
        .iter()
        .map(|n| {
            let mut i = n.iface;
            if i.ip == 0
                && let Ok(r) = ipc::Message::new(net::INFO).call(n.ep)
                && r.label() == 0
            {
                i.ip = r.word(1) as u32;
                i.prefix = r.word(2) as u8;
                i.gw = r.word(3) as u32;
            }
            i
        })
        .collect()
}

fn ep_at(nets: &Nets, i: Option<usize>) -> Result<Option<CapSlot>, i64> {
    i.map(|i| Some(nets.0[i].ep)).ok_or(ENETUNREACH)
}

/// The endpoint to reach `dst` from (connect, sendto): None with one network or none (the
/// caller uses `Task::net` as always).
pub fn pick(t: &Task, dst: u32) -> Result<Option<CapSlot>, i64> {
    let Some(nets) = t.nets.as_deref() else { return Ok(None) };
    if dst >> 24 == 127 {
        return Ok(None);
    }
    ep_at(nets, route::choose(&current(nets), dst))
}

/// The endpoint a socket bound to `ip` uses (0: a wildcard listener, on the listen network).
pub fn pick_bound(t: &Task, ip: u32) -> Result<Option<CapSlot>, i64> {
    let Some(nets) = t.nets.as_deref() else { return Ok(None) };
    if ip >> 24 == 127 {
        return Ok(None);
    }
    let now = current(nets);
    if ip == 0 {
        return ep_at(nets, route::listen_index(&now));
    }
    route::by_address(&now, ip).map(|i| Some(nets.0[i].ep)).ok_or(EADDRNOTAVAIL)
}

/// A new UDP socket's endpoint: its bound address's network, else the one its first
/// destination (`Task::route_hint`, taken) leaves on, else the listen network.
pub fn pick_udp(t: &mut Task, bound: u32) -> Result<Option<CapSlot>, i64> {
    let hint = core::mem::take(&mut t.route_hint);
    if bound == 0 && hint != 0 { pick(t, hint) } else { pick_bound(t, bound) }
}

/// The endpoint for the DNS servers: the default network's (the first with a gateway).
pub fn default_ep(t: &Task) -> Option<CapSlot> {
    let nets = t.nets.as_deref()?;
    route::default_index(&current(nets)).map(|i| nets.0[i].ep)
}

/// A copy of `ep` for a socket to own, when `ep` came from `pick*` (None otherwise).
pub fn handle(t: &Task, ep: CapSlot) -> Option<CapSlot> {
    t.nets.as_ref()?;
    cap::copy(0, ep, 0, Rights::SEND | Rights::GRANT).ok()
}
