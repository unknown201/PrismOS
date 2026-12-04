//! AF_NETLINK, NETLINK_ROUTE: the two dumps `getifaddrs` makes (RTM_GETLINK, RTM_GETADDR),
//! answered with the program's own interfaces: loopback and the interface of each network
//! its workload has (`net::interfaces`). Nothing of the node's other interfaces, of other
//! programs' networks or of the routing table is here, and nothing can be changed through
//! it: any other request is answered with NLMSG_ERROR (EOPNOTSUPP), multicast groups (link
//! and address change notices) are refused at bind, and other netlink protocols at socket.
//!
//! A socket is its own object (the queue of answers not yet read), shared by the
//! descriptors dup and fork make of it; there is no table of them.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

use spin::Mutex;

use crate::linux::*;
use crate::task::{Action, FdKind, Task, Wait};

pub const AF_NETLINK: u64 = 16;
const NETLINK_ROUTE: u64 = 0;
const EPOLLIN: u32 = 0x001;
const EPOLLOUT: u32 = 0x004;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_MULTI: u16 = 2;
const NLM_F_DUMP: u16 = 0x300;

const MSG_PEEK: u64 = 2;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;

/// Answers kept for a socket nobody reads (a dump is two datagrams).
const QUEUE_MAX: usize = 64;

/// One interface as the dumps describe it.
pub struct Interface {
    pub name: alloc::string::String,
    pub loopback: bool,
    pub mac: [u8; 6],
    /// 0: no address yet (a DHCP lease not taken).
    pub ip: u32,
    pub prefix: u8,
    pub link_up: bool,
}

#[derive(Default)]
struct Inner {
    queue: VecDeque<Vec<u8>>,
    waiters: crate::wake::Waiters,
}

pub struct Socket {
    /// The port id: its process's pid, as Linux gives a process's first netlink socket.
    pid: u32,
    inner: Mutex<Inner>,
}

impl core::fmt::Debug for Socket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "netlink:{}", self.pid)
    }
}

pub fn socket(t: &mut Task, stype: u64, proto: u64) -> Result<i64, i64> {
    // SOCK_RAW or SOCK_DGRAM (the same thing for netlink).
    if !matches!(stype & 0xFF, 2 | 3) {
        return Err(ESOCKTNOSUPPORT);
    }
    if proto != NETLINK_ROUTE {
        return Err(EPROTONOSUPPORT);
    }
    let mut flags = O_RDWR;
    if stype & 0x800 != 0 {
        flags |= O_NONBLOCK;
    }
    if stype & 0x8_0000 != 0 {
        flags |= O_CLOEXEC;
    }
    let s = Arc::new(Socket { pid: t.pid, inner: Mutex::new(Inner::default()) });
    Ok(t.alloc_fd(FdKind::Netlink(s), flags)? as i64)
}

/// poll(2) readiness (the caller is registered for the next answer).
pub fn ready(s: &Socket) -> u32 {
    let mut i = s.inner.lock();
    i.waiters.register();
    EPOLLOUT | if i.queue.is_empty() { 0 } else { EPOLLIN }
}

fn put(out: &mut Vec<u8>, v: &[u8]) {
    out.extend_from_slice(v);
}

/// An attribute (rtattr), padded to four bytes.
fn attr(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    put(out, &((4 + data.len()) as u16).to_le_bytes());
    put(out, &kind.to_le_bytes());
    put(out, data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// A message: its header (length filled in at the end), then what `body` appends.
fn message(out: &mut Vec<u8>, kind: u16, flags: u16, seq: u32, pid: u32, body: impl FnOnce(&mut Vec<u8>)) {
    let start = out.len();
    put(out, &0u32.to_le_bytes());
    put(out, &kind.to_le_bytes());
    put(out, &flags.to_le_bytes());
    put(out, &seq.to_le_bytes());
    put(out, &pid.to_le_bytes());
    body(out);
    let len = (out.len() - start) as u32;
    out[start..start + 4].copy_from_slice(&len.to_le_bytes());
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn name_z(name: &str) -> Vec<u8> {
    let mut n = name.as_bytes().to_vec();
    n.push(0);
    n
}

fn links(list: &[Interface], seq: u32, pid: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, iface) in list.iter().enumerate() {
        message(&mut out, RTM_NEWLINK, NLM_F_MULTI, seq, pid, |m| {
            // ifinfomsg: family, pad, type (ARPHRD_LOOPBACK 772, ARPHRD_ETHER 1), index,
            // flags (IFF_UP 1, BROADCAST 2, LOOPBACK 8, RUNNING 0x40, MULTICAST 0x1000,
            // LOWER_UP 0x10000), change mask.
            let up = if iface.link_up { 0x1_0040 } else { 0 };
            let flags: u32 = if iface.loopback { 1 | 8 | up } else { 1 | 2 | 0x1000 | up };
            put(m, &[0, 0]);
            put(m, &(if iface.loopback { 772u16 } else { 1 }).to_le_bytes());
            put(m, &(i as i32 + 1).to_le_bytes());
            put(m, &flags.to_le_bytes());
            put(m, &0u32.to_le_bytes());
            attr(m, 3, &name_z(&iface.name)); // IFLA_IFNAME
            attr(m, 4, &(if iface.loopback { 65536u32 } else { 1500 }).to_le_bytes()); // IFLA_MTU
            attr(m, 1, &iface.mac); // IFLA_ADDRESS
            attr(m, 2, &if iface.loopback { [0; 6] } else { [0xFF; 6] }); // IFLA_BROADCAST
            // IFLA_OPERSTATE: IF_OPER_UP 6, DOWN 2, UNKNOWN 0 (Linux's loopback says unknown).
            attr(m, 16, &[if iface.loopback { 0 } else if iface.link_up { 6 } else { 2 }]);
        });
    }
    out
}

fn addresses(list: &[Interface], seq: u32, pid: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, iface) in list.iter().enumerate() {
        if iface.ip == 0 {
            continue;
        }
        message(&mut out, RTM_NEWADDR, NLM_F_MULTI, seq, pid, |m| {
            // ifaddrmsg: family, prefix length, flags (IFA_F_PERMANENT), scope (host 254,
            // universe 0), index.
            put(m, &[2, iface.prefix, 0x80, if iface.loopback { 254 } else { 0 }]);
            put(m, &(i as u32 + 1).to_le_bytes());
            let ip = iface.ip.to_be_bytes();
            attr(m, 1, &ip); // IFA_ADDRESS
            attr(m, 2, &ip); // IFA_LOCAL
            if !iface.loopback && iface.prefix < 31 {
                let mask = if iface.prefix == 0 { 0 } else { u32::MAX << (32 - iface.prefix as u32) };
                attr(m, 4, &(iface.ip | !mask).to_be_bytes()); // IFA_BROADCAST
            }
            attr(m, 3, &name_z(&iface.name)); // IFA_LABEL
        });
    }
    out
}

/// The answers to the requests in `data` (one datagram may hold several).
fn answers(t: &Task, s: &Socket, data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 16 <= data.len() {
        let word = |o: usize| u32::from_le_bytes(data[at + o..at + o + 4].try_into().unwrap_or([0; 4]));
        let len = word(0) as usize;
        if len < 16 || at + len > data.len() {
            break;
        }
        let (kind, flags, seq) = (word(4) as u16, (word(4) >> 16) as u16, word(8));
        let dump = flags & NLM_F_REQUEST != 0 && flags & NLM_F_DUMP == NLM_F_DUMP;
        if dump && matches!(kind, RTM_GETLINK | RTM_GETADDR) {
            let list = crate::net::interfaces(t);
            let body = if kind == RTM_GETLINK { links(&list, seq, s.pid) } else { addresses(&list, seq, s.pid) };
            if !body.is_empty() {
                out.push(body);
            }
            let mut done = Vec::new();
            message(&mut done, NLMSG_DONE, NLM_F_MULTI, seq, s.pid, |m| put(m, &0i32.to_le_bytes()));
            out.push(done);
        } else {
            // Not answered here: the error and the request's header, as the kernel sends it.
            let mut e = Vec::new();
            message(&mut e, NLMSG_ERROR, 0, seq, s.pid, |m| {
                put(m, &(-EOPNOTSUPP as i32).to_le_bytes());
                put(m, &data[at..at + 16]);
            });
            out.push(e);
        }
        at += len.next_multiple_of(4);
    }
    out
}

fn send(t: &Task, s: &Socket, data: &[u8]) -> Result<i64, i64> {
    if data.len() < 16 {
        return Err(EINVAL);
    }
    let replies = answers(t, s, data);
    let woken = {
        let mut i = s.inner.lock();
        if i.queue.len() + replies.len() > QUEUE_MAX {
            return Err(ENOBUFS);
        }
        i.queue.extend(replies);
        i.waiters.wake()
    };
    crate::wake::kick_tasks_key(woken, crate::wake::KEY_ANY);
    Ok(data.len() as i64)
}

/// The next datagram into `bufs` (address, length); Ok(None): none waiting. The result is
/// (bytes copied or, with MSG_TRUNC asked, the datagram's length; was it cut short).
fn receive(t: &mut Task, s: &Socket, bufs: &[(u64, u64)], flags: u64) -> Result<Option<(i64, bool)>, i64> {
    let dgram = {
        let mut i = s.inner.lock();
        let Some(d) = (if flags & MSG_PEEK != 0 { i.queue.front().cloned() } else { i.queue.pop_front() }) else {
            i.waiters.register();
            return Ok(None);
        };
        d
    };
    let mut copied = 0usize;
    for &(base, len) in bufs {
        let n = (len as usize).min(dgram.len() - copied);
        if n > 0 {
            t.mm.write_bytes(base, &dgram[copied..copied + n])?;
            copied += n;
        }
    }
    let cut = copied < dgram.len();
    Ok(Some((if flags & MSG_TRUNC != 0 { dgram.len() } else { copied } as i64, cut)))
}

/// sockaddr_nl: family, pad, port id, groups (12 bytes).
fn write_name(t: &mut Task, addr: u64, lenp: u64, pid: u32) -> Result<(), i64> {
    if addr == 0 {
        return Ok(());
    }
    let room = if lenp != 0 { t.mm.read_u64(lenp)? as u32 as usize } else { 12 };
    let mut sa = [0u8; 12];
    sa[0..2].copy_from_slice(&(AF_NETLINK as u16).to_le_bytes());
    sa[4..8].copy_from_slice(&pid.to_le_bytes());
    t.mm.write_bytes(addr, &sa[..room.min(12)])?;
    if lenp != 0 {
        t.mm.write_u32(lenp, 12)?;
    }
    Ok(())
}

fn wait_or_again(t: &Task, fd: u64, flags: u64) -> Action {
    if flags & MSG_DONTWAIT != 0 || t.fd(fd).map(|f| f.flags() & O_NONBLOCK != 0).unwrap_or(true) {
        Action::Ret(-EAGAIN)
    } else {
        Action::Park(Wait::Socket { deadline: None })
    }
}

pub fn read(t: &mut Task, s: &Socket, fd: u64, buf: u64, len: u64) -> Action {
    match receive(t, s, &[(buf, len)], 0) {
        Ok(Some((n, _))) => Action::Ret(n),
        Ok(None) => wait_or_again(t, fd, 0),
        Err(e) => Action::Ret(-e),
    }
}

pub fn write(t: &Task, s: &Socket, data: &[u8]) -> Result<i64, i64> {
    send(t, s, data)
}

/// The socket calls on a netlink socket.
pub fn syscall(t: &mut Task, s: &Arc<Socket>, nr: u64, a: [u64; 6]) -> Action {
    let r: Result<i64, i64> = match nr {
        SYS_BIND => (|| {
            let sa = t.mm.slice(a[1], a[2].min(12))?;
            if sa.len() < 12 || u16::from_le_bytes([sa[0], sa[1]]) as u64 != AF_NETLINK {
                return Err(EINVAL);
            }
            // Groups: notices of link and address changes, which are not sent here.
            if u32::from_le_bytes([sa[8], sa[9], sa[10], sa[11]]) != 0 {
                return Err(EOPNOTSUPP);
            }
            Ok(0)
        })(),
        SYS_GETSOCKNAME => write_name(t, a[1], a[2], s.pid).map(|_| 0),
        SYS_SENDTO => match t.mm.slice(a[1], a[2]) {
            Ok(data) => {
                let data = data.to_vec();
                send(t, s, &data)
            }
            Err(e) => Err(e),
        },
        SYS_SENDMSG => crate::net::msghdr_iov(t, a[1]).and_then(|iov| {
            let mut data = Vec::new();
            for (base, len) in iov {
                data.extend_from_slice(t.mm.slice(base, len)?);
            }
            send(t, s, &data)
        }),
        SYS_RECVFROM => match receive(t, s, &[(a[1], a[2])], a[3]) {
            // The sender is the kernel: port id 0.
            Ok(Some((n, _))) => write_name(t, a[4], a[5], 0).map(|_| n),
            Ok(None) => return wait_or_again(t, a[0], a[3]),
            Err(e) => Err(e),
        },
        SYS_RECVMSG => match crate::net::msghdr_iov(t, a[1]).and_then(|iov| receive(t, s, &iov, a[2])) {
            Ok(Some((n, cut))) => (|| {
                // msghdr: name (0), its length (8), iov (16, 24), control (32), its length
                // (40), flags (48).
                let name = t.mm.read_u64(a[1])?;
                if name != 0 {
                    write_name(t, name, a[1] + 8, 0)?;
                }
                t.mm.write_u64(a[1] + 40, 0)?;
                t.mm.write_u32(a[1] + 48, if cut { MSG_TRUNC as u32 } else { 0 })?;
                Ok(n)
            })(),
            Ok(None) => return wait_or_again(t, a[0], a[2]),
            Err(e) => Err(e),
        },
        // SO_RCVBUF, SO_SNDBUF and the like: taken, they change nothing here. Reading
        // options, connecting, listening: not for this socket.
        SYS_SETSOCKOPT if a[1] == 1 && matches!(a[2], 7 | 8 | 32 | 33) => Ok(0),
        SYS_SHUTDOWN => Ok(0),
        _ => Err(EOPNOTSUPP),
    };
    Action::Ret(match r {
        Ok(v) => v,
        Err(e) => -e,
    })
}
