//! Named AF_UNIX stream sockets. Like /dev/shm, names are local to an authd
//! principal. File descriptors share socket state across dup/fork; the transport
//! reuses local.rs pairs and their readiness notification.

use crate::linux::*;
use crate::local;
use crate::task::{Action, FdKind, Task, Wait};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

const NONBLOCK: u64 = 0x800;
const CLOEXEC: u64 = 0x8_0000;
pub const BUFFER: usize = 1 << 20;
static NEXT_ID: AtomicU64 = AtomicU64::new(0x20_0000);
static NAMES: Mutex<Vec<Name>> = Mutex::new(Vec::new());

#[derive(Clone, Debug)]
struct Address {
    abstract_: bool,
    key: Vec<u8>,
    raw: Vec<u8>,
}
struct Name {
    owner: u32,
    address: Address,
    inode: u64,
    mode: u32,
    socket: Weak<Socket>,
}

#[derive(Debug)]
struct End(local::EndRef);
impl Drop for End {
    fn drop(&mut self) {
        local::release(self.0.0, self.0.1);
    }
}

#[derive(Debug)]
enum Phase {
    Idle,
    Listening {
        backlog: usize,
        pending: VecDeque<Arc<Socket>>,
    },
    Connected {
        end: End,
        peer: Vec<u8>,
        pid: u32,
    },
}
#[derive(Debug)]
struct State {
    address: Option<Address>,
    phase: Phase,
    send: usize,
    recv: usize,
    reuse: bool,
    keepalive: bool,
    nonblocking: bool,
}

#[derive(Debug)]
pub struct Socket {
    pub id: u64,
    owner: u32,
    pid: u32,
    state: Mutex<State>,
}

impl Socket {
    /// For a connected socket: (messages, bytes) waiting to be read and whether the peer
    /// is open (a diagnostic for a parked reader).
    pub fn queued(&self) -> Option<(usize, usize, bool)> {
        match &self.state.lock().phase {
            Phase::Connected { end, .. } => local::queued(end.0.0, end.0.1),
            _ => None,
        }
    }

    fn new(owner: u32, pid: u32, nonblocking: bool) -> Self {
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            owner,
            pid,
            state: Mutex::new(State {
                address: None,
                phase: Phase::Idle,
                send: BUFFER,
                recv: BUFFER,
                reuse: false,
                keepalive: false,
                nonblocking,
            }),
        }
    }
    pub fn end(&self) -> Result<local::EndRef, i64> {
        match &self.state.lock().phase {
            Phase::Connected { end, .. } => Ok(end.0),
            _ => Err(ENOTCONN),
        }
    }
    pub fn ready(&self) -> u32 {
        match &self.state.lock().phase {
            Phase::Idle => 0x004 | 0x010,
            Phase::Listening { pending, .. } => {
                if pending.is_empty() {
                    0
                } else {
                    0x001
                }
            }
            Phase::Connected { end, .. } => local::ready(end.0.0, end.0.1),
        }
    }
    pub fn nonblocking(&self) -> bool {
        self.state.lock().nonblocking
    }
    pub fn set_nonblocking(&self, on: bool) {
        self.state.lock().nonblocking = on;
    }
}
impl Drop for Socket {
    fn drop(&mut self) {
        // Pathname socket files survive close until unlink; abstract names do not.
        NAMES
            .lock()
            .retain(|name| !name.address.abstract_ || name.inode != self.id);
        crate::kick();
    }
}

pub fn canonical(t: &Task, path: &str) -> String {
    let path = if path.starts_with('/') {
        String::from(path)
    } else {
        alloc::format!("{}/{}", t.vfs.path_of(t.cwd), path)
    };
    normalize(&path)
}
pub fn normalize(path: &str) -> String {
    let mut parts = Vec::new();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    alloc::format!("/{}", parts.join("/"))
}

fn address(t: &mut Task, pointer: u64, len: u64, autobind: Option<u64>) -> Result<Address, i64> {
    if !(2..=110).contains(&len) {
        return Err(EINVAL);
    }
    let data = t.mm.slice(pointer, len)?;
    if data[..2] != [1, 0] {
        return Err(EAFNOSUPPORT);
    }
    let bytes = &data[2..];
    if bytes.is_empty() {
        let id = autobind.ok_or(EINVAL)?;
        let mut raw = alloc::vec![0];
        raw.extend_from_slice(alloc::format!("prism-{id:x}").as_bytes());
        return Ok(Address {
            abstract_: true,
            key: raw.clone(),
            raw,
        });
    }
    if bytes[0] == 0 {
        return Ok(Address {
            abstract_: true,
            key: bytes.to_vec(),
            raw: bytes.to_vec(),
        });
    }
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    if end >= 108 {
        return Err(36);
    }
    let path = core::str::from_utf8(&bytes[..end]).map_err(|_| EINVAL)?;
    let mut raw = bytes[..end].to_vec();
    raw.push(0);
    Ok(Address {
        abstract_: false,
        key: canonical(t, path).into_bytes(),
        raw,
    })
}

fn socket_of(t: &Task, fd: u64) -> Result<Arc<Socket>, i64> {
    match &t.fd(fd)?.kind {
        FdKind::Unix(socket) => Ok(socket.clone()),
        _ => Err(ENOTSOCK),
    }
}
fn fl(ty: u64) -> u32 {
    (if ty & NONBLOCK != 0 { O_NONBLOCK } else { 0 })
        | (if ty & CLOEXEC != 0 { O_CLOEXEC } else { 0 })
}

pub fn socket(t: &mut Task, ty: u64, protocol: u64) -> Result<i64, i64> {
    if ty & 0xff != 1 || protocol != 0 {
        return Err(EPROTONOSUPPORT);
    }
    if ty & !(0xff | NONBLOCK | CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    let socket = Arc::new(Socket::new(
        prism_abi::auth::principal_of(t.owner),
        t.pid,
        ty & NONBLOCK != 0,
    ));
    Ok(t.alloc_fd(FdKind::Unix(socket), fl(ty) | O_RDWR)? as i64)
}

pub fn bind(t: &mut Task, fd: u64, pointer: u64, len: u64) -> Result<i64, i64> {
    let socket = socket_of(t, fd)?;
    let addr = address(t, pointer, len, Some(socket.id))?;
    let mut state = socket.state.lock();
    if state.address.is_some() || !matches!(state.phase, Phase::Idle) {
        return Err(EINVAL);
    }
    if !addr.abstract_ {
        let path = core::str::from_utf8(&addr.key).map_err(|_| EINVAL)?;
        let (parent, _, node) = t.vfs.resolve(crate::vfs::ROOT, path, false)?;
        if !t.vfs.nodes[parent].is_dir() {
            return Err(ENOTDIR);
        }
        if node.is_some() || crate::shm::name(path)?.is_some() {
            return Err(EADDRINUSE);
        }
    }
    let mut names = NAMES.lock();
    names.retain(|n| !n.address.abstract_ || n.socket.strong_count() != 0);
    if names.iter().any(|n| {
        n.owner == socket.owner
            && n.address.abstract_ == addr.abstract_
            && n.address.key == addr.key
    }) {
        return Err(EADDRINUSE);
    }
    names.push(Name {
        owner: socket.owner,
        address: addr.clone(),
        inode: socket.id,
        mode: 0o777 & !t.umask,
        socket: Arc::downgrade(&socket),
    });
    state.address = Some(addr);
    Ok(0)
}

pub fn listen(t: &Task, fd: u64, backlog: u64) -> Result<i64, i64> {
    let socket = socket_of(t, fd)?;
    let mut state = socket.state.lock();
    if state.address.is_none() {
        return Err(EINVAL);
    }
    let limit = (backlog as i32).clamp(1, 4096) as usize;
    match &mut state.phase {
        Phase::Idle => {
            state.phase = Phase::Listening {
                backlog: limit,
                pending: VecDeque::new(),
            }
        }
        Phase::Listening { backlog, .. } => *backlog = limit,
        Phase::Connected { .. } => return Err(EINVAL),
    }
    Ok(0)
}

pub fn connect(t: &mut Task, fd: u64, pointer: u64, len: u64) -> Action {
    let result = (|| {
        let client = socket_of(t, fd)?;
        let addr = address(t, pointer, len, None)?;
        if matches!(client.state.lock().phase, Phase::Connected { .. }) {
            return Err(EISCONN);
        }
        let listener = NAMES
            .lock()
            .iter()
            .find(|n| {
                n.owner == client.owner
                    && n.address.abstract_ == addr.abstract_
                    && n.address.key == addr.key
            })
            .map(|n| n.socket.upgrade().ok_or(ECONNREFUSED))
            .unwrap_or(Err(if addr.abstract_ { ECONNREFUSED } else { ENOENT }))?;
        if Arc::ptr_eq(&client, &listener) {
            return Err(EINVAL);
        }
        let mut c = client.state.lock();
        if matches!(c.phase, Phase::Connected { .. }) {
            return Err(EISCONN);
        }
        if !matches!(c.phase, Phase::Idle) {
            return Err(EINVAL);
        }
        let mut l = listener.state.lock();
        let (server_addr, server_send, server_recv) = (l.address.clone(), l.send, l.recv);
        let Phase::Listening { backlog, pending } = &mut l.phase else {
            return Err(ECONNREFUSED);
        };
        if pending.len() >= *backlog {
            return Err(EAGAIN);
        }
        let p = local::new_pair();
        local::set_buffers(p, 0, c.send, c.recv);
        local::set_buffers(p, 1, server_send, server_recv);
        let accepted = Socket {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            owner: listener.owner,
            pid: listener.pid,
            state: Mutex::new(State {
                address: server_addr.clone(),
                phase: Phase::Connected {
                    end: End((p, 1)),
                    peer: c
                        .address
                        .as_ref()
                        .map(|a| a.raw.clone())
                        .unwrap_or_default(),
                    pid: t.pid,
                },
                send: server_send,
                recv: server_recv,
                reuse: l.reuse,
                keepalive: l.keepalive,
                nonblocking: false,
            }),
        };
        // Finish both sides before readiness is reported.
        if let Phase::Listening { pending, .. } = &mut l.phase {
            pending.push_back(Arc::new(accepted));
        }
        c.phase = Phase::Connected {
            end: End((p, 0)),
            peer: server_addr.map(|a| a.raw).unwrap_or_default(),
            pid: listener.pid,
        };
        crate::kick();
        Ok(0)
    })();
    match result {
        Err(EAGAIN) if !nonblocking(t, fd) => Action::Park(Wait::Socket { deadline: None }),
        Ok(n) => Action::Ret(n),
        Err(e) => Action::Ret(-e),
    }
}

pub fn write_address(t: &mut Task, pointer: u64, lenp: u64, raw: &[u8]) -> Result<(), i64> {
    if pointer == 0 {
        return Ok(());
    }
    let cap = u32::from_le_bytes(t.mm.slice(lenp, 4)?.try_into().unwrap()) as usize;
    let mut sa = alloc::vec![1, 0];
    sa.extend_from_slice(raw);
    t.mm.write_bytes(pointer, &sa[..cap.min(sa.len())])?;
    t.mm.write_u32(lenp, sa.len() as u32)
}

pub fn accept(t: &mut Task, fd: u64, pointer: u64, lenp: u64, flags: u64) -> Action {
    let result = (|| {
        if flags & !(NONBLOCK | CLOEXEC) != 0 {
            return Err(EINVAL);
        }
        let listener = socket_of(t, fd)?;
        let mut state = listener.state.lock();
        let Phase::Listening { pending, .. } = &mut state.phase else {
            return Err(EINVAL);
        };
        let accepted = pending.front().cloned().ok_or(EAGAIN)?;
        let peer = match &accepted.state.lock().phase {
            Phase::Connected { peer, .. } => peer.clone(),
            _ => unreachable!(),
        };
        write_address(t, pointer, lenp, &peer)?;
        accepted.set_nonblocking(flags & NONBLOCK != 0);
        let nfd = t.alloc_fd(FdKind::Unix(accepted), fl(flags) | O_RDWR)?;
        pending.pop_front();
        crate::kick();
        Ok(nfd as i64)
    })();
    match result {
        Err(EAGAIN) if !nonblocking(t, fd) => Action::Park(Wait::Socket { deadline: None }),
        Ok(n) => Action::Ret(n),
        Err(e) => Action::Ret(-e),
    }
}

pub fn sockname(t: &mut Task, fd: u64, pointer: u64, lenp: u64, peer: bool) -> Result<i64, i64> {
    if pointer == 0 || lenp == 0 {
        return Err(EFAULT);
    }
    let socket = socket_of(t, fd)?;
    let state = socket.state.lock();
    let raw = if peer {
        match &state.phase {
            Phase::Connected { peer, .. } => peer.clone(),
            _ => return Err(ENOTCONN),
        }
    } else {
        state
            .address
            .as_ref()
            .map(|a| a.raw.clone())
            .unwrap_or_default()
    };
    write_address(t, pointer, lenp, &raw)?;
    Ok(0)
}

pub fn getsockopt(t: &mut Task, a: [u64; 6]) -> Result<i64, i64> {
    let socket = socket_of(t, a[0])?;
    if a[1] != 1 {
        return Err(92);
    } // ENOPROTOOPT
    let state = socket.state.lock();
    let bytes = if a[2] == 17 {
        let Phase::Connected { pid, .. } = state.phase else {
            return Err(ENOTCONN);
        };
        let mut out = Vec::new();
        out.extend_from_slice(&pid.to_le_bytes());
        out.extend_from_slice(&[0; 8]);
        out
    } else {
        let v: u32 = match a[2] {
            2 => state.reuse as u32,
            3 => 1,
            4 => 0,
            7 => state.send as u32,
            8 => state.recv as u32,
            9 => state.keepalive as u32,
            30 => matches!(state.phase, Phase::Listening { .. }) as u32,
            38 => 0,
            39 => 1,
            _ => return Err(92),
        };
        v.to_le_bytes().to_vec()
    };
    let cap = u32::from_le_bytes(t.mm.slice(a[4], 4)?.try_into().unwrap()) as usize;
    let n = cap.min(bytes.len());
    t.mm.write_bytes(a[3], &bytes[..n])?;
    t.mm.write_u32(a[4], n as u32)?;
    Ok(0)
}

pub fn setsockopt(t: &mut Task, a: [u64; 6]) -> Result<i64, i64> {
    let socket = socket_of(t, a[0])?;
    if a[1] != 1 {
        return Err(92);
    }
    if a[4] < 4 {
        return Err(EINVAL);
    }
    let value = i32::from_le_bytes(t.mm.slice(a[3], 4)?.try_into().unwrap());
    let mut state = socket.state.lock();
    match a[2] {
        2 => state.reuse = value != 0,
        9 => state.keepalive = value != 0,
        7 | 8 => {
            if value < 0 {
                return Err(EINVAL);
            }
            let size = (value as usize).saturating_mul(2).clamp(2048, BUFFER);
            if a[2] == 7 {
                state.send = size;
            } else {
                state.recv = size;
            }
        }
        _ => return Err(92),
    }
    if let Phase::Connected { end, .. } = &state.phase {
        local::set_buffers(end.0.0, end.0.1, state.send, state.recv);
    }
    Ok(0)
}

pub fn stat(owner: u32, absolute: &str) -> Option<(u64, u32)> {
    let path = normalize(absolute);
    NAMES
        .lock()
        .iter()
        .find(|n| n.owner == owner && !n.address.abstract_ && n.address.key == path.as_bytes())
        .map(|n| (n.inode, n.mode))
}
pub fn unlink(owner: u32, absolute: &str) -> bool {
    let path = normalize(absolute);
    let mut names = NAMES.lock();
    let Some(i) = names
        .iter()
        .position(|n| n.owner == owner && !n.address.abstract_ && n.address.key == path.as_bytes())
    else {
        return false;
    };
    names.remove(i);
    true
}
pub fn listing(owner: u32, directory: &str) -> Vec<(String, u64)> {
    let prefix = alloc::format!("{}/", directory.trim_end_matches('/'));
    NAMES
        .lock()
        .iter()
        .filter(|n| n.owner == owner && !n.address.abstract_)
        .filter_map(|n| {
            let path = core::str::from_utf8(&n.address.key).ok()?;
            let file = path.strip_prefix(&prefix)?;
            (!file.contains('/')).then(|| (String::from(file), n.inode))
        })
        .collect()
}
pub fn has_names(owner: u32) -> bool {
    NAMES.lock().iter().any(|n| n.owner == owner)
}
pub fn nonblocking(t: &Task, fd: u64) -> bool {
    socket_of(t, fd)
        .map(|socket| socket.nonblocking())
        .unwrap_or(true)
}
