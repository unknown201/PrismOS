//! AF_UNIX stream socket pairs (`socketpair`), the channel an nginx master uses to talk to
//! its workers. Both ends live here and may be shared by several Linux processes after
//! `fork`, so the pairs sit in one table with a reference count per end. Messages keep their
//! boundaries and may carry descriptors (SCM_RIGHTS), as the channel protocol expects.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use spin::Mutex;

use crate::linux::*;
use crate::task::{FdKind, Task};

pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLRDHUP: u32 = 0x2000;

const AF_UNIX: u64 = 1;
const SOCK_STREAM: u64 = 1;
const SOCK_NONBLOCK: u64 = 0x800;
const SOCK_CLOEXEC: u64 = 0x8_0000;
const SOL_SOCKET: u32 = 1;
const SCM_RIGHTS: u32 = 1;

/// A pair end: (pair index, 0 or 1).
pub type EndRef = (usize, usize);

/// A message queued for one end: its bytes and the descriptors passed with it. Passed
/// descriptors are themselves pair ends (what nginx passes); other kinds are dropped.
struct Msg {
    data: Vec<u8>,
    fds: Vec<EndRef>,
}

struct End {
    refs: u32,
    open: bool,
    read_closed: bool,
    write_closed: bool,
    send_limit: usize,
    recv_limit: usize,
    /// Messages to be read by this end.
    queue: VecDeque<Msg>,
}

struct Pair {
    ends: [End; 2],
    /// Tasks parked on (or polling) either end.
    waiters: crate::wake::Waiters,
}

static PAIRS: Mutex<Vec<Option<Pair>>> = Mutex::new(Vec::new());

fn new_end() -> End {
    End { refs: 1, open: true, read_closed: false, write_closed: false,
        send_limit: 1 << 20, recv_limit: 1 << 20, queue: VecDeque::new() }
}

pub fn new_pair() -> usize {
    let mut pairs = PAIRS.lock();
    let p = pairs.iter().position(|p| p.is_none()).unwrap_or_else(|| { pairs.push(None); pairs.len() - 1 });
    pairs[p] = Some(Pair { ends: [new_end(), new_end()], waiters: crate::wake::Waiters::new() });
    p
}

pub fn socketpair(t: &mut Task, a: [u64; 6]) -> Result<i64, i64> {
    let (domain, ty, out) = (a[0], a[1], a[3]);
    if domain != AF_UNIX {
        return Err(EAFNOSUPPORT);
    }
    if ty & 0xF != SOCK_STREAM {
        return Err(EPROTONOSUPPORT);
    }
    if !t.mm.check(out, 8) {
        return Err(EFAULT);
    }
    let p = new_pair();
    let mut flags = 0;
    if ty & SOCK_NONBLOCK != 0 {
        flags |= O_NONBLOCK;
    }
    if ty & SOCK_CLOEXEC != 0 {
        flags |= O_CLOEXEC;
    }
    let fd0 = match t.alloc_fd(FdKind::Local(p, 0), flags | O_RDWR) {
        Ok(fd) => fd,
        Err(e) => { release(p, 0); release(p, 1); return Err(e); }
    };
    let fd1 = match t.alloc_fd(FdKind::Local(p, 1), flags | O_RDWR) {
        Ok(fd) => fd,
        Err(e) => {
            t.fds[fd0] = None;
            release(p, 0);
            release(p, 1);
            return Err(e);
        }
    };
    t.mm.write_u32(out, fd0 as u32)?;
    t.mm.write_u32(out + 4, fd1 as u32)?;
    Ok(0)
}

/// Another descriptor (dup, fork, SCM_RIGHTS) refers to this end.
pub fn retain(p: usize, end: usize) {
    if let Some(Some(pair)) = PAIRS.lock().get_mut(p) {
        pair.ends[end].refs += 1;
    }
}

/// A descriptor to this end went away. The last one closes the end; a pair with both ends
/// closed is freed.
/// What waits to be read at `end` of pair `p` (messages, bytes) and whether its peer end
/// is still open: a diagnostic for a reader parked on it.
pub fn queued(p: usize, end: usize) -> Option<(usize, usize, bool)> {
    let pairs = PAIRS.lock();
    let pair = pairs.get(p)?.as_ref()?;
    let e = &pair.ends[end];
    Some((e.queue.len(), e.queue.iter().map(|m| m.data.len()).sum(), pair.ends[1 - end].open))
}

pub fn release(p: usize, end: usize) {
    let mut pairs = PAIRS.lock();
    let Some(Some(pair)) = pairs.get_mut(p) else { return };
    let e = &mut pair.ends[end];
    e.refs = e.refs.saturating_sub(1);
    let mut discarded = Vec::new();
    if e.refs == 0 {
        e.open = false;
        e.read_closed = true;
        e.write_closed = true;
        for message in e.queue.drain(..) { discarded.extend(message.fds); }
        // Pass on descriptors still queued for the peer? They were references we hold.
        let w = pair.waiters.wake();
        if !pair.ends[1 - end].open {
            pairs[p] = None;
        }
        drop(pairs);
        crate::wake::kick_tasks_key(w, crate::wake::key_pair(p));
        for (fp, fe) in discarded { release(fp, fe); }
        return;
    }
    drop(pairs);
    for (fp, fe) in discarded { release(fp, fe); }
}

/// Queue `data` (and passed ends) for the peer of `end`.
pub fn write(p: usize, end: usize, data: &[u8], fds: Vec<EndRef>) -> Result<i64, i64> {
    let mut pairs = PAIRS.lock();
    let pair = pairs.get_mut(p).and_then(|p| p.as_mut()).ok_or(EBADF)?;
    let send_limit = pair.ends[end].send_limit;
    let closed = pair.ends[end].write_closed;
    let peer = &mut pair.ends[1 - end];
    let credit = send_limit.min(peer.recv_limit).saturating_sub(peer.queue.iter().map(|m| m.data.len()).sum::<usize>());
    let n = data.len().min(credit);
    if closed || !peer.open || peer.read_closed || data.is_empty() || n == 0 {
        let result = if closed || !peer.open || peer.read_closed { Err(EPIPE) } else if data.is_empty() { Ok(0) } else { Err(EAGAIN) };
        if matches!(result, Err(EAGAIN)) {
            pair.waiters.register();
        }
        drop(pairs);
        for (fp, fe) in fds { release(fp, fe); }
        return result;
    }
    peer.queue.push_back(Msg { data: data[..n].to_vec(), fds });
    let w = pair.waiters.wake();
    drop(pairs);
    crate::wake::kick_tasks_key(w, crate::wake::key_pair(p));
    Ok(n as i64)
}

/// Take bytes from the head message (passed ends come with its first byte). `Ok(None)`
/// means nothing is queued yet; 0 bytes means the peer closed.
pub fn read(p: usize, end: usize, out: &mut [u8]) -> Result<Option<(usize, Vec<EndRef>)>, i64> {
    read_flags(p, end, out, false)
}

pub fn read_flags(p: usize, end: usize, out: &mut [u8], peek: bool) -> Result<Option<(usize, Vec<EndRef>)>, i64> {
    let mut pairs = PAIRS.lock();
    let pair = pairs.get_mut(p).and_then(|p| p.as_mut()).ok_or(EBADF)?;
    let finished = !pair.ends[1 - end].open || pair.ends[1 - end].write_closed;
    let me = &mut pair.ends[end];
    if out.is_empty() || me.read_closed { return Ok(Some((0, Vec::new()))); }
    let Some(m) = me.queue.front_mut() else {
        if finished {
            return Ok(Some((0, Vec::new())));
        }
        pair.waiters.register();
        return Ok(None);
    };
    let n = m.data.len().min(out.len());
    out[..n].copy_from_slice(&m.data[..n]);
    // Peek leaves ancillary descriptors queued; named socket recvmsg rejects peeking
    // with control data until duplicated ancillary delivery is supported.
    if peek { return Ok(Some((n, Vec::new()))); }
    let fds = core::mem::take(&mut m.fds);
    if n == m.data.len() {
        me.queue.pop_front();
    } else {
        m.data.drain(..n);
    }
    let w = pair.waiters.wake();
    drop(pairs);
    crate::wake::kick_tasks_key(w, crate::wake::key_pair(p));
    Ok(Some((n, fds)))
}

/// Is task `kpid` registered on pair `p` (diagnostics)?
pub fn has_waiter(p: usize, kpid: u64) -> Option<alloc::string::String> {
    PAIRS.lock().get(p).and_then(|x| x.as_ref()).map(|x| x.waiters.describe(kpid))
}

/// poll(2) readiness of an end.
pub fn ready(p: usize, end: usize) -> u32 {
    let mut pairs = PAIRS.lock();
    let Some(Some(pair)) = pairs.get_mut(p) else { return EPOLLIN | EPOLLRDHUP };
    pair.waiters.register();
    let mut r = 0;
    if !pair.ends[end].queue.is_empty() || pair.ends[end].read_closed {
        r |= EPOLLIN;
    }
    let me = &pair.ends[end];
    let peer = &pair.ends[1 - end];
    if peer.open && !peer.read_closed && !me.write_closed
        && peer.queue.iter().map(|m| m.data.len()).sum::<usize>() < me.send_limit.min(peer.recv_limit) { r |= EPOLLOUT; }
    if !peer.open || peer.write_closed {
        r |= EPOLLIN | EPOLLRDHUP;
    }
    if !peer.open || (me.read_closed && me.write_closed) { r |= 0x10; }
    r
}

pub fn set_buffers(p: usize, end: usize, send: usize, recv: usize) {
    let w = if let Some(Some(pair)) = PAIRS.lock().get_mut(p) { pair.ends[end].send_limit = send; pair.ends[end].recv_limit = recv; pair.waiters.wake() } else { Vec::new() };
    crate::wake::kick_tasks_key(w, crate::wake::key_pair(p));
}

pub fn shutdown(p: usize, end: usize, how: u64) -> Result<i64, i64> {
    if how > 2 { return Err(EINVAL); }
    let mut pairs = PAIRS.lock();
    let me = &mut pairs.get_mut(p).and_then(|p| p.as_mut()).ok_or(EBADF)?.ends[end];
    let mut discarded = Vec::new();
    if how == 0 || how == 2 {
        me.read_closed = true;
        for message in me.queue.drain(..) { discarded.extend(message.fds); }
    }
    if how == 1 || how == 2 { me.write_closed = true; }
    let w = pairs.get_mut(p).and_then(|p| p.as_mut()).map(|p| p.waiters.wake()).unwrap_or_default();
    drop(pairs);
    for (fp, fe) in discarded { release(fp, fe); }
    crate::wake::kick_tasks_key(w, crate::wake::key_pair(p));
    Ok(0)
}

/// Queued bytes (FIONREAD).
pub fn readable(p: usize, end: usize) -> usize {
    let pairs = PAIRS.lock();
    match pairs.get(p) {
        Some(Some(pair)) => pair.ends[end].queue.iter().map(|m| m.data.len()).sum(),
        _ => 0,
    }
}

/// The pair ends among the descriptors in an SCM_RIGHTS control message (others are
/// ignored). Each is retained for the message.
pub fn fds_from_cmsg(t: &mut Task, control: u64, controllen: u64) -> Vec<EndRef> {
    let mut out = Vec::new();
    let Ok(buf) = t.mm.slice(control, controllen) else { return out };
    let mut at = 0usize;
    while at + 16 <= buf.len() {
        let len = u64::from_le_bytes(buf[at..at + 8].try_into().unwrap()) as usize;
        let level = u32::from_le_bytes(buf[at + 8..at + 12].try_into().unwrap());
        let ty = u32::from_le_bytes(buf[at + 12..at + 16].try_into().unwrap());
        if len < 16 || at + len > buf.len() {
            break;
        }
        if level == SOL_SOCKET && ty == SCM_RIGHTS {
            for fd in buf[at + 16..at + len].as_chunks::<4>().0 {
                let fd = i32::from_le_bytes(*fd);
                if fd >= 0
                    && let Ok(f) = t.fd(fd as u64)
                    && let FdKind::Local(p, e) = f.kind
                {
                    retain(p, e);
                    out.push((p, e));
                }
            }
        }
        at += len.next_multiple_of(8);
    }
    out
}

/// Named sockets fail explicitly for unsupported descriptor kinds or control messages.
pub fn validate_cmsg(t: &mut Task, control: u64, len: u64) -> Result<(), i64> {
    let bytes = t.mm.slice(control, len)?;
    let mut at = 0;
    while at + 16 <= bytes.len() {
        let len = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
        if len < 16 || len > bytes.len() - at || !(len - 16).is_multiple_of(4) { return Err(EINVAL); }
        let level = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap());
        let ty = u32::from_le_bytes(bytes[at + 12..at + 16].try_into().unwrap());
        if level != SOL_SOCKET || ty != SCM_RIGHTS { return Err(EOPNOTSUPP); }
        for raw in bytes[at + 16..at + len].as_chunks::<4>().0 {
            let fd = i32::from_le_bytes(*raw);
            if fd < 0 { return Err(EBADF); }
            if !matches!(t.fd(fd as u64)?.kind, FdKind::Local(..)) { return Err(EOPNOTSUPP); }
        }
        at += len.next_multiple_of(8);
    }
    Ok(())
}

/// Install passed ends as new descriptors and describe them in the control buffer; returns
/// the control length written.
pub fn fds_to_cmsg(t: &mut Task, fds: Vec<EndRef>, control: u64, controllen: u64) -> u64 {
    if fds.is_empty() {
        return 0;
    }
    let need = (16 + 4 * fds.len() as u64).next_multiple_of(8);
    if control == 0 || controllen < need || !t.mm.check(control, need) {
        for (p, e) in fds {
            release(p, e);
        }
        return 0;
    }
    let mut buf = Vec::new();
    buf.extend_from_slice(&(16 + 4 * fds.len() as u64).to_le_bytes());
    buf.extend_from_slice(&SOL_SOCKET.to_le_bytes());
    buf.extend_from_slice(&SCM_RIGHTS.to_le_bytes());
    for (p, e) in fds {
        match t.alloc_fd(FdKind::Local(p, e), O_RDWR) {
            Ok(fd) => buf.extend_from_slice(&(fd as i32).to_le_bytes()),
            Err(_) => {
                release(p, e);
                buf.extend_from_slice(&(-1i32).to_le_bytes());
            }
        }
    }
    buf.resize(need as usize, 0);
    let _ = t.mm.write_bytes(control, &buf);
    need
}

// --- moving to another node (One-machine W3; `migrate.rs`) ----------------------------------------

/// A pair's state: per end (refs, open, queued messages as (bytes, passed ends)).
pub type EndState = (u32, bool, Vec<(Vec<u8>, Vec<EndRef>)>);
pub type PairState = [EndState; 2];

pub fn snapshot(p: usize) -> Option<PairState> {
    let pairs = PAIRS.lock();
    let pair = pairs.get(p)?.as_ref()?;
    if pair.ends.iter().any(|e| (e.open && (e.read_closed || e.write_closed)) || e.send_limit != 1 << 20 || e.recv_limit != 1 << 20) { return None; }
    let end = |e: &End| (e.refs, e.open, e.queue.iter().map(|m| (m.data.clone(), m.fds.clone())).collect());
    Some([end(&pair.ends[0]), end(&pair.ends[1])])
}

/// Recreate pairs (old index, state); returns old -> new indices. Ends passed in queued
/// messages are renumbered too.
pub fn restore_all(states: Vec<(usize, PairState)>) -> Vec<(usize, usize)> {
    let mut pairs = PAIRS.lock();
    let mut map: Vec<(usize, usize)> = Vec::new();
    for (old, _) in &states {
        let i = match pairs.iter().position(|p| p.is_none()) {
            Some(i) => i,
            None => {
                pairs.push(None);
                pairs.len() - 1
            }
        };
        pairs[i] = Some(Pair { ends: [new_end(), new_end()], waiters: crate::wake::Waiters::new() });
        map.push((*old, i));
    }
    let renumber = |e: EndRef| (map.iter().find(|(o, _)| *o == e.0).map(|(_, n)| *n).unwrap_or(usize::MAX), e.1);
    for ((_, st), (_, new)) in states.into_iter().zip(map.iter()) {
        let pair = pairs[*new].as_mut().unwrap();
        for (k, (refs, open, msgs)) in st.into_iter().enumerate() {
            let e = &mut pair.ends[k];
            e.refs = refs;
            e.open = open;
            e.read_closed = !open;
            e.write_closed = !open;
            e.queue = msgs.into_iter().map(|(data, fds)| Msg { data, fds: fds.into_iter().map(renumber).filter(|f| f.0 != usize::MAX).collect() }).collect();
        }
    }
    map
}
