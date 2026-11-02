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
    /// Messages to be read by this end.
    queue: VecDeque<Msg>,
}

struct Pair {
    ends: [End; 2],
}

static PAIRS: Mutex<Vec<Option<Pair>>> = Mutex::new(Vec::new());

fn new_end() -> End {
    End { refs: 1, open: true, queue: VecDeque::new() }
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
    let p = {
        let mut pairs = PAIRS.lock();
        let p = pairs.iter().position(|p| p.is_none()).unwrap_or_else(|| {
            pairs.push(None);
            pairs.len() - 1
        });
        pairs[p] = Some(Pair { ends: [new_end(), new_end()] });
        p
    };
    let mut flags = 0;
    if ty & SOCK_NONBLOCK != 0 {
        flags |= O_NONBLOCK;
    }
    if ty & SOCK_CLOEXEC != 0 {
        flags |= O_CLOEXEC;
    }
    let fd0 = t.alloc_fd(FdKind::Local(p, 0), flags)?;
    let fd1 = match t.alloc_fd(FdKind::Local(p, 1), flags) {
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
pub fn release(p: usize, end: usize) {
    let mut pairs = PAIRS.lock();
    let Some(Some(pair)) = pairs.get_mut(p) else { return };
    let e = &mut pair.ends[end];
    e.refs = e.refs.saturating_sub(1);
    if e.refs == 0 {
        e.open = false;
        e.queue.clear();
        // Pass on descriptors still queued for the peer? They were references we hold.
        if !pair.ends[1 - end].open {
            let fds: Vec<EndRef> = pair.ends.iter().flat_map(|e| e.queue.iter().flat_map(|m| m.fds.iter().copied())).collect();
            pairs[p] = None;
            drop(pairs);
            for (fp, fe) in fds {
                release(fp, fe);
            }
        }
        crate::kick();
    }
}

/// Queue `data` (and passed ends) for the peer of `end`.
pub fn write(p: usize, end: usize, data: &[u8], fds: Vec<EndRef>) -> Result<i64, i64> {
    let mut pairs = PAIRS.lock();
    let pair = pairs.get_mut(p).and_then(|p| p.as_mut()).ok_or(EBADF)?;
    let peer = &mut pair.ends[1 - end];
    if !peer.open {
        return Err(EPIPE);
    }
    if peer.queue.iter().map(|m| m.data.len()).sum::<usize>() > 1 << 20 {
        return Err(EAGAIN);
    }
    peer.queue.push_back(Msg { data: data.to_vec(), fds });
    drop(pairs);
    crate::kick();
    Ok(data.len() as i64)
}

/// Take bytes from the head message (passed ends come with its first byte). `Ok(None)`
/// means nothing is queued yet; 0 bytes means the peer closed.
pub fn read(p: usize, end: usize, out: &mut [u8]) -> Result<Option<(usize, Vec<EndRef>)>, i64> {
    let mut pairs = PAIRS.lock();
    let pair = pairs.get_mut(p).and_then(|p| p.as_mut()).ok_or(EBADF)?;
    let me = &mut pair.ends[end];
    let Some(m) = me.queue.front_mut() else {
        return Ok(if pair.ends[1 - end].open { None } else { Some((0, Vec::new())) });
    };
    let n = m.data.len().min(out.len());
    out[..n].copy_from_slice(&m.data[..n]);
    let fds = core::mem::take(&mut m.fds);
    if n == m.data.len() {
        me.queue.pop_front();
    } else {
        m.data.drain(..n);
    }
    Ok(Some((n, fds)))
}

/// poll(2) readiness of an end.
pub fn ready(p: usize, end: usize) -> u32 {
    let pairs = PAIRS.lock();
    let Some(Some(pair)) = pairs.get(p) else { return EPOLLIN | EPOLLRDHUP };
    let mut r = 0;
    if !pair.ends[end].queue.is_empty() {
        r |= EPOLLIN;
    }
    if pair.ends[1 - end].open {
        r |= EPOLLOUT;
    } else {
        r |= EPOLLIN | EPOLLRDHUP;
    }
    r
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
pub fn fds_from_cmsg(t: &Task, control: u64, controllen: u64) -> Vec<EndRef> {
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
        match t.alloc_fd(FdKind::Local(p, e), 0) {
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
        pairs[i] = Some(Pair { ends: [new_end(), new_end()] });
        map.push((*old, i));
    }
    let renumber = |e: EndRef| (map.iter().find(|(o, _)| *o == e.0).map(|(_, n)| *n).unwrap_or(usize::MAX), e.1);
    for ((_, st), (_, new)) in states.into_iter().zip(map.iter()) {
        let pair = pairs[*new].as_mut().unwrap();
        for (k, (refs, open, msgs)) in st.into_iter().enumerate() {
            let e = &mut pair.ends[k];
            e.refs = refs;
            e.open = open;
            e.queue = msgs.into_iter().map(|(data, fds)| Msg { data, fds: fds.into_iter().map(renumber).filter(|f| f.0 != usize::MAX).collect() }).collect();
        }
    }
    map
}
