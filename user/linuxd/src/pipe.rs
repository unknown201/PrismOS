//! pipe(2): a byte stream between a read end and a write end. Both ends may be shared by
//! several Linux processes after `fork`, so pipes live in one table with a reference count
//! per end, like the socket pairs in `local.rs`.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use spin::Mutex;

use crate::linux::*;
use crate::task::{FdKind, Task};

pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;

/// Buffer size, as on Linux.
const CAPACITY: usize = 65536;
const O_DIRECT: u32 = 0x4000;

struct Pipe {
    buf: VecDeque<u8>,
    /// Descriptors referring to the read and write ends.
    refs: [u32; 2],
    /// Tasks parked on (or polling) this pipe.
    waiters: crate::wake::Waiters,
}

static PIPES: Mutex<Vec<Option<Pipe>>> = Mutex::new(Vec::new());

/// pipe2(fds, flags): fds[0] reads, fds[1] writes.
pub fn pipe2(t: &mut Task, out: u64, flags: u32) -> Result<i64, i64> {
    if flags & !(O_NONBLOCK | O_CLOEXEC | O_DIRECT) != 0 {
        return Err(EINVAL);
    }
    if !t.mm.check(out, 8) {
        return Err(EFAULT);
    }
    let p = {
        let mut pipes = PIPES.lock();
        let p = pipes.iter().position(|p| p.is_none()).unwrap_or_else(|| {
            pipes.push(None);
            pipes.len() - 1
        });
        pipes[p] = Some(Pipe { buf: VecDeque::new(), refs: [1, 1], waiters: crate::wake::Waiters::new() });
        p
    };
    let fl = flags & (O_NONBLOCK | O_CLOEXEC);
    let fd0 = t.alloc_fd(FdKind::Pipe(p, 0), fl | O_RDONLY)?;
    let fd1 = match t.alloc_fd(FdKind::Pipe(p, 1), fl | O_WRONLY) {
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

/// Bytes waiting in pipe `p` and its writer count (a diagnostic for a parked reader).
pub fn queued(p: usize) -> Option<(usize, u32)> {
    let pipes = PIPES.lock();
    let pipe = pipes.get(p)?.as_ref()?;
    Some((pipe.buf.len(), pipe.refs[1]))
}

/// Another descriptor (dup, fork) refers to this end.
pub fn retain(p: usize, end: usize) {
    if let Some(Some(pipe)) = PIPES.lock().get_mut(p) {
        pipe.refs[end] += 1;
    }
}

/// A descriptor to this end went away. Readers see EOF once the last writer is gone,
/// writers get EPIPE once the last reader is gone; a pipe with neither is freed.
pub fn release(p: usize, end: usize) {
    let mut pipes = PIPES.lock();
    let Some(Some(pipe)) = pipes.get_mut(p) else { return };
    pipe.refs[end] = pipe.refs[end].saturating_sub(1);
    let w = pipe.waiters.wake();
    if pipe.refs == [0, 0] {
        pipes[p] = None;
    }
    drop(pipes);
    crate::wake::kick_tasks_key(w, crate::wake::key_pipe(p));
}

/// Append as much of `data` as fits. `Ok(None)`: the pipe is full (the caller parks or
/// returns EAGAIN); `Err(EPIPE)`: no reader (the caller raises SIGPIPE).
pub fn write(p: usize, data: &[u8]) -> Result<Option<usize>, i64> {
    let mut pipes = PIPES.lock();
    let pipe = pipes.get_mut(p).and_then(|p| p.as_mut()).ok_or(EBADF)?;
    if pipe.refs[0] == 0 {
        return Err(EPIPE);
    }
    let room = CAPACITY.saturating_sub(pipe.buf.len());
    // Writes of up to PIPE_BUF (4096) bytes are atomic: wait for room for all of it.
    if room == 0 || (data.len() <= 4096 && room < data.len()) {
        pipe.waiters.register();
        return Ok(None);
    }
    let n = data.len().min(room);
    pipe.buf.extend(&data[..n]);
    let w = pipe.waiters.wake();
    drop(pipes);
    crate::wake::kick_tasks_key(w, crate::wake::key_pipe(p));
    Ok(Some(n))
}

/// Take bytes. `Ok(None)`: nothing yet; 0 bytes: every writer has closed.
pub fn read(p: usize, out: &mut [u8]) -> Result<Option<usize>, i64> {
    let mut pipes = PIPES.lock();
    let pipe = pipes.get_mut(p).and_then(|p| p.as_mut()).ok_or(EBADF)?;
    if pipe.buf.is_empty() {
        if pipe.refs[1] == 0 {
            return Ok(Some(0));
        }
        pipe.waiters.register();
        return Ok(None);
    }
    let n = pipe.buf.len().min(out.len());
    for (i, b) in pipe.buf.drain(..n).enumerate() {
        out[i] = b;
    }
    let w = pipe.waiters.wake();
    drop(pipes);
    crate::wake::kick_tasks_key(w, crate::wake::key_pipe(p));
    Ok(Some(n))
}

/// Is task `kpid` registered on pipe `p` (diagnostics)?
pub fn has_waiter(p: usize, kpid: u64) -> Option<alloc::string::String> {
    PIPES.lock().get(p).and_then(|x| x.as_ref()).map(|x| x.waiters.describe(kpid))
}

/// poll(2) readiness of an end.
pub fn ready(p: usize, end: usize) -> u32 {
    let mut pipes = PIPES.lock();
    let Some(Some(pipe)) = pipes.get_mut(p) else { return EPOLLERR | EPOLLHUP };
    pipe.waiters.register();
    if end == 0 {
        let mut r = 0;
        if !pipe.buf.is_empty() {
            r |= EPOLLIN;
        }
        if pipe.refs[1] == 0 {
            r |= EPOLLHUP | EPOLLIN;
        }
        r
    } else if pipe.refs[0] == 0 {
        EPOLLERR | EPOLLOUT
    } else if pipe.buf.len() < CAPACITY {
        EPOLLOUT
    } else {
        0
    }
}

/// Queued bytes (FIONREAD).
pub fn readable(p: usize) -> usize {
    match PIPES.lock().get(p) {
        Some(Some(pipe)) => pipe.buf.len(),
        _ => 0,
    }
}

// --- moving to another node (One-machine W3; `migrate.rs`) ----------------------------------------

/// A pipe's buffered bytes and end references.
pub type PipeState = (Vec<u8>, [u32; 2]);

pub fn snapshot(p: usize) -> Option<PipeState> {
    let pipes = PIPES.lock();
    let pipe = pipes.get(p)?.as_ref()?;
    Some((pipe.buf.iter().copied().collect(), pipe.refs))
}

pub fn restore(buf: Vec<u8>, refs: [u32; 2]) -> usize {
    let mut pipes = PIPES.lock();
    let pipe = Pipe { buf: buf.into_iter().collect(), refs, waiters: crate::wake::Waiters::new() };
    match pipes.iter().position(|p| p.is_none()) {
        Some(i) => {
            pipes[i] = Some(pipe);
            i
        }
        None => {
            pipes.push(Some(pipe));
            pipes.len() - 1
        }
    }
}
