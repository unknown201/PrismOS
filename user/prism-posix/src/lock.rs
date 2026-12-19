//! Advisory file locks: `flock`, and `fcntl` with F_GETLK, F_SETLK and F_SETLKW.
//!
//! A lock is on a store file (its node), not on a path. For a program procd links (one
//! with `spawn`, or a child) procd keeps the locks (`prism_abi::link::LOCK`), so they hold
//! between the processes of one principal; any other program keeps its own table, where
//! its threads and descriptors meet. Either way the table is `procd/src/locks.rs`.
//!
//! As on Linux: an `fcntl` lock belongs to the process (its own locks never stand in its
//! way, and closing any descriptor of the file drops them all); an `flock` lock belongs
//! to the open file (two opens of one file in one process do stand in each other's way;
//! it goes when the open file's last descriptor closes); the two kinds do not see each
//! other. Locks go when the process ends, however it ends.
//!
//! Not done: open-file-description locks (F_OFD_*: EINVAL), deadlock detection (a
//! F_SETLKW that can never be granted waits), and an `flock` lock passing to a child
//! with its descriptor (the child's descriptor is a new open of the file).

#[path = "../../procd/src/locks.rs"]
#[allow(dead_code)]
mod table;

use alloc::sync::Arc;
use alloc::vec::Vec;

use prism_abi::link;
use prism_rt::ipc;
use spin::Mutex;
use table::{Owner, Table};

use crate::fs::Kind;
use crate::local::Wake;
use crate::{EAGAIN, EBADF, EINVAL, R, bytes_mut, with};

const F_GETLK: i64 = 5;
const F_SETLK: i64 = 6;
const F_SETLKW: i64 = 7;
const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;
const LOCK_SH: i64 = 1;
const LOCK_EX: i64 = 2;
const LOCK_NB: i64 = 4;
const LOCK_UN: i64 = 8;

/// The locks of a program procd does not link.
static LOCAL: Mutex<Table> = Mutex::new(Table::new());
/// Bumped when a lock went: here, or at procd (`link::NTF_LOCK`).
pub(crate) static FREED: Wake = Wake::new();
/// (file, owner) pairs this process locked: what a close has to give back.
static HELD: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// In a forked child (`fork.rs`): it holds none of its parent's locks, as POSIX says.
pub(crate) fn after_fork() {
    // SAFETY: the one thread of a new process; a lock its copy shows held is nobody's.
    unsafe {
        LOCAL.force_unlock();
        HELD.force_unlock();
    }
    *LOCAL.lock() = Table::new();
    HELD.lock().clear();
}

/// Is this one of the `fcntl` commands done here? (They may sleep: not under the file
/// layer's lock.)
pub fn is_lock_command(cmd: i64) -> bool {
    matches!(cmd, F_GETLK | F_SETLK | F_SETLKW)
}

/// The lock in the way: (exclusive, first byte, end, its process).
type Busy = (bool, u64, u64, u64);

fn ask(file: u64, token: u64, op: u64, test: bool, start: u64, end: u64) -> Result<Option<Busy>, i64> {
    if crate::proc::linked() {
        let r = crate::proc::ask(ipc::Message::new(link::LOCK).word(file).word(token).word(op | if test { link::LOCK_TEST } else { 0 }).word(start).word(end))?;
        return Ok((r.label() == 2).then(|| (r.word(0) == link::LOCK_EXCLUSIVE, r.word(1), r.word(2), r.word(3))));
    }
    let owner = Owner { pid: 1, token };
    let exclusive = op == link::LOCK_EXCLUSIVE;
    let done = {
        let mut t = LOCAL.lock();
        if test { t.conflict(0, file, owner, start, end, exclusive).map_or(Ok(()), Err) } else { t.set(0, file, owner, start, end, (op != link::LOCK_UNLOCK).then_some(exclusive)) }
    };
    match done {
        Ok(()) => {
            if !test {
                FREED.notify();
            }
            Ok(None)
        }
        Err(o) => Ok(Some((o.exclusive, o.start, o.end, crate::proc::pid()))),
    }
}

/// Lock or unlock; with `wait`, sleep until the lock in the way is gone.
fn set(file: u64, token: u64, op: u64, start: u64, end: u64, wait: bool) -> R {
    loop {
        let seen = FREED.version();
        if ask(file, token, op, false, start, end)?.is_none() {
            if op != link::LOCK_UNLOCK {
                let mut held = HELD.lock();
                if !held.contains(&(file, token)) {
                    held.push((file, token));
                }
            }
            return Ok(0);
        }
        if !wait {
            return Err(EAGAIN);
        }
        if crate::proc::linked() {
            crate::proc::watch();
        }
        // (The limit is a second look in case a word from procd was missed.)
        if FREED.sleep(seen, 100_000) {
            return Err(crate::signal::EINTR);
        }
    }
}

/// The store file open on `fd`: (its node, the open file as a lock owner, its O_ flags,
/// its position).
fn file_of(fd: i64) -> Result<(u64, u64, i64, u64), i64> {
    let desc = with(|st| st.files.get(fd))?;
    let d = desc.lock();
    match &d.kind {
        Kind::File { handle, id, pos, shared } => {
            let pos = if *shared { crate::fs::store().pos(*handle, 0, 0).map_err(crate::fs::errno)? } else { *pos };
            Ok((*id, Arc::as_ptr(&desc) as u64, d.flags, pos))
        }
        _ => Err(EINVAL),
    }
}

pub fn flock(fd: i64, op: i64) -> R {
    let (file, token, ..) = file_of(fd)?;
    let how = match op & !LOCK_NB {
        LOCK_SH => link::LOCK_SHARED,
        LOCK_EX => link::LOCK_EXCLUSIVE,
        LOCK_UN => link::LOCK_UNLOCK,
        _ => return Err(EINVAL),
    };
    set(file, token, how, 0, u64::MAX, op & LOCK_NB == 0)
}

/// `fcntl(fd, F_GETLK | F_SETLK | F_SETLKW, struct flock *)`.
pub fn fcntl(fd: i64, cmd: i64, arg: i64) -> R {
    let (file, _, flags, pos) = file_of(fd).map_err(|e| if e == EINVAL { EBADF } else { e })?;
    // SAFETY: the C library's `struct flock` (32 bytes).
    let raw = unsafe { bytes_mut(arg, 32)? };
    let kind = i16::from_le_bytes([raw[0], raw[1]]);
    let whence = i16::from_le_bytes([raw[2], raw[3]]);
    let (from, len) = (i64::from_le_bytes(raw[8..16].try_into().unwrap()), i64::from_le_bytes(raw[16..24].try_into().unwrap()));
    let base = match whence {
        0 => 0,
        1 => pos as i64,
        2 => crate::fs::size_of(file)? as i64,
        _ => return Err(EINVAL),
    };
    let at = base.checked_add(from).ok_or(EINVAL)?;
    // A negative length is the bytes before the position; none is "to the end".
    let (start, end) = if len < 0 { (at.checked_add(len).ok_or(EINVAL)?, at) } else { (at, if len == 0 { i64::MAX } else { at.checked_add(len).ok_or(EINVAL)? }) };
    if start < 0 {
        return Err(EINVAL);
    }
    let (start, end) = (start as u64, if end == i64::MAX { u64::MAX } else { end as u64 });
    let op = match kind {
        F_RDLCK if flags & 3 == 1 => return Err(EBADF),
        F_WRLCK if flags & 3 == 0 => return Err(EBADF),
        F_RDLCK => link::LOCK_SHARED,
        F_WRLCK => link::LOCK_EXCLUSIVE,
        F_UNLCK => link::LOCK_UNLOCK,
        _ => return Err(EINVAL),
    };
    if cmd != F_GETLK {
        return set(file, 0, op, start, end, cmd == F_SETLKW);
    }
    if op == link::LOCK_UNLOCK {
        return Err(EINVAL);
    }
    match ask(file, 0, op, true, start, end)? {
        None => raw[0..2].copy_from_slice(&F_UNLCK.to_le_bytes()),
        Some((exclusive, start, end, pid)) => {
            raw[0..2].copy_from_slice(&(if exclusive { F_WRLCK } else { F_RDLCK }).to_le_bytes());
            raw[2..4].copy_from_slice(&0i16.to_le_bytes());
            raw[8..16].copy_from_slice(&(start as i64).to_le_bytes());
            raw[16..24].copy_from_slice(&(if end == u64::MAX { 0 } else { (end - start) as i64 }).to_le_bytes());
            raw[24..28].copy_from_slice(&(pid as i32).to_le_bytes());
        }
    }
    Ok(0)
}

/// A descriptor of `file` was closed: the process's own locks on the file go, and the
/// open file's (`token`) if that was its last descriptor.
pub(crate) fn closed(file: u64, token: Option<u64>) {
    let mut held = HELD.lock();
    if held.is_empty() {
        return;
    }
    for owner in [Some(0), token].into_iter().flatten() {
        let Some(at) = held.iter().position(|h| *h == (file, owner)) else { continue };
        held.swap_remove(at);
        if crate::proc::linked() {
            let _ = crate::proc::ask(ipc::Message::new(link::LOCK_DROP).word(file).word(owner));
        } else if LOCAL.lock().drop_owner(0, file, Owner { pid: 1, token: owner }) {
            FREED.notify();
        }
    }
}
