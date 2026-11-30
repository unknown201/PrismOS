//! Advisory file locks (`flock`, `fcntl` F_SETLK) as a table: who holds which bytes of
//! which file. procd keeps one for the processes it links (`prism_abi::link::LOCK`); the
//! C library keeps one of its own for a program procd does not link, whose locks only
//! its own threads and descriptors can meet (`user/prism-posix/src/lock.rs` includes this
//! file). Nothing here blocks or talks to anyone.
//!
//! Two kinds that do not see each other, as on Linux: a process's locks (`token` 0;
//! `fcntl`), which never conflict within the process, and an open file's locks (`token`
//! names the open file; `flock`), which conflict between two opens of one process too.

use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub pid: u64,
    pub token: u64,
}

#[derive(Clone, Copy)]
pub struct Lock {
    /// Whose files: a principal at procd.
    pub space: u64,
    pub file: u64,
    pub owner: Owner,
    pub start: u64,
    pub end: u64,
    pub exclusive: bool,
}

pub struct Table {
    locks: Vec<Lock>,
}

impl Table {
    pub const fn new() -> Table {
        Table { locks: Vec::new() }
    }

    /// The lock of another owner that keeps `owner` from locking [start, end) of `file`.
    pub fn conflict(&self, space: u64, file: u64, owner: Owner, start: u64, end: u64, exclusive: bool) -> Option<Lock> {
        self.locks
            .iter()
            .find(|l| l.space == space && l.file == file && (l.owner.token == 0) == (owner.token == 0) && l.owner != owner && l.start < end && start < l.end && (exclusive || l.exclusive))
            .copied()
    }

    /// Lock (`Some(exclusive)`) or unlock (`None`) [start, end) for `owner`: what it held
    /// of those bytes is replaced. `Err`: the lock in the way; nothing changed.
    pub fn set(&mut self, space: u64, file: u64, owner: Owner, start: u64, end: u64, how: Option<bool>) -> Result<(), Lock> {
        if start >= end {
            return Ok(());
        }
        if let Some(exclusive) = how
            && let Some(other) = self.conflict(space, file, owner, start, end, exclusive)
        {
            return Err(other);
        }
        let mut rest: Vec<Lock> = Vec::new();
        self.locks.retain_mut(|l| {
            if !(l.space == space && l.file == file && l.owner == owner && l.start < end && start < l.end) {
                return true;
            }
            if l.end > end {
                rest.push(Lock { start: end, ..*l });
            }
            l.end = start;
            l.start < l.end
        });
        self.locks.extend(rest);
        if let Some(exclusive) = how {
            self.locks.push(Lock { space, file, owner, start, end, exclusive });
        }
        Ok(())
    }

    /// Every lock of `owner` on `file` goes. True if there was one.
    pub fn drop_owner(&mut self, space: u64, file: u64, owner: Owner) -> bool {
        let before = self.locks.len();
        self.locks.retain(|l| !(l.space == space && l.file == file && l.owner == owner));
        self.locks.len() != before
    }

    /// Every lock of a process goes (it ended). True if there was one.
    pub fn drop_process(&mut self, pid: u64) -> bool {
        let before = self.locks.len();
        self.locks.retain(|l| l.owner.pid != pid);
        self.locks.len() != before
    }
}
