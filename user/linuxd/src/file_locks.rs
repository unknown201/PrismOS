//! Process-owned advisory byte-range locks. Mounted files use global store inode
//! identities; private rootfs files use their process-local namespace.
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum File {
    Store(u64),
    Private(u32, usize),
    Shm(u64),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub start: u64,
    pub end: Option<u64>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lock {
    pub owner: u32,
    pub range: Range,
    pub write: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Conflict,
    Full,
}

impl Range {
    pub fn from_offsets(base: u64, start: i64, length: i64) -> Result<Self, Error> {
        let at = base as i128 + start as i128;
        let (first, end) = if length < 0 {
            (at + length as i128, Some(at))
        } else if length == 0 {
            (at, None)
        } else {
            (at, Some(at + length as i128))
        };
        if first < 0
            || first > i64::MAX as i128
            || end.is_some_and(|end| end <= first || end > i64::MAX as i128 + 1)
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            start: first as u64,
            end: end.map(|end| end as u64),
        })
    }
    fn overlaps(self, other: Self) -> bool {
        self.end.is_none_or(|end| end > other.start) && other.end.is_none_or(|end| end > self.start)
    }
}

pub struct Table {
    entries: Vec<(File, Lock)>,
}
impl Table {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
    pub fn conflict(&self, file: File, wanted: Lock) -> Option<Lock> {
        self.entries
            .iter()
            .filter(|(f, lock)| {
                *f == file
                    && lock.owner != wanted.owner
                    && (wanted.write || lock.write)
                    && wanted.range.overlaps(lock.range)
            })
            .min_by_key(|(_, lock)| lock.range.start)
            .map(|(_, lock)| *lock)
    }
    pub fn set(&mut self, file: File, lock: Lock, unlock: bool) -> Result<(), Error> {
        if !unlock && self.conflict(file, lock).is_some() {
            return Err(Error::Conflict);
        }
        let mut next = Vec::new();
        for &(f, old) in &self.entries {
            if f != file || old.owner != lock.owner || !old.range.overlaps(lock.range) {
                next.push((f, old));
                continue;
            }
            if old.range.start < lock.range.start {
                next.push((
                    f,
                    Lock {
                        range: Range {
                            start: old.range.start,
                            end: Some(lock.range.start),
                        },
                        ..old
                    },
                ));
            }
            if let Some(end) = lock.range.end
                && old.range.end.is_none_or(|old_end| old_end > end) {
                    next.push((
                        f,
                        Lock {
                            range: Range {
                                start: end,
                                end: old.range.end,
                            },
                            ..old
                        },
                    ));
            }
        }
        if !unlock {
            next.push((file, lock));
        }
        next.sort_unstable_by_key(|(file, lock)| (*file, lock.owner, lock.write, lock.range.start));
        let mut merged: Vec<(File, Lock)> = Vec::new();
        for (f, lock) in next {
            if let Some((previous_file, previous)) = merged.last_mut()
                && *previous_file == f
                    && previous.owner == lock.owner
                    && previous.write == lock.write
                    && previous.range.end.is_none_or(|end| end >= lock.range.start)
                {
                    previous.range.end = match (previous.range.end, lock.range.end) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        _ => None,
                    };
                    continue;
            }
            merged.push((f, lock));
        }
        if merged.len() > 4096 {
            return Err(Error::Full);
        }
        self.entries = merged;
        Ok(())
    }
    pub fn close(&mut self, owner: u32, file: File) {
        self.entries
            .retain(|(f, lock)| *f != file || lock.owner != owner);
    }
    pub fn exit(&mut self, owner: u32) {
        self.entries.retain(|(_, lock)| lock.owner != owner);
    }
    pub fn holds(&self, owner: u32) -> bool {
        self.entries.iter().any(|(_, lock)| lock.owner == owner)
    }
}
