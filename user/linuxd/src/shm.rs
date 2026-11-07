//! POSIX shared-memory files, scoped to the caller's service/person principal.
//! Names retain objects until unlink; descriptors and VMAs retain unlinked backing.

use crate::linux::*;
use crate::mm::{self, Mm, SharedFrame};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

static NEXT_INO: AtomicU64 = AtomicU64::new(0x10_0000);
static NAMES: Mutex<Vec<(u32, String, Arc<Object>)>> = Mutex::new(Vec::new());

#[derive(Debug)]
struct Data {
    len: u64,
    capacity: u64,
    extents: Vec<(u64, SharedFrame)>,
}

#[derive(Debug)]
pub struct Object {
    pub ino: u64,
    pub mode: u32,
    data: Mutex<Data>,
}

pub fn name(path: &str) -> Result<Option<&str>, i64> {
    let Some(name) = path.strip_prefix("/dev/shm/") else {
        return Ok(None);
    };
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(EINVAL);
    }
    if name.len() > 255 {
        return Err(36);
    }
    Ok(Some(name))
}

pub fn open(owner: u32, name: &str, flags: u32, mode: u32) -> Result<Arc<Object>, i64> {
    let mut names = NAMES.lock();
    if let Some((_, _, object)) = names.iter().find(|(o, n, _)| *o == owner && n == name) {
        if flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL) {
            return Err(EEXIST);
        }
        let object = object.clone();
        if flags & O_TRUNC != 0 {
            if flags & O_ACCMODE == O_RDONLY {
                return Err(EACCES);
            }
            object.resize(0)?;
        }
        return Ok(object);
    }
    if flags & O_CREAT == 0 {
        return Err(ENOENT);
    }
    let object = Arc::new(Object {
        ino: NEXT_INO.fetch_add(1, Ordering::Relaxed),
        mode: mode & 0o777,
        data: Mutex::new(Data {
            len: 0,
            capacity: 0,
            extents: Vec::new(),
        }),
    });
    names.push((owner, String::from(name), object.clone()));
    Ok(object)
}

pub fn unlink(owner: u32, name: &str) -> Result<(), i64> {
    let mut names = NAMES.lock();
    let index = names
        .iter()
        .position(|(o, n, _)| *o == owner && n == name)
        .ok_or(ENOENT)?;
    names.remove(index);
    Ok(())
}

/// glibc sem_open atomically publishes its initialized temporary file with link.
pub fn link(owner: u32, old: &str, new: &str) -> Result<(), i64> {
    let mut names = NAMES.lock();
    let object = names
        .iter()
        .find(|(o, n, _)| *o == owner && n == old)
        .map(|(_, _, f)| f.clone())
        .ok_or(ENOENT)?;
    if names.iter().any(|(o, n, _)| *o == owner && n == new) {
        return Err(EEXIST);
    }
    names.push((owner, String::from(new), object));
    Ok(())
}

pub fn rename(owner: u32, old: &str, new: &str) -> Result<(), i64> {
    let mut names = NAMES.lock();
    let object = names.iter().find(|(o, n, _)| *o == owner && n == old).map(|(_, _, f)| f.clone()).ok_or(ENOENT)?;
    if old == new || names.iter().any(|(o, n, f)| *o == owner && n == new && Arc::ptr_eq(f, &object)) { return Ok(()); }
    names.retain(|(o, n, _)| *o != owner || (n != old && n != new));
    names.push((owner, String::from(new), object));
    Ok(())
}

pub fn listing(owner: u32) -> Vec<(String, u64)> {
    NAMES.lock().iter().filter(|(o, _, _)| *o == owner).map(|(_, n, f)| (n.clone(), f.ino)).collect()
}

pub fn has_names(owner: u32) -> bool {
    NAMES.lock().iter().any(|(o, _, _)| *o == owner)
}

impl Data {
    fn resize(&mut self, len: u64) -> Result<(), i64> {
        if len < self.len && self.extents.iter().any(|(_, f)| f.mapped()) {
            // SIGBUS and revoking pages in every process are not implemented.
            return Err(EBUSY);
        }
        let capacity = len.checked_add(4095).ok_or(ENOMEM)? & !4095;
        if capacity > self.capacity {
            let extent = SharedFrame::new(capacity - self.capacity)?;
            self.extents.push((self.capacity, extent));
            self.capacity = capacity;
        }
        if len < self.len {
            for (at, f) in &self.extents {
                let from = len.max(*at);
                let end = self.len.min(*at + f.len);
                if from < end {
                    f.zero(from - at, end - from);
                }
            }
        }
        self.len = len;
        Ok(())
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> usize {
        let end = self.len.min(offset.saturating_add(out.len() as u64));
        if offset >= end {
            return 0;
        }
        for (at, f) in &self.extents {
            let from = offset.max(*at);
            let to = end.min(*at + f.len);
            if from < to {
                f.read(
                    from - at,
                    &mut out[(from - offset) as usize..(to - offset) as usize],
                );
            }
        }
        (end - offset) as usize
    }
}

impl Object {
    pub fn len(&self) -> u64 {
        self.data.lock().len
    }
    pub fn resize(&self, len: u64) -> Result<(), i64> {
        self.data.lock().resize(len)
    }
    pub fn read(&self, offset: u64, out: &mut [u8]) -> usize {
        self.data.lock().read(offset, out)
    }
    pub fn write(&self, offset: u64, bytes: &[u8], append: bool) -> Result<(usize, u64), i64> {
        let mut d = self.data.lock();
        let offset = if append { d.len } else { offset };
        if bytes.is_empty() {
            return Ok((0, offset));
        }
        let end = offset.checked_add(bytes.len() as u64).ok_or(EINVAL)?;
        if end > d.len {
            d.resize(end)?;
        }
        for (at, f) in &d.extents {
            let from = offset.max(*at);
            let to = end.min(*at + f.len);
            if from < to {
                f.write(
                    from - at,
                    &bytes[(from - offset) as usize..(to - offset) as usize],
                );
            }
        }
        Ok((bytes.len(), end))
    }

    pub fn map(
        &self,
        m: &mut Mm,
        addr: Option<u64>,
        len: u64,
        offset: u64,
        prot: u32,
        shared: bool,
    ) -> Result<u64, i64> {
        let d = self.data.lock();
        let len = len.checked_add(4095).ok_or(EINVAL)? & !4095;
        if len == 0
            || !offset.is_multiple_of(4096)
            || offset
                .checked_add(len)
                .is_none_or(|end| end > mm::page_up(d.len))
        {
            return Err(EINVAL);
        }
        if !shared {
            let start = m.map_anon(addr, len, prot)?;
            d.read(offset, m.mapping_slice(start, len)?);
            return Ok(start);
        }
        let start = m.shared_range(addr, len)?;
        for (at, f) in &d.extents {
            let from = offset.max(*at);
            let to = (offset + len).min(*at + f.len);
            if from < to
                && let Err(e) = m.map_shared(start + from - offset, f, from - at, to - from, prot)
            {
                m.unmap(start, len);
                return Err(e);
            }
        }
        Ok(start)
    }
}
