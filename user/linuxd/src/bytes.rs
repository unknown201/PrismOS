//! Immutable rootfs files borrow the received archive mapping. Writes detach bytes.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use prism_abi::{CapSlot, PAGE_SIZE, Rights};
use prism_rt::{cap, mem};

pub struct ArchiveBytes {
    frame: CapSlot,
    address: u64,
    len: usize,
    pages: u64,
}

impl ArchiveBytes {
    /// Takes ownership of the transferred frame, including on mapping failure.
    pub fn take(frame: CapSlot, len: usize) -> Option<Arc<Self>> {
        let pages = (len as u64).div_ceil(PAGE_SIZE).max(1);
        match mem::map_frame(frame, pages, Rights::READ) {
            Ok(address) => Some(Arc::new(Self { frame, address, len, pages })),
            Err(_) => { let _ = cap::delete(frame); None }
        }
    }
}

impl Deref for ArchiveBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: this object retains the read-only mapping for the slice's lifetime.
        unsafe { core::slice::from_raw_parts(self.address as *const u8, self.len) }
    }
}

impl Drop for ArchiveBytes {
    fn drop(&mut self) {
        let _ = mem::unmap_from(0, self.address, self.pages);
        let _ = cap::delete(self.frame);
    }
}

#[derive(Clone)]
pub enum Bytes {
    Owned(Vec<u8>),
    Archive { archive: Arc<ArchiveBytes>, start: usize, len: usize },
}

impl Bytes {
    pub fn archive(archive: Arc<ArchiveBytes>, start: usize, len: usize) -> Self {
        assert!(start <= archive.len() && len <= archive.len() - start);
        Self::Archive { archive, start, len }
    }

    pub fn as_slice(&self) -> &[u8] { self }

    fn owned(&mut self) -> &mut Vec<u8> {
        if matches!(self, Self::Archive { .. }) { *self = Self::Owned(self.to_vec()); }
        match self { Self::Owned(data) => data, Self::Archive { .. } => unreachable!() }
    }

    pub fn resize(&mut self, len: usize, byte: u8) {
        if matches!(self, Self::Archive { .. }) {
            let mut data = self[..len.min(self.len())].to_vec();
            data.resize(len, byte);
            *self = Self::Owned(data);
        } else {
            self.owned().resize(len, byte);
        }
    }
}

impl From<Vec<u8>> for Bytes {
    fn from(data: Vec<u8>) -> Self { Self::Owned(data) }
}

impl Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Owned(data) => data,
            Self::Archive { archive, start, len } => &archive[*start..*start + *len],
        }
    }
}

impl DerefMut for Bytes {
    fn deref_mut(&mut self) -> &mut [u8] { self.owned() }
}
