//! Immutable rootfs files borrow the received archive mapping. Writes detach bytes.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use prism_abi::{CapSlot, PAGE_SIZE, Rights};
use prism_rt::{cap, mem};

pub struct ArchiveBytes {
    frame: CapSlot,
    /// Where the mapping starts, and the archive's place in it.
    address: u64,
    start: usize,
    len: usize,
    pages: u64,
}

impl ArchiveBytes {
    /// Takes ownership of the transferred frame, including on mapping failure.
    pub fn take(frame: CapSlot, len: usize) -> Option<Arc<Self>> {
        Self::take_at(frame, 0, len)
    }

    /// The archive `len` bytes long that starts `offset` bytes into the frame (the boot
    /// ramdisk's frame, which holds it among the other files): only its pages are mapped.
    pub fn take_at(frame: CapSlot, offset: usize, len: usize) -> Option<Arc<Self>> {
        let first = offset as u64 / PAGE_SIZE;
        let start = offset % PAGE_SIZE as usize;
        let pages = ((start + len) as u64).div_ceil(PAGE_SIZE).max(1);
        let fits = mem::frame_info(frame).is_ok_and(|(_, n)| first + pages <= n);
        match fits.then(|| mem::map_anywhere(frame, Rights::READ, first, pages)) {
            Some(Ok(va)) => Some(Arc::new(Self { frame, address: va, start, len, pages })),
            _ => { let _ = cap::delete(frame); None }
        }
    }
}

impl Deref for ArchiveBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: this object retains the read-only mapping for the slice's lifetime.
        unsafe { core::slice::from_raw_parts((self.address as usize + self.start) as *const u8, self.len) }
    }
}

impl Drop for ArchiveBytes {
    fn drop(&mut self) {
        let _ = mem::unmap_from(0, self.address, self.pages);
        let _ = cap::delete(self.frame);
    }
}

/// A file of a root file system kept in the store (an installed `rootfs:` archive): read
/// from the store the first time anything looks at it, and kept from then on. A program
/// touches a fraction of its root file system (Frigate's is 1.8 GiB); the rest is never
/// in memory, where a boot ramdisk holds all of it.
pub struct StoredFile {
    node: u64,
    start: u64,
    len: usize,
    /// The file's bytes in frames of their own: its page cache, which is also what a
    /// program that maps the file (a library) maps, copy-on-write, with no second copy.
    data: spin::Once<Option<Arc<crate::mm::SharedFrame>>>,
}

/// Bytes of root file system files read from the store so far, and how many files.
pub static STORED_READ: [core::sync::atomic::AtomicU64; 2] = [const { core::sync::atomic::AtomicU64::new(0) }; 2];

/// Root file system files read from the store whose frames are held now, and their pages:
/// the page cache of the stored root file systems, which is also what the programs map
/// (their libraries and their own images). `/proc/meminfo` counts it as Cached.
pub static STORED_KEPT: [core::sync::atomic::AtomicU64; 2] = [const { core::sync::atomic::AtomicU64::new(0) }; 2];

/// (files, pages) of the stored root file systems held in frames now.
pub fn stored_kept() -> (u64, u64) {
    (STORED_KEPT[0].load(core::sync::atomic::Ordering::Relaxed), STORED_KEPT[1].load(core::sync::atomic::Ordering::Relaxed))
}

impl Drop for StoredFile {
    fn drop(&mut self) {
        if let Some(Some(_)) = self.data.get() {
            STORED_KEPT[0].fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
            STORED_KEPT[1].fetch_sub((self.len as u64).div_ceil(4096), core::sync::atomic::Ordering::Relaxed);
        }
    }
}

impl StoredFile {
    pub fn new(node: u64, start: u64, len: usize) -> Self {
        Self { node, start, len, data: spin::Once::new() }
    }

    fn load(&self) -> Option<Arc<crate::mm::SharedFrame>> {
        let image = crate::mm::SharedFrame::new_for(self.len as u64, crate::mm::SHARED_STORED).ok()?;
        let frame = image.frame_cap();
        // Read as the program's owner (the node-wide linuxd holds no store capability
        // of its own).
        let store = prism_store::Store(crate::remote::store_cap());
        let mut done = 0;
        while done < self.len {
            let want = (self.len - done).min(32 << 20);
            match store.read_frame(prism_abi::store::NODE | self.node, self.start + done as u64, want, frame, done) {
                Ok(n) if n > 0 && n <= want => done += n,
                r => {
                    prism_rt::dprintln!("linuxd: root file system node #{} at {}: {:?}; the file reads as empty", self.node, self.start + done as u64, r.map_err(|e| e.msg));
                    return None;
                }
            }
        }
        STORED_READ[0].fetch_add(self.len as u64, core::sync::atomic::Ordering::Relaxed);
        STORED_READ[1].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        STORED_KEPT[0].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        STORED_KEPT[1].fetch_add((self.len as u64).div_ceil(4096), core::sync::atomic::Ordering::Relaxed);
        Some(Arc::new(image))
    }

    /// The file's frames (read from the store the first time).
    pub fn image(&self) -> Option<Arc<crate::mm::SharedFrame>> {
        self.data.call_once(|| if self.len == 0 { None } else { self.load() }).clone()
    }

    pub fn loaded(&self) -> bool {
        self.data.is_completed()
    }

    fn bytes(&self) -> &[u8] {
        match self.data.call_once(|| if self.len == 0 { None } else { self.load() }) {
            Some(f) => &f.as_slice()[..self.len],
            None => &[],
        }
    }
}

#[derive(Clone)]
pub enum Bytes {
    Owned(Vec<u8>),
    Archive { archive: Arc<ArchiveBytes>, start: usize, len: usize },
    Stored(Arc<StoredFile>),
}

impl Bytes {
    pub fn archive(archive: Arc<ArchiveBytes>, start: usize, len: usize) -> Self {
        assert!(start <= archive.len() && len <= archive.len() - start);
        Self::Archive { archive, start, len }
    }

    pub fn as_slice(&self) -> &[u8] { self }

    fn owned(&mut self) -> &mut Vec<u8> {
        if !matches!(self, Self::Owned(_)) { *self = Self::Owned(self.to_vec()); }
        match self { Self::Owned(data) => data, _ => unreachable!() }
    }

    /// The length, without reading a stored file.
    pub fn size(&self) -> usize {
        match self {
            Self::Stored(f) => f.len,
            other => other.len(),
        }
    }

    pub fn resize(&mut self, len: usize, byte: u8) {
        if !matches!(self, Self::Owned(_)) {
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
            Self::Stored(f) => f.bytes(),
        }
    }
}

impl DerefMut for Bytes {
    fn deref_mut(&mut self) -> &mut [u8] { self.owned() }
}
