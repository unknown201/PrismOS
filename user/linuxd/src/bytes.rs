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
/// from the store the first time anything looks at it, and kept while it is used. A
/// program touches a fraction of its root file system (Frigate's is 1.8 GiB); the rest is
/// never in memory, where a boot ramdisk holds all of it. A file nobody maps and nobody
/// has looked at for `IDLE_DROP_MS` gives its frames back (`drop_idle`) and is read
/// again when next wanted: Frigate reads ~3,000 files once as it starts (Python's
/// modules), 690 MiB that stayed for good on VM 136.
pub struct StoredFile {
    node: u64,
    start: u64,
    len: usize,
    /// The file's bytes in frames of their own: its page cache, which is also what a
    /// program that maps the file (a library) maps, copy-on-write, with no second copy.
    data: spin::Mutex<Option<Arc<crate::mm::SharedFrame>>>,
    /// The store could not give the file: it reads as empty, and is not asked again.
    failed: core::sync::atomic::AtomicBool,
    /// When anything last looked at the bytes (uptime ms).
    used: core::sync::atomic::AtomicU64,
    /// Pieces of the file read for a program's private mapping of it (`CHUNK_PAGES`
    /// each, by index), when the whole file was not held: a library is mapped whole and
    /// touched in part (Frigate's 277 mapped libraries held 645 MiB read whole).
    chunks: spin::Mutex<alloc::collections::BTreeMap<u64, Arc<crate::mm::SharedFrame>>>,
    /// In `HELD` (registered by the first load of the image or a chunk).
    registered: core::sync::atomic::AtomicBool,
}

/// Pages of a stored file read at once for a fault in a private mapping of it.
pub const CHUNK_PAGES: u64 = 16;

/// Files at least this long are read in chunks, by `read` and by faults in private
/// mappings of them, until something needs all of the bytes at once.
pub const CHUNKED_MIN: u64 = 256 << 10;

/// How long a file nobody maps stays unread before its frames go back. Long against any
/// one request: a slice of the bytes (`Bytes`' Deref) is only ever held while a request
/// is handled, and the frames it points into are freed this long after it was taken at
/// the soonest.
const IDLE_DROP_MS: u64 = match option_env!("PRISM_STORED_IDLE_MS") {
    // A test's knob: files let go of soon, to read them again and again.
    Some(v) => parse_ms(v),
    None => 120_000,
};

const fn parse_ms(v: &str) -> u64 {
    let b = v.as_bytes();
    let (mut i, mut n) = (0, 0u64);
    while i < b.len() {
        n = n * 10 + (b[i] - b'0') as u64;
        i += 1;
    }
    n
}

/// Stored files whose bytes are held now (registered at load, out at drop or drop_idle).
static HELD: spin::Mutex<Vec<usize>> = spin::Mutex::new(Vec::new());

/// Give back the frames of stored files nobody maps that were not looked at for
/// `IDLE_DROP_MS`. Returns (files, pages) given back, and of the files kept: (looked at
/// lately, mapped or held, busy).
pub fn drop_idle() -> (u64, u64, [u64; 3]) {
    use core::sync::atomic::Ordering;
    let now = prism_rt::sys::uptime_ms();
    let mut gone = Vec::new();
    let (mut files, mut pages, mut kept) = (0, 0, [0u64; 3]);
    {
        let mut held = HELD.lock();
        held.retain(|&p| {
            // SAFETY: an entry is removed (under this lock) before its file is freed.
            let f = unsafe { &*(p as *const StoredFile) };
            if now.saturating_sub(f.used.load(Ordering::Relaxed)) < IDLE_DROP_MS {
                kept[0] += 1;
                return true;
            }
            // A file being read in or looked at right now is left for the next round.
            let (Some(mut g), Some(mut c)) = (f.data.try_lock(), f.chunks.try_lock()) else {
                kept[2] += 1;
                return true;
            };
            let mut keep = false;
            match &*g {
                // Mapped by a program (its frames are in the mapping: dropped here they
                // would stay, and a second copy be read), or held by a request: kept.
                Some(img) if Arc::strong_count(img) > 1 || img.mapped() => keep = true,
                Some(_) => {
                    gone.push(g.take());
                    files += 1;
                    pages += (f.len as u64).div_ceil(4096);
                    STORED_KEPT[0].fetch_sub(1, Ordering::Relaxed);
                    STORED_KEPT[1].fetch_sub((f.len as u64).div_ceil(4096), Ordering::Relaxed);
                }
                None => {}
            }
            // Chunks no mapping holds go the same way.
            c.retain(|_, ch| {
                if Arc::strong_count(ch) > 1 || ch.mapped() {
                    return true;
                }
                let n = ch.len.div_ceil(4096);
                pages += n;
                STORED_KEPT[1].fetch_sub(n, Ordering::Relaxed);
                gone.push(Some(ch.clone()));
                false
            });
            keep |= !c.is_empty();
            if keep {
                kept[1] += 1;
            } else {
                f.registered.store(false, Ordering::Relaxed);
            }
            keep
        });
    }
    // The frames go after the locks (an unmap and a shootdown each).
    drop(gone);
    (files, pages, kept)
}

/// Chunks read for faults in private mappings of stored files, so far.
pub static CHUNKS_READ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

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
        let me = self as *const StoredFile as usize;
        HELD.lock().retain(|&p| p != me);
        if self.data.get_mut().is_some() {
            STORED_KEPT[0].fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
            STORED_KEPT[1].fetch_sub((self.len as u64).div_ceil(4096), core::sync::atomic::Ordering::Relaxed);
        }
        for ch in self.chunks.get_mut().values() {
            STORED_KEPT[1].fetch_sub(ch.len.div_ceil(4096), core::sync::atomic::Ordering::Relaxed);
        }
    }
}

impl StoredFile {
    pub fn new(node: u64, start: u64, len: usize) -> Self {
        Self { node, start, len, data: spin::Mutex::new(None), failed: core::sync::atomic::AtomicBool::new(false), used: core::sync::atomic::AtomicU64::new(0),
            chunks: spin::Mutex::new(alloc::collections::BTreeMap::new()), registered: core::sync::atomic::AtomicBool::new(false) }
    }

    /// The file's length in bytes.
    pub fn len(&self) -> usize { self.len }

    fn register(&self) {
        if !self.registered.swap(true, core::sync::atomic::Ordering::Relaxed) {
            HELD.lock().push(self as *const StoredFile as usize);
        }
    }

    /// Bytes from `pos` into `out` from the chunks, when the file is large and not held
    /// whole (ld.so reads a library's header before it maps the library; reading it
    /// through `Bytes` read all of it). None: read it as a whole (`Bytes`' Deref).
    pub fn read_at(&self, pos: usize, out: &mut [u8]) -> Option<usize> {
        if (self.len as u64) < CHUNKED_MIN || self.failed.load(core::sync::atomic::Ordering::Relaxed) || self.data.lock().is_some() {
            return None;
        }
        let chunk = (CHUNK_PAGES * 4096) as usize;
        let mut k = 0;
        while k < out.len() && pos + k < self.len {
            let at = pos + k;
            let ch = self.chunk((at / chunk) as u64)?;
            let bytes = &ch.as_slice()[..((self.len - at / chunk * chunk).min(chunk))];
            let from = at % chunk;
            let n = (bytes.len() - from).min(out.len() - k);
            out[k..k + n].copy_from_slice(&bytes[from..from + n]);
            k += n;
        }
        Some(k)
    }

    /// Chunk `idx` of the file (`CHUNK_PAGES` pages from `idx * CHUNK_PAGES`), read from
    /// the store if no mapping has it: what a fault in a private mapping of the file
    /// attaches. None past the end, or when the store cannot give it.
    pub fn chunk(&self, idx: u64) -> Option<Arc<crate::mm::SharedFrame>> {
        use core::sync::atomic::Ordering;
        self.used.store(prism_rt::sys::uptime_ms(), Ordering::Relaxed);
        let off = idx.checked_mul(CHUNK_PAGES * 4096)? as usize;
        if off >= self.len || self.failed.load(Ordering::Relaxed) {
            return None;
        }
        let mut c = self.chunks.lock();
        if let Some(ch) = c.get(&idx) {
            return Some(ch.clone());
        }
        let want = (self.len - off).min((CHUNK_PAGES * 4096) as usize);
        let image = crate::mm::SharedFrame::new_for(want as u64, crate::mm::SHARED_STORED).ok()?;
        let store = prism_store::Store(crate::remote::store_cap());
        let mut done = 0;
        while done < want {
            match store.read_frame(prism_abi::store::NODE | self.node, self.start + (off + done) as u64, want - done, image.frame_cap(), done) {
                Ok(n) if n > 0 && n <= want - done => done += n,
                r => {
                    prism_rt::dprintln!("linuxd: root file system node #{} at {}: {:?}; a mapping of it cannot be filled", self.node, self.start + (off + done) as u64, r.map_err(|e| e.msg));
                    return None;
                }
            }
        }
        STORED_READ[0].fetch_add(want as u64, Ordering::Relaxed);
        STORED_KEPT[1].fetch_add((want as u64).div_ceil(4096), Ordering::Relaxed);
        CHUNKS_READ.fetch_add(1, Ordering::Relaxed);
        let ch = Arc::new(image);
        c.insert(idx, ch.clone());
        drop(c);
        self.register();
        Some(ch)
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

    /// The frames, read from the store if they are not held (under the data lock: two
    /// readers of the same file wait for one read).
    fn held(&self) -> Option<Arc<crate::mm::SharedFrame>> {
        use core::sync::atomic::Ordering;
        self.used.store(prism_rt::sys::uptime_ms(), Ordering::Relaxed);
        let mut g = self.data.lock();
        if g.is_none() && self.len != 0 && !self.failed.load(Ordering::Relaxed) {
            match self.load() {
                Some(f) => {
                    *g = Some(f);
                    self.register();
                }
                None => self.failed.store(true, Ordering::Relaxed),
            }
        }
        g.clone()
    }

    /// The file's frames (read from the store if they are not held).
    pub fn image(&self) -> Option<Arc<crate::mm::SharedFrame>> {
        self.held()
    }

    /// Are its bytes in memory now (or known to be unreadable)?
    pub fn loaded(&self) -> bool {
        self.len == 0 || self.failed.load(core::sync::atomic::Ordering::Relaxed) || self.data.lock().is_some()
    }

    fn bytes(&self) -> &[u8] {
        match self.held() {
            // SAFETY: the frames stay mapped until `drop_idle` lets them go, which it
            // does IDLE_DROP_MS after `held` noted this use at the soonest; the slice
            // lives for the request that asked for it (see IDLE_DROP_MS).
            Some(f) => unsafe { core::slice::from_raw_parts(f.as_slice().as_ptr(), self.len) },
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
