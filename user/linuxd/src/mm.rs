//! A Linux process's memory, seen from the personality.
//!
//! Every frame mapped into the foreign process is also mapped into `linuxd` at a fixed
//! offset (the task's *mirror*), so a user pointer `p` is readable here at `mirror + p`.
//! Each task gets a 4 TiB window; the foreign process may only use addresses below 4 TiB.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use prism_abi::{CapSlot, PAGE_SIZE, Rights, slots};
use prism_rt::{cap, mem};

use crate::linux::*;

pub const SLOT_SIZE: u64 = 0x0100_0000_0000;
/// Each task's memory is mirrored into linuxd at `MIRROR_BASE + slot * SLOT_SIZE`: above
/// linuxd's own mappings (`mem::reserve_va` from 16 TiB, the heap at 32 TiB) and below the
/// program-info and IPC pages near 128 TiB. (The mirrors used to start at 16 TiB, where
/// frames linuxd maps for itself could land on slot 0's pages.)
pub const MIRROR_BASE: u64 = 0x2100_0000_0000;
/// Processes of the program at once (a slot of mirror space each): as many as fit below
/// the program-info pages. 64 was too few for Frigate: its recording maintainer starts an
/// ffmpeg per waiting segment of every camera at once (soak 98: forks refused).
pub const MAX_TASKS: usize = 94;
/// The largest physically contiguous run an anonymous mapping asks for (pages): 2 MiB.
const ANON_CHUNK: u64 = 512;
const _: () = assert!(MIRROR_BASE + MAX_TASKS as u64 * SLOT_SIZE <= prism_abi::INIT_STACK_TOP - (1 << 30));
/// Foreign addresses must stay below this.
pub const USER_LIMIT: u64 = SLOT_SIZE;
/// PRISM_ANON_MEM=1 (build time; step 1 of docs/proposals/2026-11-16-forked-memory.md):
/// private anonymous memory that is populated on first touch (map_lazy: brk, stacks,
/// large mmaps; PROT_NONE reservations) is a range of one kernel AnonMem object per
/// process, indexed by address. The kernel fills its pages at 4 KiB on first touch,
/// through the process's mapping or linuxd's mirror, without a fault message to linuxd.
pub const ANON_MEM: bool = match option_env!("PRISM_ANON_MEM") {
    Some(v) => v.len() == 1 && v.as_bytes()[0] == b'1',
    None => false,
};
/// Pages unmapped from anonymous VMAs are freed in batches of this many (the mirror's
/// lazy unmaps must have been flushed first), or sooner when the range is mapped again.
const DECOMMIT_BATCH: u64 = 2048;
pub const STACK_TOP: u64 = 0x00FF_F000_0000;
/// The main thread's stack, backed eagerly (no growth on fault yet): Linux's default
/// 8 MiB, so deep recursion in Python/YAML/pydantic does not fault where Linux would not.
pub const STACK_SIZE: u64 = 8 << 20;
/// What RLIMIT_STACK reports. glibc makes it the default thread stack size, and thread
/// stacks are eagerly backed here too, so it stays below the main stack.
pub const STACK_LIMIT: u64 = 2 << 20;
/// Anonymous mappings grow down from here.
pub const MMAP_TOP: u64 = 0x00FF_0000_0000;
/// Where mappings placed by linuxd stop going down (see `find_free`): the loader keeps
/// the program, its heap and its interpreter below this.
pub const MMAP_FLOOR: u64 = MMAP_TOP / 2;

/// A frame capability linuxd owns: (slot, id, physical address it named when made).
#[derive(Debug)]
struct FrameRef(CapSlot, u64, u64);

static NEXT_FRAME_ID: AtomicU64 = AtomicU64::new(1);
/// `FrameRef.2` of a kernel anonymous object (no physical address of its own).
const ANON_OBJECT: u64 = u64::MAX;

impl FrameRef {
    fn new(cap: CapSlot) -> Self {
        let phys = mem::frame_info(cap).map(|(p, _)| p).unwrap_or(0);
        Self(cap, NEXT_FRAME_ID.fetch_add(1, Ordering::Relaxed), phys)
    }

    /// A kernel anonymous object in a frame's place (shared anonymous memory, `map_shared_anon`):
    /// mapped the same way, its pages filled by the kernel on first touch.
    fn new_anon(cap: CapSlot) -> Self {
        Self(cap, NEXT_FRAME_ID.fetch_add(1, Ordering::Relaxed), ANON_OBJECT)
    }

    fn is_anon(&self) -> bool {
        self.2 == ANON_OBJECT
    }

    /// Pages it holds: a frame's all, an anonymous object's those touched so far.
    fn pages_held(&self) -> u64 {
        if self.is_anon() { mem::anon_stats(self.0).map_or(0, |s| s.present) } else { mem::frame_info(self.0).map_or(0, |(_, n)| n) }
    }

    /// Does the slot still name the frame it was made for? A slot deleted by someone else
    /// and reused names another frame: every map through it maps the wrong memory.
    fn intact(&self) -> bool {
        if self.is_anon() {
            return mem::anon_stats(self.0).is_ok();
        }
        mem::frame_info(self.0).is_ok_and(|(p, _)| p == self.2)
    }
}

impl Drop for FrameRef {
    fn drop(&mut self) {
        if !self.intact() {
            prism_rt::dprintln!("linuxd: frame #{} (slot {}, {:#x}) was deleted by someone else: the slot names {:?} now; left alone",
                self.1, self.0, self.2, mem::frame_info(self.0));
            return;
        }
        let _ = cap::delete(self.0);
    }
}

pub struct Vma {
    pub start: u64,
    pub end: u64,
    pub prot: u32,
    /// None: not populated yet (private anonymous memory before its first touch, or a
    /// PROT_NONE reservation); `populate` gives a chunk its frame.
    frame: Option<Arc<FrameRef>>,
    /// Page offset into the frame object where this VMA begins.
    frame_off: u64,
    shared: bool,
    may_write: bool,
    grows_down: bool,
    /// Copy-on-write: the frame is (or was) shared with another address space after
    /// `fork`, so the process maps it without write access whatever `prot` says. The
    /// first write, by the process (a fault) or by linuxd (an output buffer), copies
    /// this VMA's chunk into a frame of its own.
    cow: bool,
    /// A range of the process's AnonMem object (`ANON_MEM`): no frame, both mappings
    /// made up front, pages filled by the kernel on first touch.
    anon: bool,
    /// A program image whose pages this anonymous VMA holds shared (`ANON_MEM`'s private
    /// file mappings, `AnonAttach`): kept so the image cache sees it mapped.
    image: Option<Arc<FrameRef>>,
    /// A private mapping of a stored root file system file not read yet (`ANON_MEM`): the
    /// file, and its page at `start`. Nothing is mapped; a fault reads the chunk it falls
    /// in (`StoredFile::chunk`) and attaches it, and that range becomes anonymous.
    file: Option<(Arc<crate::bytes::StoredFile>, u64)>,
    /// The last operation that changed this mapping (its page tables, frame or
    /// copy-on-write state), and when (`SEQ`): for a fault that finds them disagreeing.
    last: (&'static str, u64),
}

static SEQ: AtomicU64 = AtomicU64::new(1);

/// Kernel map, unmap and protect calls this file makes, by call site (diagnostics: which
/// memory work costs linuxd kernel time; printed and reset in linuxd's 30 s summary).
pub static SITES: [AtomicU64; 11] = [const { AtomicU64::new(0) }; 11];
pub const SITE_NAMES: [&str; 11] = ["window", "munmap", "anon", "populate", "file", "unmap", "protect", "cow", "fork", "clear", "window_drop"];
const S_WINDOW: usize = 0;
const S_MUNMAP: usize = 1;
const S_ANON: usize = 2;
const S_POPULATE: usize = 3;
const S_FILE: usize = 4;
const S_UNMAP: usize = 5;
const S_PROTECT: usize = 6;
const S_COW: usize = 7;
const S_FORK: usize = 8;
const S_CLEAR: usize = 9;
const S_WINDOW_DROP: usize = 10;
fn site(i: usize) {
    SITES[i].fetch_add(1, Ordering::Relaxed);
}

fn seq() -> u64 { SEQ.fetch_add(1, Ordering::Relaxed) }

/// Copy-on-write granularity: a write copies this much of a shared VMA, not all of it.
const COW_CHUNK: u64 = 64 << 10;

/// Private anonymous memory is populated on first touch (`populate`), this much around
/// the touched address; a mapping smaller than `LAZY_MIN` is populated up front (one
/// syscall instead of a fault). Zeroing is the kernel's: a fresh frame never leaks.
const LAZY_CHUNK: u64 = 64 << 10;
const LAZY_MIN: u64 = 128 << 10;

/// What the process maps a VMA with: never writable while it is copy-on-write.
/// Stable backing for a shared-memory extent. The object has a local mapping for
/// read/write syscalls; process VMAs retain the frame even after unlink/close.
#[derive(Debug)]
pub struct SharedFrame {
    frame: Arc<FrameRef>,
    va: u64,
    pub len: u64,
    kind: usize,
}

/// What a SharedFrame holds, for SHARED_BY_KIND: other, a stored file's bytes (the root
/// file system's page cache), a /dev/shm or memory-mount file, a shared file mapping's
/// chunk, a cached program image.
pub const SHARED_OTHER: usize = 0;
pub const SHARED_STORED: usize = 1;
pub const SHARED_SHM: usize = 2;
pub const SHARED_FILEMAP: usize = 3;
pub const SHARED_IMAGE: usize = 4;
/// Private mappings of stored files made lazily, and the faults that filled a chunk of one.
pub static LAZY_FILE_MAPS: AtomicU64 = AtomicU64::new(0);
pub static LAZY_FILE_FAULTS: AtomicU64 = AtomicU64::new(0);
pub static SHARED_BY_KIND: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];

/// Bytes of shared memory alive (SharedFrame backings: /dev/shm, memory mounts, MAP_SHARED
/// anonymous memory): /proc/meminfo's Shmem.
pub static SHARED_BYTES: AtomicU64 = AtomicU64::new(0);

impl SharedFrame {
    pub fn new(len: u64) -> Result<Self, i64> {
        Self::new_for(len, SHARED_OTHER)
    }

    pub fn new_for(len: u64, kind: usize) -> Result<Self, i64> {
        let len = len.checked_add(PAGE_SIZE - 1).ok_or(ENOMEM)? & !(PAGE_SIZE - 1);
        if len == 0 { return Err(EINVAL); }
        let frame = mem::alloc_frames(len / PAGE_SIZE).map_err(|_| ENOMEM)?;
        let frame = Arc::new(FrameRef::new(frame));
        site(S_WINDOW);
        let va = mem::map_anywhere(frame.0, Rights::RW, 0, len / PAGE_SIZE).map_err(|_| ENOMEM)?;
        // SAFETY: the newly allocated extent is mapped writable for its whole length.
        unsafe { core::ptr::write_bytes(va as *mut u8, 0, len as usize); }
        SHARED_BYTES.fetch_add(len, Ordering::Relaxed);
        SHARED_BY_KIND[kind].fetch_add(len, Ordering::Relaxed);
        Ok(Self { frame, va, len, kind })
    }

    pub fn mapped(&self) -> bool { Arc::strong_count(&self.frame) > 1 }
    /// The frame, for a store read straight into it.
    pub fn frame_cap(&self) -> CapSlot { self.frame.0 }
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: the backing's own mapping lives for self's lifetime.
        unsafe { core::slice::from_raw_parts(self.va as *const u8, self.len as usize) }
    }
    pub fn id(&self) -> u64 { self.frame.1 }

    pub fn read(&self, offset: u64, out: &mut [u8]) {
        assert!(offset <= self.len && out.len() as u64 <= self.len - offset);
        // SAFETY: the backing's own mapping lives for self's lifetime.
        unsafe { core::ptr::copy_nonoverlapping((self.va + offset) as *const u8, out.as_mut_ptr(), out.len()); }
    }

    pub fn write(&self, offset: u64, data: &[u8]) {
        assert!(offset <= self.len && data.len() as u64 <= self.len - offset);
        // SAFETY: the backing's own mapping lives for self's lifetime.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), (self.va + offset) as *mut u8, data.len()); }
    }

    pub fn zero(&self, offset: u64, len: u64) {
        assert!(offset <= self.len && len <= self.len - offset);
        // SAFETY: checked against the live writable extent above.
        unsafe { core::ptr::write_bytes((self.va + offset) as *mut u8, 0, len as usize); }
    }
}

impl Drop for SharedFrame {
    fn drop(&mut self) {
        site(S_WINDOW_DROP);
        SHARED_BYTES.fetch_sub(self.len, Ordering::Relaxed);
        SHARED_BY_KIND[self.kind].fetch_sub(self.len, Ordering::Relaxed);
        let _ = mem::unmap_from(0, self.va, self.len / PAGE_SIZE);
    }
}

/// Pages by kind for `Mm::mem_scan`, each [held, dirty, accessed but not dirty]: private
/// memory populated or mapped eagerly (`fresh`), copies made by a copy-on-write write
/// (`copied`), frames still shared copy-on-write with a relative (`cow`).
#[derive(Default, Clone, Copy)]
pub struct MemScan {
    pub fresh: [u64; 3],
    pub copied: [u64; 3],
    pub cow: [u64; 3],
    /// Anonymous-object memory (`ANON_MEM`), already 4 KiB, from the object: [pages
    /// held, of them shared with relatives since a fork, held counted once over all
    /// holders, dirty in the process's or the mirror's tables (accessible ranges)].
    pub anon: [u64; 4],
}

impl MemScan {
    /// Pages 4 KiB granularity would not have allocated: held but never written.
    pub fn would_save(&self) -> u64 {
        (self.fresh[0] - self.fresh[1]) + (self.copied[0] - self.copied[1])
    }

    pub fn add(&mut self, o: &MemScan) {
        for i in 0..3 {
            self.fresh[i] += o.fresh[i];
            self.copied[i] += o.copied[i];
            self.cow[i] += o.cow[i];
        }
        for i in 0..4 {
            self.anon[i] += o.anon[i];
        }
    }
}

pub struct Mm {
    mirror: u64,
    process: CapSlot,
    vmas: Vec<Vma>,
    /// The process's anonymous memory object (`ANON_MEM`), made on first use.
    anon: Option<CapSlot>,
    /// Page ranges (first page, pages) unmapped from anonymous VMAs whose pages are
    /// still to be freed, and their pages in all.
    decommits: Vec<(u64, u64)>,
    decommit_pages: u64,
    /// RLIMIT_DATA in bytes (None: unlimited). Kept across exec and given to fork
    /// children. With `ANON_MEM`, an anonymous object made while it is set (at the
    /// program's start, after exec) draws on a budget of its own of that size: touching
    /// beyond it is SIGBUS (the kernel's FAULT_NO_MEMORY), not a node out of memory.
    pub data_limit: Option<u64>,
    /// The budget its anonymous memory is charged to: its owner's (`remote::pool_of`).
    pub pool: CapSlot,
    pub brk_start: u64,
    pub brk: u64,
    mmap_cursor: u64,
    /// The last page-table operations on the process (what, first page, pages, physical
    /// address of the first page; 0 for an unmap), for a fault that finds the page tables
    /// disagreeing with the record.
    hist: alloc::collections::VecDeque<(&'static str, u64, u64, u64)>,
    /// Who is inside right now (linuxd thread index + 1, and what): two at once means the
    /// task's lock did not keep them apart, and the record and page tables part.
    inside: AtomicU64,
    inside_what: core::cell::Cell<&'static str>,
}

/// Marks an `Mm` entered for the length of an operation (see `Mm::enter`).
pub struct Inside(*const AtomicU64, u64);

impl Drop for Inside {
    fn drop(&mut self) {
        if self.1 != 0 {
            // SAFETY: the Mm outlives the operation that entered it (a local of that call).
            let _ = unsafe { &*self.0 }.compare_exchange(self.1, 0, Ordering::AcqRel, Ordering::Relaxed);
        }
    }
}

const HIST: usize = 2048;

fn rights_for(prot: u32) -> Rights {
    let mut r = Rights::READ;
    if prot & PROT_WRITE != 0 {
        r |= Rights::WRITE;
    }
    if prot & PROT_EXEC != 0 {
        r |= Rights::EXEC;
    }
    r
}

/// Unmap `pages` at `start` from a Linux process. A failure means the page tables and
/// linuxd's record disagree (the kernel unmaps nothing unless every page is mapped): say so.
fn unmap_process(process: CapSlot, start: u64, pages: u64, why: &str) {
    site(S_MUNMAP);
    if let Err(e) = mem::unmap_from(process, start, pages) {
        prism_rt::dprintln!("linuxd: {why}: unmapping {pages} page(s) at {start:#x} failed: {e:?}");
    }
}

pub fn page_up(v: u64) -> u64 {
    v.next_multiple_of(PAGE_SIZE)
}

pub fn page_down(v: u64) -> u64 {
    v & !(PAGE_SIZE - 1)
}

impl Mm {
    pub fn new(slot: usize, process: CapSlot) -> Mm {
        Mm {
            mirror: MIRROR_BASE + slot as u64 * SLOT_SIZE,
            process,
            vmas: Vec::new(),
            anon: None,
            decommits: Vec::new(),
            decommit_pages: 0,
            data_limit: None,
            pool: slots::MEMORY_POOL,
            brk_start: 0,
            brk: 0,
            mmap_cursor: MMAP_TOP,
            hist: alloc::collections::VecDeque::new(),
            inside: AtomicU64::new(0),
            inside_what: core::cell::Cell::new(""),
        }
    }

    /// Enter for `what`; another thread already inside is named on the console.
    fn enter(&self, what: &'static str) -> Inside {
        let me = prism_rt::thread_block().thread_index as u64 + 1;
        match self.inside.compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                self.inside_what.set(what);
                Inside(&self.inside, me)
            }
            Err(other) if other == me => Inside(&self.inside, 0),
            Err(other) => {
                prism_rt::dprintln!("linuxd: {what} by thread {} while thread {} is inside the same memory map ({}): the task lock let two in",
                    me - 1, other - 1, self.inside_what.get());
                Inside(&self.inside, 0)
            }
        }
    }

    /// Note a page-table operation on the process (`frame` 0: an unmap).
    fn note(&mut self, what: &'static str, start: u64, pages: u64, frame: CapSlot, off: u64) {
        let phys = if frame == 0 { 0 } else { mem::frame_info(frame).map(|(p, _)| p + off * PAGE_SIZE).unwrap_or(1) };
        if self.hist.len() >= HIST { self.hist.pop_front(); }
        self.hist.push_back((what, start, pages, phys));
    }

    /// The noted operations that covered `page`, oldest first.
    fn history(&self, page: u64) -> String {
        let mut out = String::new();
        for (what, start, pages, phys) in self.hist.iter().filter(|h| h.1 <= page && page < h.1 + h.2 * PAGE_SIZE) {
            let at = if *phys > 1 { phys + (page - start) } else { *phys };
            out += &alloc::format!(" [{what} {start:#x}+{pages}: {at:#x}]");
        }
        out
    }

    /// Is `addr` in a mapping that has no frame yet (populated on the first touch)?
    pub fn unpopulated(&self, addr: u64) -> bool {
        self.at(addr).is_some_and(|i| self.vmas[i].frame.is_none() && !self.vmas[i].anon)
    }

    /// Is [addr, addr+len) inside user space and free of mappings (reservations count)?
    pub fn range_free(&self, addr: u64, len: u64) -> bool {
        let len = page_up(len);
        len != 0 && addr.checked_add(len).is_some_and(|end| end <= USER_LIMIT) && !self.overlaps(addr, addr + len)
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        !self.range(start, end).is_empty()
    }

    /// Find a free range of `len` bytes, honouring `hint` when it is free.
    fn find_free(&mut self, hint: u64, len: u64) -> Option<u64> {
        if hint != 0 && hint.is_multiple_of(PAGE_SIZE) && hint + len <= USER_LIMIT && !self.overlaps(hint, hint + len) {
            return Some(hint);
        }
        // Downward from the cursor; when that runs out, once more from the top. The cursor
        // only ever went down, so a process that maps and unmaps without end used the
        // whole range up and then got ENOMEM with nearly all of it free: Frigate maps a
        // shared-memory frame for every picture, some 12 MiB of addresses a second, and
        // after about a day its mmap failed, the thread that asked died and no recording
        // was kept (VM 136, 2026-11-17 to 2026-12-03, every 24 to 34 hours).
        let from = self.mmap_cursor;
        let found = self.free_below(from, len).or_else(|| if from < MMAP_TOP { self.free_below(MMAP_TOP, len) } else { None })?;
        self.mmap_cursor = found;
        Some(found)
    }

    /// The highest free range of `len` bytes that ends at or below `top` and starts at or
    /// above MMAP_FLOOR (below that are the program, its heap and what it asked for by
    /// address).
    fn free_below(&self, top: u64, len: u64) -> Option<u64> {
        let mut cand = top.checked_sub(len)?;
        loop {
            if cand < MMAP_FLOOR {
                return None;
            }
            match self.vmas.iter().filter(|v| v.start < cand + len && cand < v.end).map(|v| v.start).min() {
                None => return Some(cand),
                Some(s) => cand = s.checked_sub(len)?,
            }
        }
    }

    /// Map fresh zeroed private memory at `addr` (or a free place when `addr` is None):
    /// with `ANON_MEM` a range of the anonymous object like `map_lazy` (the kernel fills
    /// what is touched, at 4 KiB: ld.so's image, a file's private copy, MAP_POPULATE and
    /// the signal trampoline are written or read through it at once anyway), else frames
    /// up front (`map_frames`).
    pub fn map_anon(&mut self, addr: Option<u64>, len: u64, prot: u32) -> Result<u64, i64> {
        if ANON_MEM {
            return self.map_lazy(addr, len, prot);
        }
        self.map_frames(addr, len, prot)
    }

    /// Fresh zeroed memory with frames up front: private memory without `ANON_MEM`, and
    /// MAP_SHARED anonymous memory (marked shared by the caller) always.
    pub fn map_frames(&mut self, addr: Option<u64>, len: u64, prot: u32) -> Result<u64, i64> {
        let _inside = self.enter("map_anon");
        if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC | PROT_GROWSDOWN) != 0 { return Err(EINVAL); }
        let grows_down = prot & PROT_GROWSDOWN != 0;
        let prot = prot & !PROT_GROWSDOWN;
        let len = page_up(len);
        if len == 0 {
            return Err(EINVAL);
        }
        let start = match addr {
            Some(a) => {
                if !a.is_multiple_of(PAGE_SIZE) || a + len > USER_LIMIT {
                    return Err(EINVAL);
                }
                self.unmap(a, len);
                a
            }
            None => self.find_free(0, len).ok_or(ENOMEM)?,
        };
        // Physical memory comes in runs of at most ANON_CHUNK pages, one VMA each: a
        // single run for a whole mapping (an 80 MB ffmpeg image, a 30 MB frame buffer)
        // is not to be had once memory has fragmented, and finding one scans the
        // frame bitmap end to end.
        let mut done = 0u64;
        let mut chunk = ANON_CHUNK;
        while done < len {
            // Smaller runs when a big one is not to be had (free memory fragments as
            // processes come and go); the size found is kept for the next piece.
            let (frame, pages) = loop {
                let pages = ((len - done) / PAGE_SIZE).min(chunk);
                match mem::alloc_frames_from(self.pool, pages, 1) {
                    Ok(f) => break (f, pages),
                    Err(_) if chunk > 1 => chunk /= 2,
                    Err(_) => {
                        self.unmap(start, done);
                        prism_rt::dprintln!("linuxd: out of memory mapping {} pages ({} done), pool {:?}", len / PAGE_SIZE, done / PAGE_SIZE, mem::pool_remaining());
                        return Err(ENOMEM);
                    }
                }
            };
            let piece = pages * PAGE_SIZE;
            let at = start + done;
            let fr = Arc::new(FrameRef::new(frame));
            site(S_ANON);
            if mem::map_into(0, frame, self.mirror + at, Rights::RW, 0, pages).is_err() {
                self.unmap(start, done);
                return Err(ENOMEM);
            }
            site(S_ANON);
            if prot != 0 && let Err(e) = mem::map_into(self.process, frame, at, rights_for(prot), 0, pages) {
                site(S_ANON);
                let _ = mem::unmap_from(0, self.mirror + at, pages);
                prism_rt::dprintln!("linuxd: map into process failed: {e:?}");
                self.unmap(start, done);
                return Err(ENOMEM);
            }
            if prot != 0 { self.note("map", at, pages, frame, 0); }
            let i = self.vmas.partition_point(|v| v.start <= at);
            self.vmas.insert(i, Vma { start: at, end: at + piece, prot, frame: Some(fr), frame_off: 0, shared: false, may_write: true, grows_down, cow: false, anon: false, image: None, file: None, last: ("new", seq()) });
            done += piece;
        }
        Ok(start)
    }

    /// MAP_SHARED anonymous memory filled on first touch: one kernel anonymous object for
    /// the whole mapping, mapped into the process and linuxd's mirror as a frame would be
    /// and shared, not cloned, by a fork. Linux fills such memory on touch as well:
    /// nginx asks Frigate's VOD caches for 527 MiB this way and touches a few of them,
    /// which up front cost VM 136 that much memory. Charged to the process's budget
    /// page by page as the kernel fills it.
    pub fn map_shared_anon(&mut self, addr: Option<u64>, len: u64, prot: u32) -> Result<u64, i64> {
        let _inside = self.enter("map_shared_anon");
        if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 { return Err(EINVAL); }
        let len = page_up(len);
        if len == 0 {
            return Err(EINVAL);
        }
        let start = match addr {
            Some(a) => {
                if !a.is_multiple_of(PAGE_SIZE) || a.checked_add(len).is_none_or(|end| end > USER_LIMIT) {
                    return Err(EINVAL);
                }
                self.unmap(a, len);
                a
            }
            None => self.find_free(0, len).ok_or(ENOMEM)?,
        };
        let pages = len / PAGE_SIZE;
        let obj = mem::anon_create(self.pool, pages).map_err(|e| {
            prism_rt::dprintln!("linuxd: shared anonymous memory of {pages} pages: {e:?}");
            ENOMEM
        })?;
        let fr = Arc::new(FrameRef::new_anon(obj));
        site(S_ANON);
        if mem::map_into(0, obj, self.mirror + start, Rights::RW, 0, pages).is_err() {
            return Err(ENOMEM);
        }
        site(S_ANON);
        if prot != 0 && let Err(e) = mem::map_into(self.process, obj, start, rights_for(prot), 0, pages) {
            site(S_ANON);
            let _ = mem::unmap_from(0, self.mirror + start, pages);
            prism_rt::dprintln!("linuxd: map shared anonymous memory into the process: {e:?}");
            return Err(ENOMEM);
        }
        if prot != 0 { self.note("map shared anon", start, pages, 0, 0); }
        let i = self.vmas.partition_point(|v| v.start <= start);
        self.vmas.insert(i, Vma { start, end: start + len, prot, frame: Some(fr), frame_off: 0, shared: true, may_write: true, grows_down: false, cow: false, anon: false, image: None, file: None, last: ("new (shared anon)", seq()) });
        Ok(start)
    }

    /// Private anonymous memory that gets its frames on first touch: one VMA without a
    /// frame for the whole range (a small one is mapped up front). A fork copies it for
    /// nothing, and a thread's 8 MiB stack or a runtime's arena costs what it touches.
    pub fn map_lazy(&mut self, addr: Option<u64>, len: u64, prot: u32) -> Result<u64, i64> {
        let _inside = self.enter("map_lazy");
        if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC | PROT_GROWSDOWN) != 0 { return Err(EINVAL); }
        let len = page_up(len);
        if len == 0 {
            return Err(EINVAL);
        }
        if len < LAZY_MIN && !ANON_MEM {
            return self.map_frames(addr, len, prot);
        }
        let grows_down = prot & PROT_GROWSDOWN != 0;
        let prot = prot & !PROT_GROWSDOWN;
        let start = match addr {
            Some(a) => {
                if !a.is_multiple_of(PAGE_SIZE) || a + len > USER_LIMIT {
                    return Err(EINVAL);
                }
                self.unmap(a, len);
                a
            }
            None => self.find_free(0, len).ok_or(ENOMEM)?,
        };
        let i = self.vmas.partition_point(|v| v.start <= start);
        self.vmas.insert(i, Vma { start, end: start + len, prot, frame: None, frame_off: 0, shared: false, may_write: true, grows_down, cow: false, anon: ANON_MEM, image: None, file: None, last: ("new", seq()) });
        if ANON_MEM && let Err(e) = self.map_anon_range(start, start + len, prot) {
            self.vmas.remove(i);
            return Err(e);
        }
        Ok(start)
    }

    /// The process's anonymous memory object, made on first use: one page per page of
    /// the process's address space, charged to linuxd's pool as pages are touched.
    fn anon_obj(&mut self) -> Result<CapSlot, i64> {
        if let Some(o) = self.anon {
            return Ok(o);
        }
        // A budget of its own under RLIMIT_DATA (the object holds it; the capability
        // goes again at once).
        let budget = match self.data_limit {
            Some(limit) => Some(mem::pool_split(self.pool, (limit / PAGE_SIZE).max(1)).map_err(|e| {
                prism_rt::dprintln!("linuxd: RLIMIT_DATA budget of {} KiB: {e:?}", limit >> 10);
                ENOMEM
            })?),
            None => None,
        };
        let made = mem::anon_create(budget.unwrap_or(self.pool), USER_LIMIT / PAGE_SIZE);
        if let Some(b) = budget {
            let _ = cap::delete(b);
        }
        let o = made.map_err(|e| {
            prism_rt::dprintln!("linuxd: anonymous memory object: {e:?}");
            ENOMEM
        })?;
        self.anon = Some(o);
        Ok(o)
    }

    /// Map [start, end) of the object: into the mirror read-write, into the process with
    /// `prot` (none for PROT_NONE). Pages freed there earlier are freed first: a range
    /// mapped again reads zero.
    fn map_anon_range(&mut self, start: u64, end: u64, prot: u32) -> Result<(), i64> {
        let obj = self.anon_obj()?;
        self.settle_decommits(start, end);
        let pages = (end - start) / PAGE_SIZE;
        site(S_ANON);
        mem::map_into(0, obj, self.mirror + start, Rights::RW, start / PAGE_SIZE, pages).map_err(|e| {
            prism_rt::dprintln!("linuxd: anonymous mirror {start:#x}+{pages}: {e:?}");
            ENOMEM
        })?;
        if prot != 0 {
            site(S_ANON);
            if let Err(e) = mem::map_into(self.process, obj, start, rights_for(prot), start / PAGE_SIZE, pages) {
                prism_rt::dprintln!("linuxd: anonymous map {start:#x}+{pages}: {e:?}");
                site(S_ANON);
                let _ = mem::unmap_lazy(0, self.mirror + start, pages);
                self.queue_decommit(start, end);
                return Err(ENOMEM);
            }
            self.note("map anon", start, pages, 0, 0);
        }
        Ok(())
    }

    /// [start, end) of an anonymous VMA is unmapped from the process and the mirror: its
    /// pages are freed with the next batch.
    fn queue_decommit(&mut self, start: u64, end: u64) {
        self.decommits.push((start / PAGE_SIZE, (end - start) / PAGE_SIZE));
        self.decommit_pages += (end - start) / PAGE_SIZE;
        if self.decommits.len() >= 256 || self.decommit_pages >= DECOMMIT_BATCH {
            self.run_decommits();
        }
    }

    /// Free the queued ranges' pages: one flush of linuxd's lazily unmapped mirror pages
    /// first (the kernel frees no page a mapping record may still reach).
    fn run_decommits(&mut self) {
        let Some(obj) = self.anon else {
            self.decommits.clear();
            self.decommit_pages = 0;
            return;
        };
        if self.decommits.is_empty() {
            return;
        }
        let _ = mem::flush(0);
        for (first, pages) in core::mem::take(&mut self.decommits) {
            if let Err(e) = mem::anon_decommit(obj, first, pages) {
                prism_rt::dprintln!("linuxd: freeing anonymous pages {:#x}+{pages}: {e:?}", first * PAGE_SIZE);
            }
        }
        self.decommit_pages = 0;
    }

    /// Before [start, end) is mapped again: its queued pages go first.
    fn settle_decommits(&mut self, start: u64, end: u64) {
        let (first, last) = (start / PAGE_SIZE, end / PAGE_SIZE);
        if self.decommits.iter().any(|&(f, n)| f < last && first < f + n) {
            self.run_decommits();
        }
    }

    /// The chunk of not-yet-populated memory around `addr` gets a frame (zeroed by the
    /// kernel) and is mapped. Ok(true): `addr` is in a mapping that is populated now (or
    /// was already); Ok(false): no mapping there, or one the program may not touch
    /// (PROT_NONE; `internal` lifts that for linuxd's own accesses).
    pub fn populate(&mut self, addr: u64, internal: bool) -> Result<bool, i64> {
        let _inside = self.enter("populate");
        let Some(i) = self.at(addr) else { return Ok(false) };
        // PROT_NONE is no touch for the program, populated or not: a fault there is a
        // fault (answering "run again" would re-fault for ever).
        if self.vmas[i].prot == 0 && !internal {
            return Ok(false);
        }
        if let Some(f) = &self.vmas[i].frame {
            // Shared anonymous memory is the kernel's to fill, as private anonymous
            // memory is: a fault that came here was one it could not serve (its budget
            // spent). "Populated, run again" would fault for ever.
            return Ok(!f.is_anon());
        }
        // The kernel fills anonymous pages; a fault that reaches linuxd there was one it
        // refused (rights) or could not serve (memory).
        if self.vmas[i].anon {
            return Ok(false);
        }
        if let Some((file, fpage)) = self.vmas[i].file.clone() {
            return self.populate_file(i, addr, &file, fpage);
        }
        let (vstart, vend) = (self.vmas[i].start, self.vmas[i].end);
        // A smaller chunk when a run of that size is not to be had (fragmented memory).
        let mut chunk = LAZY_CHUNK;
        let (start, end, frame) = loop {
            let start = vstart.max(addr / chunk * chunk);
            let end = vend.min((addr / chunk + 1) * chunk);
            match mem::alloc_frames_from(self.pool, (end - start) / PAGE_SIZE, 1) {
                Ok(f) => break (start, end, f),
                Err(_) if chunk > PAGE_SIZE => chunk /= 2,
                Err(_) => {
                    prism_rt::dprintln!("linuxd: out of memory populating {addr:#x}, its budget {:?}", mem::pool_remaining_in(self.pool));
                    return Err(ENOMEM);
                }
            }
        };
        let fr = Arc::new(FrameRef::new(frame));
        self.split_at(start);
        self.split_at(end);
        let i = self.at(start).filter(|&i| self.vmas[i].start == start && self.vmas[i].end == end).ok_or(EFAULT)?;
        let pages = (end - start) / PAGE_SIZE;
        site(S_POPULATE);
        if mem::map_into(0, frame, self.mirror + start, Rights::RW, 0, pages).is_err() {
            return Err(ENOMEM);
        }
        let prot = self.vmas[i].prot;
        site(S_POPULATE);
        if prot != 0 && mem::map_into(self.process, frame, start, rights_for(prot), 0, pages).is_err() {
            site(S_POPULATE);
            let _ = mem::unmap_from(0, self.mirror + start, pages);
            return Err(ENOMEM);
        }
        if prot != 0 { self.note("populate", start, pages, frame, 0); }
        let v = &mut self.vmas[i];
        v.frame = Some(fr);
        v.frame_off = 0;
        v.last = ("populate", seq());
        Ok(true)
    }

    /// Is [addr, addr+len) entirely mapped, populating what is not yet? `internal` admits
    /// pages the program may not touch (PROT_NONE), for linuxd's own accesses.
    fn ensure(&mut self, addr: u64, len: u64, internal: bool) -> bool {
        if len == 0 {
            return addr < USER_LIMIT;
        }
        let Some(end) = addr.checked_add(len) else { return false };
        if end > USER_LIMIT {
            return false;
        }
        let mut at = addr;
        while at < end {
            let Some(i) = self.at(at) else { return false };
            if self.vmas[i].frame.is_none() && !self.vmas[i].anon {
                if !matches!(self.populate(at, internal), Ok(true)) {
                    return false;
                }
                let Some(j) = self.at(at) else { return false };
                at = self.vmas[j].end;
                continue;
            }
            if !internal && self.vmas[i].prot == 0 {
                return false;
            }
            at = self.vmas[i].end;
        }
        true
    }

    pub fn mark_shared(&mut self, start: u64, len: u64) {
        for v in self.vmas.iter_mut().filter(|v| v.start >= start && v.end <= start + page_up(len)) { v.shared = true; }
    }

    pub fn has_shared(&self) -> bool { self.vmas.iter().any(|v| v.shared) }

    /// A PROT_NONE reservation (never populated) somewhere? Lazy memory with access
    /// rights does not count: it moves as zero pages.
    pub fn has_reservations(&self) -> bool { self.vmas.iter().any(|v| v.frame.is_none() && v.prot == 0) }

    /// Any anonymous-object memory (`ANON_MEM`)? The kernel does not move it yet.
    pub fn has_anon(&self) -> bool { self.vmas.iter().any(|v| v.anon || v.frame.as_ref().is_some_and(|f| f.is_anon())) }
    pub fn shared_ids(&self, address: u64, length: u64) -> Vec<u64> {
        let end = address.saturating_add(length);
        self.vmas.iter().filter(|v| v.shared && v.start < end && v.end > address)
            .filter_map(|v| v.frame.as_ref().map(|f| f.1)).collect()
    }

    /// A private PROT_NONE reservation consumes address space, not physical pages.
    pub fn reserve_anon(&mut self, addr: Option<u64>, len: u64) -> Result<u64, i64> {
        let start = self.shared_range(addr, len)?;
        let i = self.vmas.partition_point(|v| v.start <= start);
        self.vmas.insert(i, Vma { start, end: start + page_up(len), prot: 0, frame: None, frame_off: 0, shared: false, may_write: true, grows_down: false, cow: false, anon: ANON_MEM, image: None, file: None, last: ("new", seq()) });
        // An anonymous reservation is mapped into the mirror now and into the process by
        // the mprotect that makes it accessible.
        if ANON_MEM && let Err(e) = self.map_anon_range(start, start + page_up(len), 0) {
            self.vmas.remove(i);
            return Err(e);
        }
        Ok(start)
    }

    pub fn futex_key(&self, addr: u64) -> Option<(u64, u64)> {
        self.vmas.iter().find(|v| v.shared && addr >= v.start && addr.checked_add(4).is_some_and(|end| end <= v.end))
            .and_then(|v| v.frame.as_ref().map(|f| (f.1, v.frame_off * PAGE_SIZE + addr - v.start)))
    }

    /// Reserve a range without allocating private frames; the caller populates it
    /// with shared extents while the task table is locked.
    pub fn shared_range(&mut self, addr: Option<u64>, len: u64) -> Result<u64, i64> {
        let len = len.checked_add(PAGE_SIZE - 1).ok_or(EINVAL)? & !(PAGE_SIZE - 1);
        if len == 0 { return Err(EINVAL); }
        match addr {
            Some(a) if a.is_multiple_of(PAGE_SIZE) && a.checked_add(len).is_some_and(|end| end <= USER_LIMIT) => { self.unmap(a, len); Ok(a) }
            Some(_) => Err(EINVAL),
            None => self.find_free(0, len).ok_or(ENOMEM),
        }
    }

    pub fn map_shared(&mut self, start: u64, backing: &SharedFrame, offset: u64, len: u64, prot: u32) -> Result<(), i64> {
        if !start.is_multiple_of(PAGE_SIZE) || !offset.is_multiple_of(PAGE_SIZE) || !len.is_multiple_of(PAGE_SIZE)
            || offset.checked_add(len).is_none_or(|end| end > backing.len)
            || start.checked_add(len).is_none_or(|end| end > USER_LIMIT) || self.overlaps(start, start + len) { return Err(EINVAL); }
        let pages = len / PAGE_SIZE;
        site(S_FILE);
        mem::map_into(0, backing.frame.0, self.mirror + start, Rights::RW, offset / PAGE_SIZE, pages).map_err(|_| ENOMEM)?;
        site(S_FILE);
        if prot != 0 && mem::map_into(self.process, backing.frame.0, start, rights_for(prot), offset / PAGE_SIZE, pages).is_err() {
            site(S_FILE);
            let _ = mem::unmap_from(0, self.mirror + start, pages);
            return Err(ENOMEM);
        }
        if prot != 0 { self.note("map shared", start, pages, backing.frame.0, offset / PAGE_SIZE); }
        let i = self.vmas.partition_point(|v| v.start <= start);
        self.vmas.insert(i, Vma { start, end: start + len, prot, frame: Some(backing.frame.clone()), frame_off: offset / PAGE_SIZE, shared: true, may_write: true, grows_down: false, cow: false, anon: false, image: None, file: None, last: ("new", seq()) });
        Ok(())
    }

    /// A private file mapping straight from the file's page cache (`backing`): the frames
    /// are shared with every other mapper and copy-on-write, so a write by the program (a
    /// fault) or by linuxd (an output buffer) copies the chunk, as after a fork. An
    /// executable's image and libraries cost no copy and no zeroing per process this way.
    pub fn map_private_file(&mut self, start: u64, backing: &SharedFrame, offset: u64, len: u64, prot: u32) -> Result<(), i64> {
        if !start.is_multiple_of(PAGE_SIZE) || !offset.is_multiple_of(PAGE_SIZE) || !len.is_multiple_of(PAGE_SIZE) || len == 0
            || offset.checked_add(len).is_none_or(|end| end > backing.len)
            || start.checked_add(len).is_none_or(|end| end > USER_LIMIT) || self.overlaps(start, start + len) { return Err(EINVAL); }
        let pages = len / PAGE_SIZE;
        // ANON_MEM: the image's pages go into the process's object, shared with the image
        // (`AnonAttach`): a write copies 4 KiB (the kernel's copy-on-write), not a 64 KiB
        // chunk through linuxd.
        if ANON_MEM {
            let obj = self.anon_obj()?;
            self.settle_decommits(start, start + len);
            site(S_FILE);
            mem::anon_attach(obj, start / PAGE_SIZE, backing.frame.0, offset / PAGE_SIZE, pages).map_err(|e| {
                prism_rt::dprintln!("linuxd: attaching {pages} image page(s) at {start:#x}: {e:?}");
                ENOMEM
            })?;
            let i = self.vmas.partition_point(|v| v.start <= start);
            self.vmas.insert(i, Vma { start, end: start + len, prot, frame: None, frame_off: 0, shared: false, may_write: true, grows_down: false, cow: false, anon: true, image: Some(backing.frame.clone()), file: None, last: ("new (image)", seq()) });
            if let Err(e) = self.map_anon_range(start, start + len, prot) {
                self.vmas.remove(i);
                self.queue_decommit(start, start + len);
                return Err(e);
            }
            return Ok(());
        }
        site(S_FILE);
        mem::map_into(0, backing.frame.0, self.mirror + start, Rights::RW, offset / PAGE_SIZE, pages).map_err(|_| ENOMEM)?;
        site(S_FILE);
        if prot != 0 && mem::map_into(self.process, backing.frame.0, start, rights_for(prot & !PROT_WRITE), offset / PAGE_SIZE, pages).is_err() {
            site(S_FILE);
            let _ = mem::unmap_from(0, self.mirror + start, pages);
            return Err(ENOMEM);
        }
        if prot != 0 { self.note("map file", start, pages, backing.frame.0, offset / PAGE_SIZE); }
        let i = self.vmas.partition_point(|v| v.start <= start);
        self.vmas.insert(i, Vma { start, end: start + len, prot, frame: Some(backing.frame.clone()), frame_off: offset / PAGE_SIZE, shared: false, may_write: true, grows_down: false, cow: true, anon: false, image: None, file: None, last: ("new", seq()) });
        Ok(())
    }

    /// A private mapping of a stored file read a chunk at a time as it is touched
    /// (`ANON_MEM`): only the reservation now.
    pub fn map_stored_lazy(&mut self, start: u64, file: Arc<crate::bytes::StoredFile>, offset: u64, len: u64, prot: u32) -> Result<(), i64> {
        if !ANON_MEM || !start.is_multiple_of(PAGE_SIZE) || !offset.is_multiple_of(PAGE_SIZE) || !len.is_multiple_of(PAGE_SIZE) || len == 0
            || offset.checked_add(len).is_none_or(|end| end > page_up(file.len() as u64))
            || start.checked_add(len).is_none_or(|end| end > USER_LIMIT) || self.overlaps(start, start + len) { return Err(EINVAL); }
        let i = self.vmas.partition_point(|v| v.start <= start);
        self.vmas.insert(i, Vma { start, end: start + len, prot, frame: None, frame_off: 0, shared: false, may_write: true, grows_down: false, cow: false, anon: false, image: None, file: Some((file, offset / PAGE_SIZE)), last: ("new (stored file)", seq()) });
        LAZY_FILE_MAPS.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// A fault at `addr` in VMA `i`, a lazy mapping of `file` whose page at its start is
    /// `fpage`: the chunk it falls in is attached (shared with every other mapping of it,
    /// copied by the kernel on a write) and that part of the VMA becomes anonymous.
    fn populate_file(&mut self, i: usize, addr: u64, file: &Arc<crate::bytes::StoredFile>, fpage: u64) -> Result<bool, i64> {
        use crate::bytes::CHUNK_PAGES;
        let (vstart, vend) = (self.vmas[i].start, self.vmas[i].end);
        let page = fpage + (addr - vstart) / PAGE_SIZE;
        let idx = page / CHUNK_PAGES;
        let Some(chunk) = file.chunk(idx) else { return Err(EFAULT) };
        let c0 = idx * CHUNK_PAGES;
        let c1 = c0 + chunk.len.div_ceil(PAGE_SIZE);
        let at = |p: u64| vstart + (p - fpage) * PAGE_SIZE;
        let start = if c0 <= fpage { vstart } else { at(c0) };
        let end = vend.min(at(c1));
        if end <= addr {
            // Past the file's last page (a mapping longer than the file).
            return Err(EFAULT);
        }
        self.split_at(start);
        self.split_at(end);
        let i = self.at(start).filter(|&i| self.vmas[i].start == start && self.vmas[i].end == end).ok_or(EFAULT)?;
        let pages = (end - start) / PAGE_SIZE;
        let first = fpage + (start - vstart) / PAGE_SIZE - c0;
        let obj = self.anon_obj()?;
        self.settle_decommits(start, end);
        site(S_FILE);
        mem::anon_attach(obj, start / PAGE_SIZE, chunk.frame.0, first, pages).map_err(|e| {
            prism_rt::dprintln!("linuxd: attaching {pages} stored file page(s) at {start:#x}: {e:?}");
            ENOMEM
        })?;
        let prot = self.vmas[i].prot;
        {
            let v = &mut self.vmas[i];
            v.anon = true;
            v.image = Some(chunk.frame.clone());
            v.file = None;
            v.last = ("populate (stored file)", seq());
        }
        if let Err(e) = self.map_anon_range(start, end, prot) {
            self.queue_decommit(start, end);
            let v = &mut self.vmas[i];
            v.anon = false;
            v.image = None;
            v.file = Some((file.clone(), fpage + (start - vstart) / PAGE_SIZE));
            return Err(e);
        }
        LAZY_FILE_FAULTS.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    pub fn map_readonly_file(&mut self, start: u64, backing: &SharedFrame, offset: u64, len: u64, prot: u32) -> Result<(), i64> {
        if prot & PROT_WRITE != 0 { return Err(EACCES); }
        self.map_shared(start, backing, offset, len, prot)?;
        for v in self.vmas.iter_mut().filter(|v| v.start >= start && v.end <= start + len) { v.may_write = false; }
        Ok(())
    }

    /// Split VMAs so that `addr` is a boundary.
    fn split_at(&mut self, addr: u64) {
        if let Some(i) = self.at(addr).filter(|&i| self.vmas[i].start < addr) {
            let v = &mut self.vmas[i];
            let tail = Vma {
                start: addr,
                end: v.end,
                prot: v.prot,
                frame: v.frame.clone(),
                frame_off: v.frame_off + (addr - v.start) / PAGE_SIZE,
                shared: v.shared,
                may_write: v.may_write,
                grows_down: v.grows_down,
                cow: v.cow,
                anon: v.anon,
                image: v.image.clone(),
                file: v.file.as_ref().map(|(f, page)| (f.clone(), page + (addr - v.start) / PAGE_SIZE)),
                last: v.last,
            };
            v.end = addr;
            self.vmas.insert(i + 1, tail);
        }
    }

    pub fn unmap(&mut self, addr: u64, len: u64) {
        let _inside = self.enter("munmap");
        let (start, end) = (page_down(addr), page_up(addr + len));
        self.split_at(start);
        self.split_at(end);
        let mut i = 0;
        let mut freed = Vec::new();
        while i < self.vmas.len() {
            let v = &self.vmas[i];
            if v.start >= start && v.end <= end {
                let pages = (v.end - v.start) / PAGE_SIZE;
                if v.anon {
                    let (vs, ve, mapped) = (v.start, v.end, v.prot != 0);
                    if mapped {
                        unmap_process(self.process, vs, pages, "munmap");
                        self.note("munmap", vs, pages, 0, 0);
                    }
                    site(S_UNMAP);
                    let _ = mem::unmap_lazy(0, self.mirror + vs, pages);
                    freed.push((vs, ve));
                } else if v.frame.is_some() {
                    let (vs, mapped) = (v.start, v.prot != 0);
                    if mapped {
                        unmap_process(self.process, vs, pages, "munmap");
                        self.note("munmap", vs, pages, 0, 0);
                    }
                    // The mirror is ours alone and never read once the range is gone.
                    site(S_UNMAP);
                    let _ = mem::unmap_lazy(0, self.mirror + vs, pages);
                }
                self.vmas.remove(i);
            } else {
                i += 1;
            }
        }
        for (s, e) in freed {
            self.queue_decommit(s, e);
        }
    }

    pub fn protect(&mut self, addr: u64, len: u64, prot: u32) -> Result<(), i64> {
        let _inside = self.enter("mprotect");
        if !addr.is_multiple_of(PAGE_SIZE) || prot & !(PROT_READ | PROT_WRITE | PROT_EXEC | PROT_GROWSDOWN) != 0 { return Err(EINVAL); }
        if len == 0 { return Ok(()); }
        let end = page_up(addr.checked_add(len).filter(|end| *end <= USER_LIMIT).ok_or(ENOMEM)?);
        let start = if prot & PROT_GROWSDOWN != 0 {
            let v = self.at(addr).map(|i| &self.vmas[i]).ok_or(ENOMEM)?;
            if !v.grows_down { return Err(EINVAL); }
            v.start
        } else { addr };
        let prot = prot & !PROT_GROWSDOWN;
        // Reservations count as mapped ranges here, even before they have backing.
        let mut covered = start;
        for v in &self.vmas {
            if v.end <= covered { continue; }
            if v.start > covered { break; }
            covered = v.end;
            if covered >= end { break; }
        }
        if covered < end { return Err(ENOMEM); }
        if prot & PROT_WRITE != 0 && self.range(start, end).iter().any(|v| !v.may_write) { return Err(EACCES); }
        self.split_at(start);
        self.split_at(end);
        let mut notes = Vec::new();
        let process = self.process;
        let mut result = Ok(());
        let obj = self.anon;
        for v in self.vmas.iter_mut().filter(|v| v.start >= start && v.end <= end) {
            if v.prot == prot {
                continue;
            }
            let pages = (v.end - v.start) / PAGE_SIZE;
            // Anonymous memory: the kernel record holds the rights, so the range is
            // mapped again with the new ones (its pages stay; the kernel fills them anew
            // in the process's tables as they are touched).
            if v.anon {
                let Some(obj) = obj else { result = Err(ENOMEM); break };
                if v.prot != 0 {
                    unmap_process(process, v.start, pages, "mprotect");
                    notes.push(("mprotect unmap", v.start, pages, 0, 0));
                }
                if prot != 0 {
                    site(S_PROTECT);
                    if mem::map_into(process, obj, v.start, rights_for(prot), v.start / PAGE_SIZE, pages).is_err() {
                        v.prot = 0;
                        result = Err(ENOMEM);
                        break;
                    }
                    notes.push(("mprotect anon", v.start, pages, 0, 0));
                }
                v.prot = prot;
                v.last = ("mprotect", seq());
                continue;
            }
            // Not populated yet: the new protection applies when a touch populates it.
            if let Some(frame) = &v.frame {
                if v.prot != 0 {
                    unmap_process(process, v.start, pages, "mprotect");
                    notes.push(("mprotect unmap", v.start, pages, 0, 0));
                }
                let rights = rights_for(if v.cow { prot & !PROT_WRITE } else { prot });
                if prot != 0 {
                    site(S_PROTECT);
                    if mem::map_into(process, frame.0, v.start, rights, v.frame_off, pages).is_err() {
                        // Leave a consistent inaccessible VMA if remapping fails.
                        v.prot = 0;
                        result = Err(ENOMEM);
                        break;
                    }
                    notes.push((if rights.contains(Rights::WRITE) { "mprotect rw" } else { "mprotect ro" }, v.start, pages, frame.0, v.frame_off));
                }
            }
            v.prot = prot;
            v.last = ("mprotect", seq());
        }
        for (what, at, pages, frame, off) in notes { self.note(what, at, pages, frame, off); }
        result
    }

    /// `madvise(2)`. Hints (normal, random, sequential, willneed, fork defaults, KSM,
    /// huge pages, core dumps, cold, pageout) are accepted and change nothing.
    /// `MADV_DONTNEED` and `MADV_FREE` (treated alike): anonymous-object memory leaves the
    /// object at 4 KiB, mapped as it is (`anon_dontneed`); other private memory with frames
    /// is zeroed in place (a copy-on-write chunk is copied first), so it reads zero as on
    /// Linux though nothing is freed; shared memory keeps its contents (Linux refaults the
    /// same pages) and untouched lazy memory is zero already. Any other advice (remove,
    /// dontfork, wipeonfork, populate, unknown) is EINVAL rather than a success that did
    /// nothing. ENOMEM when part of the range is not mapped.
    pub fn advise(&mut self, addr: u64, len: u64, advice: u32) -> Result<(), i64> {
        const HINTS: [u32; 14] = [0, 1, 2, 3, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21];
        const MADV_DONTNEED: u32 = 4;
        const MADV_FREE: u32 = 8;
        let _inside = self.enter("madvise");
        if !addr.is_multiple_of(PAGE_SIZE) {
            return Err(EINVAL);
        }
        let end = page_up(addr.checked_add(len).ok_or(EINVAL)?);
        if !HINTS.contains(&advice) && advice != MADV_DONTNEED && advice != MADV_FREE {
            return Err(EINVAL);
        }
        if end == addr {
            return Ok(());
        }
        if end > USER_LIMIT {
            return Err(ENOMEM);
        }
        let mut covered = addr;
        for v in self.range(addr, end) {
            if v.start > covered {
                return Err(ENOMEM);
            }
            covered = v.end;
        }
        if covered < end {
            return Err(ENOMEM);
        }
        if HINTS.contains(&advice) {
            return Ok(());
        }
        let pieces: Vec<(u64, u64, bool, bool, bool)> = self.range(addr, end).iter()
            .map(|v| (v.start.max(addr), v.end.min(end), v.anon, v.shared, v.frame.is_some()))
            .collect();
        for (s, e, anon, shared, framed) in pieces {
            if anon {
                let obj = self.anon.ok_or(ENOMEM)?;
                mem::anon_dontneed(obj, s / PAGE_SIZE, (e - s) / PAGE_SIZE).map_err(|err| {
                    prism_rt::dprintln!("linuxd: madvise(DONTNEED) {s:#x}..{e:#x}: {err:?}");
                    ENOMEM
                })?;
            } else if !shared && framed {
                self.mapping_slice(s, e - s)?.fill(0);
            }
        }
        Ok(())
    }

    /// Is [addr, addr+len) entirely mapped (populating lazy memory on the way)?
    pub fn check(&mut self, addr: u64, len: u64) -> bool {
        self.ensure(addr, len, false)
    }

    /// Does [addr, addr+len) have frames throughout, whatever its protection? (No side
    /// effects: nothing is populated.)
    pub fn is_populated(&self, addr: u64, len: u64) -> bool {
        self.check_range(addr, len, true)
    }

    fn check_range(&self, addr: u64, len: u64, internal: bool) -> bool {
        if len == 0 {
            return addr < USER_LIMIT;
        }
        let Some(end) = addr.checked_add(len) else { return false };
        if end > USER_LIMIT {
            return false;
        }
        let mut at = addr;
        for v in &self.vmas {
            if v.end <= at {
                continue;
            }
            if v.start > at || (v.frame.is_none() && !v.anon) || (!internal && v.prot == 0) {
                return false;
            }
            at = v.end;
            if at >= end {
                return true;
            }
        }
        false
    }

    /// A user range as a slice in the mirror, only if it is populated already (a
    /// diagnostic look at memory the program has written: nothing is populated here).
    pub fn peek(&self, addr: u64, len: u64) -> Result<&'static [u8], i64> {
        if !self.check_range(addr, len, false) {
            return Err(EFAULT);
        }
        self.pretouch(addr, len, false)?;
        // SAFETY: the whole range is mapped in the mirror (checked above).
        Ok(unsafe { core::slice::from_raw_parts((self.mirror + addr) as *const u8, len as usize) })
    }

    /// Before linuxd reads or writes a program's anonymous memory through the mirror,
    /// when that memory has a budget of its own (RLIMIT_DATA): the kernel fills (copies,
    /// for a write) the pages now, so a budget used up is EFAULT for the program's call,
    /// as Linux's copy to or from user memory fails, not a fault that would kill
    /// linuxd's thread. Memory without a budget draws on linuxd's own pool: when that is
    /// empty linuxd is out of memory itself, so it is not checked call by call.
    fn pretouch(&self, addr: u64, len: u64, write: bool) -> Result<(), i64> {
        if !ANON_MEM || self.data_limit.is_none() || len == 0 {
            return Ok(());
        }
        let end = addr.saturating_add(len);
        if !self.range(addr, end).iter().any(|v| v.anon) {
            return Ok(());
        }
        mem::touch(0, self.mirror + addr, len, write).map_err(|e| {
            prism_rt::dprintln!("linuxd: program memory {addr:#x}+{len} not available to linuxd ({e:?}): EFAULT");
            EFAULT
        })
    }

    /// A user range as a slice in the mirror.
    pub fn slice(&mut self, addr: u64, len: u64) -> Result<&'static [u8], i64> {
        if !self.ensure(addr, len, false) {
            return Err(EFAULT);
        }
        self.pretouch(addr, len, false)?;
        // SAFETY: the whole range is mapped in the mirror (checked above); the foreign
        // process shares the memory, which is the point.
        Ok(unsafe { core::slice::from_raw_parts((self.mirror + addr) as *const u8, len as usize) })
    }

    /// A guest syscall destination must be writable, not merely present. Writing through
    /// the mirror into a copy-on-write chunk would reach the other sharers, so those
    /// chunks are copied first.
    pub fn output_slice(&mut self, addr: u64, len: u64) -> Result<&'static mut [u8], i64> {
        if !self.ensure(addr, len, false) || self.range(addr, addr + len).iter().any(|v| v.prot & PROT_WRITE == 0) { return Err(EFAULT); }
        self.break_cow_range(addr, len)?;
        self.pretouch(addr, len, true)?;
        // SAFETY: coverage and write permission were checked across the whole range.
        Ok(unsafe { core::slice::from_raw_parts_mut((self.mirror + addr) as *mut u8, len as usize) })
    }

    /// Read backed pages internally, including pages protected from the guest.
    pub fn mapping_bytes(&mut self, addr: u64, len: u64) -> Result<&'static [u8], i64> {
        if !self.ensure(addr, len, true) { return Err(EFAULT); }
        self.pretouch(addr, len, false)?;
        // SAFETY: every byte has live backing mapped in this task's mirror.
        Ok(unsafe { core::slice::from_raw_parts((self.mirror + addr) as *const u8, len as usize) })
    }

    /// Access backed pages internally, including pages protected from the guest.
    pub fn mapping_slice(&mut self, addr: u64, len: u64) -> Result<&'static mut [u8], i64> {
        if !self.ensure(addr, len, true) { return Err(EFAULT); }
        self.break_cow_range(addr, len)?;
        self.pretouch(addr, len, true)?;
        // SAFETY: every byte has live backing mapped in this task's mirror.
        Ok(unsafe { core::slice::from_raw_parts_mut((self.mirror + addr) as *mut u8, len as usize) })
    }

    pub fn read_u64(&mut self, addr: u64) -> Result<u64, i64> {
        let s = self.slice(addr, 8)?;
        Ok(u64::from_le_bytes(s[..8].try_into().unwrap()))
    }

    pub fn write_u64(&mut self, addr: u64, v: u64) -> Result<(), i64> {
        self.output_slice(addr, 8)?.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    pub fn write_u32(&mut self, addr: u64, v: u32) -> Result<(), i64> {
        self.output_slice(addr, 4)?.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    pub fn write_bytes(&mut self, addr: u64, b: &[u8]) -> Result<(), i64> {
        self.output_slice(addr, b.len() as u64)?.copy_from_slice(b);
        Ok(())
    }

    /// Does the current mapping allow this access? True after another thread's fault or
    /// fork remapped the page between a thread's fault and its handling: the instruction
    /// just runs again.
    /// Does the mapping at `addr` allow this access (a write, an instruction fetch, else a
    /// read) right now? Only then may a fault be answered by running the instruction again.
    pub fn permits(&self, addr: u64, write: bool, exec: bool) -> bool {
        self.at(addr).map(|i| &self.vmas[i]).is_some_and(|v| (v.frame.is_some() || v.anon) && v.prot & PROT_READ != 0
            && (!write || (v.prot & PROT_WRITE != 0 && !v.cow))
            && (!exec || v.prot & PROT_EXEC != 0))
    }

    /// A fault the mapping permits keeps coming back at `addr`: what linuxd's record says
    /// and what the page tables hold there, with the page-table operations that covered
    /// the page. True when they disagree. (Mapping the record's frame again is no repair:
    /// the program had been reading the page the tables held, so the record was the stale
    /// side, and a soak that did so crashed Frigate with corrupted objects.)
    pub fn audit(&self, addr: u64) -> (String, bool) {
        let _inside = self.enter("audit");
        let page = page_down(addr);
        let Some(vi) = self.at(page) else { return (String::from("no mapping there"), true) };
        let v = &self.vmas[vi];
        let (seen_start, seen_end) = (v.start, v.end);
        let near: Vec<(u64, u64, bool)> = self.vmas[vi.saturating_sub(1)..(vi + 2).min(self.vmas.len())].iter().map(|w| (w.start, w.end, w.cow)).collect();
        if v.anon {
            let found = mem::query(self.process, page);
            return (alloc::format!("anonymous record {:#x}..{:#x} prot {} last {:?}; page tables {found:?}; history{}", v.start, v.end, v.prot, v.last, self.history(page)), false);
        }
        let Some(fr) = v.frame.clone() else { return (String::from("not populated"), true) };
        let index = v.frame_off + (page - v.start) / PAGE_SIZE;
        let rights = rights_for(if v.cow { v.prot & !PROT_WRITE } else { v.prot });
        let expected = mem::frame_info(fr.0).map(|(phys, _)| phys + index * PAGE_SIZE).unwrap_or(0);
        let found = mem::query(self.process, page);
        let differs = !matches!(found, Ok((phys, r)) if phys == expected && r == rights);
        let made = fr.2 + index * PAGE_SIZE;
        let slot = if fr.intact() { String::from("slot intact") } else { alloc::format!("SLOT {} REUSED: made for {made:#x}", fr.0) };
        let others = self.vmas.iter().filter(|w| w.start <= page && page < w.end).count();
        (alloc::format!("record {:#x}..{:#x} prot {} cow {} shared {} last {:?} (now {}) frame #{} ({} holders, {slot}, {others} mapping(s) here) page {index} = {expected:#x} {rights:?}; page tables {found:?}; history{}",
            v.start, v.end, v.prot, v.cow, v.shared, v.last, SEQ.load(Ordering::Relaxed), fr.1, Arc::strong_count(&fr) - 1, self.history(page))
            + &alloc::format!("; seen {seen_start:#x}..{seen_end:#x} at #{vi} of {}, neighbours {near:x?}", self.vmas.len()), differs)
    }

    /// Any copy-on-write VMA left (its frames are shared with another address space)?
    pub fn has_cow(&self) -> bool { self.vmas.iter().any(|v| v.cow) }

    /// Give every copy-on-write chunk in [addr, addr+len) a frame of its own.
    fn break_cow_range(&mut self, addr: u64, len: u64) -> Result<(), i64> {
        let end = page_up(addr.saturating_add(len.max(1)));
        if !self.range(addr, end).iter().any(|v| v.cow) { return Ok(()); }
        let mut at = page_down(addr);
        while at < end {
            match self.at(at).map(|i| &self.vmas[i]) {
                // The chunk broken may be smaller than COW_CHUNK (break_cow halves it when
                // memory is fragmented): look again at `at`, now in a mapping of its own,
                // instead of skipping a rest that would stay shared.
                Some(v) if v.cow => {
                    self.break_cow(at)?;
                }
                Some(v) => at = v.end,
                None => return Err(EFAULT),
            }
        }
        Ok(())
    }

    /// A write to copy-on-write `addr` (a fault, or linuxd about to write there): the chunk
    /// around it gets a frame of its own, or write access back when nobody else holds the
    /// frame any more. Ok(false): the address is not copy-on-write.
    pub fn break_cow(&mut self, addr: u64) -> Result<bool, i64> {
        let _inside = self.enter("break_cow");
        let Some(i) = self.at(addr).filter(|&i| self.vmas[i].cow) else { return Ok(false) };
        let (vstart, vend) = (self.vmas[i].start, self.vmas[i].end);
        // The last holder needs no copy; otherwise the chunk's frame comes first, and a
        // smaller chunk when a run of that size is not to be had (fragmented memory).
        let last = self.vmas[i].frame.as_ref().is_some_and(|f| Arc::strong_count(f) == 1);
        let mut chunk = COW_CHUNK;
        let (start, end, frame) = loop {
            let start = vstart.max(addr / chunk * chunk);
            let end = vend.min((addr / chunk + 1) * chunk);
            if last {
                break (start, end, None);
            }
            match mem::alloc_frames_from(self.pool, (end - start) / PAGE_SIZE, 1) {
                Ok(f) => break (start, end, Some(f)),
                Err(_) if chunk > PAGE_SIZE => chunk /= 2,
                Err(_) => return Err(ENOMEM),
            }
        };
        self.split_at(start);
        self.split_at(end);
        let i = self.at(start).filter(|&i| self.vmas[i].start == start && self.vmas[i].end == end).ok_or(EFAULT)?;
        let (mirror, process) = (self.mirror, self.process);
        let v = &mut self.vmas[i];
        let pages = (end - start) / PAGE_SIZE;
        let old = v.frame.clone().ok_or(EFAULT)?;
        let Some(frame) = frame else {
            // The last holder: no copy, just the write access the VMA's protection grants.
            let (mapped, off) = (v.prot != 0, v.frame_off);
            if mapped {
                unmap_process(process, start, pages, "copy-on-write (last holder)");
                site(S_COW);
                if mem::map_into(process, old.0, start, rights_for(v.prot), off, pages).is_err() {
                    // Put the read-only mapping back: record and tables stay as they were.
                    site(S_COW);
                    let _ = mem::map_into(process, old.0, start, rights_for(v.prot & !PROT_WRITE), off, pages);
                    return Err(ENOMEM);
                }
            }
            v.cow = false;
            v.last = (if mapped { "cow last holder" } else { "cow last holder (no access)" }, seq());
            if mapped { self.note("cow last holder", start, pages, old.0, off); }
            return Ok(true);
        };
        let fr = Arc::new(FrameRef::new(frame));
        site(S_COW);
        let tmp = mem::map_anywhere(frame, Rights::RW, 0, pages).map_err(|_| ENOMEM)?;
        // SAFETY: the shared chunk is mapped read-write in the mirror and the fresh frame at
        // tmp for `pages` pages; the ranges do not overlap.
        unsafe { core::ptr::copy_nonoverlapping((mirror + start) as *const u8, tmp as *mut u8, (end - start) as usize) };
        site(S_COW);
        let _ = mem::unmap_from(0, tmp, pages);
        // The process first: if its new mapping fails, the old read-only one goes back and
        // nothing else has changed (the mirror still shows the record's frame).
        let mapped = v.prot != 0;
        if mapped {
            unmap_process(process, start, pages, "copy-on-write");
            site(S_COW);
            if mem::map_into(process, frame, start, rights_for(v.prot), 0, pages).is_err() {
                site(S_COW);
                let _ = mem::map_into(process, old.0, start, rights_for(v.prot & !PROT_WRITE), v.frame_off, pages);
                return Err(ENOMEM);
            }
        }
        site(S_COW);
        let _ = mem::unmap_from(0, mirror + start, pages);
        site(S_COW);
        mem::map_into(0, frame, mirror + start, Rights::RW, 0, pages).map_err(|_| ENOMEM)?;
        v.frame = Some(fr);
        v.frame_off = 0;
        v.cow = false;
        v.last = (if mapped { "cow copy" } else { "cow copy (no access)" }, seq());
        if mapped { self.note("cow copy", start, pages, frame, 0); }
        Ok(true)
    }

    /// A NUL-terminated user string (at most 4096 bytes).
    pub fn cstr(&mut self, addr: u64) -> Result<String, i64> {
        let mut out = Vec::new();
        let mut at = addr;
        loop {
            let chunk = (PAGE_SIZE - (at % PAGE_SIZE)).min(4096 - out.len() as u64);
            if chunk == 0 {
                return Err(ENAMETOOLONG);
            }
            let s = self.slice(at, chunk)?;
            match s.iter().position(|&b| b == 0) {
                Some(i) => {
                    out.extend_from_slice(&s[..i]);
                    return String::from_utf8(out).map_err(|_| EINVAL);
                }
                None => {
                    out.extend_from_slice(s);
                    at += chunk;
                }
            }
        }
    }

    /// `brk(2)`: move the program break; returns the new break.
    pub fn set_brk(&mut self, new: u64) -> u64 {
        if new == 0 || new < self.brk_start {
            return self.brk;
        }
        let (old_end, new_end) = (page_up(self.brk), page_up(new));
        if new_end > old_end {
            if self.overlaps(old_end, new_end) || self.map_lazy(Some(old_end), new_end - old_end, PROT_READ | PROT_WRITE).is_err() {
                return self.brk;
            }
        } else if new_end < old_end {
            self.unmap(new_end, old_end - new_end);
        }
        self.brk = new;
        new
    }

    /// A copy of this address space for a forked child in `slot`/`process`: every mapping
    /// gets fresh frames holding the same bytes, with the same protection.
    pub fn fork(&mut self, slot: usize, process: CapSlot) -> Result<Mm, i64> {
        let _inside = self.enter("fork");
        let (vma_count, mapped) = (self.vmas.len(), self.mapped_pages());
        let failure = |stage: &str, v: &Vma, error: prism_abi::Error| {
            prism_rt::dprintln!("linuxd: fork {stage}: {error:?}, region {:#x}..{:#x} ({} pages at frame page {}, frame #{}), prot {}, shared {}, cow {}, {vma_count} VMAs, {mapped} mapped pages, pool {:?}",
                v.start, v.end, (v.end - v.start) / PAGE_SIZE, v.frame_off, v.frame.as_ref().map_or(0, |f| f.1), v.prot, v.shared, v.cow, mem::pool_remaining());
            ENOMEM
        };
        let mut m = Mm::new(slot, process);
        m.data_limit = self.data_limit;
        m.pool = self.pool;
        m.brk_start = self.brk_start;
        m.brk = self.brk;
        m.mmap_cursor = self.mmap_cursor;
        let parent = self.process;
        // Writable private mappings lose write access in place; one TLB shootdown at the
        // end covers them all (one per mapping made fork 30 ms for a Python process).
        let mut downgraded = false;
        let mut forked = Vec::new();
        // Pages queued for freeing must not go to the child.
        self.run_decommits();
        // Anonymous memory: the child's object is a copy-on-write snapshot of the
        // parent's (the kernel write-protects the parent's mappings of it, its own and
        // the mirror, with one shootdown each). A write by either side copies 4 KiB.
        if let Some(src) = self.anon {
            site(S_FORK);
            match mem::anon_clone(src) {
                Ok((clone, _shared)) => m.anon = Some(clone),
                Err(e) => {
                    prism_rt::dprintln!("linuxd: fork: anonymous memory clone: {e:?}, pool {:?}", mem::pool_remaining());
                    return Err(ENOMEM);
                }
            }
        }
        let copied: Result<(), i64> = 'copy: {
        for v in self.vmas.iter_mut() {
            let len = v.end - v.start;
            let pages = len / PAGE_SIZE;
            // Anonymous memory: the same range of the child's clone, mapped into the child
            // and its mirror.
            if v.anon {
                m.vmas.push(Vma { start: v.start, end: v.end, prot: v.prot, frame: None, frame_off: 0, shared: false, may_write: v.may_write, grows_down: v.grows_down, cow: false, anon: true, image: v.image.clone(), file: None, last: ("fork (clone)", seq()) });
                if let Err(e) = m.map_anon_range(v.start, v.end, v.prot) {
                    m.vmas.pop();
                    let _ = failure("anonymous map", v, prism_abi::Error::OutOfMemory);
                    break 'copy Err(e);
                }
                continue;
            }
            let Some(parent_frame) = v.frame.clone() else {
                // Not populated: nothing to share, both sides touch their own zero pages.
                m.vmas.push(Vma { start: v.start, end: v.end, prot: v.prot, frame: None, frame_off: 0, shared: false, may_write: v.may_write, grows_down: v.grows_down, cow: false, anon: false, image: None, file: v.file.clone(), last: ("new", seq()) });
                continue;
            };
            if v.shared {
                site(S_FORK);
                match mem::map_into(0, parent_frame.0, m.mirror + v.start, Rights::RW, v.frame_off, pages).map_err(|e| failure("shared mirror", v, e)) { Ok(_) => {} Err(e) => break 'copy Err(e) }
                site(S_FORK);
                if v.prot != 0 && let Err(e) = mem::map_into(process, parent_frame.0, v.start, rights_for(v.prot), v.frame_off, pages) {
                    site(S_FORK);
                    let _ = mem::unmap_from(0, m.mirror + v.start, pages);
                    break 'copy Err(failure("shared child", v, e));
                }
                m.vmas.push(Vma { start: v.start, end: v.end, prot: v.prot, frame: Some(parent_frame), frame_off: v.frame_off, shared: true, may_write: v.may_write, grows_down: v.grows_down, cow: false, anon: false, image: None, file: None, last: ("new", seq()) });
                continue;
            }
            // Private memory is shared copy-on-write: both sides map the parent's frame
            // without write access; the first write to a chunk copies it (`break_cow`).
            // Python's multiprocessing forks a large process many times; copying every
            // page up front ran a Frigate node out of memory.
            if !v.cow && v.prot & PROT_WRITE != 0 {
                site(S_FORK);
                match mem::protect(parent, v.start, pages, rights_for(v.prot & !PROT_WRITE), true).map_err(|e| failure("parent read-only", v, e)) { Ok(_) => {} Err(e) => break 'copy Err(e) }
                downgraded = true;
                forked.push((v.start, pages));
            }
            v.cow = true;
            v.last = ("fork (parent)", seq());
            site(S_FORK);
            match mem::map_into(0, parent_frame.0, m.mirror + v.start, Rights::RW, v.frame_off, pages).map_err(|e| failure("mirror", v, e)) { Ok(_) => {} Err(e) => break 'copy Err(e) }
            site(S_FORK);
            if v.prot != 0 && let Err(e) = mem::map_into(process, parent_frame.0, v.start, rights_for(v.prot & !PROT_WRITE), v.frame_off, pages) {
                site(S_FORK);
                let _ = mem::unmap_from(0, m.mirror + v.start, pages);
                break 'copy Err(failure("child", v, e));
            }
            m.vmas.push(Vma { start: v.start, end: v.end, prot: v.prot, frame: Some(parent_frame), frame_off: v.frame_off, shared: false, may_write: v.may_write, grows_down: v.grows_down, cow: true, anon: false, image: None, file: None, last: ("new", seq()) });
        }
            Ok(())
        };
        if downgraded {
            crate::wake::phase("fork: flushing the parent's TLBs");
            let _ = mem::flush(parent);
        }
        for (at, pages) in forked { self.note("fork read-only", at, pages, 0, 0); }
        copied?;
        Ok(m)
    }

    /// Drop every mapping (`execve`; `gone`: the process was destroyed already, so its
    /// page tables need no unmapping, only linuxd's mirror).
    pub fn clear(&mut self, gone: bool) {
        for v in self.vmas.drain(..) {
            if v.frame.is_none() && !v.anon { continue; }
            let pages = (v.end - v.start) / PAGE_SIZE;
            if v.prot != 0 && !gone { unmap_process(self.process, v.start, pages, "execve"); }
            site(S_CLEAR);
            let _ = mem::unmap_lazy(0, self.mirror + v.start, pages);
        }
        // One shootdown for the whole mirror, and its frames go back now.
        let _ = mem::flush(0);
        // The anonymous object goes with its last mapping (the process's are unmapped,
        // or go with the process); a new image gets a new one.
        if let Some(o) = self.anon.take() {
            let _ = cap::delete(o);
        }
        self.decommits.clear();
        self.decommit_pages = 0;
        self.brk_start = 0;
        self.brk = 0;
        self.mmap_cursor = MMAP_TOP;
        self.hist.clear();
    }

    /// Its mappings as (start, end, prot), for a move to another node.
    pub fn regions(&self) -> Vec<(u64, u64, u32)> {
        self.vmas.iter().map(|v| (v.start, v.end, v.prot | if v.grows_down { PROT_GROWSDOWN } else { 0 })).collect()
    }

    /// The mappings as Linux's /proc/<pid>/maps lists them: one line per run of adjacent
    /// mappings with the same protection, `[heap]` for the brk area and `[stack]` for the
    /// main thread's stack. No file names, offsets or inodes (all read as anonymous): what
    /// reads it here wants the address ranges (glibc's pthread_getattr_np finds the main
    /// thread's stack bounds in it; JavaScriptCore asserts on that answer).
    pub fn maps(&self) -> alloc::string::String {
        use core::fmt::Write;
        let mut out = alloc::string::String::new();
        let mut i = 0;
        while i < self.vmas.len() {
            let v = &self.vmas[i];
            let mut end = v.end;
            let mut j = i + 1;
            while j < self.vmas.len() && self.vmas[j].start == end && self.vmas[j].prot == v.prot && self.vmas[j].shared == v.shared && self.vmas[j].grows_down == v.grows_down {
                end = self.vmas[j].end;
                j += 1;
            }
            let bit = |b: u32, c: char| if v.prot & b != 0 { c } else { '-' };
            let label = if v.grows_down {
                "[stack]"
            } else if self.brk > self.brk_start && v.start >= page_down(self.brk_start) && end <= page_up(self.brk) {
                "[heap]"
            } else {
                ""
            };
            let _ = write!(out, "{:08x}-{:08x} {}{}{}{} 00000000 00:00 0", v.start, end, bit(PROT_READ, 'r'), bit(PROT_WRITE, 'w'), bit(PROT_EXEC, 'x'), if v.shared { 's' } else { 'p' });
            if !label.is_empty() {
                let _ = write!(out, "{:>26}{label}", "");
            }
            out.push('\n');
            i = j;
        }
        out
    }

    /// (brk start, brk, mmap cursor).
    pub fn layout(&self) -> (u64, u64, u64) {
        (self.brk_start, self.brk, self.mmap_cursor)
    }

    pub fn set_layout(&mut self, (brk_start, brk, mmap_cursor): (u64, u64, u64)) {
        self.brk_start = brk_start;
        self.brk = brk;
        self.mmap_cursor = mmap_cursor;
    }

    /// The index of the region that holds `addr`. The regions are kept in address order
    /// and do not overlap (every insertion goes where its start belongs), so this is a
    /// binary search: a program with thousands of regions paid for a walk of them on
    /// every system call that touched its memory.
    /// The regions that overlap [start, end), found the same way.
    #[inline]
    fn range(&self, start: u64, end: u64) -> &[Vma] {
        let i = self.vmas.partition_point(|v| v.end <= start);
        let j = self.vmas.partition_point(|v| v.start < end);
        &self.vmas[i..j.max(i)]
    }

    #[inline]
    fn at(&self, addr: u64) -> Option<usize> {
        let i = self.vmas.partition_point(|v| v.end <= addr);
        (i < self.vmas.len() && self.vmas[i].start <= addr).then_some(i)
    }

    /// Pages whose frames belong to this address space alone (not shared, not copy-on-write
    /// with a relative): the process's own memory cost.
    pub fn private_pages(&self) -> u64 {
        self.vmas.iter().filter(|v| !v.shared && !v.cow && v.frame.as_ref().is_some_and(|f| Arc::strong_count(f) == 1))
            .map(|v| (v.end - v.start) / PAGE_SIZE).sum::<u64>() + self.anon_pages()
    }

    /// Pages the anonymous object holds (`ANON_MEM`; pages unmapped but not freed yet
    /// included), a page shared with relatives since a fork counted in part (1 / its
    /// share count): summed over processes, each page counts once.
    pub fn anon_pages(&self) -> u64 {
        self.anon.and_then(|o| mem::anon_stats(o).ok()).map_or(0, |s| s.proportional / 1024)
    }

    /// Adds this address space's frames to a count over all processes, each frame once
    /// (`seen` holds the ones counted): pages of shared memory (files' images, /dev/shm,
    /// MAP_SHARED), of memory two or more relatives hold since a fork, and of memory that
    /// is this process's alone.
    pub fn account(&self, seen: &mut alloc::collections::BTreeSet<u64>, pages: &mut [u64; 3]) {
        for v in &self.vmas {
            let Some(f) = &v.frame else {
                // An image attached to the anonymous object: shared memory, once.
                if let Some(img) = &v.image
                    && seen.insert(img.1)
                {
                    pages[0] += mem::frame_info(img.0).map(|(_, n)| n).unwrap_or(0);
                }
                continue;
            };
            if !seen.insert(f.1) {
                continue;
            }
            let size = f.pages_held();
            let kind = if v.shared { 0 } else if v.cow || Arc::strong_count(f) > 1 { 1 } else { 2 };
            pages[kind] += size;
        }
        pages[2] += self.anon_pages();
    }

    /// Step 0 of the forked-memory proposal: what 4 KiB granularity would save. Walks the
    /// VMAs that hold a frame and are not shared, reading the page-table bits of the
    /// process and of linuxd's mirror (`mem::scan`, 64 pages a call; the bits are never
    /// cleared). Pages dirty in either are what Linux would have allocated (a read-only
    /// touch maps its zero page). Shared copy-on-write pages are counted once over all
    /// processes through `seen` (frame id, page offset).
    pub fn mem_scan(&self, seen: &mut alloc::collections::BTreeSet<(u64, u64)>, out: &mut MemScan) {
        for v in &self.vmas {
            if v.anon {
                // Reservations (PROT_NONE) are not scanned: nothing touches them, and a
                // runtime's reservations span gigabytes.
                let mut va = v.start;
                while va < v.end && v.prot != 0 {
                    let n = ((v.end - va) / PAGE_SIZE).min(64);
                    let mask = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
                    let (_, _, pd) = mem::scan(self.process, va, n).unwrap_or((0, 0, 0));
                    let (_, _, md) = mem::scan(0, self.mirror + va, n).unwrap_or((0, 0, 0));
                    out.anon[3] += ((pd | md) & mask).count_ones() as u64;
                    va += n * PAGE_SIZE;
                }
                continue;
            }
            let Some(f) = &v.frame else { continue };
            if v.shared {
                continue;
            }
            let bucket = if v.cow {
                if !seen.insert((f.1, v.frame_off)) {
                    continue;
                }
                &mut out.cow
            } else if v.last.0.starts_with("cow copy") {
                &mut out.copied
            } else {
                &mut out.fresh
            };
            let mut va = v.start;
            while va < v.end {
                let n = ((v.end - va) / PAGE_SIZE).min(64);
                let mask = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
                let (_, pa, pd) = mem::scan(self.process, va, n).unwrap_or((0, 0, 0));
                let (_, ma, md) = mem::scan(0, self.mirror + va, n).unwrap_or((0, 0, 0));
                let dirty = (pd | md) & mask;
                let accessed = (pa | ma) & mask & !dirty;
                bucket[0] += n;
                bucket[1] += dirty.count_ones() as u64;
                bucket[2] += accessed.count_ones() as u64;
                va += n * PAGE_SIZE;
            }
        }
        if let Some(st) = self.anon.and_then(|o| mem::anon_stats(o).ok()) {
            out.anon[0] += st.present;
            out.anon[1] += st.shared;
            out.anon[2] += st.proportional / 1024;
        }
    }

    pub fn mapped_pages(&self) -> u64 {
        self.vmas.iter().filter(|v| v.frame.is_some()).map(|v| (v.end - v.start) / PAGE_SIZE).sum::<u64>() + self.anon_pages()
    }
}

impl Drop for Mm {
    fn drop(&mut self) {
        // The foreign process is gone or going; release our mirror and the frames.
        for v in &self.vmas {
            if v.frame.is_none() && !v.anon { continue; }
            site(S_CLEAR);
            let _ = mem::unmap_lazy(0, self.mirror + v.start, (v.end - v.start) / PAGE_SIZE);
        }
        let _ = mem::flush(0);
        self.vmas.clear();
        if let Some(o) = self.anon.take() {
            let _ = cap::delete(o);
        }
    }
}

pub const ENAMETOOLONG: i64 = 36;
