//! User address spaces. Each `Process` owns one; the kernel half (entries 256..512 of the
//! level-4 table) is shared with the boot page tables so the kernel is mapped everywhere.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use prism_abi::Rights;
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::mapper::{MapToError, UnmapError};
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTable, PageTableFlags, PhysFrame, Size4KiB, Translate,
};
use x86_64::{PhysAddr, VirtAddr};

use super::anon::{AnonMem, AnonRef, Cow};
use super::frame;
use super::paging::{phys_offset, phys_to_virt};
use crate::obj::{FrameObj, MemoryPool, Process};

/// Highest user address + 1.
pub const USER_END: u64 = 0x0000_8000_0000_0000;

/// Page-table frames for an address space: charged to its budget (when it has one) and
/// counted in `tables`, so they are refunded when freed.
struct KernelFrameAlloc {
    pool: Option<Arc<MemoryPool>>,
    tables: Arc<core::sync::atomic::AtomicUsize>,
}

impl KernelFrameAlloc {
    fn of(space: &AddressSpace) -> Self {
        KernelFrameAlloc { pool: space.pool.clone(), tables: space.tables.clone() }
    }
}

unsafe impl FrameAllocator<Size4KiB> for KernelFrameAlloc {
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        if let Some(pool) = &self.pool
            && !pool.charge(1)
        {
            return None;
        }
        let Some(p) = frame::alloc_frame() else {
            if let Some(pool) = &self.pool {
                pool.refund(1);
            }
            return None;
        };
        self.tables.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        frame::TABLE_FRAMES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        // Page-table frames must start zeroed.
        // SAFETY: freshly allocated frame, mapped through the physical window.
        unsafe { core::ptr::write_bytes(phys_to_virt(p).as_mut_ptr::<u8>(), 0, 4096) };
        Some(PhysFrame::containing_address(p))
    }
}

/// What a mapping record maps: pages of a frame object (mapped eagerly), or a range of
/// an anonymous memory object with the rights it is mapped with (page-table entries
/// filled on first touch, `fill`).
pub enum Backing {
    Frame(Arc<FrameObj>),
    Anon(AnonRef),
}

impl Backing {
    /// The backing of a piece of this record from object page `offset` (an unmap's
    /// remains): an anonymous piece registers its own range.
    fn piece(&self, owner: &Weak<Process>, vaddr: u64, offset: u64, pages: u64) -> Backing {
        match self {
            Backing::Frame(f) => Backing::Frame(f.clone()),
            Backing::Anon(r) => Backing::Anon(AnonRef::new(&r.obj, owner, vaddr, offset, pages, r.rights)),
        }
    }
}

#[allow(dead_code)] // `backing` keeps the mapping's memory alive; read by unmap bookkeeping later
pub struct Mapping {
    pub vaddr: u64,
    pub count: u64,
    /// First page of the backing object that this mapping uses.
    pub offset: u64,
    /// The rights it was mapped with, less what `protect` took away from all of it since
    /// (taken from a part of it only, the record keeps what the rest still has). What the
    /// W^X rule across mappings reads (`frame_alias`); the page tables hold the truth
    /// page by page.
    pub rights: Rights,
    pub backing: Backing,
}

impl Mapping {
    pub fn frame(&self) -> Option<&Arc<FrameObj>> {
        match &self.backing {
            Backing::Frame(f) => Some(f),
            Backing::Anon(..) => None,
        }
    }

    fn end(&self) -> u64 {
        self.vaddr + self.count * 4096
    }
}

/// What is left of a copy-on-write fault once the faulting space's lock is let go:
/// shoot down that space (its other CPUs may hold the old entry), clear `old` from the
/// other spaces' mappings of the object that still show it (and shoot each down), then
/// free `old` if the copy took its last holder.
pub struct WriteLeft {
    obj: Arc<AnonMem>,
    old: PhysAddr,
    free: bool,
    others: Vec<(Weak<Process>, u64)>,
    shoot_self: bool,
}

impl WriteLeft {
    /// Before the faulting thread runs again: only then does its write land, and by then
    /// no CPU and no other mapping reaches the old frame for this page.
    pub fn finish(self, own_l4: u64) {
        if self.shoot_self {
            crate::cpu::shootdown(own_l4);
        }
        for (owner, va) in self.others {
            let Some(p) = owner.upgrade() else { continue };
            let l4 = {
                let mut space = p.space.lock();
                space.clear_if(va, self.old).then(|| space.l4().as_u64())
            };
            if let Some(l4) = l4 {
                crate::cpu::shootdown(l4);
            }
            drop(p);
        }
        if self.free {
            self.obj.free_frame(self.old);
        }
    }
}

/// What a page fault on an anonymous mapping came to (`AddressSpace::fill`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fill {
    /// The page is mapped now (by this call or by another CPU first): run again.
    Done,
    /// No anonymous mapping covers the address: the fault is someone else's.
    NotAnon,
    /// The access exceeds the mapping's rights.
    Denied,
    /// The pool or the frames ran out.
    NoMemory,
}

pub struct AddressSpace {
    l4: PhysAddr,
    /// Mapping records by start address (they never overlap). An unmap touches only the
    /// records it covers: rebuilding a list of every record per call walked tens of
    /// thousands of them for linuxd's mirror, with interrupts off, and churned the
    /// kernel heap with the copies (piper, 2026-11-07).
    pub mappings: BTreeMap<u64, Mapping>,
    /// Mappings removed without a TLB shootdown (`MemUnmap` with its lazy flag): their
    /// frames stay alive, so a stale TLB entry on another CPU reaches memory nobody else
    /// has yet. One shootdown frees a batch of them, and any map over their addresses
    /// flushes first, so a stale entry never shadows a new mapping.
    pub deferred: Vec<Mapping>,
    /// The budget its page tables are charged to (its process's), and how many it holds.
    pub pool: Option<Arc<MemoryPool>>,
    pub tables: Arc<core::sync::atomic::AtomicUsize>,
    /// Pages in `deferred` (their frames are held until the next shootdown).
    pub deferred_pages: u64,
    /// Unmaps whose entries are cleared but whose shootdown has not finished yet: until
    /// it has, another CPU may still cache the tables those entries were in, so no table
    /// may be freed (`prune_after`).
    pub inflight: u32,
    /// The physical ranges this space maps executable through a frame record, for
    /// `frame_alias`; None: not known (built by the next check). A writable map is checked
    /// against these few ranges instead of every record: linuxd maps into its own space
    /// hundreds of times a second and holds tens of thousands of records, and the walk
    /// made each map cost a quarter of a millisecond with the space locked (VM 136,
    /// 2026-12-07).
    ///
    /// Invariant (or a writable map passes beside an executable one): code that inserts a
    /// frame record with EXEC, removes one, takes EXEC from one or gives it, or changes a
    /// frame record's frame, offset or count, sets this to None in the same lock section.
    /// It is never edited in place, only dropped and built again from `mappings`. Today
    /// that is `map`, `unmap` (a split record too), `protect` (which only takes rights
    /// away) and `release_tables`; code that merges records, moves one, swaps its backing
    /// or lets `protect` add rights must drop it too (`hello --wx-cache` tests the cases).
    exec_ranges: Option<Vec<(u64, u64)>>,
    /// Ranges to prune once nothing is in flight.
    pub prune_later: Vec<(u64, u64)>,
    /// The process whose tables these are (set by `Process::new`): anonymous memory
    /// objects note it for each mapping, to reach the mapping's entries from elsewhere.
    pub owner: Weak<Process>,
}

/// Lazily unmapped mappings, or pages, kept before one shootdown frees them all: enough
/// to batch a process's munmap churn, little enough that a dead process's memory is not
/// held for long.
pub const DEFERRED_BATCH: usize = 64;
pub const DEFERRED_PAGES: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    AlreadyMapped,
    NotMapped,
    OutOfMemory,
    InvalidAddress,
}

impl AddressSpace {
    /// New address space with the kernel half copied from the currently active tables.
    /// `pool`: the budget its tables are charged to (its L4 now, the rest as they come).
    pub fn new(pool: Option<Arc<MemoryPool>>) -> Option<Self> {
        if let Some(p) = &pool
            && !p.charge(1)
        {
            return None;
        }
        let Some(l4_phys) = frame::alloc_frame() else {
            if let Some(p) = &pool {
                p.refund(1);
            }
            return None;
        };
        let l4 = phys_to_virt(l4_phys).as_mut_ptr::<PageTable>();
        let (cur, _) = Cr3::read();
        let cur_l4 = phys_to_virt(cur.start_address()).as_ptr::<PageTable>();
        // SAFETY: both tables are page-aligned, mapped, and we own the new one.
        unsafe {
            let new = &mut *l4;
            let cur = &*cur_l4;
            new.zero();
            for i in 256..512 {
                new[i] = cur[i].clone();
            }
        }
        Some(AddressSpace {
            l4: l4_phys,
            mappings: BTreeMap::new(),
            exec_ranges: None,
            deferred: Vec::new(),
            deferred_pages: 0,
            inflight: 0,
            prune_later: Vec::new(),
            owner: Weak::new(),
            pool,
            tables: Arc::new(core::sync::atomic::AtomicUsize::new(0)),
        })
    }

    /// `n` table frames of this space were freed: its budget gets them back.
    pub fn tables_freed(&self, n: usize) {
        self.tables.fetch_sub(n, core::sync::atomic::Ordering::Relaxed);
        if let Some(p) = &self.pool {
            p.refund(n);
        }
    }

    #[allow(dead_code)]
    pub fn l4(&self) -> PhysAddr {
        self.l4
    }

    /// Free the page tables of the user half (the frames they map belong to their
    /// `FrameObj`s and are not touched). For a process whose threads are all dead and
    /// whose table no CPU has loaded: until now a dead process kept its tables for as
    /// long as procd kept the process, and a node that starts and stops processes all
    /// day ran out of memory with its pool budget far from spent.
    pub fn release_tables(&mut self) {
        self.mappings.clear();
        self.exec_ranges = None;
        self.deferred.clear();
        self.deferred_pages = 0;
        self.prune_later.clear();
        // SAFETY: l4 is this space's level-4 table; `&mut self` serialises access, and
        // no CPU runs on these tables any more.
        let l4 = unsafe { &mut *phys_to_virt(self.l4).as_mut_ptr::<PageTable>() };
        for i in 0..256 {
            let e4 = &mut l4[i];
            if e4.is_unused() {
                continue;
            }
            let l3p = e4.addr();
            // SAFETY: a present level-4 entry points at a level-3 table we allocated.
            let l3 = unsafe { &mut *phys_to_virt(l3p).as_mut_ptr::<PageTable>() };
            for e3 in l3.iter_mut() {
                if e3.is_unused() || e3.flags().contains(PageTableFlags::HUGE_PAGE) {
                    continue;
                }
                let l2p = e3.addr();
                // SAFETY: as above, one level down.
                let l2 = unsafe { &mut *phys_to_virt(l2p).as_mut_ptr::<PageTable>() };
                for e2 in l2.iter_mut() {
                    if e2.is_unused() || e2.flags().contains(PageTableFlags::HUGE_PAGE) {
                        continue;
                    }
                    frame::free_frames(e2.addr(), 1);
                    frame::TABLE_FRAMES.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
                    self.tables_freed(1);
                    e2.set_unused();
                }
                frame::free_frames(l2p, 1);
                frame::TABLE_FRAMES.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
                self.tables_freed(1);
                e3.set_unused();
            }
            frame::free_frames(l3p, 1);
            frame::TABLE_FRAMES.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
                self.tables_freed(1);
            e4.set_unused();
        }
    }

    /// Free the level-1 tables (and level-2 tables they leave empty) that cover
    /// [`vaddr`, `end`) and map nothing any more. Called after the TLB shootdown for the
    /// range: until then a CPU's paging-structure cache may still point at them. (A
    /// process that maps and unmaps at ever new addresses, as Python's allocator does
    /// through linuxd's mirror, left a table behind for every 2 MiB it ever touched.)
    /// The tables are detached here, not freed: a CPU that walked the range after the
    /// unmap's shootdown may cache them again, so the caller shoots down once more and
    /// only then frees them (`detached`).
    pub fn prune_tables(&mut self, vaddr: u64, end: u64, detached: &mut Vec<PhysAddr>) {
        let (mut at, end) = (vaddr & !0x1F_FFFF, end.min(USER_END));
        // SAFETY: l4 is this space's level-4 table; `&mut self` serialises access.
        let l4 = unsafe { &mut *phys_to_virt(self.l4).as_mut_ptr::<PageTable>() };
        while at < end {
            let (i4, i3, i2) = ((at >> 39) as usize & 511, (at >> 30) as usize & 511, (at >> 21) as usize & 511);
            let block = at;
            at += 0x20_0000;
            // A table emptied by a lazy unmap is still cached by other CPUs until the
            // next shootdown: it stays.
            if self.deferred_overlaps(block, 512) {
                continue;
            }
            if i4 >= 256 || l4[i4].is_unused() {
                continue;
            }
            // SAFETY: present entries point at tables this space allocated.
            let l3 = unsafe { &mut *phys_to_virt(l4[i4].addr()).as_mut_ptr::<PageTable>() };
            if l3[i3].is_unused() || l3[i3].flags().contains(PageTableFlags::HUGE_PAGE) {
                continue;
            }
            let l2p = l3[i3].addr();
            let l2 = unsafe { &mut *phys_to_virt(l2p).as_mut_ptr::<PageTable>() };
            let e2 = &mut l2[i2];
            if e2.is_unused() || e2.flags().contains(PageTableFlags::HUGE_PAGE) {
                continue;
            }
            let l1p = e2.addr();
            let l1 = unsafe { &*phys_to_virt(l1p).as_ptr::<PageTable>() };
            if l1.iter().any(|e| !e.is_unused()) {
                continue;
            }
            e2.set_unused();
            detached.push(l1p);
            if l2.iter().all(|e| e.is_unused()) {
                l3[i3].set_unused();
                detached.push(l2p);
            }
        }
    }

    /// Does a lazily unmapped mapping cover any of `count` pages at `vaddr`?
    pub fn deferred_overlaps(&self, vaddr: u64, count: u64) -> bool {
        let end = vaddr.saturating_add(count.saturating_mul(4096));
        self.deferred.iter().any(|m| m.vaddr < end && vaddr < m.vaddr + m.count * 4096)
    }

    /// Whether every page of `[start, end)` has a page-table entry now (writable ones for
    /// `write`): checked under the space lock before the kernel reads or writes a
    /// syscall's buffer, so nothing unmaps it meanwhile.
    pub fn range_present(&mut self, start: u64, end: u64, write: bool) -> bool {
        use x86_64::structures::paging::mapper::TranslateResult;
        let mut table = self.table();
        let mut va = start & !0xFFF;
        while va < end {
            match table.translate(VirtAddr::new(va)) {
                TranslateResult::Mapped { flags, .. } if !write || flags.contains(PageTableFlags::WRITABLE) => {}
                _ => return false,
            }
            va += 4096;
        }
        true
    }

    fn table(&mut self) -> OffsetPageTable<'static> {
        // SAFETY: l4 is a valid level-4 table; `&mut self` serialises access.
        unsafe { OffsetPageTable::new(&mut *phys_to_virt(self.l4).as_mut_ptr::<PageTable>(), phys_offset()) }
    }

    fn flags_for(rights: Rights, device: bool) -> PageTableFlags {
        let mut f = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
        if rights.contains(Rights::WRITE) {
            f |= PageTableFlags::WRITABLE;
        }
        if !rights.contains(Rights::EXEC) {
            f |= PageTableFlags::NO_EXECUTE;
        }
        if device {
            f |= PageTableFlags::NO_CACHE | PageTableFlags::WRITE_THROUGH;
        }
        f
    }

    /// Map `count` pages of `frame` starting at `offset` pages, at `vaddr`.
    pub fn map(
        &mut self,
        vaddr: u64,
        frame: &Arc<FrameObj>,
        offset: u64,
        count: u64,
        rights: Rights,
    ) -> Result<(), MapError> {
        if !vaddr.is_multiple_of(4096) || count == 0 || count.checked_mul(4096).and_then(|bytes| vaddr.checked_add(bytes)).is_none_or(|e| e > USER_END) {
            return Err(MapError::InvalidAddress);
        }
        // `offset` comes straight from a syscall register: checked, or a wrapped sum would
        // pass the bound and name arbitrary physical memory.
        if offset.checked_add(count).is_none_or(|end| end > frame.count as u64) {
            crate::kprintln!("map: pages {offset}..+{count} of a {}-page frame at {vaddr:#x}", frame.count);
            return Err(MapError::InvalidAddress);
        }
        let Some(phys_base) = offset.checked_mul(4096).and_then(|o| frame.phys.as_u64().checked_add(o)) else {
            return Err(MapError::InvalidAddress);
        };
        // An anonymous record has no entries for its untouched pages: the page tables
        // alone do not show it is there.
        if self.records_in(vaddr, vaddr + count * 4096).any(|m| matches!(m.backing, Backing::Anon(..))) {
            return Err(MapError::AlreadyMapped);
        }
        let flags = Self::flags_for(rights, frame.device);
        let mut table = self.table();
        let mut alloc = KernelFrameAlloc::of(self);
        for i in 0..count {
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(vaddr + i * 4096));
            let pf = PhysFrame::containing_address(PhysAddr::new(phys_base + i * 4096));
            // SAFETY: mapping user pages into a table we own; flags keep them user-only.
            let r = unsafe { table.map_to(page, pf, flags, &mut alloc) };
            let err = match r {
                Ok(flush) => {
                    flush.flush();
                    continue;
                }
                Err(MapToError::PageAlreadyMapped(_)) | Err(MapToError::ParentEntryHugePage) => {
                    use x86_64::structures::paging::mapper::TranslateResult;
                    // At most a line a second (a program that retries in a loop printed one
                    // per try), with how many were left out since the last.
                    static LAST_US: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
                    static QUIET: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
                    let now = crate::arch::x86_64::tsc::uptime_us();
                    let last = LAST_US.load(core::sync::atomic::Ordering::Relaxed);
                    if last != 0 && now.saturating_sub(last) < 1_000_000 {
                        QUIET.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    } else if let TranslateResult::Mapped { frame: old, flags: oflags, .. } = table.translate(page.start_address()) {
                        LAST_US.store(now.max(1), core::sync::atomic::Ordering::Relaxed);
                        let quiet = QUIET.swap(0, core::sync::atomic::Ordering::Relaxed);
                        crate::kprintln!("map: {:#x} is mapped already ({:#x} {:?}) while mapping {count} pages at {vaddr:#x}; nothing mapped ({quiet} more since the last line)",
                            page.start_address().as_u64(), old.start_address().as_u64(), oflags);
                    }
                    MapError::AlreadyMapped
                }
                Err(MapToError::FrameAllocationFailed) => MapError::OutOfMemory,
            };
            // All or nothing: the pages mapped so far have no record to keep their frame
            // alive (or to unmap them by), so they go again. The caller shoots down.
            for j in 0..i {
                let back = Page::<Size4KiB>::containing_address(VirtAddr::new(vaddr + j * 4096));
                if let Ok((_, flush)) = table.unmap(back) {
                    flush.flush();
                }
            }
            return Err(err);
        }
        if rights.contains(Rights::EXEC) {
            self.exec_ranges = None;
        }
        self.mappings.insert(vaddr, Mapping {
            vaddr,
            count,
            offset,
            rights,
            backing: Backing::Frame(frame.clone()),
        });
        Ok(())
    }

    /// W^X across mappings (docs/proposals/2026-11-29-native-node.md): would mapping
    /// `count` pages of `frame` from page `offset` with `rights` give this space the same
    /// physical pages writable through one mapping and executable through another? Frames
    /// are compared by the physical pages they cover, so a view of a frame (`FrameSub`)
    /// is the frame. A writable map (the usual one) is compared with the few executable
    /// ranges (`exec_ranges`); an executable map, rare, walks every record.
    pub fn frame_alias(&mut self, frame: &FrameObj, offset: u64, count: u64, rights: Rights) -> bool {
        let (write, exec) = (rights.contains(Rights::WRITE), rights.contains(Rights::EXEC));
        if !write && !exec {
            return false;
        }
        let start = frame.phys.as_u64() + offset * 4096;
        let end = start + count * 4096;
        let clash = |m: &Mapping| match &m.backing {
            Backing::Frame(f) => {
                let s = f.phys.as_u64() + m.offset * 4096;
                s < end && start < s + m.count * 4096 && ((exec && m.rights.contains(Rights::WRITE)) || (write && m.rights.contains(Rights::EXEC)))
            }
            Backing::Anon(..) => false,
        };
        // Records unmapped lazily (`deferred`, at most DEFERRED_BATCH) count until their
        // shootdown: another CPU may still use their entries.
        if self.deferred.iter().any(clash) {
            return true;
        }
        if !exec {
            if self.exec_ranges.is_none() {
                self.exec_ranges = Some(
                    self.mappings
                        .values()
                        .filter(|m| m.rights.contains(Rights::EXEC))
                        .filter_map(|m| match &m.backing {
                            Backing::Frame(f) => {
                                let s = f.phys.as_u64() + m.offset * 4096;
                                Some((s, s + m.count * 4096))
                            }
                            Backing::Anon(..) => None,
                        })
                        .collect(),
                );
            }
            return self.exec_ranges.as_ref().is_some_and(|ranges| ranges.iter().any(|&(s, e)| s < end && start < e));
        }
        self.mappings.values().any(clash)
    }

    /// The records reaching into [vaddr, end), highest first.
    fn records_in(&self, vaddr: u64, end: u64) -> impl Iterator<Item = &Mapping> {
        self.mappings.range(..end).rev().map(|(_, m)| m).take_while(move |m| m.end() > vaddr)
    }

    /// Map `count` pages of `obj` from page `offset` at `vaddr`, lazily: a record only,
    /// no page-table entries (`fill` adds them on first touch). The range must be free.
    pub fn map_anon(&mut self, vaddr: u64, obj: &Arc<AnonMem>, offset: u64, count: u64, rights: Rights) -> Result<(), MapError> {
        if !vaddr.is_multiple_of(4096) || count == 0 || count.checked_mul(4096).and_then(|bytes| vaddr.checked_add(bytes)).is_none_or(|e| e > USER_END) {
            return Err(MapError::InvalidAddress);
        }
        if offset.checked_add(count).is_none_or(|end| end > obj.pages) {
            return Err(MapError::InvalidAddress);
        }
        let end = vaddr + count * 4096;
        if self.records_in(vaddr, end).next().is_some() {
            return Err(MapError::AlreadyMapped);
        }
        // Entries no record accounts for (none should exist): refused, not shadowed. Only
        // tables that exist are looked at (a reservation may span gigabytes).
        let mut stray = None;
        self.walk_present(vaddr, end, |va, _| {
            stray.get_or_insert(va);
        });
        if let Some(va) = stray {
            crate::kprintln!("map_anon: {va:#x} has a page-table entry but no record");
            return Err(MapError::AlreadyMapped);
        }
        self.mappings.insert(vaddr, Mapping { vaddr, count, offset, rights, backing: Backing::Anon(AnonRef::new(obj, &self.owner, vaddr, offset, count, rights)) });
        Ok(())
    }

    /// A not-present fault at `addr` (`write`: a write access, `exec`: an instruction
    /// fetch): when an anonymous mapping covers it with the rights the access needs, the
    /// object's page (zero-filled if new) is entered into this table. Entering an entry
    /// where there was none needs no shootdown.
    pub fn fill(&mut self, addr: u64, write: bool, exec: bool) -> Fill {
        if addr >= USER_END {
            return Fill::NotAnon;
        }
        let va = addr & !0xFFF;
        let Some((_, m)) = self.mappings.range(..=va).next_back() else { return Fill::NotAnon };
        if m.end() <= va {
            return Fill::NotAnon;
        }
        let Backing::Anon(r) = &m.backing else { return Fill::NotAnon };
        if (write && !r.rights.contains(Rights::WRITE)) || (exec && !r.rights.contains(Rights::EXEC)) {
            return Fill::Denied;
        }
        let (obj, rights, index) = (r.obj.clone(), r.rights, m.offset + (va - m.vaddr) / 4096);
        let mut table = self.table();
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(va));
        if table.translate_page(page).is_ok() {
            return Fill::Done;
        }
        let Some((phys, alone)) = obj.page(index) else { return Fill::NoMemory };
        // A page another object holds too (since a fork) is mapped read-only: a write
        // copies it (`write_fault`).
        let rights = if alone { rights } else { rights - Rights::WRITE };
        let mut alloc = KernelFrameAlloc::of(self);
        // SAFETY: a user page of a table we own (the caller holds this space's lock),
        // mapping a frame the object holds for as long as this record (or a removed one
        // awaiting its shootdown) exists.
        // Tables above are made read-write-user: rights are the leaf's alone, and a page
        // mapped read-only (shared since a fork) must not leave its tables read-only for
        // the writable entries that come later in them (the CPU ANDs every level).
        let parents = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;
        match unsafe { table.map_to_with_table_flags(page, PhysFrame::containing_address(phys), Self::flags_for(rights, false), parents, &mut alloc) } {
            Ok(flush) => {
                flush.flush();
                Fill::Done
            }
            Err(MapToError::PageAlreadyMapped(_)) => Fill::Done,
            Err(MapToError::FrameAllocationFailed) => Fill::NoMemory,
            Err(MapToError::ParentEntryHugePage) => Fill::NotAnon,
        }
    }

    /// `translate` (which fills an untouched anonymous page): the name futex.rs on
    /// master uses since anonymous memory step 1.
    #[allow(dead_code)]
    pub fn translate_fill(&mut self, vaddr: u64) -> Option<u64> {
        self.translate(vaddr)
    }

    pub fn unmap(&mut self, vaddr: u64, count: u64) -> Result<Vec<Mapping>, MapError> {
        let end = count.checked_mul(4096).and_then(|bytes| vaddr.checked_add(bytes)).filter(|end| *end <= USER_END).ok_or(MapError::InvalidAddress)?;
        if !vaddr.is_multiple_of(4096) || count == 0 {
            return Err(MapError::InvalidAddress);
        }
        if self.records_in(vaddr, end).any(|m| matches!(m.backing, Backing::Anon(..))) {
            self.unmap_with_anon(vaddr, end)?;
        } else {
            let mut table = self.table();
            // Every page must be mapped before any is cleared: a failure half way would
            // leave records (and their frames) for pages that are already gone.
            for i in 0..count {
                let page = Page::<Size4KiB>::containing_address(VirtAddr::new(vaddr + i * 4096));
                if table.translate_page(page).is_err() {
                    return Err(MapError::NotMapped);
                }
            }
            for i in 0..count {
                let page = Page::<Size4KiB>::containing_address(VirtAddr::new(vaddr + i * 4096));
                match table.unmap(page) {
                    Ok((_, flush)) => flush.flush(),
                    Err(UnmapError::PageNotMapped) => return Err(MapError::NotMapped),
                    Err(_) => return Err(MapError::InvalidAddress),
                }
            }
        }
        // Split partially unmapped records too. Leaving the original spanning record
        // retained frames forever after mprotect/partial munmap followed by exit.
        // Removed records stay alive in `gone` through the caller's TLB shootdown.
        // The records reaching into [vaddr, end): those starting below `end`, walked
        // downwards until one ends at or before `vaddr` (records never overlap, so every
        // earlier one ends earlier still).
        let touched: Vec<u64> = self.mappings.range(..end).rev()
            .take_while(|(_, m)| m.vaddr + m.count * 4096 > vaddr)
            .map(|(k, _)| *k)
            .collect();
        let mut gone = Vec::with_capacity(touched.len());
        for k in touched {
            let m = self.mappings.remove(&k).expect("a record just seen");
            if m.rights.contains(Rights::EXEC) {
                self.exec_ranges = None;
            }
            let (left, right) = super::mapping::remaining(super::mapping::Span { start: m.vaddr, pages: m.count, offset: m.offset }, vaddr, end);
            for span in [left, right].into_iter().flatten() {
                self.mappings.insert(span.start, Mapping { vaddr: span.start, count: span.pages, offset: span.offset, rights: m.rights, backing: m.backing.piece(&self.owner, span.start, span.offset, span.pages) });
            }
            gone.push(m);
        }
        Ok(gone)
    }

    /// Clear the entries of [vaddr, end), a range with anonymous records in it: every
    /// page must be covered by a record (an untouched anonymous page has no entry, a
    /// frame record's pages all have one), checked before anything is cleared. Only
    /// tables that exist are walked.
    fn unmap_with_anon(&mut self, vaddr: u64, end: u64) -> Result<(), MapError> {
        let mut spans: Vec<(u64, u64, bool)> = self.records_in(vaddr, end)
            .map(|m| (m.vaddr.max(vaddr), m.end().min(end), matches!(m.backing, Backing::Anon(..))))
            .collect();
        spans.reverse();
        let mut at = vaddr;
        for &(s, e, _) in &spans {
            if s != at {
                return Err(MapError::NotMapped);
            }
            at = e;
        }
        if at != end {
            return Err(MapError::NotMapped);
        }
        // Frame records' pages are all present.
        for &(s, e, anon) in &spans {
            if anon {
                continue;
            }
            let mut present = 0;
            self.walk_present(s, e, |_, _| present += 1);
            if present != (e - s) / 4096 {
                return Err(MapError::NotMapped);
            }
        }
        self.walk_present(vaddr, end, |va, e| {
            e.set_unused();
            // This CPU's entry; the caller shoots down the others.
            x86_64::instructions::tlb::flush(VirtAddr::new(va));
        });
        Ok(())
    }

    /// Call `f(vaddr, entry)` for every present 4 KiB entry in [vaddr, end), skipping
    /// tables that do not exist.
    fn walk_present(&mut self, vaddr: u64, end: u64, mut f: impl FnMut(u64, &mut x86_64::structures::paging::page_table::PageTableEntry)) {
        let end = end.min(USER_END);
        let mut at = vaddr & !0xFFF;
        // SAFETY: l4 is this space's level-4 table; `&mut self` serialises access, and
        // present entries below it point at tables this space allocated.
        let l4 = unsafe { &mut *phys_to_virt(self.l4).as_mut_ptr::<PageTable>() };
        while at < end {
            let (i4, i3, i2, i1) = ((at >> 39) as usize & 511, (at >> 30) as usize & 511, (at >> 21) as usize & 511, (at >> 12) as usize & 511);
            if l4[i4].is_unused() {
                at = ((at >> 39) + 1) << 39;
                continue;
            }
            let l3 = unsafe { &mut *phys_to_virt(l4[i4].addr()).as_mut_ptr::<PageTable>() };
            if l3[i3].is_unused() || l3[i3].flags().contains(PageTableFlags::HUGE_PAGE) {
                at = ((at >> 30) + 1) << 30;
                continue;
            }
            let l2 = unsafe { &mut *phys_to_virt(l3[i3].addr()).as_mut_ptr::<PageTable>() };
            if l2[i2].is_unused() || l2[i2].flags().contains(PageTableFlags::HUGE_PAGE) {
                at = ((at >> 21) + 1) << 21;
                continue;
            }
            let l1 = unsafe { &mut *phys_to_virt(l2[i2].addr()).as_mut_ptr::<PageTable>() };
            let block_end = (((at >> 21) + 1) << 21).min(end);
            for i in i1..i1 + ((block_end - at) / 4096) as usize {
                let e = &mut l1[i];
                if e.flags().contains(PageTableFlags::PRESENT) {
                    let va = (at & !0x1F_FFFF) + (i as u64) * 4096;
                    f(va, e);
                }
            }
            at = block_end;
        }
    }

    /// What the record, the entry and the object say about `addr` (diagnostics).
    pub fn describe_anon(&mut self, addr: u64) -> alloc::string::String {
        use x86_64::structures::paging::mapper::TranslateResult;
        let va = addr & !0xFFF;
        let entry = match self.table().translate(VirtAddr::new(va)) {
            TranslateResult::Mapped { frame, flags, .. } => alloc::format!("entry {:#x} {flags:?}", frame.start_address().as_u64()),
            _ => alloc::string::String::from("no entry"),
        };
        let Some((_, m)) = self.mappings.range(..=va).next_back().filter(|(_, m)| m.end() > va) else {
            return alloc::format!("no record; {entry}");
        };
        match &m.backing {
            Backing::Frame(_) => alloc::format!("frame record {:#x}+{}; {entry}", m.vaddr, m.count),
            Backing::Anon(r) => {
                let index = m.offset + (va - m.vaddr) / 4096;
                alloc::format!("anon record {:#x}+{} {:?} (object {}, cloning {}); {entry}; object: {}", m.vaddr, m.count, r.rights, r.obj.id, r.obj.cloning(), r.obj.describe(index))
            }
        }
    }

    /// Point the present entry for `va` at `phys` with `flags` (this CPU's TLB entry
    /// goes; other CPUs' are the caller's).
    fn repoint(&mut self, va: u64, phys: PhysAddr, flags: PageTableFlags) {
        if flags.contains(PageTableFlags::WRITABLE) {
            self.parents_writable(va);
        }
        let mut done = false;
        self.walk_present(va, va + 4096, |_, e| {
            e.set_addr(phys, flags);
            done = true;
        });
        if done {
            x86_64::instructions::tlb::flush(VirtAddr::new(va));
        }
    }

    /// Clear every present entry in [start, end) of an anonymous mapping (a clone of its
    /// object): the pages come back read-only through `fill` as they are touched, so a
    /// mapping that is not touched again (linuxd's mirror, mostly) holds no entry a later
    /// copy-on-write would have to clear and shoot down. The caller shoots down the other
    /// CPUs.
    pub fn clear_range(&mut self, start: u64, end: u64) {
        self.walk_present(start, end, |va, e| {
            e.set_unused();
            x86_64::instructions::tlb::flush(VirtAddr::new(va));
        });
    }

    /// Give the tables above `va`'s entry write access (an entry made writable under
    /// tables made when its region held only read-only pages: the CPU ANDs every level).
    fn parents_writable(&mut self, va: u64) {
        let (i4, i3, i2) = ((va >> 39) as usize & 511, (va >> 30) as usize & 511, (va >> 21) as usize & 511);
        // SAFETY: l4 is this space's level-4 table; `&mut self` serialises access, and
        // present entries below it point at tables this space allocated.
        let l4 = unsafe { &mut *phys_to_virt(self.l4).as_mut_ptr::<PageTable>() };
        let w = PageTableFlags::WRITABLE;
        if l4[i4].is_unused() {
            return;
        }
        if !l4[i4].flags().contains(w) {
            let f = l4[i4].flags();
            l4[i4].set_flags(f | w);
        }
        let l3 = unsafe { &mut *phys_to_virt(l4[i4].addr()).as_mut_ptr::<PageTable>() };
        if l3[i3].is_unused() || l3[i3].flags().contains(PageTableFlags::HUGE_PAGE) {
            return;
        }
        if !l3[i3].flags().contains(w) {
            let f = l3[i3].flags();
            l3[i3].set_flags(f | w);
        }
        let l2 = unsafe { &mut *phys_to_virt(l3[i3].addr()).as_mut_ptr::<PageTable>() };
        if !l2[i2].is_unused() && !l2[i2].flags().contains(w) {
            let f = l2[i2].flags();
            l2[i2].set_flags(f | w);
        }
    }

    /// Clear the entry for `va` when it maps `old` (another mapping of an object whose
    /// page was just copied). True: cleared; the caller shoots down this space.
    pub fn clear_if(&mut self, va: u64, old: PhysAddr) -> bool {
        let mut cleared = false;
        self.walk_present(va, va + 4096, |_, e| {
            if e.addr() == old {
                e.set_unused();
                cleared = true;
            }
        });
        if cleared {
            x86_64::instructions::tlb::flush(VirtAddr::new(va));
        }
        cleared
    }

    /// A write fault at `addr` on a present entry without write access. When an
    /// anonymous mapping with write rights covers it: a stale entry is pointed at the
    /// object's frame, a frame the object holds alone gets write access, and a shared
    /// one is copied (the caller then finishes with `finish_write`, its own lock let
    /// go). `Fill::Done` with `Some`: work left for `finish_write`.
    pub fn write_fault(&mut self, addr: u64) -> (Fill, Option<WriteLeft>) {
        use x86_64::structures::paging::mapper::TranslateResult;
        if addr >= USER_END {
            return (Fill::NotAnon, None);
        }
        let va = addr & !0xFFF;
        let Some((_, m)) = self.mappings.range(..=va).next_back() else { return (Fill::NotAnon, None) };
        if m.end() <= va {
            return (Fill::NotAnon, None);
        }
        let Backing::Anon(r) = &m.backing else { return (Fill::NotAnon, None) };
        if !r.rights.contains(Rights::WRITE) {
            return (Fill::Denied, None);
        }
        let (obj, rights, reg, index) = (r.obj.clone(), r.rights, r.reg, m.offset + (va - m.vaddr) / 4096);
        // A clone of the object is between its write-protect and its shootdowns: run
        // again (a copy now could miss a write landing through a stale entry).
        if obj.cloning() {
            return (Fill::Done, None);
        }
        let mapped = match self.table().translate(VirtAddr::new(va)) {
            TranslateResult::Mapped { frame, flags, .. } => {
                if flags.contains(PageTableFlags::WRITABLE) {
                    return (Fill::Done, None);
                }
                frame.start_address()
            }
            _ => return (self.fill(addr, true, false), None),
        };
        let flags = Self::flags_for(rights, false);
        match obj.cow(index, mapped, reg) {
            Err(prism_abi::Error::OutOfMemory) => (Fill::NoMemory, None),
            Err(_) => (Fill::NotAnon, None),
            Ok((phys, Cow::Fixed)) => {
                // The tree's frame: writable when this object holds it alone.
                let alone = super::anon::counts().get((phys.as_u64() >> 12) as usize) == 1;
                self.repoint(va, phys, if alone { flags } else { flags - PageTableFlags::WRITABLE });
                // A frame changed under a present entry: other CPUs running this space
                // may hold the old one.
                (Fill::Done, (phys != mapped).then(|| WriteLeft { obj, old: mapped, free: false, others: Vec::new(), shoot_self: true }))
            }
            Ok((phys, Cow::Copied { old, free, others })) => {
                self.repoint(va, phys, flags);
                // Other mappings of the object in this same space: cleared here, under
                // this lock; those of other spaces after it is let go.
                let me = self.owner.as_ptr();
                let mut rest = Vec::new();
                for (owner, ova) in others {
                    if owner.as_ptr() == me {
                        self.clear_if(ova, old);
                    } else {
                        rest.push((owner, ova));
                    }
                }
                (Fill::Done, Some(WriteLeft { obj, old, free, others: rest, shoot_self: true }))
            }
        }
    }

    /// Take access away from `count` mapped pages at `vaddr`, in place: the pages keep
    /// the rights in `rights` that they had. (Giving access is a map with the frame's
    /// capability, which is what checks it.) The caller shoots down other CPUs.
    pub fn protect(&mut self, vaddr: u64, count: u64, rights: Rights) -> Result<(), MapError> {
        if !vaddr.is_multiple_of(4096) || count == 0 || count.checked_mul(4096).and_then(|bytes| vaddr.checked_add(bytes)).is_none_or(|e| e > USER_END) {
            return Err(MapError::InvalidAddress);
        }
        use x86_64::structures::paging::mapper::TranslateResult;
        // An anonymous mapping changes rights by an unmap and a map (its record holds
        // them, and untouched pages have no entry to change).
        if self.records_in(vaddr, vaddr + count * 4096).any(|m| matches!(m.backing, Backing::Anon(..))) {
            return Err(MapError::InvalidAddress);
        }
        let mut table = self.table();
        for i in 0..count {
            let addr = VirtAddr::new(vaddr + i * 4096);
            if !matches!(table.translate(addr), TranslateResult::Mapped { .. }) {
                return Err(MapError::NotMapped);
            }
        }
        for i in 0..count {
            let addr = VirtAddr::new(vaddr + i * 4096);
            let TranslateResult::Mapped { flags: cur, .. } = table.translate(addr) else { return Err(MapError::NotMapped) };
            let mut flags = cur;
            if !rights.contains(Rights::WRITE) {
                flags.remove(PageTableFlags::WRITABLE);
            }
            if !rights.contains(Rights::EXEC) {
                flags.insert(PageTableFlags::NO_EXECUTE);
            }
            if flags != cur {
                let page = Page::<Size4KiB>::containing_address(addr);
                // SAFETY: the page is mapped in this table; only access bits change.
                match unsafe { table.update_flags(page, flags) } {
                    Ok(flush) => flush.flush(),
                    Err(_) => return Err(MapError::NotMapped),
                }
            }
        }
        // The records that lie wholly in the range have lost the rights too.
        let end = vaddr + count * 4096;
        for (_, m) in self.mappings.range_mut(vaddr..end) {
            if m.end() <= end {
                if m.rights.contains(Rights::EXEC) && !rights.contains(Rights::EXEC) {
                    self.exec_ranges = None;
                }
                m.rights &= rights | Rights::READ;
            }
        }
        Ok(())
    }

    /// The physical address `vaddr` maps to, if any. An untouched page of an anonymous
    /// mapping is filled first (read access): a futex word the kernel reads may be on a
    /// page only linuxd's mirror has touched (a thread id written at clone), and the
    /// process's own tables get the entry only here.
    pub fn translate(&mut self, vaddr: u64) -> Option<u64> {
        if vaddr >= USER_END {
            return None;
        }
        if let Some(p) = self.table().translate_addr(VirtAddr::new(vaddr)) {
            return Some(p.as_u64());
        }
        match self.fill(vaddr, false, false) {
            Fill::Done => self.table().translate_addr(VirtAddr::new(vaddr)).map(|p| p.as_u64()),
            _ => None,
        }
    }

    /// Present, accessed and dirty bits of `count` (1..=64) pages from `vaddr`, one bit
    /// per page (bit i = page i), read from the leaf entries. Read only: the A/D bits are
    /// never cleared here.
    pub fn scan(&mut self, vaddr: u64, count: u64) -> (u64, u64, u64) {
        use x86_64::structures::paging::mapper::TranslateResult;
        let table = self.table();
        let (mut present, mut accessed, mut dirty) = (0u64, 0u64, 0u64);
        for i in 0..count {
            let addr = vaddr + i * 4096;
            if addr >= USER_END {
                break;
            }
            if let TranslateResult::Mapped { flags, .. } = table.translate(VirtAddr::new(addr)) {
                present |= 1 << i;
                if flags.contains(PageTableFlags::ACCESSED) {
                    accessed |= 1 << i;
                }
                if flags.contains(PageTableFlags::DIRTY) {
                    dirty |= 1 << i;
                }
            }
        }
        (present, accessed, dirty)
    }

    /// Rights of the mapping at `vaddr`, from the page-table flags.
    pub fn rights_at(&mut self, vaddr: u64) -> Option<Rights> {
        let table = self.table();
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(vaddr));
        let flags = table.translate_page(page).ok().map(|_| ()).and_then(|_| {
            use x86_64::structures::paging::mapper::TranslateResult;
            match table.translate(VirtAddr::new(vaddr)) {
                TranslateResult::Mapped { flags, .. } => Some(flags),
                _ => None,
            }
        })?;
        let mut r = Rights::READ;
        if flags.contains(PageTableFlags::WRITABLE) {
            r |= Rights::WRITE;
        }
        if !flags.contains(PageTableFlags::NO_EXECUTE) {
            r |= Rights::EXEC;
        }
        Some(r)
    }

    /// Switch the CPU to this address space.
    pub fn activate(&self) {
        let (cur, flags) = Cr3::read();
        if cur.start_address() != self.l4 {
            crate::cpu::note_cr3(self.l4.as_u64());
            // SAFETY: l4 is a valid level-4 table with the kernel half mapped.
            unsafe { Cr3::write(PhysFrame::containing_address(self.l4), flags) };
        }
    }
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        self.release_tables();
        frame::free_frames(self.l4, 1);
        if let Some(p) = &self.pool {
            p.refund(1);
        }
    }
}

/// Make [start, start + len) of `p` present (and writable, `write`) before it is
/// accessed (`MemTouch`; the kernel's own accesses to a syscall's user buffer): untouched
/// anonymous pages are filled, shared ones copied for a write, as a fault would. An
/// access that cannot be served is an error here instead of a fault: `OutOfMemory`
/// (the object's pool or the frames ran out), `NoRights` (the mapping forbids it),
/// `Fault` (nothing mapped there). Present frame mappings pass as they are.
pub fn touch(p: &Arc<Process>, start: u64, len: u64, write: bool) -> Result<(), prism_abi::Error> {
    use prism_abi::Error;
    use x86_64::structures::paging::mapper::TranslateResult;
    if len == 0 {
        return Ok(());
    }
    let end = start.checked_add(len).filter(|&e| e <= USER_END).ok_or(Error::InvalidArgument)?;
    let mut va = start & !0xFFF;
    while va < end {
        // A page may need a fill and then a copy; a third try means it keeps changing
        // under us (another thread decommitting it): give up as a fault would not.
        let mut tries = 0;
        loop {
            tries += 1;
            let (outcome, left, l4) = {
                let mut space = p.space.lock();
                let state = match space.table().translate(VirtAddr::new(va)) {
                    TranslateResult::Mapped { flags, .. } => Some(flags.contains(PageTableFlags::WRITABLE)),
                    _ => None,
                };
                match state {
                    Some(writable) if writable || !write => break,
                    Some(_) => {
                        let (o, left) = space.write_fault(va);
                        (o, left, space.l4().as_u64())
                    }
                    None => (space.fill(va, write, false), None, 0),
                }
            };
            if let Some(left) = left {
                left.finish(l4);
            }
            match outcome {
                Fill::Done if tries < 4 => continue,
                Fill::Done => return Err(Error::Busy),
                Fill::NoMemory => return Err(Error::OutOfMemory),
                Fill::Denied => return Err(Error::NoRights),
                Fill::NotAnon => return Err(Error::Fault),
            }
        }
        va += 4096;
    }
    Ok(())
}
