//! User address spaces. Each `Process` owns one; the kernel half (entries 256..512 of the
//! level-4 table) is shared with the boot page tables so the kernel is mapped everywhere.

use alloc::sync::Arc;
use alloc::vec::Vec;

use prism_abi::Rights;
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::mapper::{MapToError, UnmapError};
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTable, PageTableFlags, PhysFrame, Size4KiB, Translate,
};
use x86_64::{PhysAddr, VirtAddr};

use super::frame;
use super::paging::{phys_offset, phys_to_virt};
use crate::obj::FrameObj;

/// Highest user address + 1.
pub const USER_END: u64 = 0x0000_8000_0000_0000;

struct KernelFrameAlloc;

unsafe impl FrameAllocator<Size4KiB> for KernelFrameAlloc {
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        let p = frame::alloc_frame()?;
        // Page-table frames must start zeroed.
        // SAFETY: freshly allocated frame, mapped through the physical window.
        unsafe { core::ptr::write_bytes(phys_to_virt(p).as_mut_ptr::<u8>(), 0, 4096) };
        Some(PhysFrame::containing_address(p))
    }
}

#[allow(dead_code)] // `frame` keeps the mapping's memory alive; read by unmap bookkeeping later
pub struct Mapping {
    pub vaddr: u64,
    pub count: u64,
    /// First page of `frame` that this mapping uses.
    pub offset: u64,
    pub frame: Arc<FrameObj>,
}

pub struct AddressSpace {
    l4: PhysAddr,
    pub mappings: Vec<Mapping>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    AlreadyMapped,
    NotMapped,
    OutOfMemory,
    InvalidAddress,
}

impl AddressSpace {
    /// New address space with the kernel half copied from the currently active tables.
    pub fn new() -> Option<Self> {
        let l4_phys = frame::alloc_frame()?;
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
            mappings: Vec::new(),
        })
    }

    #[allow(dead_code)]
    pub fn l4(&self) -> PhysAddr {
        self.l4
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
        if !vaddr.is_multiple_of(4096) || count == 0 || vaddr.checked_add(count * 4096).is_none_or(|e| e > USER_END) {
            return Err(MapError::InvalidAddress);
        }
        if offset + count > frame.count as u64 {
            return Err(MapError::InvalidAddress);
        }
        let flags = Self::flags_for(rights, frame.device);
        let mut table = self.table();
        let mut alloc = KernelFrameAlloc;
        for i in 0..count {
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(vaddr + i * 4096));
            let pf = PhysFrame::containing_address(frame.phys + (offset + i) * 4096);
            // SAFETY: mapping user pages into a table we own; flags keep them user-only.
            let r = unsafe { table.map_to(page, pf, flags, &mut alloc) };
            match r {
                Ok(flush) => flush.flush(),
                Err(MapToError::PageAlreadyMapped(_)) | Err(MapToError::ParentEntryHugePage) => {
                    return Err(MapError::AlreadyMapped);
                }
                Err(MapToError::FrameAllocationFailed) => return Err(MapError::OutOfMemory),
            }
        }
        self.mappings.push(Mapping {
            vaddr,
            count,
            offset,
            frame: frame.clone(),
        });
        Ok(())
    }

    pub fn unmap(&mut self, vaddr: u64, count: u64) -> Result<Vec<Mapping>, MapError> {
        if !vaddr.is_multiple_of(4096) || count == 0 || vaddr.checked_add(count * 4096).is_none_or(|e| e > USER_END) {
            return Err(MapError::InvalidAddress);
        }
        let mut table = self.table();
        for i in 0..count {
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(vaddr + i * 4096));
            match table.unmap(page) {
                Ok((_, flush)) => flush.flush(),
                Err(UnmapError::PageNotMapped) => return Err(MapError::NotMapped),
                Err(_) => return Err(MapError::InvalidAddress),
            }
        }
        // Drop bookkeeping for mappings fully inside the range. They go back to the
        // caller, which frees their frames only after the TLB shootdown (other CPUs may
        // still have the pages cached).
        let end = vaddr + count * 4096;
        let (gone, kept): (Vec<Mapping>, Vec<Mapping>) =
            self.mappings.drain(..).partition(|m| m.vaddr >= vaddr && m.vaddr + m.count * 4096 <= end);
        self.mappings = kept;
        Ok(gone)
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
