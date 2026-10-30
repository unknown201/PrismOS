//! Kernel page-table access through the full physical-memory mapping.

use spin::Once;
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::{OffsetPageTable, PageTable, Translate};
use x86_64::{PhysAddr, VirtAddr};

static PHYS_OFFSET: Once<VirtAddr> = Once::new();

pub fn init(phys_offset: VirtAddr) {
    PHYS_OFFSET.call_once(|| phys_offset);
}

#[inline]
pub fn phys_offset() -> VirtAddr {
    *PHYS_OFFSET.get().expect("paging not initialised")
}

#[inline]
pub fn phys_to_virt(p: PhysAddr) -> VirtAddr {
    phys_offset() + p.as_u64()
}

/// The currently active level-4 table, viewed through the physical-memory mapping.
///
/// # Safety
/// The caller must not hold another live reference to the same table.
pub unsafe fn active_table() -> OffsetPageTable<'static> {
    let (frame, _) = Cr3::read();
    let virt = phys_to_virt(frame.start_address());
    // SAFETY: CR3 points at a valid L4 table and the physical mapping covers it.
    unsafe { OffsetPageTable::new(&mut *virt.as_mut_ptr::<PageTable>(), phys_offset()) }
}

/// Translate a kernel virtual address to its physical address, if mapped.
pub fn translate(v: VirtAddr) -> Option<PhysAddr> {
    // SAFETY: read-only walk; no other mutable reference to the active table exists at
    // the points this is called during boot.
    let table = unsafe { active_table() };
    table.translate_addr(v)
}
