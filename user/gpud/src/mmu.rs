//! GPU page tables in system memory (stage G3). The Turing MMU (version 2 format, as
//! nouveau's `vmmgp100.c` encodes it) walks five levels for 4 KiB pages: PD3 (2 bits), PD2
//! (9), PD1 (9), PD0 (8, 16-byte entries with a big-page and a small-page half), then the
//! page table (9 bits). Every table here is one zeroed 4 KiB frame the card reaches by
//! physical address; the RM copies its own reserved directory entries into the same tables.

use alloc::string::String;
use alloc::vec::Vec;

use crate::Bar;
use crate::dma::Dma;
use crate::falcon;

const APERTURE_VIDMEM: u64 = 0;
const APERTURE_SYSMEM: u64 = 2;
/// The current five-level walker consumes bits 48:12. Reject higher bits instead
/// of silently aliasing a different address through the masked table indices.
pub use crate::address::ADDRESS_LIMIT;
use crate::address::{PAGE, align_up};
pub const SHARED_WINDOW: u64 = 0xFE << 24;
pub const LOCAL_WINDOW: u64 = 0xFF << 24;

/// The RM keeps 512 MiB at 4 GiB for itself in every VA space (`SPLIT_VAS_SERVER_RM_*`).
pub const RM_RESERVED_START: u64 = 0x1_0000_0000;
pub const RM_RESERVED_SIZE: u64 = 0x2000_0000;

#[derive(Clone, Copy)]
struct Table(usize);

struct TableMemory {
    dma: Dma,
    /// Physical parent address and byte offset remain stable when Vec indices move.
    parent: Option<(u64, usize)>,
    protected: bool,
}
impl core::ops::Deref for TableMemory {
    type Target = Dma;
    fn deref(&self) -> &Dma {
        &self.dma
    }
}

pub struct Vmm {
    /// Index 0 is the root (PD3).
    tables: Vec<TableMemory>,
    next_va: u64,
    reservations: Vec<core::ops::Range<u64>>,
    faulted: bool,
}

fn pde_sysmem(pa: u64) -> u64 {
    (pa >> 4) | (APERTURE_SYSMEM << 1) | (1 << 3) // VOL
}

impl Vmm {
    pub fn new() -> Result<Vmm, String> {
        Ok(Vmm {
            tables: alloc::vec![TableMemory {
                dma: Dma::alloc(4096)?,
                parent: None,
                protected: true
            }],
            next_va: 0x1000_0000,
            reservations: Vec::new(),
            faulted: false,
        })
    }

    pub fn root_pa(&self) -> u64 {
        self.tables[0].pa
    }

    pub fn healthy(&self) -> bool {
        !self.faulted
    }

    fn check(&self) -> Result<(), String> {
        if self.faulted {
            Err(String::from("GPU address space requires device recovery"))
        } else {
            Ok(())
        }
    }

    /// The table the 8-byte directory entry at `off` of `parent` points to, created if
    /// absent.
    fn child(&mut self, parent: Table, off: usize) -> Result<Table, String> {
        let cur = self.tables[parent.0].read_u64(off);
        if (cur >> 1) & 3 != 0 {
            let pa = (cur >> 8) << 12;
            return self
                .tables
                .iter()
                .position(|t| t.pa == pa)
                .map(Table)
                .ok_or_else(|| {
                    alloc::format!("directory entry points at {pa:#x}, not one of our tables")
                });
        }
        let t = Dma::alloc(4096)?;
        let pde = pde_sysmem(t.pa);
        let parent_address = self.tables[parent.0].pa;
        self.tables.push(TableMemory {
            dma: t,
            parent: Some((parent_address, off)),
            protected: false,
        });
        self.tables[parent.0].write_u64_volatile(off, pde);
        Ok(Table(self.tables.len() - 1))
    }

    /// The page table holding `va`'s 4 KiB entry.
    fn pt(&mut self, va: u64) -> Result<Table, String> {
        let pd2 = self.child(Table(0), ((va >> 47) & 3) as usize * 8)?;
        let pd1 = self.child(pd2, ((va >> 38) & 511) as usize * 8)?;
        let pd0 = self.child(pd1, ((va >> 29) & 511) as usize * 8)?;
        self.child(pd0, ((va >> 21) & 255) as usize * 16 + 8)
    }

    /// Map `len` bytes at `va` to physical `pa` (both 4 KiB aligned).
    pub fn map(
        &mut self,
        va: u64,
        pa: u64,
        len: u64,
        vram: bool,
        ro: bool,
        privileged: bool,
    ) -> Result<(), String> {
        self.check()?;
        let end = checked_range(va, len)?;
        // Both apertures are deliberately bounded to the address width supported by
        // this driver. Never let a physical address spill into PTE attributes.
        checked_range(pa, len)?;
        if !self
            .reservations
            .iter()
            .any(|r| va >= r.start && end <= r.end)
        {
            return Err(alloc::format!(
                "GPU mapping {va:#x}..{end:#x} is not reserved in this address space"
            ));
        }
        let (aperture, vol) = if vram {
            (APERTURE_VIDMEM, 0u64)
        } else {
            (APERTURE_SYSMEM, 1u64)
        };
        let flags =
            1 | (aperture << 1) | (vol << 3) | ((privileged as u64) << 5) | ((ro as u64) << 6);
        // Prepare every table and check every destination before publishing any PTE.
        // An allocation failure can leave empty tables, never a partial data mapping.
        // One segment per leaf table keeps scratch space bounded for large buffers.
        let mut segments = Vec::new();
        let mut off = 0;
        while off < len {
            let v = va + off;
            let pt = self.pt(v)?;
            let first = ((v >> 12) & 511) as usize;
            let count = ((len - off) / PAGE).min((512 - first) as u64) as usize;
            for i in first..first + count {
                if self.tables[pt.0].read_u64(i * 8) != 0 {
                    return Err(alloc::format!(
                        "GPU mapping would replace an existing page at {:#x}",
                        v + (i - first) as u64 * PAGE
                    ));
                }
            }
            segments.push((pt, first, count, pa + off));
            off += count as u64 * PAGE;
        }
        for (pt, first, count, physical) in segments {
            for i in 0..count {
                self.tables[pt.0].write_u64_volatile(
                    (first + i) * 8,
                    ((physical + i as u64 * PAGE) >> 4) | flags,
                );
            }
        }
        Ok(())
    }

    /// Reserve page-aligned VA, excluding the compute shared/local windows and RM
    /// window. Exhaustion or invalid alignment leaves the allocator unchanged.
    pub fn alloc_va(&mut self, size: u64, align: u64) -> Result<u64, String> {
        self.check()?;
        if size == 0
            || !size.is_multiple_of(PAGE)
            || align < PAGE
            || !align.is_power_of_two()
            || align > ADDRESS_LIMIT
        {
            return Err(String::from("invalid GPU VA size or alignment"));
        }
        let mut va = align_up(self.next_va, align)?;
        let mut end = checked_range(va, size)?;
        // The shared and local windows immediately precede the RM window.
        if va < RM_RESERVED_START + RM_RESERVED_SIZE && end > SHARED_WINDOW {
            va = align_up(RM_RESERVED_START + RM_RESERVED_SIZE, align)?;
            end = checked_range(va, size)?;
        }
        self.reservations.push(va..end);
        self.next_va = end;
        Ok(va)
    }

    /// The directory levels covering the RM's reserved window, root first: (physical
    /// address, bytes, page shift), for `NV90F1_CTRL_CMD_VASPACE_COPY_SERVER_RESERVED_PDES`.
    pub fn rm_levels(&mut self) -> Result<[(u64, u64, u8); 3], String> {
        self.check()?;
        let va = RM_RESERVED_START;
        let pd2 = self.child(Table(0), ((va >> 47) & 3) as usize * 8)?;
        let pd1 = self.child(pd2, ((va >> 38) & 511) as usize * 8)?;
        // RM may retain these directory addresses even when their entries are empty.
        self.tables[pd2.0].protected = true;
        self.tables[pd1.0].protected = true;
        Ok([
            (self.tables[0].pa, 4 * 8, 47),
            (self.tables[pd2.0].pa, 4096, 38),
            (self.tables[pd1.0].pa, 4096, 29),
        ])
    }

    /// Invalidate the card's TLBs for this directory (`tu102_vmm_flush`).
    pub fn flush(&mut self, bar0: &Bar) -> Result<(), String> {
        self.check()?;
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        bar0.wr32(0xB8_30A0, ((self.root_pa() >> 8) as u32) | 2); // SYS_MEM
        bar0.wr32(0xB8_30A4, (self.root_pa() >> 40) as u32);
        bar0.wr32(0xB8_30B0, 0x8000_0001); // TRIGGER | PAGE_ALL
        if !falcon::wait(2_000_000, || bar0.rd32(0xB8_30B0) & 0x8000_0000 == 0) {
            self.faulted = true;
            return Err(String::from("MMU invalidate did not complete"));
        }
        Ok(())
    }

    /// Revoke an entire reservation after its channel has finished all work.
    /// Keep backing frames pinned unless this returns success. On TLB timeout the
    /// PTEs are cleared, but stale device translations may still refer to them.
    /// VA is never reused, so stale pointers cannot name a later allocation.
    pub fn revoke(&mut self, va: u64, len: u64, bar0: &Bar) -> Result<(), String> {
        self.check()?;
        let end = checked_range(va, len)?;
        let reservation = self
            .reservations
            .iter()
            .position(|r| r.start == va && r.end == end)
            .ok_or("GPU revocation requires an entire owned reservation")?;
        let mut segments = Vec::new();
        let mut off = 0;
        while off < len {
            let v = va + off;
            // Unlike pt(), this walk must not allocate or repair missing tables.
            let mut table = Table(0);
            for index in [
                ((v >> 47) & 3) as usize * 8,
                ((v >> 38) & 511) as usize * 8,
                ((v >> 29) & 511) as usize * 8,
                ((v >> 21) & 255) as usize * 16 + 8,
            ] {
                let entry = self.tables[table.0].read_u64(index);
                if (entry >> 1) & 3 == 0 {
                    return Err(String::from("GPU revocation found a missing table"));
                }
                let physical = (entry >> 8) << 12;
                table = self
                    .tables
                    .iter()
                    .position(|t| t.pa == physical)
                    .map(Table)
                    .ok_or("GPU revocation found a foreign table")?;
            }
            let first = ((v >> 12) & 511) as usize;
            let count = ((len - off) / PAGE).min((512 - first) as u64) as usize;
            for i in first..first + count {
                if self.tables[table.0].read_u64(i * 8) & 1 == 0 {
                    return Err(String::from("GPU revocation found an unmapped page"));
                }
            }
            segments.push((table, first, count));
            off += count as u64 * PAGE;
        }
        for (table, first, count) in segments {
            for i in first..first + count {
                self.tables[table.0].write_u64_volatile(i * 8, 0);
            }
        }
        // Unlink empty private tables while retaining their backing frames. They
        // cannot be freed until the following invalidation has completed as well.
        let retired = self.unlink_empty_tables()?;
        self.flush(bar0)?;
        for index in retired.into_iter().rev() {
            self.tables.remove(index);
        }
        self.reservations.remove(reservation);
        Ok(())
    }

    fn unlink_empty_tables(&mut self) -> Result<Vec<usize>, String> {
        let mut retired = alloc::vec![false; self.tables.len()];
        loop {
            let mut changed = false;
            for (i, dead) in retired.iter_mut().enumerate().skip(1) {
                if *dead
                    || self.tables[i].protected
                    || (0..512).any(|word| self.tables[i].read_u64(word * 8) != 0)
                {
                    continue;
                }
                let (parent_address, offset) =
                    self.tables[i].parent.ok_or("GPU table has no parent")?;
                let Some(parent) = self.tables.iter().position(|t| t.pa == parent_address) else {
                    self.faulted = true;
                    return Err(String::from("GPU table parent is missing"));
                };
                let entry = self.tables[parent].read_u64(offset);
                if (entry >> 1) & 3 == 0 || (entry >> 8) << 12 != self.tables[i].pa {
                    self.faulted = true;
                    return Err(String::from("GPU table parent was replaced"));
                }
                self.tables[parent].write_u64_volatile(offset, 0);
                *dead = true;
                changed = true;
            }
            if !changed {
                break;
            }
        }
        Ok(retired
            .into_iter()
            .enumerate()
            .filter_map(|(i, dead)| dead.then_some(i))
            .collect())
    }

    pub fn tables(&self) -> usize {
        self.tables.len()
    }
}

fn checked_range(start: u64, len: u64) -> Result<u64, String> {
    if len == 0 || !(start | len).is_multiple_of(PAGE) {
        return Err(String::from(
            "GPU memory range must contain whole aligned pages",
        ));
    }
    start
        .checked_add(len)
        .filter(|end| *end <= ADDRESS_LIMIT)
        .ok_or_else(|| String::from("GPU memory range exceeds the driver address width"))
}
