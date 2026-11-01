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

/// The RM keeps 512 MiB at 4 GiB for itself in every VA space (`SPLIT_VAS_SERVER_RM_*`).
pub const RM_RESERVED_START: u64 = 0x1_0000_0000;
pub const RM_RESERVED_SIZE: u64 = 0x2000_0000;

#[derive(Clone, Copy)]
struct Table(usize);

pub struct Vmm {
    /// Index 0 is the root (PD3).
    tables: Vec<Dma>,
    next_va: u64,
}

fn pde_sysmem(pa: u64) -> u64 {
    (pa >> 4) | (APERTURE_SYSMEM << 1) | (1 << 3) // VOL
}

impl Vmm {
    pub fn new() -> Result<Vmm, String> {
        Ok(Vmm { tables: alloc::vec![Dma::alloc(4096)?], next_va: 0x1000_0000 })
    }

    pub fn root_pa(&self) -> u64 {
        self.tables[0].pa
    }

    /// The table the 8-byte directory entry at `off` of `parent` points to, created if
    /// absent.
    fn child(&mut self, parent: Table, off: usize) -> Result<Table, String> {
        let cur = u64::from_le_bytes(self.tables[parent.0].as_slice()[off..off + 8].try_into().unwrap());
        if (cur >> 1) & 3 != 0 {
            let pa = (cur >> 8) << 12;
            return self.tables.iter().position(|t| t.pa == pa).map(Table).ok_or_else(|| alloc::format!("directory entry points at {pa:#x}, not one of our tables"));
        }
        let t = Dma::alloc(4096)?;
        let pde = pde_sysmem(t.pa);
        self.tables.push(t);
        self.tables[parent.0].write_u64(off, pde);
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
    pub fn map(&mut self, va: u64, pa: u64, len: u64, vram: bool, ro: bool, privileged: bool) -> Result<(), String> {
        if va & 0xFFF != 0 || pa & 0xFFF != 0 || len & 0xFFF != 0 {
            return Err(alloc::format!("map {va:#x} <- {pa:#x}+{len:#x}: not page aligned"));
        }
        let (aperture, vol) = if vram { (APERTURE_VIDMEM, 0u64) } else { (APERTURE_SYSMEM, 1u64) };
        let flags = 1 | (aperture << 1) | (vol << 3) | ((privileged as u64) << 5) | ((ro as u64) << 6);
        let mut off = 0;
        while off < len {
            let v = va + off;
            let pt = self.pt(v)?;
            self.tables[pt.0].write_u64(((v >> 12) & 511) as usize * 8, ((pa + off) >> 4) | flags);
            off += 4096;
        }
        Ok(())
    }

    /// A free range of `size` bytes aligned to `align`, outside the RM's reserved window.
    pub fn alloc_va(&mut self, size: u64, align: u64) -> u64 {
        let mut va = (self.next_va + align - 1) & !(align - 1);
        if va < RM_RESERVED_START + RM_RESERVED_SIZE && va + size > RM_RESERVED_START {
            va = (RM_RESERVED_START + RM_RESERVED_SIZE + align - 1) & !(align - 1);
        }
        self.next_va = va + size;
        va
    }

    /// The directory levels covering the RM's reserved window, root first: (physical
    /// address, bytes, page shift), for `NV90F1_CTRL_CMD_VASPACE_COPY_SERVER_RESERVED_PDES`.
    pub fn rm_levels(&mut self) -> Result<[(u64, u64, u8); 3], String> {
        let va = RM_RESERVED_START;
        let pd2 = self.child(Table(0), ((va >> 47) & 3) as usize * 8)?;
        let pd1 = self.child(pd2, ((va >> 38) & 511) as usize * 8)?;
        Ok([(self.tables[0].pa, 4 * 8, 47), (self.tables[pd2.0].pa, 4096, 38), (self.tables[pd1.0].pa, 4096, 29)])
    }

    /// Invalidate the card's TLBs for this directory (`tu102_vmm_flush`).
    pub fn flush(&self, bar0: &Bar) -> Result<(), String> {
        bar0.wr32(0xB8_30A0, ((self.root_pa() >> 8) as u32) | 2); // SYS_MEM
        bar0.wr32(0xB8_30A4, (self.root_pa() >> 40) as u32);
        bar0.wr32(0xB8_30B0, 0x8000_0001); // TRIGGER | PAGE_ALL
        if !falcon::wait(2_000_000, || bar0.rd32(0xB8_30B0) & 0x8000_0000 == 0) {
            return Err(String::from("MMU invalidate did not complete"));
        }
        Ok(())
    }

    pub fn tables(&self) -> usize {
        self.tables.len()
    }
}
