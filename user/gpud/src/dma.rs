//! Memory the card reads and writes: physically contiguous frames the kernel hands out,
//! mapped into `gpud` and addressed by the GPU through their physical address (the card
//! sees this VM's memory directly; see the development-mode note in spec Section 4.3).

use alloc::string::String;

use prism_abi::{CapSlot, Rights};
use prism_rt::{cap, mem};

pub struct Dma {
    cap: CapSlot,
    va: u64,
    /// Physical (bus) address of the first byte.
    pub pa: u64,
    pub len: usize,
}

impl Dma {
    /// `len` bytes, rounded up to whole pages, zeroed.
    pub fn alloc(len: usize) -> Result<Dma, String> {
        let pages = (len.max(1) as u64).div_ceil(4096);
        let cap = mem::alloc_frames(pages).map_err(|e| alloc::format!("alloc {pages} frames: {e:?}"))?;
        let va = mem::map_frame(cap, pages, Rights::RW).map_err(|e| alloc::format!("map frames: {e:?}"))?;
        let (pa, _) = mem::frame_info(cap).map_err(|e| alloc::format!("frame info: {e:?}"))?;
        Ok(Dma { cap, va, pa, len: (pages * 4096) as usize })
    }

    /// A copy of `data` in DMA memory (padded with zeros to the page).
    pub fn from_slice(data: &[u8]) -> Result<Dma, String> {
        let d = Dma::alloc(data.len())?;
        d.as_mut()[..data.len()].copy_from_slice(data);
        Ok(d)
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: va maps len bytes for the life of this object.
        unsafe { core::slice::from_raw_parts(self.va as *const u8, self.len) }
    }

    #[allow(clippy::mut_from_ref)] // the card writes this memory too; the mapping is shared by design
    pub fn as_mut(&self) -> &mut [u8] {
        // SAFETY: va maps len bytes read-write for the life of this object; callers hold the
        // only CPU-side reference and the device's accesses are coordinated by the protocol.
        unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, self.len) }
    }

    pub fn write_u32(&self, off: usize, v: u32) {
        self.as_mut()[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&self, off: usize, v: u64) {
        self.as_mut()[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    pub fn read_u64(&self, off: usize) -> u64 {
        assert!(off.is_multiple_of(8) && off <= self.len.saturating_sub(8));
        // SAFETY: aligned volatile access to device-shared memory inside the frame.
        unsafe { core::ptr::read_volatile((self.va + off as u64) as *const u64) }
    }

    pub fn write_u64_volatile(&self, off: usize, v: u64) {
        assert!(off.is_multiple_of(8) && off <= self.len.saturating_sub(8));
        // SAFETY: as above; page-table entries must be published as whole words.
        unsafe { core::ptr::write_volatile((self.va + off as u64) as *mut u64, v) }
    }

    pub fn read_u32(&self, off: usize) -> u32 {
        // SAFETY: a volatile read of device-shared memory inside the mapping.
        unsafe { core::ptr::read_volatile((self.va + off as u64) as *const u32) }
    }

    pub fn write_u32_volatile(&self, off: usize, v: u32) {
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile((self.va + off as u64) as *mut u32, v) }
    }

    pub fn pages(&self) -> usize {
        self.len / 4096
    }

    /// The frame capability, for handing the memory to another process over IPC.
    pub fn cap(&self) -> CapSlot {
        self.cap
    }
}

impl Drop for Dma {
    fn drop(&mut self) {
        let _ = mem::unmap_from(0, self.va, (self.len / 4096) as u64);
        let _ = cap::delete(self.cap);
    }
}

/// Little-endian field writes into a byte buffer (for the C structures the card expects).
pub fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

pub fn get32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

pub fn get64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}
