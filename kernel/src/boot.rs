//! Boot-protocol adapter (ADR-002). Everything in the kernel consumes this `BootInfo`; only
//! this file knows about `bootloader_api`.

use x86_64::{PhysAddr, VirtAddr};

#[derive(Clone, Copy, Debug)]
pub struct MemoryRegion {
    pub start: PhysAddr,
    pub end: PhysAddr,
    pub usable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    Rgb,
    Bgr,
    Gray,
    Unknown,
}

#[derive(Clone, Copy, Debug)]
pub struct Framebuffer {
    pub base: VirtAddr,
    /// Filled in by `mm::init` through a page-table walk; the bootloader maps the
    /// framebuffer outside the physical-memory window.
    pub phys: Option<PhysAddr>,
    pub len: usize,
    pub width: usize,
    pub height: usize,
    pub stride: usize, // in pixels
    pub bytes_per_pixel: usize,
    pub format: PixelFormat,
}

#[derive(Clone, Copy, Debug)]
pub struct Ramdisk {
    pub addr: VirtAddr,
    pub len: usize,
}

#[allow(dead_code)] // rsdp and kernel placement are for ACPI parsing and symbolisation
pub struct BootInfo {
    pub phys_offset: VirtAddr,
    pub regions: &'static [MemoryRegion],
    pub framebuffer: Option<Framebuffer>,
    pub rsdp: Option<PhysAddr>,
    pub ramdisk: Option<Ramdisk>,
    pub kernel_phys: PhysAddr,
    pub kernel_virt: VirtAddr,
    pub kernel_len: u64,
}

impl BootInfo {
    pub fn from_bootloader(raw: &'static mut bootloader_api::BootInfo) -> Self {
        use bootloader_api::info::{MemoryRegionKind, Optional, PixelFormat as Pf};

        let phys_offset = VirtAddr::new(
            raw.physical_memory_offset
                .into_option()
                .expect("bootloader did not map physical memory"),
        );

        // Convert the bootloader's region list in place: same length, same memory.
        let raw_regions: &'static mut [bootloader_api::info::MemoryRegion] = &mut raw.memory_regions;
        let regions: &'static [MemoryRegion] = {
            // SAFETY: MemoryRegion and bootloader's MemoryRegion are both plain data; we
            // reinterpret the storage only after rewriting every element below.
            let out = unsafe {
                core::slice::from_raw_parts_mut(
                    raw_regions.as_mut_ptr() as *mut MemoryRegion,
                    raw_regions.len(),
                )
            };
            for (i, r) in raw_regions.iter().enumerate() {
                let conv = MemoryRegion {
                    start: PhysAddr::new(r.start),
                    end: PhysAddr::new(r.end),
                    usable: matches!(r.kind, MemoryRegionKind::Usable),
                };
                // Same size assertion guards the reinterpretation above.
                const _: () = assert!(
                    core::mem::size_of::<MemoryRegion>()
                        <= core::mem::size_of::<bootloader_api::info::MemoryRegion>()
                );
                // SAFETY: writes stay inside the original allocation; each element is written
                // once and read from `r` before the write to the same index.
                unsafe { core::ptr::write(out.as_mut_ptr().add(i), conv) };
            }
            out
        };

        let framebuffer = match &raw.framebuffer {
            Optional::Some(fb) => {
                let info = fb.info();
                let base = VirtAddr::new(fb.buffer().as_ptr() as u64);
                Some(Framebuffer {
                    base,
                    phys: None,
                    len: info.byte_len,
                    width: info.width,
                    height: info.height,
                    stride: info.stride,
                    bytes_per_pixel: info.bytes_per_pixel,
                    format: match info.pixel_format {
                        Pf::Rgb => PixelFormat::Rgb,
                        Pf::Bgr => PixelFormat::Bgr,
                        Pf::U8 => PixelFormat::Gray,
                        _ => PixelFormat::Unknown,
                    },
                })
            }
            Optional::None => None,
        };

        let ramdisk = raw.ramdisk_addr.into_option().map(|addr| Ramdisk {
            addr: VirtAddr::new(addr),
            len: raw.ramdisk_len as usize,
        });

        BootInfo {
            phys_offset,
            regions,
            framebuffer,
            rsdp: raw.rsdp_addr.into_option().map(PhysAddr::new),
            ramdisk,
            kernel_phys: PhysAddr::new(raw.kernel_addr),
            kernel_virt: VirtAddr::new(raw.kernel_image_offset),
            kernel_len: raw.kernel_len,
        }
    }

    pub fn usable_bytes(&self) -> u64 {
        self.regions
            .iter()
            .filter(|r| r.usable)
            .map(|r| r.end.as_u64() - r.start.as_u64())
            .sum()
    }

    /// Translate a physical address through the full physical-memory mapping.
    #[inline]
    pub fn phys_to_virt(&self, p: PhysAddr) -> VirtAddr {
        self.phys_offset + p.as_u64()
    }
}
