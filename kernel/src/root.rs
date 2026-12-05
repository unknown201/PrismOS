//! Root process construction (spec Section 3.3): load `init` from the ramdisk and hand it
//! every initial capability.

use alloc::sync::Arc;

use prism_abi::{
    FramebufferInfo, INIT_STACK_SIZE, INIT_STACK_TOP, PROGRAM_INFO_ADDR, PROGRAM_INFO_MAGIC,
    ProcFlags, ProgramInfo, Rights, slots,
};
use x86_64::{PhysAddr, VirtAddr};

use crate::boot::{BootInfo, PixelFormat};
use crate::cap::{Capability, Object};
use crate::mm::{frame, paging};
use crate::obj::{FrameObj, IoPortRange, MemoryPool, Process};

/// Where PIE images are placed in a fresh address space.
const PIE_BASE: u64 = 0x0000_0000_0040_0000;

pub fn create(info: &BootInfo) -> Arc<Process> {
    let rd = info.ramdisk.expect("no ramdisk: init cannot be loaded");
    // SAFETY: the bootloader mapped the ramdisk read-only at this address for us.
    let rd_bytes: &[u8] = unsafe { core::slice::from_raw_parts(rd.addr.as_ptr::<u8>(), rd.len) };
    let archive = prism_tar::Archive::new(rd_bytes);
    let init_elf = archive.find("init").expect("ramdisk has no /init");

    // The root of every process tree: the most capability slots, which it may pass on
    // (a child never gets more than its creator).
    let process = Process::with_cap_slots("init", ProcFlags::DIAGNOSTICS | ProcFlags::SPAWN, crate::cap::MAX_SLOTS, None).expect("root process");

    // --- Program image -------------------------------------------------------------
    let elf = prism_elf::Elf::parse(init_elf.data).expect("init is not a loadable ELF");
    let pages = elf.page_count() as usize;
    let image = FrameObj::alloc(pages, 1).expect("memory for init image");
    let load_base = if elf.pie { PIE_BASE } else { elf.image_start };
    let entry = elf
        .populate(image.as_slice_mut(), load_base)
        .expect("relocating init");
    {
        let mut space = process.space.lock();
        for page in 0..elf.page_count() {
            let (r, w, x) = elf.page_perms(page);
            let mut rights = Rights::empty();
            if r {
                rights |= Rights::READ;
            }
            if w {
                rights |= Rights::WRITE;
            }
            if x {
                rights |= Rights::EXEC;
            }
            space
                .map(load_base + page * 4096, &image, page, 1, rights)
                .expect("mapping init image");
        }
    }

    // --- Stack ----------------------------------------------------------------------
    let stack_frames = (INIT_STACK_SIZE / 4096) as usize;
    let stack = FrameObj::alloc(stack_frames, 1).expect("init stack");
    process
        .space
        .lock()
        .map(INIT_STACK_TOP - INIT_STACK_SIZE, &stack, 0, stack_frames as u64, Rights::RW)
        .expect("mapping init stack");

    // --- Ramdisk frames (contiguous copy) --------------------------------------------
    let rd_frames = rd.len.div_ceil(4096);
    let ramdisk = match contiguous_phys(rd.addr, rd_frames) {
        Some(phys) => FrameObj::adopt(phys, rd_frames),
        None => {
            let copy = FrameObj::alloc(rd_frames, 1).expect("ramdisk copy");
            copy.as_slice_mut()[..rd.len].copy_from_slice(rd_bytes);
            copy
        }
    };

    // --- Memory pool: everything that is still free, minus a kernel reserve ----------
    let (free, _) = frame::stats();
    let reserve = 4096; // 16 MiB for kernel objects
    let pool = MemoryPool::new(free.saturating_sub(reserve));

    // --- Framebuffer ----------------------------------------------------------------
    let fb_info = info.framebuffer.and_then(|fb| {
        let phys = fb.phys?;
        let frames = fb.len.div_ceil(4096);
        Some((
            FrameObj::device(phys, frames),
            FramebufferInfo {
                width: fb.width as u32,
                height: fb.height as u32,
                stride: fb.stride as u32,
                bytes_per_pixel: fb.bytes_per_pixel as u32,
                format: match fb.format {
                    PixelFormat::Rgb => 1,
                    PixelFormat::Bgr => 2,
                    PixelFormat::Gray => 3,
                    PixelFormat::Unknown => 0,
                },
                frames: frames as u32,
            },
        ))
    });

    // --- ProgramInfo page ---------------------------------------------------------------
    let info_frame = FrameObj::alloc(1, 1).expect("init info page");
    {
        let init_info = ProgramInfo {
            magic: PROGRAM_INFO_MAGIC,
            framebuffer: fb_info.as_ref().map(|(_, i)| *i).unwrap_or_default(),
            ramdisk_len: rd.len as u64,
            ramdisk_frames: rd_frames as u64,
            memory_pool_frames: pool.remaining.load(core::sync::atomic::Ordering::Relaxed) as u64,
            args_len: 0,
            args: [0; prism_abi::ARGS_MAX],
            node_len: 0,
            node: [0; 32],
        };
        // SAFETY: fresh page, large enough for InitInfo.
        unsafe { info_frame.virt().as_mut_ptr::<ProgramInfo>().write(init_info) };
    }
    process
        .space
        .lock()
        .map(PROGRAM_INFO_ADDR, &info_frame, 0, 1, Rights::READ)
        .expect("mapping init info");

    // --- Capabilities -----------------------------------------------------------------
    {
        let mut caps = process.caps.lock();
        caps.insert(slots::SELF_PROCESS, Capability::new(Object::Process(process.clone()), Rights::ALL))
            .unwrap();
        caps.insert(slots::MEMORY_POOL, Capability::new(Object::MemoryPool(pool), Rights::ALL))
            .unwrap();
        caps.insert(slots::IRQ_CONTROL, Capability::new(Object::IrqControl, Rights::ALL))
            .unwrap();
        caps.insert(slots::POWER, Capability::new(Object::PowerControl, Rights::ALL))
            .unwrap();
        caps.insert(
            slots::IO_PORTS,
            Capability::new(
                Object::IoPort(Arc::new(IoPortRange {
                    base: 0,
                    len: 0x1_0000,
                })),
                Rights::ALL,
            ),
        )
        .unwrap();
        if let Some((fb, _)) = fb_info {
            caps.insert(slots::FRAMEBUFFER, Capability::new(Object::Frame(fb), Rights::RW | Rights::MAP | Rights::DERIVE))
                .unwrap();
        }
        caps.insert(slots::RAMDISK, Capability::new(Object::Frame(ramdisk), Rights::READ | Rights::MAP | Rights::DERIVE))
            .unwrap();
    }

    // --- First thread -------------------------------------------------------------------
    let ipc = FrameObj::alloc(1, 1).expect("init ipc page");
    let thread = crate::syscall::create_thread(&process, entry, INIT_STACK_TOP - 8, PROGRAM_INFO_ADDR, ipc)
        .expect("init thread");
    crate::sched::make_ready(&thread);

    let (free, _) = frame::stats();
    crate::kprintln!(
        "root: init loaded at {:#x} ({} pages), entry {:#x}, pool {} MiB",
        load_base,
        pages,
        entry,
        free.saturating_sub(reserve) * 4 / 1024
    );
    process
}

/// If `count` pages starting at kernel virtual `virt` are physically contiguous, return
/// the physical start.
fn contiguous_phys(virt: VirtAddr, count: usize) -> Option<PhysAddr> {
    let first = paging::translate(virt)?;
    for i in 1..count {
        let p = paging::translate(virt + (i * 4096) as u64)?;
        if p != first + (i * 4096) as u64 {
            return None;
        }
    }
    Some(first)
}
