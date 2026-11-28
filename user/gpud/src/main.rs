//! `gpud`: the native GPU service (Milestone 5). NVIDIA Turing, starting with the RTX 2060
//! (TU106) of the `host` node.
//!
//! Stage G0: find the card on the PCI bus, map its register BAR, wait for the on-card boot
//! firmware, identify chip and memory, read the VBIOS, and answer `prism_abi::gpu` (info,
//! register peek/poke, ROM summary) for the `gpu` shell command. Later stages boot the GSP
//! firmware through this service and run compute on the card.

#![no_std]
#![no_main]

extern crate alloc;

mod chan;
mod address;
mod broker;
mod broker_ipc;
mod compute;
mod cubin;
mod dma;
mod falcon;
mod fw;
mod gsp;
mod handles;
mod mmu;
mod render;
mod residency;
mod rm;
mod rom;

use alloc::string::String;

use prism_abi::{CapSlot, Rights, fabric, gpu, slots};
use prism_rt::{cap, dprintln, ipc, mem, sys};
use prism_virtio::pci;

prism_rt::entry!(main);

const NVIDIA: u16 = 0x10DE;
const CLASS_DISPLAY: u8 = 0x03;

// Registers (BAR0 offsets), from nouveau and the nova-core driver.
/// Chip identification: bits 28:20 chipset (0x166 = TU106), bits 7:0 revision.
const NV_PMC_BOOT_0: u32 = 0x00_0000;
const NV_PMC_BOOT_42: u32 = 0x00_0A00;
/// Local memory range: bits 9:4 magnitude, 3:0 scale, size = mag << (scale + 20); bit 30
/// says ECC takes one unit in sixteen.
const NV_PFB_PRI_MMU_LOCAL_MEMORY_RANGE: u32 = 0x10_0CE0;
/// Written by the GPU's own boot firmware (GFW): progress, 0xff = done. Readable from the
/// CPU only once FWSEC lowered the privilege level of the scratch group (the mask below).
const NV_PGC6_AON_SECURE_SCRATCH_GROUP_05_0_GFW_BOOT: u32 = 0x11_8234;
const NV_PGC6_AON_SECURE_SCRATCH_GROUP_05_PRIV_LEVEL_MASK: u32 = 0x11_8128;
/// Written by GFW: usable frame buffer in MiB.
const NV_USABLE_FB_SIZE_IN_MB: u32 = 0x11_83A4;

/// A mapped memory BAR.
#[derive(Clone, Copy)]
pub struct Bar {
    base: *mut u8,
    pub len: u64,
}

impl Bar {
    pub fn rd32(&self, off: u32) -> u32 {
        // SAFETY: off is within the mapped BAR (callers check); MMIO reads are volatile.
        unsafe { core::ptr::read_volatile(self.base.add(off as usize) as *const u32) }
    }
    pub fn wr32(&self, off: u32, v: u32) {
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile(self.base.add(off as usize) as *mut u32, v) }
    }
}

struct Gpu {
    dev: pci::Device,
    bar0: Bar,
    bars: [(u64, u64); 3],
    boot0: u32,
    boot42: u32,
    chipset: u32,
    name: &'static str,
    gfw: u32,
    vram: u64,
    usable_mb: u32,
    rom: rom::Rom,
    fw: fw::Set,
    /// GSP-RM once `gpu boot` ran (kept for the memory the card goes on using).
    gsp: Option<gsp::Gsp>,
    /// The boot report, empty until the first `gpu boot`.
    boot_report: String,
    /// RM objects and the compute channel once `gpu chan` ran.
    rm: Option<chan::Rm>,
    chan_report: String,
    run_report: String,
    nvdec_report: String,
    /// The last rendered image (its frame is shared with the client that asked).
    image: Option<render::Image>,
}

fn chip_name(chipset: u32) -> &'static str {
    match chipset {
        0x162 => "TU102",
        0x164 => "TU104",
        0x166 => "TU106",
        0x167 => "TU117",
        0x168 => "TU116",
        0x170 => "GA100",
        0x172 => "GA102",
        0x173 => "GA103",
        0x174 => "GA104",
        0x175 => "GA106",
        0x176 => "GA107",
        0x192 => "AD102",
        0x193 => "AD103",
        0x194 => "AD104",
        0x196 => "AD106",
        0x197 => "AD107",
        _ => "unknown",
    }
}

/// Size of memory BAR `n` by the write-ones probe (the card is idle; the kernel keeps no
/// PCI resource records). Returns (base, size); size 0 for an absent or I/O BAR.
fn bar_probe(d: pci::Device, n: u8) -> (u64, u64) {
    let off = 0x10 + n * 4;
    let lo = pci::read32(d, off);
    if lo & 1 == 1 || lo == 0 {
        return (0, 0);
    }
    let is64 = (lo >> 1) & 3 == 2;
    let hi = if is64 { pci::read32(d, off + 4) } else { 0 };
    pci::write32(d, off, 0xFFFF_FFFF);
    let lo_mask = pci::read32(d, off) & !0xF;
    pci::write32(d, off, lo);
    let mut size_mask = lo_mask as u64;
    if is64 {
        pci::write32(d, off + 4, 0xFFFF_FFFF);
        let hi_mask = pci::read32(d, off + 4);
        pci::write32(d, off + 4, hi);
        size_mask |= (hi_mask as u64) << 32;
    } else {
        size_mask |= 0xFFFF_FFFF << 32;
    }
    let base = (lo & !0xF) as u64 | ((hi as u64) << 32);
    (base, (!size_mask).wrapping_add(1))
}

fn find_gpu() -> Option<pci::Device> {
    pci::scan().into_iter().find(|(d, id)| (id & 0xFFFF) as u16 == NVIDIA && (pci::read32(*d, 0x08) >> 24) as u8 == CLASS_DISPLAY).map(|(d, _)| d)
}

fn map_bar(base: u64, len: u64) -> Result<Bar, String> {
    let pages = len.div_ceil(4096);
    let cap = mem::devmem_create(base, pages).map_err(|e| alloc::format!("device memory {base:#x}+{len:#x}: {e:?}"))?;
    let va = mem::map_frame(cap, pages, Rights::RW).map_err(|e| alloc::format!("map BAR: {e:?}"))?;
    Ok(Bar { base: va as *mut u8, len })
}

fn probe() -> Result<Gpu, String> {
    let dev = find_gpu().ok_or("no NVIDIA display controller on the PCI bus")?;
    let id = pci::read32(dev, 0x00);
    let bars = [bar_probe(dev, 0), bar_probe(dev, 1), bar_probe(dev, 3)];
    dprintln!(
        "gpud: NVIDIA device {:04x} at pci {}:{}.{}; BAR0 {:#x}+{:#x} BAR1 {:#x}+{:#x} BAR3 {:#x}+{:#x}",
        id >> 16,
        dev.bus,
        dev.slot,
        dev.func,
        bars[0].0,
        bars[0].1,
        bars[1].0,
        bars[1].1,
        bars[2].0,
        bars[2].1
    );
    if bars[0].1 < 0x100_0000 {
        return Err(alloc::format!("BAR0 is {:#x} bytes, expected 16 MiB of registers", bars[0].1));
    }
    pci::enable(dev);
    let bar0 = map_bar(bars[0].0, bars[0].1)?;
    let boot0 = bar0.rd32(NV_PMC_BOOT_0);
    if boot0 == 0xFFFF_FFFF || boot0 == 0 {
        return Err(alloc::format!("BOOT_0 reads {boot0:#010x}: the card is not responding"));
    }
    let chipset = (boot0 >> 20) & 0x1FF;
    // The card's own boot firmware runs after reset (and after the VFIO function reset that
    // hands the card to this VM); wait for it before touching anything it owns.
    let t0 = sys::uptime_us();
    let read_gfw = || {
        if bar0.rd32(NV_PGC6_AON_SECURE_SCRATCH_GROUP_05_PRIV_LEVEL_MASK) & 1 != 0 {
            bar0.rd32(NV_PGC6_AON_SECURE_SCRATCH_GROUP_05_0_GFW_BOOT) & 0xFF
        } else {
            0x100 // not readable yet
        }
    };
    let mut gfw = read_gfw();
    while gfw != 0xFF && sys::uptime_us() - t0 < 4_000_000 {
        sys::yield_now();
        gfw = read_gfw();
    }
    let lmr = bar0.rd32(NV_PFB_PRI_MMU_LOCAL_MEMORY_RANGE);
    let mut vram = (((lmr >> 4) & 0x3F) as u64) << ((lmr & 0xF) + 20);
    if lmr & 0x4000_0000 != 0 {
        vram = vram / 16 * 15;
    }
    // Turing reports its frame buffer through the local memory range; the GFW scratch word
    // exists from Ampere on (it reads as a priv error here).
    let usable_mb = if chipset >= 0x170 { bar0.rd32(NV_USABLE_FB_SIZE_IN_MB) } else { (vram >> 20) as u32 };
    let rom = rom::Rom::read(&bar0);
    let boot42 = bar0.rd32(NV_PMC_BOOT_42);
    let fw = fw::load(&rom, &bar0, chipset);
    Ok(Gpu { dev, bar0, bars, boot0, boot42, chipset, name: chip_name(chipset), gfw, vram, usable_mb, rom, fw, gsp: None, boot_report: String::new(), rm: None, chan_report: String::new(), run_report: String::new(), nvdec_report: String::new(), image: None })
}

fn main(_arg: u64) {
    if prism_abi::ProgramInfo::current().args().split_whitespace().any(|a| a == "store-machine") {
        dprintln!("gpud: store as the machine's (gpud-store-reader=0)");
    }
    if prism_abi::ProgramInfo::current().args().split_whitespace().any(|a| a == "store-reader") {
        // N14 (the default; the host's gpud-store-reader = 0 is the fallback): its store capability reads system files and
        // writes nothing. Said at start, from what casd answers (its own program, then a
        // node it may not make).
        // (From a thread: the store is seeded with the programs after gpud starts.)
        extern "C" fn store_check(_: u64) -> ! {
            let store = prism_store::Store(slots::ARG2);
            let ntf = prism_rt::ipc::notification_create().unwrap_or(0);
            let pause = |ms: u64| {
                if ntf == 0 || prism_rt::ipc::timer_set(ntf, ms, 1).is_err() || prism_rt::ipc::wait(ntf).is_err() {
                    prism_rt::sys::yield_now();
                }
            };
            let mut read = Ok(false);
            for _ in 0..60 {
                read = store.installed_bytes("program:gpud").map(|b| b.is_some());
                if matches!(read, Ok(true)) {
                    break;
                }
                pause(2000);
            }
            let wrote = store.create(&["n14-gpud-probe"], None, false);
            match (read, wrote) {
                (Ok(true), Err(_)) => dprintln!("gpud: store as a reader: system files read, writes refused OK"),
                (r, w) => dprintln!("gpud: store as a reader: read {:?}, write {:?} (N14: expected a read and a refusal)", r.map_err(|e| e.msg), w.map(|_| ()).map_err(|e| e.msg)),
            }
            loop {
                pause(1 << 30);
            }
        }
        let _ = prism_rt::thread::spawn(store_check, 0);
    }
    match probe() {
        Ok(g) => {
            dprintln!(
                "gpud: {} (chipset {:#x}, BOOT_0 {:#010x}), GFW boot {}, {} MiB VRAM ({} MiB usable), VBIOS {}{}",
                g.name,
                g.chipset,
                g.boot0,
                if g.gfw == 0xFF { "done" } else { "NOT done" },
                g.vram >> 20,
                g.usable_mb,
                if g.rom.bios_version.is_empty() { "?" } else { &g.rom.bios_version },
                g.rom.error.as_ref().map(|e| alloc::format!(" (ROM: {e})")).unwrap_or_default()
            );
            dprintln!("gpud: firmware set {}: {}", fw::VERSION, if g.fw.complete() { "complete" } else { "incomplete" });
            advertise_gpu();
            if !g.fw.complete() {
                for line in g.fw.summary().lines().skip(1) {
                    dprintln!("gpud: {}", line.trim());
                }
            }
            serve(g, slots::ARG0);
        }
        Err(e) => {
            dprintln!("gpud: {e}; serving nothing");
            serve_none(slots::ARG0, &e);
        }
    }
}

/// Tell the fabric this node offers a GPU, so `requires = ["gpu"]` programs land here
/// wherever they are typed. fabricd may still be starting: a few tries.
fn advertise_gpu() {
    for _ in 0..50 {
        if let Ok(r) = ipc::Message::new(fabric::FEATURE_ADD).bytes(b"gpu").call(slots::ARG1)
            && r.label() == 0
        {
            dprintln!("gpud: advertising the gpu feature");
            return;
        }
        let t0 = sys::uptime_ms();
        while sys::uptime_ms() - t0 < 100 {
            sys::yield_now();
        }
    }
    dprintln!("gpud: could not advertise the gpu feature");
}

fn serve_none(ep: CapSlot, why: &str) -> ! {
    let mut msg = ipc::recv(ep).expect("recv");
    let mut buffers = broker_ipc::Service::default();
    loop {
        buffers.reap();
        let (reply, handed) = if broker_ipc::Service::handles(&msg) { buffers.dispatch(None, ep, &msg) }
                             else { (ipc::Message::new(1).bytes(why.as_bytes()), None) };
        msg = reply.reply_recv(ep).expect("reply_recv");
        if let Some(c) = handed { let _ = cap::delete(c); }
    }
}

/// Boot GSP-RM and bring the compute channel up if that has not happened yet.
fn ensure_channel(g: &mut Gpu) {
    if g.boot_report.is_empty() {
        let bdf = ((g.dev.bus as u32) << 8) | ((g.dev.slot as u32) << 3) | g.dev.func as u32;
        let (gsp, report) = gsp::boot(g.bar0, &g.bars, bdf, g.vram, &g.fw);
        g.gsp = gsp;
        g.boot_report = report;
    }
    if g.chan_report.is_empty() {
        g.chan_report = match g.gsp.as_mut() {
            Some(gsp) if gsp.booted => match chan::bring_up(gsp) {
                Ok(rm) => {
                    let log = rm.log.clone();
                    g.rm = Some(rm);
                    log
                }
                Err(e) => {
                    dprintln!("gpud: G3 FAILED: {e}");
                    alloc::format!("{}G3 FAILED: {e}\n", gsp.log)
                }
            },
            _ => String::from("GSP-RM is not running (see gpu boot)\n"),
        };
    }
}

fn serve(mut g: Gpu, ep: CapSlot) -> ! {
    let mut msg = ipc::recv(ep).expect("recv");
    let mut buffers = broker_ipc::Service::default();
    loop {
        buffers.reap();
        if broker_ipc::Service::handles(&msg) {
            let (reply, handed) = buffers.dispatch(Some(&mut g), ep, &msg);
            msg = reply.reply_recv(ep).expect("reply_recv");
            if let Some(c) = handed { let _ = cap::delete(c); }
            continue;
        }
        let reply = match msg.label() {
            gpu::INFO => {
                let text = alloc::format!(
                    "{} pci {}:{}.{} vbios {}",
                    g.name,
                    g.dev.bus,
                    g.dev.slot,
                    g.dev.func,
                    if g.rom.bios_version.is_empty() { "?" } else { &g.rom.bios_version }
                );
                ipc::Message::new(0)
                    .word(g.boot0 as u64)
                    .word(g.chipset as u64)
                    .word(g.vram)
                    .word(g.usable_mb as u64)
                    .word(g.gfw as u64)
                    .word(g.bars[0].0)
                    .word(g.bars[0].1)
                    .word(g.bars[1].0)
                    .word(g.bars[1].1)
                    .word(g.bars[2].0)
                    .word(g.bars[2].1)
                    .word(g.boot42 as u64)
                    .bytes(text.as_bytes())
            }
            gpu::READ => {
                let off = msg.word(0);
                if off.is_multiple_of(4) && off + 4 <= g.bar0.len {
                    ipc::Message::new(0).word(g.bar0.rd32(off as u32) as u64)
                } else {
                    ipc::Message::new(1).bytes(b"offset outside BAR0")
                }
            }
            gpu::WRITE => {
                let (off, v) = (msg.word(0), msg.word(1) as u32);
                if off.is_multiple_of(4) && off + 4 <= g.bar0.len {
                    g.bar0.wr32(off as u32, v);
                    ipc::Message::new(0).word(g.bar0.rd32(off as u32) as u64)
                } else {
                    ipc::Message::new(1).bytes(b"offset outside BAR0")
                }
            }
            gpu::MEM_ALLOC | gpu::MEM_MAP | gpu::MEM_UPLOAD | gpu::MEM_DOWNLOAD | gpu::KERNEL_LOAD | gpu::LAUNCH_LIST => {
                ensure_channel(&mut g);
                let label = msg.label();
                let (w0, w1, w2) = (msg.word(0), msg.word(1), msg.word(2));
                let cap0 = msg.caps().first().copied();
                let mut name = [0u8; 128];
                let n = msg.bytes_at(0, &mut name);
                let result: Result<ipc::Message<'static>, String> = match (g.gsp.as_mut(), g.rm.as_mut()) {
                    (Some(gsp), Some(rm)) => match label {
                        gpu::MEM_ALLOC => rm.vram_mapped(gsp, w0).map(|(va, _)| ipc::Message::new(0).word(va)),
                        gpu::MEM_MAP => cap0.ok_or(String::from("no frame")).and_then(|c| rm.map_frame(gsp, c)).map(|(va, len)| ipc::Message::new(0).word(va).word(len)),
                        gpu::MEM_UPLOAD | gpu::MEM_DOWNLOAD => {
                            let healthy_before = rm.healthy();
                            let r = cap0.ok_or(String::from("no frame")).and_then(|c| {
                                let (pa, pages) = mem::frame_info(c).map_err(|e| alloc::format!("not a frame: {e:?}"))?;
                                let off = if label == gpu::MEM_UPLOAD { w2 } else { 0 };
                                if w1.checked_add(off).is_none_or(|end| end > pages.saturating_mul(4096)) {
                                    return Err(String::from("frame smaller than the transfer"));
                                }
                                if label == gpu::MEM_UPLOAD {
                                    let host = pa.checked_add(off).ok_or("transfer physical address overflow")?;
                                    rm.copy(gsp, chan::Addr::Phys(host), chan::Addr::Virt(w0), w1)
                                } else {
                                    rm.copy(gsp, chan::Addr::Virt(w0), chan::Addr::Phys(pa), w1)
                                }
                            });
                            if let Some(c) = cap0 {
                                if healthy_before && !rm.healthy() {
                                    rm.quarantine_caps.push(c);
                                } else {
                                    let _ = cap::delete(c);
                                }
                            }
                            r.map(|us| ipc::Message::new(0).word(us))
                        }
                        gpu::KERNEL_LOAD => {
                            let s = core::str::from_utf8(&name[..n]).unwrap_or("");
                            match s.split_once(':') {
                                Some((cubin, func)) => rm.kernel(gsp, cubin, func).map(|i| ipc::Message::new(0).word(i as u64).word(rm.kernels[i].regs as u64)),
                                None => Err(String::from("expected <cubin>:<function>")),
                            }
                        }
                        _ => {
                            let r = cap0.ok_or(String::from("no frame")).and_then(|c| {
                                let (_, pages) = mem::frame_info(c).map_err(|e| alloc::format!("not a frame: {e:?}"))?;
                                let count = w0 as usize;
                                if pages as usize * 4096 < count * gpu::LAUNCH_ENTRY {
                                    return Err(String::from("frame smaller than the launch list"));
                                }
                                let va = mem::map_frame(c, pages, Rights::READ).map_err(|e| alloc::format!("map list: {e:?}"))?;
                                // SAFETY: pages read-only pages mapped at va until unmapped below.
                                let list = unsafe { core::slice::from_raw_parts(va as *const u8, count * gpu::LAUNCH_ENTRY) };
                                let launches = compute::Launch::parse_list(list, count, rm.kernels.len());
                                let _ = mem::unmap_from(0, va, pages);
                                launches.and_then(|l| rm.launch_list(gsp, &l))
                            });
                            if let Some(c) = cap0 {
                                let _ = cap::delete(c);
                            }
                            r.map(|us| ipc::Message::new(0).word(us))
                        }
                    },
                    _ => Err(String::from("no compute channel (see gpu chan)")),
                };
                match result {
                    Ok(m) => m,
                    Err(e) => {
                        dprintln!("gpud: request {label}: {e}");
                        ipc::Message::new(1).bytes(e.as_bytes())
                    }
                }
            }
            gpu::RENDER => {
                ensure_channel(&mut g);
                let (scene, w, h, param) = (msg.word(0), msg.word(1).clamp(16, 4096) as u32, msg.word(2).clamp(16, 4096) as u32, msg.word(3) as u32);
                let result = match (g.gsp.as_mut(), g.rm.as_mut()) {
                    (Some(gsp), Some(rm)) => match scene {
                        gpu::SCENE_RAYTRACE => render::raytrace(gsp, rm, w, h, param),
                        gpu::SCENE_TRIANGLES => render::triangles(gsp, rm, w, h, param),
                        _ => Err(String::from("unknown scene")),
                    },
                    _ => Err(String::from("no compute channel (see gpu chan)")),
                };
                match result {
                    Ok(image) => {
                        g.image = Some(image);
                        let image = g.image.as_ref().unwrap();
                        // The reply carries the summary line; the whole log is on the console.
                        let report = image.report.lines().last().unwrap_or("").as_bytes();
                        ipc::Message::new(0)
                            .word(image.pixels.len as u64)
                            .word(image.width as u64)
                            .word(image.height as u64)
                            .bytes(&report[..report.len().min(gpu::MAX_BYTES)])
                            .cap(image.pixels.cap())
                    }
                    Err(e) => {
                        dprintln!("gpud: render: {e}");
                        ipc::Message::new(1).bytes(e.as_bytes())
                    }
                }
            }
            gpu::NVDEC_OPEN => {
                ensure_channel(&mut g);
                match (g.gsp.as_mut(), g.rm.as_mut()) {
                    (Some(gsp), Some(rm)) => match rm.nvdec_open(gsp) {
                        Ok(id) => ipc::Message::new(0).word(id),
                        Err(e) => {
                            dprintln!("gpud: NVDEC open: {e}");
                            ipc::Message::new(1).bytes(&e.as_bytes()[..e.len().min(gpu::MAX_BYTES)])
                        }
                    },
                    _ => ipc::Message::new(1).bytes(b"no GPU channel"),
                }
            }
            gpu::NVDEC_CLOSE => {
                if let (Some(gsp), Some(rm)) = (g.gsp.as_mut(), g.rm.as_mut()) {
                    rm.nvdec_close(gsp, msg.word(0));
                }
                ipc::Message::new(0)
            }
            gpu::NVDEC_PICTURE => {
                let (id, len, out_at, width, height, want) = (msg.word(0), msg.word(1) as usize, msg.word(2) as usize, msg.word(3) as usize, msg.word(4) as usize, msg.word(5) & 1 != 0);
                let caps: alloc::vec::Vec<CapSlot> = msg.caps().to_vec();
                let result = match (g.gsp.as_mut(), g.rm.as_mut(), caps.as_slice()) {
                    (Some(gsp), Some(rm), &[frame]) => (|| {
                        let (_, pages) = mem::frame_info(frame).map_err(|e| alloc::format!("not a frame: {e:?}"))?;
                        let bytes = pages as usize * 4096;
                        if len == 0 || len > bytes || (want && (out_at < len || out_at > bytes)) {
                            return Err(String::from("the access unit and the picture do not fit the frame"));
                        }
                        let va = mem::map_frame(frame, pages, Rights::RW).map_err(|e| alloc::format!("map frame: {e:?}"))?;
                        // SAFETY: the frame stays mapped at `va` until the unmap below; the
                        // unit and the picture are apart in it (checked above).
                        let all = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, bytes) };
                        let (unit, rest) = all.split_at_mut(if want { out_at } else { len });
                        let r = rm.nvdec_picture(gsp, id, &unit[..len], want.then_some((rest, width, height)));
                        let _ = mem::unmap_from(0, va, pages);
                        r
                    })(),
                    (Some(_), Some(_), _) => Err(String::from("expected one frame")),
                    _ => Err(String::from("no GPU channel")),
                };
                for c in caps {
                    let _ = cap::delete(c);
                }
                match result {
                    Ok(words) => words.iter().fold(ipc::Message::new(0), |m, w| m.word(*w)),
                    Err(e) => {
                        dprintln!("gpud: NVDEC session {id}: {e}");
                        ipc::Message::new(1).bytes(&e.as_bytes()[..e.len().min(gpu::MAX_BYTES)])
                    }
                }
            }
            gpu::NVDEC => {
                ensure_channel(&mut g);
                if msg.word(0) == 0 {
                    g.nvdec_report = match (g.gsp.as_mut(), g.rm.as_mut()) {
                        (Some(gsp), Some(rm)) => match rm.nvdec_probe(gsp) {
                            Ok(log) => log,
                            Err(e) => {
                                dprintln!("gpud: NVDEC: {e}");
                                alloc::format!("NVDEC FAILED: {e}\n")
                            }
                        },
                        _ => String::from("no compute channel (see gpu chan)\n"),
                    };
                }
                let (from, s) = (msg.word(0) as usize, &g.nvdec_report);
                let end = (from + gpu::MAX_BYTES).min(s.len());
                ipc::Message::new(0).word(s.len() as u64).bytes(if from < s.len() { &s.as_bytes()[from..end] } else { &[] })
            }
            gpu::BIOS | gpu::FIRMWARE | gpu::BOOT | gpu::CHANNEL | gpu::RUN => {
                if matches!(msg.label(), gpu::BOOT | gpu::CHANNEL | gpu::RUN) && g.boot_report.is_empty() {
                    let bdf = ((g.dev.bus as u32) << 8) | ((g.dev.slot as u32) << 3) | g.dev.func as u32;
                    let (gsp, report) = gsp::boot(g.bar0, &g.bars, bdf, g.vram, &g.fw);
                    g.gsp = gsp;
                    g.boot_report = report;
                }
                if matches!(msg.label(), gpu::CHANNEL | gpu::RUN) && g.chan_report.is_empty() {
                    g.chan_report = match g.gsp.as_mut() {
                        Some(gsp) if gsp.booted => match chan::bring_up(gsp) {
                            Ok(rm) => {
                                let log = rm.log.clone();
                                g.rm = Some(rm);
                                log
                            }
                            Err(e) => {
                                dprintln!("gpud: G3 FAILED: {e}");
                                alloc::format!("{}G3 FAILED: {e}\n", gsp.log)
                            }
                        },
                        _ => String::from("GSP-RM is not running (see gpu boot)\n"),
                    };
                }
                if msg.label() == gpu::RUN && msg.word(0) == 0 {
                    g.run_report = match (g.gsp.as_mut(), g.rm.as_mut()) {
                        (Some(gsp), Some(rm)) => match compute::demo(gsp, rm) {
                            Ok(log) => log,
                            Err(e) => {
                                dprintln!("gpud: G4 FAILED: {e}");
                                alloc::format!("{}G4 FAILED: {e}\n", gsp.log)
                            }
                        },
                        _ => String::from("no compute channel (see gpu chan)\n"),
                    };
                }
                let s = match msg.label() {
                    gpu::BIOS => g.rom.summary(),
                    gpu::FIRMWARE => g.fw.summary(),
                    gpu::BOOT => g.boot_report.clone(),
                    gpu::CHANNEL => g.chan_report.clone(),
                    _ => g.run_report.clone(),
                };
                let (from, mut out) = (msg.word(0) as usize, alloc::vec::Vec::new());
                if from < s.len() {
                    out.extend_from_slice(&s.as_bytes()[from..(from + gpu::MAX_BYTES).min(s.len())]);
                }
                ipc::Message::new(0).word(s.len() as u64).bytes(&out)
            }
            other => {
                dprintln!("gpud: unknown request {other}");
                ipc::Message::new(1).bytes(b"unknown request")
            }
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}
