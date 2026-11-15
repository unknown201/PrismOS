//! Stage G3: a compute channel on the card through GSP-RM, nouveau's `r535` bring-up in
//! miniature.
//!
//! - A client, device and subdevice of our own (the RM's internal ones answer the chip
//!   queries: engine table, fault method buffer size, GR context buffer sizes).
//! - VRAM handed out from the usable FB region the firmware reported; the CPU zeroes what
//!   must start blank through the BAR0 PRAMIN window.
//! - A VA space per channel: `FERMI_VASPACE_A` plus our own page directory in system
//!   memory, into which the RM copies the entries for its reserved 512 MiB at 4 GiB.
//! - Channels: `TURING_CHANNEL_GPFIFO_A` under the device, instance block in VRAM, USERD,
//!   GPFIFO and fault method buffer in system memory; bound to the graphics engine and
//!   scheduled.
//! - The GR context: buffers sized by the RM, allocated in VRAM, mapped, and promoted. A
//!   golden channel with a `TURING_A` object makes the RM build the golden context image
//!   once; the compute channel then gets `TURING_COMPUTE_A`.
//! - Submission from the CPU: a pushbuffer in system memory, one GPFIFO entry, `GP_PUT` in
//!   USERD, and the work-submit token written to the usermode doorbell. The test releases
//!   a host semaphore, has the compute class report one, waits on one the CPU releases,
//!   and releases a last one: the round trip through host and graphics engines.

#![allow(dead_code)] // the channel state and VRAM helpers are what stage G4 launches kernels with

use alloc::string::String;
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;

use prism_rt::sys;

use crate::Bar;
use crate::dma::{Dma, put32, put64};
use crate::gsp::Gsp;
use crate::mmu::{RM_RESERVED_SIZE, RM_RESERVED_START, Vmm};
use crate::rm::*;
pub use crate::address::Vram;

/// BAR0 window onto VRAM: 1 MiB at PRAMIN, base in the window register.
const NV_PBUS_BAR0_WINDOW: u32 = 0x1700;
const PRAMIN: u32 = 0x70_0000;
/// Usermode region: work-submit doorbell (NV_USERMODE_NOTIFY_CHANNEL_PENDING).
const DOORBELL: u32 = 0x81_0090;
const USERD_GP_GET: usize = 0x88;
const USERD_GP_PUT: usize = 0x8C;
const GPFIFO_ENTRIES: u32 = 512;

// Context buffer ids (NV2080_CTRL_GPU_PROMOTE_CTX_BUFFER_ID_*).
const CTX_MAIN: u16 = 0;
const CTX_PATCH: u16 = 2;
const CTX_BUNDLE_CB: u16 = 3;
const CTX_PAGEPOOL: u16 = 4;
const CTX_ATTRIBUTE_CB: u16 = 5;
const CTX_RTV_CB_GLOBAL: u16 = 6;
const CTX_FECS_EVENT: u16 = 9;
const CTX_PRIV_ACCESS_MAP: u16 = 10;
const CTX_UNRESTRICTED_PRIV_ACCESS_MAP: u16 = 11;

fn align_up(v: u64, a: u64) -> u64 {
    (v + a - 1) & !(a - 1)
}

/// Fermi+ method header: incrementing, `count` data words for `mthd` on subchannel `subc`.
pub(crate) fn mthd(subc: u32, mthd: u32, count: u32) -> u32 {
    (1 << 29) | (count << 16) | (subc << 13) | (mthd >> 2)
}

/// Zero `len` bytes of VRAM at `pa` through the PRAMIN window.
fn vram_zero(bar0: &Bar, pa: u64, len: u64) -> Result<(), String> {
    let mut a = pa;
    let end = pa + len;
    while a < end {
        let win = a & !0xF_FFFF;
        bar0.wr32(NV_PBUS_BAR0_WINDOW, (win >> 16) as u32);
        let stop = end.min(win + 0x10_0000);
        while a < stop {
            bar0.wr32(PRAMIN + (a & 0xF_FFFF) as u32, 0);
            a += 4;
        }
    }
    bar0.wr32(NV_PBUS_BAR0_WINDOW, ((pa & !0xF_FFFF) >> 16) as u32);
    let back = bar0.rd32(PRAMIN + (pa & 0xF_FFFF) as u32);
    if back != 0 {
        return Err(alloc::format!("VRAM at {pa:#x} reads {back:#x} after zeroing through PRAMIN"));
    }
    Ok(())
}

/// Write `data` to VRAM at `pa` through the PRAMIN window (whole words; the tail is padded).
pub fn vram_write(bar0: &Bar, pa: u64, data: &[u8]) -> Result<(), String> {
    let mut a = pa;
    for w in data.chunks(4) {
        let mut word = [0u8; 4];
        word[..w.len()].copy_from_slice(w);
        if a & 0xF_FFFF == 0 || a == pa {
            bar0.wr32(NV_PBUS_BAR0_WINDOW, ((a & !0xF_FFFF) >> 16) as u32);
        }
        bar0.wr32(PRAMIN + (a & 0xF_FFFF) as u32, u32::from_le_bytes(word));
        a += 4;
    }
    let back = vram_read(bar0, pa);
    let first = u32::from_le_bytes([data[0], *data.get(1).unwrap_or(&0), *data.get(2).unwrap_or(&0), *data.get(3).unwrap_or(&0)]);
    if back != first {
        return Err(alloc::format!("VRAM at {pa:#x} reads {back:#x} after writing {first:#x} through PRAMIN"));
    }
    Ok(())
}

/// Read one VRAM word through the PRAMIN window.
pub fn vram_read(bar0: &Bar, pa: u64) -> u32 {
    bar0.wr32(NV_PBUS_BAR0_WINDOW, ((pa & !0xF_FFFF) >> 16) as u32);
    bar0.rd32(PRAMIN + (pa & 0xF_FFFF) as u32)
}

struct CtxBuf {
    id: u16,
    size: u64,
    page: u64,
    align: u64,
    global: bool,
    init: bool,
    ro: bool,
    /// Where the global instance lives once allocated.
    pa: u64,
}

/// nouveau's `r535_gr_get_ctxbuf_info` over the RM's context buffer table.
fn ctx_bufs(info: &CtxInfo) -> Vec<CtxBuf> {
    // (engine id in the table, promote id, global, init, ro)
    const MAP: [(usize, u16, bool, bool, bool); 8] = [
        (0x00, CTX_MAIN, false, true, false),
        (0x10, CTX_PATCH, false, true, false),
        (0x11, CTX_BUNDLE_CB, true, false, false),
        (0x0d, CTX_PAGEPOOL, true, false, false),
        (0x13, CTX_ATTRIBUTE_CB, true, false, false),
        (0x14, CTX_RTV_CB_GLOBAL, true, false, false),
        (0x17, CTX_FECS_EVENT, true, true, false),
        (0x18, CTX_PRIV_ACCESS_MAP, true, true, true),
    ];
    let mut out = Vec::new();
    for (i, (size, _alignment)) in info.iter().enumerate() {
        let Some(&(_, id, global, init, ro)) = MAP.iter().find(|m| m.0 == i) else { continue };
        let mut size = *size as u64;
        if size == 0 {
            continue;
        }
        if id == CTX_MAIN {
            size = align_up(size, 0x1000) + 64 * 0x1000; // per-subcontext headers
        }
        let page = if size >= 1 << 21 { 1 << 21 } else if size >= 1 << 16 { 1 << 16 } else { 1 << 12 };
        let align = if id == CTX_ATTRIBUTE_CB { size.next_power_of_two() } else { page };
        out.push(CtxBuf { id, size, page, align, global, init, ro, pa: 0 });
        if id == CTX_PRIV_ACCESS_MAP {
            out.push(CtxBuf { id: CTX_UNRESTRICTED_PRIV_ACCESS_MAP, size, page, align, global, init, ro, pa: 0 });
        }
    }
    out
}

/// One side of a copy: a GPU virtual address in the channel's VA space, or a physical
/// system-memory address the copy engine reaches directly.
#[derive(Clone, Copy)]
pub enum Addr {
    Virt(u64),
    Phys(u64),
}

impl Addr {
    pub fn addr(self) -> u64 {
        match self {
            Addr::Virt(a) | Addr::Phys(a) => a,
        }
    }
}

pub struct Channel {
    pub chid: u32,
    pub h: u32,
    pub h_vaspace: u32,
    pub vmm: Vmm,
    pub inst_pa: u64,
    pub userd: Dma,
    pub gpfifo: Dma,
    pub gpfifo_va: u64,
    _mthdbuf: Dma,
    pub gp_put: u32,
}

impl Channel {
    /// VA space, instance block, USERD, GPFIFO, the channel object, bind and schedule.
    fn new(g: &mut Gsp, vram: &mut Vram, h_vaspace: u32, chid: u32, mthdbuf_size: u32) -> Result<Channel, String> {
        Channel::on_engine(g, vram, h_vaspace, chid, mthdbuf_size, NV2080_ENGINE_TYPE_GRAPHICS)
    }

    /// As `new`, bound to `engine` (an `NV2080_ENGINE_TYPE_*`) instead of graphics.
    fn on_engine(g: &mut Gsp, vram: &mut Vram, h_vaspace: u32, chid: u32, mthdbuf_size: u32, engine: u32) -> Result<Channel, String> {
        let bar0 = g.bar0;
        // Once RM sees a directory or channel it may retain its DMA addresses even
        // if an RPC fails. Pin construction state until a successful handoff/free.
        let mut vmm = ManuallyDrop::new(Vmm::new()?);
        g.rm_alloc(H_CLIENT, H_DEVICE, h_vaspace, FERMI_VASPACE_A, &[0u8; 48])?;
        let levels = vmm.rm_levels()?;
        let mut c = vec![0u8; 184];
        put64(&mut c, 8, RM_RESERVED_SIZE); // pageSize: the level to reserve
        put64(&mut c, 16, RM_RESERVED_START);
        put64(&mut c, 24, RM_RESERVED_START + RM_RESERVED_SIZE - 1);
        put32(&mut c, 32, 3);
        for (i, (pa, size, shift)) in levels.iter().enumerate() {
            let o = 40 + i * 24;
            put64(&mut c, o, *pa);
            put64(&mut c, o + 8, *size);
            put32(&mut c, o + 16, 3); // GMMU_APERTURE_SYS_COH
            c[o + 20] = *shift;
        }
        g.rm_ctrl(H_CLIENT, h_vaspace, NV90F1_CTRL_CMD_VASPACE_COPY_SERVER_RESERVED_PDES, &c)?;

        let inst_pa = vram.alloc(0x1000, 0x1000)?;
        vram_zero(&bar0, inst_pa, 0x1000)?;
        let userd = ManuallyDrop::new(Dma::alloc(4096)?);
        let mthdbuf = ManuallyDrop::new(Dma::alloc(mthdbuf_size.max(1) as usize)?);
        let gpfifo = ManuallyDrop::new(Dma::alloc(4096)?);
        let gpfifo_va = vmm.alloc_va(4096, 4096)?;
        vmm.map(gpfifo_va, gpfifo.pa, 4096, false, false, false)?;
        vmm.flush(&bar0)?;

        let h = h_chan(chid);
        let mut a = vec![0u8; 360];
        put64(&mut a, 8, gpfifo_va);
        put32(&mut a, 16, GPFIFO_ENTRIES);
        // PHYSICAL, PRIVILEGED, USERD index value/page, USERD page fixed.
        put32(&mut a, 20, (1 << 5) | ((chid % 8) << 8) | ((chid / 8) << 12) | (1 << 21));
        put32(&mut a, 28, h_vaspace);
        put32(&mut a, 128, engine);
        let desc = |a: &mut [u8], o: usize, base: u64, size: u64, space: u32, cache: u32| {
            put64(a, o, base);
            put64(a, o + 8, size);
            put32(a, o + 16, space);
            put32(a, o + 20, cache);
        };
        desc(&mut a, 144, inst_pa, 0x1000, 2, 1); // instance block: FBMEM
        desc(&mut a, 168, userd.pa, 0x200, 1, 0); // USERD: SYSMEM
        desc(&mut a, 192, inst_pa, 0x200, 2, 1); // RAMFC inside the instance block
        desc(&mut a, 216, mthdbuf.pa, mthdbuf_size as u64, 1, 0);
        put32(&mut a, 244, 1 | (1 << 2) | (1 << 4)); // ADMIN, no error notifiers
        g.rm_alloc(H_CLIENT, H_DEVICE, h, TURING_CHANNEL_GPFIFO_A, &a)?;
        g.rm_ctrl(H_CLIENT, h, NVA06F_CTRL_CMD_BIND, &engine.to_le_bytes())?;
        g.rm_ctrl(H_CLIENT, h, NVA06F_CTRL_CMD_GPFIFO_SCHEDULE, &[1, 0])?;
        g.note(alloc::format!("channel {chid} ({h:#x}): VA space {h_vaspace:#x} (root PD {:#x}), instance block VRAM {inst_pa:#x}, USERD {:#x}, GPFIFO {:#x} at VA {gpfifo_va:#x}, bound to engine {engine:#x} and scheduled", vmm.root_pa(), userd.pa, gpfifo.pa));
        Ok(Channel { chid, h, h_vaspace, vmm: ManuallyDrop::into_inner(vmm), inst_pa,
            userd: ManuallyDrop::into_inner(userd), gpfifo: ManuallyDrop::into_inner(gpfifo),
            gpfifo_va, _mthdbuf: ManuallyDrop::into_inner(mthdbuf), gp_put: 0 })
    }

    /// Allocate, map and promote the GR context buffers for this channel
    /// (`r535_gr_promote_ctx`). `golden` allocates the global ones too.
    fn promote(&mut self, g: &mut Gsp, ctx: &mut [CtxBuf], vram: &mut Vram, golden: bool) -> Result<(), String> {
        let bar0 = g.bar0;
        let mut p = vec![0u8; 560];
        put32(&mut p, 0, NV2080_ENGINE_TYPE_GRAPHICS);
        put32(&mut p, 12, H_CLIENT);
        put32(&mut p, 16, self.h);
        let mut n = 0usize;
        let mut lines = Vec::new();
        for b in ctx.iter_mut() {
            let allocate = golden || !b.global;
            let init = b.init && allocate;
            let mut nonmapped = false;
            let size = align_up(b.size, 4096);
            let pa = if allocate {
                let pa = vram.alloc(size, b.page)?;
                if b.init {
                    vram_zero(&bar0, pa, size)?;
                }
                if b.global {
                    b.pa = pa;
                }
                if b.id == CTX_PRIV_ACCESS_MAP {
                    nonmapped = true;
                }
                pa
            } else {
                if b.id == CTX_UNRESTRICTED_PRIV_ACCESS_MAP {
                    continue;
                }
                b.pa
            };
            let e = 48 + n * 32;
            p[e + 28..e + 30].copy_from_slice(&b.id.to_le_bytes());
            p[e + 30] = init as u8;
            p[e + 31] = nonmapped as u8;
            let mut va = 0;
            if !nonmapped {
                va = self.vmm.alloc_va(size, b.align)?;
                self.vmm.map(va, pa, size, true, b.ro, true)?;
                put64(&mut p, e + 8, va);
            }
            if init {
                put64(&mut p, e, pa);
                put64(&mut p, e + 16, b.size);
                put32(&mut p, e + 24, 4); // VIDMEM, not GPU-cacheable
            }
            lines.push(alloc::format!("{}:{:#x}@{pa:#x}{}", b.id, b.size, if nonmapped { String::new() } else { alloc::format!("/va {va:#x}") }));
            n += 1;
        }
        put32(&mut p, 40, n as u32);
        self.vmm.flush(&bar0)?;
        g.rm_ctrl(H_CLIENT, H_SUBDEVICE, NV2080_CTRL_CMD_GPU_PROMOTE_CTX, &p)?;
        g.note(alloc::format!("channel {}: {} GR context buffers promoted{} ({})", self.chid, n, if golden { " (golden)" } else { "" }, lines.join(", ")));
        Ok(())
    }

    /// Queue one pushbuffer (`words` at GPU VA `va`) and ring the doorbell.
    pub fn submit(&mut self, bar0: &Bar, va: u64, words: u32, token: u32) {
        let i = (self.gp_put % GPFIFO_ENTRIES) as usize;
        self.gpfifo.write_u32(i * 8, va as u32);
        self.gpfifo.write_u32(i * 8 + 4, ((va >> 32) as u32 & 0xFF) | (words << 10));
        self.gp_put += 1;
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.userd.write_u32_volatile(USERD_GP_PUT, self.gp_put % GPFIFO_ENTRIES);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        bar0.wr32(DOORBELL, token);
    }

    pub fn gp_get(&self) -> u32 {
        self.userd.read_u32(USERD_GP_GET)
    }
}

/// The video decoder's channel: its pushbuffer, a semaphore page, and the buffers handed
/// to the engine so far.
pub struct Nvdec {
    pub chan: Channel,
    pub token: u32,
    push: Dma,
    push_va: u64,
    sem: Dma,
    sem_va: u64,
    fence: u32,
    buffers: Vec<Dma>,
    sessions: Vec<DecodeSession>,
    /// Buffer sets of closed sessions.
    spare: Vec<DecodeBuffers>,
    next_session: u64,
}

/// Streams decoded at once, at most (five cameras here).
const MAX_DECODE_SESSIONS: usize = 32;
/// A picture's methods fit this many bytes; the pushbuffer has a place for each of more
/// pictures than can be in flight (one per session).
const DECODE_PUSH_BYTES: usize = 512;
const DECODE_PUSHES: usize = 128;
/// A decode is waited for by looking this long, then by sleeping a millisecond at a time:
/// a picture takes one to ten milliseconds and nothing is gained by burning them.
const DECODE_SPIN_US: u64 = 150;

/// What the engine works in for one stream: (index in `Nvdec::buffers`, address in the
/// decoder's channel) of each, or the address alone.
struct DecodeBuffers {
    /// Macroblocks across and down, and the surfaces.
    key: (u16, u16, usize),
    setup: (usize, u64),
    status: (usize, u64),
    offsets: (usize, u64),
    data: (usize, u64),
    data_len: usize,
    coloc: u64,
    mbhist: u64,
    history: u64,
    surface: Vec<(usize, u64)>,
}

/// One H.264 stream being decoded.
struct DecodeSession {
    id: u64,
    sps: Vec<prism_h264::Sps>,
    pps: Vec<prism_h264::Pps>,
    dpb: prism_h264::dpb::Dpb,
    buffers: Option<DecodeBuffers>,
    pictures: u32,
    /// An IDR picture has been decoded: what follows can be.
    started: bool,
    /// The picture submitted last was not waited for (nobody wanted it out): its fence.
    pending: Option<u32>,
}

/// Everything G3 leaves running for the stages after it.
pub struct Rm {
    pub engines: Vec<Engine>,
    pub gr_runlist: u32,
    pub vram: Vram,
    ctx: Vec<CtxBuf>,
    pub chan: Channel,
    pub token: u32,
    pub push: Dma,
    pub push_va: u64,
    pub sem: Dma,
    pub sem_va: u64,
    pub log: String,
    /// Stage G4 state: completion fence, compute class configured, constant bank 0 and
    /// QMD pages (buffer, VA).
    pub fence: u32,
    pub compute_ready: bool,
    pub root: Option<(Rc<Dma>, u64)>,
    pub qmd: Option<(Rc<Dma>, u64)>,
    pub dma_residency: crate::residency::Residency<Dma>,
    /// Physical transfer frames whose DMA completion became uncertain.
    pub quarantine_caps: Vec<prism_abi::CapSlot>,
    /// Kernels loaded so far (code in VRAM), with their `<cubin>:<function>` keys.
    pub kernels: Vec<crate::compute::Kernel>,
    pub kernel_keys: Vec<String>,
    /// Client frames mapped into the VA space (cap, VA, bytes): alive while gpud runs.
    pub mapped: Vec<(prism_abi::CapSlot, u64, u64)>,
    /// The video decoder's channel once `gpu nvdec` made one (kept: the RM holds its memory).
    pub nvdec: Option<Nvdec>,
}

/// Bring the RM objects and the compute channel up, then run the semaphore round trip.
pub fn bring_up(g: &mut Gsp) -> Result<Rm, String> {
    let t0 = sys::uptime_us();
    let log_start = g.log.len();
    let bar0 = g.bar0;

    let engines = g.engines()?;
    let gr = engines.iter().find(|e| e.rm_type == RM_ENGINE_TYPE_GR0).ok_or("no GR0 in the FIFO device info table")?;
    let gr_runlist = gr.runlist;
    g.note(alloc::format!("engines: {}", engines.iter().map(|e| alloc::format!("{} (type {:#x}, runlist {}, desc {:#x})", e.name, e.rm_type, e.runlist, e.eng_desc)).collect::<Vec<_>>().join(", ")));
    let mthdbuf_size = g.mthdbuf_size()?;
    let info = g.ctx_info()?;
    let mut ctx = ctx_bufs(&info);
    g.note(alloc::format!(
        "GR context buffers (id:size): {}; fault method buffer {mthdbuf_size:#x}",
        ctx.iter().map(|b| alloc::format!("{}:{:#x}{}", b.id, b.size, if b.global { "g" } else { "" })).collect::<Vec<_>>().join(" ")
    ));

    // Our client, device and subdevice.
    let mut p = vec![0u8; 108];
    put32(&mut p, 0, H_CLIENT);
    put32(&mut p, 4, 0xFFFF_FFFF);
    p[8..12].copy_from_slice(b"gpud");
    g.rm_alloc(H_CLIENT, H_CLIENT, H_CLIENT, NV01_ROOT, &p)?;
    let mut p = vec![0u8; 56];
    put32(&mut p, 4, H_CLIENT); // hClientShare
    g.rm_alloc(H_CLIENT, H_CLIENT, H_DEVICE, NV01_DEVICE_0, &p)?;
    g.rm_alloc(H_CLIENT, H_DEVICE, H_SUBDEVICE, NV20_SUBDEVICE_0, &[0u8; 4])?;
    g.note(alloc::format!("RM client {H_CLIENT:#x}, device {H_DEVICE:#x}, subdevice {H_SUBDEVICE:#x} allocated"));

    // VRAM from the largest unreserved region.
    let region = g.info.regions.iter().filter(|r| r.2 == 0).max_by_key(|r| r.1 - r.0).copied().ok_or("no usable FB region")?;
    let base = crate::address::align_up(region.0, 1 << 21)?;
    let end = region.1.checked_add(1).ok_or("usable VRAM region overflow")? & !0xfff;
    let mut vram = Vram::new(base, end)?;
    g.note(alloc::format!("VRAM allocator over {base:#x}..{end:#x}"));

    // Golden context: a throwaway channel with the 3D class makes the RM build it.
    let mut golden = ManuallyDrop::new(Channel::new(g, &mut vram, H_VASPACE, 0, mthdbuf_size)?);
    golden.promote(g, &mut ctx, &mut vram, true)?;
    g.rm_alloc(H_CLIENT, golden.h, H_THREED, TURING_A, &[])?;
    g.note(String::from("golden context built (TURING_A on channel 0)"));
    g.rm_free(H_CLIENT, H_THREED)?;
    g.rm_free(H_CLIENT, golden.h)?;
    g.rm_free(H_CLIENT, golden.h_vaspace)?;
    drop(ManuallyDrop::into_inner(golden));

    // The compute channel.
    let mut chan = ManuallyDrop::new(Channel::new(g, &mut vram, H_VASPACE + 1, 1, mthdbuf_size)?);
    chan.promote(g, &mut ctx, &mut vram, false)?;
    g.rm_alloc(H_CLIENT, chan.h, H_COMPUTE, TURING_COMPUTE_A, &[])?;
    // A copy engine on the same channel (CE0 shares the GR runlist): uploads and downloads.
    let mut ce = [0u8; 8];
    put32(&mut ce, 0, 1);
    put32(&mut ce, 4, NV2080_ENGINE_TYPE_COPY0);
    g.rm_alloc(H_CLIENT, chan.h, H_CE, TURING_DMA_COPY_A, &ce)?;
    let r = g.rm_ctrl(H_CLIENT, chan.h, NVC36F_CTRL_CMD_GPFIFO_GET_WORK_SUBMIT_TOKEN, &[0u8; 4])?;
    let token = u32::from_le_bytes(r[0..4].try_into().unwrap());
    g.note(alloc::format!("TURING_COMPUTE_A {H_COMPUTE:#x} on channel 1; work submit token {token:#x} (runlist {gr_runlist} << 16 | chid would be {:#x})", (gr_runlist << 16) | 1));

    // Pushbuffer (64 KiB: a whole forward pass of launches) and semaphores in system
    // memory, mapped into the channel's VA space.
    let push = ManuallyDrop::new(Dma::alloc(65536)?);
    let push_va = chan.vmm.alloc_va(push.len as u64, 4096)?;
    chan.vmm.map(push_va, push.pa, push.len as u64, false, false, false)?;
    let sem = ManuallyDrop::new(Dma::alloc(4096)?);
    let sem_va = chan.vmm.alloc_va(4096, 4096)?;
    chan.vmm.map(sem_va, sem.pa, 4096, false, false, false)?;
    chan.vmm.flush(&bar0)?;

    let mut rm = Rm { engines, gr_runlist, vram, ctx, chan: ManuallyDrop::into_inner(chan), token,
        push: ManuallyDrop::into_inner(push), push_va, sem: ManuallyDrop::into_inner(sem), sem_va,
        log: String::new(), fence: 0, compute_ready: false, root: None, qmd: None, dma_residency: Default::default(), quarantine_caps: Vec::new(), kernels: Vec::new(), kernel_keys: Vec::new(), mapped: Vec::new(), nvdec: None };
    if let Err(e) = rm.semaphore_test(g) {
        // The scheduled channel may still access its pushbuffer, semaphores and tables.
        core::mem::forget(rm);
        return Err(e);
    }
    g.note(alloc::format!("G3 up after {} ms; VRAM used {:#x}, {} page tables", (sys::uptime_us() - t0) / 1000, rm.vram.used(), rm.chan.vmm.tables()));
    rm.log = g.log[log_start..].into();
    Ok(rm)
}

impl Rm {
    /// Independent VA/GR/channel state for one retained broker lane. These channels
    /// run only driver-generated copies; this does not authorize user kernels.
    pub fn private_context(&mut self, g: &mut Gsp, space: u32) -> Result<Self, String> {
        self.check()?;
        let identity = crate::handles::Private::for_space(space).ok_or("invalid GPU address-space slot")?;
        let mut vram = self.vram.clone();
        let mut ctx = ctx_bufs(&g.ctx_info()?);
        let mthdbuf_size = g.mthdbuf_size()?;
        let mut chan = ManuallyDrop::new(Channel::new(g, &mut vram, identity.vaspace, identity.chid, mthdbuf_size)?);
        // Allocate private copies of every GR buffer, including those shared between
        // the native golden and compute channels. No writable GR state crosses lanes.
        chan.promote(g, &mut ctx, &mut vram, true)?;
        g.rm_alloc(H_CLIENT, chan.h, identity.compute, TURING_COMPUTE_A, &[])?;
        let mut ce = [0u8; 8];
        put32(&mut ce, 0, 1);
        put32(&mut ce, 4, NV2080_ENGINE_TYPE_COPY0);
        g.rm_alloc(H_CLIENT, chan.h, identity.copy, TURING_DMA_COPY_A, &ce)?;
        let reply = g.rm_ctrl(H_CLIENT, chan.h, NVC36F_CTRL_CMD_GPFIFO_GET_WORK_SUBMIT_TOKEN, &[0u8; 4])?;
        let token = u32::from_le_bytes(reply.get(..4).ok_or("short GPU submit-token reply")?.try_into().unwrap());
        let push = ManuallyDrop::new(Dma::alloc(65536)?);
        let push_va = chan.vmm.alloc_va(push.len as u64, 4096)?;
        chan.vmm.map(push_va, push.pa, push.len as u64, false, false, false)?;
        let sem = ManuallyDrop::new(Dma::alloc(4096)?);
        let sem_va = chan.vmm.alloc_va(4096, 4096)?;
        chan.vmm.map(sem_va, sem.pa, 4096, false, false, false)?;
        chan.vmm.flush(&g.bar0)?;
        let mut context = Rm { engines: Vec::new(), gr_runlist: self.gr_runlist, vram, ctx,
            chan: ManuallyDrop::into_inner(chan), token, push: ManuallyDrop::into_inner(push), push_va,
            sem: ManuallyDrop::into_inner(sem), sem_va, log: String::new(), fence: 0, compute_ready: false,
            root: None, qmd: None, dma_residency: Default::default(), quarantine_caps: Vec::new(),
            kernels: Vec::new(), kernel_keys: Vec::new(), mapped: Vec::new(), nvdec: None };
        if let Err(e) = context.semaphore_test(g) { core::mem::forget(context); return Err(e); }
        Ok(context)
    }

    pub fn healthy(&self) -> bool {
        self.dma_residency.healthy() && self.chan.vmm.healthy()
    }

    pub fn check(&self) -> Result<(), String> {
        if self.healthy() { Ok(()) } else { Err(String::from("GPU channel requires device recovery")) }
    }

    pub fn next_fence(&mut self) -> Result<u32, String> {
        self.check()?;
        let Some(next) = self.fence.checked_add(1) else {
            self.dma_residency.poison();
            return Err(String::from("GPU completion fence exhausted; device recovery required"));
        };
        self.fence = next;
        Ok(next)
    }

    /// All channel submissions currently wait synchronously. A previous timeout
    /// poisons residency, so only a completed channel can retire unreferenced frames.
    pub fn reap_dma(&mut self, g: &mut Gsp) -> Result<(), String> {
        self.check()?;
        let vmm = &mut self.chan.vmm;
        self.dma_residency.collect(|address, bytes| vmm.revoke(address, bytes, &g.bar0))?;
        Ok(())
    }

    pub fn map_dma(&mut self, g: &mut Gsp, bytes: usize) -> Result<(Rc<Dma>, u64), String> {
        self.reap_dma(g)?;
        let data = Rc::new(Dma::alloc(bytes)?);
        let va = self.chan.vmm.alloc_va(data.len as u64, 4096)?;
        self.chan.vmm.map(va, data.pa, data.len as u64, false, false, false)?;
        self.dma_residency.hold(data.clone(), va, data.len as u64);
        self.chan.vmm.flush(&g.bar0)?;
        Ok((data, va))
    }

    /// A kernel by cubin and function name, loaded from the ramdisk's `cuda/<cubin>.cubin`
    /// on first use.
    pub fn kernel(&mut self, g: &mut Gsp, cubin: &str, name: &str) -> Result<usize, String> {
        self.check()?;
        let key = alloc::format!("{cubin}:{name}");
        if let Some(i) = self.kernel_keys.iter().position(|k| *k == key) {
            return Ok(i);
        }
        let bytes = crate::fw::ramdisk_file(&alloc::format!("cuda/{cubin}.cubin"))?;
        let module = crate::cubin::parse(bytes)?;
        let f = module.find(name).ok_or_else(|| alloc::format!("no kernel {name} in cuda/{cubin}.cubin"))?;
        let k = self.load_kernel(g, f)?;
        self.kernels.push(k);
        self.kernel_keys.push(key);
        Ok(self.kernels.len() - 1)
    }

    /// VRAM mapped into the channel's VA space: (VA, physical address).
    pub fn vram_mapped(&mut self, g: &mut Gsp, bytes: u64) -> Result<(u64, u64), String> {
        self.reap_dma(g)?;
        let size = crate::address::page_bytes(bytes)?;
        let pa = self.vram.alloc(size, 4096)?;
        let va = self.chan.vmm.alloc_va(size, 4096)?;
        self.chan.vmm.map(va, pa, size, true, false, false)?;
        self.chan.vmm.flush(&g.bar0)?;
        Ok((va, pa))
    }

    /// A client's frame mapped into the channel's VA space; the cap is kept.
    pub fn map_frame(&mut self, g: &mut Gsp, cap: prism_abi::CapSlot) -> Result<(u64, u64), String> {
        self.reap_dma(g)?;
        let (pa, pages) = prism_rt::mem::frame_info(cap).map_err(|e| alloc::format!("not a frame: {e:?}"))?;
        let len = pages * 4096;
        let va = self.chan.vmm.alloc_va(len, 4096)?;
        self.chan.vmm.map(va, pa, len, false, false, false)?;
        self.mapped.push((cap, va, len));
        self.chan.vmm.flush(&g.bar0)?;
        Ok((va, len))
    }

    /// Spin until the semaphore word at `off` reads `want`, handling GSP events meanwhile.
    /// The first step of GPU video decode (docs/frigate-gpu.md): a channel of its own on
    /// the NVDEC engine with a `NVC4B0_VIDEO_DECODER` object, as the RM hands them out. No
    /// picture is decoded; the report says what the firmware answered.
    pub fn nvdec_probe(&mut self, g: &mut Gsp) -> Result<String, String> {
        let start = g.log.len();
        if self.nvdec.is_some() {
            return Ok(String::from("the video decoder channel is up (made earlier; see the console)\n"));
        }
        let engine = self.engines.iter().find(|e| e.rm_type == RM_ENGINE_TYPE_NVDEC0).ok_or("no NVDEC0 in the FIFO device info table")?;
        let engine = Engine { name: engine.name.clone(), eng_desc: engine.eng_desc, rm_type: engine.rm_type, runlist: engine.runlist };
        g.note(alloc::format!("NVDEC0: runlist {}, engine description {:#x}", engine.runlist, engine.eng_desc));
        let mthdbuf_size = g.mthdbuf_size()?;
        // Channel 2: the third of the native USERD page (0 golden, 1 compute).
        let mut chan = ManuallyDrop::new(Channel::on_engine(g, &mut self.vram, H_VASPACE + 2, 2, mthdbuf_size, NV2080_ENGINE_TYPE_NVDEC0)?);
        // The engine's context for this channel is the client's to supply, as the GR
        // buffers are (open-gpu-kernel-modules, kernel_falcon.c: kflcnAllocContext allocates
        // FLCN_CTX_ENG_BUFFER_SIZE_HW bytes, maps them in the channel's VA space and promotes
        // that address). Without it the RM refused the decoder object (rpc_result 0x1f).
        let bar0 = g.bar0;
        // How large: the RM's table of the falcon engines it constructed
        // (NV2080_CTRL_CMD_INTERNAL_GET_CONSTRUCTED_FALCON_INFO: a count, then per engine
        // its description, context attributes, context size, address spaces, registers).
        let mut ctx_bytes = FLCN_CTX_BYTES;
        match g.rm_ctrl(H_CLIENT, H_SUBDEVICE, NV2080_CTRL_CMD_INTERNAL_GET_CONSTRUCTED_FALCON_INFO, &[0u8; 1284]) {
            Ok(t) => {
                let n = (crate::dma::get32(&t, 0) as usize).min(64);
                let rows: Vec<[u32; 5]> = (0..n).map(|i| core::array::from_fn(|f| crate::dma::get32(&t, 4 + i * 20 + f * 4))).collect();
                g.note(alloc::format!("falcons (description:context bytes/attributes/spaces): {}", rows.iter().map(|r| alloc::format!("{:#x}:{:#x}/{:#x}/{:#x}", r[0], r[2], r[1], r[3])).collect::<Vec<_>>().join(" ")));
                if let Some(r) = rows.iter().find(|r| r[0] == engine.eng_desc && r[2] != 0) {
                    ctx_bytes = (r[2] as u64).div_ceil(4096) * 4096;
                }
            }
            Err(e) => g.note(alloc::format!("falcon table: {e}")),
        }
        let ctx_pa = self.vram.alloc(ctx_bytes, 4096)?;
        vram_zero(&bar0, ctx_pa, ctx_bytes)?;
        let ctx_va = chan.vmm.alloc_va(ctx_bytes, 4096)?;
        chan.vmm.map(ctx_va, ctx_pa, ctx_bytes, true, false, false)?;
        chan.vmm.flush(&bar0)?;
        let mut promote = vec![0u8; 560];
        put32(&mut promote, 0, NV2080_ENGINE_TYPE_NVDEC0);
        put32(&mut promote, 4, H_CLIENT);
        put32(&mut promote, 8, chan.chid);
        put32(&mut promote, 12, H_CLIENT);
        put32(&mut promote, 16, chan.h);
        put64(&mut promote, 24, ctx_va);
        put64(&mut promote, 32, ctx_bytes);
        match g.rm_ctrl(H_CLIENT, H_SUBDEVICE, NV2080_CTRL_CMD_GPU_PROMOTE_CTX, &promote) {
            Ok(_) => g.note(alloc::format!("channel 2: NVDEC context of {ctx_bytes:#x} bytes at VRAM {ctx_pa:#x}, VA {ctx_va:#x}, promoted")),
            Err(e) => g.note(alloc::format!("channel 2: promoting the NVDEC context: {e}")),
        }
        // What the RM offers on this device (NV0080_CTRL_CMD_GPU_GET_CLASSLIST_V2: a count,
        // then up to 160 class numbers): the video classes end in b0 (decode), b7 (encode).
        let mut video: Vec<u32> = Vec::new();
        match g.rm_ctrl(H_CLIENT, H_DEVICE, NV0080_CTRL_CMD_GPU_GET_CLASSLIST_V2, &[0u8; 644]) {
            Ok(list) => {
                let n = (crate::dma::get32(&list, 0) as usize).min(160);
                let classes: Vec<u32> = (0..n).map(|i| crate::dma::get32(&list, 4 + i * 4)).collect();
                video = classes.iter().copied().filter(|c| matches!(c & 0xff, 0xb0 | 0xb7 | 0xd1)).collect();
                g.note(alloc::format!("{n} classes on the device; video: {}", video.iter().map(|c| alloc::format!("{c:#x}")).collect::<Vec<_>>().join(" ")));
            }
            Err(e) => g.note(alloc::format!("class list: {e}")),
        }
        // NV_BSP_ALLOCATION_PARAMETERS: size, prohibitMultipleInstances, engineInstance.
        let mut p = [0u8; 12];
        put32(&mut p, 0, 12);
        let mut made = None;
        let mut tries: Vec<(u32, &[u8])> = alloc::vec![(NVC4B0_VIDEO_DECODER, &p[..]), (NVC4B0_VIDEO_DECODER, &[][..])];
        for &c in video.iter().filter(|&&c| c & 0xff == 0xb0 && c != NVC4B0_VIDEO_DECODER) {
            tries.push((c, &p[..]));
        }
        for (i, (class, params)) in tries.into_iter().enumerate() {
            match g.rm_alloc(H_CLIENT, chan.h, H_NVDEC + i as u32, class, params) {
                Ok(_) => {
                    made = Some((class, H_NVDEC + i as u32));
                    break;
                }
                Err(e) => g.note(alloc::format!("decoder class {class:#x} with {} parameter bytes: {e}", params.len())),
            }
        }
        let (class, handle) = made.ok_or("the RM made no decoder object on the channel")?;
        let t = g.rm_ctrl(H_CLIENT, chan.h, NVC36F_CTRL_CMD_GPFIFO_GET_WORK_SUBMIT_TOKEN, &[0u8; 4])?;
        g.note(alloc::format!("video decoder class {class:#x} ({handle:#x}) on channel 2; work submit token {:#x}", crate::dma::get32(&t, 0)));
        // Its pushbuffer and a semaphore page, as the compute channel has them.
        let token = crate::dma::get32(&t, 0);
        let push = ManuallyDrop::new(Dma::alloc(DECODE_PUSH_BYTES * DECODE_PUSHES)?);
        let sem = ManuallyDrop::new(Dma::alloc(4096)?);
        let push_va = chan.vmm.alloc_va(push.len as u64, 4096)?;
        chan.vmm.map(push_va, push.pa, push.len as u64, false, false, false)?;
        let sem_va = chan.vmm.alloc_va(4096, 4096)?;
        chan.vmm.map(sem_va, sem.pa, 4096, false, false, false)?;
        chan.vmm.flush(&bar0)?;
        self.nvdec = Some(Nvdec { chan: ManuallyDrop::into_inner(chan), token, push: ManuallyDrop::into_inner(push), push_va, sem: ManuallyDrop::into_inner(sem), sem_va, fence: 0, buffers: Vec::new(), sessions: Vec::new(), spare: Vec::new(), next_session: 0 });
        Ok(g.log[start..].into())
    }

    /// A new decode session: a stream's parameter sets and reference frames, kept from
    /// one access unit to the next.
    pub fn nvdec_open(&mut self, g: &mut Gsp) -> Result<u64, String> {
        if self.nvdec.is_none() {
            self.nvdec_probe(g)?;
        }
        let d = self.nvdec.as_mut().unwrap();
        if d.sessions.len() >= MAX_DECODE_SESSIONS {
            return Err(alloc::format!("{MAX_DECODE_SESSIONS} decode sessions are open"));
        }
        d.next_session += 1;
        d.sessions.push(DecodeSession { id: d.next_session, sps: Vec::new(), pps: Vec::new(), dpb: Default::default(), buffers: None, pictures: 0, started: false, pending: None });
        Ok(d.next_session)
    }

    /// The session's buffers go back to be used by the next stream of that size.
    pub fn nvdec_close(&mut self, g: &mut Gsp, id: u64) {
        let Some(d) = self.nvdec.as_mut() else { return };
        if let Some(i) = d.sessions.iter().position(|s| s.id == id) {
            let mut s = d.sessions.swap_remove(i);
            // The engine may still be writing its last picture. Buffers of a decode that
            // never ends are not handed to another stream.
            if Self::nvdec_settle(d, g, &mut s).is_ok() {
                d.spare.extend(s.buffers);
            }
        }
    }

    /// Wait for the engine to pass `fence`: microseconds waited.
    fn nvdec_wait(d: &mut Nvdec, g: &mut Gsp, fence: u32, status: usize, what: u32) -> Result<u64, String> {
        let t0 = sys::uptime_us();
        loop {
            // Fences are passed in order: at or past ours.
            if (d.sem.read_u32(0).wrapping_sub(fence) as i32) >= 0 {
                return Ok(sys::uptime_us() - t0);
            }
            let waited = sys::uptime_us() - t0;
            if waited < DECODE_SPIN_US {
                core::hint::spin_loop();
                continue;
            }
            let rc = g.rc_count;
            g.drain()?;
            if g.rc_count != rc || waited > 3_000_000 {
                let words: Vec<String> = (0..6).map(|i| alloc::format!("{:#x}", d.buffers[status].read_u32(i * 4))).collect();
                return Err(alloc::format!(
                    "the decoder did not finish picture {what} ({}); GP_GET {} GP_PUT {}; status words {}",
                    if g.rc_count != rc { "the RM reported a channel error" } else { "3 s" },
                    d.chan.gp_get(),
                    d.chan.gp_put,
                    words.join(" ")
                ));
            }
            static TIMER: spin::Once<Option<prism_abi::CapSlot>> = spin::Once::new();
            match TIMER.call_once(|| prism_rt::ipc::notification_create().ok()) {
                Some(ntf) if prism_rt::ipc::timer_set(*ntf, 1, 1).is_ok() => {
                    let _ = prism_rt::ipc::wait(*ntf);
                }
                _ => sys::yield_now(),
            }
        }
    }

    /// The session's picture in flight, if any, is finished: 1 if the card reported errors in it.
    fn nvdec_settle(d: &mut Nvdec, g: &mut Gsp, s: &mut DecodeSession) -> Result<u64, String> {
        let (Some(fence), Some(b)) = (s.pending.take(), s.buffers.as_ref()) else { return Ok(0) };
        Self::nvdec_wait(d, g, fence, b.status.0, s.pictures.wrapping_sub(1))?;
        let status = &d.buffers[b.status.0];
        Ok((status.read_u32(4) != 0 || status.read_u32(12) != 0) as u64)
    }

    /// Decode one access unit of a session's H.264 stream (Annex B: a picture's NAL units,
    /// with any parameter sets before them) on the video decoder (docs/frigate-gpu.md, GPU
    /// video decode). With `out` the displayed picture is written there as planar 4:2:0
    /// (Y, U, V), scaled to the size given, or as it is for (0, 0). Returns: 1 if a picture
    /// was decoded (0: the unit had none, or the stream has not reached an IDR picture),
    /// the displayed width and height, the microseconds the card took, the width and
    /// height written (0: nothing), macroblocks the card reported in error.
    pub fn nvdec_picture(&mut self, g: &mut Gsp, id: u64, unit: &[u8], out: Option<(&mut [u8], usize, usize)>) -> Result<[u64; 7], String> {
        let bar0 = g.bar0;
        let d = self.nvdec.as_mut().ok_or("no decode session")?;
        let i = d.sessions.iter().position(|s| s.id == id).ok_or("no such decode session")?;
        let mut s = d.sessions.swap_remove(i);
        // The picture before this one first: its buffers are about to be used again.
        let result = Self::nvdec_settle(d, g, &mut s).and_then(|bad| {
            let mut words = Self::nvdec_unit(d, g, &bar0, &mut s, unit, out)?;
            words[6] += bad;
            Ok(words)
        });
        if result.is_err() {
            // What follows cannot refer to this picture: wait for the next IDR.
            s.started = false;
        }
        d.sessions.push(s);
        result
    }

    fn nvdec_unit(d: &mut Nvdec, g: &mut Gsp, bar0: &Bar, s: &mut DecodeSession, unit: &[u8], out: Option<(&mut [u8], usize, usize)>) -> Result<[u64; 7], String> {
        use prism_h264::dpb::SURFACES;
        use prism_h264::{NAL_IDR, NAL_PPS, NAL_SLICE, NAL_SPS, Pps, SliceHeader, Sps, nal_units, nvdec, slice_pps_id};
        const NONE: [u64; 7] = [0; 7];
        const MAX_SLICES: usize = 1023;
        let mut slices: Vec<&[u8]> = Vec::new();
        for n in nal_units(unit) {
            match n.kind {
                NAL_SPS => {
                    let sps = Sps::parse(n.bytes)?;
                    s.sps.retain(|x| x.id != sps.id);
                    s.sps.push(sps);
                }
                NAL_PPS => {
                    // (The chroma format decides how much of it there is: the stream's one.)
                    let pps = Pps::parse(n.bytes, s.sps.last().ok_or("a picture parameter set before any sequence parameter set")?.chroma_format_idc)?;
                    s.pps.retain(|x| x.id != pps.id);
                    s.pps.push(pps);
                }
                NAL_SLICE | NAL_IDR => slices.push(n.bytes),
                _ => {}
            }
        }
        let Some(&first) = slices.first() else { return Ok(NONE) };
        if slices.len() > MAX_SLICES {
            return Err(alloc::format!("a picture of {} slices", slices.len()));
        }
        let pps_id = slice_pps_id(first)?;
        let sets = s.pps.iter().find(|p| p.id == pps_id).and_then(|p| Some((s.sps.iter().find(|x| x.id == p.sps_id)?, p)));
        let Some((sps, pps)) = sets else {
            // A stream joined in the middle: its parameter sets come with the next IDR.
            return if s.started { Err(String::from("a slice names parameter sets the stream has not sent")) } else { Ok(NONE) };
        };
        let header = SliceHeader::parse(first, sps, pps)?;
        let (width, height) = (sps.width_in_mbs as usize * 16, sps.frame_height_in_mbs() as usize * 16);
        let surfaces = (sps.max_num_ref_frames as usize).clamp(1, SURFACES - 1) + 1;
        let key = (sps.width_in_mbs, sps.frame_height_in_mbs(), surfaces);
        if s.buffers.as_ref().is_some_and(|b| b.key != key) {
            // Another size from here on: a new sequence, which starts at an IDR picture.
            d.spare.extend(s.buffers.take());
            s.dpb = Default::default();
            s.started = false;
        }
        if header.idr {
            s.started = true;
        }
        if !s.started {
            return Ok(NONE);
        }
        // What is displayed of the coded picture (the crop is in luma samples, even).
        let (shown_w, shown_h) = (sps.size().0 as usize & !1, sps.size().1 as usize & !1);
        let (left, top) = (sps.crop[0] as usize & !1, sps.crop[2] as usize & !1);
        if width == 0 || height == 0 || shown_w == 0 || shown_h == 0 || left + shown_w > width || top + shown_h > height {
            return Err(String::from("the stream's size or cropping leaves no picture"));
        }
        let (luma, chroma) = (nvdec::Plane { width, rows: height }, nvdec::Plane { width, rows: height / 2 });
        if s.buffers.is_none() {
            s.buffers = Some(match d.spare.iter().position(|b| b.key == key) {
                Some(i) => d.spare.swap_remove(i),
                None => {
                    // Everything the engine reads and writes is system memory mapped in
                    // its channel: gpud fills and reads it directly. A set is kept for the
                    // next stream of its size when its session closes.
                    let sizes = nvdec::sizes(sps);
                    let mut buffer = |bytes: u64| -> Result<(usize, u64), String> {
                        let len = (bytes.max(1).div_ceil(4096) * 4096) as usize;
                        let dma = Dma::alloc(len)?;
                        let va = d.chan.vmm.alloc_va(len as u64, 4096)?;
                        d.chan.vmm.map(va, dma.pa, len as u64, false, false, false)?;
                        d.buffers.push(dma);
                        Ok((d.buffers.len() - 1, va))
                    };
                    // An access unit is far smaller than its picture; this much is refused.
                    let data_len = (width * height).max(256 << 10);
                    let b = DecodeBuffers {
                        key,
                        setup: buffer(nvdec::PIC_SETUP_BYTES as u64)?,
                        status: buffer(4096)?,
                        offsets: buffer((MAX_SLICES as u64 + 1) * 4)?,
                        data: buffer(data_len as u64 + 4096)?,
                        data_len,
                        coloc: buffer(sizes.coloc_per_picture * surfaces as u64)?.1,
                        mbhist: buffer(sizes.mbhist)?.1,
                        history: buffer(sizes.history)?.1,
                        // A surface: the luma plane, then the chroma plane, each in whole blocks.
                        surface: (0..surfaces).map(|_| buffer((luma.bytes() + chroma.bytes()) as u64)).collect::<Result<_, _>>()?,
                    };
                    d.chan.vmm.flush(bar0)?;
                    g.note(alloc::format!("NVDEC: buffers for {width}x{height} with {} reference frame(s): {} in use, {} spare", surfaces - 1, d.sessions.len() + 1, d.spare.len()));
                    b
                }
            });
        }
        let b = s.buffers.as_ref().unwrap();
        let poc = s.dpb.poc(sps, &header)?;
        let target = s.dpb.free_surface();
        if target as usize >= surfaces {
            return Err(alloc::format!("the stream holds more than its {} reference frames", surfaces - 1));
        }
        let (data, offsets) = nvdec::slice_data(&slices);
        if data.len() > b.data_len {
            return Err(alloc::format!("an access unit of {} bytes", data.len()));
        }
        let pic = nvdec::Picture { stream_len: data.len() as u32, slice_count: slices.len() as u32, pitch_luma: luma.pitch() as u32, pitch_chroma: chroma.pitch() as u32, index: target, reference: header.ref_idc != 0, field_order_cnt: poc };
        let setup = nvdec::h264_pic_setup(sps, pps, &header, &pic, &s.dpb.refs)?;
        d.buffers[b.setup.0].as_mut()[..setup.len()].copy_from_slice(&setup);
        for (i, o) in offsets.iter().enumerate() {
            d.buffers[b.offsets.0].write_u32(i * 4, *o);
        }
        d.buffers[b.data.0].as_mut()[..data.len()].copy_from_slice(&data);
        for i in 0..4 {
            d.buffers[b.status.0].write_u32(i * 4, 0);
        }

        // The decoder's methods (open-gpu-doc classes/video/clc5b0.h; addresses in units of
        // 256 bytes), then a host semaphore release once the engine is idle.
        let at = |va: u64| (va >> 8) as u32;
        let mut pb: Vec<u32> = Vec::new();
        pb.extend([mthd(0, 0x0200, 1), 3]); // SET_APPLICATION_ID: H264
        pb.extend([mthd(0, 0x0400, 1), 3 | 1 << 4 | 1 << 6]); // SET_CONTROL_PARAMS: H264, GPTIMER_ON, ERR_CONCEAL_ON
        pb.extend([mthd(0, 0x040C, 1), s.pictures]); // SET_PICTURE_INDEX: a count of pictures
        pb.extend([mthd(0, 0x0404, 1), at(b.setup.1)]); // SET_DRV_PIC_SETUP_OFFSET
        pb.extend([mthd(0, 0x0408, 1), at(b.data.1)]); // SET_IN_BUF_BASE_OFFSET
        pb.extend([mthd(0, 0x0410, 1), at(b.offsets.1)]); // SET_SLICE_OFFSETS_BUF_OFFSET
        pb.extend([mthd(0, 0x0424, 1), at(b.status.1)]); // SET_NVDEC_STATUS_OFFSET
        pb.extend([mthd(0, 0x0414, 1), at(b.coloc)]); // SET_COLOC_DATA_OFFSET
        pb.extend([mthd(0, 0x0500, 1), at(b.mbhist)]); // H264_SET_MBHIST_BUF_OFFSET
        pb.extend([mthd(0, 0x0418, 1), at(b.history)]); // SET_HISTORY_OFFSET
        for i in 0..SURFACES {
            // Each surface at its own index; an index with no surface gets the picture's.
            let va = b.surface.get(i).unwrap_or(&b.surface[target as usize]).1;
            pb.extend([mthd(0, 0x0430 + i as u32 * 4, 1), at(va)]); // SET_PICTURE_LUMA_OFFSETn
            pb.extend([mthd(0, 0x0474 + i as u32 * 4, 1), at(va + luma.bytes() as u64)]); // SET_PICTURE_CHROMA_OFFSETn
        }
        pb.extend([mthd(0, 0x0300, 1), 1 << 8]); // EXECUTE: AWAKEN
        d.fence = d.fence.wrapping_add(1).max(1);
        let fence = d.fence;
        pb.extend([mthd(0, 0x5C, 5), d.sem_va as u32, (d.sem_va >> 32) as u32, fence, 0, 1 | (1 << 20)]);
        if pb.len() * 4 > DECODE_PUSH_BYTES {
            return Err(String::from("a picture's methods outgrew their place"));
        }
        let place = fence as usize % DECODE_PUSHES * DECODE_PUSH_BYTES;
        for (i, w) in pb.iter().enumerate() {
            d.push.write_u32(place + i * 4, *w);
        }
        d.chan.submit(bar0, d.push_va + place as u64, pb.len() as u32, d.token);
        s.dpb.mark(sps, &header, target, poc);
        s.pictures = s.pictures.wrapping_add(1);
        if out.is_none() {
            // Nobody waits for this picture: the next unit of the stream does.
            s.pending = Some(fence);
            return Ok([1, shown_w as u64, shown_h as u64, 0, 0, 0, 0]);
        }
        let us = Self::nvdec_wait(d, g, fence, b.status.0, s.pictures.wrapping_sub(1))?;
        let status = &d.buffers[b.status.0];
        let (ok_mbs, bad_mbs, error) = (status.read_u32(0), status.read_u32(4), status.read_u32(12));
        let bad = if error != 0 || ok_mbs as usize != width * height / 256 { bad_mbs.max(1) } else { bad_mbs };
        let mut wrote = (0, 0);
        if let Some((out, ow, oh)) = out {
            let (ow, oh) = if (ow, oh) == (0, 0) { (shown_w, shown_h) } else { (ow, oh) };
            if ow % 2 != 0 || oh % 2 != 0 || ow == 0 || oh == 0 || ow > 8192 || oh > 8192 {
                return Err(alloc::format!("a picture of {ow}x{oh} was asked for"));
            }
            if out.len() < ow * oh * 3 / 2 {
                return Err(alloc::format!("a {ow}x{oh} picture is {} bytes, the frame holds {}", ow * oh * 3 / 2, out.len()));
            }
            let bytes = d.buffers[b.surface[target as usize].0].as_slice();
            let (y, rest) = out.split_at_mut(ow * oh);
            let (u, v) = rest.split_at_mut(ow * oh / 4);
            luma.scale(bytes, 1, 0, (left, top), (shown_w, shown_h), (ow, oh), y);
            let window = ((left / 2, top / 2), (shown_w / 2, shown_h / 2), (ow / 2, oh / 2));
            chroma.scale(&bytes[luma.bytes()..], 2, 0, window.0, window.1, window.2, u);
            chroma.scale(&bytes[luma.bytes()..], 2, 1, window.0, window.1, window.2, v);
            wrote = (ow, oh);
        }
        Ok([1, shown_w as u64, shown_h as u64, us, wrote.0 as u64, wrote.1 as u64, bad as u64])
    }

    pub(crate) fn wait_sem(&mut self, g: &mut Gsp, off: usize, want: u32, timeout_us: u64, what: &str) -> Result<u64, String> {
        let result = self.wait_sem_inner(g, off, want, timeout_us, what);
        if result.is_err() { self.dma_residency.poison(); }
        result
    }

    fn wait_sem_inner(&mut self, g: &mut Gsp, off: usize, want: u32, timeout_us: u64, what: &str) -> Result<u64, String> {
        let t0 = sys::uptime_us();
        let mut polls = 0u32;
        loop {
            if self.sem.read_u32(off) == want {
                return Ok((sys::uptime_us() - t0) / 1000);
            }
            polls = polls.wrapping_add(1);
            let waited = sys::uptime_us() - t0;
            // Most waits are a few milliseconds of GPU work (a detector frame is about ten).
            // Giving the CPU away between looks costs a turn of every other busy service
            // thread each time: with all CPUs busy a 12 ms frame took 45 to 62 ms. So the
            // first SPIN_US are spent looking, on this CPU; a longer job (a model upload)
            // yields as before.
            if waited < SPIN_US && !polls.is_multiple_of(64) {
                core::hint::spin_loop();
                continue;
            }
            let rc = g.rc_count;
            g.drain()?;
            if g.rc_count != rc {
                return Err(alloc::format!("{what}: the RM reported a channel error (RC) while waiting; GP_GET {}", self.chan.gp_get()));
            }
            if waited > timeout_us {
                return Err(alloc::format!("{what}: semaphore at {off:#x} reads {:#x}, wanted {want:#x}; GP_GET {} GP_PUT {}", self.sem.read_u32(off), self.chan.gp_get(), self.chan.gp_put));
            }
            if waited >= SPIN_US {
                sys::yield_now();
            }
        }
    }

    /// Host release, compute report, host acquire released by the CPU, host release.
    fn semaphore_test(&mut self, g: &mut Gsp) -> Result<(), String> {
        let bar0 = g.bar0;
        let (s0, s1, s2) = (self.sem_va, self.sem_va + 16, self.sem_va + 32);
        let mut pb: Vec<u32> = Vec::new();
        // Host semaphore release: SEM_ADDR_LO/HI, PAYLOAD_LO/HI, EXECUTE (RELEASE, WFI).
        pb.extend([mthd(0, 0x5C, 5), s0 as u32, (s0 >> 32) as u32, 1, 0, 1 | (1 << 20)]);
        // Compute class on subchannel 1, then its report semaphore (one word).
        pb.extend([mthd(1, 0x0000, 1), TURING_COMPUTE_A]);
        pb.extend([mthd(1, 0x1B00, 4), (s1 >> 32) as u32 & 0xFF, s1 as u32, 0xC0DE, 1 << 28]);
        // Host semaphore acquire: waits until the CPU writes 2.
        pb.extend([mthd(0, 0x5C, 5), s2 as u32, (s2 >> 32) as u32, 2, 0, 0]);
        pb.extend([mthd(0, 0x5C, 5), s0 as u32, (s0 >> 32) as u32, 3, 0, 1 | (1 << 20)]);
        for (i, w) in pb.iter().enumerate() {
            self.push.write_u32(i * 4, *w);
        }
        self.chan.submit(&bar0, self.push_va, pb.len() as u32, self.token);
        let t_release = self.wait_sem(g, 0, 1, 3_000_000, "host semaphore release")?;
        let t_report = self.wait_sem(g, 16, 0xC0DE, 5_000_000, "compute report semaphore")?;
        self.sem.write_u32_volatile(32, 2);
        let t_acquire = self.wait_sem(g, 0, 3, 3_000_000, "release after the acquire")?;
        g.note(alloc::format!(
            "semaphore round trip: host release after {t_release} ms, TURING_COMPUTE_A report after {t_report} ms, acquire released by the CPU and final release after {t_acquire} ms; GP_GET {}",
            self.chan.gp_get()
        ));
        Ok(())
    }
}

/// falcon_common.h: FLCN_CTX_ENG_BUFFER_SIZE_HW.
const FLCN_CTX_BYTES: u64 = 4096;
/// How long a wait for the card looks without giving the CPU away (see `wait_sem_inner`).
const SPIN_US: u64 = 30_000;
