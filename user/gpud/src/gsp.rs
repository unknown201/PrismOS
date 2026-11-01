//! Stage G2: boot GSP-RM, NVIDIA's firmware-resident resource manager, on the card's GSP
//! (a RISC-V core) and talk to it over its message queues.
//!
//! The sequence is nouveau's `tu102_gsp_oneinit` / `tu102_gsp_init` for the 535 series:
//!
//! 1. Lay out the top of the frame buffer (VGA workspace, FRTS, bootloader, GSP-RM image,
//!    the RM heap inside the write-protected region WPR2, a non-WPR heap below) and
//!    describe it in a `GspFwWprMeta` in system memory.
//! 2. Put GSP-RM's image, its signature, the bootloader, a radix-3 page table of the image,
//!    the libos arguments (log buffers and RM arguments) and the shared message queues in
//!    system memory the card reads by physical address.
//! 3. Queue the first two RPCs (system info, registry) in the command queue before the
//!    firmware runs; it reads them as it starts.
//! 4. Run FWSEC-FRTS from the VBIOS on the GSP falcon (carried by the ACR bootloader) so
//!    the card's secure firmware creates the FRTS region and programs WPR2.
//! 5. Reset the GSP falcon and give it the libos arguments' address in its mailboxes; run
//!    `booter_load` on the SEC2 falcon with the WPR meta's address, which checks and copies
//!    everything into WPR2 and starts the RISC-V core.
//! 6. Poll the message queue, running the CPU sequencer scripts the firmware sends while
//!    it brings the chip up, until `GSP_INIT_DONE`; then ask for `GET_GSP_STATIC_INFO`,
//!    which names the card from inside the firmware.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

use prism_rt::{dprintln, sys};

use crate::Bar;
use crate::dma::{Dma, get32, get64, put32, put64};
use crate::falcon::{self, Falcon, GSP_BASE, SEC2_BASE};
use crate::fw;

const PAGE: u64 = 4096;

// RPC functions (`rpcfn.h`) and events (`msgfn.h`) of the 535 series.
const FN_GET_GSP_STATIC_INFO: u32 = 65;
const FN_CONTINUATION_RECORD: u32 = 71;
const FN_GSP_SET_SYSTEM_INFO: u32 = 72;
const FN_SET_REGISTRY: u32 = 73;
const EV_GSP_INIT_DONE: u32 = 0x1001;
const EV_GSP_RUN_CPU_SEQUENCER: u32 = 0x1002;
const EV_POST_EVENT: u32 = 0x1003;
const EV_RC_TRIGGERED: u32 = 0x1004;
const EV_MMU_FAULT_QUEUED: u32 = 0x1005;
const EV_OS_ERROR_LOG: u32 = 0x1006;
const EV_UCODE_LIBOS_PRINT: u32 = 0x100C;
const EV_PERF_BRIDGELESS_INFO_UPDATE: u32 = 0x100F;
const EV_GSP_SEND_USER_SHARED_DATA: u32 = 0x101B;

/// Queue element header (`r535_gsp_msg`): auth tag, aad, checksum, sequence, elem_count, pad.
const MSG_HDR: usize = 48;
/// `nvfw_gsp_rpc`: header_version, signature, length, function, result, result_private,
/// sequence, spare.
const RPC_HDR: usize = 32;
const RPC_SIGNATURE: u32 = (b'C' as u32) << 24 | (b'P' as u32) << 16 | (b'R' as u32) << 8 | b'V' as u32;
const QUEUE_SIZE: usize = 0x40000;
/// Elements per queue: the first page holds the headers.
const QUEUE_CNT: u32 = (QUEUE_SIZE / 4096 - 1) as u32;
const MSG_MAX_PAGES: usize = 16;

const GSP_FW_WPR_META_MAGIC: u64 = 0xdc3a_ae21_371a_60b3;
const GSP_FW_WPR_META_REVISION: u64 = 1;
const WPR_META_SIZE: u64 = 256;

const SYSTEM_INFO_SIZE: usize = 664;
const STATIC_INFO_SIZE: usize = 2168;

// Registers outside the falcons.
/// FWSEC-FRTS reports its error code in the top half (NV_PBUS_SW_SCRATCH(0xe)).
const NV_PBUS_SW_SCRATCH_0E: u32 = 0x1438;
const NV_PFB_PRI_MMU_WPR2_ADDR_LO: u32 = 0x1F_A824;
const NV_PFB_PRI_MMU_WPR2_ADDR_HI: u32 = 0x1F_A828;
/// Boot stage 3 handoff, polled after the sequencer's CORE_RESUME.
const NV_PGC6_BSI_SECURE_SCRATCH_14: u32 = 0x11_80F8;
/// GSP command queue doorbell (NV_PGSP_QUEUE_HEAD(0)), relative to the GSP falcon.
const GSP_QUEUE_HEAD: u32 = 0xC00;

fn align_down(v: u64, a: u64) -> u64 {
    v & !(a - 1)
}
fn align_up(v: u64, a: u64) -> u64 {
    (v + a - 1) & !(a - 1)
}

/// Where everything goes in the frame buffer (`tu102_gsp_oneinit`).
pub struct Layout {
    pub fb_size: u64,
    pub vga_ws_addr: u64,
    pub vga_ws_size: u64,
    pub frts_addr: u64,
    pub frts_size: u64,
    pub boot_addr: u64,
    pub boot_size: u64,
    pub elf_addr: u64,
    pub elf_size: u64,
    pub heap_addr: u64,
    pub heap_size: u64,
    pub wpr2_addr: u64,
    pub wpr2_size: u64,
    pub wpr2_end: u64,
    pub nonwpr_addr: u64,
    pub nonwpr_size: u64,
}

impl Layout {
    fn new(fb_size: u64, elf_size: u64, boot_size: u64) -> Layout {
        let vga_ws_addr = fb_size - 0x10_0000; // no display engine in use
        let bios_addr = vga_ws_addr;
        let frts_size = 0x10_0000;
        let wpr2_end = align_down(bios_addr, 0x20000);
        let frts_addr = wpr2_end - frts_size;
        let boot_addr = align_down(frts_addr - boot_size, 0x1000);
        let elf_addr = align_down(boot_addr - elf_size, 0x10000);
        // Heap: base RM size (8 MiB on Turing..Ada), 96 KiB per GiB of frame buffer, 48 KiB
        // per channel for 2048 channels, at least 64 MiB (`tu102_gsp_wpr_heap_size`).
        let fb_gb = fb_size.div_ceil(1 << 30);
        let heap_size = ((8u64 << 20) + align_up((96 << 10) * fb_gb, 1 << 20) + align_up((48 << 10) * 2048, 1 << 20)).max(64 << 20);
        let heap_addr = align_down(elf_addr - heap_size, 0x10_0000);
        let heap_size = align_down(elf_addr - heap_addr, 0x10_0000);
        let wpr2_addr = align_down(heap_addr - WPR_META_SIZE, 0x10_0000);
        let nonwpr_size = 0x10_0000;
        Layout {
            fb_size,
            vga_ws_addr,
            vga_ws_size: fb_size - vga_ws_addr,
            frts_addr,
            frts_size,
            boot_addr,
            boot_size,
            elf_addr,
            elf_size,
            heap_addr,
            heap_size,
            wpr2_addr,
            wpr2_size: frts_addr + frts_size - wpr2_addr,
            wpr2_end,
            nonwpr_addr: wpr2_addr - nonwpr_size,
            nonwpr_size,
        }
    }
}

/// What GSP-RM says about the card (`GspStaticConfigInfo`).
#[derive(Default)]
pub struct StaticInfo {
    pub name: String,
    pub short_name: String,
    pub fb_length: u64,
    pub regions: Vec<(u64, u64, u64)>,
    pub bar1_pde: u64,
    pub bar2_pde: u64,
    pub h_client: u32,
    pub h_device: u32,
    pub h_subdevice: u32,
}

/// A booting or booted GSP: the memory the card uses and the queue state.
pub struct Gsp {
    pub(crate) bar0: Bar,
    pub layout: Layout,
    image: Dma,
    sig: Dma,
    radix3: [Dma; 3],
    boot: Dma,
    wpr_meta: Dma,
    libos: Dma,
    /// Log buffers and RM arguments: referenced only through `libos`, kept for the card.
    _logs: [Dma; 3],
    _rmargs: Dma,
    shm: Dma,
    cmdq: usize,
    msgq: usize,
    cmdq_seq: u32,
    rpc_seq: u32,
    app_version: u32,
    pub booted: bool,
    pub info: StaticInfo,
    pub log: String,
    /// RC_TRIGGERED events seen (a channel the RM had to recover).
    pub rc_count: u32,
}

/// Build the structures and boot. Returns the GSP state (if the memory got far enough to
/// matter) and the report, one line per step.
pub fn boot(bar0: Bar, bars: &[(u64, u64); 3], bdf: u32, fb_size: u64, fw: &fw::Set) -> (Option<Gsp>, String) {
    let t0 = sys::uptime_us();
    let mut g = match Gsp::prepare(bar0, bars, bdf, fb_size, fw) {
        Ok(g) => g,
        Err(e) => {
            dprintln!("gpud: GSP boot: {e}");
            return (None, alloc::format!("GSP boot failed before touching the card: {e}\n"));
        }
    };
    match g.run(fw) {
        Ok(()) => {
            g.booted = true;
            g.note(alloc::format!("GSP-RM up after {} ms", (sys::uptime_us() - t0) / 1000));
        }
        Err(e) => g.note(alloc::format!("GSP boot FAILED: {e}")),
    }
    let log = g.log.clone();
    (Some(g), log)
}

impl Gsp {
    pub(crate) fn note(&mut self, s: String) {
        dprintln!("gpud: {s}");
        self.log.push_str(&s);
        self.log.push('\n');
    }

    /// Everything in system memory, and the layout. Nothing touches the card yet.
    fn prepare(bar0: Bar, bars: &[(u64, u64); 3], bdf: u32, fb_size: u64, fw: &fw::Set) -> Result<Gsp, String> {
        let rm = fw.gsp.as_ref().map_err(|e| alloc::format!("GSP-RM: {e}"))?;
        let bl = fw.bootloader.as_ref().map_err(|e| alloc::format!("bootloader: {e}"))?;
        fw.fwsec.as_ref().map_err(|e| alloc::format!("FWSEC: {e}"))?;
        fw.acr_bl.as_ref().map_err(|e| alloc::format!("ACR bootloader: {e}"))?;
        fw.booter_load.as_ref().map_err(|e| alloc::format!("booter_load: {e}"))?;
        let layout = Layout::new(fb_size, rm.image.len() as u64, bl.img.len() as u64);

        // GSP-RM image, signature, radix-3 page table of the image.
        let image = Dma::from_slice(&rm.image)?;
        let sig = Dma::from_slice(&rm.signature)?;
        let npages = image.pages();
        let lvl2 = Dma::alloc(npages * 8)?;
        for i in 0..npages {
            lvl2.write_u64(i * 8, image.pa + i as u64 * PAGE);
        }
        let lvl1 = Dma::alloc(4096)?;
        for j in 0..lvl2.pages() {
            lvl1.write_u64(j * 8, lvl2.pa + j as u64 * PAGE);
        }
        let lvl0 = Dma::alloc(4096)?;
        lvl0.write_u64(0, lvl1.pa);

        let boot = Dma::from_slice(&bl.img)?;

        // Log buffers: put pointer at 0, then the page table of the buffer itself.
        let mut logs = Vec::new();
        for _ in 0..3 {
            let l = Dma::alloc(0x10000)?;
            for i in 0..l.pages() {
                l.write_u64(8 + i * 8, l.pa + i as u64 * PAGE);
            }
            logs.push(l);
        }
        let logs: [Dma; 3] = logs.try_into().map_err(|_| String::from("logs"))?;

        // Shared memory: page table, command queue, message queue.
        let mut ptes_nr = (2 * QUEUE_SIZE / 4096) as u64;
        ptes_nr += (ptes_nr * 8).div_ceil(PAGE);
        let ptes_size = align_up(ptes_nr * 8, PAGE) as usize;
        let shm = Dma::alloc(ptes_size + 2 * QUEUE_SIZE)?;
        for i in 0..ptes_nr as usize {
            shm.write_u64(i * 8, shm.pa + i as u64 * PAGE);
        }
        let cmdq = ptes_size;
        let msgq = ptes_size + QUEUE_SIZE;
        // msgqTxHeader of the command queue (the GSP fills the message queue's).
        shm.write_u32(cmdq, 0); // version
        shm.write_u32(cmdq + 4, QUEUE_SIZE as u32);
        shm.write_u32(cmdq + 8, 4096); // msgSize
        shm.write_u32(cmdq + 12, QUEUE_CNT);
        shm.write_u32(cmdq + 16, 0); // writePtr
        shm.write_u32(cmdq + 20, 1); // flags
        shm.write_u32(cmdq + 24, 32); // rxHdrOff: msgqRxHeader.readPtr
        shm.write_u32(cmdq + 28, 4096); // entryOff

        // RM arguments (GSP_ARGUMENTS_CACHED).
        let rmargs = Dma::alloc(4096)?;
        rmargs.write_u64(0, shm.pa);
        rmargs.write_u32(8, ptes_nr as u32);
        rmargs.write_u64(16, cmdq as u64);
        rmargs.write_u64(24, msgq as u64);

        // libos arguments: four regions.
        let libos = Dma::alloc(4096)?;
        let regions = [("LOGINIT", &logs[0]), ("LOGINTR", &logs[1]), ("LOGRM", &logs[2]), ("RMARGS", &rmargs)];
        for (i, (name, d)) in regions.iter().enumerate() {
            let id8 = name.bytes().fold(0u64, |id, c| (id << 8) | c as u64);
            let o = i * 32;
            libos.write_u64(o, id8);
            libos.write_u64(o + 8, d.pa);
            libos.write_u64(o + 16, d.len as u64);
            libos.as_mut()[o + 24] = 1; // LIBOS_MEMORY_REGION_CONTIGUOUS
            libos.as_mut()[o + 25] = 1; // LIBOS_MEMORY_REGION_LOC_SYSMEM
        }

        // GspFwWprMeta.
        let wpr_meta = Dma::alloc(4096)?;
        {
            let m = wpr_meta.as_mut();
            put64(m, 0, GSP_FW_WPR_META_MAGIC);
            put64(m, 8, GSP_FW_WPR_META_REVISION);
            put64(m, 16, lvl0.pa);
            put64(m, 24, rm.image.len() as u64);
            put64(m, 32, boot.pa);
            put64(m, 40, bl.img.len() as u64);
            put64(m, 48, bl.monitor_code_offset as u64);
            put64(m, 56, bl.monitor_data_offset as u64);
            put64(m, 64, bl.manifest_offset as u64);
            put64(m, 72, sig.pa);
            put64(m, 80, rm.signature.len() as u64);
            put64(m, 88, layout.nonwpr_addr); // gspFwRsvdStart
            put64(m, 96, layout.nonwpr_addr); // nonWprHeapOffset
            put64(m, 104, layout.nonwpr_size);
            put64(m, 112, layout.wpr2_addr); // gspFwWprStart
            put64(m, 120, layout.heap_addr);
            put64(m, 128, layout.heap_size);
            put64(m, 136, layout.elf_addr); // gspFwOffset
            put64(m, 144, layout.boot_addr); // bootBinOffset
            put64(m, 152, layout.frts_addr);
            put64(m, 160, layout.frts_size);
            put64(m, 168, layout.wpr2_end); // gspFwWprEnd
            put64(m, 176, layout.fb_size);
            put64(m, 184, layout.vga_ws_addr);
            put64(m, 192, layout.vga_ws_size);
            // bootCount, partitionRpc*, verified: 0
        }

        let mut g = Gsp {
            bar0,
            layout,
            image,
            sig,
            radix3: [lvl0, lvl1, lvl2],
            boot,
            wpr_meta,
            libos,
            _logs: logs,
            _rmargs: rmargs,
            shm,
            cmdq,
            msgq,
            cmdq_seq: 0,
            rpc_seq: 0,
            app_version: bl.app_version,
            booted: false,
            info: StaticInfo::default(),
            log: String::new(),
            rc_count: 0,
        };
        let l = &g.layout;
        let lines = [
            alloc::format!(
                "fb {} MiB: VGA workspace {:#x}+{:#x}, FRTS {:#x}+{:#x}, bootloader {:#x}+{:#x}, GSP-RM {:#x}+{:#x}",
                l.fb_size >> 20,
                l.vga_ws_addr,
                l.vga_ws_size,
                l.frts_addr,
                l.frts_size,
                l.boot_addr,
                l.boot_size,
                l.elf_addr,
                l.elf_size
            ),
            alloc::format!(
                "    RM heap {:#x}+{:#x}, WPR2 {:#x}..{:#x} ({} MiB), non-WPR heap {:#x}+{:#x}",
                l.heap_addr,
                l.heap_size,
                l.wpr2_addr,
                l.wpr2_end,
                l.wpr2_size >> 20,
                l.nonwpr_addr,
                l.nonwpr_size
            ),
            alloc::format!(
                "sysmem: image {:#x} ({} pages), radix3 {:#x}/{:#x}/{:#x}, signature {:#x}, bootloader {:#x}, WPR meta {:#x}, libos args {:#x}, shm {:#x} ({} ptes)",
                g.image.pa,
                npages,
                g.radix3[0].pa,
                g.radix3[1].pa,
                g.radix3[2].pa,
                g.sig.pa,
                g.boot.pa,
                g.wpr_meta.pa,
                g.libos.pa,
                g.shm.pa,
                ptes_nr
            ),
        ];
        for line in lines {
            g.note(line);
        }
        // The first two RPCs wait in the command queue for the firmware.
        g.set_system_info(bars, bdf)?;
        g.set_registry()?;
        g.note(String::from("queued GSP_SET_SYSTEM_INFO and SET_REGISTRY"));
        Ok(g)
    }

    /// The hardware part: FWSEC-FRTS, booter, wait for the firmware, ask who it is.
    fn run(&mut self, fw: &fw::Set) -> Result<(), String> {
        let bar0 = self.bar0;
        self.fwsec_frts(fw)?;

        // GSP falcon into a known state; libos arguments in its mailboxes.
        let gsp = Falcon::new(&bar0, GSP_BASE, "gsp");
        gsp.reset()?;
        gsp.set_mailboxes(self.libos.pa as u32, Some((self.libos.pa >> 32) as u32));

        self.booter_load(fw)?;

        gsp.write_os(self.app_version);
        let t0 = sys::uptime_us();
        if !falcon::wait(5_000_000, || gsp.riscv_active()) {
            return Err(alloc::format!("the GSP RISC-V core did not become active (CPUCTL {:#x}, mailboxes {:#x?})", gsp.cpuctl(), gsp.mailboxes()));
        }
        self.note(alloc::format!("GSP RISC-V core active after {} ms", (sys::uptime_us() - t0) / 1000));

        let t0 = sys::uptime_us();
        self.poll(EV_GSP_INIT_DONE, 30_000_000)?;
        self.note(alloc::format!("GSP_INIT_DONE after {} ms", (sys::uptime_us() - t0) / 1000));

        self.get_static_info()?;
        let i = &self.info;
        let lines = [
            alloc::format!("GSP-RM says: {} ({}), frame buffer {} MiB, BAR1 PDE {:#x}, BAR2 PDE {:#x}", i.name, i.short_name, i.fb_length >> 20, i.bar1_pde, i.bar2_pde),
            alloc::format!(
                "    internal client {:#x} device {:#x} subdevice {:#x}; {} FB region(s): {}",
                i.h_client,
                i.h_device,
                i.h_subdevice,
                i.regions.len(),
                i.regions.iter().map(|(b, l, r)| alloc::format!("{b:#x}..{l:#x} (reserved {r:#x})")).collect::<Vec<_>>().join(", ")
            ),
        ];
        for line in lines {
            self.note(line);
        }
        Ok(())
    }

    // ---- RPC ------------------------------------------------------------------------

    fn cmdq_wptr(&self) -> u32 {
        self.shm.read_u32(self.cmdq + 16)
    }
    fn set_cmdq_wptr(&self, v: u32) {
        self.shm.write_u32_volatile(self.cmdq + 16, v)
    }
    /// The GSP's read pointer into the command queue.
    fn cmdq_rptr(&self) -> u32 {
        self.shm.read_u32(self.msgq + 32)
    }
    fn msgq_wptr(&self) -> u32 {
        self.shm.read_u32(self.msgq + 16)
    }
    /// Our read pointer into the message queue.
    fn msgq_rptr(&self) -> u32 {
        self.shm.read_u32(self.cmdq + 32)
    }
    fn set_msgq_rptr(&self, v: u32) {
        self.shm.write_u32_volatile(self.cmdq + 32, v)
    }

    /// Put one RPC in the command queue and ring the doorbell (`r535_gsp_cmdq_push`).
    pub(crate) fn cmdq_push(&mut self, func: u32, payload: &[u8], noseq: bool) -> Result<(), String> {
        let rpc_len = RPC_HDR + payload.len();
        let len = align_up((MSG_HDR + rpc_len) as u64, PAGE) as usize;
        if len > MSG_MAX_PAGES * 4096 {
            return Err(alloc::format!("RPC {func} of {} bytes needs continuation records", payload.len()));
        }
        let mut m = vec![0u8; len];
        put32(&mut m, 36, self.cmdq_seq);
        self.cmdq_seq += 1;
        put32(&mut m, 40, (len / 4096) as u32);
        put32(&mut m, 48, 0x0300_0000);
        put32(&mut m, 52, RPC_SIGNATURE);
        put32(&mut m, 56, rpc_len as u32);
        put32(&mut m, 60, func);
        put32(&mut m, 64, 0xFFFF_FFFF);
        put32(&mut m, 68, 0xFFFF_FFFF);
        let seq = if noseq {
            0
        } else {
            self.rpc_seq += 1;
            self.rpc_seq - 1
        };
        put32(&mut m, 72, seq);
        m[MSG_HDR + RPC_HDR..MSG_HDR + rpc_len].copy_from_slice(payload);
        let csum = m.chunks(8).fold(0u64, |c, w| c ^ u64::from_le_bytes(w.try_into().unwrap()));
        put32(&mut m, 32, (csum >> 32) as u32 ^ csum as u32);

        let cnt = QUEUE_CNT;
        let mut wptr = self.cmdq_wptr();
        let (mut off, mut remaining) = (0usize, len);
        while remaining > 0 {
            let t0 = sys::uptime_us();
            let free = loop {
                let mut f = self.cmdq_rptr() + cnt - wptr - 1;
                if f >= cnt {
                    f -= cnt;
                }
                if f >= 1 {
                    break f;
                }
                if sys::uptime_us() - t0 > 1_000_000 {
                    return Err(String::from("command queue full"));
                }
                sys::yield_now();
            };
            let step = free.min(cnt - wptr) as usize;
            let size = remaining.min(step * 4096);
            let dst = self.cmdq + 4096 + wptr as usize * 4096;
            self.shm.as_mut()[dst..dst + size].copy_from_slice(&m[off..off + size]);
            wptr += size.div_ceil(4096) as u32;
            if wptr == cnt {
                wptr = 0;
            }
            off += size;
            remaining -= size;
        }
        fence(Ordering::SeqCst);
        self.set_cmdq_wptr(wptr);
        fence(Ordering::SeqCst);
        self.bar0.wr32(GSP_BASE + GSP_QUEUE_HEAD, 0);
        Ok(())
    }

    /// Take the next RPC (header + payload) out of the message queue, waiting up to
    /// `timeout_us` for one to appear.
    fn msgq_recv(&mut self, timeout_us: u64) -> Result<Option<Vec<u8>>, String> {
        let cnt = QUEUE_CNT;
        let rptr = self.msgq_rptr();
        let t0 = sys::uptime_us();
        let used = |g: &Gsp| {
            let mut u = g.msgq_wptr() + cnt - rptr;
            if u >= cnt {
                u -= cnt;
            }
            u
        };
        while used(self) < 1 {
            if sys::uptime_us() - t0 > timeout_us {
                return Ok(None);
            }
            sys::yield_now();
        }
        fence(Ordering::SeqCst);
        let base = self.msgq + 4096 + rptr as usize * 4096;
        let rpc_len = self.shm.read_u32(base + MSG_HDR + 8) as usize;
        if !(RPC_HDR..=MSG_MAX_PAGES * 4096 - MSG_HDR).contains(&rpc_len) {
            return Err(alloc::format!("message queue element at {rptr} has rpc length {rpc_len:#x}"));
        }
        let pages = (MSG_HDR + rpc_len).div_ceil(4096) as u32;
        while used(self) < pages {
            if sys::uptime_us() - t0 > timeout_us + 1_000_000 {
                return Err(alloc::format!("message of {pages} pages never completed"));
            }
            sys::yield_now();
        }
        fence(Ordering::SeqCst);
        let mut buf = vec![0u8; rpc_len];
        let first = rpc_len.min((cnt - rptr) as usize * 4096 - MSG_HDR);
        let s = self.shm.as_slice();
        buf[..first].copy_from_slice(&s[base + MSG_HDR..base + MSG_HDR + first]);
        if first < rpc_len {
            let b2 = self.msgq + 4096;
            buf[first..].copy_from_slice(&s[b2..b2 + rpc_len - first]);
        }
        fence(Ordering::SeqCst);
        self.set_msgq_rptr((rptr + pages) % cnt);
        Ok(Some(buf))
    }

    /// Receive until the RPC `want` arrives, handling the firmware's events on the way.
    /// Returns its payload.
    pub(crate) fn poll(&mut self, want: u32, timeout_us: u64) -> Result<Vec<u8>, String> {
        let t0 = sys::uptime_us();
        loop {
            let elapsed = sys::uptime_us() - t0;
            if elapsed > timeout_us {
                return Err(alloc::format!("no {} from the firmware within {} ms", fn_name(want), timeout_us / 1000));
            }
            let Some(rpc) = self.msgq_recv(timeout_us - elapsed)? else { continue };
            let func = get32(&rpc, 12);
            let result = get32(&rpc, 16);
            let payload = &rpc[RPC_HDR..];
            if func == want {
                if result != 0 {
                    return Err(alloc::format!("{} failed: rpc_result {result:#x}", fn_name(want)));
                }
                return Ok(payload.to_vec());
            }
            self.handle_event(func, result, payload)?;
        }
    }

    /// Take whatever events the firmware has queued without waiting for anything.
    pub(crate) fn drain(&mut self) -> Result<(), String> {
        while let Some(rpc) = self.msgq_recv(0)? {
            let func = get32(&rpc, 12);
            let result = get32(&rpc, 16);
            self.handle_event(func, result, &rpc[RPC_HDR..])?;
        }
        Ok(())
    }

    fn handle_event(&mut self, func: u32, result: u32, payload: &[u8]) -> Result<(), String> {
        match func {
            EV_GSP_RUN_CPU_SEQUENCER => {
                let p = payload.to_vec();
                self.run_sequencer(&p)?;
            }
            EV_OS_ERROR_LOG => {
                let t = get32(payload, 0);
                let s = payload.get(12..).unwrap_or(&[]);
                let end = s.iter().position(|&c| c == 0).unwrap_or(s.len().min(256));
                self.note(alloc::format!("firmware error log Xid {t}: {}", String::from_utf8_lossy(&s[..end])));
            }
            EV_MMU_FAULT_QUEUED => self.note(String::from("firmware: MMU fault queued")),
            EV_RC_TRIGGERED => {
                self.rc_count += 1;
                if payload.len() >= 16 {
                    self.note(alloc::format!(
                        "firmware: RC triggered: engine type {:#x} chid {} exception type {} scope {}",
                        get32(payload, 0),
                        get32(payload, 4),
                        get32(payload, 8),
                        get32(payload, 12)
                    ));
                } else {
                    self.note(String::from("firmware: RC triggered"));
                }
            }
            EV_POST_EVENT | EV_UCODE_LIBOS_PRINT | EV_PERF_BRIDGELESS_INFO_UPDATE | EV_GSP_SEND_USER_SHARED_DATA => {}
            FN_CONTINUATION_RECORD => return Err(String::from("unexpected continuation record")),
            other => self.note(alloc::format!("firmware message {} ({} bytes, result {result:#x}) ignored", fn_name(other), payload.len())),
        }
        Ok(())
    }

    /// `GSP_RUN_CPU_SEQUENCER`: register scripts the firmware asks the CPU to run while it
    /// resets and restarts the GSP core (`r535_gsp_msg_run_cpu_sequencer`).
    fn run_sequencer(&mut self, p: &[u8]) -> Result<(), String> {
        let bar0 = self.bar0;
        let gsp = Falcon::new(&bar0, GSP_BASE, "gsp");
        let cmd_index = get32(p, 4) as usize;
        let dw = |i: usize| -> Result<u32, String> { p.get(40 + i * 4..44 + i * 4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).ok_or_else(|| String::from("sequencer command past the message")) };
        let mut save = [0u32; 8];
        let (mut ptr, mut n) = (0usize, 0u32);
        while ptr < cmd_index {
            let op = dw(ptr)?;
            let a = ptr + 1;
            let args = match op {
                0 => 2,
                1 => 3,
                2 => 5,
                3 => 1,
                4 => 2,
                5..=8 => 0,
                other => return Err(alloc::format!("sequencer opcode {other:#x} unknown")),
            };
            ptr += 1 + args;
            n += 1;
            match op {
                0 => bar0.wr32(dw(a)?, dw(a + 1)?),
                1 => {
                    let (addr, mask, val) = (dw(a)?, dw(a + 1)?, dw(a + 2)?);
                    bar0.wr32(addr, (bar0.rd32(addr) & !mask) | val);
                }
                2 => {
                    let (addr, mask, val) = (dw(a)?, dw(a + 1)?, dw(a + 2)?);
                    let timeout = match dw(a + 3)? {
                        0 => 4_000_000,
                        t => t as u64,
                    };
                    bar0.rd32(addr);
                    if !falcon::wait(timeout, || bar0.rd32(addr) & mask == val) {
                        self.note(alloc::format!("sequencer: poll {addr:#x} & {mask:#x} == {val:#x} timed out (reads {:#x})", bar0.rd32(addr)));
                    }
                }
                3 => falcon::delay_us(dw(a)? as u64),
                4 => save[dw(a + 1)? as usize & 7] = bar0.rd32(dw(a)?),
                5 => {
                    gsp.reset()?;
                    gsp.load_prepare();
                }
                6 => gsp.start(),
                7 => {
                    if let Err(e) = gsp.wait_halt(2_000_000) {
                        self.note(alloc::format!("sequencer: {e}"));
                    }
                }
                8 => {
                    gsp.reset()?;
                    gsp.set_mailboxes(self.libos.pa as u32, Some((self.libos.pa >> 32) as u32));
                    let sec2 = Falcon::new(&bar0, SEC2_BASE, "sec2");
                    sec2.start();
                    if !falcon::wait(2_000_000, || bar0.rd32(NV_PGC6_BSI_SECURE_SCRATCH_14) & 0x0400_0000 != 0) {
                        return Err(String::from("sequencer: boot stage 3 handoff did not happen after CORE_RESUME"));
                    }
                    let (m0, _) = sec2.mailboxes();
                    if m0 != 0 {
                        return Err(alloc::format!("sequencer: SEC2 reports {m0:#x} after CORE_RESUME"));
                    }
                    gsp.write_os(self.app_version);
                    if !gsp.riscv_active() {
                        return Err(String::from("sequencer: RISC-V not active after CORE_RESUME"));
                    }
                }
                _ => unreachable!(),
            }
        }
        self.note(alloc::format!("ran a CPU sequencer script of {n} commands"));
        Ok(())
    }

    fn set_system_info(&mut self, bars: &[(u64, u64); 3], bdf: u32) -> Result<(), String> {
        let mut info = vec![0u8; SYSTEM_INFO_SIZE];
        put64(&mut info, 0, bars[0].0); // gpuPhysAddr
        put64(&mut info, 8, bars[1].0); // gpuPhysFbAddr
        put64(&mut info, 16, bars[2].0); // gpuPhysInstAddr
        put64(&mut info, 24, bdf as u64); // nvDomainBusDeviceFunc
        put64(&mut info, 56, 0x7FFF_FFFF_F000); // maxUserVa
        put32(&mut info, 64, 0x8_8000); // pciConfigMirrorBase
        put32(&mut info, 68, 0x1000); // pciConfigMirrorSize
        self.cmdq_push(FN_GSP_SET_SYSTEM_INFO, &info, true)
    }

    fn set_registry(&mut self) -> Result<(), String> {
        const ENTRIES: [(&str, u32); 3] = [("RMSecBusResetEnable", 1), ("RMForcePcieConfigSave", 1), ("RMDevidCheckIgnore", 1)];
        let mut strings = Vec::new();
        let header = 8 + ENTRIES.len() * 16;
        let mut table = vec![0u8; header];
        for (i, (name, value)) in ENTRIES.iter().enumerate() {
            let e = 8 + i * 16;
            put32(&mut table, e, (header + strings.len()) as u32); // nameOffset
            table[e + 4] = 1; // REGISTRY_TABLE_ENTRY_TYPE_DWORD
            put32(&mut table, e + 8, *value);
            put32(&mut table, e + 12, 4);
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
        }
        table.extend_from_slice(&strings);
        let size = table.len() as u32;
        put32(&mut table, 0, size);
        put32(&mut table, 4, ENTRIES.len() as u32);
        self.cmdq_push(FN_SET_REGISTRY, &table, true)
    }

    fn get_static_info(&mut self) -> Result<(), String> {
        self.cmdq_push(FN_GET_GSP_STATIC_INFO, &vec![0u8; STATIC_INFO_SIZE], false)?;
        let p = self.poll(FN_GET_GSP_STATIC_INFO, 10_000_000)?;
        if p.len() < STATIC_INFO_SIZE {
            return Err(alloc::format!("GET_GSP_STATIC_INFO replied {} bytes, expected {STATIC_INFO_SIZE}", p.len()));
        }
        let cstr = |o: usize, n: usize| {
            let s = &p[o..o + n];
            let end = s.iter().position(|&c| c == 0).unwrap_or(n);
            String::from_utf8_lossy(&s[..end]).into_owned()
        };
        let n = get32(&p, 840).min(16) as usize;
        let regions = (0..n).map(|i| (get64(&p, 848 + i * 48), get64(&p, 856 + i * 48), get64(&p, 864 + i * 48))).collect();
        self.info = StaticInfo {
            name: cstr(1820, 64),
            short_name: cstr(1884, 64),
            fb_length: get64(&p, 1752),
            regions,
            bar1_pde: get64(&p, 2088),
            bar2_pde: get64(&p, 2096),
            h_client: get32(&p, 2152),
            h_device: get32(&p, 2156),
            h_subdevice: get32(&p, 2160),
        };
        Ok(())
    }

    // ---- Falcon payloads ----------------------------------------------------------------

    /// FWSEC-FRTS on the GSP falcon through the ACR bootloader (`nvkm_gsp_fwsec_frts`,
    /// `tu102_gsp_fwsec_load_bld`).
    fn fwsec_frts(&mut self, fw: &fw::Set) -> Result<(), String> {
        let f = fw.fwsec.as_ref().map_err(|e| e.clone())?;
        let bl = fw.acr_bl.as_ref().map_err(|e| e.clone())?;
        if f.desc_version != 2 {
            return Err(alloc::format!("FWSEC descriptor v{} needs the PKC signature path (not implemented)", f.desc_version));
        }
        let m = f.dmemmapper.ok_or("FWSEC has no DMEMMAPPER interface")?;
        if f.dmem_phys_base != 0 {
            return Err(alloc::format!("FWSEC DMEM base {:#x}: the bootloader loads DMEM at 0", f.dmem_phys_base));
        }
        // The DMEM image with the FRTS command patched in.
        let mut ucode = f.ucode.clone();
        let dmem = f.dmem_offset as usize;
        let mapper = dmem + m.dmem_base as usize;
        let cmd = dmem + m.cmd_in_offset as usize;
        if ucode.len() < cmd + 44 || ucode.len() < mapper + 48 {
            return Err(String::from("FWSEC DMEMMAPPER command buffer past the DMEM image"));
        }
        put32(&mut ucode, mapper + 44, 0x15); // init_cmd = FRTS
        put32(&mut ucode, cmd, 1); // read_vbios.ver
        put32(&mut ucode, cmd + 4, 24); // .hdr
        put64(&mut ucode, cmd + 8, 0); // .addr
        put32(&mut ucode, cmd + 16, 0); // .size
        put32(&mut ucode, cmd + 20, 2); // .flags
        put32(&mut ucode, cmd + 24, 1); // frts_region.ver
        put32(&mut ucode, cmd + 28, 20); // .hdr
        put32(&mut ucode, cmd + 32, (self.layout.frts_addr >> 12) as u32);
        put32(&mut ucode, cmd + 36, (self.layout.frts_size >> 12) as u32);
        put32(&mut ucode, cmd + 40, 2); // .type = FB

        // The DMA image mirrors the IMEM layout: pad so secure code sits at its IMEM offset.
        let sec_src = f.imem_sec_base.wrapping_sub(f.imem_virt_base);
        let sec_dst = sec_src.wrapping_add(f.imem_phys_base);
        let pad = sec_dst.checked_sub(sec_src).ok_or("FWSEC IMEM physical base below its virtual base")? as usize;
        let mut img = vec![0u8; pad];
        img.extend_from_slice(&ucode);
        let dma = Dma::from_slice(&img)?;

        // flcn_bl_dmem_desc_v2 (packed, 84 bytes).
        let mut desc = vec![0u8; 84];
        put32(&mut desc, 32, 4); // ctx_dma = FALCON_DMAIDX_PHYS_SYS_NCOH
        put64(&mut desc, 36, dma.pa); // code_dma_base
        put32(&mut desc, 44, f.imem_phys_base); // non_sec_code_off
        put32(&mut desc, 48, f.imem_load_size - f.imem_sec_size);
        put32(&mut desc, 52, sec_dst); // sec_code_off
        put32(&mut desc, 56, f.imem_sec_size);
        put32(&mut desc, 60, 0); // code_entry_point
        put64(&mut desc, 64, dma.pa + pad as u64 + f.dmem_offset as u64); // data_dma_base
        put32(&mut desc, 72, f.dmem_load_size);
        // argc, argv = 0

        let bar0 = self.bar0;
        let gsp = Falcon::new(&bar0, GSP_BASE, "gsp");
        gsp.reset()?;
        gsp.load_prepare();
        let limit = gsp.code_limit();
        if (bl.code.len() as u32) > limit {
            return Err(alloc::format!("GSP falcon IMEM is {limit:#x} bytes, smaller than the ACR bootloader"));
        }
        gsp.pio_imem(&bl.code, limit - bl.code.len() as u32, bl.start_tag as u16, false)?;
        gsp.fbif_transcfg(4, 5); // physical, non-coherent system memory
        gsp.pio_dmem(&desc, 0)?;
        let (m0, m1) = gsp.boot(bl.start_tag << 8, 0, None)?;
        if m0 != 0 {
            return Err(alloc::format!("FWSEC-FRTS halted with mailbox0 {m0:#x} mailbox1 {m1:#x}"));
        }
        let err = bar0.rd32(NV_PBUS_SW_SCRATCH_0E) >> 16;
        if err != 0 {
            return Err(alloc::format!("FWSEC-FRTS error {err:#06x}"));
        }
        let (lo, hi) = (bar0.rd32(NV_PFB_PRI_MMU_WPR2_ADDR_LO), bar0.rd32(NV_PFB_PRI_MMU_WPR2_ADDR_HI));
        if hi == 0 {
            return Err(String::from("FWSEC-FRTS ran but WPR2 is not set"));
        }
        self.note(alloc::format!("FWSEC-FRTS done: WPR2 {:#x}..{:#x} (IMEM limit {limit:#x})", ((lo >> 4) as u64) << 12, ((hi >> 4) as u64) << 12));
        Ok(())
    }

    /// `booter_load` on SEC2 with the WPR meta's address (`tu102_gsp_booter_load`).
    fn booter_load(&mut self, fw: &fw::Set) -> Result<(), String> {
        let b = fw.booter_load.as_ref().map_err(|e| e.clone())?;
        let bar0 = self.bar0;
        let sec2 = Falcon::new(&bar0, SEC2_BASE, "sec2");
        let debug = sec2.rd(0x408) & (1 << 20) != 0;
        let mut img = b.img.clone();
        let (loc, n) = (b.patch_loc as usize, b.sig_size as usize);
        if b.sigs.len() < n || img.len() < loc + n {
            return Err(String::from("booter signature does not fit its patch location"));
        }
        img[loc..loc + n].copy_from_slice(&b.sigs[..n]);
        let (nc, ns) = (b.os_code_offset as usize, b.os_code_size as usize);
        let (ac, asz) = (b.app_code_offset as usize, b.app_code_size as usize);
        let (dc, ds) = (b.os_data_offset as usize, b.os_data_size as usize);
        if img.len() < ns + asz || img.len() < dc + ds {
            return Err(String::from("booter load header points past the image"));
        }
        sec2.reset()?;
        sec2.load_prepare();
        sec2.pio_imem(&img[..ns], nc as u32, (nc >> 8) as u16, false)?;
        sec2.pio_imem(&img[ns..ns + asz], ac as u32, (ac >> 8) as u16, true)?;
        sec2.pio_dmem(&img[dc..dc + ds], 0)?;
        let pa = self.wpr_meta.pa;
        let (m0, m1) = sec2.boot(nc as u32, pa as u32, Some((pa >> 32) as u32))?;
        if m0 != 0 {
            return Err(alloc::format!("booter_load halted with mailbox0 {m0:#x} mailbox1 {m1:#x}{}", if debug { " (debug-fused SEC2)" } else { "" }));
        }
        self.note(alloc::format!("booter_load done (SEC2 {}, signature {} bytes)", if debug { "debug" } else { "production" }, n));
        Ok(())
    }
}

fn fn_name(f: u32) -> String {
    match f {
        FN_GET_GSP_STATIC_INFO => String::from("GET_GSP_STATIC_INFO"),
        FN_CONTINUATION_RECORD => String::from("CONTINUATION_RECORD"),
        FN_GSP_SET_SYSTEM_INFO => String::from("GSP_SET_SYSTEM_INFO"),
        FN_SET_REGISTRY => String::from("SET_REGISTRY"),
        EV_GSP_INIT_DONE => String::from("GSP_INIT_DONE"),
        EV_GSP_RUN_CPU_SEQUENCER => String::from("GSP_RUN_CPU_SEQUENCER"),
        EV_POST_EVENT => String::from("POST_EVENT"),
        EV_RC_TRIGGERED => String::from("RC_TRIGGERED"),
        EV_MMU_FAULT_QUEUED => String::from("MMU_FAULT_QUEUED"),
        EV_OS_ERROR_LOG => String::from("OS_ERROR_LOG"),
        EV_UCODE_LIBOS_PRINT => String::from("UCODE_LIBOS_PRINT"),
        EV_PERF_BRIDGELESS_INFO_UPDATE => String::from("PERF_BRIDGELESS_INFO_UPDATE"),
        EV_GSP_SEND_USER_SHARED_DATA => String::from("GSP_SEND_USER_SHARED_DATA"),
        other => alloc::format!("function {other}"),
    }
}
