//! Stage G4: launch a kernel from a cubin on the compute channel.
//!
//! The launch follows Mesa's NVK (`nvk_cmd_dispatch.c`, `nak/qmd.rs`, `nvk_cubin.c`) for
//! Turing: once per channel the compute class learns where its shared- and local-memory
//! windows sit in the VA space; per launch the CPU writes constant bank 0 (block and grid
//! dimensions at 0, the kernel's parameters at the offset the cubin names) and a Queue
//! Meta Data block (QMD, version 2.2 as NVK uses on Volta and Turing: dimensions, program
//! address, register count, shared memory configuration, constant buffer 0), then pushes
//! `SEND_PCAS_A` with the QMD's address and `SEND_SIGNALING_PCAS_B` (invalidate, schedule),
//! followed by a compute-class report semaphore the CPU waits on.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use alloc::rc::Rc;

use prism_rt::sys;

use crate::chan::{Addr, Rm, mthd, vram_write};
use crate::cubin;
use crate::dma::{Dma, get32, get64, put32};
use crate::gsp::Gsp;
use crate::rm::TURING_COMPUTE_A;

/// Launches per list before the arenas wrap (a detection model is one batch: 260 launches
/// for YOLOv9-s).
const SLOTS: usize = 512;
/// The copy engine answers on subchannel 4: from Volta on the host maps subchannels to
/// engines itself (0 graphics, 1 compute, 4 copy), and a SET_OBJECT of the copy class
/// faults the channel (seen on the 2060), so none is pushed.
const CE_SUBC: u32 = 4;
/// Bytes per LAUNCH_DMA.
const CE_CHUNK: u64 = 1 << 22;

/// One kernel launch: kernel index, grid, block, parameters as little-endian words (the
/// low bytes of each word are the parameter).
pub struct Launch {
    pub kernel: usize,
    pub grid: [u32; 3],
    pub block: [u32; 3],
    pub params: Vec<u64>,
    /// `LAUNCH_NO_WAIT` and `LAUNCH_KEEP_CACHES` of the client's entry.
    pub flags: u32,
}

impl Launch {
    pub fn new(kernel: usize, grid: [u32; 3], block: [u32; 3], params: &[&[u8]]) -> Launch {
        let params = params
            .iter()
            .map(|p| {
                let mut w = [0u8; 8];
                let n = p.len().min(8);
                w[..n].copy_from_slice(&p[..n]);
                u64::from_le_bytes(w)
            })
            .collect();
        Launch { kernel, grid, block, params, flags: 0 }
    }

    /// The client's launch list (`gpu::LAUNCH_LIST` entries).
    pub fn parse_list(b: &[u8], count: usize, kernels: usize) -> Result<Vec<Launch>, String> {
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let e = &b[i * prism_abi::gpu::LAUNCH_ENTRY..(i + 1) * prism_abi::gpu::LAUNCH_ENTRY];
            let kernel = get32(e, 0) as usize;
            if kernel >= kernels {
                return Err(alloc::format!("launch {i}: kernel {kernel} not loaded"));
            }
            let flags = get32(e, 28) & (prism_abi::gpu::LAUNCH_NO_WAIT | prism_abi::gpu::LAUNCH_KEEP_CACHES);
            let n = ((get32(e, 28) & 0xFF) as usize).min(prism_abi::gpu::LAUNCH_MAX_PARAMS);
            out.push(Launch {
                kernel,
                grid: [get32(e, 4), get32(e, 8), get32(e, 12)],
                block: [get32(e, 16), get32(e, 20), get32(e, 24)],
                params: (0..n).map(|p| get64(e, 32 + p * 8)).collect(),
                flags,
            });
        }
        Ok(out)
    }
}

/// The compute class sits on subchannel 1 (SET_OBJECT in `chan.rs`).
const SUBC: u32 = 1;
use crate::mmu::{SHARED_WINDOW, LOCAL_WINDOW};
/// Turing's two shared-memory carveouts, in the QMD's encoding (KiB / 4 + 1).
const SMEM_CONFIG_32K: u64 = 32 / 4 + 1;
const SMEM_CONFIG_64K: u64 = 64 / 4 + 1;

/// Set bits `hi:lo` (QMD "MW" numbering) of a 64-dword block.
fn bits(q: &mut [u32; 64], hi: u32, lo: u32, v: u64) {
    for i in lo..=hi {
        let bit = ((v >> (i - lo)) & 1) as u32;
        let w = &mut q[(i / 32) as usize];
        *w = (*w & !(1 << (i % 32))) | (bit << (i % 32));
    }
}

/// A kernel uploaded to VRAM.
#[allow(dead_code)] // code_pa and params_size are reported, kept for later stages
pub struct Kernel {
    pub name: String,
    pub code_va: u64,
    pub code_pa: u64,
    pub regs: u32,
    pub barriers: u8,
    pub crs: u32,
    pub slm: u32,
    pub smem: u32,
    pub params_offset: u16,
    pub params_size: u16,
    pub params: Vec<cubin::Param>,
    cb0: Vec<u8>,
}

impl Rm {
    /// Push `words` on the channel followed by a compute report semaphore, and wait for it.
    /// Returns the time from doorbell to semaphore in microseconds.
    pub(crate) fn run_push(&mut self, g: &mut Gsp, words: &[u32], what: &str) -> Result<u64, String> {
        self.reap_dma(g)?;
        let fence = self.next_fence()?;
        let sem = self.sem_va + 0x30;
        let mut pb = words.to_vec();
        // WAIT_FOR_IDLE: the report semaphore alone runs ahead of the grids (seen on the
        // 2060: the release landed while blocks were still writing); NVK's compute barrier
        // is the same wait.
        pb.extend([mthd(SUBC, 0x0110, 1), 0]);
        pb.extend([mthd(SUBC, 0x1B00, 4), (sem >> 32) as u32 & 0xFF, sem as u32, fence, 1 << 28]);
        if pb.len() * 4 > self.push.len {
            return Err(alloc::format!("{what}: pushbuffer of {} words does not fit", pb.len()));
        }
        for (i, w) in pb.iter().enumerate() {
            self.push.write_u32(i * 4, *w);
        }
        let bar0 = g.bar0;
        let t0 = sys::uptime_us();
        self.chan.submit(&bar0, self.push_va, pb.len() as u32, self.token);
        self.wait_sem(g, 0x30, fence, 5_000_000, what)?;
        Ok(sys::uptime_us() - t0)
    }

    /// Once per channel: the compute class's memory windows, caches invalidated.
    pub fn compute_init(&mut self, g: &mut Gsp) -> Result<(), String> {
        self.check()?;
        if self.compute_ready {
            return Ok(());
        }
        let words = [
            mthd(SUBC, 0x0000, 1),
            TURING_COMPUTE_A,
            mthd(SUBC, 0x02A0, 2), // SET_SHADER_SHARED_MEMORY_WINDOW_A/B
            (SHARED_WINDOW >> 32) as u32,
            SHARED_WINDOW as u32,
            mthd(SUBC, 0x07B0, 2), // SET_SHADER_LOCAL_MEMORY_WINDOW_A/B
            (LOCAL_WINDOW >> 32) as u32,
            LOCAL_WINDOW as u32,
            mthd(SUBC, 0x0298, 1), // INVALIDATE_SKED_CACHES
            0,
            mthd(SUBC, 0x1424, 1), // INVALIDATE_SAMPLER_CACHE_NO_WFI (all lines)
            0,
            mthd(SUBC, 0x0244, 1), // INVALIDATE_TEXTURE_HEADER_CACHE_NO_WFI
            0,
        ];
        let us = self.run_push(g, &words, "compute init")?;
        if self.root.is_none() {
            // Arenas: SLOTS constant-bank-0 pages and SLOTS 256-byte QMDs.
            let (root, root_va) = self.map_dma(g, SLOTS * 4096)?;
            let (qmd, qmd_va) = self.map_dma(g, SLOTS * 256)?;
            self.root = Some((root, root_va));
            self.qmd = Some((qmd, qmd_va));
        }
        self.compute_ready = true;
        g.note(alloc::format!("compute class configured (shared window {SHARED_WINDOW:#x}, local window {LOCAL_WINDOW:#x}) in {us} us"));
        Ok(())
    }

    /// Put a kernel's code in VRAM and map it.
    pub fn load_kernel(&mut self, g: &mut Gsp, f: &cubin::Function) -> Result<Kernel, String> {
        self.reap_dma(g)?;
        let bar0 = g.bar0;
        let size = crate::address::page_bytes(f.code.len() as u64)?;
        let pa = self.vram.alloc(size, 4096)?;
        vram_write(&bar0, pa, &f.code)?;
        let va = self.chan.vmm.alloc_va(size, 4096)?;
        self.chan.vmm.map(va, pa, size, true, false, false)?;
        self.chan.vmm.flush(&bar0)?;
        g.note(alloc::format!("kernel {}: {} bytes of SASS at VRAM {pa:#x}, VA {va:#x}; {} registers, {} barrier(s), params {} bytes at {:#x}", f.name, f.code.len() - f.func_offset, f.regs, f.barriers, f.params_size, f.params_offset));
        Ok(Kernel {
            name: f.name.clone(),
            code_va: va + f.func_offset as u64,
            code_pa: pa,
            regs: f.regs,
            barriers: f.barriers,
            crs: f.crs,
            slm: f.slm,
            smem: f.smem,
            params_offset: f.params_offset,
            params_size: f.params_size,
            params: f.params.clone(),
            cb0: f.cb0.clone(),
        })
    }

    /// Launch `k` over `grid` blocks of `block` threads with `params` (one byte slice per
    /// parameter, in declaration order). Returns the launch-to-completion time in µs.
    /// Run `list` in order (each launch waits for the previous one) and wait for the end.
    /// Returns the time from doorbell to completion in µs, summed over arena-sized batches.
    pub fn launch_list(&mut self, g: &mut Gsp, list: &[Launch]) -> Result<u64, String> {
        self.compute_init(g)?;
        let roots_va = self.root.as_ref().ok_or("no root arena")?.1;
        let qmds_va = self.qmd.as_ref().ok_or("no QMD arena")?.1;
        let mut total = 0;
        for batch in list.chunks(SLOTS) {
            let mut words = Vec::with_capacity(batch.len() * 6);
            let roots = &self.root.as_ref().unwrap().0;
            let qmds = &self.qmd.as_ref().unwrap().0;
            for (slot, l) in batch.iter().enumerate() {
                let k = &self.kernels[l.kernel];
                if l.grid.contains(&0) || l.block.contains(&0) || l.block.iter().product::<u32>() > 1024 {
                    return Err(alloc::format!("kernel {}: grid {:?} block {:?} out of range", k.name, l.grid, l.block));
                }
                if k.slm != 0 || k.crs != 0 {
                    return Err(alloc::format!("kernel {} needs local memory (slm {} crs {}), not set up yet", k.name, k.slm, k.crs));
                }
                // Constant bank 0: the cubin's image, block and grid dimensions, parameters.
                let r = &mut roots.as_mut()[slot * 4096..(slot + 1) * 4096];
                r.fill(0);
                let n = k.cb0.len().min(r.len());
                r[..n].copy_from_slice(&k.cb0[..n]);
                for i in 0..3 {
                    put32(r, i * 4, l.block[i]);
                    put32(r, 12 + i * 4, l.grid[i]);
                }
                for (i, p) in l.params.iter().enumerate() {
                    let info = k.params.iter().find(|q| q.ordinal as usize == i).ok_or_else(|| alloc::format!("kernel {} has no parameter {i}", k.name))?;
                    let o = k.params_offset as usize + info.offset as usize;
                    let len = (info.size as usize).min(8);
                    if o + len > r.len() {
                        return Err(String::from("parameters past constant bank 0"));
                    }
                    r[o..o + len].copy_from_slice(&p.to_le_bytes()[..len]);
                }
                let root_va = roots_va + slot as u64 * 4096;
                let q = qmd(k, l.grid, l.block, root_va, 4096, l.flags & prism_abi::gpu::LAUNCH_KEEP_CACHES == 0);
                for (i, w) in q.iter().enumerate() {
                    qmds.write_u32(slot * 256 + i * 4, *w);
                }
                let qmd_va = qmds_va + slot as u64 * 256;
                words.extend([
                    mthd(SUBC, 0x02B4, 1), // SEND_PCAS_A
                    (qmd_va >> 8) as u32,
                    mthd(SUBC, 0x02BC, 1), // SEND_SIGNALING_PCAS_B: INVALIDATE | SCHEDULE
                    3,
                ]);
                if l.flags & prism_abi::gpu::LAUNCH_NO_WAIT == 0 {
                    // WAIT_FOR_IDLE: the next launch sees this one's writes.
                    words.extend([mthd(SUBC, 0x0110, 1), 0]);
                }
            }
            total += self.run_push(g, &words, "launch list")?;
        }
        Ok(total)
    }

    /// Copy `len` bytes with the copy engine (either side virtual in the channel's VA
    /// space, or a physical system-memory address). Returns the time in µs.
    pub fn copy(&mut self, g: &mut Gsp, src: Addr, dst: Addr, len: u64) -> Result<u64, String> {
        crate::address::dma_address(src.addr(), len)?;
        crate::address::dma_address(dst.addr(), len)?;
        // Bound command construction before allocating its Vec, even for a malformed
        // privileged request. Each chunk uses ten words, plus at most eight overhead.
        if len.div_ceil(CE_CHUNK) > (self.push.len / 4).saturating_sub(8) as u64 / 10 {
            return Err(String::from("GPU transfer exceeds the pushbuffer capacity"));
        }
        self.compute_init(g)?;
        self.reap_dma(g)?;
        if len == 0 {
            return Ok(0);
        }
        let fence = self.next_fence()?;
        let sem = self.sem_va + 0x40;
        let [sem_upper, sem_lower] = crate::address::dma_address(sem, 4)?;
        let mut words = Vec::new();
        let mut flags = 2 | (1 << 2) | (1 << 7) | (1 << 8); // NON_PIPELINED, FLUSH, PITCH src and dst
        let (mut s, mut d) = (src.addr(), dst.addr());
        if let Addr::Phys(_) = src {
            words.extend([mthd(CE_SUBC, 0x0260, 1), 1]); // SET_SRC_PHYS_MODE: COHERENT_SYSMEM
            flags |= 1 << 12;
        }
        if let Addr::Phys(_) = dst {
            words.extend([mthd(CE_SUBC, 0x0264, 1), 1]);
            flags |= 1 << 13;
        }
        let mut rem = len;
        while rem > 0 {
            let n = rem.min(CE_CHUNK);
            let last = n == rem;
            // NVC5B5 OFFSET_{IN,OUT}_UPPER and SET_SEMAPHORE_A are 17 bits:
            // https://github.com/NVIDIA/open-gpu-doc/blob/master/classes/dma-copy/clc5b5.h
            let [src_upper, src_lower] = crate::address::dma_address(s, n)?;
            let [dst_upper, dst_lower] = crate::address::dma_address(d, n)?;
            words.extend([mthd(CE_SUBC, 0x0400, 4), src_upper, src_lower, dst_upper, dst_lower]);
            words.extend([mthd(CE_SUBC, 0x0418, 2), n as u32, 1]); // LINE_LENGTH_IN, LINE_COUNT
            if last {
                words.extend([mthd(CE_SUBC, 0x0240, 3), sem_upper, sem_lower, fence]);
            }
            words.extend([mthd(CE_SUBC, 0x0300, 1), flags | if last { 1 << 3 } else { 0 }]); // LAUNCH_DMA (+ RELEASE_ONE_WORD_SEMAPHORE)
            s += n;
            d += n;
            rem -= n;
        }
        if words.len() * 4 > self.push.len {
            return Err(alloc::format!("copy of {len} bytes needs {} pushbuffer words", words.len()));
        }
        for (i, w) in words.iter().enumerate() {
            self.push.write_u32(i * 4, *w);
        }
        let bar0 = g.bar0;
        let t0 = sys::uptime_us();
        self.chan.submit(&bar0, self.push_va, words.len() as u32, self.token);
        self.wait_sem(g, 0x40, fence, 10_000_000, "copy engine")?;
        Ok(sys::uptime_us() - t0)
    }
}

/// The QMD v2.2 for one launch (field positions from clc3c0qmd.h; identical in Turing's
/// v2.3).
fn qmd(k: &Kernel, grid: [u32; 3], block: [u32; 3], root_va: u64, root_len: u64, invalidate: bool) -> [u32; 64] {
    {
        let mut q = [0u32; 64];
        bits(&mut q, 134, 134, 1); // SM_GLOBAL_CACHING_ENABLE
        if invalidate {
            for b in 186..=191 {
                bits(&mut q, b, b, 1); // invalidate texture/shader/instruction/constant caches
            }
        }
        bits(&mut q, 378, 378, 1); // API_VISIBLE_CALL_LIMIT_NO_CHECK
        bits(&mut q, 415, 384, grid[0] as u64); // CTA_RASTER_WIDTH
        bits(&mut q, 431, 416, grid[1] as u64);
        bits(&mut q, 463, 448, grid[2] as u64);
        let smem = ((k.smem as u64) + 0xFF) & !0xFF;
        bits(&mut q, 561, 544, smem); // SHARED_MEMORY_SIZE
        bits(&mut q, 568, 562, SMEM_CONFIG_32K); // MIN_SM_CONFIG_SHARED_MEM_SIZE
        bits(&mut q, 575, 569, SMEM_CONFIG_64K); // MAX_SM_CONFIG_SHARED_MEM_SIZE
        bits(&mut q, 579, 576, 2); // QMD_VERSION
        bits(&mut q, 583, 580, 2); // QMD_MAJOR_VERSION
        bits(&mut q, 607, 592, block[0] as u64); // CTA_THREAD_DIMENSION0..2
        bits(&mut q, 623, 608, block[1] as u64);
        bits(&mut q, 639, 624, block[2] as u64);
        bits(&mut q, 640, 640, 1); // CONSTANT_BUFFER_VALID(0)
        bits(&mut q, 656, 648, k.regs.max(1) as u64); // REGISTER_COUNT_V
        bits(&mut q, 663, 657, if smem > 32 * 1024 { SMEM_CONFIG_64K } else { SMEM_CONFIG_32K }); // TARGET_SM_CONFIG_SHARED_MEM_SIZE
        bits(&mut q, 959, 955, k.barriers as u64); // BARRIER_COUNT
        bits(&mut q, 1055, 1024, root_va); // CONSTANT_BUFFER_ADDR_LOWER(0)
        bits(&mut q, 1072, 1056, root_va >> 32);
        bits(&mut q, 1087, 1075, root_len >> 4); // CONSTANT_BUFFER_SIZE_SHIFTED4(0)
        bits(&mut q, 1567, 1536, k.code_va); // PROGRAM_ADDRESS_LOWER
        bits(&mut q, 1584, 1568, k.code_va >> 32);
        q
    }
}

/// `gpu run`: the kernels of `cuda/hello.cubin` on the card, results checked by the CPU.
pub fn demo(g: &mut Gsp, rm: &mut Rm) -> Result<String, String> {
    let start = g.log.len();
    let bytes = crate::fw::ramdisk_file("cuda/hello.cubin")?;
    let module = cubin::parse(bytes)?;
    g.note(alloc::format!("cuda/hello.cubin ({} bytes): {}", bytes.len(), module.summary()));
    drop(module);
    rm.compute_init(g)?;

    // fill(out, n, mul): out[i] = i * mul + 1.
    let fill_i = rm.kernel(g, "hello", "fill")?;
    let n: u32 = 4096;
    let mul: u32 = 3;
    let (out, out_va) = rm.map_dma(g, n as usize * 4)?;
    let block = 256;
    let us = rm.launch_list(g, &[Launch::new(fill_i, [n.div_ceil(block), 1, 1], [block, 1, 1], &[&out_va.to_le_bytes(), &n.to_le_bytes(), &mul.to_le_bytes()])])?;
    let o = out.as_slice();
    let mut bad = 0;
    let mut first_bad = None;
    for i in 0..n as usize {
        let v = u32::from_le_bytes(o[i * 4..i * 4 + 4].try_into().unwrap());
        if v != (i as u32) * mul + 1 {
            bad += 1;
            if first_bad.is_none() {
                first_bad = Some((i, v));
            }
        }
    }
    let sample = (0..4).map(|i| alloc::format!("{}", u32::from_le_bytes(o[i * 4..i * 4 + 4].try_into().unwrap()))).collect::<Vec<_>>().join(" ");
    g.note(alloc::format!(
        "fill: {} blocks x {block} threads over {n} words in {us} us: out[0..4] = {sample}, out[{}] = {}; {}",
        n.div_ceil(block),
        n - 1,
        u32::from_le_bytes(o[(n as usize - 1) * 4..n as usize * 4].try_into().unwrap()),
        if bad == 0 { String::from("all correct") } else { alloc::format!("{bad} WRONG (first at {} = {:#x})", first_bad.unwrap().0, first_bad.unwrap().1) }
    ));
    if bad != 0 {
        return Err(String::from("fill produced wrong values"));
    }

    // vadd(a, b, c, n) on floats.
    let vadd_i = rm.kernel(g, "hello", "vadd")?;
    let m: u32 = 1024;
    let bufs: Vec<(Rc<Dma>, u64)> = (0..3)
        .map(|_| rm.map_dma(g, m as usize * 4))
        .collect::<Result<_, _>>()?;
    for i in 0..m as usize {
        bufs[0].0.write_u32(i * 4, (i as f32 * 0.5).to_bits());
        bufs[1].0.write_u32(i * 4, (1000.0 - i as f32).to_bits());
    }
    let us = rm.launch_list(g, &[Launch::new(vadd_i, [m.div_ceil(block), 1, 1], [block, 1, 1], &[&bufs[0].1.to_le_bytes(), &bufs[1].1.to_le_bytes(), &bufs[2].1.to_le_bytes(), &m.to_le_bytes()])])?;
    let c = bufs[2].0.as_slice();
    let mut bad = 0;
    for i in 0..m as usize {
        let v = f32::from_bits(u32::from_le_bytes(c[i * 4..i * 4 + 4].try_into().unwrap()));
        if v != i as f32 * 0.5 + (1000.0 - i as f32) {
            bad += 1;
        }
    }
    let c0 = f32::from_bits(u32::from_le_bytes(c[0..4].try_into().unwrap()));
    let c9 = f32::from_bits(u32::from_le_bytes(c[9 * 4..10 * 4].try_into().unwrap()));
    g.note(alloc::format!("vadd: {m} floats in {us} us: c[0] = {c0}, c[9] = {c9}; {}", if bad == 0 { String::from("all correct") } else { alloc::format!("{bad} WRONG") }));
    if bad != 0 {
        return Err(String::from("vadd produced wrong values"));
    }
    // Copy engine round trip: 64 MiB system memory -> VRAM -> system memory.
    let (src, _) = rm.map_dma(g, 64 << 20)?;
    let (dst, _) = rm.map_dma(g, 64 << 20)?;
    for i in (0..src.len).step_by(4096) {
        src.write_u32(i, (i as u32).wrapping_mul(2654435761));
    }
    let (vram_va, _) = rm.vram_mapped(g, src.len as u64)?;
    let up = rm.copy(g, Addr::Phys(src.pa), Addr::Virt(vram_va), src.len as u64)?;
    let down = rm.copy(g, Addr::Virt(vram_va), Addr::Phys(dst.pa), src.len as u64)?;
    let same = src.as_slice() == dst.as_slice();
    g.note(alloc::format!(
        "copy engine: {} MiB to VRAM in {up} us ({:.1} GB/s), back in {down} us ({:.1} GB/s): {}",
        src.len >> 20,
        src.len as f64 / up.max(1) as f64 / 1000.0,
        src.len as f64 / down.max(1) as f64 / 1000.0,
        if same { "identical" } else { "DIFFERENT" }
    ));
    if !same {
        return Err(String::from("copy engine round trip corrupted the data"));
    }
    let _ = vec![0u8; 0];
    Ok(g.log[start..].into())
}
