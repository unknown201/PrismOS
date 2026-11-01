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

use prism_rt::sys;

use crate::chan::{Rm, mthd, vram_write};
use crate::cubin;
use crate::dma::{Dma, put32};
use crate::gsp::Gsp;
use crate::rm::TURING_COMPUTE_A;

/// The compute class sits on subchannel 1 (SET_OBJECT in `chan.rs`).
const SUBC: u32 = 1;
const SHARED_WINDOW: u64 = 0xFE << 24;
const LOCAL_WINDOW: u64 = 0xFF << 24;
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
        self.fence += 1;
        let fence = self.fence;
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
            let root = Dma::alloc(4096)?;
            let root_va = self.chan.vmm.alloc_va(4096, 4096);
            self.chan.vmm.map(root_va, root.pa, 4096, false, false, false)?;
            let qmd = Dma::alloc(4096)?;
            let qmd_va = self.chan.vmm.alloc_va(4096, 4096);
            self.chan.vmm.map(qmd_va, qmd.pa, 4096, false, false, false)?;
            self.chan.vmm.flush(&g.bar0)?;
            self.root = Some((root, root_va));
            self.qmd = Some((qmd, qmd_va));
        }
        self.compute_ready = true;
        g.note(alloc::format!("compute class configured (shared window {SHARED_WINDOW:#x}, local window {LOCAL_WINDOW:#x}) in {us} us"));
        Ok(())
    }

    /// Put a kernel's code in VRAM and map it.
    pub fn load_kernel(&mut self, g: &mut Gsp, f: &cubin::Function) -> Result<Kernel, String> {
        let bar0 = g.bar0;
        let size = (f.code.len() as u64 + 0xFFF) & !0xFFF;
        let pa = self.vram.alloc(size, 4096)?;
        vram_write(&bar0, pa, &f.code)?;
        let va = self.chan.vmm.alloc_va(size, 4096);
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
    pub fn launch(&mut self, g: &mut Gsp, k: &Kernel, grid: [u32; 3], block: [u32; 3], params: &[&[u8]]) -> Result<u64, String> {
        self.compute_init(g)?;
        if grid.contains(&0) || block.contains(&0) || block.iter().product::<u32>() > 1024 {
            return Err(alloc::format!("kernel {}: grid {grid:?} block {block:?} out of range", k.name));
        }
        if k.slm != 0 || k.crs != 0 {
            return Err(alloc::format!("kernel {} needs local memory (slm {} crs {}), not set up yet", k.name, k.slm, k.crs));
        }
        let (root, root_va) = self.root.as_ref().ok_or("no root buffer")?;
        let (qmd, qmd_va) = self.qmd.as_ref().ok_or("no QMD buffer")?;

        // Constant bank 0: the cubin's initial image, block and grid dimensions, parameters.
        let r = root.as_mut();
        r.fill(0);
        let n = k.cb0.len().min(r.len());
        r[..n].copy_from_slice(&k.cb0[..n]);
        for i in 0..3 {
            put32(r, i * 4, block[i]);
            put32(r, 12 + i * 4, grid[i]);
        }
        for (i, p) in params.iter().enumerate() {
            let info = k.params.iter().find(|q| q.ordinal as usize == i).ok_or_else(|| alloc::format!("kernel {} has no parameter {i}", k.name))?;
            let o = k.params_offset as usize + info.offset as usize;
            let len = p.len().min(info.size as usize);
            if o + len > r.len() {
                return Err(String::from("parameters past constant bank 0"));
            }
            r[o..o + len].copy_from_slice(&p[..len]);
        }

        // QMD v2.2 (field positions from clc3c0qmd.h; identical in Turing's v2.3).
        let mut q = [0u32; 64];
        bits(&mut q, 134, 134, 1); // SM_GLOBAL_CACHING_ENABLE
        for b in 186..=191 {
            bits(&mut q, b, b, 1); // invalidate texture/shader/instruction/constant caches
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
        bits(&mut q, 1055, 1024, *root_va); // CONSTANT_BUFFER_ADDR_LOWER(0)
        bits(&mut q, 1072, 1056, root_va >> 32);
        bits(&mut q, 1087, 1075, (root.len as u64) >> 4); // CONSTANT_BUFFER_SIZE_SHIFTED4(0)
        bits(&mut q, 1567, 1536, k.code_va); // PROGRAM_ADDRESS_LOWER
        bits(&mut q, 1584, 1568, k.code_va >> 32);
        for (i, w) in q.iter().enumerate() {
            qmd.write_u32(i * 4, *w);
        }

        let words = [
            mthd(SUBC, 0x02B4, 1), // SEND_PCAS_A
            (*qmd_va >> 8) as u32,
            mthd(SUBC, 0x02BC, 1), // SEND_SIGNALING_PCAS_B: INVALIDATE | SCHEDULE
            3,
        ];
        self.run_push(g, &words, &alloc::format!("kernel {}", k.name))
    }
}

/// `gpu run`: the kernels of `cuda/hello.cubin` on the card, results checked by the CPU.
pub fn demo(g: &mut Gsp, rm: &mut Rm) -> Result<String, String> {
    let start = g.log.len();
    let bytes = crate::fw::ramdisk_file("cuda/hello.cubin")?;
    let module = cubin::parse(bytes)?;
    g.note(alloc::format!("cuda/hello.cubin ({} bytes): {}", bytes.len(), module.summary()));
    rm.compute_init(g)?;

    // fill(out, n, mul): out[i] = i * mul + 1.
    let f = module.find("fill").ok_or("no kernel 'fill' in the cubin")?;
    let fill = rm.load_kernel(g, f)?;
    let n: u32 = 4096;
    let mul: u32 = 3;
    let out = Dma::alloc(n as usize * 4)?;
    let out_va = rm.chan.vmm.alloc_va(out.len as u64, 4096);
    rm.chan.vmm.map(out_va, out.pa, out.len as u64, false, false, false)?;
    rm.chan.vmm.flush(&g.bar0)?;
    let block = 256;
    let us = rm.launch(g, &fill, [n.div_ceil(block), 1, 1], [block, 1, 1], &[&out_va.to_le_bytes(), &n.to_le_bytes(), &mul.to_le_bytes()])?;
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
    let f = module.find("vadd").ok_or("no kernel 'vadd' in the cubin")?;
    let vadd = rm.load_kernel(g, f)?;
    let m: u32 = 1024;
    let bufs: Vec<(Dma, u64)> = (0..3)
        .map(|_| -> Result<(Dma, u64), String> {
            let d = Dma::alloc(m as usize * 4)?;
            let va = rm.chan.vmm.alloc_va(d.len as u64, 4096);
            rm.chan.vmm.map(va, d.pa, d.len as u64, false, false, false)?;
            Ok((d, va))
        })
        .collect::<Result<_, _>>()?;
    rm.chan.vmm.flush(&g.bar0)?;
    for i in 0..m as usize {
        bufs[0].0.write_u32(i * 4, (i as f32 * 0.5).to_bits());
        bufs[1].0.write_u32(i * 4, (1000.0 - i as f32).to_bits());
    }
    let us = rm.launch(g, &vadd, [m.div_ceil(block), 1, 1], [block, 1, 1], &[&bufs[0].1.to_le_bytes(), &bufs[1].1.to_le_bytes(), &bufs[2].1.to_le_bytes(), &m.to_le_bytes()])?;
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
    let _ = vec![0u8; 0];
    Ok(g.log[start..].into())
}
