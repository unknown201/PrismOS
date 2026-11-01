//! `gpu render`: images from the card (a ray tracer and a triangle rasteriser benchmark),
//! handed back to the client as a frame of BGRX pixels, bottom-up, ready to be a 32-bit BMP.

use alloc::string::String;
use alloc::vec::Vec;

use prism_rt::sys;

use crate::chan::Rm;
use crate::compute::Kernel;
use crate::cubin;
use crate::dma::{Dma, put32};
use crate::gsp::Gsp;

/// What a render leaves behind: the image (kept alive for the client's mapping) and the
/// report.
pub struct Image {
    pub pixels: Dma,
    pub width: u32,
    pub height: u32,
    pub report: String,
}

/// Kernels from `cuda/render.cubin`, loaded on first use.
fn kernel(g: &mut Gsp, rm: &mut Rm, name: &str) -> Result<usize, String> {
    if let Some(i) = rm.kernels.iter().position(|k| k.name == name) {
        return Ok(i);
    }
    let bytes = crate::fw::ramdisk_file("cuda/render.cubin")?;
    let module = cubin::parse(bytes)?;
    let f = module.find(name).ok_or_else(|| alloc::format!("no kernel {name} in cuda/render.cubin"))?;
    let k = rm.load_kernel(g, f)?;
    rm.kernels.push(k);
    Ok(rm.kernels.len() - 1)
}

/// A system-memory buffer mapped into the channel's VA space.
fn mapped(g: &mut Gsp, rm: &mut Rm, bytes: usize) -> Result<(Dma, u64), String> {
    let d = Dma::alloc(bytes)?;
    let va = rm.chan.vmm.alloc_va(d.len as u64, 4096);
    rm.chan.vmm.map(va, d.pa, d.len as u64, false, false, false)?;
    rm.chan.vmm.flush(&g.bar0)?;
    Ok((d, va))
}

fn launch(g: &mut Gsp, rm: &mut Rm, ki: usize, grid: [u32; 3], block: [u32; 3], params: &[&[u8]]) -> Result<u64, String> {
    let k: *const Kernel = &rm.kernels[ki];
    // SAFETY: kernels are only appended while no launch borrows them.
    let k = unsafe { &*k };
    rm.launch(g, k, grid, block, params)
}

/// Deterministic pseudo-random words for the benchmark scenes.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) as u32
    }
    fn unit(&mut self) -> f32 {
        (self.next() & 0xFFFFFF) as f32 / 16777216.0
    }
}

pub fn raytrace(g: &mut Gsp, rm: &mut Rm, w: u32, h: u32, frame: u32) -> Result<Image, String> {
    let start = g.log.len();
    let ki = kernel(g, rm, "raytrace")?;
    let (img, img_va) = mapped(g, rm, (w * h * 4) as usize)?;
    // Spheres: cx cy cz r, colour, reflectivity (32 bytes each).
    let scene: [[f32; 8]; 4] = [
        [0.0, 0.0, 1.0, 1.0, 0.95, 0.95, 0.95, 0.75],
        [-2.2, -0.4, 0.3, 0.6, 0.9, 0.2, 0.15, 0.1],
        [2.0, -0.5, 0.2, 0.5, 0.15, 0.4, 0.95, 0.1],
        [0.9, -0.7, -1.2, 0.3, 0.95, 0.8, 0.1, 0.3],
    ];
    let (spheres, spheres_va) = mapped(g, rm, scene.len() * 32)?;
    for (i, s) in scene.iter().enumerate() {
        for (j, v) in s.iter().enumerate() {
            spheres.write_u32(i * 32 + j * 4, v.to_bits());
        }
    }
    let n = scene.len() as u32;
    let block = [16, 16, 1];
    let grid = [w.div_ceil(16), h.div_ceil(16), 1];
    let us = launch(g, rm, ki, grid, block, &[&img_va.to_le_bytes(), &w.to_le_bytes(), &h.to_le_bytes(), &spheres_va.to_le_bytes(), &n.to_le_bytes(), &frame.to_le_bytes()])?;
    let px = img.read_u32((h as usize / 2) * w as usize * 4 + (w as usize / 2) * 4);
    g.note(alloc::format!(
        "raytrace {w}x{h} frame {frame}: {} spheres, {}x{} blocks of 256 threads, 4 samples/pixel, {} bounces max: {us} us ({:.1} Mpixel/s); centre pixel {px:#08x}",
        n,
        grid[0],
        grid[1],
        4,
        (w as f64 * h as f64) / us.max(1) as f64
    ));
    drop(spheres);
    Ok(Image { pixels: img, width: w, height: h, report: g.log[start..].into() })
}

pub fn triangles(g: &mut Gsp, rm: &mut Rm, w: u32, h: u32, max_tris: u32) -> Result<Image, String> {
    let start = g.log.len();
    let (clear, raster, resolve) = (kernel(g, rm, "tri_clear")?, kernel(g, rm, "tri_raster")?, kernel(g, rm, "tri_resolve")?);
    let npix = w * h;
    let (img, img_va) = mapped(g, rm, npix as usize * 4)?;
    // Depth buffer in VRAM: the atomics stay on the card.
    let zbuf_bytes = (npix as u64 * 8 + 0xFFF) & !0xFFF;
    let zbuf_pa = rm.vram.alloc(zbuf_bytes, 4096)?;
    let zbuf_va = rm.chan.vmm.alloc_va(zbuf_bytes, 4096);
    rm.chan.vmm.map(zbuf_va, zbuf_pa, zbuf_bytes, true, false, false)?;
    rm.chan.vmm.flush(&g.bar0)?;

    // Triangles: random screen-space triangles with sides of 4..48 pixels (40 bytes each).
    let max_tris = max_tris.clamp(1, 1 << 20);
    let (tris, tris_va) = mapped(g, rm, max_tris as usize * 40)?;
    {
        let t = tris.as_mut();
        let mut rng = Lcg(0x5eed_1234_abcd);
        for i in 0..max_tris as usize {
            let o = i * 40;
            let cx = rng.unit() * w as f32;
            let cy = rng.unit() * h as f32;
            let z = rng.unit();
            let col = rng.next() & 0x00FF_FFFF;
            for v in 0..3 {
                let s = 4.0 + 44.0 * rng.unit();
                let a = rng.unit() * core::f32::consts::TAU;
                let (sn, cs) = sin_cos(a);
                put32(t, o + v * 12, (cx + s * cs).to_bits());
                put32(t, o + v * 12 + 4, (cy + s * sn).to_bits());
                put32(t, o + v * 12 + 8, z.to_bits());
            }
            put32(t, o + 36, col);
        }
    }
    let background = 0x0020_2030u32;
    let mut lines = Vec::new();
    let mut n = 1000u32;
    while n <= max_tris {
        let t0 = sys::uptime_us();
        launch(g, rm, clear, [npix.div_ceil(256), 1, 1], [256, 1, 1], &[&zbuf_va.to_le_bytes(), &npix.to_le_bytes()])?;
        let us = launch(g, rm, raster, [n.div_ceil(128), 1, 1], [128, 1, 1], &[&zbuf_va.to_le_bytes(), &w.to_le_bytes(), &h.to_le_bytes(), &tris_va.to_le_bytes(), &n.to_le_bytes()])?;
        launch(g, rm, resolve, [npix.div_ceil(256), 1, 1], [256, 1, 1], &[&img_va.to_le_bytes(), &zbuf_va.to_le_bytes(), &npix.to_le_bytes(), &background.to_le_bytes()])?;
        let total = sys::uptime_us() - t0;
        lines.push(alloc::format!("{n}: {us}us {:.1}Mtri/s ({total}us total)", n as f64 / us.max(1) as f64));
        if n >= max_tris {
            break;
        }
        n = (n * 10).min(max_tris);
    }
    g.note(alloc::format!("triangles {w}x{h}, depth buffer in VRAM {zbuf_pa:#x}: {}", lines.join("; ")));
    drop(tris);
    Ok(Image { pixels: img, width: w, height: h, report: g.log[start..].into() })
}

/// sin and cos without libm: a short Taylor series after range reduction.
fn sin_cos(a: f32) -> (f32, f32) {
    let mut x = a % core::f32::consts::TAU;
    if x > core::f32::consts::PI {
        x -= core::f32::consts::TAU;
    }
    let x2 = x * x;
    let s = x * (1.0 - x2 / 6.0 * (1.0 - x2 / 20.0 * (1.0 - x2 / 42.0 * (1.0 - x2 / 72.0))));
    let c = 1.0 - x2 / 2.0 * (1.0 - x2 / 12.0 * (1.0 - x2 / 30.0 * (1.0 - x2 / 56.0)));
    (s, c)
}
