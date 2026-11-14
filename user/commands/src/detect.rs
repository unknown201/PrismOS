//! An object detection model on the GPU (docs/frigate-gpu.md, "A native detector"): an
//! ONNX file planned by `prism-detect` into kernel launches of `cuda/yolo.cubin`, run
//! through `gpud`'s client protocol as one launch list per frame.
//!
//! Constants and activations live in VRAM. The model's input and output are in one frame
//! of system memory mapped into the GPU, so a caller writes the image and reads the result
//! in place.

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use prism_detect::plan::{Arg, BLOCK, Loc, Plan};
use prism_detect::{onnx, plan};

use crate::llm::gpu::{Frame, Gpu, Launch};

pub struct Detector {
    gpu: Gpu,
    launches: Vec<Launch>,
    io: Frame,
    input: Range<usize>,
    output: Range<usize>,
    pub input_shape: Vec<usize>,
    pub output_shape: Vec<usize>,
    /// What was planned and loaded, for a report.
    pub summary: String,
}

fn bytes_of(plan: &Plan, value: usize) -> Result<Range<usize>, String> {
    let v = &plan.values[value];
    let Loc::Io(at) = v.loc else { return Err(String::from("the model's input or output is not in the shared region")) };
    Ok(at as usize..at as usize + v.shape.iter().product::<usize>() * 4)
}

impl Detector {
    /// Plan the ONNX model in `model` and put it on the card.
    pub fn load(model: &[u8]) -> Result<Detector, String> {
        let t0 = prism_rt::sys::uptime_ms();
        let plan = plan::plan(&onnx::parse(model)?)?;
        let planned_ms = prism_rt::sys::uptime_ms() - t0;
        let gpu = Gpu::new();
        let const_bytes = plan.consts.len() as u64;
        let consts = gpu.alloc(const_bytes.max(4096))?;
        if const_bytes > 0 {
            let staging = Gpu::frame(const_bytes)?;
            staging.bytes()[..plan.consts.len()].copy_from_slice(&plan.consts);
            gpu.upload(consts, &staging, 0, const_bytes)?;
        }
        let act = gpu.alloc(plan.act_bytes)?;
        let mut io = Gpu::frame(plan.io_bytes)?;
        let io_va = gpu.map(&mut io)?;
        let mut kernels: Vec<(plan::Kernel, u32)> = Vec::new();
        let mut launches = Vec::with_capacity(plan.steps.len());
        for s in &plan.steps {
            let kernel = match kernels.iter().find(|k| k.0 == s.kernel) {
                Some(k) => k.1,
                None => {
                    let index = gpu.kernel("yolo", s.kernel.name())?.0;
                    kernels.push((s.kernel, index));
                    index
                }
            };
            let params: Vec<u64> = s
                .args
                .iter()
                .map(|a| match *a {
                    Arg::At(Loc::Const(o)) => consts + o,
                    Arg::At(Loc::Act(o)) => act + o,
                    Arg::At(Loc::Io(o)) => io_va + o,
                    Arg::Imm(v) => v,
                })
                .collect();
            launches.push(Launch::new(kernel, [s.grid, 1, 1], [BLOCK, 1, 1], &params));
        }
        let summary = alloc::format!(
            "{} launches of {} kernels; {} KiB of constants and {} KiB of activations in VRAM, {} KiB shared; planned in {planned_ms} ms, loaded in {} ms",
            launches.len(),
            kernels.len(),
            const_bytes >> 10,
            plan.act_bytes >> 10,
            plan.io_bytes >> 10,
            prism_rt::sys::uptime_ms() - t0
        );
        Ok(Detector {
            gpu,
            launches,
            input: bytes_of(&plan, plan.input)?,
            output: bytes_of(&plan, plan.output)?,
            input_shape: plan.values[plan.input].shape.clone(),
            output_shape: plan.values[plan.output].shape.clone(),
            io,
            summary,
        })
    }

    /// The input tensor (little-endian f32, ONNX's order), to fill before `run`.
    pub fn input(&mut self) -> &mut [u8] {
        &mut self.io.bytes()[self.input.clone()]
    }

    /// The output tensor of the last `run`.
    pub fn output(&self) -> &[u8] {
        &self.io.bytes()[self.output.clone()]
    }

    /// One inference; returns the microseconds the card took.
    pub fn run(&mut self) -> Result<u64, String> {
        self.gpu.launch(&self.launches)
    }
}

/// The fixed input of `detect check` and of `tools/check_detector.py --pattern`: element i
/// (ONNX's order) from a multiplicative hash, in 0..=1.
pub fn pattern(i: usize) -> f32 {
    (((i as u32).wrapping_mul(2654435761) >> 8) & 0xFFFF) as f32 / 65535.0
}
