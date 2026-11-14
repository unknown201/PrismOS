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

use prism_abi::gpu;
use prism_detect::plan::{Arg, BLOCK, Loc, Plan};
use prism_detect::{onnx, plan};

use crate::llm::gpu::{Frame, Gpu, Launch};

/// Which launches wait for the one before them.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Waits {
    /// Every launch (what any launch list did before the flags existed).
    All,
    /// Only where the plan says the next launch depends on this run of launches.
    Dependent,
    /// None: wrong results unless the card runs launches in order anyway (a measurement).
    None,
}

pub struct Detector {
    gpu: Gpu,
    launches: Vec<Launch>,
    /// Per launch: the next one does not depend on it (`Plan::independent_of_next`).
    independent: Vec<bool>,
    /// Per launch: kernel name and blocks, for a profile.
    pub steps: Vec<(&'static str, u32)>,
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
        Detector::load_with(model, plan::Options::default())
    }

    /// As `load`, with the planner's choices given (the input must stay floats).
    pub fn load_with(model: &[u8], options: plan::Options) -> Result<Detector, String> {
        let t0 = prism_rt::sys::uptime_ms();
        let plan = plan::plan_with(&onnx::parse(model)?, options)?;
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
        let independent = plan.independent_of_next();
        let steps = plan.steps.iter().map(|s| (s.kernel.name(), s.grid)).collect();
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
            independent,
            steps,
            // The caller's input is the start of the shared region, whatever form it takes.
            input: 0..plan.input_bytes,
            output: bytes_of(&plan, plan.output)?,
            input_shape: plan.values[plan.input].shape.clone(),
            output_shape: plan.values[plan.output].shape.clone(),
            io,
            summary,
        })
    }

    /// The input to fill before `run`: little-endian f32 in ONNX's order, or a frame's
    /// bytes when the plan was made for them (`plan::Input`).
    pub fn input(&mut self) -> &mut [u8] {
        &mut self.io.bytes()[self.input.clone()]
    }

    /// Bytes of the input.
    pub fn input_len(&self) -> usize {
        self.input.len()
    }

    /// The output tensor of the last `run`.
    pub fn output(&self) -> &[u8] {
        &self.io.bytes()[self.output.clone()]
    }

    /// One inference; returns the microseconds the card took.
    pub fn run(&mut self) -> Result<u64, String> {
        self.gpu.launch(&self.launches)
    }

    /// How the following runs are submitted. Returns the launches that still wait.
    pub fn submit_as(&mut self, waits: Waits, keep_caches: bool) -> usize {
        let last = self.launches.len().saturating_sub(1);
        let mut waiting = 0;
        for (i, l) in self.launches.iter_mut().enumerate() {
            let no_wait = i < last && (waits == Waits::None || (waits == Waits::Dependent && self.independent[i]));
            waiting += !no_wait as usize;
            // The first launch of a list always invalidates: its kernel may be new to the card.
            l.flags = if no_wait { gpu::LAUNCH_NO_WAIT } else { 0 } | if keep_caches && i > 0 { gpu::LAUNCH_KEEP_CACHES } else { 0 };
        }
        waiting
    }

    /// Launch `step` alone `times` times in one list (each waiting for the one before):
    /// microseconds for the list. The model's activations are overwritten in place.
    pub fn repeat(&mut self, step: usize, times: usize) -> Result<u64, String> {
        let mut l = self.launches[step].clone();
        l.flags = 0;
        self.gpu.launch(&alloc::vec![l; times])
    }
}

/// The fixed input of `detect check` and of `tools/check_detector.py --pattern`: element i
/// (ONNX's order) from a multiplicative hash, in 0..=1.
pub fn pattern(i: usize) -> f32 {
    (((i as u32).wrapping_mul(2654435761) >> 8) & 0xFFFF) as f32 / 65535.0
}
