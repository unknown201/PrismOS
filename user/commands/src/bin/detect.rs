//! `detect`: an object detection model on the node's GPU (docs/frigate-gpu.md).
//!
//!   detect check <url|model-name> [<reference url>] [<runs>]
//!
//! Loads an ONNX model (from the store, or over HTTP, stored on the way as `llm` does),
//! plans it, runs it on a fixed input and reports the time per inference. With a reference
//! (the raw f32 output `tools/check_detector.py --pattern --reference` wrote from ONNX
//! Runtime for the same input) the output is compared with it.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use prism_commands::detect::{Detector, pattern};
use prism_commands::llm::gpu::Gpu;
use prism_commands::llm::http::Stream;
use prism_commands::llm::model::read_whole;
use prism_commands::{Console, cprint};
use prism_rt::sys;

prism_rt::entry!(main);

const USAGE: &str = "usage: detect check <url|model-name> [<reference url>] [<runs>]\r\n";
/// Largest relative error against the reference that passes (the kernels sum in a
/// different order than the reference does).
const TOLERANCE: f32 = 2e-3;

fn fetch(url: &str) -> Result<Vec<u8>, String> {
    let mut s = Stream::get(url)?;
    let frame = Gpu::frame(1 << 20)?;
    let mut out = Vec::new();
    loop {
        let n = s.read_into(frame.cap, frame.bytes(), 0, 1 << 20)?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&frame.bytes()[..n]);
    }
}

fn floats(b: &[u8]) -> impl Iterator<Item = f32> + '_ {
    b.as_chunks::<4>().0.iter().map(|c| f32::from_le_bytes(*c))
}

fn check(con: &Console, model: &str, reference: Option<&str>, runs: u32) -> Result<(), String> {
    let bytes = read_whole(model, "onnx", |note| con.write(&alloc::format!("{note}\r\n")))?;
    let mut d = Detector::load(&bytes)?;
    drop(bytes);
    cprint!(con, "{}\r\n", d.summary);
    for (i, v) in d.input().as_chunks_mut::<4>().0.iter_mut().enumerate() {
        *v = pattern(i).to_le_bytes();
    }
    let (mut gpu_min, mut gpu_sum, mut wall_min, mut wall_sum) = (u64::MAX, 0, u64::MAX, 0);
    for _ in 0..runs {
        let t0 = sys::uptime_us();
        let us = d.run()?;
        let wall = sys::uptime_us() - t0;
        gpu_min = gpu_min.min(us);
        gpu_sum += us;
        wall_min = wall_min.min(wall);
        wall_sum += wall;
    }
    let ms = |us: u64| us as f64 / 1000.0;
    cprint!(
        con,
        "input {:?}, output {:?}; {runs} inferences: {:.2} ms each on the GPU (best {:.2}), {:.2} ms each as the caller sees it (best {:.2})\r\n",
        d.input_shape,
        d.output_shape,
        ms(gpu_sum) / runs as f64,
        ms(gpu_min),
        ms(wall_sum) / runs as f64,
        ms(wall_min)
    );
    let (mut sum, mut max, mut bad) = (0f64, f32::MIN, 0usize);
    for v in floats(d.output()) {
        sum += v as f64;
        max = max.max(v);
        bad += !v.is_finite() as usize;
    }
    cprint!(con, "output: sum {sum:.3}, largest {max:.3}, {bad} not finite\r\n");
    if bad != 0 {
        return Err(String::from("the output has values that are not finite"));
    }
    let Some(url) = reference else { return Ok(()) };
    let want = fetch(url)?;
    if want.len() != d.output().len() {
        return Err(alloc::format!("the reference is {} bytes, the output {}", want.len(), d.output().len()));
    }
    let (mut worst, mut range) = (0f32, 1f32);
    for (got, want) in floats(d.output()).zip(floats(&want)) {
        worst = worst.max((got - want).abs());
        range = range.max(want.abs());
    }
    let error = worst / range;
    cprint!(con, "reference: largest difference {worst:.4} of a range of {range:.1} ({error:.2e}): {}\r\n", if error <= TOLERANCE { "PASS" } else { "FAIL" });
    if error > TOLERANCE {
        return Err(String::from("the output differs from the reference"));
    }
    Ok(())
}

fn main(_arg: u64) {
    let con = Console::new();
    let args = prism_commands::args();
    let all: Vec<&str> = args.split_whitespace().collect();
    let r = match all.as_slice() {
        ["check", model, rest @ ..] if rest.len() <= 2 => {
            let runs = rest.iter().find_map(|s| s.parse::<u32>().ok()).unwrap_or(50).clamp(1, 10_000);
            check(&con, model, rest.iter().copied().find(|s| s.parse::<u32>().is_err()), runs)
        }
        _ => {
            con.write(USAGE);
            Ok(())
        }
    };
    if let Err(e) = r {
        cprint!(&con, "detect: {e}\r\n");
    }
}
