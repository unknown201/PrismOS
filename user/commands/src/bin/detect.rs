//! `detect`: an object detection model on the node's GPU (docs/frigate-gpu.md).
//!
//!   detect check <url|model-name> [<reference url>] [<runs>]
//!   detect profile <url|model-name> [<reference url>]
//!   detect decode <h264 url> [<nv12 reference url>] [setobject]
//!
//! Loads an ONNX model (from the store, or over HTTP, stored on the way as `llm` does),
//! plans it, runs it on a fixed input and reports the time per inference. With a reference
//! (the raw f32 output `tools/check_detector.py --pattern --reference` wrote from ONNX
//! Runtime for the same input) the output is compared with it. `profile` says where a
//! frame's time goes on this card, for each way the planner can thread the convolutions:
//! the whole list, then each launch on its own.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use prism_commands::detect::{Detector, Waits, pattern};
use prism_commands::llm::gpu::Gpu;
use prism_commands::llm::http::Stream;
use prism_commands::llm::model::read_whole;
use prism_commands::{Console, cprint};
use prism_detect::plan::Options;
use prism_rt::sys;

prism_rt::entry!(main);

const USAGE: &str = "usage: detect check <url|model-name> [<reference url>] [<runs>]\r\n       detect profile <url|model-name> [<reference url>]\r\n       detect decode <h264 url> [<nv12 reference url>] [setobject]\r\n";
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

/// The largest difference between the output and the reference, relative to its range.
fn error(d: &Detector, want: &[u8]) -> f32 {
    let (mut worst, mut range) = (0f32, 1f32);
    for (got, want) in floats(d.output()).zip(floats(want)) {
        let diff = (got - want).abs();
        // A value that is not finite is as wrong as can be.
        worst = if diff.is_finite() { worst.max(diff) } else { f32::MAX };
        range = range.max(want.abs());
    }
    worst / range
}

fn profile(con: &Console, model: &str, reference: Option<&str>) -> Result<(), String> {
    let bytes = read_whole(model, "onnx", |note| con.write(&alloc::format!("{note}\r\n")))?;
    let want = match reference {
        Some(url) => Some(fetch(url)?),
        None => None,
    };
    // How convolutions are threaded: positions per thread, and how short a thread's sum
    // may get before it stops being split among lanes (the last: never split).
    for (positions, min_products) in [(1, 32), (1, 128), (1, 512), (1, usize::MAX), (4, 32), (4, 128), (4, 512), (4, usize::MAX)] {
        let mut d = Detector::load_with(&bytes, Options { positions, min_products, ..Options::default() })?;
        for (i, v) in d.input().as_chunks_mut::<4>().0.iter_mut().enumerate() {
            *v = pattern(i).to_le_bytes();
        }
        let split = if min_products == usize::MAX { String::from("never split") } else { alloc::format!("split down to {min_products} products") };
        cprint!(con, "{positions} position(s) per thread, {split}:\r\n");
        // The whole frame as every list was submitted so far, then with no waits and the
        // caches kept (the card ran the launches in order on 2026-11-14).
        const RUNS: u64 = 20;
        for (waits, keep) in [(Waits::All, false), (Waits::None, true)] {
            d.submit_as(waits, keep);
            let (mut sum, mut best) = (0, u64::MAX);
            for _ in 0..RUNS {
                let us = d.run()?;
                sum += us;
                best = best.min(us);
            }
            let verdict = match &want {
                Some(w) if w.len() == d.output().len() => alloc::format!("; against the reference {:.2e}", error(&d, w)),
                _ => String::new(),
            };
            cprint!(con, "  waits {waits:?}: {:.2} ms per frame (best {:.2}){verdict}\r\n", sum as f64 / RUNS as f64 / 1000.0, best as f64 / 1000.0);
        }
        d.submit_as(Waits::All, false);
        // Each launch on its own, repeated in one list.
        const TIMES: usize = 16;
        let mut each: Vec<(u64, usize)> = Vec::new();
        for step in 0..d.steps.len() {
            each.push((d.repeat(step, TIMES)? / TIMES as u64, step));
        }
        let convolutions: u64 = each.iter().filter(|e| d.steps[e.1].0.starts_with("conv")).map(|e| e.0).sum();
        let total: u64 = each.iter().map(|e| e.0).sum();
        each.sort_by_key(|e| core::cmp::Reverse(e.0));
        let slowest: Vec<String> = each.iter().take(5).map(|&(us, step)| alloc::format!("#{step} {us} us")).collect();
        cprint!(con, "  launch by launch {:.2} ms, {:.2} ms of it convolutions; slowest {}\r\n", total as f64 / 1000.0, convolutions as f64 / 1000.0, slowest.join(", "));
    }
    Ok(())
}

/// GPU video decode (docs/frigate-gpu.md): the pictures of an H.264 stream decoded by the
/// card's video decoder, compared one by one with the same pictures as FFmpeg decodes them
/// (`ffmpeg -i clip.h264 -pix_fmt nv12 -f rawvideo clip.nv12`; for a stream with no B
/// pictures, whose decoding order is its display order).
fn decode(con: &Console, stream_url: &str, reference_url: Option<&str>, set_object: bool) -> Result<(), String> {
    use prism_abi::{gpu, slots};
    use prism_rt::ipc;
    let stream = fetch(stream_url)?;
    let want = match reference_url {
        Some(url) => Some(fetch(url)?),
        None => None,
    };
    let input = Gpu::frame(stream.len() as u64)?;
    input.bytes()[..stream.len()].copy_from_slice(&stream);
    // Room for one 1920x1088 picture when there is no reference to size it by.
    let output = Gpu::frame(want.as_ref().map_or(1920 * 1088 * 3 / 2, |w| w.len()) as u64)?;
    let r = ipc::Message::new(gpu::NVDEC_DECODE).word(stream.len() as u64).word(set_object as u64).cap(input.cap).cap(output.cap).call(slots::ARG7).map_err(|e| alloc::format!("gpud: {e:?}"))?;
    let mut text = [0u8; 400];
    if r.label() != 0 {
        let n = r.bytes_at(0, &mut text);
        return Err(String::from(core::str::from_utf8(&text[..n]).unwrap_or("?")));
    }
    let (width, height, count) = (r.word(0) as usize, r.word(1) as usize, r.word(2) as usize);
    let n = r.bytes_at(3, &mut text);
    cprint!(con, "{}\r\n", core::str::from_utf8(&text[..n]).unwrap_or("?"));
    let bytes = width * height * 3 / 2;
    let Some(want) = want else { return Ok(()) };
    if want.len() < count * bytes {
        return Err(alloc::format!("the reference is {} bytes, {count} pictures are {}", want.len(), count * bytes));
    }
    // Per picture: samples that differ, and the largest difference. FFmpeg's pictures are
    // in display order; with B pictures a decoded picture is looked for among them all.
    let (mut wrong, mut moved, mut lines) = (0, 0, Vec::new());
    for (i, got) in output.bytes()[..count * bytes].chunks(bytes).enumerate() {
        if got == &want[i * bytes..(i + 1) * bytes] {
            continue;
        }
        if want.chunks_exact(bytes).any(|w| w == got) {
            moved += 1;
            continue;
        }
        let (mut different, mut worst) = (0usize, 0u8);
        for (a, b) in got.iter().zip(&want[i * bytes..]) {
            let d = a.abs_diff(*b);
            different += (d != 0) as usize;
            worst = worst.max(d);
        }
        wrong += 1;
        if lines.len() < 8 {
            lines.push(alloc::format!("{i}: {different} differ (largest {worst})"));
        }
    }
    if moved != 0 {
        cprint!(con, "{moved} pictures are FFmpeg's at another place in display order\r\n");
    }
    cprint!(con, "against FFmpeg's {count} pictures of {width}x{height}: {}\r\n", if wrong == 0 { String::from("IDENTICAL") } else { alloc::format!("{wrong} DIFFERENT; picture {}", lines.join(", ")) });
    if wrong != 0 {
        return Err(String::from("decoded pictures differ from the reference"));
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
        ["profile", model, rest @ ..] if rest.len() <= 1 => profile(&con, model, rest.first().copied()),
        ["decode", stream, rest @ ..] if rest.len() <= 2 => decode(&con, stream, rest.iter().copied().find(|a| *a != "setobject"), rest.contains(&"setobject")),
        _ => {
            con.write(USAGE);
            Ok(())
        }
    };
    if let Err(e) = r {
        cprint!(&con, "detect: {e}\r\n");
    }
}
