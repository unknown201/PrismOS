//! `detectd`: object detection on the node's GPU as a service (docs/frigate-gpu.md).
//!
//! It holds the `gpu` capability and offers one thing: a camera frame in, the model's
//! output tensor out (`prism_abi::detect`). The model is the machine's choice, not the
//! caller's: the store object tagged `model onnx detector`. A caller never names a file,
//! holds a GPU address or submits a kernel. linuxd reaches this endpoint only for Linux
//! workloads whose owner may `use service:gpu-detect`.
//!
//! The model is planned and put on the card at the first request, so a node without a
//! GPU or without a model answers with why and costs nothing.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;

use prism_abi::{CapSlot, Rights, detect, gpu, slots};
use prism_commands::detect::Detector;
use prism_commands::llm::model::store;
use prism_detect::plan::{Input, Options};
use prism_rt::{cap, dprintln, ipc, mem, sys};

prism_rt::entry!(main);

/// The store query that names the model.
const MODEL: &str = "model onnx detector";
/// A load that failed is tried again after this long (the model may have been installed).
const RETRY_MS: u64 = 10_000;
const ENODEV: u64 = 19;
const EINVAL: u64 = 22;
const EIO: u64 = 5;

enum State {
    Unloaded,
    Failed { why: String, at: u64 },
    Ready(Box<Detector>),
}

fn load() -> Result<Detector, String> {
    let s = store();
    let ids = s.find(MODEL).map_err(|e| e.msg)?;
    let Some(&id) = ids.first() else { return Err(alloc::format!("no model in the store tagged `{MODEL}`")) };
    if ids.len() > 1 {
        return Err(alloc::format!("{} models are tagged `{MODEL}`; exactly one may be", ids.len()));
    }
    let bytes = s.read_all(id).map_err(|e| e.msg)?;
    // A camera frame as it is: bytes, [H][W][C], scaled to 0..1 on the card.
    let d = Detector::load_with(&bytes, Options { input: Input::Bytes { scale: 1.0 / 255.0 }, ..Options::default() })?;
    dprintln!("detectd: node #{id}: {}", d.summary);
    Ok(d)
}

fn ready(state: &mut State) -> Result<&mut Detector, String> {
    let retry = match state {
        State::Unloaded => true,
        State::Failed { at, .. } => sys::uptime_ms() - *at >= RETRY_MS,
        State::Ready(_) => false,
    };
    if retry {
        *state = match load() {
            Ok(d) => State::Ready(Box::new(d)),
            Err(why) => {
                dprintln!("detectd: {why}");
                State::Failed { why, at: sys::uptime_ms() }
            }
        };
    }
    match state {
        State::Ready(d) => Ok(d),
        State::Failed { why, .. } => Err(why.clone()),
        State::Unloaded => unreachable!(),
    }
}

/// Where the output starts in a caller's frame: the first page after the input.
fn output_at(d: &Detector) -> usize {
    d.input_len().div_ceil(4096) * 4096
}

fn run(d: &mut Detector, frame: CapSlot) -> Result<u64, (u64, &'static str)> {
    let (_, pages) = mem::frame_info(frame).map_err(|_| (EINVAL, "not a frame"))?;
    let (input, at, output) = (d.input_len(), output_at(d), d.output().len());
    if (pages as usize).checked_mul(4096).is_none_or(|bytes| bytes < at + output) {
        return Err((EINVAL, "frame smaller than the input and the output"));
    }
    let va = mem::map_frame(frame, pages, Rights::RW).map_err(|_| (EINVAL, "frame not writable"))?;
    // SAFETY: `pages` pages are mapped read-write at `va` until the unmap below, and the
    // range checked above lies inside them.
    let shared = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, at + output) };
    d.input().copy_from_slice(&shared[..input]);
    let result = d.run();
    if result.is_ok() {
        shared[at..].copy_from_slice(d.output());
    }
    let _ = mem::unmap_from(0, va, pages);
    result.map_err(|e| {
        dprintln!("detectd: {e}");
        (EIO, "the GPU did not complete the frame")
    })
}

/// A decode request handed on to gpud (which checks it), its reply handed back: the
/// caller has no endpoint of gpud's, and this is all of gpud it reaches.
fn decode(msg: &ipc::Reply, frame: Option<CapSlot>) -> ipc::Message<'static> {
    // The request is read before the next message is made: both are in this thread's buffer.
    let (asked, words): (u64, [u64; 6]) = (msg.label(), core::array::from_fn(|i| msg.word(i)));
    let label = match asked {
        detect::DECODE_OPEN => gpu::NVDEC_OPEN,
        detect::DECODE => gpu::NVDEC_PICTURE,
        _ => gpu::NVDEC_CLOSE,
    };
    let mut request = words.iter().fold(ipc::Message::new(label), |m, w| m.word(*w));
    if let (detect::DECODE, Some(frame)) = (asked, frame) {
        request = request.cap(frame);
    }
    let Ok(reply) = request.call(slots::ARG7) else { return ipc::Message::new(ENODEV).bytes(b"no GPU service") };
    if reply.label() != 0 {
        let mut text = [0u8; detect::MAX_BYTES];
        let n = reply.bytes_at(0, &mut text);
        return ipc::Message::new(EIO).bytes(&text[..n]);
    }
    let words: [u64; 7] = core::array::from_fn(|i| reply.word(i));
    words.iter().fold(ipc::Message::new(0), |m, w| m.word(*w))
}

fn main(_arg: u64) {
    let ep = slots::ARG0;
    let mut state = State::Unloaded;
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        let frame = msg.caps().first().copied();
        let reply = if matches!(msg.label(), detect::DECODE_OPEN | detect::DECODE | detect::DECODE_CLOSE) {
            decode(&msg, frame)
        } else {
            serve(&msg, frame, &mut state)
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
        if let Some(f) = frame {
            let _ = cap::delete(f);
        }
    }
}

fn serve(msg: &ipc::Reply, frame: Option<CapSlot>, state: &mut State) -> ipc::Message<'static> {
    {
        match (msg.label(), ready(state)) {
            (detect::INFO | detect::DETECT, Err(why)) => ipc::Message::new(ENODEV).bytes(&why.as_bytes()[..why.len().min(detect::MAX_BYTES)]),
            (detect::INFO, Ok(d)) => {
                let mut m = ipc::Message::new(0).word(detect::VERSION).word(d.input_len() as u64).word(output_at(d) as u64).word(d.output().len() as u64);
                // The model's input as [1, C, H, W] and its output's shape, zero padded.
                for i in 0..4 {
                    m = m.word(d.input_shape.get(i).copied().unwrap_or(0) as u64);
                }
                for i in 0..4 {
                    m = m.word(d.output_shape.get(i).copied().unwrap_or(0) as u64);
                }
                m
            }
            (detect::DETECT, Ok(d)) => match frame.ok_or((EINVAL, "no frame")).and_then(|f| run(d, f)) {
                Ok(us) => ipc::Message::new(0).word(us),
                Err((errno, why)) => ipc::Message::new(errno).bytes(why.as_bytes()),
            },
            _ => ipc::Message::new(EINVAL).bytes(b"unknown request"),
        }
    }
}
