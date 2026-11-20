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
use alloc::vec::Vec;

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

/// The latest picture under a name, per owner (`detect::PICTURE_PUT`, `PICTURE_GET`).
struct Picture {
    owner: u32,
    name: String,
    sequence: u64,
    width: u32,
    height: u32,
    at_ms: u64,
    bytes: Vec<u8>,
}

/// The owner a picture request is for: the capability's badge, or, from the machine's own
/// caller (linuxd, whose capability carries none), the principal it names.
fn owner_of(msg: &ipc::Reply) -> u32 {
    match msg.badge() {
        0 => msg.word(0) as u32,
        badge => prism_abi::auth::principal_of(badge),
    }
}

fn picture_name(msg: &ipc::Reply, words: usize) -> Option<String> {
    let mut buf = [0u8; detect::PICTURE_NAME_MAX + 1];
    let n = msg.bytes_at(words, &mut buf);
    let name = core::str::from_utf8(buf.get(..n)?).ok()?;
    let fine = !name.is_empty() && n <= detect::PICTURE_NAME_MAX && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    fine.then(|| String::from(name))
}

fn pictures(msg: &ipc::Reply, frame: Option<CapSlot>, kept: &mut Vec<Picture>) -> ipc::Message<'static> {
    let refuse = |why: &'static str| ipc::Message::new(EINVAL).bytes(why.as_bytes());
    let put = msg.label() == detect::PICTURE_PUT;
    let owner = owner_of(msg);
    let Some(name) = picture_name(msg, if put { 4 } else { 3 }) else { return refuse("not a picture name") };
    let Some(frame) = frame else { return refuse("no frame") };
    let Ok((_, pages)) = mem::frame_info(frame) else { return refuse("not a frame") };
    let room = pages as usize * 4096;
    let at = kept.iter().position(|p| p.owner == owner && p.name == name);
    if put {
        let (offset, width, height) = (msg.word(1) as usize, msg.word(2) as usize, msg.word(3) as usize);
        let len = width.saturating_mul(height).saturating_mul(3) / 2;
        if width == 0 || height == 0 || width % 2 != 0 || height % 2 != 0 || len > detect::PICTURE_MAX_BYTES || offset.checked_add(len).is_none_or(|end| end > room) {
            return refuse("the picture does not fit its frame");
        }
        if at.is_none() && kept.iter().filter(|p| p.owner == owner).count() >= detect::PICTURES_PER_OWNER {
            return refuse("too many pictures for this owner");
        }
        let Ok(va) = mem::map_frame(frame, pages, Rights::READ) else { return refuse("frame not readable") };
        // SAFETY: `pages` pages are mapped at `va` until the unmap below; the range was
        // checked against them above.
        let source = unsafe { core::slice::from_raw_parts((va as usize + offset) as *const u8, len) };
        let at = at.unwrap_or_else(|| {
            kept.push(Picture { owner, name, sequence: 0, width: 0, height: 0, at_ms: 0, bytes: Vec::new() });
            kept.len() - 1
        });
        let p = &mut kept[at];
        p.bytes.clear();
        p.bytes.extend_from_slice(source);
        let _ = mem::unmap_from(0, va, pages);
        (p.sequence, p.width, p.height, p.at_ms) = (p.sequence + 1, width as u32, height as u32, sys::uptime_ms());
        return ipc::Message::new(0).word(p.sequence);
    }
    let Some(p) = at.map(|i| &kept[i]) else { return ipc::Message::new(0).word(0).word(0).word(0).word(0).word(0) };
    let (has, capacity) = (msg.word(1), (msg.word(2) as usize).min(room));
    let age = sys::uptime_ms().saturating_sub(p.at_ms);
    let mut written = 0;
    if p.sequence != has && p.bytes.len() <= capacity {
        let Ok(va) = mem::map_frame(frame, pages, Rights::RW) else { return refuse("frame not writable") };
        // SAFETY: as above; the picture fits the frame (checked against `capacity`).
        unsafe { core::slice::from_raw_parts_mut(va as *mut u8, p.bytes.len()) }.copy_from_slice(&p.bytes);
        let _ = mem::unmap_from(0, va, pages);
        written = 1;
    }
    ipc::Message::new(0).word(p.sequence).word(written).word(p.width as u64).word(p.height as u64).word(age)
}

fn main(_arg: u64) {
    let ep = slots::ARG0;
    let mut state = State::Unloaded;
    let mut kept: Vec<Picture> = Vec::new();
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        let frame = msg.caps().first().copied();
        let reply = if matches!(msg.label(), detect::DECODE_OPEN | detect::DECODE | detect::DECODE_CLOSE) {
            decode(&msg, frame)
        } else if matches!(msg.label(), detect::PICTURE_PUT | detect::PICTURE_GET) {
            pictures(&msg, frame, &mut kept)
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
