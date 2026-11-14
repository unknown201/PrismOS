//! The planner: an ONNX detection graph becomes a constant blob, an activation arena and a
//! list of kernel launches (`gpu/kernels/yolo.cu`). All shapes are static, so every address
//! and every grid is decided here; the kernels carry no shape logic and need no stack.
//!
//! What the launches may touch is decided here too: each argument is an offset into the
//! constant blob or the activation arena, and the planner sizes both from the shapes it
//! checked. A model cannot make a kernel read or write outside the two regions.
//!
//! Images (`[1, C, H, W]` values) are stored channels-last: element (c, y, x) is at
//! `(y * W + x) * stride + off + c`, where `stride` is the channel count of the buffer the
//! image lives in. A convolution's channel loop is then contiguous, a `Split` along the
//! channels is a view, and a value that feeds a `Concat` is computed straight into the
//! concatenated buffer. Everything else (the box-decoding head) is in ONNX's own order.
//!
//! Supported: Conv (square kernel, symmetric padding, groups, no dilation) with a fused
//! SiLU, Sigmoid, Add/Sub/Mul/Div (equal shapes or a broadcast constant), Concat, Split,
//! MaxPool/AveragePool, Resize (nearest, integer scale), Reshape, Transpose, Softmax.
//! That is YOLOv9 as Frigate's `yolo-generic` export writes it. Batch size is 1.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::onnx::{self, Model, Node, Result};

/// Threads per block of every launch.
pub const BLOCK: u32 = 256;
/// Output channels one convolution thread computes (the weights are laid out for it).
pub const OC_TILE: usize = 4;
/// A convolution thread sums at least this many products before the sum over input
/// channels is split further among the lanes of its warp.
pub const MIN_PRODUCTS: usize = 32;
/// Largest tensor and largest region the planner accepts.
pub const MAX_ELEMENTS: usize = 1 << 26;
pub const MAX_REGION: u64 = 1 << 30;
const ALIGN: u64 = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kernel {
    Conv,
    Conv4,
    Unary,
    Binary,
    Gather,
    Transpose,
    Softmax,
    Pool,
    Upsample,
    ToImage,
    ToPlain,
    ImageU8,
}

impl Kernel {
    pub const ALL: [Kernel; 12] = [Kernel::Conv, Kernel::Conv4, Kernel::Unary, Kernel::Binary, Kernel::Gather, Kernel::Transpose, Kernel::Softmax, Kernel::Pool, Kernel::Upsample, Kernel::ToImage, Kernel::ToPlain, Kernel::ImageU8];

    /// The function's name in `cuda/yolo.cubin`.
    pub fn name(self) -> &'static str {
        match self {
            Kernel::Conv => "conv",
            Kernel::Conv4 => "conv4",
            Kernel::Unary => "unary",
            Kernel::Binary => "binary",
            Kernel::Gather => "gather",
            Kernel::Transpose => "transpose",
            Kernel::Softmax => "softmax",
            Kernel::Pool => "pool",
            Kernel::Upsample => "upsample",
            Kernel::ToImage => "to_image",
            Kernel::ToPlain => "to_plain",
            Kernel::ImageU8 => "image_u8",
        }
    }
}

pub const UNARY_SIGMOID: u64 = 0;
pub const UNARY_SILU: u64 = 1;
pub const POOL_MAX: u64 = 0;
pub const POOL_AVG: u64 = 1;

/// Where a tensor lives: a byte offset into the constant blob, the activation arena, or the
/// input/output region (the model's input and output: memory the caller shares with the card).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loc {
    Const(u64),
    Act(u64),
    Io(u64),
}

impl Loc {
    fn offset(self) -> u64 {
        match self {
            Loc::Const(o) | Loc::Act(o) | Loc::Io(o) => o,
        }
    }

    fn plus(self, bytes: u64) -> Loc {
        match self {
            Loc::Const(o) => Loc::Const(o + bytes),
            Loc::Act(o) => Loc::Act(o + bytes),
            Loc::Io(o) => Loc::Io(o + bytes),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arg {
    At(Loc),
    Imm(u64),
}

#[derive(Clone, Debug)]
pub struct Step {
    pub kernel: Kernel,
    /// Blocks of `BLOCK` threads.
    pub grid: u32,
    pub args: Vec<Arg>,
    /// The ONNX node this launch computes.
    pub node: usize,
}

impl Step {
    /// What the launch touches: (argument, floats from that address, written), as
    /// gpu/kernels/yolo.cu reads and writes for these parameters. Argument 0 is the
    /// destination. A strided destination counts whole, from its first to its last float.
    pub fn reach(&self) -> Vec<(usize, u64, bool)> {
        let a: Vec<u64> = self.args.iter().map(|a| if let Arg::Imm(v) = a { *v } else { 0 }).collect();
        let (low, high) = (|v: u64| v & 0xFFFF_FFFF, |v: u64| v >> 32);
        let reach: Vec<u64> = match self.kernel {
            Kernel::Conv | Kernel::Conv4 => {
                let (icg, positions_in, oc, positions_out, cfg) = (a[4], a[5] * a[6], a[7], a[8] * a[9], a[10]);
                let (k, groups, quads) = (cfg & 0xff, cfg >> 48, oc.div_ceil(4));
                vec![(positions_out - 1) * high(a[11]) + oc, (positions_in - 1) * low(a[11]) + icg * groups, quads * k * k * icg * 4, quads * 4]
            }
            Kernel::Unary => vec![(a[2] / a[4] - 1) * a[5] + a[4], a[2]],
            Kernel::Binary => vec![(a[3] / a[5] - 1) * a[6] + a[5], a[3], a[3]],
            Kernel::Gather => vec![(a[2] - 1) * a[4] + a[5] + a[3], (a[2] - 1) * a[6] + a[7] + a[3]],
            Kernel::Transpose | Kernel::Softmax => {
                let n = a[2..if self.kernel == Kernel::Softmax { 5 } else { 6 }].iter().product();
                vec![n, n]
            }
            Kernel::Pool => vec![(a[5] * a[6] - 1) * high(a[8]) + a[2], (a[3] * a[4] - 1) * low(a[8]) + a[2]],
            Kernel::Upsample => vec![(a[3] * a[5] * a[4] * a[5] - 1) * high(a[6]) + a[2], (a[3] * a[4] - 1) * low(a[6]) + a[2]],
            Kernel::ToImage => vec![(a[3] - 1) * a[4] + a[2], a[2] * a[3]],
            Kernel::ToPlain => vec![a[2] * a[3], (a[3] - 1) * a[4] + a[2]],
            Kernel::ImageU8 => vec![a[2], a[2].div_ceil(4)],
        };
        reach.into_iter().enumerate().map(|(i, floats)| (i, floats, i == 0)).collect()
    }

    /// The byte ranges the launch reads and writes: (region, start, end, written).
    fn ranges(&self) -> Vec<(u8, u64, u64, bool)> {
        self.reach()
            .into_iter()
            .filter_map(|(arg, floats, written)| match self.args[arg] {
                Arg::At(Loc::Const(o)) => Some((0, o, o + floats * 4, written)),
                Arg::At(Loc::Act(o)) => Some((1, o, o + floats * 4, written)),
                Arg::At(Loc::Io(o)) => Some((2, o, o + floats * 4, written)),
                Arg::Imm(_) => None,
            })
            .collect()
    }
}

impl Plan {
    /// For each step, whether the next step may run without waiting for it: the steps are
    /// cut into runs in which no launch writes what another reads or writes.
    pub fn independent_of_next(&self) -> Vec<bool> {
        let mut out = alloc::vec![false; self.steps.len()];
        let mut run: Vec<(u8, u64, u64, bool)> = Vec::new();
        for (i, s) in self.steps.iter().enumerate() {
            let mine = s.ranges();
            let clash = mine.iter().any(|a| run.iter().any(|b| a.0 == b.0 && a.1 < b.2 && b.1 < a.2 && (a.3 || b.3)));
            if clash {
                run.clear();
            } else if i > 0 {
                out[i - 1] = true;
            }
            run.extend(mine);
        }
        out
    }
}

/// A named value of the graph the plan computes (for checking a layer against a reference).
#[derive(Clone, Debug)]
pub struct Value {
    pub name: String,
    pub loc: Loc,
    pub shape: Vec<usize>,
    /// Channels-last storage: (floats per position, this value's first channel).
    pub image: Option<(usize, usize)>,
}

/// How the caller supplies the model's input.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Input {
    /// Little-endian f32 in ONNX's order (`[1, C, H, W]`).
    Floats,
    /// One byte per value, `[H, W, C]` (a camera frame as Frigate holds it); each becomes
    /// `byte * scale` (1/255 for a model that expects 0..1).
    Bytes { scale: f32 },
}

/// Choices that change how fast a plan runs, not what it computes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Options {
    pub input: Input,
    /// A convolution thread sums at least this many products per output before the sum
    /// over input channels is split further among the lanes of its warp. Small values
    /// suit a card with idle cores; a card that is busy throughout wants no split.
    pub min_products: usize,
    /// Output positions a convolution thread computes (1 or 4): with 4 each weight is
    /// loaded once for four positions. On the RTX 2060 (2026-11-14) 4 with the default
    /// split takes 10.1 ms a frame, 1 takes 20.5 ms; without the split 28.8 and 15.0 ms.
    pub positions: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options { input: Input::Floats, min_products: MIN_PRODUCTS, positions: 4 }
    }
}

#[derive(Debug)]
pub struct Plan {
    /// Constants as little-endian f32, to be placed at one address.
    pub consts: Vec<u8>,
    /// Bytes of the activation arena.
    pub act_bytes: u64,
    /// Bytes of the input/output region.
    pub io_bytes: u64,
    pub steps: Vec<Step>,
    pub values: Vec<Value>,
    /// Bytes the caller writes at the start of the input/output region before a run.
    pub input_bytes: usize,
    /// Indices into `values`.
    pub input: usize,
    pub output: usize,
}

#[derive(Clone, PartialEq)]
struct T {
    loc: Loc,
    shape: Vec<usize>,
    image: Option<(usize, usize)>,
}

impl T {
    fn plain(loc: Loc, shape: Vec<usize>) -> T {
        T { loc, shape, image: None }
    }

    /// The address a kernel is given: an image's first channel is folded in.
    fn at(&self) -> Arg {
        Arg::At(self.loc.plus(self.image.map_or(0, |(_, off)| off as u64 * 4)))
    }

    /// Floats per position (an image), or 0.
    fn stride(&self) -> usize {
        self.image.map_or(0, |(stride, _)| stride)
    }

    /// An image that fills its buffer: element order is position, then channel.
    fn packed(&self) -> bool {
        self.image == Some((self.shape[1], 0))
    }
}

fn pair(low: usize, high: usize) -> Arg {
    Arg::Imm(low as u64 | (high as u64) << 32)
}

fn elements(shape: &[usize]) -> Result<usize> {
    let mut n = 1usize;
    for &d in shape {
        n = n.checked_mul(d).filter(|&n| n <= MAX_ELEMENTS).ok_or("tensor too large")?;
    }
    if n == 0 {
        return Err(String::from("empty tensor"));
    }
    Ok(n)
}

fn imm(v: usize) -> Arg {
    Arg::Imm(v as u64)
}

struct Planner<'m, 'a> {
    model: &'m Model<'a>,
    init: BTreeMap<&'a str, usize>,
    /// The first pass only infers shapes: no constants are laid out.
    dry: bool,
    /// From the first pass: the shape of every value.
    shapes: BTreeMap<&'a str, Vec<usize>>,
    /// Values computed inside a Concat's buffer: (the Concat's node, first channel).
    place: BTreeMap<&'a str, (usize, usize)>,
    /// The buffers of those Concats: (location, channels).
    joined: BTreeMap<usize, (Loc, usize)>,
    consts: Vec<u8>,
    act_bytes: u64,
    io_bytes: u64,
    /// The model's output: computed in the input/output region.
    result: &'a str,
    options: Options,
    steps: Vec<Step>,
    values: Vec<Value>,
    by_name: BTreeMap<&'a str, T>,
    node: usize,
}

impl<'m, 'a> Planner<'m, 'a> {
    fn new(model: &'m Model<'a>, init: BTreeMap<&'a str, usize>, shapes: BTreeMap<&'a str, Vec<usize>>, place: BTreeMap<&'a str, (usize, usize)>, result: &'a str, options: Options, dry: bool) -> Self {
        Planner { model, init, dry, shapes, place, joined: BTreeMap::new(), consts: Vec::new(), act_bytes: 0, io_bytes: 0, result, options, steps: Vec::new(), values: Vec::new(), by_name: BTreeMap::new(), node: 0 }
    }

    fn fail<X>(&self, why: &str) -> Result<X> {
        let n = &self.model.nodes[self.node];
        Err(alloc::format!("node {} ({} {}): {why}", self.node, n.op, n.name))
    }

    fn alloc_act(&mut self, floats: usize) -> Result<Loc> {
        if floats == 0 || floats > MAX_ELEMENTS {
            return Err(String::from("tensor too large"));
        }
        let at = self.act_bytes;
        self.act_bytes = (at + floats as u64 * 4).div_ceil(ALIGN) * ALIGN;
        if self.act_bytes > MAX_REGION {
            return Err(String::from("activations exceed the arena limit"));
        }
        Ok(Loc::Act(at))
    }

    fn alloc_io(&mut self, floats: usize) -> Result<Loc> {
        if floats == 0 || floats > MAX_ELEMENTS {
            return Err(String::from("tensor too large"));
        }
        let at = self.io_bytes;
        self.io_bytes = (at + floats as u64 * 4).div_ceil(ALIGN) * ALIGN;
        Ok(Loc::Io(at))
    }

    fn add_const(&mut self, floats: usize, fill: impl FnOnce(&mut [f32])) -> Result<Loc> {
        let at = (self.consts.len() as u64).div_ceil(ALIGN) * ALIGN;
        if floats > MAX_ELEMENTS || at + floats as u64 * 4 > MAX_REGION {
            return Err(String::from("constants exceed the region limit"));
        }
        if !self.dry {
            let mut data = vec![0f32; floats];
            fill(&mut data);
            self.consts.resize(at as usize, 0);
            for v in &data {
                self.consts.extend_from_slice(&v.to_le_bytes());
            }
        }
        Ok(Loc::Const(at))
    }

    fn define(&mut self, name: &'a str, t: T) {
        self.values.push(Value { name: String::from(name), loc: t.loc, shape: t.shape.clone(), image: t.image });
        self.by_name.insert(name, t);
    }

    /// A new value in ONNX's element order.
    fn output(&mut self, name: &'a str, shape: Vec<usize>) -> Result<T> {
        let floats = elements(&shape)?;
        let t = T::plain(if name == self.result { self.alloc_io(floats)? } else { self.alloc_act(floats)? }, shape);
        self.define(name, t.clone());
        Ok(t)
    }

    /// A new image that is not a named value (a conversion's result).
    fn scratch_image(&mut self, c: usize, h: usize, w: usize) -> Result<T> {
        Ok(T { loc: self.alloc_act(elements(&[h, w, c])?)?, shape: vec![1, c, h, w], image: Some((c, 0)) })
    }

    /// A new image value: in the buffer of the Concat it feeds, or on its own.
    fn output_image(&mut self, name: &'a str, c: usize, h: usize, w: usize) -> Result<T> {
        let t = match self.place.get(name).copied() {
            Some((concat, first)) => {
                let out = self.model.nodes[concat].outputs[0];
                let Some(&[1, total, jh, jw]) = self.shapes.get(out).map(|s| &s[..]) else { return self.fail("concatenation of unknown shape") };
                if (jh, jw) != (h, w) || first + c > total {
                    return self.fail("value does not fit the concatenation it feeds");
                }
                let loc = match self.joined.get(&concat) {
                    Some(&(loc, _)) => loc,
                    None => {
                        let loc = self.alloc_act(elements(&[h, w, total])?)?;
                        self.joined.insert(concat, (loc, total));
                        loc
                    }
                };
                T { loc, shape: vec![1, c, h, w], image: Some((total, first)) }
            }
            None => self.scratch_image(c, h, w)?,
        };
        self.define(name, t.clone());
        Ok(t)
    }

    fn tensor(&self, name: &str) -> Result<T> {
        match self.by_name.get(name) {
            Some(t) => Ok(t.clone()),
            None if self.init.contains_key(name) => self.fail(&alloc::format!("constant {name} used where a computed tensor is expected")),
            None => self.fail(&alloc::format!("input {name} is not computed before this node")),
        }
    }

    /// `[1, C, H, W]` of a value that can be an image.
    fn chw(&self, t: &T) -> Result<(usize, usize, usize)> {
        match t.shape[..] {
            [1, c, h, w] => Ok((c, h, w)),
            _ => self.fail("expected a [1, C, H, W] tensor"),
        }
    }

    /// The value as an image (converted when it is stored in ONNX's order).
    fn image(&mut self, name: &str) -> Result<T> {
        let t = self.tensor(name)?;
        if t.image.is_some() {
            return Ok(t);
        }
        let (c, h, w) = self.chw(&t)?;
        let y = self.scratch_image(c, h, w)?;
        self.push(Kernel::ToImage, c * h * w, vec![y.at(), t.at(), imm(c), imm(h * w), imm(c)]);
        Ok(y)
    }

    /// The value in ONNX's element order (converted when it is an image).
    fn plain(&mut self, name: &str) -> Result<T> {
        let t = self.tensor(name)?;
        if t.image.is_none() {
            return Ok(t);
        }
        let (c, h, w) = self.chw(&t)?;
        let y = T::plain(self.alloc_act(c * h * w)?, t.shape.clone());
        self.push(Kernel::ToPlain, c * h * w, vec![y.at(), t.at(), imm(c), imm(h * w), imm(t.stride())]);
        Ok(y)
    }

    /// An image that fills its own buffer (copied out of a wider one when it is a view).
    fn pack(&mut self, t: T) -> Result<T> {
        if t.packed() {
            return Ok(t);
        }
        let (c, h, w) = self.chw(&t)?;
        let y = self.scratch_image(c, h, w)?;
        self.push(Kernel::Gather, h * w * c, vec![y.at(), t.at(), imm(h * w), imm(c), imm(c), imm(0), imm(t.stride()), imm(0)]);
        Ok(y)
    }

    fn initializer(&self, name: &str) -> Result<&'m onnx::Tensor<'a>> {
        match self.init.get(name) {
            Some(&i) => Ok(&self.model.initializers[i]),
            None => self.fail(&alloc::format!("{name} must be a constant")),
        }
    }

    fn push(&mut self, kernel: Kernel, threads: usize, args: Vec<Arg>) {
        debug_assert!(args.len() <= 12 && threads <= u32::MAX as usize);
        self.steps.push(Step { kernel, grid: (threads as u32).div_ceil(BLOCK), args, node: self.node });
    }

    /// The square kernel, stride and padding of a convolution or a pool.
    fn window(&self, n: &Node, kernel: Option<usize>) -> Result<(usize, usize, usize)> {
        let pair = |name: &str, default: i64| -> Result<usize> {
            match n.ints(name)? {
                None => Ok(default as usize),
                Some(v) if !v.is_empty() && v.iter().all(|&x| x == v[0] && (0..=255).contains(&x)) => Ok(v[0] as usize),
                Some(_) => Err(alloc::format!("{name} must be the same small value in every direction")),
            }
        };
        if n.str("auto_pad", "NOTSET")? != "NOTSET" || pair("dilations", 1)? != 1 || n.int("ceil_mode", 0)? != 0 {
            return self.fail("auto_pad, dilation and ceil_mode are not supported");
        }
        let k = match (n.ints("kernel_shape")?, kernel) {
            (Some(_), _) => pair("kernel_shape", 0)?,
            (None, Some(k)) => k,
            (None, None) => return self.fail("no kernel_shape"),
        };
        let (stride, pad) = (pair("strides", 1)?, pair("pads", 0)?);
        if k == 0 || stride == 0 || pad >= k {
            return self.fail("kernel, stride or padding out of range");
        }
        Ok((k, stride, pad))
    }

    fn conv(&mut self, n: &Node<'a>, out_name: &'a str, silu: bool) -> Result<()> {
        let x = self.image(n.inputs[0])?;
        let (c, h, w) = self.chw(&x)?;
        let wt = self.initializer(n.inputs.get(1).copied().unwrap_or(""))?;
        let [oc, icg, kh, kw] = wt.dims[..] else { return self.fail("weights are not [OC, IC/groups, K, K]") };
        let groups = n.int("group", 1)?;
        if oc <= 0 || icg <= 0 || kh != kw || kh <= 0 || !(1..=0xFFFF).contains(&groups) {
            return self.fail("kernel must be square, with at most 65535 groups");
        }
        let (oc, icg, groups) = (oc as usize, icg as usize, groups as usize);
        let (k, stride, pad) = self.window(n, Some(kh as usize))?;
        if k != kh as usize || icg.checked_mul(groups) != Some(c) || oc % groups != 0 {
            return self.fail("weights do not match the input channels and groups");
        }
        if groups > 1 && (oc / groups) % OC_TILE != 0 {
            return self.fail("grouped convolution needs a multiple of four output channels per group");
        }
        if h + 2 * pad < k || w + 2 * pad < k {
            return self.fail("input smaller than the kernel");
        }
        let (oh, ow) = ((h + 2 * pad - k) / stride + 1, (w + 2 * pad - k) / stride + 1);
        if wt.elements()? != elements(&[oc, icg, k, k])? {
            return self.fail("weights of the wrong size");
        }
        // Weights for one thread's four output channels side by side, the input channel
        // innermost: [oc / 4][ky][kx][ic][4], zero for channels past the last.
        let quads = oc.div_ceil(OC_TILE);
        let src = if self.dry { Vec::new() } else { wt.floats()? };
        let weights = self.add_const(elements(&[quads, k * k, icg, OC_TILE])?, |laid| {
            for o in 0..oc {
                for i in 0..icg {
                    for s in 0..k * k {
                        laid[(((o / OC_TILE) * k * k + s) * icg + i) * OC_TILE + o % OC_TILE] = src[(o * icg + i) * k * k + s];
                    }
                }
            }
        })?;
        let bias_values = match n.inputs.get(2).filter(|b| !b.is_empty()) {
            Some(b) => {
                let b = self.initializer(b)?;
                if b.dims != [oc as i64] {
                    return self.fail("bias does not match the output channels");
                }
                if self.dry { Vec::new() } else { b.floats()? }
            }
            None => Vec::new(),
        };
        let bias = self.add_const(quads * OC_TILE, |b| b[..bias_values.len()].copy_from_slice(&bias_values))?;
        // Four input channels per load when every address involved is 16-byte aligned.
        let (x_stride, x_off) = x.image.unwrap();
        let aligned = icg % 4 == 0 && x_stride % 4 == 0 && x_off % 4 == 0;
        // The sum over input channels is split among 2^split lanes of a warp while each
        // lane still has a worthwhile run of whole (vector) steps.
        let mut split = 0;
        while split < 5 && icg % (2 << split) == 0 && (!aligned || (icg >> (split + 1)) % 4 == 0) && (icg >> (split + 1)) * k * k >= self.options.min_products {
            split += 1;
        }
        let y = self.output_image(out_name, oc, oh, ow)?;
        let cfg = k as u64 | (stride as u64) << 8 | (pad as u64) << 16 | (silu as u64) << 24 | (split as u64) << 32 | (aligned as u64) << 40 | (groups as u64) << 48;
        let (kernel, tiles) = if self.options.positions == 4 { (Kernel::Conv4, oh * ow.div_ceil(4)) } else { (Kernel::Conv, oh * ow) };
        self.push(
            kernel,
            (quads * tiles) << split,
            vec![y.at(), x.at(), Arg::At(weights), Arg::At(bias), imm(icg), imm(h), imm(w), imm(oc), imm(oh), imm(ow), Arg::Imm(cfg), pair(x_stride, y.stride())],
        );
        Ok(())
    }

    fn pool(&mut self, n: &Node<'a>, mode: u64) -> Result<()> {
        let x = self.image(n.inputs[0])?;
        let (c, h, w) = self.chw(&x)?;
        let (k, stride, pad) = self.window(n, None)?;
        if mode == POOL_AVG && pad != 0 {
            return self.fail("padded average pooling is not supported");
        }
        if h + 2 * pad < k || w + 2 * pad < k {
            return self.fail("input smaller than the window");
        }
        let (oh, ow) = ((h + 2 * pad - k) / stride + 1, (w + 2 * pad - k) / stride + 1);
        let y = self.output_image(n.outputs[0], c, oh, ow)?;
        let cfg = k as u64 | (stride as u64) << 8 | (pad as u64) << 16 | mode << 24;
        self.push(Kernel::Pool, c * oh * ow, vec![y.at(), x.at(), imm(c), imm(h), imm(w), imm(oh), imm(ow), Arg::Imm(cfg), pair(x.stride(), y.stride())]);
        Ok(())
    }

    fn resize(&mut self, n: &Node<'a>) -> Result<()> {
        let x = self.image(n.inputs[0])?;
        let (c, h, w) = self.chw(&x)?;
        if n.str("mode", "nearest")? != "nearest" || n.str("coordinate_transformation_mode", "half_pixel")? != "asymmetric" || n.str("nearest_mode", "round_prefer_floor")? != "floor" {
            return self.fail("only nearest, asymmetric, floor resizing is supported");
        }
        let scales = self.initializer(n.inputs.get(2).copied().unwrap_or(""))?.floats()?;
        let [1.0, 1.0, sy, sx] = scales[..] else { return self.fail("scales must be [1, 1, s, s]") };
        let s = sy as usize;
        if sy != sx || s as f32 != sy || !(1..=8).contains(&s) {
            return self.fail("scale must be a small integer");
        }
        let y = self.output_image(n.outputs[0], c, h * s, w * s)?;
        self.push(Kernel::Upsample, elements(&[c, h * s, w * s])?, vec![y.at(), x.at(), imm(c), imm(h), imm(w), imm(s), pair(x.stride(), y.stride())]);
        Ok(())
    }

    fn axis(&self, n: &Node, default: i64, rank: usize) -> Result<usize> {
        let a = n.int("axis", default)?;
        let a = if a < 0 { a + rank as i64 } else { a };
        if a < 0 || a as usize >= rank {
            return self.fail("axis out of range");
        }
        Ok(a as usize)
    }

    /// A constant broadcast to `shape`, stored as an image when `image`.
    fn broadcast(&mut self, name: &str, shape: &[usize], image: bool) -> Result<T> {
        let c = self.initializer(name)?;
        if c.dims.len() > shape.len() || c.dims.iter().rev().zip(shape.iter().rev()).any(|(&d, &s)| d != s as i64 && d != 1) {
            return self.fail("constant does not broadcast to the other operand");
        }
        let dims: Vec<usize> = c.dims.iter().map(|&d| d as usize).collect();
        let data = if self.dry { Vec::new() } else { c.floats()? };
        let count = elements(shape)?;
        let lead = shape.len() - dims.len();
        let loc = self.add_const(count, |out| {
            for (i, o) in out.iter_mut().enumerate() {
                // Output element i in storage order, as an index in ONNX's order.
                let logical = match (image, shape) {
                    (true, &[_, c, h, w]) => (i % c) * h * w + i / c,
                    _ => i,
                };
                // The constant's element: its coordinate where the constant has that
                // dimension, 0 where the constant has 1.
                let (mut rem, mut src, mut stride) = (logical, 0, 1);
                for d in (0..shape.len()).rev() {
                    let coord = rem % shape[d];
                    rem /= shape[d];
                    if d >= lead {
                        let cd = dims[d - lead];
                        src += (if cd == 1 { 0 } else { coord }) * stride;
                        stride *= cd;
                    }
                }
                *o = data[src];
            }
        })?;
        Ok(T { loc, shape: shape.to_vec(), image: image.then(|| (shape[1], 0)) })
    }

    /// An elementwise result shaped and stored like `like`: (value, channels, stride).
    fn elementwise_output(&mut self, name: &'a str, like: &T) -> Result<(T, usize, usize)> {
        let count = elements(&like.shape)?;
        Ok(match like.image {
            Some(_) => {
                let (c, h, w) = self.chw(like)?;
                let y = self.output_image(name, c, h, w)?;
                let stride = y.stride();
                (y, c, stride)
            }
            None => (self.output(name, like.shape.clone())?, count, count),
        })
    }

    fn binary(&mut self, n: &Node<'a>, op: u64) -> Result<()> {
        let [a, b] = n.inputs[..] else { return self.fail("expected two inputs") };
        let computed: Vec<T> = [a, b].iter().filter(|x| self.by_name.contains_key(*x)).map(|x| self.tensor(x)).collect::<Result<_>>()?;
        let Some(first) = computed.first() else { return self.fail("both operands are constants") };
        if computed.iter().any(|t| t.shape != first.shape) {
            return self.fail("operands of different shapes (only constants broadcast)");
        }
        // Images stay images unless one operand is not one.
        let image = computed.iter().all(|t| t.image.is_some());
        let shape = first.shape.clone();
        let mut operands = Vec::new();
        for name in [a, b] {
            operands.push(if !self.by_name.contains_key(name) {
                self.broadcast(name, &shape, image)?
            } else if image {
                let t = self.tensor(name)?;
                self.pack(t)?
            } else {
                self.plain(name)?
            });
        }
        let count = elements(&shape)?;
        let (y, c, stride) = self.elementwise_output(n.outputs[0], &operands[0])?;
        self.push(Kernel::Binary, count, vec![y.at(), operands[0].at(), operands[1].at(), imm(count), Arg::Imm(op), imm(c), imm(stride)]);
        Ok(())
    }

    fn unary(&mut self, input: &str, output: &'a str, op: u64) -> Result<()> {
        let x = self.tensor(input)?;
        let x = if x.image.is_some() { self.pack(x)? } else { x };
        let count = elements(&x.shape)?;
        let (y, c, stride) = self.elementwise_output(output, &x)?;
        self.push(Kernel::Unary, count, vec![y.at(), x.at(), imm(count), Arg::Imm(op), imm(c), imm(stride)]);
        Ok(())
    }

    fn concat(&mut self, n: &Node<'a>) -> Result<()> {
        let inputs: Vec<T> = n.inputs.iter().map(|i| self.tensor(i)).collect::<Result<_>>()?;
        let first = &inputs[0];
        let rank = first.shape.len();
        let axis = self.axis(n, 1, rank)?;
        let mut shape = first.shape.clone();
        shape[axis] = 0;
        for t in &inputs {
            if t.shape.len() != rank || (0..rank).any(|d| d != axis && t.shape[d] != first.shape[d]) {
                return self.fail("inputs differ outside the concatenation axis");
            }
            shape[axis] += t.shape[axis];
        }
        elements(&shape)?;
        if let ([1, total, h, w], 1, true) = (&shape[..], axis, inputs.iter().any(|t| t.image.is_some())) {
            // Along the channels of images: inputs computed in this node's buffer are
            // already where they belong, the others are copied in.
            let (total, h, w) = (*total, *h, *w);
            let loc = match self.joined.get(&self.node) {
                Some(&(loc, _)) => loc,
                None => self.alloc_act(elements(&[h, w, total])?)?,
            };
            let y = T { loc, shape, image: Some((total, 0)) };
            let mut at = 0;
            for name in &n.inputs {
                let t = self.image(name)?;
                let c = t.shape[1];
                if !(t.loc == loc && t.image == Some((total, at))) {
                    self.push(Kernel::Gather, h * w * c, vec![y.at(), t.at(), imm(h * w), imm(c), imm(total), imm(at), imm(t.stride()), imm(0)]);
                }
                at += c;
            }
            self.define(n.outputs[0], y);
            return Ok(());
        }
        let outer = elements(&shape[..axis])?;
        let stride = elements(&shape[axis..])?;
        let y = self.output(n.outputs[0], shape)?;
        let mut at = 0;
        for name in &n.inputs {
            let t = self.plain(name)?;
            let chunk = elements(&t.shape[axis..])?;
            self.push(Kernel::Gather, outer * chunk, vec![y.at(), t.at(), imm(outer), imm(chunk), imm(stride), imm(at), imm(chunk), imm(0)]);
            at += chunk;
        }
        Ok(())
    }

    fn split(&mut self, n: &Node<'a>) -> Result<()> {
        let x = self.tensor(n.inputs[0])?;
        let axis = self.axis(n, 0, x.shape.len())?;
        let sizes: Vec<usize> = match n.inputs.get(1).filter(|s| !s.is_empty()) {
            Some(s) => {
                let v = self.initializer(s)?.int64s()?;
                if v.iter().any(|&s| s <= 0 || s as usize > x.shape[axis]) {
                    return self.fail("split size out of range");
                }
                v.iter().map(|&s| s as usize).collect()
            }
            None if x.shape[axis] % n.outputs.len() != 0 => return self.fail("axis does not divide evenly"),
            None => vec![x.shape[axis] / n.outputs.len(); n.outputs.len()],
        };
        if sizes.len() != n.outputs.len() || sizes.iter().sum::<usize>() != x.shape[axis] {
            return self.fail("split sizes do not cover the axis");
        }
        if let (Some((stride, off)), 1) = (x.image, axis) {
            // Channels of an image: each output is a view.
            let mut at = off;
            for (&name, &size) in n.outputs.iter().zip(&sizes) {
                let mut shape = x.shape.clone();
                shape[1] = size;
                self.define(name, T { loc: x.loc, shape, image: Some((stride, at)) });
                at += size;
            }
            return Ok(());
        }
        let x = self.plain(n.inputs[0])?;
        let outer = elements(&x.shape[..axis])?;
        let inner = elements(&x.shape[axis + 1..])?;
        let stride = x.shape[axis] * inner;
        let mut at = 0;
        for (&name, &size) in n.outputs.iter().zip(&sizes) {
            let mut shape = x.shape.clone();
            shape[axis] = size;
            let chunk = size * inner;
            if outer == 1 && name != self.result {
                // One contiguous run: the output is a view of the input.
                self.define(name, T::plain(x.loc.plus(at as u64 * 4), shape));
            } else {
                let y = self.output(name, shape)?;
                self.push(Kernel::Gather, outer * chunk, vec![y.at(), x.at(), imm(outer), imm(chunk), imm(chunk), imm(0), imm(stride), imm(at)]);
            }
            at += chunk;
        }
        Ok(())
    }

    fn reshape(&mut self, n: &Node<'a>) -> Result<()> {
        let x = self.plain(n.inputs[0])?;
        let want = self.initializer(n.inputs.get(1).copied().unwrap_or(""))?.int64s()?;
        let total = elements(&x.shape)?;
        let allowzero = n.int("allowzero", 0)? != 0;
        let mut shape = Vec::with_capacity(want.len());
        let (mut known, mut infer) = (1usize, None);
        for (i, &d) in want.iter().enumerate() {
            let d = match d {
                -1 if infer.is_none() => {
                    infer = Some(i);
                    shape.push(0);
                    continue;
                }
                0 if !allowzero && i < x.shape.len() => x.shape[i],
                d if d > 0 && d as usize <= MAX_ELEMENTS => d as usize,
                _ => return self.fail("unsupported target shape"),
            };
            known = known.checked_mul(d).ok_or("shape overflows")?;
            shape.push(d);
        }
        if let Some(i) = infer {
            if total % known != 0 {
                return self.fail("target shape does not divide the elements");
            }
            shape[i] = total / known;
            known = total;
        }
        if known != total || shape.is_empty() || shape.len() > 6 {
            return self.fail("target shape does not match the elements");
        }
        self.define(n.outputs[0], T::plain(x.loc, shape));
        Ok(())
    }

    fn transpose(&mut self, n: &Node<'a>) -> Result<()> {
        let x = self.plain(n.inputs[0])?;
        let rank = x.shape.len();
        let Some(perm) = n.ints("perm")? else { return self.fail("no perm") };
        let mut seen = [false; 4];
        if rank > 4 || perm.len() != rank || perm.iter().any(|&p| p < 0 || p as usize >= rank || core::mem::replace(&mut seen[p as usize], true)) {
            return self.fail("perm is not a permutation of at most four axes");
        }
        // Pad to four axes with leading ones.
        let lead = 4 - rank;
        let mut dims = [1usize; 4];
        let mut p4 = [0usize, 1, 2, 3];
        dims[lead..].copy_from_slice(&x.shape);
        for (i, &p) in perm.iter().enumerate() {
            p4[lead + i] = lead + p as usize;
        }
        let shape: Vec<usize> = perm.iter().map(|&p| x.shape[p as usize]).collect();
        let count = elements(&shape)?;
        let y = self.output(n.outputs[0], shape)?;
        let mut args = vec![y.at(), x.at()];
        args.extend(dims.iter().map(|&d| imm(d)));
        args.extend(p4.iter().map(|&p| imm(p)));
        self.push(Kernel::Transpose, count, args);
        Ok(())
    }

    fn softmax(&mut self, n: &Node<'a>) -> Result<()> {
        let x = self.plain(n.inputs[0])?;
        let axis = self.axis(n, -1, x.shape.len())?;
        let (outer, len, inner) = (elements(&x.shape[..axis])?, x.shape[axis], elements(&x.shape[axis + 1..])?);
        let y = self.output(n.outputs[0], x.shape.clone())?;
        self.push(Kernel::Softmax, outer * inner, vec![y.at(), x.at(), imm(outer), imm(len), imm(inner)]);
        Ok(())
    }

    fn run(&mut self, silu: &[Silu]) -> Result<()> {
        let model = self.model;
        for (i, n) in model.nodes.iter().enumerate() {
            self.node = i;
            if n.inputs.is_empty() || n.outputs.is_empty() {
                return self.fail("node without inputs or outputs");
            }
            match (n.op, silu[i]) {
                ("Conv", Silu::Conv(mul)) => self.conv(n, model.nodes[mul].outputs[0], true)?,
                ("Conv", _) => self.conv(n, n.outputs[0], false)?,
                (_, Silu::Sigmoid) | (_, Silu::Mul { fused: true }) => {}
                (_, Silu::Mul { fused: false }) => {
                    // The operand that is not the Sigmoid's output.
                    let Some(x) = n.inputs.iter().copied().find(|x| self.by_name.contains_key(x)) else { return self.fail("SiLU input missing") };
                    self.unary(x, n.outputs[0], UNARY_SILU)?
                }
                ("Sigmoid", _) => self.unary(n.inputs[0], n.outputs[0], UNARY_SIGMOID)?,
                ("Add", _) => self.binary(n, 0)?,
                ("Sub", _) => self.binary(n, 1)?,
                ("Mul", _) => self.binary(n, 2)?,
                ("Div", _) => self.binary(n, 3)?,
                ("Concat", _) => self.concat(n)?,
                ("Split", _) => self.split(n)?,
                ("MaxPool", _) => self.pool(n, POOL_MAX)?,
                ("AveragePool", _) => self.pool(n, POOL_AVG)?,
                ("Resize", _) => self.resize(n)?,
                ("Reshape", _) => self.reshape(n)?,
                ("Transpose", _) => self.transpose(n)?,
                ("Softmax", _) => self.softmax(n)?,
                ("Identity", _) => {
                    let t = self.tensor(n.inputs[0])?;
                    self.define(n.outputs[0], t)
                }
                _ => return self.fail("operator not supported"),
            }
        }
        Ok(())
    }
}

/// How a node takes part in a SiLU (`x * sigmoid(x)`) the exporter wrote as two nodes.
#[derive(Clone, Copy, PartialEq)]
enum Silu {
    No,
    /// A convolution whose output only feeds the pair: it applies SiLU itself and its
    /// result takes the name of the Mul's output.
    Conv(usize),
    /// The Sigmoid of a pair: nothing to compute.
    Sigmoid,
    /// The Mul of a pair: nothing to compute (fused in the convolution) or one SiLU launch.
    Mul { fused: bool },
}

/// The nodes that read each value.
fn users<'a>(m: &Model<'a>) -> BTreeMap<&'a str, Vec<usize>> {
    let mut users: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, n) in m.nodes.iter().enumerate() {
        for input in &n.inputs {
            users.entry(input).or_default().push(i);
        }
    }
    users
}

fn find_silu(m: &Model) -> Vec<Silu> {
    let users = users(m);
    let mut producer: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, n) in m.nodes.iter().enumerate() {
        for o in &n.outputs {
            producer.insert(o, i);
        }
    }
    let is_output = |name: &str| m.outputs.iter().any(|o| o.name == name);
    let mut out = vec![Silu::No; m.nodes.len()];
    for (i, n) in m.nodes.iter().enumerate() {
        if n.op != "Sigmoid" || n.inputs.len() != 1 || n.outputs.len() != 1 || is_output(n.outputs[0]) {
            continue;
        }
        let (x, s) = (n.inputs[0], n.outputs[0]);
        let Some(&[mul]) = users.get(s).map(|v| &v[..]) else { continue };
        let mn = &m.nodes[mul];
        if mn.op != "Mul" || mn.outputs.len() != 1 || !(mn.inputs == [x, s] || mn.inputs == [s, x]) {
            continue;
        }
        out[i] = Silu::Sigmoid;
        let conv = producer.get(x).copied().filter(|&p| m.nodes[p].op == "Conv" && users.get(x).is_some_and(|u| u.len() == 2) && !is_output(x));
        out[mul] = Silu::Mul { fused: conv.is_some() };
        if let Some(c) = conv {
            out[c] = Silu::Conv(mul);
        }
    }
    out
}

/// Which values are computed directly inside the buffer of a Concat along the channels:
/// each input of such a Concat (at its first use as one), and a value whose only reader is
/// a Split that feeds all its outputs, in order, to one Concat.
fn placement<'a>(m: &Model<'a>, shapes: &BTreeMap<&'a str, Vec<usize>>, input: &str) -> BTreeMap<&'a str, (usize, usize)> {
    let is_image = |name: &str| shapes.get(name).is_some_and(|s| s.len() == 4 && s[0] == 1);
    let axis = |n: &Node, default: i64| n.int("axis", default).ok().map(|a| if a < 0 { a + 4 } else { a });
    let mut place: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (i, n) in m.nodes.iter().enumerate() {
        if n.op != "Concat" || axis(n, 1) != Some(1) || !n.inputs.iter().all(|x| is_image(x)) {
            continue;
        }
        let mut at = 0;
        for &x in &n.inputs {
            if x != input && !place.contains_key(x) {
                place.insert(x, (i, at));
            }
            at += shapes[x][1];
        }
    }
    let users = users(m);
    for (i, n) in m.nodes.iter().enumerate() {
        let x = n.inputs.first().copied().unwrap_or("");
        if n.op != "Split" || axis(n, 0) != Some(1) || !is_image(x) || x == input || place.contains_key(x) || users.get(x).map(|u| &u[..]) != Some(&[i]) {
            continue;
        }
        let Some(&(concat, first)) = n.outputs.first().and_then(|o| place.get(o)) else { continue };
        let mut at = first;
        let in_order = n.outputs.iter().all(|o| {
            let here = place.get(o) == Some(&(concat, at));
            at += shapes.get(o).map_or(0, |s| s[1]);
            here
        });
        if in_order && !m.outputs.iter().any(|o| o.name == x) {
            for o in &n.outputs {
                place.remove(o);
            }
            place.insert(x, (concat, first));
        }
    }
    place
}

/// Plan `model`: its single input must be a `[1, C, H, W]` float tensor. The plan reads it
/// (`values[input]`) from the start of the input/output region and leaves the output
/// (`values[output]`) there too, both in ONNX's order.
pub fn plan(model: &Model) -> Result<Plan> {
    plan_for(model, Input::Floats)
}

/// As [`plan`], with the input supplied as `how` says (always at the start of the
/// input/output region).
pub fn plan_for(model: &Model, how: Input) -> Result<Plan> {
    plan_with(model, Options { input: how, ..Options::default() })
}

/// As [`plan`], with every choice given.
pub fn plan_with(model: &Model, options: Options) -> Result<Plan> {
    let how = options.input;
    if !matches!(options.positions, 1 | 4) {
        return Err(String::from("a convolution thread computes 1 or 4 positions"));
    }
    let mut init = BTreeMap::new();
    for (i, t) in model.initializers.iter().enumerate() {
        init.insert(t.name, i);
    }
    // Older exporters list initializers among the inputs.
    let inputs: Vec<_> = model.inputs.iter().filter(|i| !init.contains_key(i.name)).collect();
    let [input] = inputs[..] else { return Err(String::from("the model must have one input")) };
    let [output] = &model.outputs[..] else { return Err(String::from("the model must have one output")) };
    if input.elem_type != onnx::FLOAT || input.dims.len() != 4 || input.dims[0] != 1 || input.dims.iter().any(|&d| d <= 0 || d as usize > MAX_ELEMENTS) {
        return Err(alloc::format!("input {} must be a float [1, C, H, W] tensor, not {:?}", input.name, input.dims));
    }
    let input_shape: Vec<usize> = input.dims.iter().map(|&d| d as usize).collect();
    let silu = find_silu(model);
    // Shapes first: where a value is computed depends on the Concat that reads it later.
    let mut shapes = BTreeMap::new();
    let mut place = BTreeMap::new();
    for dry in [true, false] {
        let mut p = Planner::new(model, init.clone(), shapes, place, output.name, options, dry);
        // The input is the first thing in the input/output region.
        let count = elements(&input_shape)?;
        let input_bytes = match how {
            Input::Floats => {
                let t = T::plain(p.alloc_io(count)?, input_shape.clone());
                p.define(input.name, t);
                count * 4
            }
            Input::Bytes { scale } => {
                let bytes = Loc::Io(p.alloc_io(count.div_ceil(4))?.offset());
                let (c, h, w) = (input_shape[1], input_shape[2], input_shape[3]);
                let t = p.scratch_image(c, h, w)?;
                p.push(Kernel::ImageU8, count, vec![t.at(), Arg::At(bytes), imm(count), Arg::Imm(scale.to_bits() as u64)]);
                p.define(input.name, t);
                count
            }
        };
        p.run(&silu)?;
        // The output in ONNX's order in the input/output region: there already, or copied.
        let out = p.plain(output.name)?;
        if !matches!(out.loc, Loc::Io(_)) {
            let count = elements(&out.shape)?;
            let y = T::plain(p.alloc_io(count)?, out.shape.clone());
            p.push(Kernel::Gather, count, vec![y.at(), out.at(), imm(1), imm(count), imm(count), imm(0), imm(count), imm(0)]);
            p.define(output.name, y);
        }
        if dry {
            shapes = p.by_name.iter().map(|(&k, t)| (k, t.shape.clone())).collect();
            place = placement(model, &shapes, input.name);
            continue;
        }
        let find = |name: &str| p.values.iter().rposition(|v| v.name == name).ok_or_else(|| alloc::format!("{name} is never computed"));
        let (input, output) = (find(input.name)?, find(output.name)?);
        return Ok(Plan { consts: p.consts, act_bytes: p.act_bytes.max(ALIGN), io_bytes: p.io_bytes, input_bytes, steps: p.steps, values: p.values, input, output });
    }
    unreachable!()
}
