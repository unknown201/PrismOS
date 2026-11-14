//! A llama-family model on the GPU: weights streamed from a GGUF file into VRAM, the
//! forward pass as one launch list per token (`cuda/llama.cubin`), greedy decoding.

use alloc::string::String;
use alloc::vec::Vec;

use super::gguf::{self, Gguf, Tensor};
use prism_abi::slots;
use prism_store::{NODE, Store, hex};
use super::gpu::{Frame, Gpu, Launch};
use super::http::Stream;

const CHUNK: usize = 32 << 20;
/// Tags on a model in the node's store (plus `model:<name>`).
pub const MODEL_TAGS: &str = "model gguf";

/// The store (`casd`).
pub fn store() -> Store {
    Store(slots::ARG6)
}

/// Where the model's bytes come from.
enum Source {
    /// A node of the store: (node id, position).
    File(u64, u64),
    /// The network, stored as a node as it arrives: (stream, (node id, bytes stored)).
    Http(Stream, Option<(u64, u64)>),
}

impl Drop for Source {
    fn drop(&mut self) {
        // A load that failed half way leaves no half model behind.
        if let Source::Http(_, Some((id, _))) = self {
            let _ = store().delete(*id);
        }
    }
}

/// The node of a model by name (`model:<name>`), if the store has it.
pub fn find_model(name: &str) -> Option<u64> {
    let s = store();
    let tag = alloc::format!("model:{name}");
    s.find(&tag).ok()?.into_iter().find(|&id| s.stat(id).is_ok_and(|st| st.size > 0))
}

impl Source {
    /// Fill the staging frame from `off` with up to `max` bytes; 0 at the end.
    fn read_into(&mut self, frame: &Frame, off: usize, max: usize) -> Result<usize, String> {
        match self {
            Source::File(id, pos) => {
                let n = store().read_frame(NODE | *id, *pos, max, frame.cap, off).map_err(|e| e.msg)?;
                *pos += n as u64;
                Ok(n)
            }
            Source::Http(s, _) => s.read_into(frame.cap, frame.bytes(), off, max),
        }
    }

    /// A whole chunk is complete: the HTTP source appends it to the object being stored.
    fn chunk_done(&mut self, frame: &Frame, len: usize) -> Result<(), String> {
        if let Source::Http(_, Some((id, done))) = self {
            store().write_frame(NODE | *id, *done, len, frame.cap).map_err(|e| e.msg)?;
            *done += len as u64;
        }
        Ok(())
    }

    /// The whole model arrived: it stays in the store as node `id`.
    fn finish(mut self, name: &str, note: &mut dyn FnMut(String)) {
        if let Source::Http(_, slot) = &mut self
            && let Some((id, size)) = slot.take()
        {
            let _ = store().fsync(NODE | id);
            match store().digest(id) {
                Ok(d) => note(alloc::format!("stored as {name}: node #{id}, blake3:{}.. ({} MiB) tagged {MODEL_TAGS} model:{name}", &hex(&d)[..16], size >> 20)),
                Err(e) => note(alloc::format!("stored as node #{id}, digest unavailable: {e}")),
            }
        }
    }
}

/// The store name of a model given by URL or by name: the file name.
pub fn cache_name(source: &str) -> &str {
    source.rsplit('/').next().unwrap_or(source)
}

/// Open the model: the store when it holds the object, else the network (stored on the way,
/// tagged `model`, its `format` and `model:<name>`).
fn open_source(source: &str, format: &str, note: &mut dyn FnMut(String)) -> Result<Source, String> {
    let name = cache_name(source);
    if let Some(id) = find_model(name) {
        let st = store().stat(id).map_err(|e| e.msg)?;
        let digest = st.digest.map(|d| hex(&d)).unwrap_or_default();
        note(alloc::format!("{name}: {} MiB in the store (node #{id}, blake3:{}..)", st.size >> 20, &digest[..16.min(digest.len())]));
        return Ok(Source::File(id, 0));
    }
    if !source.starts_with("http://") {
        return Err(alloc::format!("{name} is not in the store and {source} is not a URL"));
    }
    let s = Stream::get(source)?;
    let tag = alloc::format!("model:{name}");
    let id = match store().create(&["model", format, &tag], Some(&alloc::format!("~/models/{name}")), true) {
        Ok(id) => Some((id, 0)),
        Err(e) => {
            note(alloc::format!("not storing ({e})"));
            None
        }
    };
    note(alloc::format!("{source}: {} MiB over the network{}", s.content_length.unwrap_or(0) >> 20, if id.is_some() { ", storing as an object" } else { "" }));
    Ok(Source::Http(s, id))
}

/// A whole model file in memory (a URL, or the name of a stored model), for formats that
/// are parsed on the CPU: the detector's ONNX files.
pub fn read_whole(source: &str, format: &str, mut note: impl FnMut(String)) -> Result<Vec<u8>, String> {
    let mut s = open_source(source, format, &mut note)?;
    let staging = Gpu::frame(CHUNK as u64)?;
    let mut out = Vec::new();
    loop {
        let mut filled = 0;
        while filled < CHUNK {
            let n = s.read_into(&staging, filled, CHUNK - filled)?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        out.extend_from_slice(&staging.bytes()[..filled]);
        s.chunk_done(&staging, filled)?;
        if filled < CHUNK {
            break;
        }
    }
    s.finish(cache_name(source), &mut note);
    Ok(out)
}

#[derive(Clone, Copy, Debug)]
pub struct Hparams {
    pub n_embd: u32,
    pub n_layer: u32,
    pub n_head: u32,
    pub n_kv: u32,
    pub hd: u32,
    pub n_ff: u32,
    pub vocab: u32,
    pub eps: f32,
    pub theta: f32,
    pub ctx: u32,
}

struct Kernels {
    embed: u32,
    rmsnorm: u32,
    matvec: u32,
    rope: u32,
    attention: u32,
    silu_mul: u32,
    add: u32,
    argmax: u32,
}

struct Layer {
    attn_norm: u64,
    wq: u64,
    wk: u64,
    wv: u64,
    wo: u64,
    ffn_norm: u64,
    wgate: u64,
    wup: u64,
    wdown: u64,
}

pub struct Model {
    pub hp: Hparams,
    pub gguf: Gguf,
    k: Kernels,
    layers: Vec<Layer>,
    tok_embd: u64,
    output_norm: u64,
    output: u64,
    // Activations in VRAM.
    x: u64,
    xb: u64,
    xb2: u64,
    q: u64,
    hb: u64,
    hb2: u64,
    kcache: u64,
    vcache: u64,
    /// Logits and the greedy token, in a frame the CPU reads.
    out: Frame,
    pub pos: u32,
    pub weights_bytes: u64,
    pub load_ms: u64,
}

fn f32w(v: f32) -> u64 {
    v.to_bits() as u64
}

impl Model {
    /// Stream the model (a URL, or the name of a cached file) into VRAM. `progress` is
    /// called with megabytes so far and with notes.
    pub fn load(gpu: &mut Gpu, source: &str, mut progress: impl FnMut(Result<u64, String>)) -> Result<Model, String> {
        let t0 = prism_rt::sys::uptime_ms();
        let mut s = open_source(source, "gguf", &mut |s| progress(Err(s)))?;
        let staging = Gpu::frame(CHUNK as u64)?;
        // The first chunk, whole: the header, metadata and tensor table must fit in it.
        let mut have = 0usize;
        while have < CHUNK {
            let n = s.read_into(&staging, have, CHUNK - have)?;
            if n == 0 {
                break;
            }
            have += n;
        }
        let g = match gguf::parse(&staging.bytes()[..have]) {
            Ok(g) => g,
            Err(None) => return Err(String::from("GGUF header longer than the staging buffer or truncated")),
            Err(Some(e)) => return Err(e),
        };
        let hp = Hparams {
            n_embd: g.u32("llama.embedding_length").ok_or("no llama.embedding_length")?,
            n_layer: g.u32("llama.block_count").ok_or("no llama.block_count")?,
            n_head: g.u32("llama.attention.head_count").ok_or("no llama.attention.head_count")?,
            n_kv: g.u32("llama.attention.head_count_kv").unwrap_or(g.u32("llama.attention.head_count").unwrap_or(1)),
            hd: 0,
            n_ff: g.u32("llama.feed_forward_length").ok_or("no llama.feed_forward_length")?,
            vocab: g.arr("tokenizer.ggml.tokens").map(|a| a.len() as u32).ok_or("no vocabulary")?,
            eps: g.f32("llama.attention.layer_norm_rms_epsilon").unwrap_or(1e-5),
            theta: g.f32("llama.rope.freq_base").unwrap_or(10000.0),
            ctx: g.u32("llama.context_length").unwrap_or(2048).min(2048),
        };
        let hp = Hparams { hd: hp.n_embd / hp.n_head, ..hp };
        let arch = g.str("general.architecture").unwrap_or("?");
        if arch != "llama" {
            return Err(alloc::format!("architecture {arch:?} is not llama"));
        }
        // Where the weights go: one VRAM region laid out exactly as the file's data section.
        let data_off = g.data_offset as usize;
        let total = g.data_bytes();
        let weights = gpu.alloc(total)?;
        let tensor_va = |name: &str, ty: u32| -> Result<u64, String> {
            let t: &Tensor = g.tensor(name).ok_or_else(|| alloc::format!("no tensor {name}"))?;
            if t.ty != ty {
                return Err(alloc::format!("tensor {name} is {}, expected {}", gguf::type_name(t.ty), gguf::type_name(ty)));
            }
            Ok(weights + t.offset)
        };
        let mut layers = Vec::new();
        for l in 0..hp.n_layer {
            let p = |s: &str| alloc::format!("blk.{l}.{s}.weight");
            layers.push(Layer {
                attn_norm: tensor_va(&p("attn_norm"), gguf::GGML_F32)?,
                wq: tensor_va(&p("attn_q"), gguf::GGML_Q8_0)?,
                wk: tensor_va(&p("attn_k"), gguf::GGML_Q8_0)?,
                wv: tensor_va(&p("attn_v"), gguf::GGML_Q8_0)?,
                wo: tensor_va(&p("attn_output"), gguf::GGML_Q8_0)?,
                ffn_norm: tensor_va(&p("ffn_norm"), gguf::GGML_F32)?,
                wgate: tensor_va(&p("ffn_gate"), gguf::GGML_Q8_0)?,
                wup: tensor_va(&p("ffn_up"), gguf::GGML_Q8_0)?,
                wdown: tensor_va(&p("ffn_down"), gguf::GGML_Q8_0)?,
            });
        }
        let tok_embd = tensor_va("token_embd.weight", gguf::GGML_Q8_0)?;
        let output_norm = tensor_va("output_norm.weight", gguf::GGML_F32)?;
        let output = tensor_va("output.weight", gguf::GGML_Q8_0)?;

        // The data section: the tail of the first chunk, then chunk by chunk.
        let first = have.saturating_sub(data_off) as u64;
        let mut done = 0u64;
        if first > 0 {
            let n = first.min(total);
            gpu.upload(weights, &staging, data_off as u64, n)?;
            done = n;
        }
        s.chunk_done(&staging, have)?;
        let mut filled = have;
        while filled == CHUNK && done < total {
            filled = 0;
            while filled < CHUNK {
                let n = s.read_into(&staging, filled, CHUNK - filled)?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }
            let n = (filled as u64).min(total - done);
            gpu.upload(weights + done, &staging, 0, n)?;
            done += n;
            s.chunk_done(&staging, filled)?;
            progress(Ok(done >> 20));
        }
        if done < total {
            return Err(alloc::format!("model data ended after {done} of {total} bytes"));
        }
        s.finish(cache_name(source), &mut |s| progress(Err(s)));

        let k = Kernels {
            embed: gpu.kernel("llama", "embed_q8")?.0,
            rmsnorm: gpu.kernel("llama", "rmsnorm")?.0,
            matvec: gpu.kernel("llama", "matvec_q8")?.0,
            rope: gpu.kernel("llama", "rope")?.0,
            attention: gpu.kernel("llama", "attention")?.0,
            silu_mul: gpu.kernel("llama", "silu_mul")?.0,
            add: gpu.kernel("llama", "add")?.0,
            argmax: gpu.kernel("llama", "argmax")?.0,
        };
        let f = |n: u32| -> Result<u64, String> { gpu.alloc(n as u64 * 4) };
        let kv_floats = hp.n_layer * hp.ctx * hp.n_kv * hp.hd;
        let mut out = Gpu::frame(hp.vocab as u64 * 4 + 4096)?;
        gpu.map(&mut out)?;
        Ok(Model {
            x: f(hp.n_embd)?,
            xb: f(hp.n_embd)?,
            xb2: f(hp.n_embd)?,
            q: f(hp.n_embd)?,
            hb: f(hp.n_ff)?,
            hb2: f(hp.n_ff)?,
            kcache: f(kv_floats)?,
            vcache: f(kv_floats)?,
            hp,
            gguf: g,
            k,
            layers,
            tok_embd,
            output_norm,
            output,
            out,
            pos: 0,
            weights_bytes: total,
            load_ms: prism_rt::sys::uptime_ms() - t0,
        })
    }

    /// GPU VA of the logits in the shared frame, and of the greedy token after them.
    fn logits_va(&self) -> u64 {
        self.out.gpu_va
    }
    fn tok_va(&self) -> u64 {
        self.out.gpu_va + self.hp.vocab as u64 * 4
    }

    /// One token through the model at the current position; returns the greedy next token
    /// (and the microseconds the GPU took).
    pub fn forward(&mut self, gpu: &mut Gpu, token: u32) -> Result<(u32, u64), String> {
        let hp = self.hp;
        if self.pos >= hp.ctx {
            return Err(String::from("context full"));
        }
        let (e, m, k) = (hp.n_embd, hp.n_ff, &self.k);
        let kvdim = hp.n_kv * hp.hd;
        let pos = self.pos;
        let b1 = |n: u32| [n.div_ceil(256), 1, 1];
        let mut l: Vec<Launch> = Vec::with_capacity(16 * hp.n_layer as usize + 4);
        l.push(Launch::new(k.embed, b1(e), [256, 1, 1], &[self.x, self.tok_embd, token as u64, e as u64]));
        for (li, w) in self.layers.iter().enumerate() {
            let kslot = self.kcache + ((li as u64 * hp.ctx as u64 + pos as u64) * kvdim as u64) * 4;
            let vslot = self.vcache + ((li as u64 * hp.ctx as u64 + pos as u64) * kvdim as u64) * 4;
            let kbase = self.kcache + (li as u64 * hp.ctx as u64 * kvdim as u64) * 4;
            let vbase = self.vcache + (li as u64 * hp.ctx as u64 * kvdim as u64) * 4;
            l.push(Launch::new(k.rmsnorm, [1, 1, 1], [1024, 1, 1], &[self.xb, self.x, w.attn_norm, e as u64, f32w(hp.eps)]));
            l.push(Launch::new(k.matvec, [e.div_ceil(8), 1, 1], [256, 1, 1], &[self.q, w.wq, self.xb, e as u64, e as u64]));
            l.push(Launch::new(k.matvec, [kvdim.div_ceil(8), 1, 1], [256, 1, 1], &[kslot, w.wk, self.xb, kvdim as u64, e as u64]));
            l.push(Launch::new(k.matvec, [kvdim.div_ceil(8), 1, 1], [256, 1, 1], &[vslot, w.wv, self.xb, kvdim as u64, e as u64]));
            l.push(Launch::new(k.rope, b1(e / 2), [256, 1, 1], &[self.q, pos as u64, hp.n_head as u64, hp.hd as u64, f32w(hp.theta)]));
            l.push(Launch::new(k.rope, b1(kvdim / 2), [256, 1, 1], &[kslot, pos as u64, hp.n_kv as u64, hp.hd as u64, f32w(hp.theta)]));
            l.push(Launch::new(k.attention, [hp.n_head, 1, 1], [256, 1, 1], &[self.xb2, self.q, kbase, vbase, pos as u64, hp.n_head as u64, hp.n_kv as u64, hp.hd as u64, hp.ctx as u64]));
            l.push(Launch::new(k.matvec, [e.div_ceil(8), 1, 1], [256, 1, 1], &[self.xb, w.wo, self.xb2, e as u64, e as u64]));
            l.push(Launch::new(k.add, b1(e), [256, 1, 1], &[self.x, self.xb, e as u64]));
            l.push(Launch::new(k.rmsnorm, [1, 1, 1], [1024, 1, 1], &[self.xb, self.x, w.ffn_norm, e as u64, f32w(hp.eps)]));
            l.push(Launch::new(k.matvec, [m.div_ceil(8), 1, 1], [256, 1, 1], &[self.hb, w.wgate, self.xb, m as u64, e as u64]));
            l.push(Launch::new(k.matvec, [m.div_ceil(8), 1, 1], [256, 1, 1], &[self.hb2, w.wup, self.xb, m as u64, e as u64]));
            l.push(Launch::new(k.silu_mul, b1(m), [256, 1, 1], &[self.hb, self.hb, self.hb2, m as u64]));
            l.push(Launch::new(k.matvec, [e.div_ceil(8), 1, 1], [256, 1, 1], &[self.xb, w.wdown, self.hb, e as u64, m as u64]));
            l.push(Launch::new(k.add, b1(e), [256, 1, 1], &[self.x, self.xb, e as u64]));
        }
        l.push(Launch::new(k.rmsnorm, [1, 1, 1], [1024, 1, 1], &[self.xb, self.x, self.output_norm, e as u64, f32w(hp.eps)]));
        l.push(Launch::new(k.matvec, [hp.vocab.div_ceil(8), 1, 1], [256, 1, 1], &[self.logits_va(), self.output, self.xb, hp.vocab as u64, e as u64]));
        l.push(Launch::new(k.argmax, [1, 1, 1], [1024, 1, 1], &[self.tok_va(), self.logits_va(), hp.vocab as u64]));
        let us = gpu.launch(&l)?;
        self.pos += 1;
        let o = self.out.bytes();
        let at = hp.vocab as usize * 4;
        Ok((u32::from_le_bytes(o[at..at + 4].try_into().unwrap()), us))
    }

    /// The logits of the last forward pass.
    pub fn logits(&self) -> Vec<f32> {
        let o = self.out.bytes();
        (0..self.hp.vocab as usize).map(|i| f32::from_le_bytes(o[i * 4..i * 4 + 4].try_into().unwrap())).collect()
    }
}
