//! `llm`: a language model on the node's GPU through `gpud` (Milestone 5, stage G5).
//!
//!   llm test                      the client protocol: a kernel into a shared frame, a
//!                                 copy-engine round trip
//!   llm fetch <url>               stream a file into VRAM and report the rate
//!   llm run <url> <prompt...>     load a llama GGUF (Q8_0) and answer the prompt
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use prism_commands::llm::gpu::{Gpu, Launch};
use prism_commands::llm::http::Stream;
use prism_commands::llm::model::Model;
use prism_commands::llm::tokenizer::Tokenizer;
use prism_commands::{Console, cprint};
use prism_rt::sys;

prism_rt::entry!(main);

const USAGE: &str = "usage: llm test | fetch <url> | run <url|model-name> <prompt...> | models\r\n";
const MAX_NEW_TOKENS: u32 = 200;

fn test(con: &Console) -> Result<(), String> {
    let mut gpu = Gpu::new();
    let (fill, regs) = gpu.kernel("hello", "fill")?;
    let mut out = Gpu::frame(16384)?;
    let va = gpu.map(&mut out)?;
    let n = 4096u32;
    let us = gpu.launch(&[Launch::new(fill, [n / 256, 1, 1], [256, 1, 1], &[va, n as u64, 5])])?;
    let b = out.bytes();
    let bad = (0..n as usize).filter(|&i| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap()) != i as u32 * 5 + 1).count();
    cprint!(con, "fill ({regs} registers) into a shared frame at GPU VA {va:#x}: {n} words in {us} us, {}\r\n", if bad == 0 { "all correct" } else { "WRONG" });
    if bad != 0 {
        return Err(String::from("kernel output wrong"));
    }
    let bytes = 64u64 << 20;
    let vram = gpu.alloc(bytes)?;
    let src = Gpu::frame(bytes)?;
    let dst = Gpu::frame(bytes)?;
    let s = src.bytes();
    for i in (0..s.len()).step_by(4096) {
        s[i..i + 4].copy_from_slice(&(i as u32).wrapping_mul(2654435761).to_le_bytes());
    }
    let up = gpu.upload(vram, &src, 0, bytes)?;
    let down = gpu.download(vram, &dst, bytes)?;
    let same = src.bytes() == dst.bytes();
    cprint!(con, "copy engine: {} MiB to VRAM {vram:#x} in {up} us ({:.1} GB/s), back in {down} us ({:.1} GB/s): {}\r\n", bytes >> 20, bytes as f64 / up.max(1) as f64 / 1000.0, bytes as f64 / down.max(1) as f64 / 1000.0, if same { "identical" } else { "DIFFERENT" });
    Ok(())
}

fn fetch(con: &Console, url: &str) -> Result<(), String> {
    let gpu = Gpu::new();
    let mut s = Stream::get(url)?;
    let total = s.content_length.ok_or("no Content-Length")?;
    let vram = gpu.alloc(total)?;
    cprint!(con, "{url}: {} MiB -> VRAM {vram:#x}\r\n", total >> 20);
    let chunk = 32u64 << 20;
    let staging = Gpu::frame(chunk)?;
    let t0 = sys::uptime_ms();
    let (mut done, mut upload_us) = (0u64, 0u64);
    loop {
        let mut filled = 0usize;
        while (filled as u64) < chunk {
            let n = s.read_into(staging.cap, staging.bytes(), filled, (chunk as usize) - filled)?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        upload_us += gpu.upload(vram + done, &staging, 0, filled as u64)?;
        done += filled as u64;
        if done % (256 << 20) < chunk {
            cprint!(con, "  {} MiB\r\n", done >> 20);
        }
        if filled < chunk as usize {
            break;
        }
    }
    let ms = sys::uptime_ms() - t0;
    cprint!(con, "{} MiB in {} ms ({:.1} MB/s over the network, {} ms of copy-engine uploads)\r\n", done >> 20, ms, done as f64 / ms.max(1) as f64 / 1000.0, upload_us / 1000);
    if done != total {
        return Err(alloc::format!("got {done} of {total} bytes"));
    }
    Ok(())
}

fn run(con: &Console, url: &str, prompt: &str) -> Result<(), String> {
    let mut gpu = Gpu::new();
    let mut last = 0u64;
    let mut model = Model::load(&mut gpu, url, |p| match p {
        Ok(mb) => {
            if mb / 256 != last {
                last = mb / 256;
                con.write(&alloc::format!("  {mb} MiB\r\n"));
            }
        }
        Err(note) => con.write(&alloc::format!("{note}\r\n")),
    })?;
    let hp = model.hp;
    cprint!(con, "{}: {} MiB of weights in VRAM in {} ms; {} layers, {} embd, {} heads ({} kv), ffn {}, vocab {}, ctx {}\r\n", model.gguf.str("general.name").unwrap_or("model"), model.weights_bytes >> 20, model.load_ms, hp.n_layer, hp.n_embd, hp.n_head, hp.n_kv, hp.n_ff, hp.vocab, hp.ctx);
    let tok = Tokenizer::from_gguf(&model.gguf)?;
    let text = alloc::format!("<|system|>\nYou are a helpful assistant.</s>\n<|user|>\n{prompt}</s>\n<|assistant|>\n");
    let mut ids: Vec<u32> = alloc::vec![tok.bos];
    ids.extend(tok.encode(&text));
    cprint!(con, "prompt: {} tokens\r\n", ids.len());
    // The prompt, one token at a time (the last one's prediction starts the answer).
    let t0 = sys::uptime_ms();
    let mut next = 0;
    for &t in &ids {
        next = model.forward(&mut gpu, t)?.0;
    }
    let prompt_ms = sys::uptime_ms() - t0;
    let t1 = sys::uptime_ms();
    let mut generated = 0u32;
    let mut bytes: Vec<u8> = Vec::new();
    let mut gpu_us = 0u64;
    while generated < MAX_NEW_TOKENS && next != tok.eos {
        bytes.extend(tok.decode(next));
        // Print whole UTF-8 sequences as they complete.
        if let Ok(s) = core::str::from_utf8(&bytes) {
            con.write(&s.replace('\n', "\r\n"));
            bytes.clear();
        }
        let (n, us) = model.forward(&mut gpu, next)?;
        gpu_us += us;
        next = n;
        generated += 1;
    }
    let gen_ms = sys::uptime_ms() - t1;
    cprint!(con, "\r\n[{} prompt tokens in {prompt_ms} ms; {generated} tokens in {gen_ms} ms = {:.1} tok/s ({} ms on the GPU)]\r\n", ids.len(), generated as f64 * 1000.0 / gen_ms.max(1) as f64, gpu_us / 1000);
    Ok(())
}

fn main(_arg: u64) {
    let con = Console::new();
    let args = prism_commands::args();
    let all: Vec<&str> = args.split_whitespace().collect();
    let r = match all.as_slice() {
        ["test", ..] => test(&con),
        ["fetch", url, ..] => fetch(&con, url),
        ["run", url, rest @ ..] if !rest.is_empty() => run(&con, url, &rest.join(" ")),
        ["models", ..] => {
            let s = prism_commands::llm::model::store();
            s.find("model").map_err(|e| e.msg).map(|ids| {
                let mut any = false;
                for id in ids {
                    let Ok(st) = s.stat(id) else { continue };
                    any = true;
                    let name = st.tag_value("model").unwrap_or("?");
                    cprint!(&con, "{:<44} {:>6} MiB  #{id}  {}\r\n", name, st.size >> 20, st.aliases.first().map(String::as_str).unwrap_or(""));
                }
                if !any {
                    cprint!(&con, "no models in the store; `llm run <url> <prompt>` stores one\r\n");
                } else {
                    cprint!(&con, "`llm run <name> <prompt>` uses them; `store find model` lists them with every tag\r\n");
                }
            })
        }
        _ => {
            con.write(USAGE);
            Ok(())
        }
    };
    if let Err(e) = r {
        cprint!(&con, "llm: {e}\r\n");
    }
}
