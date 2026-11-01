//! The llama tokenizer (SentencePiece BPE as llama.cpp's `llm_tokenizer_spm` runs it):
//! the vocabulary and scores come from the GGUF metadata. Text is turned into UTF-8
//! character symbols with spaces as U+2581 ("▁"); the adjacent pair whose merged piece
//! has the best score is joined until nothing merges; what is left unknown falls back to
//! byte tokens `<0xHH>`.

use alloc::string::String;
use alloc::vec::Vec;

use super::gguf::Gguf;

pub struct Tokenizer {
    pub pieces: Vec<String>,
    pub scores: Vec<f32>,
    pub bos: u32,
    pub eos: u32,
    byte_tokens: [u32; 256],
}

impl Tokenizer {
    pub fn from_gguf(g: &Gguf) -> Result<Tokenizer, String> {
        let model = g.str("tokenizer.ggml.model").unwrap_or("?");
        if model != "llama" {
            return Err(alloc::format!("tokenizer model {model:?} is not the llama SentencePiece one"));
        }
        let tokens = g.arr("tokenizer.ggml.tokens").ok_or("no tokenizer.ggml.tokens")?;
        let scores = g.arr("tokenizer.ggml.scores").ok_or("no tokenizer.ggml.scores")?;
        let pieces: Vec<String> = tokens.iter().map(|v| String::from(v.as_str().unwrap_or(""))).collect();
        let scores: Vec<f32> = scores.iter().map(|v| v.as_f32().unwrap_or(-1e9)).collect();
        if scores.len() != pieces.len() {
            return Err(String::from("vocabulary and scores differ in length"));
        }
        let mut byte_tokens = [u32::MAX; 256];
        for (i, p) in pieces.iter().enumerate() {
            if p.len() == 6 && p.starts_with("<0x") && p.ends_with('>')
                && let Ok(b) = u8::from_str_radix(&p[3..5], 16)
            {
                byte_tokens[b as usize] = i as u32;
            }
        }
        Ok(Tokenizer { pieces, scores, bos: g.u32("tokenizer.ggml.bos_token_id").unwrap_or(1), eos: g.u32("tokenizer.ggml.eos_token_id").unwrap_or(2), byte_tokens })
    }

    fn lookup(&self, piece: &str) -> Option<u32> {
        self.pieces.iter().position(|p| p == piece).map(|i| i as u32)
    }

    /// Token ids for `text` (no BOS).
    pub fn encode(&self, text: &str) -> Vec<u32> {
        // llama.cpp: a leading "▁" and every space becomes "▁".
        let mut norm = String::from("\u{2581}");
        for ch in text.chars() {
            if ch == ' ' {
                norm.push('\u{2581}');
            } else {
                norm.push(ch);
            }
        }
        let mut symbols: Vec<String> = norm.chars().map(|c| c.into()).collect();
        loop {
            let mut best: Option<(usize, f32, u32)> = None;
            for i in 0..symbols.len().saturating_sub(1) {
                let merged = alloc::format!("{}{}", symbols[i], symbols[i + 1]);
                if let Some(id) = self.lookup(&merged) {
                    let score = self.scores[id as usize];
                    if best.is_none_or(|(_, s, _)| score > s) {
                        best = Some((i, score, id));
                    }
                }
            }
            match best {
                Some((i, _, _)) => {
                    let next = symbols.remove(i + 1);
                    symbols[i].push_str(&next);
                }
                None => break,
            }
        }
        let mut out = Vec::new();
        for s in symbols {
            match self.lookup(&s) {
                Some(id) => out.push(id),
                None => {
                    for b in s.bytes() {
                        let t = self.byte_tokens[b as usize];
                        if t != u32::MAX {
                            out.push(t);
                        }
                    }
                }
            }
        }
        out
    }

    /// The bytes a token stands for ("▁" as a space; byte tokens as their byte).
    pub fn decode(&self, id: u32) -> Vec<u8> {
        let Some(p) = self.pieces.get(id as usize) else { return Vec::new() };
        if p.len() == 6 && p.starts_with("<0x") && p.ends_with('>')
            && let Ok(b) = u8::from_str_radix(&p[3..5], 16)
        {
            return alloc::vec![b];
        }
        p.replace('\u{2581}', " ").into_bytes()
    }
}
