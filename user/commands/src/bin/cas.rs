//! `cas`: the node's object store, the store behind everything durable (spec Section 5.4).
//!
//!   cas ls              every object: digest, size and the refs (name, version, tags) on it
//!   cas refs            every ref: name@version, tags, digest, installed or removed
//!   cas verify          re-hash every object
//!   cas get <name|hex>  one object by ref name or digest prefix, with its path in the fs
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use core::fmt::Write;

use prism_abi::{pkg, slots};
use prism_commands::{Console, Out};
use prism_rt::ipc;

prism_rt::entry!(main);

const USAGE: &str = "usage: cas ls | refs | verify | get <name|digest-prefix>\r\n";

/// A paged text reply from pkgd: request word 0 is the byte offset, reply word 0 the total.
fn paged(sub: &str) -> Result<String, String> {
    let mut text = String::new();
    loop {
        let r = ipc::Message::new(pkg::CAS).word(text.len() as u64).bytes(sub.as_bytes()).call(slots::ARG4).map_err(|e| alloc::format!("pkgd: {e:?}"))?;
        let mut b = [0u8; 936];
        if r.label() != 0 {
            let n = r.bytes_at(0, &mut b);
            return Err(String::from(core::str::from_utf8(&b[..n]).unwrap_or("?")));
        }
        let total = r.word(0) as usize;
        let n = r.bytes_at(1, &mut b);
        text.push_str(core::str::from_utf8(&b[..n]).unwrap_or(""));
        if n == 0 || text.len() >= total {
            break;
        }
    }
    Ok(text)
}

fn get(what: &str) -> Result<String, String> {
    let r = ipc::Message::new(pkg::CAS_GET).bytes(what.as_bytes()).call(slots::ARG4).map_err(|e| alloc::format!("pkgd: {e:?}"))?;
    let mut b = [0u8; 400];
    if r.label() != 0 {
        let n = r.bytes_at(0, &mut b);
        return Err(String::from(core::str::from_utf8(&b[..n]).unwrap_or("?")));
    }
    let n = r.bytes_at(1, &mut b);
    let mut parts = b[..n].split(|&c| c == 0).map(|p| core::str::from_utf8(p).unwrap_or("?"));
    let (digest, path, refs) = (parts.next().unwrap_or("?"), parts.next().unwrap_or("?"), parts.next().unwrap_or(""));
    Ok(alloc::format!("blake3:{digest}\r\n{} bytes  {path}\r\n{refs}\r\n", r.word(0)))
}

fn main(_arg: u64) {
    let con = Console::new();
    let a = prism_commands::args().trim();
    let mut it = a.split_whitespace();
    let sub = it.next().unwrap_or("ls");
    let r = match (sub, it.next()) {
        ("ls" | "refs" | "verify", None) => paged(sub),
        ("get", Some(what)) => get(what),
        _ => {
            con.write(USAGE);
            return;
        }
    };
    let mut o = Out(&con, String::new());
    match r {
        Ok(text) if text.is_empty() => {
            let _ = write!(o, "(empty)\r\n");
        }
        Ok(text) => {
            for line in text.lines() {
                let _ = write!(o, "{line}\r\n");
            }
        }
        Err(e) => {
            let _ = write!(o, "cas {sub}: {e}\r\n");
        }
    }
}
