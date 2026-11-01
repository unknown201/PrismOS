//! `cas`: the node's object store, the store behind everything durable (spec Section 5.4).
//!
//!   cas ls                every object by alias: size, tags, path in the tree, object id
//!   cas refs              only aliased objects
//!   cas get <what>        one object by alias, path or object id prefix
//!   cas link <what> <path>  make the object reachable at a path (a hard link, no copy)
//!   cas gc                drop objects nothing refers to
//!   cas verify            re-hash every object
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use prism_abi::{pkg, slots};
use prism_commands::{Console, Out};
use prism_rt::ipc;

prism_rt::entry!(main);

const USAGE: &str = "usage: cas ls | refs | get <alias|path|id> | link <alias|path|id> <path> | gc | verify\r\n";

fn errtext(r: &ipc::Reply) -> String {
    let mut b = [0u8; 400];
    let n = r.bytes_at(0, &mut b);
    String::from(core::str::from_utf8(&b[..n]).unwrap_or("?"))
}

/// A paged text reply from pkgd: request word 0 is the byte offset, reply word 0 the total.
fn paged(sub: &str) -> Result<String, String> {
    let mut text = String::new();
    loop {
        let r = ipc::Message::new(pkg::CAS).word(text.len() as u64).bytes(sub.as_bytes()).call(slots::ARG4).map_err(|e| alloc::format!("pkgd: {e:?}"))?;
        if r.label() != 0 {
            return Err(errtext(&r));
        }
        let total = r.word(0) as usize;
        let mut b = [0u8; 936];
        let n = r.bytes_at(1, &mut b);
        text.push_str(core::str::from_utf8(&b[..n]).unwrap_or(""));
        if n == 0 || text.len() >= total {
            break;
        }
    }
    Ok(text)
}

fn size_text(s: &str) -> String {
    match s.parse::<u64>() {
        Ok(n) if n >= 1 << 30 => alloc::format!("{:.1} GiB", n as f64 / (1u64 << 30) as f64),
        Ok(n) if n >= 1 << 20 => alloc::format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64),
        Ok(n) if n >= 1 << 10 => alloc::format!("{:.0} KiB", n as f64 / 1024.0),
        Ok(n) => alloc::format!("{n} B"),
        Err(_) => String::from(s),
    }
}

/// `digest\tsize\talias\tversion\ttags\tpath` lines as a table.
fn table(text: &str) -> String {
    let mut out = alloc::format!("{:<44} {:>9}  {:<22} {:<30} {}\r\n", "ALIAS", "SIZE", "TAGS", "PATH", "OBJECT");
    let mut unnamed = 0;
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 6 {
            continue;
        }
        let (digest, size, alias, version, tags, path) = (f[0], f[1], f[2], f[3], f[4], f[5]);
        if alias.is_empty() {
            unnamed += 1;
            let _ = write!(out, "{:<44} {:>9}  {:<22} {:<30} {}..\r\n", "(no alias)", size_text(size), "", "", &digest[..16.min(digest.len())]);
            continue;
        }
        let name = if version == "-" || version.is_empty() { String::from(alias) } else { alloc::format!("{alias}@{version}") };
        let _ = write!(out, "{:<44} {:>9}  {:<22} {:<30} {}..\r\n", name, size_text(size), tags, path, &digest[..16.min(digest.len())]);
    }
    if unnamed > 0 {
        let _ = write!(out, "{unnamed} object(s) without an alias; `cas gc` drops them\r\n");
    }
    out
}

fn get(what: &str) -> Result<String, String> {
    let r = ipc::Message::new(pkg::CAS_GET).bytes(what.as_bytes()).call(slots::ARG4).map_err(|e| alloc::format!("pkgd: {e:?}"))?;
    let mut b = [0u8; 600];
    if r.label() != 0 {
        let n = r.bytes_at(0, &mut b);
        return Err(String::from(core::str::from_utf8(&b[..n]).unwrap_or("?")));
    }
    let n = r.bytes_at(1, &mut b);
    let mut parts = b[..n].split(|&c| c == 0).map(|p| core::str::from_utf8(p).unwrap_or("?"));
    let (digest, opath, refs, tree) = (parts.next().unwrap_or("?"), parts.next().unwrap_or("?"), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    Ok(alloc::format!(
        "object  blake3:{digest}\r\nsize    {} ({} bytes)\r\nrefs    {}\r\npath    {}\r\nstored  {opath}\r\n",
        size_text(&alloc::format!("{}", r.word(0))),
        r.word(0),
        if refs.is_empty() { "(none)" } else { refs },
        if tree.is_empty() { "(none; `cas link` makes one)" } else { tree }
    ))
}

fn link(what: &str, path: &str) -> Result<String, String> {
    let s = alloc::format!("{what}\0{path}");
    let r = ipc::Message::new(pkg::CAS_LINK).bytes(s.as_bytes()).call(slots::ARG4).map_err(|e| alloc::format!("pkgd: {e:?}"))?;
    if r.label() != 0 {
        return Err(errtext(&r));
    }
    Ok(alloc::format!("{path} -> {}..\r\n", &errtext(&r)[..16]))
}

fn main(_arg: u64) {
    let con = Console::new();
    let a = prism_commands::args().trim();
    let words: Vec<&str> = a.split_whitespace().collect();
    let r = match words.as_slice() {
        [] | ["ls"] => paged("ls").map(|t| table(&t)),
        ["refs"] => paged("refs").map(|t| table(&t)),
        ["verify"] | ["gc"] => paged(words[0]).map(|t| t.lines().map(|l| alloc::format!("{l}\r\n")).collect()),
        ["get", what] => get(what),
        ["link", what, path] => link(what, path),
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
            let _ = write!(o, "{text}");
        }
        Err(e) => {
            let _ = write!(o, "cas {}: {e}\r\n", words.first().unwrap_or(&"ls"));
        }
    }
}
