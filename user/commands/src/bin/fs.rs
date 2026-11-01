//! `fs`: the node's shared file system (`fsd`), the same tree Linux programs see at `/data`.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use prism_abi::{fs, slots};
use prism_commands::{Console, Out, cprint};
use prism_rt::ipc;

prism_rt::entry!(main);

const FSD: prism_abi::CapSlot = slots::ARG6;
// (bulk writes use fs::WRITE_FRAME with a Frame cap; see `gpu render`)
const USAGE: &str = "usage: fs ls [path] | cat <path> | write <path> <text> | append <path> <text> | mkdir <path> | rm [-r] <path> | mv <from> <to> | ln <existing> <new> | info\r\n";

fn errtext(r: &ipc::Reply) -> String {
    let mut b = [0u8; 128];
    let n = r.bytes_at(0, &mut b);
    alloc::format!("error {}: {}", r.label(), core::str::from_utf8(&b[..n]).unwrap_or("?"))
}

fn ls(o: &mut Out, path: &str) {
    let mut start = 0u64;
    loop {
        let r = match ipc::Message::new(fs::READDIR).word(start).bytes(path.as_bytes()).call(FSD) {
            Ok(r) => r,
            Err(e) => {
                let _ = write!(o, "fsd: {e:?}\r\n");
                return;
            }
        };
        if r.label() != 0 {
            let _ = write!(o, "fs ls {path}: {}\r\n", errtext(&r));
            return;
        }
        let (count, total) = (r.word(0), r.word(1));
        let mut b = [0u8; fs::MAX_BYTES];
        let n = r.bytes_at(2, &mut b);
        for e in b[..n].split(|&c| c == 0).filter(|e| !e.is_empty()) {
            let line = core::str::from_utf8(e).unwrap_or("?");
            let mut parts = line.splitn(3, ' ');
            let (kind, size, name) = (parts.next().unwrap_or("?"), parts.next().unwrap_or("0"), parts.next().unwrap_or("?"));
            let _ = write!(o, "{:<2}{:>9}  {}{}\r\n", kind, size, name, if kind == "d" { "/" } else { "" });
        }
        start += count;
        if count == 0 || start >= total {
            if total == 0 {
                let _ = write!(o, "(empty)\r\n");
            }
            return;
        }
    }
}

fn cat(con: &Console, path: &str) {
    let r = match ipc::Message::new(fs::OPEN).word(0).bytes(path.as_bytes()).call(FSD) {
        Ok(r) => r,
        Err(e) => {
            cprint!(con, "fsd: {e:?}\r\n");
            return;
        }
    };
    if r.label() != 0 {
        cprint!(con, "fs cat {path}: {}\r\n", errtext(&r));
        return;
    }
    let ino = r.word(0);
    let mut off = 0u64;
    let mut text = String::new();
    while let Ok(r) = ipc::Message::new(fs::READ).word(ino).word(off).word(fs::MAX_BYTES as u64).call(FSD) {
        let mut b = [0u8; fs::MAX_BYTES];
        let n = r.bytes_at(0, &mut b);
        if r.label() != 0 || n == 0 {
            break;
        }
        text.push_str(&String::from_utf8_lossy(&b[..n]));
        off += n as u64;
    }
    let mut o = Out(con, String::new());
    for line in text.lines() {
        let _ = write!(o, "{line}\r\n");
    }
}

fn put(con: &Console, path: &str, text: &str, append: bool) {
    let flags = fs::OPEN_CREATE | if append { 0 } else { fs::OPEN_TRUNC };
    let r = match ipc::Message::new(fs::OPEN).word(flags).bytes(path.as_bytes()).call(FSD) {
        Ok(r) => r,
        Err(e) => {
            cprint!(con, "fsd: {e:?}\r\n");
            return;
        }
    };
    if r.label() != 0 {
        cprint!(con, "fs {path}: {}\r\n", errtext(&r));
        return;
    }
    let ino = r.word(0);
    let data = alloc::format!("{text}\n");
    let mut off = if append { u64::MAX } else { 0 };
    for chunk in data.as_bytes().chunks(fs::MAX_BYTES) {
        match ipc::Message::new(fs::WRITE).word(ino).word(off).bytes(chunk).call(FSD) {
            Ok(r) if r.label() == 0 => {
                if off != u64::MAX {
                    off += chunk.len() as u64;
                }
            }
            Ok(r) => {
                cprint!(con, "fs {path}: {}\r\n", errtext(&r));
                return;
            }
            Err(e) => {
                cprint!(con, "fsd: {e:?}\r\n");
                return;
            }
        }
    }
    cprint!(con, "{} {} bytes to {path}\r\n", if append { "appended" } else { "wrote" }, data.len());
}

fn simple(con: &Console, what: &str, m: ipc::Message<'static>) {
    match m.call(FSD) {
        Ok(r) if r.label() == 0 => cprint!(con, "ok\r\n"),
        Ok(r) => cprint!(con, "{what}: {}\r\n", errtext(&r)),
        Err(e) => cprint!(con, "fsd: {e:?}\r\n"),
    }
}

fn main(_arg: u64) {
    let con = Console::new();
    let a = prism_commands::args().trim();
    let words: Vec<&str> = a.split_whitespace().collect();
    match words.first().copied().unwrap_or("ls") {
        "ls" => {
            let mut o = Out(&con, String::new());
            ls(&mut o, words.get(1).copied().unwrap_or("/"));
        }
        "cat" if words.len() == 2 => cat(&con, words[1]),
        "write" | "append" if words.len() >= 2 => {
            let text = a.splitn(3, char::is_whitespace).nth(2).unwrap_or("").trim_start();
            put(&con, words[1], text, words[0] == "append");
        }
        "mkdir" if words.len() == 2 => simple(&con, "fs mkdir", ipc::Message::new(fs::MKDIR).bytes(words[1].as_bytes())),
        "rm" if words.len() == 2 => simple(&con, "fs rm", ipc::Message::new(fs::UNLINK).word(0).bytes(words[1].as_bytes())),
        "rm" if words.len() == 3 && words[1] == "-r" => simple(&con, "fs rm", ipc::Message::new(fs::UNLINK).word(1).bytes(words[2].as_bytes())),
        "mv" if words.len() == 3 => {
            let both = alloc::format!("{}\0{}", words[1], words[2]);
            simple(&con, "fs mv", ipc::Message::new(fs::RENAME).bytes(both.as_bytes()));
        }
        "ln" if words.len() == 3 => {
            let both = alloc::format!("{}\0{}", words[1], words[2]);
            simple(&con, "fs ln", ipc::Message::new(fs::LINK).bytes(both.as_bytes()));
        }
        "info" => match ipc::Message::new(fs::INFO).call(FSD) {
            Ok(r) if r.label() == 0 => {
                let (total, free, bs) = (r.word(0), r.word(1), r.word(2));
                cprint!(
                    &con,
                    "shared file system (fsd, /data in Linux programs): {} KiB total, {} KiB free, {} of {} inodes used, {} byte blocks\r\n",
                    total * bs / 1024,
                    free * bs / 1024,
                    r.word(3),
                    r.word(4),
                    bs
                );
            }
            Ok(r) => cprint!(&con, "fs info: {}\r\n", errtext(&r)),
            Err(e) => cprint!(&con, "fsd: {e:?}\r\n"),
        },
        _ => cprint!(&con, "{USAGE}"),
    }
}
