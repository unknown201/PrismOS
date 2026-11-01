//! `web`: the web interface's address and access token (spec Section 5.8).
//!
//!   web                    where the interface is and whether a token is set
//!   web token <secret>     require this token (its BLAKE3 hash goes to /etc/web.token)
//!   web token off          open the interface to the LAN again
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;

use prism_abi::{CapSlot, fs, net, slots};
use prism_commands::{Console, cprint};
use prism_rt::ipc;

prism_rt::entry!(main);

const NETD: CapSlot = slots::ARG1;
const FSD: CapSlot = slots::ARG6;
const TOKEN_FILE: &str = "/etc/web.token";

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&alloc::format!("{x:02x}"));
    }
    s
}

fn errtext(r: &ipc::Reply) -> String {
    let mut b = [0u8; 128];
    let n = r.bytes_at(0, &mut b);
    String::from_utf8_lossy(&b[..n]).into_owned()
}

fn main(_arg: u64) {
    let con = Console::new();
    let args = prism_commands::args();
    let words: alloc::vec::Vec<&str> = args.split_whitespace().collect();
    match words.as_slice() {
        [] => {
            let addr = match ipc::Message::new(net::INFO).call(NETD) {
                Ok(r) if r.label() == 0 => {
                    let v = r.word(1);
                    alloc::format!("{}.{}.{}.{}", (v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255)
                }
                _ => String::from("<node>"),
            };
            let locked = ipc::Message::new(fs::STAT).bytes(TOKEN_FILE.as_bytes()).call(FSD).map(|r| r.label() == 0).unwrap_or(false);
            cprint!(&con, "web interface: https://{addr}/ (TLS, with the node's certificate) or http://{addr}:8080/\r\n");
            if locked {
                cprint!(&con, "access: token required (set with `web token <secret>`, `web token off` opens it)\r\n");
            } else {
                cprint!(&con, "access: open to the LAN; `web token <secret>` requires a login\r\n");
            }
        }
        ["token", "off"] => match ipc::Message::new(fs::UNLINK).word(0).bytes(TOKEN_FILE.as_bytes()).call(FSD) {
            Ok(r) if r.label() == 0 => cprint!(&con, "token removed: the interface is open to the LAN\r\n"),
            Ok(r) => cprint!(&con, "web: {}\r\n", errtext(&r)),
            Err(e) => cprint!(&con, "fsd: {e:?}\r\n"),
        },
        ["token", secret] => {
            let _ = ipc::Message::new(fs::MKDIR).bytes(b"/etc").call(FSD);
            let digest = hex(blake3::hash(secret.as_bytes()).as_bytes());
            let r = ipc::Message::new(fs::OPEN).word(fs::OPEN_CREATE | fs::OPEN_TRUNC).bytes(TOKEN_FILE.as_bytes()).call(FSD);
            match r {
                Ok(r) if r.label() == 0 => {
                    let ino = r.word(0);
                    match ipc::Message::new(fs::WRITE).word(ino).word(0).bytes(digest.as_bytes()).call(FSD) {
                        Ok(w) if w.label() == 0 => cprint!(&con, "token set: browsers must log in (the hash is in {TOKEN_FILE})\r\n"),
                        Ok(w) => cprint!(&con, "web: {}\r\n", errtext(&w)),
                        Err(e) => cprint!(&con, "fsd: {e:?}\r\n"),
                    }
                }
                Ok(r) => cprint!(&con, "web: {}\r\n", errtext(&r)),
                Err(e) => cprint!(&con, "fsd: {e:?}\r\n"),
            }
        }
        _ => cprint!(&con, "usage: web | web token <secret> | web token off\r\n"),
    }
}
