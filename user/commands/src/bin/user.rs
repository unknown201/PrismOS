//! `user`: accounts (spec Section 5.9).
//!
//!   user                                   who am I, with my tags
//!   user list | sessions                   accounts; sessions on this node
//!   user add <name> [group] [tag...]       a person (with an invite) or a group, e.g.
//!                                          `user add bob team:ml`
//!   user invite <name>                     a new one-time invite (24 h): it enrolls a passkey
//!   user tag <name> +tag|-tag...           tags, e.g. +role:admin, +team:ml
//!   user join|leave <name> <group>
//!   user limit <name> memory <MiB>|procs <n>|store <MiB>|nodes <n>   0 = the default
//!   user del <name> | kick <name>
//!   user keys [<name>] | unkey [<name>] <n>   passkeys (your own without a name; added from the
//!                                          web interface's Add passkey)
//!   user audit [n] [word...]               the last lines of the audit trail (those with
//!                                          every word: a name, an event, a path)
//!
//! Everything but `user` alone is an admin's (the console is one).
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;

use prism_abi::{auth, slots};
use prism_commands::{Console, cprint};
use prism_rt::ipc;

prism_rt::entry!(main);

fn text(r: &ipc::Reply) -> String {
    let mut b = [0u8; prism_abi::IPC_DATA_BYTES];
    let n = r.bytes_at(0, &mut b);
    String::from_utf8_lossy(&b[..n]).into_owned()
}

/// A failed call: InvalidCap is not authd's answer but this program having no
/// capability for it (started without the `auth` service).
fn failed(e: prism_abi::Error) -> String {
    match e {
        prism_abi::Error::InvalidCap => String::from("user: no authd capability (started without the auth service)"),
        e => alloc::format!("authd: {e:?}"),
    }
}

fn show(con: &Console, r: Result<ipc::Reply, prism_abi::Error>) {
    match r {
        Ok(r) => {
            let t = text(&r);
            for line in t.lines() {
                cprint!(con, "{line}\r\n");
            }
            if r.label() != 0 && t.is_empty() {
                cprint!(con, "user: refused\r\n");
            }
        }
        Err(e) => cprint!(con, "{}\r\n", failed(e)),
    }
}

fn main(_arg: u64) {
    let con = Console::new();
    let args = prism_commands::args().trim();
    let mut words = args.split_whitespace();
    match words.next() {
        None => match ipc::Message::new(auth::WHOAMI).word(0).call(slots::AUTH) {
            Ok(r) if r.label() == 0 => {
                let id = r.word(0);
                let mut b = [0u8; 400];
                let n = r.bytes_at(1, &mut b);
                let t = String::from_utf8_lossy(&b[..n]).into_owned();
                let (name, tags) = t.split_once('\t').unwrap_or((&t, ""));
                cprint!(&con, "{name} (principal {id})\r\ntags: {}\r\n", tags.replace(',', " "));
            }
            Ok(r) => cprint!(&con, "user: {}\r\n", text(&r)),
            Err(e) => cprint!(&con, "{}\r\n", failed(e)),
        },
        Some("audit") => {
            // Page backwards from the end, then print oldest first.
            let rest: alloc::vec::Vec<&str> = words.collect();
            let (want, filter) = match rest.first().and_then(|w| w.parse::<u64>().ok()) {
                Some(n) => (n, rest[1..].join(" ")),
                None => (20, rest.join(" ")),
            };
            let want = want.clamp(1, 200);
            let mut pages: alloc::vec::Vec<String> = alloc::vec::Vec::new();
            let mut got = 0u64;
            while got < want {
                match ipc::Message::new(auth::AUDIT).word(want - got).word(got).bytes(filter.as_bytes()).call(slots::AUTH) {
                    Ok(r) if r.label() == 0 => {
                        let n = r.word(0);
                        let mut b = [0u8; prism_abi::IPC_DATA_BYTES];
                        let k = r.bytes_at(1, &mut b);
                        if n == 0 {
                            break;
                        }
                        pages.push(String::from_utf8_lossy(&b[..k]).into_owned());
                        got += n;
                    }
                    Ok(r) => {
                        cprint!(&con, "user: {}\r\n", text(&r));
                        return;
                    }
                    Err(e) => {
                        cprint!(&con, "{}\r\n", failed(e));
                        return;
                    }
                }
            }
            for page in pages.iter().rev() {
                for line in page.lines() {
                    cprint!(&con, "{line}\r\n");
                }
            }
        }
        Some(_) => show(&con, ipc::Message::new(auth::USER).bytes(args.as_bytes()).call(slots::AUTH)),
    }
}
