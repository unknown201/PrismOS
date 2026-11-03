//! `policy`: who may do what (spec Section 5.9).
//!
//!   policy                                       the rules, numbered
//!   policy allow|deny <verb> <what> to <who>[,<who>...]
//!   policy rm <n>
//!
//! verbs: run (a program), use (a service inside a program); read, write and share are
//!        recorded now and enforced by the store in the next stage
//! what:  program:<name>, service:<name>, *
//! who:   user:<name>, group:<name>, tag:<tag> (or the bare tag), *
//!
//! Open by default: a verb and thing no rule mentions is allowed to every account, except
//! the services that reach hardware or the machine itself (gpu, svc, ramdisk, endpoint,
//! login), which need a rule. The first rule about a thing closes it to everyone it does
//! not name. Admins (`role:admin`) are never limited. For example, to let alice run `llm`
//! and bob run `gpu`, both on the GPU:
//!
//!   policy allow use service:gpu to user:alice,user:bob
//!   policy allow run program:llm to user:alice
//!   policy allow run program:gpu to user:bob
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;

use prism_abi::{auth, slots};
use prism_commands::{Console, cprint};
use prism_rt::ipc;

prism_rt::entry!(main);

fn main(_arg: u64) {
    let con = Console::new();
    let args = prism_commands::args().trim();
    let args = if args.is_empty() { "list" } else { args };
    match ipc::Message::new(auth::RULE).bytes(args.as_bytes()).call(slots::AUTH) {
        Ok(r) => {
            let mut b = [0u8; prism_abi::IPC_DATA_BYTES];
            let n = r.bytes_at(0, &mut b);
            let t = String::from_utf8_lossy(&b[..n]).into_owned();
            for line in t.lines() {
                cprint!(&con, "{line}\r\n");
            }
            if r.label() != 0 && t.is_empty() {
                cprint!(&con, "policy: refused\r\n");
            }
        }
        Err(e) => cprint!(&con, "authd: {e:?}\r\n"),
    }
}
