//! `share define <name> //server/share folder <dir> [folder <dir>]... [rw] [credential <name>]`,
//! `share undefine <name>`, `share shares`: the machine's declared shares (procd, admins
//! only; docs/proposals/2026-11-05-cloud-store-shares.md). A program uses one only if its
//! manifest declares it and `policy allow use share:<name> to ...` lets its principal.
#![no_std]
#![no_main]

extern crate alloc;

#[allow(unused_imports)]
use prism_commands::{Console, cprint};

prism_rt::entry!(main);

fn main(_arg: u64) {
    let con = Console::new();
    prism_commands::share_admin(&con, prism_commands::args());
}
