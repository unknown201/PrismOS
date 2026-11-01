//! `gpu`: the node's GPU through `gpud` (Milestone 5): identification, register peek and
//! poke, the VBIOS image table, the firmware set, and booting GSP-RM.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use core::fmt::Write;

use prism_abi::{gpu, slots};
use prism_commands::{Console, Out, cprint};
use prism_rt::ipc;

prism_rt::entry!(main);

const GPUD: prism_abi::CapSlot = slots::ARG7;
const USAGE: &str = "usage: gpu [info] | rd <hex offset> | wr <hex offset> <hex value> | bios | fw | boot | chan | run\r\n";

fn errtext(r: &ipc::Reply) -> String {
    let mut b = [0u8; 256];
    let n = r.bytes_at(0, &mut b);
    String::from(core::str::from_utf8(&b[..n]).unwrap_or("?"))
}

fn parse_hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s.trim_start_matches("0x").trim_start_matches("0X"), 16).ok()
}

fn info(con: &Console) {
    let r = match ipc::Message::new(gpu::INFO).call(GPUD) {
        Ok(r) => r,
        Err(e) => {
            cprint!(con, "gpud: {e:?}\r\n");
            return;
        }
    };
    if r.label() != 0 {
        cprint!(con, "gpu: {}\r\n", errtext(&r));
        return;
    }
    let mut b = [0u8; 256];
    let n = r.bytes_at(12, &mut b);
    let mut o = Out(con, String::new());
    let _ = write!(o, "{}\r\n", core::str::from_utf8(&b[..n]).unwrap_or("?"));
    let _ = write!(o, "  BOOT_0 {:#010x}  BOOT_42 {:#010x}  chipset {:#x}\r\n", r.word(0), r.word(11), r.word(1));
    let _ = write!(o, "  GFW boot {}\r\n", if r.word(4) == 0xFF { "done" } else { "not done" });
    let _ = write!(o, "  VRAM {} MiB (local memory range), {} MiB usable (GFW)\r\n", r.word(2) >> 20, r.word(3));
    let _ = write!(o, "  BAR0 {:#x} +{:#x} (registers)\r\n  BAR1 {:#x} +{:#x} (frame buffer window)\r\n  BAR3 {:#x} +{:#x}\r\n", r.word(5), r.word(6), r.word(7), r.word(8), r.word(9), r.word(10));
}

fn reg(con: &Console, off: u64, write: Option<u64>) {
    let m = match write {
        Some(v) => ipc::Message::new(gpu::WRITE).word(off).word(v),
        None => ipc::Message::new(gpu::READ).word(off),
    };
    match m.call(GPUD) {
        Ok(r) if r.label() == 0 => cprint!(con, "{off:#08x} = {:#010x}\r\n", r.word(0)),
        Ok(r) => cprint!(con, "gpu: {}\r\n", errtext(&r)),
        Err(e) => cprint!(con, "gpud: {e:?}\r\n"),
    }
}

fn bios(con: &Console, label: u64) {
    let mut from = 0u64;
    loop {
        let r = match ipc::Message::new(label).word(from).call(GPUD) {
            Ok(r) => r,
            Err(e) => {
                cprint!(con, "gpud: {e:?}\r\n");
                return;
            }
        };
        if r.label() != 0 {
            cprint!(con, "gpu: {}\r\n", errtext(&r));
            return;
        }
        let total = r.word(0);
        let mut b = [0u8; gpu::MAX_BYTES];
        let n = r.bytes_at(1, &mut b);
        if n == 0 {
            return;
        }
        con.write(&core::str::from_utf8(&b[..n]).unwrap_or("?").replace('\n', "\r\n"));
        from += n as u64;
        if from >= total {
            return;
        }
    }
}

fn main(_arg: u64) {
    let con = Console::new();
    let args = prism_commands::args();
    let mut it = args.split_whitespace();
    match (it.next(), it.next(), it.next()) {
        (None, _, _) | (Some("info"), _, _) => info(&con),
        (Some("rd"), Some(o), _) => match parse_hex(o) {
            Some(off) => reg(&con, off, None),
            None => con.write(USAGE),
        },
        (Some("wr"), Some(o), Some(v)) => match (parse_hex(o), parse_hex(v)) {
            (Some(off), Some(val)) => reg(&con, off, Some(val)),
            _ => con.write(USAGE),
        },
        (Some("bios"), _, _) => bios(&con, gpu::BIOS),
        (Some("fw"), _, _) => bios(&con, gpu::FIRMWARE),
        (Some("boot"), _, _) => bios(&con, gpu::BOOT),
        (Some("chan"), _, _) => bios(&con, gpu::CHANNEL),
        (Some("run"), _, _) => bios(&con, gpu::RUN),
        _ => con.write(USAGE),
    }
}
