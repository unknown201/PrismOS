//! `gpu`: the node's GPU through `gpud` (Milestone 5): identification, register peek and
//! poke, the VBIOS image table, the firmware set, and booting GSP-RM.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use core::fmt::Write;

use prism_abi::{Rights, gpu, slots};
use prism_commands::{Console, Out, cprint};
use prism_rt::{cap, ipc, mem};

prism_rt::entry!(main);

const GPUD: prism_abi::CapSlot = slots::ARG7;
const STORE: prism_abi::CapSlot = slots::ARG6;
const USAGE: &str = "usage: gpu [info] | rd <hex offset> | wr <hex offset> <hex value> | bios | fw | boot | chan | run | nvdec | broker-test | render rt|tri [<w> <h> [<param>]] [<name>]\r\n";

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

/// Ask gpud for an image and write it as a 32-bit BMP to /www/<name>.bmp on the shared
/// file system (nginx serves it at /data/<name>.bmp).
fn render(con: &Console, scene: &str, rest: &[&str]) {
    let (scene_id, default_param) = match scene {
        "rt" => (gpu::SCENE_RAYTRACE, 0u64),
        "tri" => (gpu::SCENE_TRIANGLES, 100_000u64),
        _ => {
            con.write(USAGE);
            return;
        }
    };
    let num = |i: usize, d: u64| rest.get(i).and_then(|s| s.parse::<u64>().ok()).unwrap_or(d);
    let (w, h) = (num(0, 1024), num(1, 768));
    let param = num(2, default_param);
    let name = rest.iter().find(|s| s.parse::<u64>().is_err()).copied().unwrap_or(scene);
    let t0 = prism_rt::sys::uptime_us();
    let r = match ipc::Message::new(gpu::RENDER).word(scene_id).word(w).word(h).word(param).call(GPUD) {
        Ok(r) => r,
        Err(e) => {
            cprint!(con, "gpud: {e:?}\r\n");
            return;
        }
    };
    if r.label() != 0 {
        cprint!(con, "gpu render: {}\r\n", errtext(&r));
        return;
    }
    let (bytes, w, h) = (r.word(0) as usize, r.word(1) as u32, r.word(2) as u32);
    let mut rep = [0u8; gpu::MAX_BYTES];
    let n = r.bytes_at(3, &mut rep);
    let Some(&frame) = r.caps().first() else {
        cprint!(con, "gpu render: no image frame in the reply\r\n");
        return;
    };
    con.write(&core::str::from_utf8(&rep[..n]).unwrap_or("?").replace('\n', "\r\n"));
    let render_us = prism_rt::sys::uptime_us() - t0;
    let pages = (bytes as u64).div_ceil(4096);
    let va = match mem::map_frame(frame, pages, Rights::READ) {
        Ok(va) => va,
        Err(e) => {
            cprint!(con, "gpu render: map image: {e:?}\r\n");
            return;
        }
    };
    // SAFETY: pages read-only pages mapped at va for the life of this process.
    let pixels = unsafe { core::slice::from_raw_parts(va as *const u8, bytes) };
    let path = alloc::format!("/www/{name}.bmp");
    let mut header = [0u8; 54];
    let total = 54 + bytes as u32;
    header[0] = b'B';
    header[1] = b'M';
    header[2..6].copy_from_slice(&total.to_le_bytes());
    header[10..14].copy_from_slice(&54u32.to_le_bytes());
    header[14..18].copy_from_slice(&40u32.to_le_bytes());
    header[18..22].copy_from_slice(&w.to_le_bytes());
    header[22..26].copy_from_slice(&h.to_le_bytes());
    header[26..28].copy_from_slice(&1u16.to_le_bytes());
    header[28..30].copy_from_slice(&32u16.to_le_bytes());
    header[34..38].copy_from_slice(&(bytes as u32).to_le_bytes());
    header[38..42].copy_from_slice(&2835u32.to_le_bytes());
    header[42..46].copy_from_slice(&2835u32.to_le_bytes());
    let t1 = prism_rt::sys::uptime_us();
    let ok = (|| -> Result<(), String> {
        // The image is a node tagged `image bmp render www`, filed under /www: `www` is what
        // nginx may read (it runs as its own service principal).
        let s = prism_store::Store(STORE);
        let id = match s.node(&path) {
            Ok(id) => id,
            Err(_) => s.create(&["image", "bmp", "render", "www"], Some(&path), true).map_err(|e| alloc::format!("{path}: {}", e.msg))?,
        };
        let (h, _) = s.open(id, prism_abi::store::OPEN_WRITE | prism_abi::store::OPEN_TRUNC).map_err(|e| e.msg)?;
        let r = (|| {
            s.write(h, 0, &header)?;
            // The pixels go as the frame itself: casd maps it and chunks it.
            s.write_frame(h, 54, bytes, frame)
        })();
        let c = s.close(h);
        r.and(c.map(|_| (0, 0))).map_err(|e| alloc::format!("write {path}: {}", e.msg))?;
        let _ = pixels;
        Ok(())
    })();
    let _ = mem::unmap_from(0, va, pages);
    let _ = cap::delete(frame);
    match ok {
        Ok(()) => cprint!(con, "{w}x{h} image: render {} ms, wrote {} bytes to {path} in {} ms (nginx: /data/{name}.bmp)\r\n", render_us / 1000, total, (prism_rt::sys::uptime_us() - t1) / 1000),
        Err(e) => cprint!(con, "gpu render: {e}\r\n"),
    }
}

fn main(_arg: u64) {
    let con = Console::new();
    let args = prism_commands::args();
    let mut it = args.split_whitespace();
    let all: alloc::vec::Vec<&str> = args.split_whitespace().collect();
    if all.first() == Some(&"render") {
        match all.get(1) {
            Some(scene) => render(&con, scene, &all[2..]),
            None => con.write(USAGE),
        }
        return;
    }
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
        (Some("nvdec"), _, _) => bios(&con, gpu::NVDEC),
        (Some("broker-test"), _, _) => match prism_commands::gpu_buffer_test::run(GPUD) {
            Ok(true) => con.write("gpu: broker isolation and hardware transfers OK\r\n"),
            Ok(false) => con.write("gpu: broker isolation OK (no GPU; hardware transfers untested)\r\n"),
            Err(e) => cprint!(&con, "gpu: broker test FAILED: {e}\r\n"),
        },
        _ => con.write(USAGE),
    }
}
