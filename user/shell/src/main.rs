//! `shell`: the Milestone 1 interactive shell. Talks to the console service over IPC.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;

use prism_abi::console::{CLEAR, MAX_BYTES, READ, SUBSCRIBE, WRITE};
use prism_abi::net;
use prism_abi::{CapSlot, slots};
use prism_rt::{cap, ipc, sys};

prism_rt::entry!(main);

struct Console {
    ep: CapSlot,
    input_ntf: CapSlot,
}

impl Console {
    fn write(&self, s: &str) {
        for chunk in s.as_bytes().chunks(MAX_BYTES) {
            let _ = ipc::Message::new(WRITE).bytes(chunk).call(self.ep);
        }
    }

    /// Block until at least one byte of input is available; return what was read.
    fn read(&self) -> Vec<u8> {
        let mut buf = [0u8; MAX_BYTES];
        loop {
            if let Ok(r) = ipc::Message::new(READ).call(self.ep) {
                let n = r.bytes_at(0, &mut buf);
                if n > 0 {
                    return buf[..n].to_vec();
                }
            }
            let _ = ipc::wait(self.input_ntf);
        }
    }

    fn clear(&self) {
        let _ = ipc::Message::new(CLEAR).call(self.ep);
    }
}

struct Out<'a>(&'a Console, String);

impl Write for Out<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.1.push_str(s);
        Ok(())
    }
}

impl Drop for Out<'_> {
    fn drop(&mut self) {
        self.0.write(&self.1);
    }
}

macro_rules! cprint {
    ($con:expr, $($arg:tt)*) => {{ let mut o = Out($con, String::new()); let _ = write!(o, $($arg)*); }};
}

fn main(_arg: u64) {
    let ep = slots::ARG0;
    let sub = ipc::Message::new(SUBSCRIBE).call(ep).expect("subscribe to console");
    let input_ntf = *sub.caps().first().expect("console returned no notification");
    let con = Console { ep, input_ntf };

    con.write("\r\nPrismOS 0.1.0 shell. Type `help`.\r\n");
    let mut line = String::new();
    let mut history: Vec<String> = Vec::new();
    let mut escape: Vec<u8> = Vec::new();
    con.write("prism> ");
    loop {
        for b in con.read() {
            if !escape.is_empty() {
                escape.push(b);
                if escape.len() == 3 {
                    if escape == b"\x1b[A"
                        && let Some(prev) = history.last()
                    {
                        // Replace the current line with the previous command.
                        let erase: String = core::iter::repeat_n("\x08 \x08", line.chars().count()).collect();
                        con.write(&erase);
                        line = prev.clone();
                        con.write(&line);
                    }
                    escape.clear();
                }
                continue;
            }
            match b {
                b'\r' | b'\n' => {
                    con.write("\r\n");
                    let cmd = line.trim().to_string();
                    if !cmd.is_empty() {
                        run(&con, &cmd);
                        history.push(cmd);
                    }
                    line.clear();
                    con.write("prism> ");
                }
                0x7f | 0x08 => {
                    if line.pop().is_some() {
                        con.write("\x08 \x08");
                    }
                }
                0x1b => escape.push(b),
                0x03 => {
                    con.write("^C\r\nprism> ");
                    line.clear();
                }
                0x0c => {
                    con.clear();
                    con.write("prism> ");
                    con.write(&line);
                }
                b if (0x20..0x7f).contains(&b) => {
                    line.push(b as char);
                    con.write(core::str::from_utf8(&[b]).unwrap_or(""));
                }
                _ => {}
            }
        }
    }
}

fn parse_ipv4(s: &str) -> Option<u32> {
    let mut out = [0u8; 4];
    let mut n = 0;
    for part in s.trim().split('.') {
        if n == 4 {
            return None;
        }
        out[n] = part.parse().ok()?;
        n += 1;
    }
    (n == 4).then(|| u32::from_be_bytes(out))
}

fn ping(con: &Console, target: &str) {
    let Some(ip) = parse_ipv4(target) else {
        cprint!(con, "usage: ping <ipv4>\r\n");
        return;
    };
    let sub = match ipc::Message::new(net::SUBSCRIBE).call(slots::ARG1) {
        Ok(r) => *r.caps().first().unwrap_or(&0),
        Err(e) => {
            cprint!(con, "netd: {e:?}\r\n");
            return;
        }
    };
    let mut buf = [0u8; net::MAX_BYTES];
    for seq in 1..=3u32 {
        let mut payload = *b"PING\0\0\0\0";
        payload[4..].copy_from_slice(&seq.to_le_bytes());
        let sent = sys::uptime_ms();
        match ipc::Message::new(net::UDP_SEND).word(ip as u64).word(net::FABRIC_PORT as u64).bytes(&payload).call(slots::ARG1) {
            Ok(r) if r.label() == 0 => {}
            Ok(r) => {
                cprint!(con, "send failed ({})\r\n", r.label());
                return;
            }
            Err(e) => {
                cprint!(con, "netd: {e:?}\r\n");
                return;
            }
        }
        // Wait up to ~1 s for the matching PONG.
        let mut got = None;
        while sys::uptime_ms() - sent < 1000 && got.is_none() {
            if let Ok(r) = ipc::Message::new(net::UDP_RECV).call(slots::ARG1) {
                let n = r.bytes_at(2, &mut buf);
                if n >= 8 && &buf[..4] == b"PONG" && buf[4..8] == seq.to_le_bytes() {
                    got = Some(sys::uptime_ms() - sent);
                    break;
                }
                if n == 0 {
                    // Nothing queued: block until netd signals or a short time passes.
                    let _ = ipc::poll(sub);
                    sys::yield_now();
                }
            }
        }
        let ipb = ip.to_be_bytes();
        match got {
            Some(ms) => cprint!(con, "PONG from {}.{}.{}.{}: seq={seq} time={ms} ms\r\n", ipb[0], ipb[1], ipb[2], ipb[3]),
            None => cprint!(con, "no reply from {}.{}.{}.{}: seq={seq}\r\n", ipb[0], ipb[1], ipb[2], ipb[3]),
        }
    }
    let _ = cap::delete(sub);
}

fn run(con: &Console, cmd: &str) {
    let mut parts = cmd.splitn(2, ' ');
    let name = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("").trim();
    match name {
        "help" => cprint!(
            con,
            "commands:\r\n  help            this text\r\n  echo <text>     print text\r\n  uptime          milliseconds since boot\r\n  caps            list this process's capabilities\r\n  net             link, MAC and IPv4 address from netd\r\n  ping <ipv4>     UDP ping to another PrismOS node (port 7700)\r\n  clear           clear the screen\r\n  yield           give up the CPU once\r\n  fault           dereference a null pointer (kernel kills this thread)\r\n  panic           Rust panic in the shell\r\n"
        ),
        "net" => match ipc::Message::new(net::INFO).call(slots::ARG1) {
            Ok(r) => {
                let mac = r.word(0).to_be_bytes();
                let ip = (r.word(1) as u32).to_be_bytes();
                let gw = (r.word(3) as u32).to_be_bytes();
                cprint!(
                    con,
                    "link {}  mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\r\nipv4 {}.{}.{}.{}/{}  gateway {}.{}.{}.{}\r\n",
                    if r.word(4) != 0 { "up" } else { "down" },
                    mac[2], mac[3], mac[4], mac[5], mac[6], mac[7],
                    ip[0], ip[1], ip[2], ip[3], r.word(2),
                    gw[0], gw[1], gw[2], gw[3]
                );
            }
            Err(e) => cprint!(con, "netd: {e:?}\r\n"),
        },
        "ping" => ping(con, rest),
        "echo" => cprint!(con, "{rest}\r\n"),
        "uptime" => {
            let ms = sys::uptime_ms();
            cprint!(con, "{}.{:03} s\r\n", ms / 1000, ms % 1000);
        }
        "caps" => {
            let mut o = Out(con, String::new());
            for slot in 1..32u32 {
                if let Ok((kind, rights)) = cap::identify(slot) {
                    let _ = write!(o, "  slot {slot:>2}: {kind:?} {rights:?}\r\n");
                }
            }
        }
        "clear" => con.clear(),
        "yield" => sys::yield_now(),
        "fault" => {
            con.write("dereferencing 0x0...\r\n");
            // SAFETY: deliberately not safe; this is the test.
            unsafe { core::ptr::read_volatile(core::ptr::null::<u64>()) };
        }
        "panic" => panic!("shell panic requested by user"),
        _ => cprint!(con, "unknown command: {name} (try `help`)\r\n"),
    }
}
