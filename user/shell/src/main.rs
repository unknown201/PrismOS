//! `shell`: a line editor and launcher. Every command is its own program (package): the
//! shell asks `procd` to run `<word> <rest>` on this node with this console, then waits
//! for the process to exit before showing the next prompt.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::cell::Cell;

use prism_abi::console::{MAX_BYTES, READ, SUBSCRIBE, WRITE};
use prism_abi::{CapSlot, procd, slots};
use prism_rt::{cap, ipc};

prism_rt::entry!(main);

const PROCD: CapSlot = slots::ARG3;

struct Console {
    ep: CapSlot,
    /// The input notification the current console instance signals (0 before the first
    /// subscription).
    input_ntf: Cell<CapSlot>,
    /// The console instance we are subscribed to; a restarted console has a new one.
    instance: Cell<u64>,
}

impl Console {
    fn write(&self, s: &str) {
        for chunk in s.as_bytes().chunks(MAX_BYTES) {
            let _ = ipc::Message::new(WRITE).bytes(chunk).call(self.ep);
        }
    }

    /// Ask the (possibly new) console instance to signal us when input arrives.
    fn subscribe(&self) {
        if let Ok(r) = ipc::Message::new(SUBSCRIBE).call(self.ep)
            && let Some(&n) = r.caps().first()
        {
            let old = self.input_ntf.replace(n);
            if old != 0 {
                let _ = cap::delete(old);
            }
        }
    }

    /// Block until at least one byte of input is available; return what was read.
    fn read(&self) -> Vec<u8> {
        let mut buf = [0u8; MAX_BYTES];
        loop {
            if let Ok(r) = ipc::Message::new(READ).call(self.ep) {
                if r.word(0) != self.instance.get() {
                    // A restarted console (package update) starts with no subscribers.
                    self.instance.set(r.word(0));
                    self.subscribe();
                }
                let n = r.bytes_at(1, &mut buf);
                if n > 0 {
                    return buf[..n].to_vec();
                }
            }
            let ntf = self.input_ntf.get();
            if ntf == 0 {
                prism_rt::sys::yield_now();
                continue;
            }
            // Wake once a second anyway, to notice a console that was replaced.
            let _ = ipc::timer_set(ntf, 1000, 1 << 1);
            let _ = ipc::wait(ntf);
        }
    }
}

/// Start `line` as a program on this node and wait for it to finish.
fn launch(con: &Console, line: &str, exit_ntf: CapSlot) {
    let mut words = line.splitn(2, ' ');
    let program = words.next().unwrap_or("").trim();
    let args = words.next().unwrap_or("").trim();
    let blob = alloc::format!("{program}\0{args}\0\0\0");
    let r = match ipc::Message::new(procd::RUN).bytes(blob.as_bytes()).call(PROCD) {
        Ok(r) => r,
        Err(e) => {
            con.write(&alloc::format!("procd: {e:?}\r\n"));
            return;
        }
    };
    if r.label() != 0 {
        let mut b = [0u8; 300];
        let n = r.bytes_at(0, &mut b);
        let msg = core::str::from_utf8(&b[..n]).unwrap_or("?");
        if msg.contains("not installed") {
            con.write(&alloc::format!("{program}: unknown command (try `help`)\r\n"));
        } else {
            con.write(&alloc::format!("{program}: {msg}\r\n"));
        }
        return;
    }
    if r.word(1) == procd::RUN_WORKLOAD {
        // A workload: the machine runs it somewhere; nothing to wait for here.
        let mut b = [0u8; 300];
        let n = r.bytes_at(2, &mut b);
        con.write(&alloc::format!("{}\r\n", core::str::from_utf8(&b[..n]).unwrap_or("")));
        return;
    }
    let pid = r.word(0);
    // Wait for the process to exit; procd signals at once if it already has.
    let for_procd = match cap::copy(0, exit_ntf, 0, prism_abi::Rights::SEND) {
        Ok(c) => c,
        Err(_) => return,
    };
    let _ = ipc::poll(exit_ntf);
    if let Ok(r) = ipc::Message::new(procd::SUBSCRIBE).word(pid).word(1).cap(for_procd).call(PROCD)
        && r.label() == 0
    {
        loop {
            // Once a second, ask procd about the pid: a procd restarted by a package update
            // has forgotten the process and would never signal its exit.
            let _ = ipc::timer_set(exit_ntf, 1000, 1 << 1);
            let bits = ipc::wait(exit_ntf).unwrap_or(1);
            if bits & 1 != 0 {
                break;
            }
            match ipc::Message::new(procd::WHERE).word(pid).call(PROCD) {
                Ok(r) if r.label() == 0 => {}
                _ => break,
            }
        }
    }
}

fn main(_arg: u64) {
    let ep = slots::ARG0;
    let con = Console { ep, input_ntf: Cell::new(0), instance: Cell::new(0) };
    con.subscribe();
    let exit_ntf = ipc::notification_create().expect("exit notification");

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
                    let cmd = String::from(line.trim());
                    if !cmd.is_empty() {
                        launch(&con, &cmd, exit_ntf);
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
                    let _ = ipc::Message::new(prism_abi::console::CLEAR).call(ep);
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
