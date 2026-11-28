//! `shell`: a line editor and launcher. Every command is its own program (package): the
//! shell asks `procd` to run `<word> <rest>` on this node with this console, then waits
//! for the process to exit before showing the next prompt.
//!
//! The shell is the console: its programs run as `console` (the machine's admin at the
//! serial line) until someone types `login <name>`; then they run as that person, with
//! that person's limits, until `logout`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::cell::Cell;

use prism_abi::console::{MAX_BYTES, READ, SUBSCRIBE, WRITE};
use prism_abi::{CapSlot, auth, procd, slots};
use prism_rt::{cap, ipc};

prism_rt::entry!(main);

const PROCD: CapSlot = slots::ARG3;
const AUTHD: CapSlot = slots::ARG5;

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
/// Who the console's programs run as: (session badge, name), or None for `console`.
struct Login(Option<(u64, String)>);

fn text_of(r: &ipc::Reply, at: usize) -> String {
    let mut b = [0u8; 300];
    let n = r.bytes_at(at, &mut b);
    String::from_utf8_lossy(&b[..n]).into_owned()
}

fn login(con: &Console, who: &mut Login, name: &str, token: &str) {
    let q = alloc::format!("{name}\n{token}\nconsole");
    match ipc::Message::new(auth::LOGIN).bytes(q.as_bytes()).call(AUTHD) {
        Ok(r) if r.label() == 0 => {
            let badge = r.word(0);
            if let Some((old, _)) = who.0.take() {
                let _ = ipc::Message::new(auth::LOGOUT).word(old).call(AUTHD);
            }
            who.0 = Some((badge, String::from(name)));
            con.write(&alloc::format!("Welcome to PrismOS, {name}. `store cat readme` is the welcome note; `user` shows who you are.\r\n"));
        }
        Ok(r) => con.write(&alloc::format!("login: {}\r\n", text_of(&r, 0))),
        Err(e) => con.write(&alloc::format!("authd: {e:?}\r\n")),
    }
}

fn logout(con: &Console, who: &mut Login) {
    match who.0.take() {
        Some((badge, name)) => {
            let _ = ipc::Message::new(auth::LOGOUT).word(badge).call(AUTHD);
            con.write(&alloc::format!("{name} logged out; the console is the machine's again\r\n"));
        }
        None => con.write("not logged in (this is the console)\r\n"),
    }
}

fn launch(con: &Console, line: &str, exit_ntf: CapSlot, who: &Login) {
    let mut words = line.splitn(2, ' ');
    let program = words.next().unwrap_or("").trim();
    let args = words.next().unwrap_or("").trim();
    // The fifth field: the logged-in person's session, which procd runs the program as.
    let as_badge = who.0.as_ref().map(|(b, _)| alloc::format!("{b}")).unwrap_or_default();
    let blob = alloc::format!("{program}\0{args}\0\0\0{as_badge}\0");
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
    // N14: no network, fabric or pkgd capability (init gives the shell its console, procd and
    // authd only): said once, so the boot log shows it.
    let held: alloc::vec::Vec<&str> = [(slots::ARG1, "network"), (slots::ARG2, "fabric"), (slots::ARG4, "pkgd")].into_iter().filter(|(s, _)| cap::identify(*s).is_ok()).map(|(_, n)| n).collect();
    if held.is_empty() {
        prism_rt::dprintln!("shell: holds no network, fabric or pkgd capability OK");
    } else {
        prism_rt::dprintln!("shell: holds {} (N14: it should not)", held.join(", "));
    }
    let exit_ntf = ipc::notification_create().expect("exit notification");

    con.write("\r\nPrismOS 0.1.0 shell. Type `help`; `login <name>` to work as someone.\r\n");
    let mut line = String::new();
    let mut history: Vec<String> = Vec::new();
    let mut escape: Vec<u8> = Vec::new();
    let mut who = Login(None);
    // `login <name>` without a token asks for one, without echoing it.
    let mut asking_token: Option<String> = None;
    let prompt = |who: &Login| match &who.0 {
        Some((_, n)) => alloc::format!("{n}@prism> "),
        None => String::from("prism> "),
    };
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
                    line.clear();
                    if let Some(name) = asking_token.take() {
                        login(&con, &mut who, &name, &cmd);
                    } else {
                        let words: Vec<&str> = cmd.split_whitespace().collect();
                        match words.as_slice() {
                            // People log in with passkeys, in the web interface (setup
                            // proposal S1); the console is the machine's.
                            ["login", ..] => con.write("people log in to the web interface with a passkey; this console is the machine's and needs no login\r\n"),
                            ["logout"] => logout(&con, &mut who),
                            [] => {}
                            _ => {
                                launch(&con, &cmd, exit_ntf, &who);
                                history.push(cmd);
                            }
                        }
                    }
                    con.write(&prompt(&who));
                }
                0x7f | 0x08 => {
                    if line.pop().is_some() && asking_token.is_none() {
                        con.write("\x08 \x08");
                    }
                }
                0x1b => escape.push(b),
                0x03 => {
                    con.write("^C\r\n");
                    con.write(&prompt(&who));
                    line.clear();
                    asking_token = None;
                }
                0x0c => {
                    let _ = ipc::Message::new(prism_abi::console::CLEAR).call(ep);
                    con.write(&prompt(&who));
                    con.write(&line);
                }
                b if (0x20..0x7f).contains(&b) => {
                    line.push(b as char);
                    let echo = [b];
                    con.write(if asking_token.is_some() { "*" } else { core::str::from_utf8(&echo).unwrap_or("") });
                }
                _ => {}
            }
        }
    }
}
