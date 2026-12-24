//! Shared pieces of the PrismOS command programs. Every entry in `help` is its own
//! package and process; this library holds what they share: the console client, output
//! buffering, fabric and procd helpers, and the command implementations.
//!
//! Capability slots a command receives from `procd` (declared in its manifest):
//! ARG0 console (always), ARG1 net, ARG2 fabric, ARG3 procd, ARG4 pkgd, ARG5 svc, ARG6 fs,
//! ARG7 gpu.

#![no_std]

extern crate alloc;
pub mod gpu_buffer_test;

pub mod detect;
pub mod files;
pub mod llm;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use prism_abi::console::{CLEAR, MAX_BYTES, WRITE};
use prism_abi::{CapSlot, fabric, net, pkg, procd, slots};
use prism_rt::{cap, ipc, sys};

pub use prism_abi::ProgramInfo;

/// The console this command prints to.
pub struct Console {
    pub ep: CapSlot,
}

impl Console {
    pub fn new() -> Console {
        Console { ep: slots::ARG0 }
    }

    pub fn write(&self, s: &str) {
        for chunk in s.as_bytes().chunks(MAX_BYTES) {
            let _ = ipc::Message::new(WRITE).bytes(chunk).call(self.ep);
        }
    }

    pub fn clear(&self) {
        let _ = ipc::Message::new(CLEAR).call(self.ep);
    }
}

impl Default for Console {
    fn default() -> Self {
        Self::new()
    }
}

/// Buffered output flushed to the console on drop, so a table is one WRITE.
pub struct Out<'a>(pub &'a Console, pub String);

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

#[macro_export]
macro_rules! cprint {
    ($con:expr, $($arg:tt)*) => {{ use core::fmt::Write; let mut o = $crate::Out($con, alloc::string::String::new()); let _ = write!(o, $($arg)*); }};
}

/// Lines typed at the console, for a command that asks something (`cluster setup`). The
/// shell waits for the command to exit meanwhile, so the input is the command's.
pub struct Input {
    ep: CapSlot,
    ntf: CapSlot,
    pending: Vec<u8>,
    after_cr: bool,
}

impl Input {
    pub fn new(con: &Console) -> Input {
        let ntf = ipc::Message::new(prism_abi::console::SUBSCRIBE).call(con.ep).ok().and_then(|r| r.caps().first().copied()).unwrap_or(0);
        Input { ep: con.ep, ntf, pending: Vec::new(), after_cr: false }
    }

    fn byte(&mut self) -> u8 {
        loop {
            if !self.pending.is_empty() {
                return self.pending.remove(0);
            }
            let mut buf = [0u8; prism_abi::console::MAX_BYTES];
            if let Ok(r) = ipc::Message::new(prism_abi::console::READ).call(self.ep) {
                let n = r.bytes_at(1, &mut buf);
                self.pending.extend_from_slice(&buf[..n]);
                if n > 0 {
                    continue;
                }
            }
            if self.ntf == 0 {
                sys::yield_now();
            } else {
                // Wake once a second anyway (a console restarted by an update).
                let _ = ipc::timer_set(self.ntf, 1000, 1 << 1);
                let _ = ipc::wait(self.ntf);
            }
        }
    }

    /// One line after `prompt`, echoed and editable with backspace; None on Ctrl-C.
    pub fn line(&mut self, con: &Console, prompt: &str) -> Option<String> {
        con.write(prompt);
        let mut line = String::new();
        loop {
            let b = self.byte();
            let after_cr = core::mem::replace(&mut self.after_cr, b == b'\r');
            match b {
                b'\n' if after_cr => {}
                b'\r' | b'\n' => {
                    con.write("\r\n");
                    return Some(line);
                }
                0x7f | 0x08 => {
                    if line.pop().is_some() {
                        con.write("\x08 \x08");
                    }
                }
                0x03 => {
                    con.write("^C\r\n");
                    return None;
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

impl Drop for Input {
    fn drop(&mut self) {
        if self.ntf != 0 {
            let _ = cap::delete(self.ntf);
        }
    }
}

/// The command line this program was started with.
pub fn args() -> &'static str {
    ProgramInfo::current().args()
}

pub fn net_info(con: &Console) {
    match ipc::Message::new(net::INFO).call(slots::ARG1) {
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
    }
    // Workloads' own interfaces on this node.
    if let Ok(r) = ipc::Message::new(net::VIFS).call(slots::ARG1)
        && r.label() == 0
    {
        // Interfaces, then each connection (`tcp <net> <handle> <state> ... <peer>`).
        let mut b = [0u8; 3800];
        let n = r.bytes_at(0, &mut b);
        for line in core::str::from_utf8(&b[..n]).unwrap_or("").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            if f.first() == Some(&"tcp") {
                cprint!(con, "{line}\r\n");
            } else if f.len() >= 3 {
                let vlan = f.iter().find_map(|w| w.strip_prefix("vlan=")).map(|v| alloc::format!("  vlan {v}")).unwrap_or_default();
                cprint!(con, "workload {:<12} mac {}  ipv4 {}{vlan}\r\n", f[0], f[1], f[2]);
            }
        }
    }
}

/// `net define <name> vlan <id>`, `net undefine <name>`, `net networks`: the machine's
/// networks (procd, admins only; VLAN proposal V3).
pub fn net_networks(con: &Console, line: &str) {
    match ipc::Message::new(procd::NETWORKS).bytes(line.trim().as_bytes()).call(PROCD) {
        Ok(r) => {
            let mut b = [0u8; 900];
            let n = r.bytes_at(0, &mut b);
            for l in core::str::from_utf8(&b[..n]).unwrap_or("?").lines() {
                cprint!(con, "{l}
");
            }
        }
        Err(e) => cprint!(con, "procd: {e:?}
"),
    }
}

/// `share define|undefine|shares`: the machine's declared shares (procd, admins only).
pub fn share_admin(con: &Console, line: &str) {
    match ipc::Message::new(procd::SHARES).bytes(line.trim().as_bytes()).call(PROCD) {
        Ok(r) => {
            let mut b = [0u8; 900];
            let n = r.bytes_at(0, &mut b);
            for l in core::str::from_utf8(&b[..n]).unwrap_or("?").lines() {
                cprint!(con, "{l}\r\n");
            }
        }
        Err(e) => cprint!(con, "procd: {e:?}\r\n"),
    }
}

/// The workloads' address column: `ip/prefix` from the row, empty without a network.
fn workload_address(f: &[&str]) -> String {
    f.get(5).map(|a| String::from(*a)).unwrap_or_default()
}

/// A workload's address (without the prefix), from procd's table.
pub fn workload_ip(name: &str) -> Option<String> {
    let r = ipc::Message::new(procd::WORKLOADS).call(PROCD).ok()?;
    let mut b = [0u8; 900];
    let n = r.bytes_at(0, &mut b);
    let text = String::from_utf8_lossy(&b[..n]).into_owned();
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split('\t').collect();
        (f.first() == Some(&name) && f.get(5).is_some_and(|a| !a.is_empty())).then(|| String::from(f[5].split('/').next().unwrap_or("")))
    })
}

pub fn hostname(con: &Console, rest: &str) {
    match ipc::Message::new(fabric::SET_NAME).bytes(rest.trim().as_bytes()).call(FABRIC) {
        Ok(r) if r.label() == 0 => cprint!(con, "this node is now {}\r\n", rest.trim()),
        _ => cprint!(con, "usage: hostname <name>\r\n"),
    }
}

pub fn caps(con: &Console) {
    let mut o = Out(con, String::new());
    for slot in 1..32u32 {
        if let Ok((kind, rights)) = cap::identify(slot) {
            let _ = write!(o, "  slot {slot:>2}: {kind:?} {rights:?}\r\n");
        }
    }
}

const FABRIC: CapSlot = slots::ARG2;
const PROCD: CapSlot = slots::ARG3;
const PKGD: CapSlot = slots::ARG4;

/// `pkg update @all`: update every node, this one last, one at a time.
fn pkg_update_all(con: &Console) {
    let nodes = node_names();
    let mut order: Vec<(String, bool)> = nodes.iter().enumerate().map(|(i, n)| (n.clone(), i == 0)).collect();
    order.rotate_left(1); // self last
    for (node, is_self) in order {
        let (ep, owned) = if is_self {
            (PKGD, false)
        } else {
            let q = alloc::format!("pkgd@{node}");
            match ipc::Message::new(fabric::LOOKUP).bytes(q.as_bytes()).call(FABRIC) {
                Ok(r) if r.label() == 0 => (*r.caps().first().unwrap_or(&0), true),
                _ => {
                    cprint!(con, "{node}: no pkgd reachable\r\n");
                    continue;
                }
            }
        };
        match ipc::Message::new(pkg::UPDATE).call(ep) {
            Ok(r) => {
                let mut b = [0u8; 936];
                let n = r.bytes_at(0, &mut b);
                let text = core::str::from_utf8(&b[..n]).unwrap_or("?");
                let mut o = Out(con, String::new());
                if r.label() == fabric::PROXY_ERROR {
                    let _ = write!(o, "{node}: fabric error {}\r\n", r.word(0));
                } else {
                    for line in text.lines() {
                        let _ = write!(o, "{node}: {line}\r\n");
                    }
                }
            }
            Err(e) => cprint!(con, "{node}: {e:?}\r\n"),
        }
        if owned {
            let _ = cap::delete(ep);
        }
    }
}

pub fn svc_cmd(con: &Console, rest: &str) {
    let (op, arg) = rest.split_once(' ').unwrap_or((rest, ""));
    let arg = arg.trim();
    let label = match op {
        "list" | "" => prism_abi::svc::LIST,
        "reboot" => prism_abi::svc::REBOOT,
        "poweroff" => prism_abi::svc::POWEROFF,
        // The machine's own settings (the host record on its boot partition).
        "host" => prism_abi::svc::HOST,
        // An optional service (linuxd, sharefsd, gpud, detectd) whose package is installed.
        "start" if !arg.is_empty() => prism_abi::svc::START,
        _ => {
            cprint!(con, "usage: svc list | reboot | poweroff | host show | host set <name> [<value>] | host credentials | host credential <server/share> [<user> <password>] | start <linuxd|sharefsd|gpud|detectd>\r\n");
            return;
        }
    };
    if label == prism_abi::svc::REBOOT {
        con.write("rebooting this node...\r\n");
    }
    if label == prism_abi::svc::POWEROFF {
        con.write("turning this node off...\r\n");
    }
    // `host show` comes a page at a time (the listing is longer than one message): each
    // reply ends with "\u{1}more <line>" while there is more.
    if label == prism_abi::svc::HOST && matches!(arg.split_whitespace().next(), None | Some("show")) {
        let mut from = 0;
        loop {
            let ask = alloc::format!("show {from}");
            match ipc::Message::new(label).bytes(ask.as_bytes()).call(slots::ARG5) {
                Ok(r) => {
                    let mut b = [0u8; 936];
                    let n = r.bytes_at(0, &mut b);
                    let text = core::str::from_utf8(&b[..n]).unwrap_or("?");
                    let (page, more) = match text.rsplit_once("\u{1}more ") {
                        Some((page, next)) => (page, next.trim().parse::<usize>().ok()),
                        None => (text, None),
                    };
                    let mut o = Out(con, String::new());
                    let _ = write!(o, "{}\r\n", page.trim_end().replace('\n', "\r\n"));
                    drop(o);
                    match more {
                        Some(next) if next > from && r.label() == 0 => from = next,
                        _ => break,
                    }
                }
                Err(e) => {
                    cprint!(con, "init: {e:?}\r\n");
                    break;
                }
            }
        }
        return;
    }
    let mut m = ipc::Message::new(label);
    if label == prism_abi::svc::START || label == prism_abi::svc::HOST {
        m = m.bytes(arg.as_bytes());
    }
    match m.call(slots::ARG5) {
        Ok(r) => {
            let mut b = [0u8; 936];
            let n = r.bytes_at(0, &mut b);
            let text = core::str::from_utf8(&b[..n]).unwrap_or("?");
            let mut o = Out(con, String::new());
            if label == prism_abi::svc::LIST {
                let _ = write!(o, "{:<10} {:<10} GEN\r\n", "SERVICE", "STATE");
                for line in text.lines() {
                    let f: Vec<&str> = line.split_whitespace().collect();
                    if f.len() == 3 {
                        let _ = write!(o, "{:<10} {:<10} {}\r\n", f[0], f[1], f[2]);
                    }
                }
            } else {
                let _ = write!(o, "{}\r\n", text.trim_end().replace('\n', "\r\n"));
            }
        }
        Err(e) => cprint!(con, "init: {e:?}\r\n"),
    }
}

pub fn pkg_cmd(con: &Console, rest: &str) {
    let (op, arg) = rest.split_once(' ').unwrap_or((rest, ""));
    if op == "update" && arg.trim() == "@all" {
        pkg_update_all(con);
        return;
    }
    if op == "kernel" {
        match ipc::Message::new(pkg::KERNEL_INFO).call(PKGD) {
            Ok(r) => {
                let mut b = [0u8; 200];
                let n = r.bytes_at(0, &mut b);
                cprint!(con, "{}\r\n", core::str::from_utf8(&b[..n]).unwrap_or("?"));
            }
            Err(e) => cprint!(con, "pkgd: {e:?}\r\n"),
        }
        return;
    }
    if matches!(op, "list" | "") {
        // The package groups (what this node has of each), then the repository's packages.
        if let Ok(r) = ipc::Message::new(pkg::GROUPS).call(PKGD) {
            let mut b = [0u8; 936];
            let n = r.bytes_at(0, &mut b);
            let mut o = Out(con, String::new());
            let _ = write!(o, "{:<12} {:<14} NEEDS\r\n", "GROUP", "STATE");
            for line in core::str::from_utf8(&b[..n]).unwrap_or("").lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() == 3 {
                    let state = if f[1] == "missing" { "not installed" } else { f[1] };
                    let _ = write!(o, "{:<12} {:<14} {}\r\n", f[0], state, f[2]);
                }
            }
            let _ = write!(o, "(`pkg install <group>`: from the boot media when bundled, else the repository)\r\n");
        }
    }
    let (label, payload): (u64, &str) = match op {
        "list" | "" => (pkg::LIST, ""),
        "apply" => (pkg::APPLY, arg.trim()),
        "install" => (pkg::INSTALL, arg.trim()),
        "update" => (pkg::UPDATE, ""),
        "remove" => (pkg::REMOVE, arg.trim()),
        "rollback" => (pkg::ROLLBACK, arg.trim()),
        "repo" => (pkg::SET_REPO, arg.trim()),
        "info" => (pkg::INFO, ""),
        _ => {
            cprint!(con, "usage: pkg list | install <name|group> [--older] | apply <store path> | update | remove <name> | rollback <name> | repo <ip[:port]> | info\r\n");
            return;
        }
    };
    let t0 = sys::uptime_ms();
    match ipc::Message::new(label).bytes(payload.as_bytes()).call(PKGD) {
        Ok(r) => {
            let mut b = [0u8; 936];
            let n = r.bytes_at(0, &mut b);
            let text = core::str::from_utf8(&b[..n]).unwrap_or("?");
            let mut o = Out(con, String::new());
            if r.label() != 0 {
                let _ = write!(o, "pkg {op}: {}\r\n", if text.is_empty() { "failed" } else { text });
                return;
            }
            match label {
                pkg::LIST => {
                    let _ = write!(o, "{:<12} {:<16} {:<9} {:>8}  STATE\r\n", "PACKAGE", "VERSION", "KIND", "SIZE");
                    for line in text.lines() {
                        let f: Vec<&str> = line.split_whitespace().collect();
                        if f.len() < 6 {
                            continue;
                        }
                        let state = match (f[4], f[5]) {
                            ("1", "1") => "installed, update available",
                            ("1", _) => "installed",
                            _ => "available",
                        };
                        let _ = write!(o, "{:<12} {:<16} {:<9} {:>8}  {}\r\n", f[0], f[1], f[2], f[3], state);
                    }
                }
                pkg::INSTALL => {
                    let _ = write!(o, "installed {} in {} ms\r\n", text, sys::uptime_ms() - t0);
                }
                _ => {
                    for line in text.lines() {
                        let _ = write!(o, "{line}\r\n");
                    }
                    if text.is_empty() {
                        let _ = write!(o, "ok\r\n");
                    }
                }
            }
        }
        Err(e) => cprint!(con, "pkgd: {e:?}\r\n"),
    }
}

pub fn fmt_rtt(us: u64) -> String {
    if us == u64::MAX {
        String::from("-")
    } else if us >= 1000 {
        alloc::format!("{}.{:01} ms", us / 1000, (us % 1000) / 100)
    } else {
        alloc::format!("{us} us")
    }
}

pub fn nodes(con: &Console) {
    let r = match ipc::Message::new(fabric::NODES).call(FABRIC) {
        Ok(r) => r,
        Err(e) => {
            cprint!(con, "fabricd: {e:?}\r\n");
            return;
        }
    };
    let n = r.word(0) as usize;
    let mut names = [0u8; 512];
    let len = r.bytes_at(1 + n * fabric::NODE_WORDS, &mut names);
    let mut name_iter = names[..len].split(|&b| b == 0);
    let mut o = Out(con, String::new());
    let _ = write!(o, "{:<14} {:<16} {:>9} {:>10} {:>9} {:>4} {:>4}  STATE      FEATURES\r\n", "NODE", "IPV4", "RTT", "UPTIME", "FREE", "CPU", "RUNQ");
    for i in 0..n {
        let base = 1 + i * fabric::NODE_WORDS;
        let ip = (r.word(base + 1) as u32).to_be_bytes();
        let name = name_iter.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("?");
        let feats = name_iter.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("");
        let uptime = r.word(base + 3);
        let ago = r.word(base + 4);
        let free = r.word(base + 5);
        let cpu_pct = r.word(base + 7);
        let runq = r.word(base + 8);
        let state = if i == 0 {
            String::from("self")
        } else if ago > 600 {
            alloc::format!("silent {ago} ms")
        } else {
            String::from("up")
        };
        let _ = write!(
            o,
            "{:<14} {:<16} {:>9} {:>7}.{:01} s {:>5} MiB {:>3}% {:>4}  {:<10} {}\r\n",
            name,
            alloc::format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
            if i == 0 { String::from("-") } else { fmt_rtt(r.word(base + 2)) },
            uptime / 1000,
            (uptime % 1000) / 100,
            free,
            cpu_pct,
            runq,
            state,
            feats
        );
    }
}

/// Node names from the fabric, self first.
pub fn node_names() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(r) = ipc::Message::new(fabric::NODES).call(FABRIC) else { return out };
    let n = r.word(0) as usize;
    let mut names = [0u8; 512];
    let len = r.bytes_at(1 + n * fabric::NODE_WORDS, &mut names);
    let mut it = names[..len].split(|&b| b == 0);
    for _ in 0..n {
        let name = it.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("?");
        let _features = it.next();
        out.push(String::from(name));
    }
    out
}

/// procd endpoint for a node: our own for the first entry, a proxy otherwise.
pub fn procd_for(node: &str, is_self: bool) -> Option<(CapSlot, bool)> {
    if is_self {
        return Some((PROCD, false));
    }
    let q = alloc::format!("procd@{node}");
    let r = ipc::Message::new(fabric::LOOKUP).bytes(q.as_bytes()).call(FABRIC).ok()?;
    if r.label() != 0 {
        return None;
    }
    r.caps().first().map(|&c| (c, true))
}

pub fn run_program(con: &Console, rest: &str) {
    let mut words: Vec<&str> = rest.split_whitespace().collect();
    if words.is_empty() {
        cprint!(con, "usage: run <program> [args...] [@node|@*]\r\n");
        return;
    }
    let mut hint = "";
    if let Some(last) = words.last()
        && let Some(h) = last.strip_prefix('@')
    {
        hint = h;
        words.pop();
    }
    let program = words[0];
    let args = words[1..].join(" ");
    let blob = alloc::format!("{program}\0{args}\0\0{hint}\0");
    match ipc::Message::new(procd::RUN).bytes(blob.as_bytes()).call(PROCD) {
        Ok(r) if r.label() == 0 => {
            let mut b = [0u8; 300];
            let n = r.bytes_at(2, &mut b);
            let text = core::str::from_utf8(&b[..n]).unwrap_or("?");
            if r.word(1) == procd::RUN_WORKLOAD {
                cprint!(con, "{text}\r\n");
            } else if hint.is_empty() {
                cprint!(con, "started {program} (pid {})\r\n", r.word(0));
            } else {
                cprint!(con, "started {program} on {text} (pid {})\r\n", r.word(0));
            }
        }
        Ok(r) => {
            let mut b = [0u8; 300];
            let n = r.bytes_at(0, &mut b);
            cprint!(con, "run failed: {}\r\n", core::str::from_utf8(&b[..n]).unwrap_or("?"));
        }
        Err(e) => cprint!(con, "procd: {e:?}\r\n"),
    }
}

/// `ps [-n]`: the machine's workloads, then its processes; `-n` shows the nodes.
pub fn ps(con: &Console, args: &str) {
    let with_nodes = args.split_whitespace().any(|a| a == "-n");
    let mut o = Out(con, String::new());
    if let Ok(r) = ipc::Message::new(procd::WORKLOADS).call(PROCD)
        && r.label() == 0
    {
        let mut b = [0u8; 900];
        let n = r.bytes_at(0, &mut b);
        let text = String::from_utf8_lossy(&b[..n]).into_owned();
        if !text.is_empty() {
            if with_nodes {
                let _ = write!(o, "{:<14} {:<9} {:<19} {:<22} {:>8}\r\n", "WORKLOAD", "STATE", "ADDRESS", "NODE:PID", "RESTARTS");
            } else {
                let _ = write!(o, "{:<14} {:<9} {:<19} {:>8}\r\n", "WORKLOAD", "STATE", "ADDRESS", "RESTARTS");
            }
            for line in text.lines() {
                let f: Vec<&str> = line.split('\t').collect();
                if f.len() >= 4 {
                    let addr = workload_address(&f);
                    let addr = if addr.is_empty() { "-" } else { addr.as_str() };
                    if with_nodes {
                        let _ = write!(o, "{:<14} {:<9} {:<19} {:<22} {:>8}\r\n", f[0], f[1], addr, f[2], f[3]);
                    } else {
                        let _ = write!(o, "{:<14} {:<9} {:<19} {:>8}\r\n", f[0], f[1], addr, f[3]);
                    }
                }
            }
            let _ = write!(o, "\r\n");
        }
    }
    if !with_nodes {
        drop(o);
        ps_plain(con);
        return;
    }
    let nodes = node_names();
    let _ = write!(o, "{:<22} {:<8} {:>3}  {:<22} {:<10} REASON\r\n", "NODE:PID", "STATE", "THR", "PROGRAM", "USER");
    for (i, node) in nodes.iter().enumerate() {
        let Some((ep, owned)) = procd_for(node, i == 0) else {
            let _ = write!(o, "{node}: no procd\r\n");
            continue;
        };
        if let Ok(r) = ipc::Message::new(procd::LIST).call(ep) {
            if r.label() == fabric::PROXY_ERROR {
                let _ = write!(o, "{node}: unreachable (fabric error {})\r\n", r.word(0));
            } else {
                let n = r.word(0) as usize;
                let mut names = [0u8; prism_abi::IPC_DATA_BYTES];
                let len = r.bytes_at(1 + n * 4, &mut names);
                let mut it = names[..len].split(|&b| b == 0);
                for k in 0..n {
                    let base = 1 + k * 4;
                    let label = it.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("?");
                    let reason = it.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("");
                    let user = it.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("");
                    let state = match r.word(base + 1) {
                        procd::STATE_RUNNING => "running",
                        procd::STATE_EXITED => "exited",
                        procd::STATE_MOVED => "moved",
                        _ => "killed",
                    };
                    let _ = write!(o, "{:<22} {:<8} {:>3}  {:<22} {:<10} {}\r\n", alloc::format!("{node}:{}", r.word(base)), state, r.word(base + 2), label, user, reason);
                }
            }
        }
        if owned {
            let _ = cap::delete(ep);
        }
    }
}

/// The machine's running processes without the nodes they are on.
fn ps_plain(con: &Console) {
    let mut o = Out(con, String::new());
    let _ = write!(o, "{:<22} {:<10} {:>3} {:>9}\r\n", "PROGRAM", "USER", "THR", "CPU MS");
    for (i, node) in node_names().iter().enumerate() {
        let Some((ep, owned)) = procd_for(node, i == 0) else { continue };
        if let Ok(r) = ipc::Message::new(procd::LIST).call(ep)
            && r.label() == 0
        {
            let n = r.word(0) as usize;
            let mut names = [0u8; prism_abi::IPC_DATA_BYTES];
            let len = r.bytes_at(1 + n * 4, &mut names);
            let mut it = names[..len].split(|&b| b == 0);
            for k in 0..n {
                let base = 1 + k * 4;
                let label = it.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("?");
                let _reason = it.next();
                let user = it.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("");
                if r.word(base + 1) == procd::STATE_RUNNING {
                    let _ = write!(o, "{:<22} {:<10} {:>3} {:>9}\r\n", label, user, r.word(base + 2), r.word(base + 3));
                }
            }
        }
        if owned {
            let _ = cap::delete(ep);
        }
    }
    let _ = write!(o, "(`ps -n` shows which node each runs on)\r\n");
}

/// `move <workload|node:pid> [node]`: move a running process to another node, live.
pub fn move_process(con: &Console, args: &str) {
    let words: Vec<&str> = args.split_whitespace().collect();
    let (target, dest) = match words.as_slice() {
        [t] => (*t, ""),
        [t, d] => (*t, d.trim_start_matches('@')),
        _ => {
            cprint!(con, "usage: move <workload|node:pid> [node]   (`ps -n` lists them)\r\n");
            return;
        }
    };
    let before = workload_instance(target);
    match ipc::Message::new(procd::MOVE).bytes(alloc::format!("{target}\0{dest}\0").as_bytes()).call(PROCD) {
        Ok(r) => {
            let mut b = [0u8; 300];
            let n = r.bytes_at(0, &mut b);
            let text = core::str::from_utf8(&b[..n]).unwrap_or("?");
            cprint!(con, "{text}\r\n");
            // Moved by its node in the background: report where it lands.
            if r.label() == 0 && text.starts_with("moving") && before.is_some() {
                for _ in 0..40 {
                    pause_ms(500);
                    let now = workload_instance(target);
                    if now.is_some() && now != before {
                        cprint!(con, "{target} now runs as {}\r\n", now.unwrap_or_default());
                        return;
                    }
                }
                cprint!(con, "{target} is still at {} (`ps -n`, `where`)\r\n", before.unwrap_or_default());
            }
        }
        Err(e) => cprint!(con, "procd: {e:?}\r\n"),
    }
}

/// Wait `ms` milliseconds.
fn pause_ms(ms: u64) {
    if let Ok(n) = ipc::notification_create() {
        let _ = ipc::timer_set(n, ms, 1);
        let _ = ipc::wait(n);
        let _ = cap::delete(n);
    }
}

/// A workload's instance (`node:pid`) from procd's table.
fn workload_instance(name: &str) -> Option<String> {
    let r = ipc::Message::new(procd::WORKLOADS).call(PROCD).ok()?;
    let mut b = [0u8; 900];
    let n = r.bytes_at(0, &mut b);
    let text = String::from_utf8_lossy(&b[..n]).into_owned();
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split('\t').collect();
        (f.first() == Some(&name) && f.get(2).is_some_and(|a| !a.is_empty())).then(|| String::from(f[2]))
    })
}

/// `stop <workload>`: the machine stops it and keeps it stopped.
pub fn stop(con: &Console, name: &str) {
    let name = name.trim();
    if name.is_empty() {
        cprint!(con, "usage: stop <workload>   (`ps` lists them)\r\n");
        return;
    }
    match ipc::Message::new(procd::STOP).bytes(name.as_bytes()).call(PROCD) {
        Ok(r) => {
            let mut b = [0u8; 300];
            let n = r.bytes_at(0, &mut b);
            cprint!(con, "{}\r\n", core::str::from_utf8(&b[..n]).unwrap_or("?"));
        }
        Err(e) => cprint!(con, "procd: {e:?}\r\n"),
    }
}

/// Cluster-wide load: nodes with CPU, run queue and memory, then processes by CPU time.
pub fn top(con: &Console) {
    let Ok(r) = ipc::Message::new(fabric::NODES).call(FABRIC) else {
        cprint!(con, "fabricd unavailable\r\n");
        return;
    };
    let n = r.word(0) as usize;
    let mut names = [0u8; 512];
    let len = r.bytes_at(1 + n * fabric::NODE_WORDS, &mut names);
    let mut it = names[..len].split(|&b| b == 0);
    let mut nodes: Vec<String> = Vec::new();
    let mut o = Out(con, String::new());
    let _ = write!(o, "{:<14} {:>4} {:>4} {:>9}   RTT\r\n", "NODE", "CPU", "RUNQ", "FREE");
    for i in 0..n {
        let base = 1 + i * fabric::NODE_WORDS;
        let name = it.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("?");
        let _f = it.next();
        let _ = write!(
            o,
            "{:<14} {:>3}% {:>4} {:>5} MiB   {}\r\n",
            name,
            r.word(base + 7),
            r.word(base + 8),
            r.word(base + 5),
            if i == 0 { String::from("-") } else { fmt_rtt(r.word(base + 2)) }
        );
        nodes.push(String::from(name));
    }
    // This node's CPUs: busy over the last second, threads waiting now, idle since boot.
    let up = sys::uptime_us().max(1);
    let _ = write!(o, "\r\n{:<14} {:>5} {:>4}   IDLE / UP (since boot)\r\n", "CPU (here)", "BUSY", "RUNQ");
    let mut cpu = 0;
    while let Some((idle, queued, busy)) = sys::cpu_info(cpu) {
        let _ = write!(o, "cpu{:<11} {:>4}% {:>4}   {}.{:03} / {}.{:03} s\r\n", cpu, busy, queued, idle / 1_000_000, idle / 1000 % 1000, up / 1_000_000, up / 1000 % 1000);
        cpu += 1;
    }
    let (waited, taken, stolen, zeroed, zeroing_us) = sys::lock_stats();
    let _ = write!(o, "locks: {waited} of {taken} acquisitions waited; {} thread(s) stolen by idle CPUs; {} message(s) followed a moving thread\r\n", stolen & 0xffff_ffff, stolen >> 32);
    let _ = write!(o, "zeroing: {} MiB of fresh frames in {} ms ({} us per MiB)\r\n", zeroed >> 8, zeroing_us / 1000, if zeroed > 0 { zeroing_us * 256 / zeroed } else { 0 });
    let (waits, wakes, timeouts, parked, pending) = sys::kernel_stats();
    let _ = write!(o, "futex: {waits} waits, {wakes} wakes, {timeouts} timeouts, {parked} parked now; inboxes with undrained messages: {pending:#b}\r\n");
    let (free, total, tables) = sys::mem_stats();
    let _ = write!(o, "frames: {} MiB free of {} MiB; page tables {} MiB\r\n", free * 4 / 1024, total * 4 / 1024, tables * 4 / 1024);
    let (heap_used, heap_size) = sys::kernel_heap();
    let _ = write!(o, "kernel heap: {} of {} MiB in use\r\n", heap_used >> 20, heap_size >> 20);
    drop(o);
    // Processes, every node, sorted by CPU time.
    let mut rows: Vec<(u64, String, String, String)> = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        let Some((ep, owned)) = procd_for(node, i == 0) else { continue };
        if let Ok(r) = ipc::Message::new(procd::LIST).call(ep)
            && r.label() == 0
        {
            let n = r.word(0) as usize;
            let mut names = [0u8; prism_abi::IPC_DATA_BYTES];
            let len = r.bytes_at(1 + n * 4, &mut names);
            let mut it = names[..len].split(|&b| b == 0);
            for k in 0..n {
                let base = 1 + k * 4;
                let label = it.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("?");
                let _reason = it.next();
                let user = it.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("");
                if r.word(base + 1) != procd::STATE_RUNNING {
                    continue;
                }
                rows.push((r.word(base + 3), alloc::format!("{node}:{}", r.word(base)), String::from(label), alloc::format!("{} thr {user}", r.word(base + 2))));
            }
        }
        if owned {
            let _ = cap::delete(ep);
        }
    }
    rows.sort_by_key(|r| core::cmp::Reverse(r.0));
    let mut o = Out(con, String::new());
    let _ = write!(o, "\r\n{:<22} {:>9}  {:<22}\r\n", "NODE:PID", "CPU", "PROGRAM");
    for (cpu_ms, id, label, thr) in rows {
        let _ = write!(o, "{:<22} {:>6}.{:03} s  {:<22} {}\r\n", id, cpu_ms / 1000, cpu_ms % 1000, label, thr);
    }
}

pub fn explain_cmd(con: &Console, rest: &str) {
    let mut words: Vec<&str> = rest.split_whitespace().collect();
    if words.is_empty() {
        cprint!(con, "usage: explain <program> [@node]\r\n");
        return;
    }
    let mut hint = "";
    if let Some(last) = words.last()
        && let Some(h) = last.strip_prefix('@')
    {
        hint = h;
        words.pop();
    }
    let blob = alloc::format!("{}\0{hint}\0", words[0]);
    match ipc::Message::new(procd::EXPLAIN).bytes(blob.as_bytes()).call(PROCD) {
        Ok(r) => {
            let mut b = [0u8; 320];
            let n = r.bytes_at(0, &mut b);
            let text = core::str::from_utf8(&b[..n]).unwrap_or("?");
            let mut o = Out(con, String::new());
            if r.label() != 0 {
                let _ = write!(o, "cannot explain: ");
            }
            for line in text.lines() {
                let _ = write!(o, "  {line}\r\n");
            }
        }
        Err(e) => cprint!(con, "procd: {e:?}\r\n"),
    }
}

/// Parse `node:pid` (or bare pid for this node) into (node, is_self, pid).
pub fn parse_target(spec: &str) -> Option<(String, bool, u64)> {
    let nodes = node_names();
    let me = nodes.first().cloned().unwrap_or_default();
    match spec.split_once(':') {
        Some((node, pid)) => Some((String::from(node), node == me, pid.parse().ok()?)),
        None => Some((me, true, spec.parse().ok()?)),
    }
}

pub fn kill_cmd(con: &Console, rest: &str) {
    let Some((node, is_self, pid)) = parse_target(rest.trim()) else {
        cprint!(con, "usage: kill <node:pid>\r\n");
        return;
    };
    let Some((ep, owned)) = procd_for(&node, is_self) else {
        cprint!(con, "no procd on {node}\r\n");
        return;
    };
    match ipc::Message::new(procd::KILL).word(pid).call(ep) {
        Ok(r) if r.label() == 0 => cprint!(con, "killed {node}:{pid}\r\n"),
        Ok(r) if r.label() == fabric::PROXY_ERROR => cprint!(con, "{node} unreachable (fabric error {})\r\n", r.word(0)),
        Ok(r) if r.label() == 2 => cprint!(con, "{node}:{pid}: not allowed (not your process)\r\n"),
        Ok(_) => cprint!(con, "{node}:{pid} is not a running process\r\n"),
        Err(e) => cprint!(con, "procd: {e:?}\r\n"),
    }
    if owned {
        let _ = cap::delete(ep);
    }
}

pub fn where_cmd(con: &Console, rest: &str) {
    let Some((node, is_self, pid)) = parse_target(rest.trim()) else {
        // A workload: where it ran and how it did there (its placement history).
        let name = rest.trim();
        if name.is_empty() {
            cprint!(con, "usage: where <node:pid> | where <workload>\r\n");
            return;
        }
        if let Ok(r) = ipc::Message::new(procd::HISTORY).bytes(name.as_bytes()).call(PROCD) {
            let mut b = [0u8; 900];
            let n = r.bytes_at(0, &mut b);
            for line in core::str::from_utf8(&b[..n]).unwrap_or("").lines() {
                cprint!(con, "{line}\r\n");
            }
        }
        return;
    };
    let Some((ep, owned)) = procd_for(&node, is_self) else {
        cprint!(con, "no procd on {node}\r\n");
        return;
    };
    match ipc::Message::new(procd::WHERE).word(pid).call(ep) {
        Ok(r) if r.label() == 0 => {
            let mut b = [0u8; 800];
            let n = r.bytes_at(2, &mut b);
            let mut it = b[..n].split(|&x| x == 0);
            let label = it.next().and_then(|x| core::str::from_utf8(x).ok()).unwrap_or("?");
            let reason = it.next().and_then(|x| core::str::from_utf8(x).ok()).unwrap_or("?");
            let state = match r.word(0) {
                procd::STATE_RUNNING => "running",
                procd::STATE_EXITED => "exited",
                procd::STATE_MOVED => "moved",
                _ => "killed",
            };
            let mut o = Out(con, String::new());
            let _ = write!(o, "{node}:{pid} {label} ({state}, {})\r\n  now: {reason}\r\n  history:\r\n", if r.word(1) != 0 { "movable" } else { "pinned" });
            for h in it.filter(|h| !h.is_empty()) {
                let _ = write!(o, "    {}\r\n", core::str::from_utf8(h).unwrap_or("?"));
            }
        }
        Ok(_) => cprint!(con, "{node}:{pid}: unknown process\r\n"),
        Err(e) => cprint!(con, "procd: {e:?}\r\n"),
    }
    if owned {
        let _ = cap::delete(ep);
    }
}

pub fn feature_cmd(con: &Console, rest: &str) {
    let (op, tag) = rest.split_once(' ').unwrap_or((rest, ""));
    let label = match op {
        "add" => fabric::FEATURE_ADD,
        "del" | "remove" => fabric::FEATURE_DEL,
        _ => {
            cprint!(con, "usage: feature add|del <tag>\r\n");
            return;
        }
    };
    match ipc::Message::new(label).bytes(tag.trim().as_bytes()).call(FABRIC) {
        Ok(r) if r.label() == 0 => cprint!(con, "features updated; see `nodes`\r\n"),
        _ => cprint!(con, "usage: feature add|del <tag>\r\n"),
    }
}

pub fn services(con: &Console) {
    match ipc::Message::new(fabric::SERVICES).call(FABRIC) {
        Ok(r) => {
            let mut names = [0u8; prism_abi::IPC_DATA_BYTES];
            let len = r.bytes_at(1, &mut names);
            let mut o = Out(con, String::new());
            for entry in names[..len].split(|&b| b == 0).filter(|e| !e.is_empty()) {
                let _ = write!(o, "  {}\r\n", core::str::from_utf8(entry).unwrap_or("?"));
            }
            if r.word(0) == 0 {
                let _ = write!(o, "  (no services registered)\r\n");
            }
        }
        Err(e) => cprint!(con, "fabricd: {e:?}\r\n"),
    }
}

/// Print `text` on another node's console through a proxy endpoint: the Milestone 2c test.
pub fn say(con: &Console, rest: &str) {
    let Some((node, text)) = rest.split_once(' ') else {
        cprint!(con, "usage: say <node> <text>\r\n");
        return;
    };
    let query = alloc::format!("console@{node}");
    let ep = match ipc::Message::new(fabric::LOOKUP).bytes(query.as_bytes()).call(FABRIC) {
        Ok(r) if r.label() == 0 => *r.caps().first().unwrap_or(&0),
        Ok(_) => {
            cprint!(con, "no console on node {node} (see `services`)\r\n");
            return;
        }
        Err(e) => {
            cprint!(con, "fabricd: {e:?}\r\n");
            return;
        }
    };
    let line = alloc::format!("\r\n[{}] {}\r\n", "remote", text.trim());
    let t0 = sys::uptime_us();
    let mut failed = None;
    for chunk in line.as_bytes().chunks((fabric::MAX_PROXY_WORDS - 1) * 8) {
        match ipc::Message::new(WRITE).bytes(chunk).call(ep) {
            Ok(r) if r.label() == fabric::PROXY_ERROR => {
                failed = Some(r.word(0));
                break;
            }
            Ok(_) => {}
            Err(e) => {
                cprint!(con, "call failed: {e:?}\r\n");
                break;
            }
        }
    }
    let dt = sys::uptime_us() - t0;
    match failed {
        None => cprint!(con, "delivered to console@{node} in {} us\r\n", dt),
        Some(code) => cprint!(con, "remote console error {code} (1 timeout, 2 no service, 3 call failed, 4 node gone)\r\n"),
    }
    let _ = cap::delete(ep);
}

pub fn ping(con: &Console, target: &str) {
    if target.is_empty() {
        cprint!(con, "usage: ping <node|ipv4>\r\n");
        return;
    }
    match ipc::Message::new(fabric::PING_INFO).bytes(target.as_bytes()).call(FABRIC) {
        Ok(r) if r.label() == 0 => {
            let ip = (r.word(1) as u32).to_be_bytes();
            cprint!(con, "{target} ({}.{}.{}.{}): rtt {}\r\n", ip[0], ip[1], ip[2], ip[3], fmt_rtt(r.word(0)));
        }
        Ok(_) => cprint!(con, "{target}: not a known node (see `nodes`)\r\n"),
        Err(e) => cprint!(con, "fabricd: {e:?}\r\n"),
    }
}

