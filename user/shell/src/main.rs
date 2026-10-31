//! `shell`: the Milestone 1 interactive shell. Talks to the console service over IPC.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;

use prism_abi::console::{CLEAR, MAX_BYTES, READ, SUBSCRIBE, WRITE};
use prism_abi::{fabric, net, pkg, procd};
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

const FABRIC: CapSlot = slots::ARG2;
const PROCD: CapSlot = slots::ARG3;
const PKGD: CapSlot = slots::ARG4;

fn pkg_cmd(con: &Console, rest: &str) {
    let (op, arg) = rest.split_once(' ').unwrap_or((rest, ""));
    let (label, payload): (u64, &str) = match op {
        "list" | "" => (pkg::LIST, ""),
        "install" => (pkg::INSTALL, arg.trim()),
        "update" => (pkg::UPDATE, ""),
        "remove" => (pkg::REMOVE, arg.trim()),
        "repo" => (pkg::SET_REPO, arg.trim()),
        "info" => (pkg::INFO, ""),
        _ => {
            cprint!(con, "usage: pkg list | install <name> | update | remove <name> | repo <ip[:port]> | info\r\n");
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

fn fmt_rtt(us: u64) -> String {
    if us == u64::MAX {
        String::from("-")
    } else if us >= 1000 {
        alloc::format!("{}.{:01} ms", us / 1000, (us % 1000) / 100)
    } else {
        alloc::format!("{us} us")
    }
}

fn nodes(con: &Console) {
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
fn node_names() -> Vec<String> {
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
fn procd_for(node: &str, is_self: bool) -> Option<(CapSlot, bool)> {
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

fn run_cmd(con: &Console, rest: &str) {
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
            let mut b = [0u8; 64];
            let n = r.bytes_at(1, &mut b);
            cprint!(con, "started {}:{} ({program})\r\n", core::str::from_utf8(&b[..n]).unwrap_or("?"), r.word(0));
        }
        Ok(r) => {
            let mut b = [0u8; 300];
            let n = r.bytes_at(0, &mut b);
            cprint!(con, "run failed: {}\r\n", core::str::from_utf8(&b[..n]).unwrap_or("?"));
        }
        Err(e) => cprint!(con, "procd: {e:?}\r\n"),
    }
}

fn ps(con: &Console) {
    let nodes = node_names();
    let mut o = Out(con, String::new());
    let _ = write!(o, "{:<22} {:<8} {:>3}  {:<22} REASON\r\n", "NODE:PID", "STATE", "THR", "PROGRAM");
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
                let mut names = [0u8; 480];
                let len = r.bytes_at(1 + n * 4, &mut names);
                let mut it = names[..len].split(|&b| b == 0);
                for k in 0..n {
                    let base = 1 + k * 4;
                    let label = it.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("?");
                    let reason = it.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("");
                    let state = match r.word(base + 1) {
                        procd::STATE_RUNNING => "running",
                        procd::STATE_EXITED => "exited",
                        procd::STATE_MOVED => "moved",
                        _ => "killed",
                    };
                    let _ = write!(o, "{:<22} {:<8} {:>3}  {:<22} {}\r\n", alloc::format!("{node}:{}", r.word(base)), state, r.word(base + 2), label, reason);
                }
            }
        }
        if owned {
            let _ = cap::delete(ep);
        }
    }
}

/// Cluster-wide load: nodes with CPU, run queue and memory, then processes by CPU time.
fn top(con: &Console) {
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
    drop(o);
    // Processes, every node, sorted by CPU time.
    let mut rows: Vec<(u64, String, String, String)> = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        let Some((ep, owned)) = procd_for(node, i == 0) else { continue };
        if let Ok(r) = ipc::Message::new(procd::LIST).call(ep)
            && r.label() == 0
        {
            let n = r.word(0) as usize;
            let mut names = [0u8; 480];
            let len = r.bytes_at(1 + n * 4, &mut names);
            let mut it = names[..len].split(|&b| b == 0);
            for k in 0..n {
                let base = 1 + k * 4;
                let label = it.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("?");
                let _reason = it.next();
                if r.word(base + 1) != procd::STATE_RUNNING {
                    continue;
                }
                rows.push((r.word(base + 3), alloc::format!("{node}:{}", r.word(base)), String::from(label), alloc::format!("{} thr", r.word(base + 2))));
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

fn explain_cmd(con: &Console, rest: &str) {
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
fn parse_target(spec: &str) -> Option<(String, bool, u64)> {
    let nodes = node_names();
    let me = nodes.first().cloned().unwrap_or_default();
    match spec.split_once(':') {
        Some((node, pid)) => Some((String::from(node), node == me, pid.parse().ok()?)),
        None => Some((me, true, spec.parse().ok()?)),
    }
}

fn kill_cmd(con: &Console, rest: &str) {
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
        Ok(_) => cprint!(con, "{node}:{pid} is not a running process\r\n"),
        Err(e) => cprint!(con, "procd: {e:?}\r\n"),
    }
    if owned {
        let _ = cap::delete(ep);
    }
}

fn where_cmd(con: &Console, rest: &str) {
    let Some((node, is_self, pid)) = parse_target(rest.trim()) else {
        cprint!(con, "usage: where <node:pid>\r\n");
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

fn feature_cmd(con: &Console, rest: &str) {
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

fn services(con: &Console) {
    match ipc::Message::new(fabric::SERVICES).call(FABRIC) {
        Ok(r) => {
            let mut names = [0u8; 480];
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
fn say(con: &Console, rest: &str) {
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

fn ping(con: &Console, target: &str) {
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

fn run(con: &Console, cmd: &str) {
    let mut parts = cmd.splitn(2, ' ');
    let name = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("").trim();
    match name {
        "help" => cprint!(
            con,
            "commands:\r\n  help            this text\r\n  echo <text>     print text\r\n  uptime          milliseconds since boot\r\n  caps            list this process's capabilities\r\n  net             link, MAC and IPv4 address from netd\r\n  nodes           cluster members, round trip and uptime\r\n  ping <node|ip>  measured round trip to a node\r\n  hostname <name> rename this node\r\n  services        cluster service names\r\n  say <node> <text>  print on another node's console (remote endpoint)\r\n  run <prog> [args] [@node]  start a program (manifest-placed; @node pins it)\r\n  ps              every process on every node\r\n  kill <node:pid> end a process anywhere\r\n  where <node:pid>  why a process is where it is\r\n  top             node load and processes by CPU time\r\n  pkg list|install <n>|update|remove <n>|repo <ip>|info  packages from the repository\r\n  explain <prog> [@node]  dry-run placement of a program\r\n  feature add|del <tag>  advertise a node feature (e.g. gpu)\r\n  clear           clear the screen\r\n  yield           give up the CPU once\r\n  fault           dereference a null pointer (kernel kills this thread)\r\n  panic           Rust panic in the shell\r\n"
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
        "nodes" => nodes(con),
        "services" => services(con),
        "run" => run_cmd(con, rest),
        "ps" => ps(con),
        "kill" => kill_cmd(con, rest),
        "where" => where_cmd(con, rest),
        "top" => top(con),
        "pkg" => pkg_cmd(con, rest),
        "explain" => explain_cmd(con, rest),
        "feature" => feature_cmd(con, rest),
        "say" => say(con, rest),
        "hostname" => match ipc::Message::new(fabric::SET_NAME).bytes(rest.as_bytes()).call(FABRIC) {
            Ok(r) if r.label() == 0 => cprint!(con, "this node is now {rest}\r\n"),
            _ => cprint!(con, "usage: hostname <name>\r\n"),
        },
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
