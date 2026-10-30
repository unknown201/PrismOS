//! `procd`: the per-node process manager (spec Sections 3.5 to 3.7). Stage 2d.
//!
//! Spawns programs from the ramdisk, keeps this node's process table, tracks exits through
//! kernel exit notifications, and places the components of a program across the cluster
//! by scoring nodes against the program's manifest. Remote components are started by
//! calling the other node's `procd` through a fabric proxy endpoint.

#![no_std]
#![no_main]

extern crate alloc;

mod loader;
mod manifest;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use manifest::{Manifest, Placement};
use prism_abi::{CapSlot, Rights, fabric, procd, slots};
use prism_abi::{PROGRAM_INFO_MAGIC, ProgramInfo};
use prism_rt::{cap, dprintln, ipc, sys, thread};
use spin::Mutex;

prism_rt::entry!(main);

const FABRIC: CapSlot = slots::ARG1;
const LOCAL_CONSOLE: CapSlot = slots::ARG2;

struct Proc {
    pid: u64,
    cap: CapSlot,
    label: String, // program/component
    reason: String,
    state: u64,
    /// Notifications to signal on state changes (`placement.subscribe`).
    watchers: Vec<(CapSlot, u64)>,
}

fn notify_watchers(p: &Proc) {
    for (ntf, bits) in &p.watchers {
        let _ = ipc::signal(*ntf, *bits);
    }
}

struct Table {
    node: String,
    next_pid: u64,
    procs: Vec<Proc>,
    exit_ntf: CapSlot,
}

static TABLE: Mutex<Table> = Mutex::new(Table {
    node: String::new(),
    next_pid: 1,
    procs: Vec::new(),
    exit_ntf: 0,
});

static RAMDISK: Mutex<(u64, usize)> = Mutex::new((0, 0));
static FB: Mutex<prism_abi::FramebufferInfo> = Mutex::new(prism_abi::FramebufferInfo {
    width: 0,
    height: 0,
    stride: 0,
    bytes_per_pixel: 0,
    format: 0,
    frames: 0,
});

fn archive() -> prism_tar::Archive<'static> {
    let (va, len) = *RAMDISK.lock();
    // SAFETY: the ramdisk was mapped read-only at va for len bytes in main.
    prism_tar::Archive::new(unsafe { core::slice::from_raw_parts(va as *const u8, len) })
}

// --- cluster view ------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Node {
    name: String,
    free_mib: u64,
    features: Vec<String>,
    is_self: bool,
    cpu_pct: u64,
}

fn cluster_nodes() -> Vec<Node> {
    let mut out = Vec::new();
    let Ok(r) = ipc::Message::new(fabric::NODES).call(FABRIC) else { return out };
    let n = r.word(0) as usize;
    let mut names = [0u8; 480];
    let len = r.bytes_at(1 + n * fabric::NODE_WORDS, &mut names);
    let mut fields = names[..len].split(|&b| b == 0);
    for i in 0..n {
        let base = 1 + i * fabric::NODE_WORDS;
        let name = fields.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("?");
        let feats = fields.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("");
        out.push(Node {
            name: String::from(name),
            free_mib: r.word(base + 5),
            features: feats.split(',').filter(|f| !f.is_empty()).map(String::from).collect(),
            is_self: i == 0,
            cpu_pct: r.word(base + 7),
        });
    }
    out
}

// --- placement ------------------------------------------------------------------------------------

/// Pick a node for one component. `already` counts components of the same program per
/// node (spread). Returns (node name, reason).
fn place(c: &manifest::Component, hint: &str, nodes: &[Node], already: &[(String, u32)]) -> Result<(String, String), String> {
    let self_name = nodes.iter().find(|n| n.is_self).map(|n| n.name.clone()).unwrap_or_default();
    // Hard constraint: requires.
    let eligible: Vec<&Node> = nodes
        .iter()
        .filter(|n| c.requires.iter().all(|r| n.features.iter().any(|f| f == r)))
        .collect();
    if eligible.is_empty() {
        return Err(alloc::format!("{}: no node offers {:?}", c.name, c.requires));
    }
    // Explicit `run ... @node` beats hints for non-fixed components.
    if !hint.is_empty() && hint != "*" {
        if c.placement == Placement::Fixed && !c.prefer.is_empty() && !c.prefer.iter().any(|p| p == hint) {
            return Err(alloc::format!("{}: fixed to {:?}, cannot run on {hint}", c.name, c.prefer));
        }
        return match eligible.iter().find(|n| n.name == hint) {
            Some(n) => Ok((n.name.clone(), alloc::format!("explicit @{hint}"))),
            None => Err(alloc::format!("{}: node {hint} is unknown or lacks {:?}", c.name, c.requires)),
        };
    }
    // Empty hint = launching node, unless the manifest says otherwise.
    if hint.is_empty() && c.placement == Placement::Auto && c.requires.is_empty() && c.prefer.is_empty() && already.is_empty() {
        return Ok((self_name, String::from("launching node (no manifest constraints)")));
    }
    // Preferences.
    for p in &c.prefer {
        if let Some(n) = eligible.iter().find(|n| &n.name == p) {
            return Ok((n.name.clone(), alloc::format!("prefers {p}")));
        }
    }
    if c.placement == Placement::Fixed && !c.prefer.is_empty() {
        return Err(alloc::format!("{}: fixed to {:?} but none is eligible", c.name, c.prefer));
    }
    if !c.requires.is_empty() && eligible.len() == 1 {
        return Ok((eligible[0].name.clone(), alloc::format!("requires {} -> only {}", c.requires.join(","), eligible[0].name)));
    }
    // Scored: free memory, spread away from siblings, slight affinity to the launcher.
    let mut best: Option<(i64, &Node, String)> = None;
    for n in &eligible {
        let siblings = already.iter().find(|(name, _)| *name == n.name).map(|(_, k)| *k).unwrap_or(0) as i64;
        let score = n.free_mib as i64 - 256 * siblings - 4 * n.cpu_pct as i64 + if n.is_self { 16 } else { 0 };
        let why = alloc::format!("free {} MiB, cpu {}%, {} sibling(s){}", n.free_mib, n.cpu_pct, siblings, if n.is_self { ", local" } else { "" });
        if best.as_ref().is_none_or(|(b, _, _)| score > *b) {
            best = Some((score, n, why));
        }
    }
    let (score, n, why) = best.unwrap();
    Ok((n.name.clone(), alloc::format!("auto score {score} ({why})")))
}

// --- spawning --------------------------------------------------------------------------------------

/// Resolve a console reference (`console@node`, or empty for our own) to a SEND cap.
fn console_cap(console_ref: &str, my_node: &str) -> Option<(CapSlot, bool)> {
    let local = alloc::format!("console@{my_node}");
    if console_ref.is_empty() || console_ref == local {
        return Some((LOCAL_CONSOLE, false));
    }
    let r = ipc::Message::new(fabric::LOOKUP).bytes(console_ref.as_bytes()).call(FABRIC).ok()?;
    if r.label() != 0 {
        return None;
    }
    r.caps().first().map(|&c| (c, true))
}

fn spawn_local(binary: &str, args: &str, console_ref: &str, label: &str, reason: &str, priority: u64) -> Result<u64, String> {
    let node = TABLE.lock().node.clone();
    let (con, owned) = console_cap(console_ref, &node).ok_or_else(|| alloc::format!("console {console_ref} not found"))?;
    let fb = *FB.lock();
    let res = loader::spawn(
        &archive(),
        &loader::SpawnSpec {
            binary,
            args,
            node: &node,
            framebuffer: fb,
            grants: &[
                loader::Grant(slots::MEMORY_POOL, slots::MEMORY_POOL, Rights::ALL),
                loader::Grant(con, slots::ARG0, Rights::SEND | Rights::GRANT),
            ],
            priority,
        },
    );
    if owned {
        let _ = cap::delete(con);
    }
    let cap = res?;
    let mut t = TABLE.lock();
    let pid = t.next_pid;
    t.next_pid += 1;
    let _ = thread::process_set_exit_notification(cap, t.exit_ntf, 1);
    t.procs.push(Proc {
        pid,
        cap,
        label: String::from(label),
        reason: String::from(reason),
        state: procd::STATE_RUNNING,
        watchers: Vec::new(),
    });
    dprintln!("procd: {node}:{pid} {label} started ({reason})");
    Ok(pid)
}

fn spawn_remote(node: &str, binary: &str, args: &str, console_ref: &str, label: &str, reason: &str, priority: u64) -> Result<u64, String> {
    let target = alloc::format!("procd@{node}");
    let r = ipc::Message::new(fabric::LOOKUP).bytes(target.as_bytes()).call(FABRIC).map_err(|e| alloc::format!("{e:?}"))?;
    if r.label() != 0 {
        return Err(alloc::format!("no procd on {node}"));
    }
    let ep = *r.caps().first().ok_or("lookup returned no cap")?;
    let (program, component) = label.split_once('/').unwrap_or((label, label));
    let blob = alloc::format!("{binary}\0{args}\0{console_ref}\0{program}\0{component}\0{reason}\0{priority}\0");
    let res = ipc::Message::new(procd::SPAWN).bytes(blob.as_bytes()).call(ep);
    let _ = cap::delete(ep);
    let r = res.map_err(|e| alloc::format!("{e:?}"))?;
    match r.label() {
        0 => Ok(r.word(0)),
        fabric::PROXY_ERROR => Err(alloc::format!("fabric error {} reaching {node}", r.word(0))),
        _ => {
            let mut b = [0u8; 200];
            let n = r.bytes_at(0, &mut b);
            Err(String::from(core::str::from_utf8(&b[..n]).unwrap_or("remote spawn failed")))
        }
    }
}

fn load_manifest(program: &str, args: &str) -> Result<Manifest, String> {
    match archive().find(&alloc::format!("{program}.manifest.toml")) {
        Some(e) => Manifest::parse(program, core::str::from_utf8(e.data).map_err(|_| "manifest is not UTF-8")?),
        None => {
            if archive().find(program).is_none() {
                return Err(alloc::format!("{program}: no such program in the ramdisk"));
            }
            Ok(Manifest::single(program, args))
        }
    }
}

/// Dry-run placement: one line per component.
fn explain(program: &str, hint: &str) -> Result<String, String> {
    let manifest = load_manifest(program, "")?;
    let nodes = cluster_nodes();
    let mut placed: Vec<(String, u32)> = Vec::new();
    let mut out = String::new();
    let mut order: Vec<&manifest::Component> = manifest.components.iter().collect();
    order.sort_by_key(|c| (c.requires.is_empty(), c.placement != Placement::Fixed, c.prefer.is_empty()));
    for c in order {
        match place(c, hint, &nodes, &placed) {
            Ok((node, reason)) => {
                out.push_str(&alloc::format!("{}: {node} ({reason})\n", c.name));
                match placed.iter_mut().find(|(n, _)| *n == node) {
                    Some((_, k)) => *k += 1,
                    None => placed.push((node, 1)),
                }
            }
            Err(e) => out.push_str(&alloc::format!("{}: cannot place: {e}\n", c.name)),
        }
    }
    Ok(out)
}

/// `run`: load the manifest, place every component, start them. Returns (first pid, node).
fn run(program: &str, args: &str, console_ref: &str, hint: &str) -> Result<(u64, String), String> {
    let manifest = load_manifest(program, args)?;
    let nodes = cluster_nodes();
    let my_node = TABLE.lock().node.clone();
    let console_ref = if console_ref.is_empty() { alloc::format!("console@{my_node}") } else { String::from(console_ref) };
    let mut placed: Vec<(String, u32)> = Vec::new();
    let mut first: Option<(u64, String)> = None;
    // Constrained components first so they claim their nodes before the free ones spread.
    let mut order: Vec<&manifest::Component> = manifest.components.iter().collect();
    order.sort_by_key(|c| (c.requires.is_empty(), c.placement != Placement::Fixed, c.prefer.is_empty()));
    for c in order {
        let (node, reason) = place(c, hint, &nodes, &placed)?;
        let label = if manifest.components.len() == 1 { manifest.name.clone() } else { alloc::format!("{}/{}", manifest.name, c.name) };
        let cargs = if manifest.components.len() == 1 && !args.is_empty() { args } else { c.args.as_str() };
        let pid = if node == my_node {
            spawn_local(&c.binary, cargs, &console_ref, &label, &reason, c.priority)?
        } else {
            spawn_remote(&node, &c.binary, cargs, &console_ref, &label, &reason, c.priority)?
        };
        match placed.iter_mut().find(|(n, _)| *n == node) {
            Some((_, k)) => *k += 1,
            None => placed.push((node.clone(), 1)),
        }
        if first.is_none() {
            first = Some((pid, node));
        }
    }
    Ok(first.unwrap())
}

// --- exit tracking ---------------------------------------------------------------------------------

extern "C" fn reaper_thread(ntf: u64) -> ! {
    loop {
        let _ = ipc::wait(ntf as CapSlot);
        let mut t = TABLE.lock();
        let node = t.node.clone();
        for p in t.procs.iter_mut() {
            if p.state == procd::STATE_RUNNING
                && let Ok((threads, _)) = thread::process_info(p.cap)
                && threads == 0
            {
                p.state = procd::STATE_EXITED;
                dprintln!("procd: {node}:{} {} exited", p.pid, p.label);
                notify_watchers(p);
            }
        }
    }
}

// --- server ----------------------------------------------------------------------------------------

fn field<'a>(fields: &mut impl Iterator<Item = &'a [u8]>) -> &'a str {
    fields.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("")
}

fn main(_arg: u64) {
    let info = ProgramInfo::current();
    assert_eq!(info.magic, PROGRAM_INFO_MAGIC);
    *FB.lock() = info.framebuffer;

    // Ramdisk: frames come from the RAMDISK cap; its size from MemInfo.
    let (_, frames) = prism_rt::mem::frame_info(slots::RAMDISK).expect("ramdisk info");
    let va = prism_rt::mem::map_frame(slots::RAMDISK, frames, Rights::READ).expect("map ramdisk");
    *RAMDISK.lock() = (va, (frames * 4096) as usize);

    // Our node name, from fabricd.
    let node = ipc::Message::new(fabric::SELF)
        .call(FABRIC)
        .ok()
        .map(|r| {
            let mut b = [0u8; 64];
            let n = r.bytes_at(1 + fabric::NODE_WORDS, &mut b);
            String::from(core::str::from_utf8(&b[..n]).unwrap_or("").split('\0').next().unwrap_or(""))
        })
        .unwrap_or_default();
    let exit_ntf = ipc::notification_create().expect("exit notification");
    {
        let mut t = TABLE.lock();
        t.node = node.clone();
        t.exit_ntf = exit_ntf;
    }
    thread::spawn(reaper_thread, exit_ntf as u64).expect("reaper");

    // Publish ourselves so other nodes can start components here.
    let send_side = cap::copy(0, slots::ARG0, 0, Rights::SEND).expect("procd send cap");
    let _ = ipc::Message::new(fabric::REGISTER).bytes(b"procd").cap(send_side).call(FABRIC);
    dprintln!("procd: up on {node}");

    serve(slots::ARG0);
}

fn serve(ep: CapSlot) -> ! {
    let mut scratch = [0u8; 480];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        let reply = match msg.label() {
            procd::RUN => {
                let n = msg.bytes_at(0, &mut scratch);
                let mut f = scratch[..n].split(|&b| b == 0);
                let (program, args, console_ref, hint) = (field(&mut f), field(&mut f), field(&mut f), field(&mut f));
                let (program, args, console_ref, hint) = (program.to_string(), args.to_string(), console_ref.to_string(), hint.to_string());
                match run(&program, &args, &console_ref, &hint) {
                    Ok((pid, node)) => ipc::Message::new(0).word(pid).bytes(node.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            procd::SPAWN => {
                let n = msg.bytes_at(0, &mut scratch);
                let mut f = scratch[..n].split(|&b| b == 0);
                let (binary, args, console_ref, program, component, reason, prio) =
                    (field(&mut f), field(&mut f), field(&mut f), field(&mut f), field(&mut f), field(&mut f), field(&mut f));
                let label = if program == component { program.to_string() } else { alloc::format!("{program}/{component}") };
                let priority: u64 = prio.parse().unwrap_or(8);
                let (binary, args, console_ref, reason) = (binary.to_string(), args.to_string(), console_ref.to_string(), reason.to_string());
                match spawn_local(&binary, &args, &console_ref, &label, &reason, priority) {
                    Ok(pid) => ipc::Message::new(0).word(pid),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            procd::LIST => {
                let t = TABLE.lock();
                let mut m = ipc::Message::new(0).word(t.procs.len().min(8) as u64);
                let mut names: Vec<u8> = Vec::new();
                for p in t.procs.iter().rev().take(8) {
                    let threads = thread::process_info(p.cap).map(|(th, _)| th).unwrap_or(0);
                    let cpu_ms = thread::process_stats(p.cap).map(|(us, _)| us / 1000).unwrap_or(0);
                    m = m.word(p.pid).word(p.state).word(threads).word(cpu_ms);
                    names.extend_from_slice(p.label.as_bytes());
                    names.push(0);
                    let r = &p.reason;
                    names.extend_from_slice(&r.as_bytes()[..r.len().min(40)]);
                    names.push(0);
                }
                m.bytes(&names)
            }
            procd::KILL => {
                let pid = msg.word(0);
                let mut t = TABLE.lock();
                let node = t.node.clone();
                match t.procs.iter_mut().find(|p| p.pid == pid && p.state == procd::STATE_RUNNING) {
                    Some(p) => {
                        let _ = thread::process_destroy(p.cap);
                        p.state = procd::STATE_KILLED;
                        dprintln!("procd: {node}:{pid} {} killed", p.label);
                        notify_watchers(p);
                        ipc::Message::new(0)
                    }
                    None => ipc::Message::new(1),
                }
            }
            procd::EXPLAIN => {
                let n = msg.bytes_at(0, &mut scratch);
                let mut f = scratch[..n].split(|&b| b == 0);
                let (program, hint) = (field(&mut f).to_string(), field(&mut f).to_string());
                match explain(&program, &hint) {
                    Ok(text) => ipc::Message::new(0).bytes(text.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            procd::SUBSCRIBE => {
                let pid = msg.word(0);
                let bits = msg.word(1);
                match msg.caps().first() {
                    Some(&ntf) => {
                        let mut t = TABLE.lock();
                        match t.procs.iter_mut().find(|p| p.pid == pid) {
                            Some(p) => {
                                p.watchers.push((ntf, bits));
                                ipc::Message::new(0)
                            }
                            None => ipc::Message::new(1),
                        }
                    }
                    None => ipc::Message::new(1),
                }
            }
            procd::WHERE => {
                let pid = msg.word(0);
                let t = TABLE.lock();
                match t.procs.iter().find(|p| p.pid == pid) {
                    Some(p) => {
                        let blob = alloc::format!("{}\0{}\0", p.label, p.reason);
                        ipc::Message::new(0).word(p.state).bytes(blob.as_bytes())
                    }
                    None => ipc::Message::new(1),
                }
            }
            other => {
                dprintln!("procd: unknown request {other}");
                ipc::Message::new(u64::MAX)
            }
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}

#[allow(dead_code)]
fn _unused(_: &str) -> u64 {
    sys::uptime_ms()
}
