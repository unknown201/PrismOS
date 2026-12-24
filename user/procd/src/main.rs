//! `procd`: the per-node process manager (spec Sections 3.5 to 3.7). Stage 2d.
//!
//! Spawns programs from the ramdisk, keeps this node's process table, tracks exits through
//! kernel exit notifications, and places the components of a program across the cluster
//! by scoring nodes against the program's manifest. Remote components are started by
//! calling the other node's `procd` through a fabric proxy endpoint.

#![no_std]
#![no_main]

extern crate alloc;

mod history;
mod links;
mod locks;
mod loader;
mod manifest;
mod shares;
mod networks;
mod workload;

use alloc::string::{String, ToString};
#[allow(unused_imports)]
use alloc::vec;
use alloc::vec::Vec;

use manifest::{Manifest, Placement};
use prism_abi::{CapSlot, Rights, auth, fabric, net, procd, slots};
use prism_abi::{PROGRAM_INFO_MAGIC, ProgramInfo};
use prism_rt::{cap, dprintln, ipc, mem, sys, thread};
use spin::Mutex;

const MOVE_WINDOW_MS: u64 = 2000;
const MOVE_VOTES: u32 = 3;
const MOVE_HYSTERESIS: i64 = 300;
/// Free memory above this does not improve a node's score (spec 3.6: fit, not surplus).
const MEM_CAP_MIB: u64 = 512;

prism_rt::entry!(main);

const FABRIC: CapSlot = slots::ARG1;
const LOCAL_CONSOLE: CapSlot = slots::ARG2;
const PKGD: CapSlot = slots::ARG3;
const NET: CapSlot = slots::ARG4;
const LINUXD: CapSlot = slots::ARG6;
/// The store (`casd`).
const STORE: CapSlot = slots::ARG7;
/// `gpud`'s endpoint (init grants it at the first free slot; the ARG slots are taken).
const GPUD: CapSlot = slots::FIRST_FREE;
/// `authd`: who a badge is, what they may run and use, their limits.
const AUTHD: CapSlot = slots::FIRST_FREE + 1;
/// `detectd`: handed to linuxd for a Linux workload granted `gpu-detect`, never to a Linux
/// program; a native component granted `gpu-detect` gets a copy badged with its principal.
const DETECTD: CapSlot = slots::FIRST_FREE + 2;
/// `sharefsd`: handed to the linuxd instance of a program that mounts `share://`.
const SHAREFS: CapSlot = slots::FIRST_FREE + 3;

/// Services closed by default (authd): without them a program cannot do its job.
const MACHINE_SERVICES: [&str; 7] = ["gpu", "gpu-buffer", "gpu-detect", "svc", "ramdisk", "endpoint", "login"];

/// Services a program may ask for, as the `use` rules name them (`use service:<name>`).
const GATED: [&str; 15] = ["net", "net-internal", "fabric", "procd", "pkgd", "svc", "store", "gpu", "gpu-buffer", "gpu-detect", "auth", "endpoint", "ramdisk", "login", "share"];

/// Who a program runs as: the `principal=<badge>` entry procd adds to its services (and
/// carries through remote starts and moves). Absent: the machine (`system`).
fn badge_of(services: &[String]) -> u64 {
    services.iter().find_map(|s| s.strip_prefix("principal=")).and_then(|b| b.parse().ok()).unwrap_or(0)
}

/// A capability to give a program: `src` minted with the program's badge (rights without
/// DERIVE, so the program cannot change it), or the machine's own for system programs.
/// Minted copies are listed in `made` for procd to drop after the spawn.
fn badged(src: CapSlot, badge: u64, derive: bool, made: &mut Vec<CapSlot>) -> CapSlot {
    let rights = if derive { Rights::SEND | Rights::GRANT | Rights::DERIVE } else { Rights::SEND | Rights::GRANT };
    match cap::mint(0, src, 0, rights, badge) {
        Ok(c) => {
            made.push(c);
            c
        }
        // Never procd's own capability instead (it carries DERIVE: whoever got it could
        // mint any badge): no capability, and the program goes without the service, said.
        Err(e) => {
            dprintln!("procd: no capability badged {badge:#x} ({e:?}): the program goes without that service");
            0
        }
    }
}

/// A copy of `src` with only `rights` (at most its own) for another process: the kernel
/// hands over a capability with every right its sender's copy has, so nothing procd holds
/// is sent as it is (its copies of services carry DERIVE and more). Listed in `made`.
fn reduced(src: CapSlot, rights: Rights, made: &mut Vec<CapSlot>) -> Result<CapSlot, String> {
    let c = cap::copy(0, src, 0, rights).map_err(|e| alloc::format!("capability copy: {e:?}"))?;
    made.push(c);
    Ok(c)
}

/// Capability grants for a component's declared services, in the shell's slot layout:
/// ARG0 console (always), ARG1 net, ARG2 fabric, ARG3 procd, ARG4 pkgd.
/// `net`: the component's network endpoint (`network_for`), 0 for none.
fn service_grants(services: &[String], console: CapSlot, net: CapSlot, pool: CapSlot, made: &mut Vec<CapSlot>) -> Vec<loader::Grant> {
    let badge = badge_of(services);
    // A login service of the machine (webd) acts for the people who log in to it: it gets
    // DERIVE to mint their badges on what it holds.
    let derive = badge == 0 && services.iter().any(|s| s == "login");
    let mut g = alloc::vec![loader::Grant(pool, slots::MEMORY_POOL, Rights::ALL)];
    // A service workload (`endpoint`) gets an endpoint of its own at ARG0 instead of a
    // console: it serves it (and mints badged copies); `ramdisk` maps the boot image.
    if services.iter().any(|s| s == "endpoint")
        && let Ok(ep) = ipc::endpoint_create()
    {
        g.push(loader::Grant(ep, slots::ARG0, Rights::RECV | Rights::SEND | Rights::GRANT | Rights::DERIVE));
    } else {
        g.push(loader::Grant(console, slots::ARG0, Rights::SEND | Rights::GRANT));
    }
    if services.iter().any(|s| s == "ramdisk") {
        // The whole boot image, or (`ramdisk = [...]` in the manifest) only the pages its
        // entries under those prefixes span.
        let prefixes: Vec<&str> = services.iter().filter_map(|s| s.strip_prefix("ramdisk-prefix=")).collect();
        if prefixes.is_empty() {
            g.push(loader::Grant(slots::RAMDISK, slots::RAMDISK, Rights::READ | Rights::MAP));
        } else {
            match ramdisk_view(&prefixes) {
                Ok(view) => {
                    made.push(view);
                    g.push(loader::Grant(view, slots::RAMDISK, Rights::READ | Rights::MAP));
                }
                Err(e) => dprintln!("procd: no ramdisk for the program: {e}"),
            }
        }
    }
    for s in services {
        let (src, dst) = match s.as_str() {
            // netd's badge says which network; gpud does not ask who.
            "net" if net != 0 => (net, slots::ARG1),
            // The device itself (machine service, `use service:gpu`), badged with the
            // program's principal, without DERIVE: the buffers it binds are its own.
            "gpu" => (badged(GPUD, prism_abi::gpu::buffer::raw(auth::program_badge(badge)), false, made), slots::ARG7),
            // GPU buffers only, for the program's principal: a permit gpud serves BIND on
            // alone, with the owner from its badge (never procd's raw GPUD).
            "gpu-buffer" if !services.iter().any(|s| s == "linux") => (badged(GPUD, prism_abi::gpu::buffer::permit(auth::program_badge(badge)), false, made), slots::ARG7),
            // detectd for a native component (the recorder decodes a camera's detect stream
            // and leaves the pictures for Frigate), badged: detectd keeps each owner's
            // pictures apart. In ARG7, as `gpu` is: a component has one or the other.
            "gpu-detect" if !services.iter().any(|s| s == "linux" || s == "gpu") => (badged(DETECTD, auth::program_badge(badge), false, made), slots::ARG7),
            "fabric" => (badged(FABRIC, badge, derive, made), slots::ARG2),
            "procd" => (badged(slots::ARG0, badge, derive, made), slots::ARG3),
            "pkgd" => (badged(PKGD, badge, derive, made), slots::ARG4),
            // sharefsd for a native component (the recorder writing into Frigate's share),
            // badged with its principal: sharefsd keeps its trees and handles apart. A Linux
            // program gets it through its share:// mounts instead.
            "share" => (badged(SHAREFS, auth::program_badge(badge), false, made), slots::ARG4),
            "svc" => (badged(slots::ARG5, badge, derive, made), slots::ARG5),
            "store" => (badged(STORE, badge, derive, made), slots::ARG6),
            "auth" => (badged(AUTHD, badge, derive, made), slots::AUTH),
            _ => continue,
        };
        if src != 0 {
            let rights = if derive { Rights::SEND | Rights::GRANT | Rights::DERIVE } else { Rights::SEND | Rights::GRANT };
            g.push(loader::Grant(src, dst, rights));
        }
    }
    g
}

/// The memory a workload's manifest declares (`[program] memory = "6G"`): `memory=<MiB>`
/// in its components' services.
fn declared_memory(services: &[String]) -> Option<u64> {
    services.iter().find_map(|s| s.strip_prefix("memory=")).and_then(|m| m.parse().ok())
}

/// A read-only view of the boot image covering only its entries under `prefixes` (they
/// must lie together: no other entry between them), from a little before the first one's
/// data (its tar header, a long name's too) to the end of the last one's: what a program
/// needs of the image and next to nothing else (audit F4.3). The program finds the first
/// entry's header by scanning the view's 512-byte blocks.
fn ramdisk_view(prefixes: &[&str]) -> Result<CapSlot, String> {
    let (base, len) = *RAMDISK.lock();
    let matches = |n: &str| prefixes.iter().any(|p| n.starts_with(p));
    let mut span: Option<(usize, usize)> = None;
    let mut others: Vec<(usize, usize)> = Vec::new();
    for e in archive().entries() {
        let at = e.data.as_ptr() as usize - base as usize;
        let range = (at, at + e.data.len());
        if matches(e.name) {
            span = Some(span.map_or(range, |(a, b)| (a.min(range.0), b.max(range.1))));
        } else {
            others.push(range);
        }
    }
    let (first, end) = span.ok_or_else(|| alloc::format!("nothing under {} in the boot image", prefixes.join(", ")))?;
    if others.iter().any(|&(a, b)| a < end && b > first) {
        return Err(alloc::format!("the entries under {} are not together in the boot image", prefixes.join(", ")));
    }
    // A header (512 bytes), and a GNU long name's header and name block before it.
    let start = first.saturating_sub(2048) / 4096;
    let pages = end.min(len).div_ceil(4096) - start;
    mem::frame_sub(slots::RAMDISK, start as u64, pages as u64, Rights::READ | Rights::MAP).map_err(|e| alloc::format!("view: {e:?}"))
}

/// The budget a principal's programs on this node draw on: the machine's for `system`,
/// `console` and admins, else a sub-budget made once that all their programs here share:
/// authd's limit (by default a quarter of the node's memory), or what the workload's
/// manifest declares (`memory`, ADR-018 step 3: a Linux program in an instance of its own
/// is charged everything, its linuxd, its memory and its `memory:` mounts). A declared
/// budget above an admin's explicit limit, or above what the node has free, refuses the
/// start, with the refusal in the audit trail.
fn pool_for(badge: u64, declared_mib: Option<u64>) -> Result<CapSlot, String> {
    let pid = auth::principal_of(badge);
    if auth::is_machine(badge) {
        return Ok(slots::MEMORY_POOL);
    }
    let r = ipc::Message::new(auth::LIMITS).word(badge).call(AUTHD).map_err(|e| alloc::format!("authd: {e:?}"))?;
    if r.label() != 0 {
        return Err(String::from("no such session (log in again)"));
    }
    let mib = r.word(0);
    if mib == 0 {
        return Ok(slots::MEMORY_POOL);
    }
    let refuse = |why: String| {
        prism_rt::auth::note(AUTHD, badge, false, "run", &alloc::format!("memory {} MiB: {why}", declared_mib.unwrap_or(0)));
        Err(alloc::format!("memory budget refused: {why}"))
    };
    let frames = match declared_mib {
        Some(want) => {
            if mib != u64::MAX && want > mib {
                return refuse(alloc::format!("the manifest declares {want} MiB, above the principal's limit of {mib} MiB (`user limit <name> memory <MiB>`)"));
            }
            let free = mem::pool_remaining().unwrap_or(0);
            if want * 256 > free {
                return refuse(alloc::format!("the manifest declares {want} MiB, the node has {} MiB free", free / 256));
            }
            want * 256
        }
        None if mib == u64::MAX => *NODE_FRAMES.lock() / 4,
        None => mib * 256,
    }
    .max(256);
    // The same budget while the limit stays; a changed limit makes a new one (programs
    // already running keep drawing on the old).
    if let Some(&(_, f, p)) = TABLE.lock().pools.iter().find(|(id, _, _)| *id == pid)
        && f == frames
    {
        return Ok(p);
    }
    let p = mem::pool_split(slots::MEMORY_POOL, frames).map_err(|e| alloc::format!("memory budget: {e:?}"))?;
    let mut t = TABLE.lock();
    if let Some(i) = t.pools.iter().position(|(id, _, _)| *id == pid) {
        let (_, _, old) = t.pools.remove(i);
        let _ = cap::delete(old);
    }
    t.pools.push((pid, frames, p));
    Ok(p)
}

/// The node's memory in frames, as procd found it at start (the default budgets are shares
/// of it).
static NODE_FRAMES: Mutex<u64> = Mutex::new(0);

/// Whether a principal may start one more program here (authd's process limit).
fn under_process_limit(badge: u64) -> Result<(), String> {
    if auth::is_machine(badge) {
        return Ok(());
    }
    let r = ipc::Message::new(auth::LIMITS).word(badge).call(AUTHD).map_err(|e| alloc::format!("authd: {e:?}"))?;
    if r.label() != 0 {
        return Err(String::from("no such session (log in again)"));
    }
    let limit = r.word(1);
    let pid = auth::principal_of(badge);
    let running = TABLE.lock().procs.iter().filter(|p| p.state == procd::STATE_RUNNING && auth::principal_of(p.badge) == pid).count() as u64;
    if limit != 0 && running >= limit {
        return Err(alloc::format!("process limit reached ({limit} running)"));
    }
    Ok(())
}

/// May `badge` run this program, and which of its services may it use? Returns the
/// services to grant (`principal=` added, refused ones left out, required ones refusing
/// the run; `manifest::grant_services` has the rules, including optional services).
fn gate(badge: u64, program: &str, services: &[String]) -> Result<Vec<String>, String> {
    let out: Vec<String> = services.iter().filter(|s| !s.starts_with("principal=")).cloned().collect();
    if badge == 0 {
        // The machine may use everything: an optional service is simply there.
        return Ok(out.iter().map(|s| String::from(s.strip_suffix('?').unwrap_or(s))).collect());
    }
    prism_rt::auth::check(AUTHD, badge, "run", &alloc::format!("program:{program}")).map_err(|e| alloc::format!("not allowed: {e}"))?;
    // authd's no (a reply with a label) leaves a service out; no answer at all (the call
    // failed) refuses the run instead of starting the program without a service it lists.
    let ask = |s: &str| match ipc::Message::new(auth::CHECK).word(badge).bytes(alloc::format!("use service:{s}").as_bytes()).call(AUTHD) {
        Ok(r) => Ok(r.label() == 0),
        Err(e) => Err(alloc::format!("{e:?}")),
    };
    let mut out = manifest::grant_services_asked(&out, &GATED, &MACHINE_SERVICES, ask).map_err(|r| match r {
        manifest::Refused::Needs(s) => alloc::format!("not allowed: {program} needs the {s} service (an admin grants it: `policy allow use service:{s} to ...`)"),
        manifest::Refused::Unanswered(s, why) => alloc::format!("not started: authd did not answer about the {s} service ({why}); try again"),
    })?;
    out.push(alloc::format!("principal={badge}"));
    Ok(out)
}


/// A file by its name in a package or the boot image (`gpu`, `gpu.manifest.toml`,
/// `nginx-rootfs.tar`): the store's installed node with that identity
/// (`program:gpu installed`), else the ramdisk's copy (before the store is seeded).
/// The installed file of the program `name` as it is now: its node and content digest
/// (casd keeps the digest with the node). None: not installed (the ramdisk has it).
fn installed_source(name: &str) -> Option<(u64, [u8; 32])> {
    let (prefix, rest, _) = prism_store::identity(name);
    let store = prism_store::Store(STORE);
    let id = store.installed(&alloc::format!("{prefix}{rest}")).ok()??;
    Some((id, store.digest(id).ok()?))
}

pub(crate) fn file_bytes(name: &str) -> Option<(Vec<u8>, &'static str)> {
    let (prefix, rest, _) = prism_store::identity(name);
    if let Ok(Some(data)) = prism_store::Store(STORE).installed_bytes(&alloc::format!("{prefix}{rest}")) {
        return Some((data, "store"));
    }
    archive().find(name).map(|e| (e.data.to_vec(), "ramdisk"))
}

/// The shared images running processes hold, each as often as it is held. A process that
/// has ended lets go of its image here (whichever way it ended).
fn shared_images_in_use() -> Vec<alloc::sync::Arc<loader::Image>> {
    let mut t = TABLE.lock();
    let mut v = Vec::new();
    for p in t.procs.iter_mut() {
        if p.state != procd::STATE_RUNNING {
            p.image = None;
        } else if let Some(i) = &p.image {
            v.push(i.clone());
        }
    }
    v
}

struct Proc {
    pid: u64,
    cap: CapSlot,
    /// The kernel's pid of `cap`, which the process names itself by at the store
    /// (`store::OPEN`): the store is told when it is gone (`store_gone`).
    kpid: u64,
    /// The program file it runs (a forked child runs the same one).
    binary: String,
    /// A Linux program's own linuxd instance (ADR-018): `cap` is the instance's process,
    /// this its endpoint (EXEC, LIST). 0: native, or under the node-wide linuxd.
    linuxd: CapSlot,
    /// Its owner's badge (0: the machine) and name.
    badge: u64,
    user: String,
    label: String, // program/component
    reason: String,
    state: u64,
    /// The shared image it runs from (`loader::Image::shared`), held while it runs: its
    /// pages count against what shared images may hold until this process has ended.
    image: Option<alloc::sync::Arc<loader::Image>>,
    /// Notifications to signal on state changes (`placement.subscribe`).
    watchers: Vec<(CapSlot, u64)>,
    movable: bool,
    priority: u64,
    console_ref: String,
    /// Placement history, oldest first ("created here: reason", "moved from X: gain N").
    history: Vec<String>,
    /// Consecutive windows in which another node scored better by more than the margin.
    votes: u32,
    /// Shell commands: no start/exit lines in the kernel log.
    quiet: bool,
    /// Its workload's network interface in netd (id, endpoint), brought down when it ends.
    vif: Option<(u64, CapSlot)>,
    internal_vif: Option<(u64, CapSlot)>,
    /// Its workload's further networks (`vif+=`, VLAN proposal V3).
    extra_vifs: Vec<(u64, CapSlot)>,
    /// The services it was started with (granted again where it moves).
    services: Vec<String>,
    /// Placement history sampling: (uptime ms, CPU ms) at the last sample.
    sample: (u64, u64),
    /// The mover's view of its load: (uptime ms, CPU ms) at the last window, and its CPU
    /// use over that window (percent of the node).
    window: (u64, u64, u64),
    /// The interface's address last written to the workload's row.
    address: String,
    /// The workload whose components live and end together here (empty: none): when one
    /// ends, the others are ended, and the workload starts whole again.
    group: String,
}

/// An inbound migration being assembled.
struct Transfer {
    id: u64,
    services: Vec<String>,
    /// Its interface's address on the source (ip, prefix, gateway), zeros without one.
    address: (u64, u64, u64),
    /// The last bytes of the blob are its interface's TCP table (netd VIF_EXPORT), this many.
    net_len: usize,
    label: String,
    reason: String,
    console_ref: String,
    priority: u64,
    movable: bool,
    history: String,
    blob_cap: CapSlot,
    blob_va: u64,
    total: usize,
    received: usize,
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
    transfers: Vec<Transfer>,
    next_transfer: u64,
    /// Transfers being imported, and the outcome of recent ones (pid, or the error): a
    /// source whose MIGRATE_END went unanswered asks again rather than guess.
    importing: Vec<u64>,
    finished: Vec<(u64, Result<u64, String>)>,
    /// Each person's memory budget on this node: (principal, frames, pool cap).
    pools: Vec<(u32, u64, CapSlot)>,
}

/// This node's name, as fabricd gives it (empty until then, and on a machine without one).
/// The share service is told it with every grant: it holds ZFS pools in this name.
pub static NODE_NAME: Mutex<String> = Mutex::new(String::new());

static TABLE: Mutex<Table> = Mutex::new(Table {
    node: String::new(),
    next_pid: 1,
    procs: Vec::new(),
    exit_ntf: 0,
    transfers: Vec::new(),
    next_transfer: 1,
    importing: Vec::new(),
    finished: Vec::new(),
    pools: Vec::new(),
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
    /// The fabric id (the node's MAC); the lowest live one leads.
    id: u64,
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
            id: r.word(base),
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

/// A node's score for initial placement (the mover weighs a move with `move_gain`).
fn node_score(n: &Node, siblings: i64) -> i64 {
    n.free_mib.min(MEM_CAP_MIB) as i64 - 256 * siblings - 4 * n.cpu_pct as i64 + if n.is_self { 16 } else { 0 }
}

/// Pick a node for one component. `already` counts components of the same program per
/// node (spread). Returns (node name, reason).
/// `profile`: a workload's history (W4): what it needs, and how it did on each node.
fn place(c: &manifest::Component, hint: &str, nodes: &[Node], already: &[(String, u32)], profile: Option<&history::Profile>) -> Result<(String, String), String> {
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
        let mut score = node_score(n, siblings);
        let mut why = alloc::format!("free {} MiB, cpu {}%, {} sibling(s){}", n.free_mib.min(MEM_CAP_MIB), n.cpu_pct, siblings, if n.is_self { ", local" } else { "" });
        if let Some(p) = profile {
            // What it is known to need: CPU it would not get, memory the node lacks.
            let need = p.cpu_pct();
            if n.cpu_pct + need > 90 {
                score -= 8 * (n.cpu_pct + need - 90) as i64;
                why.push_str(&alloc::format!(", needs ~{need}% cpu"));
            }
            let mib = p.mem_mib();
            if mib > 0 && n.free_mib < mib + 32 {
                score -= 500;
                why.push_str(&alloc::format!(", needs {mib} MiB"));
            }
            let (adj, h) = p.adjust(&n.name);
            score += adj;
            if !h.is_empty() {
                why.push_str(&alloc::format!(", {h}"));
            }
        }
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

/// The optional services init starts only when their package is installed (minimal-base
/// proposal 2.1): (service a manifest names, init's service, what it is, the package).
const OPTIONAL_LAYERS: [(&str, &str, &str, &str); 5] = [
    ("linux", "linuxd", "the Linux layer", "linux"),
    ("gpu", "gpud", "the GPU service", "gpu"),
    ("gpu-buffer", "gpud", "the GPU service", "gpu"),
    ("gpu-detect", "detectd", "the detector service", "detect"),
    ("share", "sharefsd", "network shares", "shares"),
];

/// The services init runs on this node (`svc list`), or None if init did not answer.
fn running_services() -> Option<Vec<String>> {
    let r = ipc::Message::new(prism_abi::svc::LIST).call(slots::ARG5).ok()?;
    let mut b = [0u8; 936];
    let n = r.bytes_at(0, &mut b);
    let list = core::str::from_utf8(&b[..n]).unwrap_or("");
    Some(list.lines().filter_map(|l| l.split_whitespace().next()).map(String::from).collect())
}

/// Whether one of init's services runs here. An optional one that does not has an endpoint
/// nothing receives on: never call it then.
fn service_running(name: &str) -> bool {
    running_services().is_some_and(|l| l.iter().any(|r| r == name))
}

/// Why a program cannot run here: a service it needs is not running on this node, because
/// its package is not installed. Asked of init (`svc list`) each time, so a service started
/// later (`svc start`) counts at once. Without this, the program would call an endpoint
/// nothing serves and block for good.
fn missing_layer(binary: &str, services: &[String]) -> Option<String> {
    let needs = |svc: &str| {
        services.iter().any(|s| s == svc) || (svc == "share" && services.iter().any(|s| s.starts_with("mount=") && s.contains("share://")))
    };
    let wanted: Vec<&(&str, &str, &str, &str)> = OPTIONAL_LAYERS.iter().filter(|l| needs(l.0)).collect();
    if wanted.is_empty() {
        return None;
    }
    let running = running_services()?;
    // The Linux layer in instances is the linuxd program, not a running service: each
    // program gets its own; only the fallback needs the node-wide one running.
    let present = |l: &&(&str, &str, &str, &str)| {
        running.iter().any(|r| r == l.1) || (l.1 == "linuxd" && !LINUX_INSTANCE_OFF.load(core::sync::atomic::Ordering::Relaxed) && file_bytes("linuxd").is_some())
    };
    wanted
        .into_iter()
        .find(|l| !present(l))
        .map(|l| alloc::format!("{binary} needs {}, which is not installed on this node: pkg install {}", l.2, l.3))
}

#[allow(clippy::too_many_arguments)]
fn spawn_local(binary: &str, args: &str, console_ref: &str, label: &str, reason: &str, priority: u64, movable: bool, services: &[String], quiet: bool, console: Option<CapSlot>) -> Result<u64, String> {
    spawn_local_with(binary, args, console_ref, label, reason, priority, movable, services, quiet, console, None)
}

/// `spawn_local`, and for a child a native program starts (`links.rs`): what it is
/// started with. A native program with `spawn` among its services, and every such child,
/// gets its link to procd.
#[allow(clippy::too_many_arguments)]
fn spawn_local_with(binary: &str, args: &str, console_ref: &str, label: &str, reason: &str, priority: u64, movable: bool, services: &[String], quiet: bool, console: Option<CapSlot>, child: Option<&links::Start>) -> Result<u64, String> {
    if let Some(why) = missing_layer(binary, services) {
        return Err(why);
    }
    // gpu-buffer, gpu and gpu-detect are each given at ARG7: one of them per native component.
    if !services.iter().any(|s| s == "linux") && ["gpu", "gpu-buffer", "gpu-detect"].iter().filter(|n| services.iter().any(|s| s == *n)).count() > 1 {
        return Err(String::from("a native component has one of gpu, gpu-buffer and gpu-detect (each is given at ARG7)"));
    }
    // Nothing of an earlier run is beside the new one: what that run's processes started
    // and is still leaving (links.rs, TREE_MS) is ended first.
    if child.is_none() {
        for pid in links::left_of(label) {
            if kill_local(pid) {
                dprintln!("procd: {pid} of the earlier run of {label} ended before the new one starts");
            }
        }
    }
    let node = TABLE.lock().node.clone();
    // A console handed over as a capability (the web interface) beats the name lookup.
    let (con, owned) = match console {
        Some(c) => (c, true),
        None => console_cap(console_ref, &node).ok_or_else(|| alloc::format!("console {console_ref} not found"))?,
    };
    let fb = *FB.lock();
    let badge = badge_of(services);
    // Its declared shares, for sharefsd here (checked by `shares::check` when it was placed).
    shares::register(badge, services)?;
    let user = prism_rt::auth::name_of(AUTHD, badge);
    // A child draws on the budget its parent runs under (the workload's declared one, if
    // it declared one): asked for anew it would get the principal's default budget, a
    // second one beside its parent's, and take the parent's place in the table.
    let parents = child.and_then(|_| {
        let pid = auth::principal_of(badge);
        TABLE.lock().pools.iter().find(|(id, _, _)| *id == pid).map(|&(_, _, p)| p)
    });
    let pool = match under_process_limit(badge).and_then(|_| parents.map_or_else(|| pool_for(badge, declared_memory(services)), Ok)) {
        Ok(p) => p,
        Err(e) => {
            if owned {
                let _ = cap::delete(con);
            }
            prism_rt::auth::note(AUTHD, badge, false, "run", &alloc::format!("program:{binary} ({e})"));
            return Err(e);
        }
    };
    let is_linux = services.iter().any(|s| s == "linux");
    // A native program's image is kept for its further processes (a program that starts
    // itself over and over, as Node's child_process does): then the file is not read.
    // The key is the installed file as it is now, so a newer install gets a new image.
    let source = (!is_linux).then(|| installed_source(binary)).flatten();
    loader::release_if_low();
    let in_use = shared_images_in_use();
    let mut used_image = None;
    let kept = source.and_then(|s| loader::kept(binary, s));
    let (elf_bytes, origin) = match &kept {
        Some(_) => (Vec::new(), "its kept image"),
        None => file_bytes(binary).ok_or_else(|| alloc::format!("{binary}: not installed and not in the ramdisk"))?,
    };
    // Its network: its workload's own interface (`vif=` from the leader), else the node's
    // address for connecting out only.
    let vif = match services.iter().find_map(|s| s.strip_prefix("vif=")) {
        Some(spec) => match vif_up(spec, auth::principal_of(badge)) {
            Ok(v) => Some(v),
            Err(e) => {
                if owned {
                    let _ = cap::delete(con);
                }
                return Err(e);
            }
        },
        None => None,
    };
    let net = match vif {
        Some((_, c)) => c,
        // (A Linux program without `net` had it implied; with linux-declared, only `net`.)
        None if (is_linux && !linux_declared()) || services.iter().any(|s| s == "net") => outbound_cap(badge),
        None => 0,
    };
    // A dual-homed workload receives a separate, principal-bound internal endpoint.
    // Until migration can carry both TCP tables, restart it on failover instead of live moving.
    let internal_vif = if services.iter().any(|s| s == "net-internal") {
        if is_linux || services.iter().any(|s| s == "gpu") {
            if let Some(v) = vif { vif_down(v); }
            if owned { let _ = cap::delete(con); }
            return Err("net-internal needs a native component and the free ARG7 slot".into());
        }
        match vif_up(&alloc::format!("{binary}-internal;0;internal"), auth::principal_of(badge)) {
            Ok(v) => Some(v),
            Err(e) => {
                if let Some(v) = vif { vif_down(v); }
                if owned { let _ = cap::delete(con); }
                return Err(e);
            }
        }
    } else { None };
    // Further networks (`vif+=`, VLAN proposal V3): an interface each. A native program
    // holds its first network at ARG1, the internal one at ARG7 and one more of any kind
    // (a workload's camera VLAN beside its LAN: the native recorder) at NETWORK2, each
    // granted to the workload's principal like every network it lists; Linux programs get
    // them all (linuxd routes by destination).
    let extra: Vec<&str> = services.iter().filter_map(|s| s.strip_prefix("vif+=")).collect();
    let internals = extra.iter().filter(|s| networks::is_internal(s)).count();
    let native_ok = extra.len() - internals <= 1 && (internals == 0 || (internals == 1 && internal_vif.is_none() && !services.iter().any(|s| s == "gpu")));
    let mut extra_vifs: Vec<(u64, CapSlot)> = Vec::new();
    let mut failed = (!is_linux && !extra.is_empty() && !native_ok).then(|| String::from("a native program has its first network, the internal one and one more at most"));
    let extra_specs = extra.clone();
    for spec in extra {
        if failed.is_some() {
            break;
        }
        match vif_up(spec, auth::principal_of(badge)) {
            Ok(v) => extra_vifs.push(v),
            Err(e) => failed = Some(e),
        }
    }
    if let Some(e) = failed {
        for v in extra_vifs.into_iter().chain(vif).chain(internal_vif) {
            vif_down(v);
        }
        if owned { let _ = cap::delete(con); }
        return Err(e);
    }
    let mut made = Vec::new();
    // A linked process's id is in its link's badge: taken before it starts.
    // A dynamically linked program (it names an interpreter): the shared C library is
    // loaded beside it, and it is linked, because its libraries come through the link.
    let dynamic = !is_linux && match &kept {
        Some(image) => image.interp,
        None => prism_elf::Elf::parse(&elf_bytes).is_ok_and(|e| e.interp),
    };
    let libc = match dynamic.then(|| file_bytes(prism_abi::LIBC_NAME)) {
        Some(None) => {
            if owned { let _ = cap::delete(con); }
            if let Some(v) = vif { vif_down(v); }
            if let Some(v) = internal_vif { vif_down(v); }
            for v in extra_vifs { vif_down(v); }
            return Err(alloc::format!("{binary} is dynamically linked and {} is not installed", prism_abi::LIBC_NAME));
        }
        Some(Some((bytes, _))) => Some(bytes),
        None => None,
    };
    // (And one whose manifest carries an archive: it asks for it through the link.)
    let linked = !is_linux && (child.is_some() || dynamic || services.iter().any(|s| s == "spawn" || s.starts_with("app=")));
    let link_pid = linked.then(|| {
        let mut t = TABLE.lock();
        t.next_pid += 1;
        t.next_pid - 1
    });
    let res = if is_linux {
        // Every network's endpoint, in manifest order (`vif=` then each `vif+=`).
        let eps: Vec<CapSlot> = vif.iter().chain(extra_vifs.iter()).map(|(_, c)| *c).collect();
        spawn_linux(binary, &elf_bytes, args, con, priority, services, net, badge, &eps, pool, &node)
    } else {
        let mut grants = service_grants(services, con, net, pool, &mut made);
        // `extra_vifs` is in the order of `extra`.
        let internal_extra = extra_specs.iter().position(|s| networks::is_internal(s)).map(|i| extra_vifs[i]);
        // Both at ARG7 (recorderd and the internal-network services look there): one would
        // be lost without a word.
        if internal_vif.or(internal_extra).is_some() && services.iter().any(|s| s == "gpu-detect") {
            for c in made {
                let _ = cap::delete(c);
            }
            return Err(String::from("a native component cannot have both gpu-detect and the internal network (both are given at ARG7)"));
        }
        if let Some((_, c)) = internal_vif.or(internal_extra) {
            grants.push(loader::Grant(c, slots::ARG7, Rights::SEND | Rights::GRANT));
        }
        if let Some(i) = extra_specs.iter().position(|s| !networks::is_internal(s)) {
            grants.push(loader::Grant(extra_vifs[i].1, slots::NETWORK2, Rights::SEND | Rights::GRANT));
        }
        let link = match link_pid {
            Some(pid) => links::start(pid, label, child, &mut made),
            None => Ok(Vec::new()),
        };
        match link {
            Ok(link) => grants.extend(link),
            Err(e) => {
                for c in made {
                    let _ = cap::delete(c);
                }
                if owned { let _ = cap::delete(con); }
                if let Some(v) = vif { vif_down(v); }
                if let Some(v) = internal_vif { vif_down(v); }
                for v in extra_vifs { vif_down(v); }
                return Err(e);
            }
        }
        let image = match kept {
            Some(image) => Ok(image),
            None => loader::Image::build(&elf_bytes, binary, pool, (source.is_some() && origin == "store").then_some(in_use.as_slice())).map(alloc::sync::Arc::new).inspect(|image| {
                if let Some(s) = source {
                    loader::keep(binary, s, image);
                    if image.shared() {
                        let (kept, pages) = loader::shared_state();
                        dprintln!("procd: shared images: {kept} kept, {} MiB in all (with the ones still in use), after {binary}", pages / 256);
                    }
                }
            }),
        };
        image.and_then(|image| {
            if image.shared() {
                used_image = Some(image.clone());
            }
            loader::spawn_image(
        &image,
        &loader::SpawnSpec {
            binary,
            args,
            node: &node,
            framebuffer: fb,
            grants: &grants,
            priority,
            pool,
            cap_slots: 0,
            // The system's and the console's own programs (`top`, `gpu`, commands).
            diagnostics: auth::is_machine(badge),
            spawn: auth::is_machine(badge),
            jit: services.iter().any(|s| s == "jit"),
            jit_wx: services.iter().any(|s| s == "jit-wx"),
            interp: libc.as_deref(),
            fork: child.and_then(|c| c.fork.as_ref()),
        },
    )}).map(LinuxSpawn::Native)
    };
    for c in made {
        let _ = cap::delete(c);
    }
    if owned {
        let _ = cap::delete(con);
    }
    let res = res.map(|c| match c {
        LinuxSpawn::Process(c) | LinuxSpawn::Native(c) => (c, 0),
        LinuxSpawn::Instance(c, ep) => (c, ep),
    });
    let (cap, linuxd) = match res {
        Ok(c) => c,
        Err(e) => {
            if let Some(v) = vif { vif_down(v); }
            if let Some(v) = internal_vif { vif_down(v); }
            for v in extra_vifs { vif_down(v); }
            if let Some(pid) = link_pid {
                links::gone(pid, false);
            }
            return Err(e);
        }
    };
    let mut t = TABLE.lock();
    let pid = link_pid.unwrap_or_else(|| {
        t.next_pid += 1;
        t.next_pid - 1
    });
    let _ = thread::process_set_exit_notification(cap, t.exit_ntf, 1);
    let kpid = store_named(cap, badge, services);
    // Its parent's open store files are its own too: said to the store here, by procd,
    // before the parent's request returns (the parent cannot have closed one yet).
    if let Some(start) = child {
        let from = t.procs.iter().find(|p| p.pid == start.parent).map_or(0, |p| p.kpid);
        let held = start.files.is_empty() || prism_store::Store(STORE).share(from, kpid, &start.files).is_ok_and(|n| n == start.files.len());
        links::files_held(pid, held);
    }
    t.procs.push(Proc {
        pid,
        cap,
        kpid,
        binary: String::from(binary),
        linuxd,
        badge,
        user: user.clone(),
        label: String::from(label),
        reason: String::from(reason),
        state: procd::STATE_RUNNING,
        image: used_image,
        watchers: Vec::new(),
        // (A linked process stays: its link, its children and its pipes are this node's.)
        movable: movable && internal_vif.is_none() && extra_vifs.is_empty() && link_pid.is_none(),
        priority,
        console_ref: String::from(console_ref),
        history: alloc::vec![alloc::format!("created on {node}: {reason}")],
        votes: 0,
        quiet,
        vif,
        internal_vif,
        extra_vifs,
        address: String::new(),
        group: String::new(),
        services: services.to_vec(),
        sample: (0, 0),
        window: (0, 0, 0),
    });
    if !quiet {
        dprintln!("procd: {node}:{pid} {label} started from {origin} as {user} ({reason})");
    }
    Ok(pid)
}

/// A Linux process as `linuxd` lists it.
struct LinuxTask {
    pid: u32,
    ppid: u32,
    kpid: u64,
    threads: u64,
}

/// Every Linux process on this node (programs and their forked children).
fn linux_tasks() -> Vec<LinuxTask> {
    if !service_running("linuxd") {
        return Vec::new();
    }
    linux_tasks_of(LINUXD)
}

/// The Linux processes one linuxd (the node-wide one, or a program's instance) lists.
fn linux_tasks_of(linuxd: CapSlot) -> Vec<LinuxTask> {
    let mut out = Vec::new();
    let Ok(r) = ipc::Message::new(prism_abi::linux::LIST).call(linuxd) else { return out };
    let mut b = [0u8; 960];
    let n = r.bytes_at(0, &mut b);
    for line in core::str::from_utf8(&b[..n]).unwrap_or("").lines() {
        let f: Vec<&str> = line.split(' ').collect();
        if f.len() >= 5
            && let (Ok(pid), Ok(ppid), Ok(kpid), Ok(threads)) = (f[1].parse(), f[2].parse(), f[3].parse(), f[4].parse())
        {
            out.push(LinuxTask { pid, ppid, kpid, threads });
        }
    }
    out
}

/// (processes, threads) in the tree rooted at Linux pid `root`.
fn linux_tree(all: &[LinuxTask], root: u32) -> (u64, u64) {
    let mut procs = 0;
    let mut threads = 0;
    let mut stack = vec![root];
    while let Some(pid) = stack.pop() {
        if let Some(t) = all.iter().find(|t| t.pid == pid) {
            procs += 1;
            threads += t.threads;
            stack.extend(all.iter().filter(|c| c.ppid == pid && c.pid != pid).map(|c| c.pid));
        }
    }
    (procs, threads)
}

/// Copy `data` into a fresh frame (for handing files to another service).
fn frame_with(data: &[u8]) -> Result<CapSlot, String> {
    let pages = (data.len() as u64).div_ceil(4096).max(1);
    let (frame, va) = mem::alloc_mapped(pages).map_err(|e| alloc::format!("frame: {e:?}"))?;
    // SAFETY: pages writable pages mapped at va.
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), va as *mut u8, data.len()) };
    let _ = mem::unmap_from(0, va, pages);
    Ok(frame)
}

/// Package rootfs archives can exceed the process heap. Fill their transfer frame
/// directly from the store instead of staging a second complete copy in a Vec.
struct FileFrame { cap: CapSlot, len: usize, /** Where the archive starts in the frame (512-byte aligned). */ offset: usize, /** An installed archive linuxd reads from the store itself, file by file (no frame: `cap` is 0). */ node: Option<u64> }
impl Drop for FileFrame {
    fn drop(&mut self) { if self.node.is_none() { let _ = cap::delete(self.cap); } }
}

/// Root file systems handed out so far: (name, what it was read from, bytes, frame). A
/// program started again gets the same frame, which linuxd still holds for its files:
/// reading a second copy took as much memory again as the archive for the length of the
/// start (2 GiB for Frigate, which is what a node short of memory could not find:
/// `frame: OutOfMemory`) and the time to read it all from the store.
static ROOTFS_FRAMES: Mutex<Vec<(String, u64, usize, CapSlot)>> = Mutex::new(Vec::new());

/// The frame kept for `name` when it still holds what `source` names; one read from an
/// older package is let go.
fn kept_rootfs(name: &str, source: u64) -> Option<FileFrame> {
    let mut kept = ROOTFS_FRAMES.lock();
    kept.retain(|(n, s, _, cap)| {
        let stale = n == name && *s != source;
        if stale {
            let _ = cap::delete(*cap);
        }
        !stale
    });
    let (_, _, len, frame) = kept.iter().find(|(n, s, _, _)| n == name && *s == source)?;
    let cap = cap::copy(0, *frame, 0, Rights::READ | Rights::MAP).ok()?;
    Some(FileFrame { cap, len: *len, offset: 0, node: None })
}

/// `frame` is `name`'s root file system from now on; the caller gets a copy to hand over.
fn keep_rootfs(name: &str, source: u64, frame: FileFrame) -> FileFrame {
    match cap::copy(0, frame.cap, 0, Rights::READ | Rights::MAP) {
        Ok(cap) => {
            let len = frame.len;
            ROOTFS_FRAMES.lock().push((String::from(name), source, len, frame.cap));
            core::mem::forget(frame);
            FileFrame { cap, len, offset: 0, node: None }
        }
        Err(_) => frame,
    }
}

/// The BLAKE3 digest a manifest pins its root file system to (`rootfs_digest`), against what
/// was found: a mismatch refuses the start, and the refusal is in the audit trail.
fn check_rootfs(name: &str, pin: Option<&str>, got: impl FnOnce() -> Result<[u8; 32], String>, badge: u64) -> Result<(), String> {
    let Some(pin) = pin else { return Ok(()) };
    let got: String = got()?.iter().map(|b| alloc::format!("{b:02x}")).collect();
    if got.eq_ignore_ascii_case(pin) {
        return Ok(());
    }
    prism_rt::auth::note(AUTHD, badge, false, "run", &alloc::format!("rootfs:{name} (BLAKE3 {}.., the manifest pins {}..)", &got[..16], &pin[..pin.len().min(16)]));
    Err(alloc::format!("{name}: refused: its BLAKE3 is {}.., the manifest pins {}.. (rootfs_digest)", &got[..16], &pin[..pin.len().min(16)]))
}

/// A native program's own archive (`app = ` in its manifest; `link::APP_OPEN`): a frame
/// to hand it, readable only, where the archive starts in it and its length. An installed
/// archive is read whole once and kept, as a root file system too large for linuxd's
/// lazy reading is; one of the boot image is the image's own pages.
pub fn app_frame(name: &str, pin: Option<&str>, badge: u64) -> Result<(CapSlot, usize, usize), String> {
    let mut found = file_frame(name, pin, badge)?;
    if let Some(id) = found.node {
        let source = id ^ (found.len as u64).rotate_left(40);
        found = match kept_rootfs(name, source) {
            Some(frame) => frame,
            None => {
                let len = found.len;
                let cap = mem::alloc_frames((len as u64).div_ceil(4096).max(1)).map_err(|e| alloc::format!("{name}: frame: {e:?}"))?;
                let frame = FileFrame { cap, len, offset: 0, node: None };
                let (store, mut at) = (prism_store::Store(STORE), 0);
                while at < len {
                    let want = (len - at).min(32 << 20);
                    let n = store.read_frame(prism_abi::store::NODE | id, at as u64, want, cap, at).map_err(|e| alloc::format!("{name}: {e}"))?;
                    if n == 0 || n > want {
                        return Err(alloc::format!("{name}: short or invalid store read at {at}"));
                    }
                    at += n;
                }
                keep_rootfs(name, source, frame)
            }
        };
    }
    let cap = cap::copy(0, found.cap, 0, Rights::READ | Rights::MAP).map_err(|e| alloc::format!("{name}: {e:?}"))?;
    Ok((cap, found.offset, found.len))
}

fn file_frame(name: &str, pin: Option<&str>, badge: u64) -> Result<FileFrame, String> {
    let store = prism_store::Store(STORE);
    let (prefix, rest, _) = prism_store::identity(name);
    match store.installed(&alloc::format!("{prefix}{rest}")) {
        Ok(Some(id)) => {
            // casd's content digest (kept with the object: computed once, not per start).
            check_rootfs(name, pin, || store.digest(id).map_err(|e| alloc::format!("{name}: digest: {e}")), badge)?;
            let size = store.resolve(&alloc::format!("#{id}")).map_err(|e| alloc::format!("{name}: {e}"))?.size;
            let len = usize::try_from(size).map_err(|_| alloc::format!("{name}: too large"))?;
            // linuxd reads it from the store as the program uses its files: nothing of it
            // is held here (Frigate uses a fraction of its 1.8 GiB). Node ids fit the
            // 32 bits EXEC has for them; a larger one is read whole as before.
            if id < 1 << 32 {
                return Ok(FileFrame { cap: 0, len, offset: 0, node: Some(id) });
            }
            // The node and its size name the content (a package update installs another node).
            let source = id ^ size.rotate_left(40);
            if let Some(frame) = kept_rootfs(name, source) {
                return Ok(frame);
            }
            let cap = mem::alloc_frames(size.div_ceil(4096).max(1)).map_err(|e| alloc::format!("{name}: frame: {e:?}"))?;
            let frame = FileFrame { cap, len, offset: 0, node: None };
            let mut at = 0;
            while at < len {
                let want = (len - at).min(32 << 20);
                let n = store.read_frame(prism_abi::store::NODE | id, at as u64, want, cap, at).map_err(|e| alloc::format!("{name}: {e}"))?;
                if n == 0 || n > want { return Err(alloc::format!("{name}: short or invalid store read at {at}")); }
                at += n;
            }
            Ok(keep_rootfs(name, source, frame))
        }
        Ok(None) => {
            let entry = archive().find(name).ok_or_else(|| alloc::format!("{name}: rootfs not found"))?;
            check_rootfs(name, pin, || Ok(*blake3::hash(entry.data).as_bytes()), badge)?;
            // The archive's own pages of the ramdisk, read-only, with where it starts in the
            // first: no copy (a copy of Frigate's took 1.8 GiB for as long as the program
            // ran), and nothing else of the boot image (audit F4.3: linuxd, and so a Linux
            // program's supervisor, held the whole ramdisk: every program, manifest and seed).
            let (base, _) = *RAMDISK.lock();
            let offset = entry.data.as_ptr() as usize - base as usize;
            let (first, inner) = (offset / 4096, offset % 4096);
            let pages = (inner + entry.data.len()).div_ceil(4096).max(1);
            if offset % 512 == 0 && let Ok(cap) = mem::frame_sub(slots::RAMDISK, first as u64, pages as u64, Rights::READ | Rights::MAP) {
                return Ok(FileFrame { cap, len: entry.data.len(), offset: inner, node: None });
            }
            if let Some(frame) = kept_rootfs(name, u64::MAX) {
                return Ok(frame);
            }
            Ok(keep_rootfs(name, u64::MAX, FileFrame { cap: frame_with(entry.data)?, len: entry.data.len(), offset: 0, node: None }))
        }
        Err(e) => Err(alloc::format!("{name}: {e}")),
    }
}

/// What `spawn_linux` started: the root Linux process under the node-wide linuxd, or a
/// linuxd instance (its process and endpoint) that started the program; `Native` is
/// `spawn_local`'s other branch.
enum LinuxSpawn {
    Process(CapSlot),
    Instance(CapSlot, CapSlot),
    Native(CapSlot),
}

/// A linuxd instance for one Linux program (ADR-018): a native process of the program's
/// principal, on its pool, with store, fabric (and share) capabilities minted for it
/// without DERIVE and the program's network endpoint. Returns (process, our endpoint).
fn spawn_instance(binary: &str, services: &[String], net: CapSlot, badge: u64, pool: CapSlot, node: &str, priority: u64, store: StoreAccess) -> Result<(CapSlot, CapSlot), String> {
    let (elf, _) = file_bytes("linuxd").ok_or("linuxd: not installed and not in the ramdisk")?;
    let ep = ipc::endpoint_create().map_err(|e| alloc::format!("instance endpoint: {e:?}"))?;
    let mut made = Vec::new();
    let mut grants = alloc::vec![
        loader::Grant(pool, slots::MEMORY_POOL, Rights::ALL),
        loader::Grant(ep, slots::ARG0, Rights::RECV | Rights::SEND | Rights::GRANT),
    ];
    // The store and the fabric only for a program that declares store use (N12,
    // `linux_store_access`): otherwise its instance holds neither.
    match store {
        StoreAccess::Full => {
            grants.push(loader::Grant(badged(STORE, badge, false, &mut made), slots::ARG2, Rights::SEND | Rights::GRANT));
            grants.push(loader::Grant(badged(FABRIC, badge, false, &mut made), slots::ARG3, Rights::SEND | Rights::GRANT));
        }
        StoreAccess::RootfsOnly => grants.push(loader::Grant(badged(STORE, auth::badge(auth::P_READER, 0), false, &mut made), slots::ARG2, Rights::SEND | Rights::GRANT)),
        StoreAccess::None => {}
    }
    if net != 0 {
        grants.push(loader::Grant(net, slots::ARG1, Rights::SEND | Rights::GRANT));
    }
    if services.iter().any(|s| s.starts_with("mount=") && s.contains("share://")) {
        grants.push(loader::Grant(badged(SHAREFS, auth::program_badge(badge), false, &mut made), slots::ARG4, Rights::SEND | Rights::GRANT));
    }
    let r = loader::spawn(&elf, &loader::SpawnSpec {
        binary: &alloc::format!("linuxd:{binary}"),
        args: prism_abi::linux::INSTANCE_ARG,
        node,
        framebuffer: *FB.lock(),
        grants: &grants,
        priority,
        pool,
        // A frame capability per populated chunk of its program's memory (Frigate's
        // passed 65 536).
        cap_slots: prism_abi::CAP_SLOTS_MAX,
        // An instance is only as trusted as its program.
        diagnostics: auth::is_machine(badge),
        interp: None,
        fork: None,
        // It makes its program's process and their forks.
        spawn: true,
        // linuxd maps its programs' code into them, never executable code into itself.
        jit: false,
        jit_wx: false,
    });
    for c in made {
        let _ = cap::delete(c);
    }
    match r {
        Ok(process) => Ok((process, ep)),
        Err(e) => {
            let _ = cap::delete(ep);
            Err(e)
        }
    }
}

/// Start a Linux program (spec Section 4.2). In a linuxd instance of its own (ADR-018),
/// which creates the program's process, when the node runs Linux programs that way
/// (`linux-instance`) or the program asks for it (its manifest's `linux_instance = true`);
/// otherwise, until S4.4, under the node-wide linuxd: create the FOREIGN_ABI process, make
/// `linuxd` its supervisor and hand it the ELF, the root file system and the console. We
/// keep the process (or instance) capability, so exit tracking, `ps` and `kill` work as for
/// native programs. The program acts in the store as `badge` (its owner).
#[allow(clippy::too_many_arguments)]
/// To the node-wide linuxd: the store, fabric and (with a share mount) sharefsd
/// capabilities of `badge`'s programs, badged as that owner and without DERIVE
/// (`linux::OWNER`). linuxd keeps the first it got for an owner.
fn send_owner(badge: u64, services: &[String], pool: CapSlot, access: StoreAccess) -> Result<(), String> {
    let mut made = Vec::new();
    // The program's budget (`pool_for`): the node-wide linuxd charges its memory there, so
    // a program filling it fails alone and the node's memory stays for everyone else's
    // (the console's `stop` among them).
    let budget = cap::copy(0, pool, 0, Rights::ALL).unwrap_or(0);
    if budget != 0 {
        made.push(budget);
    }
    let as_owner = auth::program_badge(badge);
    let (store, fabric) = match access {
        StoreAccess::Full => (badged(STORE, as_owner, false, &mut made), badged(FABRIC, as_owner, false, &mut made)),
        StoreAccess::RootfsOnly => (badged(STORE, auth::badge(auth::P_READER, 0), false, &mut made), CapSlot::MAX),
        StoreAccess::None => (CapSlot::MAX, CapSlot::MAX),
    };
    let share = services.iter().any(|s| s.starts_with("mount=") && s.contains("share://")).then(|| badged(SHAREFS, as_owner, false, &mut made));
    let r = if store == 0 || fabric == 0 || budget == 0 || share == Some(0) {
        Err(String::from("no capabilities for the program's owner"))
    } else {
        let flag = match access {
            StoreAccess::Full => 0,
            StoreAccess::RootfsOnly => prism_abi::linux::OWNER_ROOTFS_ONLY,
            StoreAccess::None => prism_abi::linux::OWNER_NO_STORE,
        };
        let mut m = ipc::Message::new(prism_abi::linux::OWNER).word(badge).word(flag);
        match access {
            StoreAccess::Full => m = m.cap(store).cap(fabric),
            StoreAccess::RootfsOnly => m = m.cap(store),
            StoreAccess::None => {}
        }
        m = m.cap(budget);
        if let Some(s) = share {
            m = m.cap(s);
        }
        match m.call(LINUXD) {
            Ok(r) if r.label() == 0 => Ok(()),
            Ok(r) => {
                let mut b = [0u8; 120];
                let n = r.bytes_at(0, &mut b);
                Err(alloc::format!("linuxd: {}", String::from_utf8_lossy(&b[..n])))
            }
            Err(e) => Err(alloc::format!("linuxd: {e:?}")),
        }
    };
    for c in made {
        let _ = cap::delete(c);
    }
    r
}

fn spawn_linux(binary: &str, elf: &[u8], args: &str, con: CapSlot, priority: u64, services: &[String], net: CapSlot, badge: u64, eps: &[CapSlot], pool: CapSlot, node: &str) -> Result<LinuxSpawn, String> {
    let pin = services.iter().find_map(|s| s.strip_prefix("rootfs-digest="));
    let rootfs = services.iter().find_map(|s| s.strip_prefix("rootfs=")).map(|name| file_frame(name, pin, badge)).transpose()?;
    let shared = linux_shared(services);
    let store = linux_store_access(services, rootfs.as_ref().is_some_and(|d| d.node.is_some()));
    if linux_declared() {
        // What it gets, said once per start (N12): a refusal later is then explained here.
        let what = match store { StoreAccess::Full => "the store", StoreAccess::RootfsOnly => "its root file system only", StoreAccess::None => "no store" };
        if net == 0 {
            dprintln!("procd: {binary}: no network declared (no `net`, no [[network]]): it gets no outbound network; {what}");
        } else {
            dprintln!("procd: {binary}: network declared; {what}");
        }
    }
    let (process, linuxd) = if shared {
        let process = thread::process_create_charged(prism_abi::ProcFlags::FOREIGN_ABI, 0, pool).map_err(|e| alloc::format!("process: {e:?}"))?;
        let _ = thread::process_set_name(process, binary);
        thread::process_set_supervisor(process, LINUXD).map_err(|e| alloc::format!("supervisor: {e:?}"))?;
        (process, LINUXD)
    } else {
        spawn_instance(binary, services, net, badge, pool, node, priority, store)?
    };
    // Undo a start that failed: the instance takes its program with it.
    let fail = |e: String| -> String {
        let _ = thread::process_destroy(process);
        let _ = cap::delete(process);
        if !shared {
            let _ = cap::delete(linuxd);
        }
        e
    };
    // The node-wide linuxd acts as the program's owner only through capabilities procd
    // gives it (it holds none it could mint another owner's from).
    if shared {
        send_owner(badge, services, pool, store).map_err(|e| fail(e))?;
    }
    // Several networks (VLAN proposal V4): linuxd has the table before the program runs.
    if eps.len() > 1 {
        networks::send_to_linuxd(linuxd, if shared { process } else { 0 }, services, eps).map_err(|e| fail(e))?;
    }
    let elf_frame = frame_with(elf).map_err(|e| fail(e))?;
    // Tracing writes every system call (paths, arguments, sometimes secrets) to the node's
    // console: the console's and the system's programs only, never a manifest's own say.
    let trace = services.iter().any(|s| s == "trace") && auth::is_machine(badge);
    if services.iter().any(|s| s == "trace") && !trace {
        dprintln!("procd: {binary}: `trace = true` is the console's (an admin runs it there): not traced");
    }
    let gpu_buffer = services.iter().any(|s| s == "gpu-buffer");
    let gpu_detect = services.iter().any(|s| s == "gpu-detect");
    // argv: the program name, then the manifest/command-line words.
    let mut argv: Vec<&str> = alloc::vec![binary];
    argv.extend(args.split_whitespace());
    let mut blob = alloc::format!("{}\0", argv.len());
    for a in &argv {
        blob.push_str(a);
        blob.push('\0');
    }
    for e in ["HOME=/root", "PATH=/bin:/usr/bin", "TERM=vt100", "USER=root"] {
        blob.push_str(e);
        blob.push('\0');
    }
    // Store mounts (`mounts = [...]` in the manifest), after the environment. With
    // `backup = true` every file the program writes carries the `backup` tag.
    let backup = services.iter().any(|s| s == "backup");
    // No mapping of the store unless the manifest declares one: a Linux program sees its
    // rootfs and nothing of the machine's store by default.
    let mounts: Vec<&String> = services.iter().filter(|s| s.starts_with("mount=")).collect();
    for m in mounts {
        let m = if !backup || m.contains("=?") {
            m.clone()
        } else if m.contains(" tags=") {
            alloc::format!("{m}+backup")
        } else {
            alloc::format!("{m} tags=backup")
        };
        blob.push_str(&m);
        blob.push('\0');
    }
    // The reduced copies sent with EXEC (deleted after it).
    let mut sent: Vec<CapSlot> = Vec::new();
    let mut m = ipc::Message::new(prism_abi::linux::EXEC)
        .word(elf.len() as u64)
        .word(rootfs.as_ref().map(|d| d.len).unwrap_or(0) as u64)
        .word(priority.min(11))
        .word((trace as u64 * prism_abi::linux::EXEC_TRACE) | (if net != 0 { prism_abi::linux::EXEC_NET } else { 0 })
            | (if gpu_buffer { prism_abi::linux::EXEC_GPU_BUFFER } else { 0 })
            | (if gpu_detect { prism_abi::linux::EXEC_GPU_DETECT } else { 0 })
            | (if shared { 0 } else { prism_abi::linux::EXEC_CREATE })
            | (if rootfs.as_ref().is_some_and(|d| d.node.is_some()) { prism_abi::linux::EXEC_ROOTFS_STORE } else { 0 })
            | (if net == 0 && linux_declared() { prism_abi::linux::EXEC_NO_NET } else { 0 })
            | ((rootfs.as_ref().map(|d| d.node.unwrap_or((d.offset / 512) as u64)).unwrap_or(0)) << prism_abi::linux::EXEC_ROOTFS_SHIFT))
        .word(badge)
        .bytes(blob.as_bytes());
    // An instance creates the program's process itself.
    if shared {
        m = m.cap(reduced(process, Rights::ALL & !Rights::DERIVE, &mut sent).map_err(|e| fail(e))?);
    }
    // Every capability sent with only what linuxd needs (the kernel copies every right the
    // sender's capability has): the console and the network to send to, the ELF to read
    // and map, gpu-detect badged with the program's principal.
    m = m.cap(reduced(con, Rights::SEND | Rights::GRANT, &mut sent).map_err(|e| fail(e))?).cap(reduced(elf_frame, Rights::READ | Rights::MAP, &mut sent).map_err(|e| fail(e))?);
    if let Some(f) = rootfs.as_ref().filter(|f| f.node.is_none()) {
        m = m.cap(f.cap);
    }
    if net != 0 {
        m = m.cap(reduced(net, Rights::SEND | Rights::GRANT, &mut sent).map_err(|e| fail(e))?);
    }
    if gpu_buffer {
        // A permit for the program's principal (BIND only, the owner from its badge), never
        // procd's raw GPUD: linuxd (an instance is only as trusted as its program) cannot
        // drive the device or bind for anyone else.
        let permit = badged(GPUD, prism_abi::gpu::buffer::permit(auth::program_badge(badge)), false, &mut sent);
        if permit == 0 {
            for c in sent {
                let _ = cap::delete(c);
            }
            let _ = cap::delete(elf_frame);
            return Err(fail(String::from("no GPU buffer permit for the program")));
        }
        m = m.cap(permit);
    }
    if gpu_detect {
        // Badged with the program's principal, without DERIVE: detectd keeps each owner's
        // pictures apart by the badge alone, and neither linuxd (an instance is only as
        // trusted as its program) nor the program can make another badge from it.
        let detect = badged(DETECTD, auth::program_badge(badge), false, &mut sent);
        if detect == 0 {
            for c in sent {
                let _ = cap::delete(c);
            }
            let _ = cap::delete(elf_frame);
            return Err(fail(String::from("no detect capability for the program")));
        }
        m = m.cap(detect);
    }
    let r = m.call(linuxd);
    for c in sent {
        let _ = cap::delete(c);
    }
    let _ = cap::delete(elf_frame);
    let r = r.map_err(|e| fail(alloc::format!("linuxd: {e:?}")))?;
    if r.label() != 0 {
        let mut b = [0u8; 256];
        let n = r.bytes_at(0, &mut b);
        return Err(fail(alloc::format!("linuxd: {}", core::str::from_utf8(&b[..n]).unwrap_or("exec failed"))));
    }
    Ok(if shared { LinuxSpawn::Process(process) } else { LinuxSpawn::Instance(process, linuxd) })
}

#[allow(clippy::too_many_arguments)] // a SpawnRequest struct comes with the next refactor
#[allow(clippy::too_many_arguments)]
fn spawn_remote(node: &str, binary: &str, args: &str, console_ref: &str, label: &str, reason: &str, priority: u64, movable: bool, services: &[String], group: &str) -> Result<u64, String> {
    let target = alloc::format!("procd@{node}");
    let r = ipc::Message::new(fabric::LOOKUP).bytes(target.as_bytes()).call(FABRIC).map_err(|e| alloc::format!("{e:?}"))?;
    if r.label() != 0 {
        return Err(alloc::format!("no procd on {node}"));
    }
    let ep = *r.caps().first().ok_or("lookup returned no cap")?;
    let (program, component) = label.split_once('/').unwrap_or((label, label));
    // (The group is the last field: a procd from before it reads none and groups nothing.)
    let blob = alloc::format!("{binary}\0{args}\0{console_ref}\0{program}\0{component}\0{reason}\0{priority}\0{}\0{}\0{group}\0", movable as u8, services.join(","));
    let res = ipc::Message::new(procd::SPAWN).bytes(blob.as_bytes()).call(ep);
    let _ = cap::delete(ep);
    let r = res.map_err(|e| alloc::format!("{e:?}"))?;
    match r.label() {
        0 => Ok(r.word(0)),
        // The fabric's proxy gives up after three seconds and a large program (Frigate's
        // root file system) takes longer to load: the start goes on over there. With
        // other components still to start, wait for this one to show up instead of
        // leaving them out (the recorder beside Frigate, 2026-11-15).
        fabric::PROXY_ERROR if !group.is_empty() => {
            let listed = if program == component { String::from(program) } else { String::from(label) };
            workload::await_started(node, &listed, 120_000).ok_or_else(|| alloc::format!("fabric error {} reaching {node}, and {listed} did not start there in two minutes", r.word(0)))
        }
        fabric::PROXY_ERROR => Err(alloc::format!("fabric error {} reaching {node}", r.word(0))),
        _ => {
            let mut b = [0u8; 200];
            let n = r.bytes_at(0, &mut b);
            Err(String::from(core::str::from_utf8(&b[..n]).unwrap_or("remote spawn failed")))
        }
    }
}

/// A program that is neither installed nor in the ramdisk: if it belongs to a package
/// (prism-install's table), what to install for it.
fn not_installed(program: &str) -> String {
    use prism_install::packages;
    match packages::of_linux(program).or_else(|| packages::of_program(program)).or_else(|| packages::of_manifest(program)) {
        Some(p) if p.name != "base" => {
            let needs: Vec<&str> = p.deps.iter().copied().filter(|d| *d == "linux").collect();
            let layer = if needs.is_empty() || p.name == "linux" { String::new() } else { String::from(" (it needs the Linux layer)") };
            alloc::format!("{program} is in the {} package, not installed on this node{layer}: pkg install {}", p.name, p.name)
        }
        _ => alloc::format!("{program}: not installed and not in the ramdisk"),
    }
}

fn load_manifest(program: &str, args: &str) -> Result<Manifest, String> {
    match file_bytes(&alloc::format!("{program}.manifest.toml")) {
        Some((data, _)) => Manifest::parse(program, core::str::from_utf8(&data).map_err(|_| "manifest is not UTF-8")?),
        None => {
            if file_bytes(program).is_none() {
                return Err(not_installed(program));
            }
            Ok(Manifest::single(program, args))
        }
    }
}

/// Dry-run placement: one line per component.
fn explain(program: &str, hint: &str) -> Result<String, String> {
    let manifest = load_manifest(program, "")?;
    let profile = manifest.singleton.then(|| history::profile(&manifest.name));
    // A workload is placed by the leader on any node, not on the asker's.
    let hint = if manifest.singleton && hint.is_empty() { "*" } else { hint };
    let nodes = cluster_nodes();
    let mut placed: Vec<(String, u32)> = Vec::new();
    let mut out = String::new();
    let mut order: Vec<&manifest::Component> = manifest.components.iter().collect();
    order.sort_by_key(|c| (c.requires.is_empty(), c.placement != Placement::Fixed, c.prefer.is_empty()));
    for c in order {
        match place(c, hint, &nodes, &placed, profile.as_ref()) {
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

/// The principal a workload runs as (gateway proposal G1): its own service principal,
/// which the store lets reach its own files and the tags it asks for, nothing else; one that
/// acts for the machine (`machine = true`: webd, the admin interface) runs as `system` (0).
fn workload_badge(m: &manifest::Manifest) -> Result<u64, String> {
    if m.machine {
        return Ok(0);
    }
    // The store folders its mounts map (`/www=/www`: /www; tag queries map none).
    let folders: Vec<String> = m
        .components
        .iter()
        .flat_map(|c| c.services.iter())
        .filter_map(|s| s.strip_prefix("mount="))
        .filter_map(|m| m.split_once('=').map(|(_, t)| t.split_whitespace().next().unwrap_or("")))
        .filter(|t| t.starts_with('/'))
        .map(|t| if t.len() > 1 { String::from(t.trim_end_matches('/')) } else { String::from(t) })
        .collect();
    let line = alloc::format!("{}\0{}\0{}\0{}", m.name, m.reads.join(","), m.writes.join(","), folders.join(","));
    let r = ipc::Message::new(auth::SERVICE).bytes(line.as_bytes()).call(AUTHD).map_err(|e| alloc::format!("authd: {e:?}"))?;
    if r.label() != 0 {
        let mut b = [0u8; 200];
        let n = r.bytes_at(0, &mut b);
        return Err(String::from_utf8_lossy(&b[..n]).into_owned());
    }
    Ok(r.word(0))
}

/// The leader starts a workload: placed on the best node (no launching node), each
/// component writing to the console of the node it lands on. Returns (first pid, node).
/// `nets`: its networks with their interfaces (`network`, `name;mac;mode`), `hint`: a node
/// it must run on (empty: any).
fn run_workload(program: &str, args: &str, nets: &[(String, String)], hint: &str) -> Result<(u64, String), String> {
    let m = load_manifest(program, args)?;
    let badge = workload_badge(&m)?;
    // Each network must be granted to its principal (`use network:<name>`; authd: `lan` and
    // `internal` open by default, defined networks closed). The machine's own workloads
    // skip this, as they skip service grants. A refusal is in the audit trail.
    if badge != 0 {
        for (name, _) in nets {
            prism_rt::auth::check(AUTHD, badge, "use", &prism_netcfg::defs::object(name)).map_err(|e| {
                alloc::format!("not allowed: {e} (an admin grants it: `policy allow use network:{name} to svc:{}`)", m.name)
            })?;
        }
    }
    // An internal interface takes connections only from the services its manifest accepts
    // (their principals, made if they have not run yet).
    let mut vifs: Vec<String> = Vec::new();
    for (i, (_, v)) in nets.iter().enumerate() {
        let v = if v.rsplit(';').next().is_some_and(|mode| mode.trim() == "internal") && !m.accept.is_empty() {
            let mut ids = Vec::new();
            for a in &m.accept {
                let r = ipc::Message::new(auth::SERVICE).bytes(a.as_bytes()).call(AUTHD).map_err(|e| alloc::format!("authd: {e:?}"))?;
                if r.label() != 0 {
                    return Err(alloc::format!("accept {a}: no such service"));
                }
                ids.push(alloc::format!("{}", auth::principal_of(r.word(0))));
            }
            alloc::format!("{v} accept={}", ids.join(","))
        } else {
            v.clone()
        };
        // The first interface as always (`vif=`, it moves with the workload); the others
        // (`vif+=`) keep the workload where it starts.
        vifs.push(alloc::format!("{}={v}", if i == 0 { "vif" } else { "vif+" }));
    }
    if !m.networks.is_empty() {
        // The names in order, the listen network starred (linuxd's network table).
        let listen = prism_netcfg::manifest::listen_index(&m.networks);
        let names: Vec<String> = m.networks.iter().enumerate().map(|(i, n)| if Some(i) == listen { alloc::format!("{}*", n.name) } else { n.name.clone() }).collect();
        vifs.push(alloc::format!("networks={}", names.join("+")));
    }
    run(program, args, "", if hint.is_empty() { "*" } else { hint }, None, true, &vifs, badge)
}

// --- networks (One-machine W2) ----------------------------------------------------------------

/// The node's address for connecting out only (what programs without a network of their own
/// get as `net`), fetched from netd once per person: netd counts each person's sockets by
/// the endpoint's badge (the machine's programs share one).
static OUTBOUND: Mutex<Vec<(u32, CapSlot)>> = Mutex::new(Vec::new());

fn outbound_cap(badge: u64) -> CapSlot {
    let p = prism_abi::auth::principal_of(badge);
    let p = if p < prism_abi::auth::P_FIRST { 0 } else { p };
    let mut o = OUTBOUND.lock();
    if let Some(&(_, c)) = o.iter().find(|x| x.0 == p) {
        return c;
    }
    if let Ok(r) = ipc::Message::new(net::OUTBOUND_CAP).word(p as u64).call(NET)
        && r.label() == 0
        && let Some(&c) = r.caps().first()
    {
        o.push((p, c));
        return c;
    }
    0
}

fn parse_ipv4(s: &str) -> Option<u64> {
    let mut v = 0u64;
    let mut n = 0;
    for part in s.split('.') {
        v = (v << 8) | part.parse::<u8>().ok()? as u64;
        n += 1;
    }
    (n == 4).then_some(v)
}

/// `dhcp` or `static <ip>/<prefix> [via <gateway>]` as netd's (mode, ip, prefix, gateway).
fn parse_network_mode(mode: &str) -> Result<(u64, u64, u64, u64), String> {
    let words: Vec<&str> = mode.split_whitespace().collect();
    match words.as_slice() {
        ["dhcp"] | [] => Ok((net::VIF_DHCP, 0, 0, 0)),
        ["static", cidr, rest @ ..] => {
            let (ip, prefix) = cidr.split_once('/').unwrap_or((cidr, "24"));
            let ip = parse_ipv4(ip).ok_or_else(|| alloc::format!("network: bad address {cidr}"))?;
            let prefix: u64 = prefix.parse().map_err(|_| alloc::format!("network: bad prefix in {cidr}"))?;
            let gw = match rest {
                ["via", g] => parse_ipv4(g).ok_or_else(|| alloc::format!("network: bad gateway {g}"))?,
                [] => 0,
                _ => return Err(alloc::format!("network: expected `static <ip>/<prefix> via <gateway>`, not `{mode}`")),
            };
            Ok((net::VIF_STATIC, ip, prefix, gw))
        }
        _ => Err(alloc::format!("network: `{mode}` is not dhcp, static, internal or shared:<workload>")),
    }
}

/// Bring up a workload's interface on this node's netd: `name;mac;mode`, for the workload's
/// principal (an internal interface is its principal's).
fn vif_up(spec: &str, principal: u32) -> Result<(u64, CapSlot), String> {
    vif_up_with(spec, (0, 0, 0), 0, principal)
}

/// `vif_up` with the address it had on the node it comes from (ip, prefix, gateway), for a
/// DHCP interface (it answers there at once while the lease is renewed), and extra mode
/// flags (`net::VIF_PAUSED`).
fn vif_up_with(spec: &str, at: (u64, u64, u64), flags: u64, principal: u32) -> Result<(u64, CapSlot), String> {
    let mut f = spec.splitn(3, ';');
    let (name, mac, mode) = (f.next().unwrap_or(""), f.next().unwrap_or(""), f.next().unwrap_or("dhcp"));
    let mac = u64::from_str_radix(mac, 16).map_err(|_| alloc::format!("{name}: bad MAC {mac}"))?;
    // The internal network (G2): the principal's interface, and whom it accepts.
    let (kind, ip, prefix, gw, label) = match mode.trim().strip_prefix("internal") {
        Some(rest) => {
            // Machine workloads retain their authority, but have a separate attested
            // service identity on the internal network. Only procd can create this VIF.
            let principal = if principal < auth::P_FIRST {
                let spec = alloc::format!("{name}\0\0\0");
                let r = ipc::Message::new(auth::SERVICE).bytes(spec.as_bytes()).call(AUTHD).map_err(|_| "network principal unavailable")?;
                if r.label() != 0 { return Err("network principal refused".into()); }
                auth::principal_of(r.word(0))
            } else { principal };
            let accept = rest.trim().strip_prefix("accept=").unwrap_or("");
            (net::VIF_INTERNAL, principal as u64, 0, 0, alloc::format!("{name}\0{accept}"))
        }
        None => {
            // A defined network's VLAN (`dhcp vlan 125`), netd's mode bits 16..27.
            let (mode, vid) = networks::split_vlan(mode)?;
            let (kind, ip, prefix, gw) = parse_network_mode(mode)?;
            let (ip, prefix, gw) = if kind == net::VIF_DHCP { at } else { (ip, prefix, gw) };
            (kind | (vid as u64) << net::VIF_VLAN_SHIFT, ip, prefix, gw, String::from(name))
        }
    };
    let r = ipc::Message::new(net::VIF_UP).word(mac).word(kind | flags).word(ip).word(prefix).word(gw).bytes(label.as_bytes()).call(NET).map_err(|e| alloc::format!("netd: {e:?}"))?;
    match (r.label(), r.caps().first()) {
        (0, Some(&c)) => {
            UPS.lock().push(Up { id: r.word(0), words: [mac, kind | flags, ip, prefix, gw], label });
            Ok((r.word(0), c))
        }
        _ => {
            let mut b = [0u8; 120];
            let n = r.bytes_at(0, &mut b);
            Err(alloc::format!("{name}: interface: {}", core::str::from_utf8(&b[..n]).unwrap_or("refused")))
        }
    }
}

fn vif_down((id, c): (u64, CapSlot)) {
    let _ = ipc::Message::new(net::VIF_DOWN).word(id).call(NET);
    let _ = cap::delete(c);
    let mut ups = UPS.lock();
    if let Some(i) = ups.iter().position(|u| u.id == id) {
        ups.remove(i);
    }
}

/// Pause (a move under way) or resume an interface; a netd restarted meanwhile gets it
/// back in the same state.
fn vif_pause(id: u64, pause: bool) {
    let _ = ipc::Message::new(net::VIF_PAUSE).word(id).word(pause as u64).call(NET);
    for u in UPS.lock().iter_mut().filter(|u| u.id == id) {
        u.words[1] = if pause { u.words[1] | net::VIF_PAUSED } else { u.words[1] & !net::VIF_PAUSED };
    }
}

/// One VIF_UP netd answered (one per user of a shared MAC), until its VIF_DOWN: what a
/// restarted netd is given again (net::VIF_RESTORE), with the id the workload's
/// capabilities carry.
struct Up {
    id: u64,
    words: [u64; 5],
    label: String,
}
static UPS: Mutex<Vec<Up>> = Mutex::new(Vec::new());

/// procd::NET_RESTARTED: every interface up again under its id. Its address: a static one
/// at once, a DHCP one when the lease is had again (the same MAC asks); its connections and
/// listeners went with the netd that ended.
fn restore_vifs() -> (u64, u64) {
    let ups = UPS.lock();
    let (mut ok, mut refused) = (0, 0);
    for u in ups.iter() {
        let [mac, mode, ip, prefix, gw] = u.words;
        let r = ipc::Message::new(net::VIF_RESTORE).word(mac).word(mode).word(ip).word(prefix).word(gw).word(u.id).bytes(u.label.as_bytes()).call(NET);
        match r {
            Ok(r) if r.label() == 0 => ok += 1,
            other => {
                refused += 1;
                let mut b = [0u8; 120];
                let why = match &other {
                    Ok(r) => {
                        let n = r.bytes_at(0, &mut b);
                        core::str::from_utf8(&b[..n]).unwrap_or("refused")
                    }
                    Err(_) => "netd did not answer",
                };
                dprintln!("procd: interface {} (id {:#x}) not restored: {why}", u.label.split('\0').next().unwrap_or(""), u.id);
            }
        }
    }
    dprintln!("procd: netd restarted: {ok} interface(s) up again under their ids, {refused} refused");
    (ok, refused)
}

/// A process ended or left: its interface goes (netd keeps it while others share it).
fn release_vif(p: &mut Proc) {
    if let Some(v) = p.internal_vif.take() { vif_down(v); }
    for v in p.extra_vifs.drain(..) { vif_down(v); }
    if let Some(v) = p.vif.take() {
        vif_down(v);
    }
}

/// Every program with a manifest (the boot image's and installed ones).
fn manifest_programs() -> Vec<String> {
    let mut out: Vec<String> = archive().entries().filter_map(|e| e.name.strip_suffix(".manifest.toml").map(String::from)).collect();
    if let Ok(ids) = prism_store::Store(STORE).find("manifest installed") {
        for id in ids {
            if let Ok(st) = prism_store::Store(STORE).stat(id)
                && let Some(n) = st.tag_value("manifest")
                && !out.iter().any(|o| o == n)
            {
                out.push(String::from(n));
            }
        }
    }
    out
}

/// Whether a process is a native program on a network (its own interface, or the node's
/// through `net`): netd is told when such a one ends. A Linux program's sockets are its
/// linuxd's, which ends with it.
/// A process was started: the store is told which workload it belongs to and how many
/// files that workload may have open (`store::HOLDER`). The workload is the one its
/// start named (`storegroup=`, which a child has from its parent), or else its console
/// session: every program typed there counts together. Returns the kernel's pid, by
/// which the process names itself at the store.
fn store_named(cap: CapSlot, badge: u64, services: &[String]) -> u64 {
    let kpid = thread::process_kernel_pid(cap).unwrap_or(0);
    let number = |key: &str| services.iter().find_map(|s| s.strip_prefix(key)).and_then(|v| v.parse::<u64>().ok());
    let group = number("storegroup=").unwrap_or(1 << 63 | badge & !(1 << 63));
    let limit = number("files=").unwrap_or(prism_abi::store::OPEN_FILES_DEFAULT);
    if kpid != 0 {
        let _ = prism_store::Store(STORE).holder(kpid, group, limit, auth::principal_of(badge));
    }
    kpid
}

/// A process has ended, however it ended (it exited, was killed, faulted, went with its
/// workload, or became another program): the store closes the files it had open and
/// ends its watches. A kill closes nothing in the process itself, and what stayed open
/// counted against its owner's open files until the machine restarted (CPython's test
/// suite, 2026-12-19). Told once per process; the store knows the process by the kernel's
/// pid, which the process gave with each file it opened.
fn store_gone(p: &mut Proc) {
    let kpid = core::mem::take(&mut p.kpid);
    if kpid != 0 {
        let _ = prism_store::Store(STORE).holder_gone(kpid);
    }
}

fn has_net(p: &Proc) -> bool {
    p.linuxd == 0 && (p.vif.is_some() || p.services.iter().any(|s| s == "net" || s.starts_with("vif")))
}

/// `link::EXEC` by a tree's first process: `new`, started with `old`'s label, services
/// and budget, is the workload's process from here on (its group, its watchers, its
/// history, its row); `old` goes without being an end of the workload.
pub(crate) fn replaced_local(old: u64, new: u64) {
    let (label, node) = {
        let mut t = TABLE.lock();
        let node = t.node.clone();
        let Some(at) = t.procs.iter().position(|p| p.pid == old && p.state == procd::STATE_RUNNING) else { return };
        let p = &mut t.procs[at];
        // Marked before it is destroyed: the reaper must not report an exit.
        p.state = procd::STATE_MOVED;
        let (group, watchers, mut history, address, reason, movable, label) = (core::mem::take(&mut p.group), core::mem::take(&mut p.watchers), p.history.clone(), p.address.clone(), p.reason.clone(), p.movable, p.label.clone());
        history.push(alloc::format!("became another program (exec), pid {new}"));
        if let Some(n) = t.procs.iter_mut().find(|p| p.pid == new) {
            (n.group, n.watchers, n.history, n.address, n.reason) = (group, watchers, history, address, reason);
            // (A linked process stays where it is.)
            let _ = movable;
        }
        (label, node)
    };
    workload::became(&label, &node, old, new);
    let mut t = TABLE.lock();
    if let Some(p) = t.procs.iter_mut().find(|p| p.pid == old) {
        let _ = thread::process_destroy(p.cap);
        p.image = None;
        p.reason = alloc::format!("became {node}:{new} (exec)");
        if !p.quiet {
            dprintln!("procd: {node}:{old} {} became pid {new} (exec)", p.label);
        }
        links::gone(old, has_net(p));
        store_gone(p);
        release_vif(p);
    }
}

/// Kills a process of this node.
pub fn kill_local(pid: u64) -> bool {
    let mut t = TABLE.lock();
    let node = t.node.clone();
    let group = match t.procs.iter_mut().find(|p| p.pid == pid && p.state == procd::STATE_RUNNING) {
        Some(p) => {
            let _ = thread::process_destroy(p.cap);
            p.state = procd::STATE_KILLED;
            if !p.quiet {
                dprintln!("procd: {node}:{pid} {} killed", p.label);
            }
            links::gone(pid, has_net(p));
            store_gone(p);
            notify_watchers(p);
            release_vif(p);
            core::mem::take(&mut p.group)
        }
        None => return false,
    };
    end_group(&mut t.procs, &group, &node);
    true
}

/// A workload's components live and end together: the ones still running here when one of
/// them ended (the workload's record follows its first component alone; it starts every
/// component again, so none may be left from the run before).
fn end_group(procs: &mut [Proc], group: &str, node: &str) {
    if group.is_empty() {
        return;
    }
    for p in procs.iter_mut().filter(|p| p.group == group && p.state == procd::STATE_RUNNING) {
        let _ = thread::process_destroy(p.cap);
        p.state = procd::STATE_KILLED;
        p.group.clear();
        dprintln!("procd: {node}:{} {} ended with its workload", p.pid, p.label);
        links::gone(p.pid, has_net(p));
        store_gone(p);
        notify_watchers(p);
        release_vif(p);
    }
}

/// Wakes the workload thread for a pass now (after `run` or `stop` of a workload).
static RECONCILE_NTF: Mutex<CapSlot> = Mutex::new(0);

fn reconcile_soon() {
    let ntf = *RECONCILE_NTF.lock();
    if ntf != 0 {
        let _ = ipc::signal(ntf, 2);
    }
}

/// `run`: load the manifest, place every component, start them. Returns (first pid, node).
/// `own_console`: each component writes to its own node's console (workloads).
/// `vifs`: a workload's network interfaces (`vif=name;mac;mode`, then `vif+=...` and
/// `networks=...` for several), given to every component that uses the network (`net`, or
/// a Linux program).
#[allow(clippy::too_many_arguments)]
fn run(program: &str, args: &str, console_ref: &str, hint: &str, console: Option<CapSlot>, own_console: bool, vifs: &[String], badge: u64) -> Result<(u64, String), String> {
    let manifest = load_manifest(program, args)?;
    let nodes = cluster_nodes();
    let my_node = TABLE.lock().node.clone();
    // A workload is placed by its history too.
    let profile = own_console.then(|| history::profile(&manifest.name));
    let console_ref = if own_console {
        String::new()
    } else if console_ref.is_empty() {
        alloc::format!("console@{my_node}")
    } else {
        String::from(console_ref)
    };
    let mut placed: Vec<(String, u32)> = Vec::new();
    let mut first: Option<(u64, String)> = None;
    let mut local: Vec<u64> = Vec::new();
    // One workload at the store, whatever its components and their children (`store_named`).
    // A command typed at a console is of its console session's instead.
    let store_group = (manifest.kind != "command").then(|| {
        static NEXT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
        (sys::uptime_us() << 12 | NEXT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) & 0xfff) & !(1 << 63)
    });
    // Constrained components first so they claim their nodes before the free ones spread.
    let mut order: Vec<&manifest::Component> = manifest.components.iter().collect();
    order.sort_by_key(|c| (c.requires.is_empty(), c.placement != Placement::Fixed, c.prefer.is_empty()));
    for c in order {
        // A workload with interfaces of its own is on one node: they are that node's, and
        // every component uses them. The first placed decides.
        let together = first.as_ref().filter(|_| !vifs.is_empty()).map(|(_, n)| n.clone());
        let (node, reason) = place(c, together.as_deref().unwrap_or(hint), &nodes, &placed, profile.as_ref())?;
        let label = if manifest.components.len() == 1 { manifest.name.clone() } else { alloc::format!("{}/{}", manifest.name, c.name) };
        let cargs = if manifest.components.len() == 1 && !args.is_empty() { args } else { c.args.as_str() };
        let quiet = manifest.kind == "command";
        // May they run it, and which services may it have? (Every component, before any
        // starts: refused means nothing runs.)
        let mut services = shares::check(badge, &manifest.name, gate(badge, &manifest.name, &c.services)?)?;
        if let Some(id) = store_group {
            services.push(alloc::format!("storegroup={id}"));
        }
        if !vifs.is_empty() && services.iter().any(|s| s == "net" || s == "linux") {
            services.extend(vifs.iter().cloned());
        }
        let pid = if node == my_node {
            // Each local component gets its own copy of a handed-over console.
            let con = console.and_then(|c| cap::copy(0, c, 0, Rights::SEND).ok());
            let pid = spawn_local(&c.binary, cargs, &console_ref, &label, &reason, c.priority, c.movable, &services, quiet, con)?;
            local.push(pid);
            pid
        } else {
            // Components of a workload on another node are one group there too.
            let group = if own_console && manifest.components.len() > 1 { manifest.name.as_str() } else { "" };
            spawn_remote(&node, &c.binary, cargs, &console_ref, &label, &reason, c.priority, c.movable, &services, group)?
        };
        match placed.iter_mut().find(|(n, _)| *n == node) {
            Some((_, k)) => *k += 1,
            None => placed.push((node.clone(), 1)),
        }
        if first.is_none() {
            first = Some((pid, node));
        }
    }
    // A workload of several components here is one group (see `end_group`).
    if own_console && local.len() > 1 {
        let mut t = TABLE.lock();
        for p in t.procs.iter_mut().filter(|p| local.contains(&p.pid)) {
            p.group = manifest.name.clone();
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
        let mut groups: Vec<String> = Vec::new();
        for p in t.procs.iter_mut() {
            if p.state == procd::STATE_RUNNING
                && let Ok((threads, _)) = thread::process_info(p.cap)
                && threads == 0
            {
                p.state = procd::STATE_EXITED;
                p.image = None;
                // Its last thread has ended: destroying it gives back its memory, page
                // tables and capabilities now. The kernel keeps those for as long as the
                // process object lives, and this record holds it for `ps` and for the
                // parent's wait. (Without this every program that ended kept its memory
                // until the node restarted: 1.7 MiB a `ps`, 20 MiB a libuv test; 183 of
                // those used up a 4 GiB test VM.) For a linuxd instance it also takes
                // whatever its program left with it (the kernel's creator rule).
                let _ = thread::process_destroy(p.cap);
                if p.linuxd != 0 {
                    let _ = cap::delete(p.linuxd);
                    p.linuxd = 0;
                }
                if !p.quiet {
                    dprintln!("procd: {node}:{} {} exited", p.pid, p.label);
                }
                links::gone(p.pid, has_net(p));
                store_gone(p);
                notify_watchers(p);
                release_vif(p);
                if !p.group.is_empty() {
                    groups.push(core::mem::take(&mut p.group));
                }
            }
        }
        for group in groups {
            end_group(&mut t.procs, &group, &node);
        }
    }
}

// --- server ----------------------------------------------------------------------------------------

fn field<'a>(fields: &mut impl Iterator<Item = &'a [u8]>) -> &'a str {
    fields.next().and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("")
}

/// Every Linux program in a linuxd instance of its own (ADR-018, S4.4; design note
/// 2026-11-21-linuxd-instances-default): the default. An instance holds only capabilities
/// minted for its one principal, and draws on that principal's budget (`pool_for`).
static LINUX_INSTANCE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);
/// No Linux program in an instance, whatever its manifest says (procd started with
/// `linux-instance=0`: the host's `opt/prism/linux-instance` is `0`): the fallback to the
/// node-wide linuxd without editing a manifest.
static LINUX_INSTANCE_OFF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Whether a Linux program with these services runs under the node-wide linuxd: only when
/// the host asks for the fallback (`linux-instance=0`). A manifest cannot ask for it (its
/// `linux-shared` is not honoured: a program does not choose a weaker boundary).
/// N12 (`linux-declared=1`, the host's opt/prism/linux-declared): a Linux program gets the
/// outbound network and the store only when its manifest declares them. Off: as before,
/// every Linux program has both.
static LINUX_DECLARED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn linux_declared() -> bool {
    LINUX_DECLARED.load(core::sync::atomic::Ordering::Relaxed)
}

/// What of the store a Linux component may reach (N12).
#[derive(Clone, Copy, PartialEq)]
enum StoreAccess {
    /// Its principal's store, and the fabric for other nodes' (without `linux-declared`,
    /// or when the manifest declares store use).
    Full,
    /// Its root file system only (it is in the store, nothing else is declared): a store
    /// capability badged `auth::P_READER`, casd's Guest (system files and `public`).
    RootfsOnly,
    None,
}

/// Always Full without `linux-declared`; with it, Full when the manifest declares store
/// use (a mount of the store, not `memory:` or a share; `store` in its services), else
/// RootfsOnly for a root file system in the store, else None.
fn linux_store_access(services: &[String], rootfs_in_store: bool) -> StoreAccess {
    let declared = services.iter().any(|s| s == "store")
        || services.iter().filter_map(|s| s.strip_prefix("mount=")).any(|m| {
            let source = m.split_whitespace().next().unwrap_or("").split_once('=').map_or("", |(_, src)| src);
            !(source.starts_with("memory:") || source.starts_with("share:") || source.is_empty())
        });
    match (!linux_declared() || declared, rootfs_in_store) {
        (true, _) => StoreAccess::Full,
        (false, true) => StoreAccess::RootfsOnly,
        (false, false) => StoreAccess::None,
    }
}

fn linux_shared(services: &[String]) -> bool {
    if LINUX_INSTANCE_OFF.load(core::sync::atomic::Ordering::Relaxed) {
        return true;
    }
    !(LINUX_INSTANCE.load(core::sync::atomic::Ordering::Relaxed) || services.iter().any(|s| s == "linux-instance"))
}

fn main(_arg: u64) {
    let info = ProgramInfo::current();
    assert_eq!(info.magic, PROGRAM_INFO_MAGIC);
    if core::str::from_utf8(&info.args[..info.args_len as usize]).is_ok_and(|a| a.split_whitespace().any(|w| w == "linux-instance=0")) {
        LINUX_INSTANCE_OFF.store(true, core::sync::atomic::Ordering::Relaxed);
        dprintln!("procd: every Linux program runs under the node-wide linuxd (linux-instance=0), even one whose manifest asks for an instance");
    }
    if core::str::from_utf8(&info.args[..info.args_len as usize]).is_ok_and(|a| a.split_whitespace().any(|w| w == "linux-instance")) {
        LINUX_INSTANCE.store(true, core::sync::atomic::Ordering::Relaxed);
        dprintln!("procd: each Linux program runs in a linuxd instance of its own (linux-instance)");
    }
    if core::str::from_utf8(&info.args[..info.args_len as usize]).is_ok_and(|a| a.split_whitespace().any(|w| w == "linux-declared=1")) {
        LINUX_DECLARED.store(true, core::sync::atomic::Ordering::Relaxed);
        dprintln!("procd: a Linux program gets the outbound network and the store only when its manifest declares them (linux-declared=1)");
    }
    if core::str::from_utf8(&info.args[..info.args_len as usize]).is_ok_and(|a| a.split_whitespace().any(|w| w == "shares-legacy=1")) {
        shares::LEGACY.store(true, core::sync::atomic::Ordering::Relaxed);
        dprintln!("procd: legacy share:// mounts allowed (shares-legacy=1, the host's opt/prism/shares-legacy)");
    }
    *FB.lock() = info.framebuffer;
    // The node's memory: default budgets are shares of it.
    *NODE_FRAMES.lock() = mem::pool_remaining().unwrap_or(0);
    loader::init(*NODE_FRAMES.lock());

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
    *NODE_NAME.lock() = node.clone();
    let exit_ntf = ipc::notification_create().expect("exit notification");
    {
        let mut t = TABLE.lock();
        t.node = node.clone();
        t.exit_ntf = exit_ntf;
    }
    thread::spawn(reaper_thread, exit_ntf as u64).expect("reaper");
    links::init();
    let mover_ntf = ipc::notification_create().expect("mover notification");
    *MOVER_NTF.lock() = mover_ntf;
    thread::spawn(mover_thread, mover_ntf as u64).expect("mover");
    thread::spawn(workload::reconcile_thread, 0).expect("workloads");

    // Publish ourselves so other nodes can start components here.
    // DERIVE: fabricd delivers each request from another node with its caller's badge.
    let send_side = cap::copy(0, slots::ARG0, 0, Rights::SEND | Rights::DERIVE).expect("procd send cap");
    let _ = ipc::Message::new(fabric::REGISTER).bytes(b"procd").cap(send_side).call(FABRIC);
    dprintln!("procd: up on {node}");

    serve(slots::ARG0);
}

/// Requests only the machine makes (node-to-node starts and moves): refused for anyone
/// else, since they carry who a program runs as.
/// How long a Linux program has to end by itself once asked (`linux::TERMINATE`), before
/// it is ended: what a database needs to write out, not what a hung program would take.
pub const STOP_GRACE_MS: u64 = 20_000;

/// Ask the Linux programs among `pids` to stop (SIGTERM to each one's first process, by
/// its linuxd) and wait until they have ended, at most `grace_ms`. A native program has
/// no such request; whoever calls ends what is still running afterwards. Never called
/// with the table held: the programs' ends are recorded by other threads meanwhile.
pub fn ask_to_stop(pids: &[u64], grace_ms: u64) {
    // (pid, the endpoint to ask, the kernel pid to name: 0 for an instance's one program.)
    let asked: Vec<(u64, CapSlot, u64)> = {
        let t = TABLE.lock();
        t.procs
            .iter()
            .filter(|p| pids.contains(&p.pid) && p.state == procd::STATE_RUNNING)
            .filter_map(|p| if p.linuxd != 0 { Some((p.pid, p.linuxd, 0)) } else if p.services.iter().any(|s| s == "linux") { Some((p.pid, LINUXD, p.kpid)) } else { None })
            .collect()
    };
    let mut waiting: Vec<u64> = Vec::new();
    for (pid, ep, kpid) in asked {
        if let Ok(r) = ipc::Message::new(prism_abi::linux::TERMINATE).word(kpid).word(0).call(ep)
            && r.label() == 0
            && r.word(0) != 0
        {
            waiting.push(pid);
        }
    }
    if waiting.is_empty() {
        return;
    }
    let until = sys::uptime_ms() + grace_ms;
    let nap = ipc::notification_create().ok();
    loop {
        let left = TABLE.lock().procs.iter().filter(|p| waiting.contains(&p.pid) && p.state == procd::STATE_RUNNING).count();
        if left == 0 {
            dprintln!("procd: {} Linux program(s) stopped when asked", waiting.len());
            break;
        }
        if sys::uptime_ms() >= until {
            dprintln!("procd: {left} of {} Linux program(s) did not stop in {} s when asked: ended", waiting.len(), grace_ms / 1000);
            break;
        }
        // Asleep meanwhile (a timer, not a spin: the programs need the CPUs to finish).
        match nap {
            Some(ntf) => {
                let _ = ipc::timer_set(ntf, 50, 1);
                let _ = ipc::wait(ntf);
            }
            None => sys::yield_now(),
        }
    }
    if let Some(ntf) = nap {
        let _ = cap::delete(ntf);
    }
}

/// The machine is restarting or turning off (`procd::SHUTDOWN`): nothing is started here.
pub static SHUTTING_DOWN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// End every program running here, for a restart or power-off: the count. Their files
/// in the store are closed by it, which is what lets the store be made durable after.
fn shutdown() -> u64 {
    SHUTTING_DOWN.store(true, core::sync::atomic::Ordering::SeqCst);
    let pids: Vec<u64> = TABLE.lock().procs.iter().filter(|p| p.state == procd::STATE_RUNNING).map(|p| p.pid).collect();
    // The Linux programs are asked first, all at once, and have their time together.
    ask_to_stop(&pids, STOP_GRACE_MS);
    let mut ended = 0;
    for pid in pids {
        // (One of a workload's components takes the others with it: not counted twice.)
        if kill_local(pid) {
            ended += 1;
        }
    }
    ended
}

fn machine_only(caller: u64) -> Option<ipc::Message<'static>> {
    (caller != 0).then(|| ipc::Message::new(1).bytes(b"not allowed: node-to-node request"))
}

fn serve(ep: CapSlot) -> ! {
    let mut scratch = [0u8; 1024];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        // Who asks: the badge on the capability the request came through (read before any
        // other IPC reuses the buffer).
        let caller = msg.badge();
        let reply = match msg.label() {
            procd::SHUTDOWN if caller != 0 => machine_only(caller).unwrap(),
            procd::SHUTDOWN => {
                let ended = shutdown();
                dprintln!("procd: the machine is going down: {ended} program(s) ended, none is started from here on");
                ipc::Message::new(0).word(ended)
            }
            procd::RUN | procd::SPAWN | procd::MIGRATE_BEGIN if SHUTTING_DOWN.load(core::sync::atomic::Ordering::SeqCst) => {
                ipc::Message::new(1).bytes(b"this node is restarting or turning off: nothing is started on it")
            }
            procd::RUN => {
                let n = msg.bytes_at(0, &mut scratch);
                let mut f = scratch[..n].split(|&b| b == 0);
                let (program, args, console_ref, hint, as_badge) = (field(&mut f), field(&mut f), field(&mut f), field(&mut f), field(&mut f));
                let (program, args, console_ref, hint) = (program.to_string(), args.to_string(), console_ref.to_string(), hint.to_string());
                // A login service runs programs as whoever logged in: the shell (its own
                // badge, auth::SHELL) and webd (the machine's, 0). Never as the system, and
                // never for a program that was itself started at the console (it has the
                // console's ordinary badge): that one runs as its caller.
                let login_service = caller == auth::SHELL || caller == 0;
                let badge = match as_badge.parse::<u64>() {
                    Ok(b) if login_service && b != 0 => b,
                    _ if caller == auth::SHELL => auth::badge(auth::P_CONSOLE, 0),
                    _ => caller,
                };
                let console = msg.caps().first().copied();
                // A workload is not started here: its desired state changes and the leader
                // starts the one instance where it fits. That is the machine's business.
                let manifest = load_manifest(&program, &args).ok();
                let singleton = hint.is_empty() && manifest.as_ref().is_some_and(|m| m.singleton);
                // A singleton pinned to a node (`run <singleton> @node`) still runs as its
                // service principal, as the workload would, never as whoever asked: an admin
                // matter, like the workload.
                let pinned = manifest.as_ref().filter(|m| m.singleton && !hint.is_empty());
                let r = if pinned.is_some_and(|m| !m.network.trim().is_empty() || !m.networks.is_empty()) {
                    // Its interfaces (and their MACs, kept for good) are its workload row's:
                    // only the leader starts it with them. Started here it would run with no
                    // network of its own (as pkgd's `*` hint once started Frigate).
                    Err(alloc::format!("{program} has networks of its own: `run {program}` (the machine starts it with its interfaces; `move {program} <node>` places it)"))
                } else if let Some(m) = pinned {
                    prism_rt::auth::require(AUTHD, badge, "configure", &alloc::format!("workload {program}"))
                        .map_err(|e| alloc::format!("not allowed: {e}"))
                        .and_then(|_| workload_badge(m))
                        .and_then(|principal| run(&program, &args, &console_ref, &hint, console, false, &[], principal))
                } else if singleton {
                    prism_rt::auth::require(AUTHD, badge, "configure", &alloc::format!("workload {program}")).map_err(|e| alloc::format!("not allowed: {e}")).and_then(|_| {
                        workload::set_desired(&program, &program, &args, true).map(|_| {
                            reconcile_soon();
                            (0, alloc::format!("{program} runs as a workload: the machine keeps one instance running where it fits (`ps`)"))
                        })
                    })
                } else {
                    run(&program, &args, &console_ref, &hint, console, false, &[], badge)
                };
                if let Some(c) = console {
                    let _ = cap::delete(c);
                }
                match r {
                    Ok((pid, text)) => ipc::Message::new(0).word(pid).word(if singleton { procd::RUN_WORKLOAD } else { 0 }).bytes(text.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            procd::STATE => {
                let pid = msg.word(0);
                let state = TABLE.lock().procs.iter().find(|p| p.pid == pid).map(|p| (p.state, p.label.clone()));
                match state {
                    Some((s, label)) => ipc::Message::new(0).word(s).bytes(label.as_bytes()),
                    None => ipc::Message::new(1),
                }
            }
            procd::STOP => {
                let n = msg.bytes_at(0, &mut scratch);
                let name = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim().to_string();
                // Workloads are the machine's configuration: the console's (minimal-base
                // proposal Section 4).
                let allowed = prism_rt::auth::require(AUTHD, caller, "configure", &alloc::format!("stop {name}"));
                let r = match workload::rows().into_iter().find(|r| r.name == name) {
                    _ if allowed.is_err() => Err(alloc::format!("not allowed: {}", allowed.unwrap_err())),
                    Some(r) => workload::set_desired(&r.name, &r.program, &r.args, false).map(|_| {
                        reconcile_soon();
                        alloc::format!("{name}: stopping (it stays stopped until `run {name}`)")
                    }),
                    None => Err(alloc::format!("{name}: not a workload (`ps` lists them)")),
                };
                match r {
                    Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            procd::HISTORY => {
                let n = msg.bytes_at(0, &mut scratch);
                let name = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim().to_string();
                // Before the reply is built: the report's store calls use this IPC buffer.
                let text = history::report(&name);
                ipc::Message::new(0).bytes(text.as_bytes())
            }
            procd::MOVE => {
                let n = msg.bytes_at(0, &mut scratch);
                let mut f = scratch[..n].split(|&b| b == 0);
                let (target, dest) = (field(&mut f).to_string(), field(&mut f).to_string());
                // Placing a workload is configuration (the console's); moving a process
                // (`node:pid`) is an admin's runtime work.
                let verb = if target.contains(':') { "admin" } else { "configure" };
                let allowed = prism_rt::auth::require(AUTHD, caller, verb, &alloc::format!("move {target}"));
                match allowed.map_err(|e| alloc::format!("not allowed: {e}")).and_then(|_| move_request(&target, &dest)) {
                    Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            procd::NET_RESTARTED => match machine_only(caller) {
                Some(refused) => refused,
                None => {
                    let (ok, refused) = restore_vifs();
                    ipc::Message::new(0).word(ok).word(refused)
                }
            },
            procd::SHARES => {
                let n = msg.bytes_at(0, &mut scratch);
                let line = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim().to_string();
                match shares::request(caller, &line) {
                    Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            procd::NETWORKS => {
                let n = msg.bytes_at(0, &mut scratch);
                let line = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim().to_string();
                // Before the reply is built: the store calls use this IPC buffer.
                match networks::request(caller, &line) {
                    Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            procd::WORKLOADS => {
                let text = workload::listing();
                ipc::Message::new(0).bytes(text.as_bytes())
            }
            procd::SPAWN if caller != 0 => machine_only(caller).unwrap(),
            procd::SPAWN => {
                let n = msg.bytes_at(0, &mut scratch);
                let mut f = scratch[..n].split(|&b| b == 0);
                let (binary, args, console_ref, program, component, reason, prio, mov, svcs, group) =
                    (field(&mut f), field(&mut f), field(&mut f), field(&mut f), field(&mut f), field(&mut f), field(&mut f), field(&mut f), field(&mut f), field(&mut f));
                let group = group.to_string();
                let label = if program == component { program.to_string() } else { alloc::format!("{program}/{component}") };
                let priority: u64 = prio.parse().unwrap_or(8);
                let movable = mov != "0";
                let services: Vec<String> = svcs.split(',').filter(|s| !s.is_empty()).map(String::from).collect();
                let (binary, args, console_ref, reason) = (binary.to_string(), args.to_string(), console_ref.to_string(), reason.to_string());
                match spawn_local(&binary, &args, &console_ref, &label, &reason, priority, movable, &services, false, None) {
                    Ok(pid) => {
                        // A component of a workload: it ends with the others here (see `end_group`).
                        if !group.is_empty()
                            && let Some(p) = TABLE.lock().procs.iter_mut().find(|p| p.pid == pid)
                        {
                            p.group = group;
                        }
                        ipc::Message::new(0).word(pid)
                    }
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            procd::LIST => {
                let linux = linux_tasks();
                // Each instance's processes (asked with procd's table free: an instance
                // busy for a while must not hold every other procd request).
                let instances: Vec<(u64, CapSlot)> = TABLE.lock().procs.iter().filter(|p| p.linuxd != 0 && p.state == procd::STATE_RUNNING).map(|p| (p.pid, p.linuxd)).collect();
                let instance_tasks: Vec<(u64, Vec<LinuxTask>)> = instances.into_iter().map(|(pid, ep)| (pid, linux_tasks_of(ep))).collect();
                let mut t = TABLE.lock();
                // Finished shell commands are not worth a row.
                t.procs.retain(|p| !(p.quiet && p.state != procd::STATE_RUNNING));
                let listed: Vec<&Proc> = t.procs.iter().rev().take(8).collect();
                let mut m = ipc::Message::new(0).word(listed.len() as u64);
                let mut names: Vec<u8> = Vec::new();
                for p in listed {
                    let mut threads = thread::process_info(p.cap).map(|(th, _)| th).unwrap_or(0);
                    let cpu_ms = thread::process_stats(p.cap).map(|(us, _)| us / 1000).unwrap_or(0);
                    names.extend_from_slice(p.label.as_bytes());
                    // A Linux program's forked children live in linuxd: count them into the row.
                    // An instance's are all its program's.
                    if let Some((_, tasks)) = instance_tasks.iter().find(|(pid, _)| *pid == p.pid) {
                        threads += tasks.iter().map(|l| l.threads).sum::<u64>();
                        if tasks.len() > 1 {
                            names.extend_from_slice(alloc::format!(" (+{} children)", tasks.len() - 1).as_bytes());
                        }
                    } else if p.state == procd::STATE_RUNNING
                        && !linux.is_empty()
                        && let Ok(kpid) = thread::process_kernel_pid(p.cap)
                        && let Some(root) = linux.iter().find(|l| l.kpid == kpid)
                    {
                        let (procs, th) = linux_tree(&linux, root.pid);
                        threads = th;
                        if procs > 1 {
                            names.extend_from_slice(alloc::format!(" (+{} children)", procs - 1).as_bytes());
                        }
                    }
                    m = m.word(p.pid).word(p.state).word(threads).word(cpu_ms);
                    names.push(0);
                    let r = &p.reason;
                    names.extend_from_slice(&r.as_bytes()[..r.len().min(32)]);
                    names.push(0);
                    names.extend_from_slice(&p.user.as_bytes()[..p.user.len().min(16)]);
                    names.push(0);
                }
                m.bytes(&names)
            }
            procd::KILL => {
                // Their own processes, or anyone's for an admin.
                let pid = msg.word(0);
                let owner = TABLE.lock().procs.iter().find(|p| p.pid == pid).map(|p| p.badge);
                let mine = owner.is_some_and(|o| auth::principal_of(o) == auth::principal_of(caller));
                let allowed = mine || prism_rt::auth::require(AUTHD, caller, "admin", &alloc::format!("kill {pid}")).is_ok();
                if !allowed {
                    ipc::Message::new(2).bytes(b"not allowed: not your process")
                } else if kill_local(pid) {
                    ipc::Message::new(0)
                } else {
                    ipc::Message::new(1)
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
                                if p.state != procd::STATE_RUNNING {
                                    let _ = ipc::signal(ntf, bits);
                                }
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
                        let mut blob = alloc::format!("{}\0{}\0", p.label, p.reason);
                        for h in &p.history {
                            blob.push_str(h);
                            blob.push('\0');
                        }
                        ipc::Message::new(0).word(p.state).word(p.movable as u64).bytes(blob.as_bytes())
                    }
                    None => ipc::Message::new(1),
                }
            }
            procd::MIGRATE_BEGIN | procd::MIGRATE_CHUNK | procd::MIGRATE_END | procd::MIGRATE_DONE if caller != 0 => machine_only(caller).unwrap(),
            procd::MIGRATE_BEGIN => {
                let total = msg.word(0) as usize;
                let address = (msg.word(1), msg.word(2), msg.word(3));
                let net_len = msg.word(4) as usize;
                let n = msg.bytes_at(5, &mut scratch);
                let mut f = scratch[..n].split(|&b| b == 0);
                let (label, reason, console_ref, prio, mov, services, history) = (
                    field(&mut f).to_string(),
                    field(&mut f).to_string(),
                    field(&mut f).to_string(),
                    field(&mut f).to_string(),
                    field(&mut f).to_string(),
                    field(&mut f).to_string(),
                    field(&mut f).to_string(),
                );
                let services: Vec<String> = services.split(',').filter(|s| !s.is_empty()).map(String::from).collect();
                match begin_transfer(total, label, reason, console_ref, prio.parse().unwrap_or(8), mov != "0", history, services, address, net_len) {
                    Ok(id) => ipc::Message::new(0).word(id),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            procd::MIGRATE_CHUNK => {
                let id = msg.word(0);
                let offset = msg.word(1) as usize;
                let n = msg.bytes_at(2, &mut scratch);
                let mut t = TABLE.lock();
                match t.transfers.iter_mut().find(|x| x.id == id) {
                    Some(x) if offset.checked_add(n).is_some_and(|end| end <= x.total) => {
                        // SAFETY: blob_va maps `total` writable bytes owned by this transfer.
                        unsafe { core::ptr::copy_nonoverlapping(scratch.as_ptr(), (x.blob_va + offset as u64) as *mut u8, n) };
                        x.received += n;
                        ipc::Message::new(0)
                    }
                    _ => ipc::Message::new(1),
                }
            }
            procd::MIGRATE_END | procd::MIGRATE_DONE => {
                let id = msg.word(0);
                let known = {
                    let t = TABLE.lock();
                    match t.finished.iter().find(|(i, _)| *i == id) {
                        Some((_, r)) => Some(r.clone()),
                        None if t.importing.contains(&id) => None,
                        None if msg.label() == procd::MIGRATE_DONE && t.transfers.iter().any(|x| x.id == id) => None,
                        None if msg.label() == procd::MIGRATE_DONE => Some(Err(String::from("unknown transfer"))),
                        None => Some(Ok(u64::MAX)),
                    }
                };
                let outcome = match known {
                    Some(Ok(u64::MAX)) => {
                        TABLE.lock().importing.push(id);
                        let r = end_transfer(id);
                        let mut t = TABLE.lock();
                        t.importing.retain(|i| *i != id);
                        t.finished.push((id, r.clone()));
                        if t.finished.len() > 16 {
                            let _ = t.finished.remove(0);
                        }
                        Some(r)
                    }
                    other => other,
                };
                match outcome {
                    Some(Ok(pid)) => ipc::Message::new(0).word(pid),
                    Some(Err(e)) => ipc::Message::new(1).bytes(e.as_bytes()),
                    None => ipc::Message::new(2),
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

// --- migration: receiving side ------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn begin_transfer(total: usize, label: String, reason: String, console_ref: String, priority: u64, movable: bool, history: String, services: Vec<String>, address: (u64, u64, u64), net_len: usize) -> Result<u64, String> {
    if total == 0 || total > 48 << 20 || net_len >= total {
        return Err(alloc::format!("blob size {total} out of range"));
    }
    let pages = (total as u64).div_ceil(4096);
    let (blob_cap, blob_va) = mem::alloc_mapped(pages).map_err(|e| alloc::format!("blob frames: {e:?}"))?;
    let mut t = TABLE.lock();
    let id = t.next_transfer;
    t.next_transfer += 1;
    t.transfers.push(Transfer {
        id,
        services,
        address,
        net_len,
        label,
        reason,
        console_ref,
        priority,
        movable,
        history,
        blob_cap,
        blob_va,
        total,
        received: 0,
    });
    Ok(id)
}

fn end_transfer(id: u64) -> Result<u64, String> {
    let tr = {
        let mut t = TABLE.lock();
        let i = t.transfers.iter().position(|x| x.id == id).ok_or("unknown transfer")?;
        t.transfers.swap_remove(i)
    };
    let result = (|| {
        if tr.received < tr.total {
            return Err(alloc::format!("incomplete transfer: {} of {} bytes", tr.received, tr.total));
        }
        let node = TABLE.lock().node.clone();
        let (con, owned) = console_cap(&tr.console_ref, &node).ok_or_else(|| alloc::format!("console {} not found", tr.console_ref))?;
        // Its network: the same interface (MAC and address) brought up here.
        let vif = match tr.services.iter().find_map(|s| s.strip_prefix("vif=")) {
            Some(spec) => {
                // Its connections, at the handles it holds (W5), before the interface answers
                // anything (a segment meeting an empty table would get a reset).
                let carried = tr.net_len > 0;
                let v = vif_up_with(spec, tr.address, if carried { net::VIF_PAUSED } else { 0 }, auth::principal_of(badge_of(&tr.services)))?;
                if carried {
                    if let Err(e) = import_connections(v.0, &tr) {
                        vif_down(v);
                        return Err(e);
                    }
                    vif_pause(v.0, false);
                }
                Some(v)
            }
            None => None,
        };
        let net = match vif {
            Some((_, c)) => c,
            None if tr.services.iter().any(|s| s == "net") => outbound_cap(badge_of(&tr.services)),
            None => 0,
        };
        let t_vif = sys::uptime_us();
        let is_linux = tr.services.iter().any(|s| s == "linux");
        // A Linux program arrives in a fresh linuxd instance of its principal (unless this
        // node runs Linux programs on the node-wide linuxd).
        let instance = if is_linux && !linux_shared(&tr.services) {
            let badge = badge_of(&tr.services);
            let made = under_process_limit(badge).and_then(|_| pool_for(badge, declared_memory(&tr.services))).and_then(|pool| spawn_instance(&tr.label, &tr.services, net, badge, pool, &node, tr.priority, linux_store_access(&tr.services, tr.services.iter().any(|s| s.starts_with("rootfs=")))));
            match made {
                Ok(v) => Some(v),
                Err(e) => {
                    if let Some(v) = vif {
                        vif_down(v);
                    }
                    if owned {
                        let _ = cap::delete(con);
                    }
                    return Err(e);
                }
            }
        } else {
            None
        };
        let imported = (|| {
            if is_linux {
                if instance.is_none() && !service_running("linuxd") {
                    return Err(String::from("the Linux layer is not installed on this node: pkg install linux"));
                }
                let linuxd = instance.map(|(_, ep)| ep).unwrap_or(LINUXD);
                if instance.is_none() {
                    let badge = badge_of(&tr.services);
                    let pool = pool_for(badge, declared_memory(&tr.services))?;
                    // (Arriving, its root file system may be the store's: a `rootfs=` counts.)
                    send_owner(badge, &tr.services, pool, linux_store_access(&tr.services, tr.services.iter().any(|s| s.starts_with("rootfs="))))?;
                }
                // linuxd builds the program (and its descendants) and starts it.
                let flags = if net != 0 { prism_abi::linux::EXEC_NET } else if linux_declared() { prism_abi::linux::EXEC_NO_NET } else { 0 };
                // Only what linuxd needs of each (the kernel copies every right sent).
                let frame = cap::copy(0, tr.blob_cap, 0, Rights::READ | Rights::MAP).map_err(|e| alloc::format!("blob cap: {e:?}"))?;
                let mut sent = Vec::new();
                // The owner is procd's to say (the services it started the program with),
                // not the blob's: linuxd refuses one naming another principal.
                let mut m = ipc::Message::new(prism_abi::linux::IMPORT).word((tr.total - tr.net_len) as u64).word(flags).word(badge_of(&tr.services)).cap(frame).cap(reduced(con, Rights::SEND | Rights::GRANT, &mut sent)?);
                if net != 0 {
                    m = m.cap(reduced(net, Rights::SEND | Rights::GRANT, &mut sent)?);
                }
                let r = m.call(linuxd);
                for c in sent {
                    let _ = cap::delete(c);
                }
                let _ = cap::delete(frame);
                let r = r.map_err(|e| alloc::format!("linuxd: {e:?}"))?;
                return match (r.label(), r.caps().first()) {
                    // procd tracks the instance; the root process's capability is not needed.
                    (0, Some(&p)) if instance.is_some() => {
                        let _ = cap::delete(p);
                        Ok::<_, String>((instance.unwrap().0, 0u64))
                    }
                    (0, Some(&p)) => Ok::<_, String>((p, 0u64)),
                    _ => Err(remote_error(&r, "linuxd import")),
                };
            }
            let process = thread::process_create(prism_abi::ProcFlags::empty()).map_err(|e| alloc::format!("process: {e:?}"))?;
            let _ = thread::process_set_name(process, tr.label.split('/').next_back().unwrap_or("moved"));
            // SAFETY: blob_va maps `total` bytes filled by MIGRATE_CHUNK.
            let blob = unsafe { core::slice::from_raw_parts(tr.blob_va as *const u8, tr.total - tr.net_len) };
            // Its services are this node's: every slot they occupy is filled here, not
            // recreated from the blob (the boot image too: it is not copied across). Its
            // owner's badge and budget come with it.
            let mut made = Vec::new();
            let pool = pool_for(badge_of(&tr.services), declared_memory(&tr.services))?;
            let grants = service_grants(&tr.services, con, net, pool, &mut made);
            let mut reserved: u64 = 1 << slots::SELF_PROCESS;
            for g in &grants {
                reserved |= 1 << g.1;
            }
            let threads = thread::process_import(process, blob, reserved).map_err(|e| alloc::format!("import: {e:?}"))?;
            cap::copy(process, process, slots::SELF_PROCESS, Rights::ALL).map_err(|e| alloc::format!("self cap: {e:?}"))?;
            for g in &grants {
                cap::copy(process, g.0, g.1, g.2).map_err(|e| alloc::format!("slot {}: {e:?}", g.1))?;
            }
            for c in made {
                let _ = cap::delete(c);
            }
            Ok::<_, String>((process, threads))
        })();
        if owned {
            let _ = cap::delete(con);
        }
        let (process, threads) = match imported {
            Ok(v) => v,
            Err(e) => {
                if let Some((p, ep)) = instance {
                    let _ = thread::process_destroy(p);
                    let _ = cap::delete(p);
                    let _ = cap::delete(ep);
                }
                if let Some(v) = vif {
                    vif_down(v);
                }
                return Err(e);
            }
        };
        if !is_linux {
            // ProgramInfo page with this node's name.
            let fb = *FB.lock();
            loader::write_program_info(process, fb, "", &node).map_err(|e| alloc::format!("info page: {e:?}"))?;
            thread::process_resume(process).map_err(|e| alloc::format!("resume: {e:?}"))?;
        }
        let mut t = TABLE.lock();
        let pid = t.next_pid;
        t.next_pid += 1;
        let _ = thread::process_set_exit_notification(process, t.exit_ntf, 1);
        let mut history: Vec<String> = tr.history.split('\n').filter(|h| !h.is_empty()).map(String::from).collect();
        let what = if is_linux { String::from("its Linux processes") } else { alloc::format!("{threads} thread(s)") };
        history.push(alloc::format!("arrived on {node} at {} s with {what}", sys::uptime_ms() / 1000));
        let badge = badge_of(&tr.services);
        let user = t.procs.iter().find(|p| p.badge == badge).map(|p| p.user.clone()).unwrap_or_else(|| alloc::format!("#{}", auth::principal_of(badge)));
        let kpid = store_named(process, badge, &tr.services);
        t.procs.push(Proc {
            pid,
            cap: process,
            kpid,
            binary: tr.label.split('/').next().unwrap_or("").to_string(),
            linuxd: instance.map(|(_, ep)| ep).unwrap_or(0),
            badge,
            user,
            label: tr.label.clone(),
            reason: tr.reason.clone(),
            state: procd::STATE_RUNNING,
            image: None,
            watchers: Vec::new(),
            movable: tr.movable,
            priority: tr.priority,
            console_ref: tr.console_ref.clone(),
            history,
            votes: 0,
            quiet: false,
            vif,
            internal_vif: None,
            extra_vifs: Vec::new(),
            address: String::new(),
            group: String::new(),
            services: tr.services.clone(),
            sample: (0, 0),
            window: (0, 0, 0),
        });
        dprintln!("procd: {node}:{pid} {} arrived ({} bytes, {what}; import {} ms)", tr.label, tr.total, (sys::uptime_us() - t_vif) / 1000);
        Ok(pid)
    })();
    let _ = mem::unmap_from(0, tr.blob_va, (tr.total as u64).div_ceil(4096));
    let _ = cap::delete(tr.blob_cap);
    result
}

// --- migration: sending side and the mover ------------------------------------------------------

/// netd's TCP table of interface `id` (VIF_EXPORT), as bytes.
fn export_connections(id: u64) -> Result<Vec<u8>, String> {
    let r = ipc::Message::new(net::VIF_EXPORT).word(id).call(NET).map_err(|e| alloc::format!("netd: {e:?}"))?;
    let (len, frame) = match (r.label(), r.caps().first()) {
        (0, Some(&f)) => (r.word(0) as usize, f),
        _ => return Err(String::from("netd: no TCP table for the interface")),
    };
    let pages = (len as u64).div_ceil(4096).max(1);
    let out = match mem::map_frame(frame, pages, Rights::READ) {
        Ok(va) => {
            // SAFETY: pages read-only pages mapped at va holding len bytes.
            let v = unsafe { core::slice::from_raw_parts(va as *const u8, len) }.to_vec();
            let _ = mem::unmap_from(0, va, pages);
            Ok(v)
        }
        Err(e) => Err(alloc::format!("map TCP table: {e:?}")),
    };
    let _ = cap::delete(frame);
    out
}

/// Give interface `id` the TCP table at the end of transfer `tr` (VIF_IMPORT).
fn import_connections(id: u64, tr: &Transfer) -> Result<(), String> {
    let pages = (tr.net_len as u64).div_ceil(4096).max(1);
    let (frame, va) = mem::alloc_mapped(pages).map_err(|e| alloc::format!("TCP table frame: {e:?}"))?;
    // SAFETY: blob_va maps `total` bytes; the TCP table is its last net_len; the frame was
    // just mapped with room for it.
    unsafe { core::ptr::copy_nonoverlapping((tr.blob_va as usize + tr.total - tr.net_len) as *const u8, va as *mut u8, tr.net_len) };
    let _ = mem::unmap_from(0, va, pages);
    let r = ipc::Message::new(net::VIF_IMPORT).word(id).word(tr.net_len as u64).cap(frame).call(NET);
    let _ = cap::delete(frame);
    match r {
        Ok(r) if r.label() == 0 => {
            dprintln!("procd: {} connection(s) came along", r.word(0));
            Ok(())
        }
        Ok(r) => Err(remote_error(&r, "netd: TCP table")),
        Err(e) => Err(alloc::format!("netd: {e:?}")),
    }
}

/// How long a source waits to learn whether the destination imported a process.
const IMPORT_WAIT_MS: u64 = 30_000;
/// A notification for the source's pauses while it waits (made on first use).
static MIGRATE_NTF: Mutex<CapSlot> = Mutex::new(0);

/// Move local process `pid` to `node`. On failure the process is resumed where it is.
fn migrate(pid: u64, node: &str, gain: i64) -> Result<u64, String> {
    let (cap, linuxd, label, reason, console_ref, priority, movable, history, my_node, services, vif) = {
        let t = TABLE.lock();
        let p = t.procs.iter().find(|p| p.pid == pid && p.state == procd::STATE_RUNNING).ok_or("not running")?;
        if p.internal_vif.is_some() || !p.extra_vifs.is_empty() { return Err("dual-network workloads restart on failover; live migration is not supported".into()); }
        (p.cap, p.linuxd, p.label.clone(), p.reason.clone(), p.console_ref.clone(), p.priority, p.movable, p.history.join("\n"), t.node.clone(), p.services.clone(), p.vif)
    };
    // The meta travels in one proxied request: keep the newest history.
    let cut = (history.len().saturating_sub(300)..history.len()).find(|&i| history.is_char_boundary(i)).unwrap_or(0);
    let history = String::from(&history[cut..]);
    // Its interface's address, so the destination answers there at once.
    let address = match vif.and_then(|(_, c)| ipc::Message::new(net::INFO).call(c).ok()) {
        Some(r) if r.label() == 0 && r.word(1) != 0 => (r.word(1), r.word(2), r.word(3)),
        _ => (0, 0, 0),
    };
    {
        let mut n = MIGRATE_NTF.lock();
        if *n == 0 {
            *n = ipc::notification_create().map_err(|e| alloc::format!("notification: {e:?}"))?;
        }
    }
    // A Linux program's state is in linuxd, which writes it out (and holds it parked);
    // anything else is frozen and exported by the kernel.
    // In a linuxd instance (`cap` is the instance) the program's root is the task whose
    // parent is 1, as the instance lists it; the requests go to the instance.
    let linux_ep = if linuxd != 0 { linuxd } else { LINUXD };
    let linux_kpid = if !services.iter().any(|s| s == "linux") {
        None
    } else if linuxd != 0 {
        let root = linux_tasks_of(linuxd).into_iter().filter(|t| t.ppid == 1).min_by_key(|t| t.pid).ok_or("the instance lists no program")?;
        Some(root.kpid)
    } else {
        Some(thread::process_kernel_pid(cap).map_err(|e| alloc::format!("kernel pid: {e:?}"))?)
    };
    let t0 = sys::uptime_us();
    if linux_kpid.is_none() {
        thread::process_freeze(cap).map_err(|e| alloc::format!("freeze: {e:?}"))?;
    }
    // While it is in flight nothing here answers for its MAC (the LAN learns the new port).
    if let Some((id, _)) = vif {
        vif_pause(id, true);
    }
    let mut exported = false;
    let attempt = (|| {
        let (buf_cap, buf_va, pages, n) = match linux_kpid {
            None => {
                let size = thread::process_export_size(cap).map_err(|e| alloc::format!("export size: {e:?}"))? as usize;
                let pages = (size as u64).div_ceil(4096);
                let (buf_cap, buf_va) = mem::alloc_mapped(pages).map_err(|e| alloc::format!("export buffer: {e:?}"))?;
                // SAFETY: `pages` writable pages mapped at buf_va.
                let buf = unsafe { core::slice::from_raw_parts_mut(buf_va as *mut u8, (pages * 4096) as usize) };
                let n = thread::process_export(cap, buf).map_err(|e| alloc::format!("export: {e:?}"))? as usize;
                (buf_cap, buf_va, pages, n)
            }
            Some(kpid) => {
                // Its threads must all be parked in syscalls; an idle server is.
                let mut tries = 0;
                let (frame, n) = loop {
                    let r = ipc::Message::new(prism_abi::linux::EXPORT).word(kpid).call(linux_ep).map_err(|e| alloc::format!("linuxd: {e:?}"))?;
                    match (r.label(), r.caps().first()) {
                        (0, Some(&f)) => break (f, r.word(0) as usize),
                        (2, _) if tries < 40 => {
                            tries += 1;
                            let _ = ipc::timer_set(*MIGRATE_NTF.lock(), 50, 1);
                            let _ = ipc::wait(*MIGRATE_NTF.lock());
                        }
                        (2, _) => return Err(String::from("linuxd: the program stays busy")),
                        _ => return Err(remote_error(&r, "linuxd export")),
                    }
                };
                exported = true;
                let pages = (n as u64).div_ceil(4096).max(1);
                let va = mem::map_frame(frame, pages, Rights::READ).map_err(|e| alloc::format!("map export: {e:?}"))?;
                (frame, va, pages, n)
            }
        };
        // SAFETY: `pages` pages mapped at buf_va hold the blob's n bytes.
        let proc_blob = unsafe { core::slice::from_raw_parts(buf_va as *const u8, n) };
        // Its interface's TCP table goes with it (W5: connections survive the move).
        let net_blob = match vif {
            Some((id, _)) => export_connections(id)?,
            None => Vec::new(),
        };
        let combined: Vec<u8>;
        let (blob, net_len) = if net_blob.is_empty() {
            (proc_blob, 0)
        } else {
            combined = [proc_blob, &net_blob[..]].concat();
            (&combined[..], net_blob.len())
        };
        let n = blob.len();

        let target = alloc::format!("procd@{node}");
        let r = ipc::Message::new(fabric::LOOKUP).bytes(target.as_bytes()).call(FABRIC).map_err(|e| alloc::format!("{e:?}"))?;
        if r.label() != 0 {
            return Err(alloc::format!("no procd on {node}"));
        }
        let ep = *r.caps().first().ok_or("lookup returned no cap")?;
        let result = (|| {
            let meta = alloc::format!("{label}\0{reason}\0{console_ref}\0{priority}\0{}\0{}\0{history}\0", movable as u8, services.join(","));
            let r = ipc::Message::new(procd::MIGRATE_BEGIN)
                .word(n as u64)
                .word(address.0)
                .word(address.1)
                .word(address.2)
                .word(net_len as u64)
                .bytes(meta.as_bytes())
                .call(ep)
                .map_err(|e| alloc::format!("{e:?}"))?;
            if r.label() != 0 {
                return Err(remote_error(&r, "begin refused"));
            }
            let id = r.word(0);
            let chunk = (fabric::MAX_PROXY_WORDS - 3) * 8;
            let mut off = 0;
            while off < n {
                let end = (off + chunk).min(n);
                let r = ipc::Message::new(procd::MIGRATE_CHUNK).word(id).word(off as u64).bytes(&blob[off..end]).call(ep).map_err(|e| alloc::format!("{e:?}"))?;
                if r.label() != 0 {
                    return Err(remote_error(&r, &alloc::format!("chunk at {off} of {n} refused after {} ms", (sys::uptime_us() - t0) / 1000)));
                }
                off = end;
            }
            // The import is the point of no return: once the destination may have started it,
            // this side resumes its copy only on a definite "failed".
            let mut label = procd::MIGRATE_END;
            let deadline = sys::uptime_ms() + IMPORT_WAIT_MS;
            loop {
                let r = ipc::Message::new(label).word(id).call(ep);
                match r {
                    Ok(r) if r.label() == 0 => return Ok((r.word(0), n)),
                    Ok(r) if r.label() == 1 => return Err(remote_error(&r, "import failed")),
                    // Still importing, or the reply was lost: ask again.
                    _ if sys::uptime_ms() < deadline => {
                        label = procd::MIGRATE_DONE;
                        let _ = ipc::timer_set(*MIGRATE_NTF.lock(), 300, 1);
                        let _ = ipc::wait(*MIGRATE_NTF.lock());
                    }
                    _ => return Err(String::from("no answer from the destination about the import")),
                }
            }
        })();
        let _ = cap::delete(ep);
        let _ = mem::unmap_from(0, buf_va, pages);
        let _ = cap::delete(buf_cap);
        result
    })();
    match attempt {
        Ok((new_pid, bytes)) => {
            // A workload's row names the new instance before this one stops counting, so
            // the leader never sees it missing and starts another.
            workload::moved(&label, &my_node, pid, node, new_pid, (sys::uptime_us() - t0) / 1000);
            {
                // Marked moved before it is destroyed: the reaper must not report an exit.
                let mut t = TABLE.lock();
                if let Some(p) = t.procs.iter_mut().find(|p| p.pid == pid) {
                    p.state = procd::STATE_MOVED;
                }
            }
            match linux_kpid {
                // linuxd ends the held originals (all of the program's processes).
                Some(kpid) => {
                    let _ = ipc::Message::new(prism_abi::linux::EXPORT_END).word(kpid).word(1).call(linux_ep);
                    // The instance has nothing left to serve here.
                    if linuxd != 0 {
                        let _ = thread::process_destroy(cap);
                        let _ = cap::delete(linuxd);
                        if let Some(p) = TABLE.lock().procs.iter_mut().find(|p| p.pid == pid) {
                            p.linuxd = 0;
                        }
                    }
                }
                None => {
                    let _ = thread::process_destroy(cap);
                }
            }
            let mut t = TABLE.lock();
            if let Some(p) = t.procs.iter_mut().find(|p| p.pid == pid) {
                p.state = procd::STATE_MOVED;
                release_vif(p);
                p.reason = alloc::format!("moved to {node}:{new_pid} (gain {gain})");
                p.history.push(alloc::format!("moved to {node}:{new_pid}: gain {gain}, {bytes} bytes, {} ms pause", (sys::uptime_us() - t0) / 1000));
                notify_watchers(p);
            }
            dprintln!("procd: {my_node}:{pid} {label} moved to {node}:{new_pid} ({bytes} bytes in {} ms)", (sys::uptime_us() - t0) / 1000);
            Ok(new_pid)
        }
        Err(e) => {
            if let Some((id, _)) = vif {
                vif_pause(id, false);
            }
            match linux_kpid {
                Some(kpid) if exported => {
                    let _ = ipc::Message::new(prism_abi::linux::EXPORT_END).word(kpid).word(0).call(linux_ep);
                }
                Some(_) => {}
                None => {
                    let _ = thread::process_resume(cap);
                }
            }
            let mut t = TABLE.lock();
            if let Some(p) = t.procs.iter_mut().find(|p| p.pid == pid) {
                p.history.push(alloc::format!("move to {node} failed: {e}"));
                p.votes = 0;
            }
            dprintln!("procd: {my_node}:{pid} move to {node} failed: {e}");
            Err(e)
        }
    }
}

/// Moves asked for from another node (pid, destination), done by the mover thread.
static PENDING_MOVES: Mutex<Vec<(u64, String)>> = Mutex::new(Vec::new());
static MOVER_NTF: Mutex<CapSlot> = Mutex::new(0);
const MOVER_BIT_ASKED: u64 = 2;

/// `move <workload|node:pid> [node]`: the node holding the process moves it.
fn move_request(target: &str, dest: &str) -> Result<String, String> {
    let my_node = TABLE.lock().node.clone();
    let (node, pid) = match target.rsplit_once(':').and_then(|(n, p)| Some((String::from(n), p.parse::<u64>().ok()?))) {
        Some(np) => np,
        None => {
            let r = workload::rows().into_iter().find(|r| r.name == target).ok_or_else(|| alloc::format!("{target}: not a workload or node:pid"))?;
            r.instance.ok_or_else(|| alloc::format!("{target} is not running"))?
        }
    };
    if node != my_node {
        // Its node moves it.
        let ep = workload::procd_at(&node).ok_or_else(|| alloc::format!("no procd on {node}"))?;
        let r = ipc::Message::new(procd::MOVE).bytes(alloc::format!("{node}:{pid}\0{dest}\0").as_bytes()).call(ep);
        let _ = cap::delete(ep);
        let r = r.map_err(|e| alloc::format!("{e:?}"))?;
        let mut b = [0u8; 300];
        let n = r.bytes_at(0, &mut b);
        let text = String::from(core::str::from_utf8(&b[..n]).unwrap_or("?"));
        return if r.label() == 0 { Ok(text) } else { Err(text) };
    }
    let dest = if dest.is_empty() {
        let nodes = cluster_nodes();
        nodes.iter().filter(|n| !n.is_self).max_by_key(|n| node_score(n, 0)).map(|n| n.name.clone()).ok_or("no other node")?
    } else {
        String::from(dest)
    };
    if dest == my_node {
        return Err(alloc::format!("{target} is already on {dest}"));
    }
    if !TABLE.lock().procs.iter().any(|p| p.pid == pid && p.state == procd::STATE_RUNNING) {
        return Err(alloc::format!("{target}: no running process {my_node}:{pid}"));
    }
    if target.contains(':') {
        // Asked by another node (or by pid): move in the background, so the asker's procd
        // is free to answer the destination.
        PENDING_MOVES.lock().push((pid, dest.clone()));
        let _ = ipc::signal(*MOVER_NTF.lock(), MOVER_BIT_ASKED);
        return Ok(alloc::format!("moving {my_node}:{pid} to {dest}"));
    }
    let t0 = sys::uptime_us();
    let new_pid = migrate(pid, &dest, 0)?;
    Ok(alloc::format!("moved {target} to {dest}:{new_pid} ({} ms)", (sys::uptime_us() - t0) / 1000))
}

fn remote_error(r: &ipc::Reply, what: &str) -> String {
    if r.label() == fabric::PROXY_ERROR {
        return alloc::format!("{what}: fabric error {}", r.word(0));
    }
    let mut b = [0u8; 300];
    let n = r.bytes_at(0, &mut b);
    alloc::format!("{what}: {}", core::str::from_utf8(&b[..n]).unwrap_or("?"))
}

/// Every window: re-score movable local processes; move one when another node has
/// scored better by more than the margin for MOVE_VOTES consecutive windows.
extern "C" fn mover_thread(ntf: u64) -> ! {
    let ntf = ntf as CapSlot;
    loop {
        let _ = ipc::timer_set(ntf, MOVE_WINDOW_MS, 1);
        let _ = ipc::wait(ntf);
        let asked: Vec<(u64, String)> = PENDING_MOVES.lock().drain(..).collect();
        for (pid, node) in asked {
            let _ = migrate(pid, &node, 0);
        }
        let nodes = cluster_nodes();
        if nodes.len() < 2 {
            continue;
        }
        let Some(me) = nodes.iter().find(|n| n.is_self) else { continue };
        // Each movable process's CPU use over the last window.
        let now = sys::uptime_ms();
        let movable: Vec<(u64, String, u64)> = {
            let mut t = TABLE.lock();
            t.procs
                .iter_mut()
                .filter(|p| p.state == procd::STATE_RUNNING && p.movable)
                .map(|p| {
                    let cpu = thread::process_stats(p.cap).map(|(us, _)| us / 1000).unwrap_or(0);
                    let (at, last, _) = p.window;
                    let pct = if at != 0 && now > at { (cpu.saturating_sub(last) * 100 / (now - at)).min(100) } else { 0 };
                    p.window = (now, cpu, pct);
                    (p.pid, p.label.split('/').next().unwrap_or("").to_string(), pct)
                })
                .collect()
        };
        let mut decision: Option<(u64, String, i64)> = None;
        for (pid, program, d) in movable {
            let (node, gain, needed) = move_gain(me, &nodes, &program, d);
            let mut t = TABLE.lock();
            let Some(p) = t.procs.iter_mut().find(|p| p.pid == pid) else { continue };
            if gain > needed {
                p.votes += 1;
                if p.votes >= MOVE_VOTES && decision.is_none() {
                    decision = Some((pid, node, gain));
                }
            } else {
                p.votes = 0;
            }
        }
        if let Some((pid, node, gain)) = decision {
            let _ = migrate(pid, &node, gain);
        }
    }
}

/// What moving a process using `d`% CPU from this node to the best other node would gain,
/// and the gain a move needs: (node, gain, needed). The gain is how much more even the CPU
/// load becomes (a lone busy process gains nothing by moving: it takes its load along), the
/// free memory there, and for a workload its history on both nodes. A move must pay for
/// its pause: the longer a move of it took before, the more it must gain.
fn move_gain(me: &Node, nodes: &[Node], program: &str, d: u64) -> (String, i64, i64) {
    let profile = history::profile(program);
    let (here_hist, _) = profile.adjust(&me.name);
    let mut best: (String, i64) = (String::new(), i64::MIN);
    for n in nodes.iter().filter(|n| !n.is_self) {
        let (a, b, d) = (me.cpu_pct as i64, n.cpu_pct as i64, d as i64);
        let balance = 4 * ((a - b).abs() - ((a - d) - (b + d)).abs());
        let mem = (n.free_mib.min(MEM_CAP_MIB) as i64 - me.free_mib.min(MEM_CAP_MIB) as i64) / 4;
        let (there_hist, _) = profile.adjust(&n.name);
        let gain = balance + mem + there_hist - here_hist;
        if gain > best.1 {
            best = (n.name.clone(), gain);
        }
    }
    let needed = MOVE_HYSTERESIS + profile.move_ms().map(|m| m as i64 / 10).unwrap_or(0);
    (best.0, best.1, needed)
}
