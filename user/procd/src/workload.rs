//! Workloads (One-machine proposal, step W1): programs the machine keeps running, one
//! instance each, wherever it decides. A program is a workload when its manifest says
//! `singleton = true`; `autostart = true` makes the machine start it without being asked
//! (the web interface).
//!
//! The desired state lives in the store, one node per workload at `/etc/workloads/<name>`
//! tagged `workload workload:<name> backup` (so a copy survives the node that holds it):
//! its content is `program=`, `args=` and `state=running|stopped` lines; attributes record
//! the current instance (`instance` = `node pid`), when it started, how often it was
//! restarted and its history. `run` and `stop` only change the desired state; the
//! **leader** (the procd of the live node with the lowest fabric id) makes reality match:
//! every two seconds it starts what should run and has no live instance (never started,
//! exited, killed, or its node gone), with a growing pause between restarts, and stops
//! what should not run. A new leader takes over from the store when the old one's node goes
//! away.
//!
//! A workload whose manifest has `network = ...` (W2) gets its own network interface: a MAC
//! made once and kept in its row (`mac`), so DHCP gives it the same address wherever it
//! runs, and the interface announces itself from the node it lands on. The node running it
//! writes the address to the row (`address`). `network = "shared:<other>"` uses the other
//! workload's interface and runs on its node.
//!
//! A manifest may instead list several networks as `[[network]]` tables (VLAN proposal V3):
//! one interface each, the first with the row's `mac`, the others with `mac.<network>`, a
//! defined network's interface on its VLAN.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::{CapSlot, fabric, net, procd};
use prism_rt::{cap, dprintln, ipc, sys};
use prism_store::Cluster;
use spin::Mutex;

const RECONCILE_MS: u64 = 2000;
const AUTOSTART_EVERY_MS: u64 = 30_000;
/// History is kept short enough to travel with the row's backup (one store request).
const HISTORY_BYTES: usize = 600;
/// The leader waits this long after boot before acting, so the fabric has found the other
/// nodes (a node that thinks it is alone would lead and start a second instance).
const STARTUP_GRACE_MS: u64 = 15_000;

fn store() -> Cluster {
    Cluster::new(crate::STORE, crate::FABRIC)
}

#[derive(Clone, Debug)]
pub struct Row {
    pub id: u64,
    pub name: String,
    pub program: String,
    pub args: String,
    pub running: bool,
    pub instance: Option<(String, u64)>,
    pub started: u64,
    pub restarts: u64,
    pub address: String,
    /// Its interface's MAC (12 hex digits), made the first time it starts with a network.
    pub mac: String,
}

fn attr(s: &Cluster, id: u64, key: &str) -> String {
    s.get_attr(id, key).ok().flatten().map(|v| String::from_utf8_lossy(&v).into_owned()).unwrap_or_default()
}

fn read_row(s: &Cluster, id: u64) -> Option<Row> {
    let st = s.stat(id).ok()?;
    // Workloads run as the machine: only a row the machine wrote is one.
    if st.owner >= prism_abi::auth::P_FIRST {
        return None;
    }
    let name = st.tag_value("workload")?.to_string();
    let text = String::from_utf8_lossy(&s.read_all(id).ok()?).into_owned();
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k).and_then(|r| r.strip_prefix('='))).unwrap_or("").to_string();
    let inst = attr(s, id, "instance");
    let instance = inst.split_once(' ').and_then(|(n, p)| Some((n.to_string(), p.parse().ok()?)));
    Some(Row {
        id,
        name,
        program: get("program"),
        args: get("args"),
        running: get("state") != "stopped",
        instance,
        started: attr(s, id, "started").parse().unwrap_or(0),
        restarts: attr(s, id, "restarts").parse().unwrap_or(0),
        address: attr(s, id, "address"),
        mac: attr(s, id, "mac"),
    })
}

/// Every workload, once each: the originals, then backup copies of those whose node is gone.
pub fn rows() -> Vec<Row> {
    rows_and_duplicates().0
}

/// The workloads, and originals that name a workload a second time (nodes that each
/// thought they were alone wrote one each); this node's row wins.
fn rows_and_duplicates() -> (Vec<Row>, Vec<Row>) {
    let s = store();
    let mut out: Vec<Row> = Vec::new();
    let mut dups: Vec<Row> = Vec::new();
    for (q, original) in [("workload -backup-copy", true), ("workload backup-copy", false)] {
        for id in s.find(q).unwrap_or_default() {
            if let Some(r) = read_row(&s, id) {
                match out.iter_mut().find(|x| x.name == r.name) {
                    None => out.push(r),
                    Some(_) if original => dups.push(r),
                    // A node that comes back holds a stale row; the copy a leader kept
                    // updating while it was gone knows the current instance.
                    Some(x) if r.started > x.started => {
                        x.instance = r.instance;
                        x.started = r.started;
                        x.restarts = r.restarts;
                        x.address = r.address;
                        if !r.mac.is_empty() {
                            x.mac = r.mac;
                        }
                    }
                    Some(_) => {}
                }
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    (out, dups)
}

/// Records the desired state of a workload (made when new).
pub fn set_desired(name: &str, program: &str, args: &str, running: bool) -> Result<(), String> {
    let s = store();
    let text = alloc::format!("program={program}\nargs={args}\nstate={}\n", if running { "running" } else { "stopped" });
    let tag = alloc::format!("workload:{name}");
    s.write_path(&alloc::format!("/etc/workloads/{name}"), &["workload", &tag, "backup"], text.as_bytes()).map(|_| ()).map_err(|e| e.msg)
}

fn note(s: &Cluster, id: u64, line: &str) {
    let mut h = attr(s, id, "history");
    h.push_str(line);
    h.push('\n');
    while h.len() > HISTORY_BYTES {
        match h.find('\n') {
            Some(i) => h.drain(..=i),
            None => break,
        };
    }
    let _ = s.set_attr(id, "history", h.as_bytes());
}

/// This node's name and whether it leads (lowest fabric id among the live nodes).
pub fn leadership() -> (String, bool) {
    let nodes = crate::cluster_nodes();
    let me = nodes.iter().find(|n| n.is_self).map(|n| (n.name.clone(), n.id));
    let Some((name, my_id)) = me else { return (String::new(), false) };
    (name, nodes.iter().all(|n| n.id >= my_id))
}

/// Whether `pid` on `node` is a running instance of `program`. The program is checked too:
/// a node that rebooted numbers its processes from 1 again, so an old row's pid may now be
/// something else.
fn alive(node: &str, pid: u64, program: &str, my_node: &str, live: &[String]) -> bool {
    let is_program = |label: &str| label == program || label.strip_prefix(program).is_some_and(|r| r.starts_with('/'));
    // A moved instance lives on elsewhere: its row names the new one a moment later (the
    // leader may read the row just before that and ask just after).
    let counts = |state: u64| state == procd::STATE_RUNNING || state == procd::STATE_MOVED;
    if node == my_node {
        return crate::TABLE.lock().procs.iter().any(|p| p.pid == pid && counts(p.state) && is_program(&p.label));
    }
    if !live.iter().any(|n| n == node) {
        return false;
    }
    let Some(ep) = procd_at(node) else { return false };
    let r = ipc::Message::new(procd::STATE).word(pid).call(ep);
    let _ = cap::delete(ep);
    let Ok(r) = r else { return false };
    let mut b = [0u8; 120];
    let n = r.bytes_at(1, &mut b);
    r.label() == 0 && counts(r.word(0)) && is_program(core::str::from_utf8(&b[..n]).unwrap_or(""))
}

/// A running instance of `program` that no row names: (node, pid). A start on another
/// node is a call through the fabric's proxy, which gives up after three seconds; loading
/// a large program takes longer, so the call "fails" while the instance comes up. Without
/// this the leader started it again (two Frigates on one node, 2026-11-14) and `stop` had
/// nothing to stop.
/// Returns (node, pid, whether it has an interface of its own: always true for another
/// node's, which its procd's LIST does not say).
fn find_running(program: &str, my_node: &str, live: &[String]) -> Option<(String, u64, bool)> {
    let is_program = |label: &str| {
        let label = label.split(" (+").next().unwrap_or(label);
        label == program || label.strip_prefix(program).is_some_and(|r| r.starts_with('/'))
    };
    if let Some(p) = crate::TABLE.lock().procs.iter().find(|p| p.state == procd::STATE_RUNNING && is_program(&p.label)) {
        return Some((String::from(my_node), p.pid, p.vif.is_some()));
    }
    for node in live.iter().filter(|n| n.as_str() != my_node) {
        let Some(ep) = procd_at(node) else { continue };
        let r = ipc::Message::new(procd::LIST).call(ep);
        let _ = cap::delete(ep);
        let Ok(r) = r else { continue };
        if r.label() != 0 {
            continue;
        }
        // n, then four words per process (pid, state, threads, cpu); the bytes after them
        // are `label\0reason\0user\0` per process.
        let n = (r.word(0) as usize).min(8);
        let mut text = [0u8; 700];
        let len = r.bytes_at(1 + n * 4, &mut text);
        let mut fields = text[..len].split(|&b| b == 0);
        for i in 0..n {
            let label = core::str::from_utf8(fields.next().unwrap_or(&[])).unwrap_or("");
            let (_, _) = (fields.next(), fields.next());
            if r.word(2 + i * 4) == procd::STATE_RUNNING && is_program(label) {
                return Some((node.clone(), r.word(1 + i * 4), true));
            }
        }
    }
    None
}

/// The pid of the running process `label` on another node, once it is there: asked of
/// that node's procd every second for up to `wait_ms`.
pub fn await_started(node: &str, label: &str, wait_ms: u64) -> Option<u64> {
    static TIMER: spin::Once<Option<CapSlot>> = spin::Once::new();
    let t0 = sys::uptime_ms();
    loop {
        if let Some(ep) = procd_at(node) {
            let r = ipc::Message::new(procd::LIST).call(ep);
            let _ = cap::delete(ep);
            if let Ok(r) = r
                && r.label() == 0
            {
                // As in `find_running`: n, four words per process, then `label\0reason\0user\0` each.
                let n = (r.word(0) as usize).min(8);
                let mut text = [0u8; 700];
                let len = r.bytes_at(1 + n * 4, &mut text);
                let mut fields = text[..len].split(|&b| b == 0);
                for i in 0..n {
                    let listed = core::str::from_utf8(fields.next().unwrap_or(&[])).unwrap_or("");
                    let (_, _) = (fields.next(), fields.next());
                    if r.word(2 + i * 4) == procd::STATE_RUNNING && listed.split(" (+").next().unwrap_or(listed) == label {
                        return Some(r.word(1 + i * 4));
                    }
                }
            }
        }
        if sys::uptime_ms() - t0 >= wait_ms {
            return None;
        }
        match TIMER.call_once(|| ipc::notification_create().ok()) {
            Some(ntf) if ipc::timer_set(*ntf, 1000, 1).is_ok() => {
                let _ = ipc::wait(*ntf);
            }
            _ => sys::yield_now(),
        }
    }
}

/// Whether an instance that is not running ended on its node (its procd still knows the
/// pid: a crash, or a kill) rather than going with the node (gone, or rebooted since: its
/// procd starts a new table).
fn ended_there(node: &str, pid: u64, my_node: &str, live: &[String]) -> bool {
    if node == my_node {
        return crate::TABLE.lock().procs.iter().any(|p| p.pid == pid);
    }
    if !live.iter().any(|n| n == node) {
        return false;
    }
    let Some(ep) = procd_at(node) else { return false };
    let r = ipc::Message::new(procd::STATE).word(pid).call(ep);
    let _ = cap::delete(ep);
    matches!(r, Ok(ref r) if r.label() == 0)
}

pub fn procd_at(node: &str) -> Option<CapSlot> {
    let r = ipc::Message::new(fabric::LOOKUP).bytes(alloc::format!("procd@{node}").as_bytes()).call(crate::FABRIC).ok()?;
    if r.label() != 0 {
        return None;
    }
    r.caps().first().copied()
}

fn kill(node: &str, pid: u64, my_node: &str) {
    if node == my_node {
        crate::kill_local(pid);
        return;
    }
    if let Some(ep) = procd_at(node) {
        let _ = ipc::Message::new(procd::KILL).word(pid).call(ep);
        let _ = cap::delete(ep);
    }
}

/// A new locally administered unicast MAC for a workload's interface.
fn new_mac(name: &str) -> String {
    let (_, my_id) = crate::cluster_nodes().into_iter().find(|n| n.is_self).map(|n| (n.name, n.id)).unwrap_or_default();
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ my_id;
    for b in name.bytes().chain(sys::uptime_us().to_le_bytes()) {
        h = (h ^ b as u64).wrapping_mul(0x100_0000_01b3);
    }
    let b = h.to_be_bytes();
    alloc::format!("02{:02x}{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3], b[4])
}

/// A workload's networks: `(network, interface)` in order (the interface as
/// `name;mac;mode` for procd) and the node it must run on (empty: anywhere). `Err` = not yet
/// (the workload it shares a network with is not up, a network is not defined).
fn network_for(s: &Cluster, r: &Row, all: &[Row]) -> Result<(Vec<(String, String)>, String), String> {
    let Ok(m) = crate::load_manifest(&r.program, &r.args) else { return Ok((Vec::new(), String::new())) };
    if !m.networks.is_empty() {
        return networks_for(s, r, &m).map(|v| (v, String::new()));
    }
    let network = m.network.trim();
    if network.is_empty() {
        return Ok((Vec::new(), String::new()));
    }
    let lan = |spec: String| alloc::vec![(String::from(if network == "internal" { "internal" } else { "lan" }), spec)];
    if let Some(other) = network.strip_prefix("shared:") {
        let o = all.iter().find(|x| x.name == other).ok_or_else(|| alloc::format!("shares the network of {other}, which is not a workload"))?;
        let (node, _) = o.instance.clone().ok_or_else(|| alloc::format!("waits for {other}"))?;
        let mac = o.mac.clone();
        if mac.is_empty() {
            return Err(alloc::format!("waits for {other}"));
        }
        // Same MAC on the same node: netd shares the interface.
        return Ok((lan(alloc::format!("{other};{mac};dhcp")), node));
    }
    // The MAC (and so the DHCP lease and address) is the workload's for good: made once,
    // and the one a backup copy carried while the original's node was gone wins.
    let mac = if r.mac.is_empty() { new_mac(&r.name) } else { r.mac.clone() };
    if attr(s, r.id, "mac") != mac {
        let _ = s.set_attr(r.id, "mac", mac.as_bytes());
    }
    Ok((lan(alloc::format!("{};{mac};{network}", r.name)), String::new()))
}

/// The interfaces of a workload with `[[network]]` tables: a MAC each, made once and kept
/// (`mac` for the first network, `mac.<network>` for the others), a defined network's VLAN
/// in the mode (`dhcp vlan 125`).
fn networks_for(s: &Cluster, r: &Row, m: &crate::manifest::Manifest) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (i, n) in m.networks.iter().enumerate() {
        if n.is_internal() {
            // Its MAC and address follow from the principal.
            out.push((n.name.clone(), alloc::format!("{};0;internal", r.name)));
            continue;
        }
        let vid = crate::networks::vlan_of(&n.name)?;
        let key = if i == 0 { String::from("mac") } else { alloc::format!("mac.{}", n.name) };
        let kept = if i == 0 { r.mac.clone() } else { attr(s, r.id, &key) };
        let mac = if kept.is_empty() { new_mac(&alloc::format!("{}.{}", r.name, n.name)) } else { kept };
        if attr(s, r.id, &key) != mac {
            let _ = s.set_attr(r.id, &key, mac.as_bytes());
        }
        let mut mode = n.address.unwrap_or(prism_netcfg::manifest::Address::Dhcp).spec();
        if vid != 0 {
            mode.push_str(&alloc::format!(" vlan {vid}"));
        }
        let ifname = if i == 0 { r.name.clone() } else { alloc::format!("{}.{}", r.name, n.name) };
        out.push((n.name.clone(), alloc::format!("{ifname};{mac};{mode}")));
    }
    Ok(out)
}

/// When this leader last tried to start each workload (its own uptime). The pause between
/// restarts is measured here, not against the row's `started`: that is another node's
/// clock, or this node's from before it rebooted.
static LAST_TRY: Mutex<Vec<(String, u64)>> = Mutex::new(Vec::new());

/// Instances whose end was written to the history: true the first time one is asked about.
static COUNTED: Mutex<Vec<(String, String, u64)>> = Mutex::new(Vec::new());

fn counted(name: &str, node: &str, pid: u64) -> bool {
    let mut c = COUNTED.lock();
    if c.iter().any(|(w, n, p)| w == name && n == node && *p == pid) {
        return false;
    }
    c.retain(|(w, _, _)| w != name);
    c.push((String::from(name), String::from(node), pid));
    true
}

/// The instance this leader last started for each workload: (name, node, pid). A row read
/// through the federated store can be another node's stale copy naming an older instance
/// (whose pid may now be another program); the leader trusts what it started itself.
static STARTED: Mutex<Vec<(String, String, u64)>> = Mutex::new(Vec::new());

fn started(name: &str) -> Option<(String, u64)> {
    STARTED.lock().iter().find(|(n, _, _)| n == name).map(|(_, node, pid)| (node.clone(), *pid))
}

fn set_started(name: &str, node: &str, pid: u64) {
    let mut s = STARTED.lock();
    s.retain(|(n, _, _)| n != name);
    s.push((String::from(name), String::from(node), pid));
}

fn last_try(name: &str) -> Option<u64> {
    LAST_TRY.lock().iter().find(|(n, _)| n == name).map(|(_, t)| *t)
}

fn set_last_try(name: &str, now: u64) {
    let mut l = LAST_TRY.lock();
    match l.iter_mut().find(|(n, _)| n == name) {
        Some(e) => e.1 = now,
        None => l.push((String::from(name), now)),
    }
}

/// The row of workload `name` to write: the original, or its backup copy while the
/// original's node is gone (the copy follows the original by replication; writing both
/// would make them differ).
fn row_ids(s: &Cluster, name: &str) -> Vec<u64> {
    let originals = s.find(&alloc::format!("workload:{name} -backup-copy")).unwrap_or_default();
    if !originals.is_empty() {
        return originals;
    }
    s.find(&alloc::format!("workload:{name} backup-copy")).unwrap_or_default()
}

/// A workload's first process became another program (`link::EXEC`): the instance is
/// the new process, on the same node.
pub fn became(label: &str, node: &str, pid: u64, new_pid: u64) {
    let name = label.split('/').next().unwrap_or(label);
    for e in STARTED.lock().iter_mut().filter(|e| e.0 == name && e.1 == node && e.2 == pid) {
        e.2 = new_pid;
    }
    let s = store();
    for id in row_ids(&s, name) {
        if attr(&s, id, "instance") == alloc::format!("{node} {pid}") {
            let _ = s.set_attr(id, "instance", alloc::format!("{node} {new_pid}").as_bytes());
            note(&s, id, &alloc::format!("{} s: its process became another program (pid {new_pid})", sys::uptime_ms() / 1000));
        }
    }
}

/// A workload's instance moved (live): its row names the new one.
pub fn moved(label: &str, from: &str, pid: u64, to: &str, new_pid: u64, pause_ms: u64) {
    let name = label.split('/').next().unwrap_or(label);
    let s = store();
    let now = sys::uptime_ms();
    for id in row_ids(&s, name) {
        if attr(&s, id, "instance") == alloc::format!("{from} {pid}") {
            let _ = s.set_attr(id, "instance", alloc::format!("{to} {new_pid}").as_bytes());
            note(&s, id, &alloc::format!("{} s: moved from {from} to {to} ({pause_ms} ms pause)", now / 1000));
        }
    }
    crate::history::update(name, to, |h| {
        h.moves_in += 1;
        h.move_ms = pause_ms;
    });
    // A lease renewal on the new node may take a moment; the address it had is kept.
    if let Some(p) = crate::TABLE.lock().procs.iter_mut().find(|p| p.pid == pid) {
        p.address.clear();
    }
}

/// Seconds to wait before starting a workload again after `restarts` restarts.
fn backoff_ms(restarts: u64) -> u64 {
    (1000u64 << restarts.min(6)).min(60_000)
}

/// One pass of the leader: start what should run, stop what should not.
pub fn reconcile() {
    // A node that is going down starts nothing and decides nothing more.
    if crate::SHUTTING_DOWN.load(core::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let (me, leads) = leadership();
    if !leads {
        return;
    }
    let live: Vec<String> = crate::cluster_nodes().into_iter().map(|n| n.name).collect();
    let s = store();
    let now = sys::uptime_ms();
    let (rows, dups) = rows_and_duplicates();
    for d in dups {
        if let Some((n, p)) = &d.instance
            && alive(n, *p, &d.program, &me, &live)
        {
            kill(n, *p, &me);
            dprintln!("procd: workload {}: stopped a second instance on {n}", d.name);
        }
        let _ = s.delete(d.id);
    }
    let all = rows.clone();
    for r in rows {
        let up = r.instance.as_ref().is_some_and(|(n, p)| alive(n, *p, &r.program, &me, &live));
        // The row may be a stale copy: an instance this leader started and that still runs
        // is the instance (and the row is put right).
        if !up
            && r.running
            && let Some((n, p)) = started(&r.name)
            && r.instance.as_ref() != Some(&(n.clone(), p))
            && alive(&n, p, &r.program, &me, &live)
        {
            let _ = s.set_attr(r.id, "instance", alloc::format!("{n} {p}").as_bytes());
            continue;
        }
        match (r.running, up) {
            (true, false) => {
                if last_try(&r.name).is_some_and(|t| now < t + backoff_ms(r.restarts)) {
                    continue;
                }
                // An instance may be running that the row does not name (see find_running).
                // One without the interfaces the workload declares was not started by a
                // leader (a pinned run): it is stopped and started again whole, never kept
                // running without its network.
                if let Some((n, p, false)) = find_running(&r.program, &me, &live)
                    && crate::load_manifest(&r.program, &r.args).is_ok_and(|m| !m.network.trim().is_empty() || !m.networks.is_empty())
                {
                    kill(&n, p, &me);
                    note(&s, r.id, &alloc::format!("{} s: found running on {n} (pid {p}) without its network: stopped, to start again with it", now / 1000));
                    dprintln!("procd: workload {} was running on {n} (pid {p}) without its network: stopped; it starts again with its interfaces", r.name);
                    continue;
                }
                if let Some((n, p, _)) = find_running(&r.program, &me, &live) {
                    set_started(&r.name, &n, p);
                    let _ = s.set_attr(r.id, "instance", alloc::format!("{n} {p}").as_bytes());
                    note(&s, r.id, &alloc::format!("{} s: found running on {n} (pid {p})", now / 1000));
                    dprintln!("procd: workload {} is running on {n} (pid {p}); the start that made it did not answer in time", r.name);
                    continue;
                }
                let (nets, hint) = match network_for(&s, &r, &all) {
                    Ok(v) => v,
                    Err(why) => {
                        dprintln!("procd: workload {}: {why}", r.name);
                        continue;
                    }
                };
                set_last_try(&r.name, now);
                // What happened to the last instance goes into its node's history (once:
                // a start that fails leaves the row naming it).
                if let Some((n, p)) = &r.instance
                    && counted(&r.name, n, *p)
                {
                    if ended_there(n, *p, &me, &live) {
                        crate::history::update(&r.name, n, |h| h.crashes += 1);
                    } else {
                        crate::history::update(&r.name, n, |h| h.lost += 1);
                    }
                }
                match crate::run_workload(&r.program, &r.args, &nets, &hint) {
                    Ok((pid, node)) => {
                        set_started(&r.name, &node, pid);
                        crate::history::update(&r.name, &node, |h| h.runs += 1);
                        let restarts = if r.instance.is_some() { r.restarts + 1 } else { r.restarts };
                        let _ = s.set_attr(r.id, "instance", alloc::format!("{node} {pid}").as_bytes());
                        let _ = s.set_attr(r.id, "started", now.to_string().as_bytes());
                        let _ = s.set_attr(r.id, "restarts", restarts.to_string().as_bytes());
                        let why = match &r.instance {
                            Some((n, _)) if !live.iter().any(|l| l == n) => alloc::format!("its node {n} is gone"),
                            Some(_) => String::from("its instance ended"),
                            None => String::from("asked to run"),
                        };
                        note(&s, r.id, &alloc::format!("{} s: started on {node} (pid {pid}): {why}", now / 1000));
                        dprintln!("procd: workload {} started on {node} ({why})", r.name);
                    }
                    Err(e) => {
                        let _ = s.set_attr(r.id, "started", now.to_string().as_bytes());
                        note(&s, r.id, &alloc::format!("{} s: could not start: {e}", now / 1000));
                        dprintln!("procd: workload {}: {e}", r.name);
                    }
                }
            }
            (false, true) => {
                if let Some((n, p)) = &r.instance {
                    // A workload that is stopped is asked first (a Linux program gets
                    // SIGTERM and its time); on another node it is ended as before.
                    if *n == me {
                        crate::ask_to_stop(&[*p], crate::STOP_GRACE_MS);
                    }
                    kill(n, *p, &me);
                    let _ = s.del_attr(r.id, "instance");
                    note(&s, r.id, &alloc::format!("{} s: stopped on {n}", now / 1000));
                    dprintln!("procd: workload {} stopped", r.name);
                }
            }
            _ => {}
        }
    }
}

/// Makes sure every `autostart` program has a workload row (one a person stopped stays
/// stopped).
fn autostart() {
    let have: Vec<String> = rows().into_iter().map(|r| r.name).collect();
    for program in crate::manifest_programs() {
        if have.contains(&program) {
            continue;
        }
        if let Ok(m) = crate::load_manifest(&program, "")
            && m.singleton
            && m.autostart
        {
            match set_desired(&program, &program, "", true) {
                Ok(()) => dprintln!("procd: workload {program} added (autostart)"),
                Err(e) => dprintln!("procd: workload {program}: {e}"),
            }
        }
    }
}

pub extern "C" fn reconcile_thread(_: u64) -> ! {
    let ntf = ipc::notification_create().expect("workload notification");
    // `run` and `stop` of a workload wake us at once (bit 2); otherwise the timer (bit 1).
    *crate::RECONCILE_NTF.lock() = ntf;
    let mut last_autostart: Option<u64> = None;
    let mut last_sample = 0u64;
    loop {
        let _ = ipc::timer_set(ntf, RECONCILE_MS, 1);
        let _ = ipc::wait(ntf);
        let now = sys::uptime_ms();
        report_addresses();
        if now >= last_sample + crate::history::SAMPLE_MS {
            last_sample = now;
            crate::history::sample();
        }
        if now < STARTUP_GRACE_MS {
            continue;
        }
        if leadership().1 && last_autostart.is_none_or(|t| now >= t + AUTOSTART_EVERY_MS) {
            last_autostart = Some(now);
            autostart();
        }
        reconcile();
    }
}

/// Every node: write the addresses of its workloads' interfaces to their rows when they
/// change (a DHCP lease arrives a few seconds after the start).
fn report_addresses() {
    let mine: Vec<(u64, String, CapSlot, String)> = crate::TABLE
        .lock()
        .procs
        .iter()
        .filter(|p| p.state == procd::STATE_RUNNING)
        .filter_map(|p| p.vif.map(|(_, c)| (p.pid, p.label.split('/').next().unwrap_or("").to_string(), c, p.address.clone())))
        .collect();
    for (pid, name, ep, old) in mine {
        let Ok(r) = ipc::Message::new(net::INFO).call(ep) else { continue };
        let ip = r.word(1);
        if r.label() != 0 || ip == 0 {
            continue;
        }
        let addr = alloc::format!("{}.{}.{}.{}/{}", (ip >> 24) & 255, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255, r.word(2));
        if addr == old {
            continue;
        }
        let s = store();
        let ids = row_ids(&s, &name);
        for id in &ids {
            let _ = s.set_attr(*id, "address", addr.as_bytes());
        }
        if !ids.is_empty() {
            if let Some(p) = crate::TABLE.lock().procs.iter_mut().find(|p| p.pid == pid) {
                p.address = addr.clone();
            }
            dprintln!("procd: workload {name} at {addr}");
        }
    }
}

/// `workloads` rows for `ps`: `name\tstate\tinstance\trestarts\tprogram\taddress` lines,
/// where state is `running`, `starting`, `stopped`.
pub fn listing() -> String {
    let live: Vec<String> = crate::cluster_nodes().into_iter().map(|n| n.name).collect();
    let me = crate::TABLE.lock().node.clone();
    let mut out = String::new();
    for r in rows() {
        let up = r.instance.as_ref().is_some_and(|(n, p)| alive(n, *p, &r.program, &me, &live));
        let state = match (r.running, up) {
            (true, true) => "running",
            (true, false) => "starting",
            (false, _) => "stopped",
        };
        let inst = r.instance.map(|(n, p)| alloc::format!("{n}:{p}")).unwrap_or_default();
        out.push_str(&alloc::format!("{}\t{state}\t{inst}\t{}\t{}\t{}\n", r.name, r.restarts, r.program, r.address));
    }
    out
}
