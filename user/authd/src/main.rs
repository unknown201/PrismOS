//! `authd`: accounts, sessions, policy and the audit trail (spec Section 5.9; the user-access
//! proposal, step U1).
//!
//! - A **principal** is a person or a group: a node in the store tagged `principal
//!   principal:<name>` (no alias, so no Linux program or folder listing ever shows it),
//!   holding `key = value` lines: id, kind, tags, the BLAKE3 of the login token, members,
//!   memory and process limits. Every node's authd sees every node's principals through the
//!   federated store, so there is one set of accounts for the machine.
//! - A **session** is what a login makes: badge `(principal << 32) | session`, where the
//!   session id carries this node's tag (`prism_abi::auth`). procd mints every service
//!   capability a program gets with its owner's badge, so services know who asks; a node
//!   that sees a session from another node confirms it with that node's authd
//!   (`auth@<node>`, through the fabric), so logging out ends it everywhere.
//! - **Policy** is one node tagged `policy`: lines `allow|deny <verb> <what> to <who>,...`.
//!   Open by default: a verb and thing no rule mentions is allowed, except the services
//!   that reach hardware or the machine itself (`service:gpu`, `service:gpu-buffer`, `service:gpu-detect`, `service:svc`,
//!   `service:ramdisk`, `service:endpoint`, `service:login`) and the networks an admin
//!   defined (`network:<name>` but `network:lan` and `network:internal`), which need a rule. `admin`
//!   needs the `role:admin` tag; admins are never limited.
//! - The **audit trail** is one node per node tagged `audit audit:<node> append`: a line per
//!   login, run, service grant, admin action and refusal (the store's refusals of people
//!   too), each ending with the first 16 hex digits of BLAKE3(previous line), so an edited or
//!   removed line breaks the chain. At 1 MiB the node becomes `audit-archive` and a new one
//!   continues the chain.
//! - The **access table** (U2) tells this node's store who each person is: admin or not,
//!   the names `share:<name>` tags may use (their own and their groups'), and the tags
//!   `allow|deny read|write tag:<t>` rules give or take. casd decides every request from it
//!   (it never asks authd, which itself uses the store). A thread sends it when it changes
//!   and every 30 s, and makes each person's home folder, `/home/<name>`.
//!
//! - **Passkeys** (U4) are the only way people log in (setup proposal S1): a new account
//!   gets a one-time **invite** (24 h, stored hashed), which enrolls its first passkey from
//!   the web interface; a logged-in person adds more. Each is a line in their record (label,
//!   credential id, P-256 public key, counter, site). authd itself checks every
//!   registration and every passkey login (`webauthn`), against challenges it issued: webd
//!   only carries the browser's messages. There are no tokens.
//! - **The cluster's name and certificate** (S2, `cluster`): the name passkeys are made
//!   for, a local CA when the owner has no certificate of their own, and one-time setup
//!   codes a console hands out for the setup page.
//! - Accounts, the policy and the cluster record are replicated (`backup`), so a node logs
//!   people in while the node that holds the originals is down.
//!
//! authd trusts only records the machine owns: people cannot set these tags (casd keeps
//! them for the machine), and a node a person made is never taken for an account or rule.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, auth, fabric, procd, slots};
use prism_rt::{cap, dprintln, ipc, sys, thread};
use prism_store::{Cluster, Store};
use spin::Mutex;

mod cluster;
mod sessions;
mod routes;
mod keyslots;
mod webauthn;

prism_rt::entry!(main);

const STORE: CapSlot = slots::ARG1;
const FABRIC: CapSlot = slots::ARG2;
/// procd, badged `procd::AUTHD_BADGE`: told of every session that ends.
const PROCD: CapSlot = slots::ARG5;
/// The token file of the web interface before accounts existed (`web token`); its hash
/// becomes the `admin` account's token and the file goes.
/// Services a person's program gets only through a rule an admin wrote.
const CLOSED: [&str; 12] = [
    "service:gpu", "service:gpu-buffer", "service:gpu-detect", "service:svc", "service:ramdisk", "service:endpoint", "service:login",
    // The machine's own interfaces: running and stopping programs, installing packages,
    // reaching every node's services, asking about people and sessions, a second (internal)
    // address. A program that needs one says so and an admin allows it (audit 2026-11-21,
    // N13); the base package's gate has them built in (BUILT_IN).
    "service:procd", "service:pkgd", "service:fabric", "service:auth", "service:net-internal",
];

/// What the base package's own services may use without a rule: the gate fronts every
/// application (it starts nothing, but asks procd where workloads are, authd about
/// sessions, the fabric for other nodes' gates, and holds the internal network). Bound to
/// the service's name, as casd's `web-key` exception is (review N6, deferred by Josh).
const BUILT_IN: [(&str, &str); 4] = [("gate", "service:procd"), ("gate", "service:auth"), ("gate", "service:fabric"), ("gate", "service:net-internal")];

/// Whether `what` needs a rule: the CLOSED services, and every network an admin defined (a
/// VLAN is a security boundary); the LAN and the internal network are open like today.
fn closed(what: &str) -> bool {
    CLOSED.contains(&what) || (what.starts_with("network:") && what != "network:lan" && what != "network:internal") || what.starts_with("share:")
}
/// Wrong tokens tolerated per name before a pause.
const FAIL_LIMIT: u32 = 5;
const FAIL_PAUSE_MS: u64 = 30_000;
/// How long a confirmation from another node's authd counts.
const REMOTE_TTL_MS: u64 = 10_000;

#[derive(Clone, Debug, Default)]
struct Principal {
    generation: u64,
    id: u32,
    kind: String,
    name: String,
    tags: Vec<String>,
    /// A pending invite: `hash:until` (wall ms), empty when none.
    invite: String,
    members: Vec<String>,
    /// MiB of memory on a node (0: the node's default for people; admins are unlimited).
    memory: u64,
    procs: u64,
    /// MiB and nodes the person may keep in each node's store (0: the store's default).
    store: u64,
    nodes: u64,
    passkeys: Vec<Passkey>,
    /// A service (a workload, gateway proposal G1): the tags its manifest asks to read and
    /// to write, besides its own name's.
    reads: Vec<String>,
    writes: Vec<String>,
    /// The store folders its manifest maps (a mount's target): shown to it even when they
    /// hold nothing it may read.
    folders: Vec<String>,
    /// Its node in the store (a global id when it lives on another node).
    node: u64,
}

/// A registered passkey.
#[derive(Clone, Debug)]
struct Passkey {
    label: String,
    id: Vec<u8>,
    /// P-256 public key: x then y.
    key: [u8; 64],
    count: u32,
    /// The site (WebAuthn rpId) it was made for.
    rp: String,
}

impl Passkey {
    fn render(&self) -> String {
        alloc::format!("{}:{}:{}:{}:{}", self.label, webauthn::b64url(&self.id), webauthn::b64url(&self.key), self.count, self.rp)
    }

    fn parse(s: &str) -> Option<Passkey> {
        let f: Vec<&str> = s.split(':').collect();
        let key: [u8; 64] = webauthn::unb64url(f.get(2)?)?.try_into().ok()?;
        Some(Passkey { label: String::from(f[0]), id: webauthn::unb64url(f.get(1)?)?, key, count: f.get(3)?.parse().ok()?, rp: String::from(*f.get(4)?) })
    }
}

#[derive(Clone, Debug)]
struct Rule {
    allow: bool,
    verb: String,
    what: String,
    who: Vec<String>,
}

#[derive(Clone, Debug)]
struct Session {
    generation: u64,
    client: String,
    parent: u64,
    badge: u64,
    principal: u32,
    secret: String,
    started: u64,
    how: String,
}

struct State {
    principals: Vec<Principal>,
    loaded_at: u64,
    rules: Vec<Rule>,
    policy_node: u64,
    sessions: Vec<Session>,
    next_session: u32,
    my_tag: u16,
    my_name: String,
    audit_node: u64,
    audit_prev: [u8; 32],
    /// Bytes in the audit node (it rotates at AUDIT_ROTATE).
    audit_size: u64,
    seed: [u8; 32],
    counter: u64,
    /// (name, failures, pause until ms)
    failures: Vec<(String, u32, u64)>,
    /// Passkey challenges: (bytes, the session registering or 0 for a login, until ms).
    challenges: Vec<([u8; 32], u64, u64)>,
    /// The cluster's name and certificate mode (S2), as last read.
    cluster: Option<ClusterConfig>,
    /// A setup code a console handed out: (normalised code, until uptime ms, tries left).
    setup: Option<(String, u64, u32)>,
    /// A trust code a console handed out on a named cluster with a local CA: it lets the
    /// gate's LAN page hand out the CA certificate (same shape as `setup`).
    trust: Option<(String, u64, u32)>,
    /// Sessions of other nodes: (badge, until ms, name and tags or None when refused).
    remote: Vec<(u64, u64, Option<Who>)>,
}

/// A principal's name and effective tags.
type Who = (String, Vec<String>);

static STATE: Mutex<State> = Mutex::new(State {
    principals: Vec::new(),
    loaded_at: 0,
    rules: Vec::new(),
    policy_node: 0,
    sessions: Vec::new(),
    next_session: 1,
    my_tag: 0,
    my_name: String::new(),
    audit_node: 0,
    audit_prev: [0; 32],
    audit_size: 0,
    seed: [0; 32],
    counter: 0,
    failures: Vec::new(),
    challenges: Vec::new(),
    cluster: None,
    setup: None,
    trust: None,
    remote: Vec::new(),
});

fn local() -> Store {
    Store(STORE)
}

/// The state, without spinning: the main loop holds it across store calls, and the access
/// thread must not starve the store while it waits.
fn lock_state() -> spin::MutexGuard<'static, State> {
    loop {
        if let Some(g) = STATE.try_lock() {
            return g;
        }
        sys::yield_now();
    }
}

/// Whether the machine made this node (accounts, rules and the audit trail are the
/// machine's; a person's node with the same tags is not one).
fn machine_owned(m: &Cluster, id: u64) -> bool {
    m.stat(id).is_ok_and(|st| st.owner < auth::P_FIRST)
}

fn machine() -> Cluster {
    Cluster::new(STORE, FABRIC)
}

fn hex(b: &[u8]) -> String {
    prism_store::hex(b)
}

fn token_hash(token: &str) -> String {
    hex(blake3::hash(token.as_bytes()).as_bytes())
}

// --- time and entropy --------------------------------------------------------------------------

/// Wall-clock milliseconds as `YYYY-MM-DD hh:mm:ss` (UTC), or the uptime without a clock.
fn stamp() -> String {
    let ms = sys::wall_ms();
    if ms == 0 {
        return alloc::format!("+{}.{:03}", sys::uptime_ms() / 1000, sys::uptime_ms() % 1000);
    }
    let secs = ms / 1000;
    let (days, rem) = (secs / 86400, secs % 86400);
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    alloc::format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", rem / 3600, (rem / 60) % 60, rem % 60)
}

fn rdrand() -> Option<u64> {
    if core::arch::x86_64::__cpuid(1).ecx & (1 << 30) == 0 {
        return None;
    }
    let mut v = 0u64;
    for _ in 0..16 {
        // SAFETY: cpuid says rdrand exists.
        if unsafe { core::arch::x86_64::_rdrand64_step(&mut v) } == 1 {
            return Some(v);
        }
    }
    None
}

/// A seed for session secrets: hardware randomness where the CPU has it, the time-stamp
/// counter's jitter around yields and system calls always.
fn gather_seed() -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&sys::wall_ms().to_le_bytes());
    for i in 0..256u32 {
        // SAFETY: rdtsc is unprivileged.
        let t0 = unsafe { core::arch::x86_64::_rdtsc() };
        if i % 4 == 0 {
            sys::yield_now();
        } else {
            let _ = sys::uptime_us();
        }
        // SAFETY: as above.
        let t1 = unsafe { core::arch::x86_64::_rdtsc() };
        h.update(&(t1.wrapping_sub(t0)).to_le_bytes());
        if i % 16 == 0
            && let Some(r) = rdrand()
        {
            h.update(&r.to_le_bytes());
        }
    }
    *h.finalize().as_bytes()
}

impl State {
    /// 64 hex digits nobody can guess (see `random`).
    fn secret(&mut self) -> String {
        hex(&self.random())
    }

    /// 32 bytes nobody can guess: the seed, a counter and fresh jitter, keyed.
    fn random(&mut self) -> [u8; 32] {
        self.counter += 1;
        let mut h = blake3::Hasher::new_keyed(&self.seed);
        h.update(&self.counter.to_le_bytes());
        // SAFETY: rdtsc is unprivileged.
        h.update(&unsafe { core::arch::x86_64::_rdtsc() }.to_le_bytes());
        h.update(&sys::uptime_us().to_le_bytes());
        if let Some(r) = rdrand() {
            h.update(&r.to_le_bytes());
        }
        let out = *h.finalize().as_bytes();
        // Ratchet: a secret never reveals the seed that made the next one.
        self.seed = *blake3::keyed_hash(&self.seed, b"PrismOS authd ratchet").as_bytes();
        out
    }
}

// --- the audit trail ---------------------------------------------------------------------------------

fn audit_line(st: &mut State, event: &str, who: &str, detail: &str) {
    let mut line = alloc::format!("{} {} {:<7} {:<10} {}", stamp(), st.my_name, event, who, detail);
    line.retain(|c| c != '\n');
    let chain = blake3::keyed_hash(&st.audit_prev, line.as_bytes());
    line.push_str(&alloc::format!(" #{}\n", &hex(chain.as_bytes())[..16]));
    st.audit_prev = *chain.as_bytes();
    if st.audit_node == 0 {
        return;
    }
    let s = local();
    match s.open(st.audit_node, prism_abi::store::OPEN_WRITE | prism_abi::store::OPEN_APPEND) {
        Ok((h, _)) => {
            let _ = s.write(h, u64::MAX, line.as_bytes());
            let _ = s.close(h);
            st.audit_size += line.len() as u64;
        }
        Err(e) => dprintln!("authd: audit: {e}"),
    }
    if st.audit_size >= AUDIT_ROTATE {
        rotate_audit(st);
    }
}

/// An audit node this large is archived and a new one continues.
const AUDIT_ROTATE: u64 = 1 << 20;

/// The current audit node becomes `audit-archive` (kept, readable by admins) and a new one
/// takes over; its first line carries the chain on.
fn rotate_audit(st: &mut State) {
    let s = local();
    let tag = alloc::format!("audit:{}", st.my_name);
    match s.create(&["audit", &tag, "append"], None, false) {
        Ok(id) => {
            let old = st.audit_node;
            let _ = s.untag(old, "audit");
            let _ = s.tag(old, "audit-archive");
            st.audit_node = id;
            st.audit_size = 0;
            audit_line(st, "rotate", "system", &alloc::format!("audit trail continues from node #{old} (now audit-archive)"));
        }
        Err(e) => dprintln!("authd: cannot rotate the audit trail ({e})"),
    }
}

fn audit(event: &str, who: &str, detail: &str) {
    let mut st = lock_state();
    audit_line(&mut st, event, who, detail);
}

/// This node's audit node, and the chain value its last line ended with.
fn open_audit(node: &str) -> (u64, [u8; 32], u64) {
    let s = local();
    let tag = alloc::format!("audit:{node}");
    let id = match s.find(&alloc::format!("audit {tag}")).ok().and_then(|v| v.into_iter().find(|&id| s.stat(id).is_ok_and(|st| st.owner < auth::P_FIRST))) {
        Some(id) => id,
        None => match s.create(&["audit", &tag, "append"], None, false) {
            Ok(id) => id,
            Err(e) => {
                dprintln!("authd: no audit trail ({e})");
                return (0, [0; 32], 0);
            }
        },
    };
    // The chain continues from the last line's own hash.
    let size = s.stat(id).map(|st| st.size).unwrap_or(0);
    let mut prev = [0u8; 32];
    if size > 0 {
        let take = size.min(1024);
        let mut b = alloc::vec![0u8; take as usize];
        if let Ok(n) = s.read(prism_abi::store::NODE | id, size - take, &mut b) {
            b.truncate(n);
            let text = String::from_utf8_lossy(&b).into_owned();
            if let Some(last) = text.lines().rev().find(|l| !l.is_empty()) {
                prev = *blake3::hash(last.as_bytes()).as_bytes();
            }
        }
    }
    (id, prev, size)
}

// --- principals ----------------------------------------------------------------------------------

fn parse_principal(text: &str, node: u64) -> Option<Principal> {
    let mut p = Principal { kind: String::from("person"), node, ..Principal::default() };
    let list = |v: &str| v.split(',').map(str::trim).filter(|t| !t.is_empty()).map(String::from).collect::<Vec<_>>();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim();
        match k.trim() {
            "generation" => p.generation = v.parse().unwrap_or(0),
            "id" => p.id = v.parse().ok()?,
            "kind" => p.kind = v.to_string(),
            "name" => p.name = v.to_string(),
            "tags" => p.tags = list(v),
            "invite" => p.invite = v.to_string(),
            "members" => p.members = list(v),
            "memory" => p.memory = v.parse().unwrap_or(0),
            "procs" => p.procs = v.parse().unwrap_or(0),
            "store" => p.store = v.parse().unwrap_or(0),
            "passkeys" => p.passkeys = v.split(';').filter_map(Passkey::parse).collect(),
            "nodes" => p.nodes = v.parse().unwrap_or(0),
            "reads" => p.reads = list(v),
            "writes" => p.writes = list(v),
            "folders" => p.folders = list(v),
            _ => {}
        }
    }
    if p.name.is_empty() || p.id < auth::P_FIRST { None } else { Some(p) }
}

fn render(p: &Principal) -> String {
    let service = if p.kind == "service" { alloc::format!("reads = {}\nwrites = {}\nfolders = {}\n", p.reads.join(","), p.writes.join(","), p.folders.join(",")) } else { String::new() };
    alloc::format!(
        "generation = {}\nid = {}\nkind = {}\nname = {}\ntags = {}\ninvite = {}\nmembers = {}\nmemory = {}\nprocs = {}\nstore = {}\nnodes = {}\npasskeys = {}\n{service}",
        p.generation,
        p.id,
        p.kind,
        p.name,
        p.tags.join(","),
        p.invite,
        p.members.join(","),
        p.memory,
        p.procs,
        p.store,
        p.nodes,
        p.passkeys.iter().map(Passkey::render).collect::<Vec<_>>().join(";")
    )
}

/// Every principal of the machine, from every node's store.
fn load_principals() -> Vec<Principal> {
    let m = machine();
    let mut out: Vec<Principal> = Vec::new();
    let mut ids = m.find("principal -backup-copy").unwrap_or_default();
    ids.extend(m.find("principal backup-copy").unwrap_or_default());
    for id in ids {
        if machine_owned(&m, id)
            && let Ok(data) = m.read_all(id)
            && let Some(p) = parse_principal(&String::from_utf8_lossy(&data), id)
            && !out.iter().any(|o| o.name == p.name || o.id == p.id)
        {
            out.push(p);
        }
    }
    out
}

/// Writes a principal back (its node, or a new one here).
fn save(p: &mut Principal) -> Result<(), String> {
    let data = render(p);
    if p.node != 0 {
        let m = machine();
        let (h, _) = m.open(p.node, prism_abi::store::OPEN_WRITE | prism_abi::store::OPEN_TRUNC).map_err(|e| e.to_string())?;
        let w = m.write(h, 0, data.as_bytes());
        let c = m.close(h);
        return w.and(c).map(|_| ()).map_err(|e| e.to_string());
    }
    let tag = alloc::format!("principal:{}", p.name);
    let (id, _) = local().put(&["principal", &tag, "history", "sync", "backup"], None, false, data.as_bytes()).map_err(|e| e.to_string())?;
    p.node = id;
    Ok(())
}

fn refresh(st: &mut State) {
    let now = sys::uptime_ms();
    if st.loaded_at != 0 && now < st.loaded_at + 5000 {
        return;
    }
    let found = load_principals();
    if !found.is_empty() || st.principals.is_empty() {
        st.principals = found;
    }
    load_rules(st);
    st.loaded_at = now;
}

fn rules_text(rules: &[Rule]) -> String {
    let mut text = String::new();
    for r in rules {
        text.push_str(&alloc::format!("{} {} {} to {}\n", if r.allow { "allow" } else { "deny" }, r.verb, r.what, r.who.join(",")));
    }
    text
}

/// The machine's policy: one node tagged `policy`, wherever it is (every node's authd
/// reads the same one). Two nodes that booted at once may each have made one: their rules
/// are merged into the first and the other goes.
/// The policy nodes (the machine's own) and their rules, merged.
fn fetch_rules() -> (Vec<u64>, Vec<Rule>) {
    let m = machine();
    let mut ids = m.find("policy -backup-copy").unwrap_or_default();
    ids.retain(|&id| machine_owned(&m, id));
    ids.sort_unstable();
    // The original's node is gone: its copy stands in (one, read and written in place).
    if ids.is_empty() {
        ids = m.find("policy backup-copy").unwrap_or_default().into_iter().filter(|&id| machine_owned(&m, id)).take(1).collect();
    }
    let mut rules: Vec<Rule> = Vec::new();
    for &id in &ids {
        if let Ok(data) = m.read_all(id) {
            for r in String::from_utf8_lossy(&data).lines().filter_map(parse_rule) {
                if !rules.iter().any(|x| rules_text(core::slice::from_ref(x)) == rules_text(core::slice::from_ref(&r))) {
                    rules.push(r);
                }
            }
        }
    }
    (ids, rules)
}

fn load_rules(st: &mut State) {
    let m = machine();
    let (mut ids, rules) = fetch_rules();
    if ids.is_empty() {
        match local().create(&["policy", "history", "sync", "backup"], None, false) {
            Ok(id) => ids.push(id),
            Err(e) => {
                dprintln!("authd: no policy node ({e})");
                return;
            }
        }
    }
    st.policy_node = ids[0];
    st.rules = rules;
    if ids.len() > 1 && save_rules(st).is_ok() {
        for &extra in &ids[1..] {
            let _ = m.delete(extra);
        }
    }
}

fn save_rules(st: &State) -> Result<(), String> {
    let m = machine();
    let (h, _) = m.open(st.policy_node, prism_abi::store::OPEN_WRITE | prism_abi::store::OPEN_TRUNC).map_err(|e| e.to_string())?;
    let text = rules_text(&st.rules);
    let w = if text.is_empty() { Ok(0) } else { m.write(h, 0, text.as_bytes()) };
    let c = m.close(h);
    w.and(c).map(|_| ()).map_err(|e| e.to_string())
}

fn parse_rule(line: &str) -> Option<Rule> {
    let w: Vec<&str> = line.split_whitespace().collect();
    if w.len() < 5 || w[3] != "to" || !matches!(w[0], "allow" | "deny") {
        return None;
    }
    let who: Vec<String> = w[4..].join(",").split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
    Some(Rule { allow: w[0] == "allow", verb: w[1].to_string(), what: w[2].to_string(), who })
}

impl State {
    fn by_name(&self, name: &str) -> Option<&Principal> {
        self.principals.iter().find(|p| p.name == name)
    }

    fn by_id(&self, id: u32) -> Option<&Principal> {
        self.principals.iter().find(|p| p.id == id)
    }

    fn effective_tags(&self, p: &Principal) -> Vec<String> {
        // A service is not one of everyone: rules for people do not reach it.
        if p.kind == "service" {
            let mut tags: Vec<String> = alloc::vec![alloc::format!("svc:{}", p.name), String::from("role:service")];
            tags.extend(p.tags.iter().cloned());
            return tags;
        }
        let mut tags: Vec<String> = alloc::vec![alloc::format!("user:{}", p.name), String::from("group:everyone")];
        tags.extend(p.tags.iter().cloned());
        for g in self.principals.iter().filter(|g| g.kind == "group" && g.members.contains(&p.name)) {
            tags.push(alloc::format!("group:{}", g.name));
            tags.extend(g.tags.iter().cloned());
        }
        tags
    }

    fn next_id(&self) -> u32 {
        self.principals.iter().map(|p| p.id).max().unwrap_or(auth::P_FIRST - 1).max(auth::P_FIRST - 1) + 1
    }
}

/// Whether another node's authd says this session is live: (name, tags) or None. Asked
/// without the state lock (it is a call through the fabric), remembered a few seconds.
fn confirm_remote(badge: u64) -> Option<Who> {
    let now = sys::uptime_ms();
    if let Some((_, _, r)) = lock_state().remote.iter().find(|(b, until, _)| *b == badge && now < *until) {
        return r.clone();
    }
    let tag = auth::session_node(auth::session_of(badge));
    let answer = (|| {
        let r = ipc::Message::new(fabric::NODES).call(FABRIC).ok()?;
        let n = r.word(0) as usize;
        let ids: Vec<u64> = (0..n).map(|i| r.word(1 + i * fabric::NODE_WORDS)).collect();
        let mut b = alloc::vec![0u8; prism_abi::IPC_DATA_BYTES];
        let k = r.bytes_at(1 + n * fabric::NODE_WORDS, &mut b);
        let fields: Vec<String> = b[..k].split(|&c| c == 0).map(|x| String::from_utf8_lossy(x).into_owned()).collect();
        let i = ids.iter().position(|id| *id as u16 == tag)?;
        let name = fields.get(2 * i)?.clone();
        let q = alloc::format!("auth@{name}");
        let l = ipc::Message::new(fabric::LOOKUP).bytes(q.as_bytes()).call(FABRIC).ok()?;
        if l.label() != 0 {
            return None;
        }
        let ep = *l.caps().first()?;
        let w = ipc::Message::new(auth::WHOAMI).word(badge).call(ep);
        let _ = cap::delete(ep);
        let w = w.ok()?;
        if w.label() != 0 {
            return None;
        }
        let mut t = [0u8; 400];
        let n = w.bytes_at(1, &mut t);
        let text = String::from_utf8_lossy(&t[..n]).into_owned();
        let (name, tags) = text.split_once('\t').unwrap_or((&text, ""));
        Some((String::from(name), tags.split(',').filter(|x| !x.is_empty()).map(String::from).collect()))
    })();
    let mut st = lock_state();
    st.remote.retain(|(b, until, _)| *b != badge && now < *until);
    st.remote.push((badge, now + REMOTE_TTL_MS, answer.clone()));
    answer
}

/// (name, tags) of a badge, or None for a session nobody issued or one that ended.
fn resolve(badge: u64) -> Option<Who> {
    match auth::principal_of(badge) {
        auth::P_SYSTEM => return Some((String::from("system"), alloc::vec!["role:admin".into(), "user:system".into()])),
        auth::P_CONSOLE => return Some((String::from("console"), alloc::vec!["role:admin".into(), "user:console".into()])),
        auth::P_NODE => return Some((String::from("node"), alloc::vec!["user:node".into(), "group:everyone".into()])),
        id if id < auth::P_FIRST => return None,
        _ => {}
    }
    let sid = auth::session_of(badge);
    let mut st = lock_state();
    if sid == 0 {
        // A workload acts as its service principal with no session (procd minted its
        // badge; nobody else can).
        refresh(&mut st);
        let p = st.by_id(auth::principal_of(badge)).filter(|p| p.kind == "service")?.clone();
        return Some((p.name.clone(), st.effective_tags(&p)));
    }
    if auth::session_node(sid) != st.my_tag {
        drop(st);
        return confirm_remote(badge);
    }
    if !sessions::live(&st, badge) {
        return None;
    }
    refresh(&mut st);
    let p = st.by_id(auth::principal_of(badge))?.clone();
    if !st.sessions.iter().any(|s| s.badge == badge && s.generation == p.generation) { return None; }
    Some((p.name.clone(), st.effective_tags(&p)))
}

fn covers(who: &str, tags: &[String]) -> bool {
    who == "*" || tags.iter().any(|t| t == who || who.strip_prefix("tag:").is_some_and(|w| w == t))
}

/// Ok(name) or Err(why).
/// Changing the system's configuration (minimal-base proposal Section 4): the console's
/// and the system's alone (`auth::is_machine`), whatever the caller's roles. A fixed rule:
/// no policy line names this verb, so nothing written anywhere can grant it.
const CONFIGURE: &str = "configure";
/// What a refusal of [`CONFIGURE`] says.
const CONSOLE_ONLY: &str = "system config can only be changed at the console";

fn decide(badge: u64, verb: &str, what: &str) -> Result<String, String> {
    let (name, tags) = resolve(badge).ok_or_else(|| String::from("no such session (log in again)"))?;
    if verb == CONFIGURE {
        return if auth::is_machine(badge) { Ok(name) } else { Err(alloc::format!("{name}: {CONSOLE_ONLY} ({what})")) };
    }
    let admin = tags.iter().any(|t| t == "role:admin");
    if verb == "admin" {
        return if admin { Ok(name) } else { Err(alloc::format!("{name} is not an admin")) };
    }
    if admin {
        return Ok(name);
    }
    if verb == "use" && BUILT_IN.contains(&(name.as_str(), what)) && auth::session_of(badge) == 0 {
        return Ok(name);
    }
    let mut st = lock_state();
    refresh(&mut st);
    let about: Vec<&Rule> = st.rules.iter().filter(|r| r.verb == verb && (r.what == what || r.what == "*")).collect();
    if about.iter().any(|r| !r.allow && r.who.iter().any(|w| covers(w, &tags))) {
        return Err(alloc::format!("{name}: {verb} {what} is denied by a rule"));
    }
    if about.iter().any(|r| r.allow && r.who.iter().any(|w| covers(w, &tags))) {
        return Ok(name);
    }
    if about.is_empty() && !closed(what) {
        return Ok(name);
    }
    Err(alloc::format!("{name}: no rule allows {verb} {what}"))
}

/// A refused change in the audit trail, under the caller's name.
fn deny_note(badge: u64, detail: &str) {
    let name = resolve(badge).map(|(n, _)| n).unwrap_or_else(|| alloc::format!("#{}", auth::principal_of(badge)));
    audit("deny", &name, detail);
}

// --- the access table (U2) -------------------------------------------------------------------

/// One line per person and per service for casd (`store::ACCESS`). A service reads and
/// writes what is tagged with its own name, what its manifest asked for, and what rules
/// give it (the eleventh field marks it: `s`; the twelfth lists the folders it maps).
fn access_text(st: &State) -> String {
    let mut out = String::new();
    for p in st.principals.iter().filter(|p| p.kind == "person" || p.kind == "service") {
        let tags = st.effective_tags(p);
        let service = p.kind == "service";
        let admin = !service && tags.iter().any(|t| t == "role:admin");
        let mut names = alloc::vec![p.name.clone()];
        names.extend(tags.iter().filter_map(|t| t.strip_prefix("group:")).map(String::from));
        // read, read-deny, write, write-deny
        let mut lists: [Vec<String>; 4] = Default::default();
        if service {
            lists[0].push(p.name.clone());
            lists[2].push(p.name.clone());
            lists[0].extend(p.reads.iter().filter(|t| **t != p.name).cloned());
            lists[2].extend(p.writes.iter().filter(|t| **t != p.name).cloned());
        }
        for r in st.rules.iter().filter(|r| r.who.iter().any(|w| covers(w, &tags))) {
            let i = match (r.verb.as_str(), r.allow) {
                ("read", true) => 0,
                ("read", false) => 1,
                ("write", true) => 2,
                ("write", false) => 3,
                _ => continue,
            };
            let what = if r.what == "*" {
                "*"
            } else if let Some(t) = r.what.strip_prefix("tag:") {
                t
            } else {
                continue;
            };
            if !lists[i].iter().any(|x| x == what) {
                lists[i].push(String::from(what));
            }
        }
        let quota = |v: u64| if admin { String::from("u") } else { alloc::format!("{v}") };
        out.push_str(&alloc::format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            p.id,
            p.name,
            admin as u8,
            names.join(","),
            lists[0].join(","),
            lists[1].join(","),
            lists[2].join(","),
            lists[3].join(","),
            quota(p.store),
            quota(p.nodes),
            if service { "s" } else { "p" },
            p.folders.join(",")
        ));
    }
    out
}

/// procd's `SERVICE`: the principal a workload runs as, made the first time (G1).
fn service_principal(name: &str, reads: &str, writes: &str, folders: &str, update: bool) -> Result<u64, String> {
    if name.is_empty() || name.len() > 32 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(alloc::format!("{name}: not a name for a service principal"));
    }
    let list = |v: &str| v.split(',').map(str::trim).filter(|t| !t.is_empty()).map(String::from).collect::<Vec<_>>();
    let (reads, writes, folders) = (list(reads), list(writes), list(folders));
    let mut st = lock_state();
    st.loaded_at = 0;
    refresh(&mut st);
    if let Some(p) = st.by_name(name).cloned() {
        if p.kind != "service" {
            return Err(alloc::format!("{name} is a {} here, not a service: rename one of them", p.kind));
        }
        if update && (p.reads != reads || p.writes != writes || p.folders != folders) {
            let mut q = p.clone();
            q.reads = reads;
            q.writes = writes;
            q.folders = folders;
            save(&mut q)?;
            audit_line(&mut st, "service", name, &alloc::format!("reads {} writes {}", q.reads.join(","), q.writes.join(",")));
            if let Some(x) = st.principals.iter_mut().find(|x| x.id == q.id) {
                *x = q;
            }
        }
        return Ok(auth::badge(p.id, 0));
    }
    let mut p = Principal { id: st.next_id(), kind: String::from("service"), name: String::from(name), reads, writes, folders, ..Principal::default() };
    save(&mut p)?;
    let with_own = |l: &[String]| core::iter::once(String::from(name)).chain(l.iter().cloned()).collect::<Vec<_>>().join(",");
    audit_line(&mut st, "service", name, &alloc::format!("service principal made (reads {}, writes {})", with_own(&p.reads), with_own(&p.writes)));
    let badge = auth::badge(p.id, 0);
    st.principals.push(p);
    // This node's store learns of it before the workload starts (the access thread would
    // tell it within seconds, and its first requests would be a stranger's).
    if let Err(e) = local().set_access(access_text(&st).as_bytes()) {
        dprintln!("authd: the store did not take the access table ({e})");
    }
    Ok(badge)
}

/// Keeps this node's store told who is who (see the module text). Accounts and rules are
/// reloaded here without holding the state (the loads are calls to every node's store).
extern "C" fn access_thread(_: u64) -> ! {
    let ntf = ipc::notification_create().expect("access notification");
    let mut last = String::new();
    let mut sent_at = 0u64;
    let mut homes: Vec<String> = Vec::new();
    let mut replicated = false;
    // The unlock record on the ESP (S4): what was last written, and when to look again.
    let (mut unlock_last, mut unlock_every) = (None, 0u64);
    // The sessions there were at the last pass: those gone since have ended, however
    // (logout, `user kick`, an account removed, expiry), and procd stops what they started.
    let mut sessions_before: Vec<u64> = Vec::new();
    loop {
        let _ = ipc::timer_set(ntf, 2000, 1);
        let _ = ipc::wait(ntf);
        let ended: Vec<u64> = {
            let mut st = lock_state();
            // Expired sessions (30 days, or a parent gone) are let go here.
            let live: Vec<u64> = st.sessions.iter().map(|s| s.badge).filter(|&b| sessions::live(&st, b)).collect();
            st.sessions.retain(|s| live.contains(&s.badge));
            let gone = sessions_before.iter().copied().filter(|b| !live.contains(b)).collect();
            sessions_before = live;
            gone
        };
        for badge in ended {
            match ipc::Message::new(procd::SESSION_ENDED).word(badge).call(PROCD) {
                Ok(r) if r.label() == 0 && r.word(0) > 0 => dprintln!("authd: session {badge:#x} ended: procd stopped {} of its program(s)", r.word(0)),
                Ok(_) => {}
                Err(e) => dprintln!("authd: session {badge:#x} ended; procd not told ({e:?})"),
            }
        }
        let seen = lock_state().loaded_at;
        if seen == 0 || sys::uptime_ms() >= seen + 5000 {
            let found = load_principals();
            let (ids, rules) = fetch_rules();
            let mut st = lock_state();
            // Someone reloaded meanwhile (an account change): theirs is newer.
            if st.loaded_at == seen {
                if !found.is_empty() || st.principals.is_empty() {
                    st.principals = found;
                }
                if let Some(&first) = ids.first() {
                    st.policy_node = first;
                    st.rules = rules;
                }
                st.loaded_at = sys::uptime_ms();
            }
            drop(st);
            let c = load_cluster();
            lock_state().cluster = c;
            // Records made before replication (S1): copied to another node from now on.
            if !replicated {
                let m = machine();
                for q in ["principal -backup -backup-copy", "policy -backup -backup-copy", "cluster-config -backup -backup-copy"] {
                    for id in m.find(q).unwrap_or_default() {
                        if machine_owned(&m, id) {
                            let _ = m.tag(id, "backup");
                        }
                    }
                }
                replicated = true;
            }
        }
        let (text, people) = {
            let st = lock_state();
            // People's homes, and each service's own folder (/var/<name>, G1).
            let areas = st.principals.iter().filter_map(|p| match p.kind.as_str() {
                "person" => Some(alloc::format!("/home/{}", p.name)),
                "service" => Some(alloc::format!("/var/{}", p.name)),
                _ => None,
            });
            (access_text(&st), areas.collect::<Vec<_>>())
        };
        let now = sys::uptime_ms();
        if text != last || now >= sent_at + 30_000 {
            match local().set_access(text.as_bytes()) {
                Ok(_) => {
                    last = text;
                    sent_at = now;
                }
                Err(e) => dprintln!("authd: the store did not take the access table ({e})"),
            }
        }
        keyslots::sync(&mut unlock_last, &mut unlock_every);
        // Every person has a home on every node (empty until they keep something there).
        for path in people {
            if !homes.contains(&path) && (local().resolve(&path).is_ok() || local().mkdir(&path).is_ok()) {
                homes.push(path);
            }
        }
    }
}

// --- the cluster's name and certificate (S2) ---------------------------------------------------

#[derive(Clone, Debug, Default)]
struct ClusterConfig {
    name: String,
    /// `own` (the owner's certificate, imported by webd) or `local` (the local CA's).
    mode: String,
    node: u64,
}

/// A machine record by tag: the original, else a copy standing in for it (0: none).
fn record(tag: &str) -> u64 {
    let m = machine();
    let mut ids = m.find(&alloc::format!("{tag} -backup-copy")).unwrap_or_default();
    ids.extend(m.find(&alloc::format!("{tag} backup-copy")).unwrap_or_default());
    let gate = if matches!(tag, "web-cert" | "web-key" | "acme-config") {
        m.find("principal:gate -backup-copy").unwrap_or_default().into_iter().filter(|id| machine_owned(&m, *id))
            .find_map(|id| parse_principal(&String::from_utf8_lossy(&m.read_all(id).ok()?), id))
            .filter(|p| p.kind == "service").map(|p| p.id)
    } else { None };
    ids.into_iter().find(|&id| m.stat(id).is_ok_and(|s| s.owner < auth::P_FIRST || Some(s.owner) == gate)).unwrap_or(0)
}

/// Rewrites a machine record (its node, or a new one here with `tags`).
fn write_record(node: &mut u64, tags: &[&str], data: &[u8]) -> Result<(), String> {
    if *node != 0 {
        let m = machine();
        let (h, _) = m.open(*node, prism_abi::store::OPEN_WRITE | prism_abi::store::OPEN_TRUNC).map_err(|e| e.to_string())?;
        let w = m.write(h, 0, data);
        let c = m.close(h);
        return w.and(c).map(|_| ()).map_err(|e| e.to_string());
    }
    let (id, _) = local().put(tags, None, false, data).map_err(|e| e.to_string())?;
    *node = id;
    Ok(())
}

fn load_cluster() -> Option<ClusterConfig> {
    let id = record("cluster-config");
    if id == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&machine().read_all(id).ok()?).into_owned();
    let get = |k: &str| text.lines().find_map(|l| l.split_once('=').filter(|(a, _)| a.trim() == k).map(|(_, v)| String::from(v.trim()))).unwrap_or_default();
    Some(ClusterConfig { name: get("name"), mode: get("mode"), node: id })
}

fn save_cluster(c: &mut ClusterConfig) -> Result<(), String> {
    let text = alloc::format!("name = {}\nmode = {}\n", c.name, c.mode);
    write_record(&mut c.node, &["cluster-config", "history", "sync", "backup"], text.as_bytes())
}

fn serial(st: &mut State) -> [u8; 16] {
    st.random()[..16].try_into().unwrap()
}

/// The interface's certificate from the local CA (made the first time and kept, so devices
/// that trust it keep doing so when the name changes).
fn make_local(st: &mut State, name: &str) -> Result<String, String> {
    issue_local(st, name, false)
}

/// The interface's certificate for `name` from the local CA. An existing CA is kept unless
/// `fresh` (a `cluster setup` reset): its key signs the new name's certificate, so devices
/// that trust it keep trusting the cluster after a rename. A CA record that is there but
/// does not read or parse is an error, never a reason to overwrite the CA; `fresh` writes
/// a new CA over the same records.
fn issue_local(st: &mut State, name: &str, fresh: bool) -> Result<String, String> {
    let m = machine();
    let now = now_wall();
    let mut ca_key_node = record("cluster-ca-key");
    let mut ca_node = record("cluster-ca");
    let (ca_key, ca_der, ca_pem, made) = if !fresh && (ca_key_node != 0 || ca_node != 0) {
        if ca_key_node == 0 || ca_node == 0 {
            return Err(String::from("the cluster CA is incomplete (its certificate or its key record is missing)"));
        }
        let key_pem = String::from_utf8_lossy(&m.read_all(ca_key_node).map_err(|e| alloc::format!("the cluster CA's key: {e}"))?).into_owned();
        let pem = String::from_utf8_lossy(&m.read_all(ca_node).map_err(|e| alloc::format!("the cluster CA: {e}"))?).into_owned();
        let (k, der) = cluster::existing_ca(&key_pem, &pem).map_err(String::from)?;
        (k, der, pem, false)
    } else {
        let k = cluster::key_from(|| st.random());
        let s = serial(st);
        let der = cluster::ca_certificate(&s, &k, name, now);
        let pem = cluster::pem("CERTIFICATE", &der);
        write_record(&mut ca_key_node, &["cluster-ca-key", "backup"], cluster::pem("EC PRIVATE KEY", &cluster::sec1(&k)).as_bytes())?;
        write_record(&mut ca_node, &["cluster-ca", "public", "backup"], pem.as_bytes())?;
        (k, der, pem, true)
    };
    let leaf = cluster::key_from(|| st.random());
    let s = serial(st);
    let server = cluster::server_certificate(&s, &ca_key, &ca_der, name, &leaf, now).ok_or("the cluster CA's certificate does not parse")?;
    let chain = alloc::format!("{}{ca_pem}", cluster::pem("CERTIFICATE", &server));
    let mut cert_node = record("web-cert");
    let mut key_node = record("web-key");
    write_record(&mut key_node, &["web-key", "backup"], cluster::pem("EC PRIVATE KEY", &cluster::sec1(&leaf)).as_bytes())?;
    write_record(&mut cert_node, &["web-cert", "backup"], chain.as_bytes())?;
    audit_line(st, "cluster", "system", &alloc::format!("local certificate for {name}{}", if made { " (a new cluster CA)" } else { "" }));
    Ok(alloc::format!(
        "the interface's certificate for {name} and *.{name} is the local CA's{}: devices trust it once by installing https://{}/ca.crt\n",
        if made { " (a new CA)" } else { "" }, prism_web::login::admin(name)
    ))
}

fn set_name(st: &mut State, name: &str) -> Result<String, String> {
    let name = prism_web::login::check_name(name).map_err(|e| alloc::format!("not a cluster name: {e}"))?;
    let mut c = load_cluster().unwrap_or_default();
    let changed = c.name != name;
    // The certificate first: a name the certificate cannot follow is not taken.
    let cert = if changed && c.mode == "local" { make_local(st, &name)? } else { String::new() };
    c.name = name.clone();
    save_cluster(&mut c)?;
    st.cluster = Some(c.clone());
    audit_line(st, "cluster", "system", &alloc::format!("name {name}"));
    let mut t = alloc::format!("the cluster is {name}: point {} and {} at the gate's address; passkeys belong to the signin host\n", prism_web::login::signin(&name), prism_web::login::admin(&name));
    t.push_str(&cert);
    if changed && c.mode == "own" {
        t.push_str("check that your certificate covers the new name (import a new one on the setup page otherwise)\n");
    }
    Ok(t)
}

/// `cluster setup` at a console: a clean start of the cluster's web identity under `name`.
/// Every person's passkeys (and their key slots), invites and sessions go; the local CA
/// and the interface's certificate are made anew; the name is set and the certificate
/// mode is local; admin gets an invite and the console a trust code for the CA download.
/// Workloads, the store, accounts, policy and the cluster secret stay. One call, in an
/// order where a failure leaves the cluster usable, and the error names the step.
fn reset_cluster(st: &mut State, name: &str) -> Result<String, String> {
    let name = prism_web::login::check_name(name).map_err(|e| alloc::format!("not a cluster name: {e}"))?;
    let step = |what: &str, e: String| alloc::format!("cluster reset stopped at {what}: {e}");
    st.loaded_at = 0;
    refresh(st);
    if !st.principals.iter().any(|p| p.name == "admin" && p.kind == "person") {
        return Err(step("the admin account", String::from("there is no admin account")));
    }
    // 1. Every person's passkeys, invite and sessions (a new generation ends their sessions
    // on every node, as `user kick` does), and the key slots of those passkeys.
    let people: Vec<Principal> = st.principals.iter().filter(|p| p.kind == "person").cloned().collect();
    let (mut keys, mut invites) = (0, 0);
    for mut p in people {
        keys += p.passkeys.len();
        invites += usize::from(!p.invite.is_empty());
        p.passkeys.clear();
        p.invite.clear();
        p.generation = p.generation.wrapping_add(1);
        save(&mut p).map_err(|e| step(&alloc::format!("{}'s passkeys", p.name), e))?;
        keyslots::forget(&p.name, None);
        if let Some(q) = st.principals.iter_mut().find(|q| q.id == p.id) {
            *q = p;
        }
    }
    let sessions = st.sessions.len();
    st.sessions.clear();
    st.remote.clear();
    st.challenges.clear();
    st.setup = None;
    st.trust = None;
    // 2. A new local CA and the interface's certificate for the name.
    issue_local(st, &name, true).map_err(|e| step("the certificate", e))?;
    // 3. The name, with the local CA's certificate.
    let mut c = load_cluster().unwrap_or_default();
    c.name = name.clone();
    c.mode = String::from("local");
    save_cluster(&mut c).map_err(|e| step("the cluster's name", e))?;
    st.cluster = Some(c);
    // 4. admin's invite and the CA download's trust code.
    let Some(mut admin) = st.principals.iter().find(|p| p.name == "admin" && p.kind == "person").cloned() else {
        return Err(step("admin's invite", String::from("there is no admin account")));
    };
    let invite = new_invite(st, &mut admin);
    save(&mut admin).map_err(|e| step("admin's invite", e))?;
    if let Some(q) = st.principals.iter_mut().find(|q| q.id == admin.id) {
        *q = admin;
    }
    let fp = ca_fingerprint().ok_or_else(|| step("the CA's fingerprint", String::from("the new CA does not read back")))?;
    let trust = code(st, 8);
    st.trust = Some((norm_code(&trust), sys::uptime_ms() + 600_000, 5));
    audit_line(st, "cluster", "console", &alloc::format!("cluster reset: {name}, a new local CA; {keys} passkey(s), {invites} invite(s), {sessions} session(s) removed"));
    Ok(alloc::format!("name {name}\nsha256 {fp}\ntrust {trust}\ninvite {invite}\nremoved {keys} {invites} {sessions}\n"))
}

fn cluster_status(st: &State) -> String {
    let c = st.cluster.clone().unwrap_or_default();
    let mode = match c.mode.as_str() {
        "own" => "your own certificate",
        "local" => "the local CA's certificate (devices trust /ca.crt)",
        "acme" => "an ACME CA's certificate (Let's Encrypt or yours), renewed by the cluster",
        _ => "the build's certificate (no cluster certificate yet)",
    };
    let setup = match &st.setup {
        Some((_, until, _)) if sys::uptime_ms() < *until => alloc::format!("a setup is open for {} s more\n", (until - sys::uptime_ms()) / 1000),
        _ => String::new(),
    };
    alloc::format!("name: {}\ncertificate: {mode}\n{setup}", if c.name.is_empty() { "(none: `cluster setup`)" } else { &c.name })
}

/// A setup step from the setup page: the console's code must match (five wrong tries end
/// the setup).
fn check_setup(st: &mut State, c: &str) -> Result<(), String> {
    let mut slot = st.setup.take();
    let r = check_code(st, &mut slot, c, "setup");
    st.setup = slot;
    r
}

/// A console's code against `slot` (`what`: setup or trust): five wrong tries or ten
/// minutes end it.
fn check_code(st: &mut State, slot: &mut Option<(String, u64, u32)>, c: &str, what: &str) -> Result<(), String> {
    let now = sys::uptime_ms();
    let Some((code, until, tries)) = slot.clone() else { return Err(alloc::format!("no {what} code is open: run `cluster setup` at a console")) };
    if now >= until {
        *slot = None;
        return Err(alloc::format!("the {what} code expired: run `cluster setup` at a console again"));
    }
    if norm_code(c) != code {
        *slot = if tries <= 1 { None } else { Some((code, until, tries - 1)) };
        audit_line(st, "deny", "?", &alloc::format!("{what}: wrong code"));
        return Err(alloc::format!("wrong {what} code"));
    }
    Ok(())
}

/// The SHA-256 fingerprint of the cluster's local CA certificate (hex, colon-separated as
/// Windows and browsers show it), if there is one.
fn ca_fingerprint() -> Option<String> {
    use sha2::{Digest, Sha256};
    // authd's own store handle, as make_local reads it (prism_web's record reader needs
    // prism_web::init, which only the gate and webd call).
    let id = record("cluster-ca");
    if id == 0 {
        return None;
    }
    let der = cluster::unpem(&String::from_utf8_lossy(&machine().read_all(id).ok()?), "CERTIFICATE")?;
    let d = Sha256::digest(&der);
    let mut out = String::new();
    for (i, b) in d.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push_str(&alloc::format!("{b:02X}"));
    }
    Some(out)
}

fn cluster_op(caller: u64, line: &str) -> Result<String, String> {
    let w: Vec<&str> = line.split_whitespace().collect();
    let machine_caller = auth::is_machine(caller);
    // From the gate's LAN page on a named cluster: a console's trust code hands out the
    // local CA (its fingerprint here; the gate serves the certificate record itself).
    if let ["trust-ca", code] = w.as_slice() {
        if !machine_caller && !sessions::gate(caller) {
            return Err(String::from("not a setup service"));
        }
        let mut st = lock_state();
        let mut slot = st.trust.take();
        let r = check_code(&mut st, &mut slot, code, "trust");
        st.trust = slot;
        r?;
        let c = load_cluster().unwrap_or_default();
        if c.mode != "local" {
            return Err(String::from("this cluster's certificate is not from its local CA, so browsers already trust it (or trust the CA you used)"));
        }
        let fp = ca_fingerprint().ok_or("the cluster has no local CA certificate")?;
        audit_line(&mut st, "cluster", "lan", "local CA handed out with a trust code");
        return Ok(alloc::format!("sha256 {fp}\n"));
    }
    // From the setup page (webd), with a console's code.
    if let Some(step) = w.first().and_then(|s| s.strip_prefix("setup-")) {
        if !machine_caller && !sessions::gate(caller) {
            return Err(String::from("not a setup service"));
        }
        let mut st = lock_state();
        check_setup(&mut st, w.get(1).copied().unwrap_or(""))?;
        return match (step, &w[2..]) {
            ("check", []) => {
                st.cluster = load_cluster();
                Ok(cluster_status(&st))
            }
            ("name", [n]) => set_name(&mut st, n),
            ("local" | "own" | "acme", []) => {
                let mut c = load_cluster().unwrap_or_default();
                if c.name.is_empty() {
                    return Err(String::from("name the cluster first"));
                }
                let t = if step == "local" {
                    make_local(&mut st, &c.name.clone())?
                } else if step == "acme" {
                    audit_line(&mut st, "cluster", "system", &alloc::format!("ACME certificate for {}", c.name));
                    String::from("the interface now serves the CA's certificate; the cluster renews it\n")
                } else {
                    audit_line(&mut st, "cluster", "system", &alloc::format!("own certificate for {}", c.name));
                    String::from("the interface now serves your certificate\n")
                };
                c.mode = String::from(step);
                save_cluster(&mut c)?;
                st.cluster = Some(c);
                Ok(t)
            }
            ("finish", []) => {
                st.loaded_at = 0;
                refresh(&mut st);
                let Some(mut admin) = st.principals.iter().find(|p| p.name == "admin" && p.kind == "person").cloned() else { return Err(String::from("there is no admin account")) };
                let c = new_invite(&mut st, &mut admin);
                save(&mut admin)?;
                if let Some(q) = st.principals.iter_mut().find(|q| q.id == admin.id) {
                    *q = admin;
                }
                st.setup = None;
                audit_line(&mut st, "cluster", "console", "setup finished");
                Ok(c)
            }
            _ => Err(String::from("unknown setup step")),
        };
    }
    // The console, the system, admins.
    if !machine_caller {
        let view = matches!(w.as_slice(), [] | ["status"] | ["slots"]);
        decide(caller, if view { "admin" } else { CONFIGURE }, "cluster")
            .inspect_err(|e| deny_note(caller, &alloc::format!("cluster {} ({e})", w.first().copied().unwrap_or(""))))?;
    }
    let mut st = lock_state();
    st.cluster = load_cluster();
    match w.as_slice() {
        [] | ["status"] => Ok(cluster_status(&st)),
        // Physical access opens a setup: only a console (`cluster setup`, which then resets
        // the cluster's web identity with `reset <name>`). A blank node also gets a code for
        // the setup page; a named one only says what it is.
        ["setup"] if machine_caller => {
            let c = st.cluster.clone().unwrap_or_default();
            if !c.name.is_empty() {
                return Ok(alloc::format!("name {}\nmode {}\n", c.name, c.mode));
            }
            let t = code(&mut st, 8);
            st.setup = Some((norm_code(&t), sys::uptime_ms() + 600_000, 5));
            audit_line(&mut st, "cluster", "console", "setup opened");
            // The bare code: webd's setup mode reads it so (`authd_code`).
            Ok(alloc::format!("{t}\n"))
        }
        ["reset", n] if machine_caller => reset_cluster(&mut st, n),
        // The local CA's download on the gate's LAN page, again (`cluster trust`).
        ["trust"] if machine_caller => {
            let c = st.cluster.clone().unwrap_or_default();
            if c.name.is_empty() || c.mode != "local" {
                return Err(String::from("the cluster has no local CA (`cluster setup` makes one)"));
            }
            let fp = ca_fingerprint().ok_or("the cluster has no local CA certificate: `cluster local` makes one")?;
            let t = code(&mut st, 8);
            st.trust = Some((norm_code(&t), sys::uptime_ms() + 600_000, 5));
            audit_line(&mut st, "cluster", "console", "trust code opened");
            Ok(alloc::format!("trust {t}\nsha256 {fp}\nname {}\n", c.name))
        }
        ["setup" | "reset" | "trust", ..] => Err(String::from("a setup is done at a console")),
        ["name", n] => set_name(&mut st, n),
        // Passkeys that unlock nodes (S4).
        ["slots"] => {
            drop(st);
            Ok(keyslots::list())
        }
        ["unslot", n] => {
            drop(st);
            keyslots::unslot(n)
        }
        ["local"] => {
            let mut c = load_cluster().unwrap_or_default();
            if c.name.is_empty() {
                return Err(String::from("name the cluster first: `cluster name <name>`"));
            }
            let t = make_local(&mut st, &c.name.clone())?;
            c.mode = String::from("local");
            save_cluster(&mut c)?;
            st.cluster = Some(c);
            Ok(t)
        }
        _ => Err(String::from("usage: cluster [status] | setup | name <name> | local | slots | unslot <n>")),
    }
}

// --- requests ----------------------------------------------------------------------------------

/// A new session for `p` (its badge and secret), in the audit trail.
fn open_session(st: &mut State, p: &Principal, how: &str) -> (u64, String) {
    let now = sys::uptime_ms();
    let sid = ((st.my_tag as u32) << 16) | (st.next_session & 0xffff);
    st.next_session = st.next_session.wrapping_add(1).max(1);
    let badge = auth::badge(p.id, sid);
    let secret = { let random = st.secret(); alloc::format!("{:04x}.{random}", st.my_tag) };
    st.sessions.retain(|s| s.badge != badge && s.parent != badge && now < s.started + 30 * 86400 * 1000);
    if st.sessions.len() >= 4096 {
        let oldest = st.sessions[0].badge;
        st.sessions.retain(|s| s.badge != oldest && s.parent != oldest);
    }
    st.sessions.push(Session { generation: p.generation, client: "signin".into(), parent: 0, badge, principal: p.id, secret: secret.clone(), started: now, how: how.into() });
    audit_line(st, "login", &p.name, &alloc::format!("{how} session {:#x}", sid));
    (badge, secret)
}

/// Whether a name is paused after too many failed logins (seconds left).
fn paused(st: &State, name: &str, now: u64) -> Option<u64> {
    st.failures.iter().find(|(n, c, until)| n == name && *c >= FAIL_LIMIT && now < *until).map(|(_, _, until)| (*until - now) / 1000 + 1)
}

fn failed(st: &mut State, name: &str, now: u64) {
    match st.failures.iter_mut().find(|(n, _, _)| n == name) {
        Some(f) => {
            f.1 = if now >= f.2 && f.1 >= FAIL_LIMIT { 1 } else { f.1 + 1 };
            f.2 = now + FAIL_PAUSE_MS;
        }
        None => st.failures.push((String::from(name), 1, now + FAIL_PAUSE_MS)),
    }
}

// --- passkeys (U4) -----------------------------------------------------------------------------

/// The first `n` NUL-terminated strings, and what follows them.
fn head(b: &[u8], n: usize) -> Option<(Vec<String>, &[u8])> {
    let mut out = Vec::new();
    let mut rest = b;
    for _ in 0..n {
        let i = rest.iter().position(|&c| c == 0)?;
        out.push(String::from_utf8_lossy(&rest[..i]).into_owned());
        rest = &rest[i + 1..];
    }
    Some((out, rest))
}

/// A piece with a length before it (`wide`: u16 LE, else u8), and what follows.
fn piece(b: &[u8], wide: bool) -> Option<(&[u8], &[u8])> {
    let (len, at) = if wide { (u16::from_le_bytes(b.get(..2)?.try_into().ok()?) as usize, 2) } else { (*b.first()? as usize, 1) };
    Some((b.get(at..at + len)?, &b[at + len..]))
}

/// A challenge for a login (`badge` 0, no invite), for the session `badge` to register a
/// passkey, or for an invite's first passkey (`badge` 0 and the code).
fn key_challenge(badge: u64, invite: &str) -> Result<(u32, [u8; 32], String), String> {
    let (id, name, badge) = if badge == 0 && !invite.trim().is_empty() {
        let mut st = lock_state();
        st.loaded_at = 0;
        refresh(&mut st);
        let p = invited(&st, invite).ok_or("this invite is unknown, used or expired: ask an admin for a new one")?;
        (p.id, p.name.clone(), auth::badge(p.id, 0))
    } else if badge == 0 {
        (0, String::new(), 0)
    } else {
        let (name, _) = resolve(badge).ok_or("no such session (log in again)")?;
        if auth::principal_of(badge) < auth::P_FIRST {
            return Err(String::from("only people have passkeys"));
        }
        (auth::principal_of(badge), name, badge)
    };
    let now = sys::uptime_ms();
    let mut st = lock_state();
    let ch = st.random();
    st.challenges.retain(|c| now < c.2);
    if st.challenges.len() >= 32 {
        st.challenges.remove(0);
    }
    st.challenges.push((ch, badge, now + 120_000));
    Ok((id, ch, name))
}

/// Takes the challenge a browser signed, once: it must have been issued for `badge`.
fn take_challenge(st: &mut State, signed: &[u8], badge: u64) -> Result<(), String> {
    let now = sys::uptime_ms();
    match st.challenges.iter().position(|c| c.0[..] == *signed && c.1 == badge && now < c.2) {
        Some(i) => {
            st.challenges.remove(i);
            Ok(())
        }
        None => Err(String::from("the challenge is unknown or expired; try again")),
    }
}

fn clean_label(s: &str, n: usize) -> String {
    let l: String = s.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.')).take(32).collect();
    let l = l.trim();
    if l.is_empty() { alloc::format!("passkey {n}") } else { String::from(l) }
}

/// Registers a passkey for a session's person, or (an invite) for the invited person, who
/// is then logged in: (session badge or 0, its secret, what was added).
fn key_register(badge: u64, raw: &[u8]) -> Result<(u64, String, String), String> {
    let (h, rest) = head(raw, 4).ok_or("malformed registration")?;
    sessions::site(&h[0], &h[1])?;
    let (cdj, att) = piece(rest, true).ok_or("malformed registration")?;
    let c = webauthn::client(cdj)?;
    let by_invite = badge == 0 && !h[3].trim().is_empty();
    let (name, me, badge) = if by_invite {
        let mut st = lock_state();
        st.loaded_at = 0;
        refresh(&mut st);
        let p = invited(&st, &h[3]).ok_or("this invite is unknown, used or expired: ask an admin for a new one")?;
        (p.name.clone(), p.id, auth::badge(p.id, 0))
    } else {
        let (name, _) = resolve(badge).ok_or("no such session (log in again)")?;
        (name, auth::principal_of(badge), badge)
    };
    let mut st = lock_state();
    take_challenge(&mut st, &c.challenge, badge)?;
    let cred = match webauthn::register(&c.challenge, &h[0], &h[1], cdj, att) {
        Ok(c) => c,
        Err(e) => {
            audit_line(&mut st, "deny", &name, &alloc::format!("passkey registration: {e}"));
            return Err(e);
        }
    };
    st.loaded_at = 0;
    refresh(&mut st);
    if st.principals.iter().any(|p| p.passkeys.iter().any(|k| k.id == cred.id)) {
        return Err(String::from("this passkey is registered already"));
    }
    let Some(p) = st.principals.iter_mut().find(|p| p.id == me) else { return Err(String::from("no such account")) };
    let label = clean_label(&h[2], p.passkeys.len() + 1);
    p.passkeys.push(Passkey { label: label.clone(), id: cred.id, key: cred.key, count: cred.count, rp: h[0].clone() });
    if by_invite {
        // Used up.
        p.invite.clear();
    }
    let mut copy = p.clone();
    save(&mut copy)?;
    let uv = if cred.verified { "" } else { " (the authenticator did not verify the person)" };
    audit_line(&mut st, "passkey", &name, &alloc::format!("added {label} for {}{}{uv}", h[0], if by_invite { " from an invite" } else { "" }));
    let text = alloc::format!("passkey {label} added for {}{uv}", h[0]);
    if by_invite {
        let (badge, secret) = open_session(&mut st, &copy, &alloc::format!("web/passkey {label} (enrolled)"));
        return Ok((badge, secret, text));
    }
    Ok((0, String::new(), text))
}

// --- invites (S1) ------------------------------------------------------------------------------

/// Invites last a day.
const INVITE_MS: u64 = 24 * 3600 * 1000;
/// Unambiguous characters for codes people type.
const CODE_CHARS: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

fn now_wall() -> u64 {
    match sys::wall_ms() {
        0 => 1_793_404_800_000 + sys::uptime_ms(),
        w => w,
    }
}

/// A code people type: `n` characters in groups of four.
fn code(st: &mut State, n: usize) -> String {
    let r = st.random();
    let mut out = String::new();
    for (i, b) in r.iter().take(n).enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(CODE_CHARS[(*b & 31) as usize] as char);
    }
    out
}

/// A code as typed, normalised (case, dashes and spaces do not matter).
fn norm_code(c: &str) -> String {
    c.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect()
}

fn invite_valid(field: &str) -> bool {
    field.split_once(':').and_then(|(_, u)| u.parse::<u64>().ok()).is_some_and(|until| now_wall() < until)
}

/// A new invite for `p` (replacing any other): the code, which is shown once.
fn new_invite(st: &mut State, p: &mut Principal) -> String {
    let c = code(st, 12);
    p.invite = alloc::format!("{}:{}", token_hash(&norm_code(&c)), now_wall() + INVITE_MS);
    let who = p.name.clone();
    audit_line(st, "invite", &who, "invite issued (24 h)");
    c
}

/// The person an invite code belongs to, while it is valid.
fn invited<'a>(st: &'a State, c: &str) -> Option<&'a Principal> {
    let h = token_hash(&norm_code(c));
    st.principals.iter().find(|p| p.kind == "person" && invite_valid(&p.invite) && p.invite.split(':').next() == Some(h.as_str()))
}

/// How to use an invite: the code, and the link when the cluster has a name.
fn invite_text(st: &State, name: &str, c: &str) -> String {
    match st.cluster.as_ref().map(|k| k.name.clone()).filter(|n| !n.is_empty()) {
        Some(n) => alloc::format!("invite for {name}: {c} (24 h, once)\nopen https://{}/#invite={c} to enroll a passkey\n", prism_web::login::signin(&n)),
        None => alloc::format!("invite for {name}: {c} (24 h, once)\nenter it under \"I have an invite\" in the web interface (the cluster has no name yet: `cluster setup`)\n"),
    }
}

fn key_login(raw: &[u8]) -> Result<(u64, String), String> {
    let (h, rest) = head(raw, 3).ok_or("malformed login")?;
    sessions::site(&h[0], &h[1])?;
    let (id, rest) = piece(rest, false).ok_or("malformed login")?;
    let (cdj, rest) = piece(rest, true).ok_or("malformed login")?;
    let (ad, sig) = piece(rest, true).ok_or("malformed login")?;
    let c = webauthn::client(cdj)?;
    let now = sys::uptime_ms();
    let mut st = lock_state();
    take_challenge(&mut st, &c.challenge, 0)?;
    st.loaded_at = 0;
    refresh(&mut st);
    let Some(mut p) = st.principals.iter().find(|p| p.kind == "person" && p.passkeys.iter().any(|k| k.id == id)).cloned() else {
        audit_line(&mut st, "deny", "?", &alloc::format!("passkey login {}: a passkey no account has", h[2]));
        return Err(String::from("this passkey belongs to no account here"));
    };
    if let Some(wait) = paused(&st, &p.name, now) {
        return Err(alloc::format!("too many failed logins; try again in {wait} s"));
    }
    let i = p.passkeys.iter().position(|k| k.id == id).unwrap();
    let k = p.passkeys[i].clone();
    let checked = if k.rp != h[0] { Err(alloc::format!("this passkey was made for {}", k.rp)) } else { webauthn::login(&c.challenge, &h[0], &h[1], cdj, ad, sig, &k.key) };
    let checked = checked.and_then(|(count, uv)| {
        // A counter that does not grow means a copy of the key signed (both 0: the provider
        // keeps none, as synced passkeys do).
        if (count != 0 || k.count != 0) && count <= k.count { Err(String::from("the passkey's counter went back (a copied key?)")) } else { Ok((count, uv)) }
    });
    match checked {
        Err(e) => {
            failed(&mut st, &p.name.clone(), now);
            audit_line(&mut st, "deny", &p.name.clone(), &alloc::format!("passkey login {} with {}: {e}", h[2], k.label));
            Err(e)
        }
        Ok((count, uv)) => {
            st.failures.retain(|(n, _, _)| *n != p.name);
            if count != k.count {
                p.passkeys[i].count = count;
                let _ = save(&mut p);
                if let Some(q) = st.principals.iter_mut().find(|q| q.id == p.id) {
                    *q = p.clone();
                }
            }
            let how = alloc::format!("{}/passkey {}{}", h[2], k.label, if uv { "" } else { " (unverified)" });
            Ok(open_session(&mut st, &p, &how))
        }
    }
}

/// A person's own passkeys: list, or remove one (`unkey <n>`).
fn own_keys(badge: u64, line: &str) -> Result<String, String> {
    let (name, _) = resolve(badge).ok_or("no such session (log in again)")?;
    let mut st = lock_state();
    keys_op(&mut st, &name, line.split_whitespace().nth(1))
}

/// `keys` lists `name`'s passkeys; with `remove` (a number from the list), removes one.
fn keys_op(st: &mut State, name: &str, remove: Option<&str>) -> Result<String, String> {
    st.loaded_at = 0;
    refresh(st);
    let Some(p) = st.principals.iter_mut().find(|p| p.name == name && p.kind == "person") else { return Err(String::from("no such person")) };
    if let Some(n) = remove {
        let n: usize = n.parse().map_err(|_| String::from("expected the passkey's number from the list"))?;
        if n == 0 || n > p.passkeys.len() {
            return Err(String::from("no such passkey"));
        }
        let k = p.passkeys.remove(n - 1);
        let mut copy = p.clone();
        save(&mut copy)?;
        audit_line(st, "passkey", name, &alloc::format!("removed {}", k.label));
        // Its key slot goes with it (S4).
        keyslots::forget(name, Some(&k.id));
        return Ok(alloc::format!("passkey {} removed\n", k.label));
    }
    let mut t = String::new();
    for (i, k) in p.passkeys.iter().enumerate() {
        t.push_str(&alloc::format!("{:>2}  {:<24} {:<20} counter {}\n", i + 1, k.label, k.rp, k.count));
    }
    if t.is_empty() {
        t.push_str("no passkeys (add one from the web interface)\n");
    }
    Ok(t)
}

/// Account management; `who` is the admin asking.
fn user_op(line: &str, who: &str) -> Result<String, String> {
    let w: Vec<&str> = line.split_whitespace().collect();
    let mut st = lock_state();
    st.loaded_at = 0;
    refresh(&mut st);
    let r = match w.as_slice() {
        ["list"] => {
            let mut t = alloc::format!("{:<4} {:<7} {:<14} {:<28} {}\n", "ID", "KIND", "NAME", "TAGS", "MEMBERS / LIMITS");
            for p in &st.principals {
                let extra = if p.kind == "group" {
                    p.members.join(",")
                } else {
                    let mut x = Vec::new();
                    if p.memory != 0 {
                        x.push(alloc::format!("{} MiB", p.memory));
                    }
                    if p.procs != 0 {
                        x.push(alloc::format!("{} processes", p.procs));
                    }
                    if p.store != 0 {
                        x.push(alloc::format!("{} MiB stored", p.store));
                    }
                    if !p.passkeys.is_empty() {
                        x.push(alloc::format!("{} passkey(s)", p.passkeys.len()));
                    }
                    if p.nodes != 0 {
                        x.push(alloc::format!("{} nodes", p.nodes));
                    }
                    if p.kind == "service" {
                        // A workload's principal: what its manifest asked to read and write.
                        let own = core::iter::once(p.name.clone());
                        x.push(alloc::format!("reads {}", own.clone().chain(p.reads.iter().cloned()).collect::<Vec<_>>().join(",")));
                        x.push(alloc::format!("writes {}", own.chain(p.writes.iter().cloned()).collect::<Vec<_>>().join(",")));
                    } else if p.passkeys.is_empty() {
                        x.push(String::from(if invite_valid(&p.invite) { "invited (no passkey yet)" } else { "no passkey: `user invite` them" }));
                    }
                    x.join(", ")
                };
                t.push_str(&alloc::format!("{:<4} {:<7} {:<14} {:<28} {extra}\n", p.id, p.kind, p.name, p.tags.join(",")));
            }
            Ok(t)
        }
        // For the web interface's Accounts pane: id, kind, name, tags, passkeys, state.
        ["rows"] => {
            let mut t = String::new();
            for p in &st.principals {
                let state = if p.kind == "group" {
                    p.members.join(",")
                } else if !p.passkeys.is_empty() {
                    String::from("active")
                } else if invite_valid(&p.invite) {
                    String::from("invited")
                } else {
                    String::from("no passkey")
                };
                t.push_str(&alloc::format!("{}	{}	{}	{}	{}	{state}
", p.id, p.kind, p.name, p.tags.join(","), p.passkeys.len()));
            }
            Ok(t)
        }
        ["sessions"] => {
            let mut t = String::new();
            for s in &st.sessions {
                let name = st.by_id(s.principal).map(|p| p.name.clone()).unwrap_or_else(|| alloc::format!("#{}", s.principal));
                t.push_str(&alloc::format!("{name:<14} session {:#x} via {} for {} s\n", auth::session_of(s.badge), s.how, (sys::uptime_ms() - s.started) / 1000));
            }
            if t.is_empty() {
                t.push_str("no sessions on this node\n");
            }
            Ok(t)
        }
        ["add", name, rest @ ..] => {
            if st.by_name(name).is_some() || matches!(*name, "system" | "console" | "node") {
                Err(alloc::format!("{name} exists"))
            } else if name.is_empty() || name.len() > 32 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                Err(String::from("names are letters, digits, - and _, up to 32"))
            } else {
                let group = rest.first() == Some(&"group");
                let tags: Vec<String> = rest.iter().skip(group as usize).map(|t| t.to_string()).collect();
                let mut p = Principal { id: st.next_id(), kind: String::from(if group { "group" } else { "person" }), name: name.to_string(), tags, ..Principal::default() };
                let code = if group { None } else { Some(new_invite(&mut st, &mut p)) };
                save(&mut p)?;
                if !group {
                    let _ = local().mkdir(&alloc::format!("/home/{name}"));
                }
                let kind = p.kind.clone();
                st.principals.push(p);
                Ok(match code {
                    None => alloc::format!("{kind} {name} added\n"),
                    Some(c) => alloc::format!("{kind} {name} added\n{}", invite_text(&st, name, &c)),
                })
            }
        }
        ["del", name] => {
            let Some(i) = st.principals.iter().position(|p| p.name == *name) else { return Err(String::from("no such account")) };
            if *name == "admin" {
                return Err(String::from("admin stays (it is how the machine is recovered)"));
            }
            let p = st.principals.remove(i);
            keyslots::forget(name, None);
            // The record and every copy of it, or a copy would bring the account back.
            let m = machine();
            for id in m.find(&alloc::format!("principal:{name}")).unwrap_or_default() {
                let _ = m.delete(id);
            }
            let _ = m.delete(p.node);
            let mut changed: Vec<Principal> = Vec::new();
            for g in st.principals.iter_mut().filter(|g| g.members.iter().any(|m| m == name)) {
                g.members.retain(|m| m != name);
                changed.push(g.clone());
            }
            for mut g in changed {
                let _ = save(&mut g);
            }
            st.sessions.retain(|s| s.principal != p.id);
            Ok(alloc::format!("{name} removed (their sessions ended; what they made stays)\n"))
        }
        ["invite", name] => {
            let Some(mut p) = st.principals.iter().find(|p| p.name == *name && p.kind == "person").cloned() else { return Err(String::from("no such person")) };
            let code = new_invite(&mut st, &mut p);
            save(&mut p)?;
            if let Some(q) = st.principals.iter_mut().find(|q| q.id == p.id) {
                *q = p;
            }
            Ok(invite_text(&st, name, &code))
        }
        ["token", ..] | ["untoken", ..] => Err(String::from("there are no tokens: people log in with passkeys (`user invite <name>` enrolls one)")),
        ["tag", name, changes @ ..] if !changes.is_empty() => {
            let Some(p) = st.principals.iter_mut().find(|p| p.name == *name) else { return Err(String::from("no such account")) };
            for c in changes {
                if let Some(t) = c.strip_prefix('+') {
                    if !p.tags.iter().any(|x| x == t) {
                        p.tags.push(t.to_string());
                    }
                } else if let Some(t) = c.strip_prefix('-') {
                    p.tags.retain(|x| x != t);
                } else {
                    return Err(String::from("tags are +tag or -tag"));
                }
            }
            if *name == "admin" && !p.tags.iter().any(|t| t == "role:admin") {
                p.tags.push(String::from("role:admin"));
            }
            let mut p = p.clone();
            save(&mut p)?;
            Ok(alloc::format!("{name}: {}\n", p.tags.join(",")))
        }
        ["join" | "leave", name, group] => {
            if st.by_name(name).is_none() {
                return Err(String::from("no such account"));
            }
            let join = w[0] == "join";
            let Some(g) = st.principals.iter_mut().find(|p| p.name == *group && p.kind == "group") else { return Err(String::from("no such group (`user add <name> group`)")) };
            g.members.retain(|m| m != name);
            if join {
                g.members.push(name.to_string());
            }
            let mut g = g.clone();
            save(&mut g)?;
            Ok(alloc::format!("{group}: {}\n", g.members.join(",")))
        }
        ["limit", name, what, value] => {
            let v: u64 = value.parse().map_err(|_| "a number (0 = the default)")?;
            let Some(p) = st.principals.iter_mut().find(|p| p.name == *name) else { return Err(String::from("no such account")) };
            match *what {
                "memory" => p.memory = v,
                "procs" => p.procs = v,
                "store" => p.store = v,
                "nodes" => p.nodes = v,
                _ => return Err(String::from("limit <name> memory <MiB> | procs <n> | store <MiB> | nodes <n>")),
            }
            let mut p = p.clone();
            save(&mut p)?;
            Ok(alloc::format!(
                "{name}: memory {} MiB, {} processes, store {} MiB, {} nodes per node (0 = the default)\n",
                p.memory, p.procs, p.store, p.nodes
            ))
        }
        ["keys", name] => keys_op(&mut st, name, None),
        ["unkey", name, n] => keys_op(&mut st, name, Some(n)),
        ["kick", name] => {
            let Some(mut p) = st.by_name(name).cloned() else { return Err(String::from("no such account")) };
            let id = p.id;
            p.generation = p.generation.wrapping_add(1);
            save(&mut p)?;
            if let Some(q) = st.principals.iter_mut().find(|q| q.id == id) { *q = p; }
            let before = st.sessions.len();
            st.sessions.retain(|s| s.principal != id);
            Ok(alloc::format!("{} session(s) ended\n", before - st.sessions.len()))
        }
        _ => Err(String::from(
            "usage: user list | sessions | add <name> [group] [tag...] | del <name> | token <name> <secret>|off\n\
             \x20      | invite <name> | tag <name> +tag|-tag... | join|leave <name> <group> | limit <name> memory|procs|store|nodes <n> | keys <name> | unkey <name> <n> | kick <name>",
        )),
    };
    if r.is_ok() && !matches!(w.first(), Some(&"list") | Some(&"sessions")) {
        let detail = match w.as_slice() {
            ["token", n, _] => alloc::format!("user token {n}"),
            _ => alloc::format!("user {}", line.trim()),
        };
        audit_line(&mut st, "admin", who, &detail);
    }
    r
}

fn rule_op(line: &str, badge: u64) -> Result<String, String> {
    let w: Vec<&str> = line.split_whitespace().collect();
    if !matches!(w.first(), None | Some(&"list")) {
        let who = decide(badge, CONFIGURE, "policy").inspect_err(|e| deny_note(badge, &alloc::format!("policy {} ({e})", line.trim())))?;
        let mut st = lock_state();
        st.loaded_at = 0;
        refresh(&mut st);
        let r = match w.as_slice() {
            ["rm", n] => {
                let i: usize = n.parse().map_err(|_| "a rule number (`policy list`)")?;
                if i >= st.rules.len() {
                    return Err(String::from("no such rule"));
                }
                st.rules.remove(i);
                save_rules(&st).map(|_| String::from("rule removed\n"))
            }
            ["allow" | "deny", ..] => {
                let r = parse_rule(line).ok_or("usage: policy allow|deny <verb> <what> to <who>[,<who>...]")?;
                if r.verb == CONFIGURE {
                    return Err(alloc::format!("{CONFIGURE} is not a policy verb: {CONSOLE_ONLY}, and no rule changes that"));
                }
                if !matches!(r.verb.as_str(), "run" | "use" | "read" | "write" | "share") {
                    return Err(String::from("verbs are run, use, read, write, share (admin is the role:admin tag)"));
                }
                st.rules.push(r);
                save_rules(&st).map(|_| String::from("rule added\n"))
            }
            _ => Err(String::from("usage: policy list | allow|deny <verb> <what> to <who>[,<who>] | rm <n>")),
        };
        if r.is_ok() {
            audit_line(&mut st, "admin", &who, &alloc::format!("policy {}", line.trim()));
        }
        return r;
    }
    let st = lock_state();
    let mut t = String::new();
    for (i, r) in st.rules.iter().enumerate() {
        t.push_str(&alloc::format!("{i:>3}  {} {} {} to {}\n", if r.allow { "allow" } else { "deny" }, r.verb, r.what, r.who.join(",")));
    }
    if t.is_empty() {
        t.push_str("no rules: everything is open to every account, except ");
    } else {
        t.push_str("with no rule: open, except ");
    }
    t.push_str(&alloc::format!("{} (admins: everything)\n", CLOSED.join(", ")));
    Ok(t)
}

/// Up to `lines` lines of the audit trail ending `skip` lines before its end, oldest first,
/// as many as fit one reply (the command asks page by page): (lines, text).
/// The newest `lines` lines after skipping `skip`, oldest first, as many as fit a reply. With
/// a filter, only lines holding every one of its words (a name, an event, a path), from the
/// newest 256 KiB.
fn audit_tail(lines: usize, skip: usize, filter: &str) -> (usize, String) {
    let id = lock_state().audit_node;
    let s = local();
    let size = s.stat(id).map(|st| st.size).unwrap_or(0);
    let want = if filter.is_empty() { ((lines + skip) as u64 * 200).max(2048) } else { 256 << 10 };
    let take = size.min(want);
    let mut b = alloc::vec![0u8; take as usize];
    let n = s.read(prism_abi::store::NODE | id, size - take, &mut b).unwrap_or(0);
    b.truncate(n);
    let text = String::from_utf8_lossy(&b).into_owned();
    let words: Vec<&str> = filter.split_whitespace().collect();
    let all: Vec<&str> = text.lines().skip(if take < size { 1 } else { 0 }).filter(|l| words.iter().all(|w| l.contains(w))).collect();
    let end = all.len().saturating_sub(skip);
    let mut picked: Vec<&str> = Vec::new();
    let mut bytes = 0;
    for l in all[..end].iter().rev().take(lines) {
        // One reply holds about 900 bytes of text.
        if bytes + l.len() + 1 > 880 {
            break;
        }
        bytes += l.len() + 1;
        picked.push(l);
    }
    let mut out = String::new();
    for l in picked.iter().rev() {
        out.push_str(l);
        out.push('\n');
    }
    (picked.len(), out)
}

/// The first boot of the accounts: an `admin` (who takes over the old web token, if any),
/// the `admins` group with admin in it.
fn first_boot(st: &mut State) {
    if st.principals.iter().any(|p| p.name == "admin") {
        return;
    }
    let s = local();
    let mut admin = Principal { id: st.next_id(), kind: String::from("person"), name: String::from("admin"), tags: alloc::vec![String::from("role:admin")], ..Principal::default() };
    if let Err(e) = save(&mut admin) {
        dprintln!("authd: cannot record admin ({e})");
        return;
    }
    st.principals.push(admin);
    let _ = s.mkdir("/home/admin");
    let mut admins = Principal { id: st.next_id(), kind: String::from("group"), name: String::from("admins"), tags: alloc::vec![String::from("role:admin")], members: alloc::vec![String::from("admin")], ..Principal::default() };
    let _ = save(&mut admins);
    st.principals.push(admins);
    audit_line(st, "init", "system", "accounts created: admin (enroll with `user invite admin` or the setup page), admins");
}

fn main(_arg: u64) {
    // This node: its tag goes into every session id it issues.
    let (tag, name) = machine().me();
    let seed = gather_seed();
    {
        let mut st = lock_state();
        st.my_tag = tag;
        st.my_name = if name.is_empty() { String::from("?") } else { name.clone() };
        st.seed = seed;
        let (node, prev, size) = open_audit(&st.my_name.clone());
        st.audit_node = node;
        st.audit_prev = prev;
        st.audit_size = size;
        refresh(&mut st);
        first_boot(&mut st);
        let people = st.principals.iter().filter(|p| p.kind == "person").count();
        dprintln!("authd: {people} account(s), {} rule(s), audit trail node {}", st.rules.len(), st.audit_node);
        audit_line(&mut st, "boot", "system", "authd up");
    }
    thread::spawn(access_thread, 0).expect("access thread");
    // Other nodes confirm this node's sessions through the fabric (`auth@<node>`).
    if let Ok(c) = cap::copy(0, slots::ARG0, 0, Rights::SEND | Rights::GRANT | Rights::DERIVE) {
        let _ = ipc::Message::new(fabric::REGISTER).bytes(b"auth").cap(c).call(FABRIC);
    }

    let ep = slots::ARG0;
    let mut scratch = [0u8; 1024];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        // The caller's badge and everything in the request, before any other IPC.
        let caller = msg.badge();
        let label = msg.label();
        let (w0, w1) = (msg.word(0), msg.word(1));
        let at = match label {
            auth::CHECK | auth::KEY_REGISTER | auth::KEY_CHALLENGE | auth::KEY_SLOT => 1,
            auth::NOTE | auth::AUDIT => 2,
            _ => 0,
        };
        let n = if msg.len() > at { msg.bytes_at(at, &mut scratch) } else { 0 };
        let text = String::from_utf8_lossy(&scratch[..n]).into_owned();
        let reply = if let Some(r) = sessions::remote(caller, label, &text, w0) { r } else { match label {
            auth::LOGIN => {
                let mut f = text.splitn(3, '\n');
                let (name, token, how) = (f.next().unwrap_or("").trim(), f.next().unwrap_or("").trim(), f.next().unwrap_or("web").trim());
                let _ = (token, how);
                audit("deny", if name.is_empty() { "?" } else { name }, "login with a token (people log in with passkeys)");
                ipc::Message::new(1).bytes(b"there are no tokens: log in with your passkey in the web interface (an admin's `user invite` enrolls one)")
            }
            auth::GRANT => match sessions::grant(caller, &scratch[..n]) {
                Ok(code) => ipc::Message::new(0).bytes(code.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            auth::REDEEM => match sessions::redeem(caller, &scratch[..n]) {
                Ok((badge, secret)) => ipc::Message::new(0).word(badge).bytes(secret.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            auth::SESSION => match sessions::lookup(caller, text.trim()) {
                Ok((badge, name)) => ipc::Message::new(0).word(badge).bytes(name.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            auth::LOGOUT => {
                if caller == w0 || sessions::owns(caller, w0) {
                    let name = resolve(w0).map(|(n, _)| n).unwrap_or_default();
                    sessions::end(w0);
                    audit("logout", &name, "browser session and descendants ended");
                    ipc::Message::new(0)
                } else { ipc::Message::new(1).bytes(b"not your session") }
            }
            auth::CHECK => {
                let (verb, what) = text.trim().split_once(' ').unwrap_or((text.trim(), ""));
                // Only the services ask about someone else's badge.
                let badge = if auth::is_machine(caller) || (sessions::gate(caller) && sessions::owns(caller, w0)) { w0 } else { caller };
                let r = decide(badge, verb, what);
                match &r {
                    Ok(name) if matches!(verb, "run" | "use" | "admin" | "configure") && auth::principal_of(badge) != auth::P_SYSTEM => audit(verb, name, what),
                    Err(e) => audit("deny", &resolve(badge).map(|(n, _)| n).unwrap_or_else(|| alloc::format!("#{}", auth::principal_of(badge))), &alloc::format!("{verb} {what} ({e})")),
                    _ => {}
                }
                match r {
                    Ok(name) => ipc::Message::new(0).bytes(name.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            auth::WHOAMI => {
                let badge = if w0 != 0 && (auth::is_machine(caller) || w0 == caller) { w0 } else { caller };
                match resolve(badge) {
                    Some((name, tags)) => ipc::Message::new(0).word(auth::principal_of(badge) as u64).bytes(alloc::format!("{name}\t{}", tags.join(",")).as_bytes()),
                    None => ipc::Message::new(1).bytes(b"no such session"),
                }
            }
            auth::KEY_CHALLENGE => match if sessions::gate(caller) && (w0 == 0 || sessions::owns(caller, w0)) { key_challenge(w0, text.trim()) } else { Err(String::from("not a login service")) } {
                Ok((id, ch, name)) => {
                    let mut b = ch.to_vec();
                    b.extend_from_slice(name.as_bytes());
                    ipc::Message::new(0).word(id as u64).bytes(&b)
                }
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            auth::KEY_REGISTER => match if sessions::gate(caller) && (w0 == 0 || sessions::owns(caller, w0)) { key_register(w0, &scratch[..n]) } else { Err(String::from("not a login service")) } {
                Ok((badge, secret, t)) => ipc::Message::new(0).word(badge).bytes(alloc::format!("{secret}\n{t}").as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            auth::ROUTE => match decide(caller, if matches!(text.trim(), "" | "list") { "admin" } else { CONFIGURE }, "routes")
                .inspect_err(|e| deny_note(caller, &alloc::format!("route {} ({e})", text.lines().next().unwrap_or("").trim())))
                .and_then(|name| {
                let result = routes::command(text.trim());
                // The whole request (an `add` carries the route's fields on its own lines).
                let what: alloc::vec::Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
                let what: String = what.join("; ").chars().take(240).collect();
                audit(if result.is_ok() { "route" } else { "deny" }, &name, &alloc::format!("route {what}"));
                result
            }) {
                Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            auth::SERVICE => {
                // The name alone: a lookup (what an internal interface accepts), no update.
                let update = scratch[..n].contains(&0);
                let mut f = scratch[..n].split(|&b| b == 0).map(|x| String::from_utf8_lossy(x).into_owned());
                let (name, reads, writes, folders) = (f.next().unwrap_or_default(), f.next().unwrap_or_default(), f.next().unwrap_or_default(), f.next().unwrap_or_default());
                match if auth::is_machine(caller) { service_principal(name.trim(), &reads, &writes, &folders, update) } else { Err(String::from("only the machine runs workloads")) } {
                    Ok(b) => ipc::Message::new(0).word(b),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            auth::KEY_SLOT => match if sessions::gate(caller) && sessions::owns(caller, w0) { keyslots::key_slot(w0, &scratch[..n]) } else { Err(String::from("not a login service")) } {
                Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            auth::KEY_LOGIN => match if sessions::gate(caller) { key_login(&scratch[..n]) } else { Err(String::from("not a login service")) } {
                Ok((badge, secret)) => ipc::Message::new(0).word(badge).bytes(secret.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            // A person's own passkeys need no admin.
            auth::USER if matches!(text.split_whitespace().collect::<Vec<_>>().as_slice(), ["keys"] | ["unkey", _]) => match own_keys(caller, text.trim()) {
                Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            auth::USER => {
                let line = text.trim().to_string();
                // Looking (list, rows, sessions, keys <name>) and ending sessions (kick) are an
                // admin's; changing accounts is the console's.
                let reads = matches!(line.split_whitespace().collect::<Vec<_>>().as_slice(), [] | ["list"] | ["rows"] | ["sessions", ..] | ["keys", _] | ["kick", _]);
                let r = match decide(caller, if reads { "admin" } else { CONFIGURE }, "users") {
                    Ok(who) => user_op(&line, &who),
                    Err(e) => {
                        audit("deny", &resolve(caller).map(|(n, _)| n).unwrap_or_default(), &alloc::format!("user {} ({e})", line.split_whitespace().next().unwrap_or("")));
                        Err(e)
                    }
                };
                match r {
                    Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            auth::RULE => match rule_op(text.trim(), caller) {
                Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            auth::AUDIT => match decide(caller, "admin", "audit") {
                Ok(_) => {
                    let (n, text) = audit_tail(w0.clamp(1, 200) as usize, w1 as usize, text.trim());
                    ipc::Message::new(0).word(n as u64).bytes(text.as_bytes())
                }
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            auth::LIMITS => {
                let badge = if auth::is_machine(caller) { w0 } else { caller };
                let r = (|| {
                    let (_, tags) = resolve(badge)?;
                    if tags.iter().any(|t| t == "role:admin") {
                        return Some((0, 0));
                    }
                    let st = lock_state();
                    let p = st.by_id(auth::principal_of(badge))?;
                    Some((if p.memory == 0 { u64::MAX } else { p.memory }, p.procs))
                })();
                match r {
                    Some((mem, procs)) => ipc::Message::new(0).word(mem).word(procs),
                    None => ipc::Message::new(1).bytes(b"no such session"),
                }
            }
            // Always: nothing is open to a browser without a passkey session.
            auth::LOCKED => ipc::Message::new(0).word(1),
            auth::CLUSTER => match cluster_op(caller, text.trim()) {
                Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            auth::NOTE => {
                if auth::is_machine(caller) {
                    let name = resolve(w0).map(|(n, _)| n).unwrap_or_else(|| alloc::format!("#{}", auth::principal_of(w0)));
                    audit(if w1 != 0 { "allow" } else { "deny" }, &name, text.trim());
                }
                ipc::Message::new(0)
            }
            other => {
                dprintln!("authd: unknown request {other}");
                ipc::Message::new(u64::MAX)
            }
        }};
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}
