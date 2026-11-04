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
//!   that reach hardware or the machine itself (`service:gpu`, `service:svc`,
//!   `service:ramdisk`, `service:endpoint`, `service:login`), which need a rule. `admin`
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
//! - **Passkeys** (U4): a person logged in by token registers passkeys from the web
//!   interface; each is a line in their record (label, credential id, P-256 public key,
//!   counter, site). authd itself checks every registration and every passkey login
//!   (`webauthn`), against challenges it issued: webd only carries the browser's messages.
//!
//! authd trusts only records the machine owns: people cannot set these tags (casd keeps
//! them for the machine), and a node a person made is never taken for an account or rule.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, auth, fabric, slots};
use prism_rt::{cap, dprintln, ipc, sys, thread};
use prism_store::{Cluster, Store};
use spin::Mutex;

mod webauthn;

prism_rt::entry!(main);

const STORE: CapSlot = slots::ARG1;
const FABRIC: CapSlot = slots::ARG2;
/// The token file of the web interface before accounts existed (`web token`); its hash
/// becomes the `admin` account's token and the file goes.
const LEGACY_TOKEN: &str = "/etc/web.token";
/// Services a person's program gets only through a rule an admin wrote.
const CLOSED: [&str; 5] = ["service:gpu", "service:svc", "service:ramdisk", "service:endpoint", "service:login"];
/// Wrong tokens tolerated per name before a pause.
const FAIL_LIMIT: u32 = 5;
const FAIL_PAUSE_MS: u64 = 30_000;
/// How long a confirmation from another node's authd counts.
const REMOTE_TTL_MS: u64 = 10_000;

#[derive(Clone, Debug, Default)]
struct Principal {
    id: u32,
    kind: String,
    name: String,
    tags: Vec<String>,
    token: String,
    members: Vec<String>,
    /// MiB of memory on a node (0: the node's default for people; admins are unlimited).
    memory: u64,
    procs: u64,
    /// MiB and nodes the person may keep in each node's store (0: the store's default).
    store: u64,
    nodes: u64,
    passkeys: Vec<Passkey>,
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
            "id" => p.id = v.parse().ok()?,
            "kind" => p.kind = v.to_string(),
            "name" => p.name = v.to_string(),
            "tags" => p.tags = list(v),
            "token" => p.token = v.to_string(),
            "members" => p.members = list(v),
            "memory" => p.memory = v.parse().unwrap_or(0),
            "procs" => p.procs = v.parse().unwrap_or(0),
            "store" => p.store = v.parse().unwrap_or(0),
            "passkeys" => p.passkeys = v.split(';').filter_map(Passkey::parse).collect(),
            "nodes" => p.nodes = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    if p.name.is_empty() || p.id < auth::P_FIRST { None } else { Some(p) }
}

fn render(p: &Principal) -> String {
    alloc::format!(
        "id = {}\nkind = {}\nname = {}\ntags = {}\ntoken = {}\nmembers = {}\nmemory = {}\nprocs = {}\nstore = {}\nnodes = {}\npasskeys = {}\n",
        p.id,
        p.kind,
        p.name,
        p.tags.join(","),
        p.token,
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
    for id in m.find("principal").unwrap_or_default() {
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
    let (id, _) = local().put(&["principal", &tag, "history", "sync"], None, false, data.as_bytes()).map_err(|e| e.to_string())?;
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
    let mut ids = m.find("policy").unwrap_or_default();
    ids.retain(|&id| machine_owned(&m, id));
    ids.sort_unstable();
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
        match local().create(&["policy", "history", "sync"], None, false) {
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
        return None;
    }
    if auth::session_node(sid) != st.my_tag {
        drop(st);
        return confirm_remote(badge);
    }
    if !st.sessions.iter().any(|s| s.badge == badge) {
        return None;
    }
    refresh(&mut st);
    let p = st.by_id(auth::principal_of(badge))?.clone();
    Some((p.name.clone(), st.effective_tags(&p)))
}

fn covers(who: &str, tags: &[String]) -> bool {
    who == "*" || tags.iter().any(|t| t == who || who.strip_prefix("tag:").is_some_and(|w| w == t))
}

/// Ok(name) or Err(why).
fn decide(badge: u64, verb: &str, what: &str) -> Result<String, String> {
    let (name, tags) = resolve(badge).ok_or_else(|| String::from("no such session (log in again)"))?;
    let admin = tags.iter().any(|t| t == "role:admin");
    if verb == "admin" {
        return if admin { Ok(name) } else { Err(alloc::format!("{name} is not an admin")) };
    }
    if admin {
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
    if about.is_empty() && !CLOSED.contains(&what) {
        return Ok(name);
    }
    Err(alloc::format!("{name}: no rule allows {verb} {what}"))
}

// --- the access table (U2) -------------------------------------------------------------------

/// One line per person for casd (`store::ACCESS`).
fn access_text(st: &State) -> String {
    let mut out = String::new();
    for p in st.principals.iter().filter(|p| p.kind == "person") {
        let tags = st.effective_tags(p);
        let admin = tags.iter().any(|t| t == "role:admin");
        let mut names = alloc::vec![p.name.clone()];
        names.extend(tags.iter().filter_map(|t| t.strip_prefix("group:")).map(String::from));
        // read, read-deny, write, write-deny
        let mut lists: [Vec<String>; 4] = Default::default();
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
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            p.id,
            p.name,
            admin as u8,
            names.join(","),
            lists[0].join(","),
            lists[1].join(","),
            lists[2].join(","),
            lists[3].join(","),
            quota(p.store),
            quota(p.nodes)
        ));
    }
    out
}

/// Keeps this node's store told who is who (see the module text). Accounts and rules are
/// reloaded here without holding the state (the loads are calls to every node's store).
extern "C" fn access_thread(_: u64) -> ! {
    let ntf = ipc::notification_create().expect("access notification");
    let mut last = String::new();
    let mut sent_at = 0u64;
    let mut homes: Vec<String> = Vec::new();
    loop {
        let _ = ipc::timer_set(ntf, 2000, 1);
        let _ = ipc::wait(ntf);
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
        }
        let (text, people) = {
            let st = lock_state();
            (access_text(&st), st.principals.iter().filter(|p| p.kind == "person").map(|p| p.name.clone()).collect::<Vec<_>>())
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
        // Every person has a home on every node (empty until they keep something there).
        for name in people {
            if !homes.contains(&name) {
                let path = alloc::format!("/home/{name}");
                if local().resolve(&path).is_ok() || local().mkdir(&path).is_ok() {
                    homes.push(name);
                }
            }
        }
    }
}

// --- requests ----------------------------------------------------------------------------------

fn login(name: &str, token: &str, how: &str) -> Result<(u64, String), String> {
    let name = if name.is_empty() { "admin" } else { name };
    let now = sys::uptime_ms();
    let mut st = lock_state();
    if let Some((_, n, until)) = st.failures.iter().find(|(n, _, _)| n == name)
        && *n >= FAIL_LIMIT
        && now < *until
    {
        let wait = (*until - now) / 1000 + 1;
        audit_line(&mut st, "deny", name, &alloc::format!("login {how}: paused after {FAIL_LIMIT} wrong tokens"));
        return Err(alloc::format!("too many wrong tokens; try again in {wait} s"));
    }
    st.loaded_at = 0;
    refresh(&mut st);
    let ok = st.by_name(name).is_some_and(|p| p.kind == "person" && !p.token.is_empty() && p.token == token_hash(token));
    if !ok {
        match st.failures.iter_mut().find(|(n, _, _)| n == name) {
            Some(f) => {
                f.1 = if now >= f.2 && f.1 >= FAIL_LIMIT { 1 } else { f.1 + 1 };
                f.2 = now + FAIL_PAUSE_MS;
            }
            None => st.failures.push((String::from(name), 1, now + FAIL_PAUSE_MS)),
        }
        audit_line(&mut st, "deny", name, &alloc::format!("login {how}: wrong name or token"));
        return Err(String::from("wrong name or token"));
    }
    st.failures.retain(|(n, _, _)| n != name);
    let p = st.by_name(name).cloned().unwrap();
    Ok(open_session(&mut st, &p, how))
}

/// A new session for `p` (its badge and secret), in the audit trail.
fn open_session(st: &mut State, p: &Principal, how: &str) -> (u64, String) {
    let now = sys::uptime_ms();
    let sid = ((st.my_tag as u32) << 16) | (st.next_session & 0xffff);
    st.next_session = st.next_session.wrapping_add(1).max(1);
    let badge = auth::badge(p.id, sid);
    let secret = st.secret();
    st.sessions.retain(|s| s.badge != badge);
    st.sessions.push(Session { badge, principal: p.id, secret: secret.clone(), started: now, how: how.into() });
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

/// A challenge for a login (`badge` 0) or for the session `badge` to register a passkey.
fn key_challenge(badge: u64) -> Result<(u32, [u8; 32], String), String> {
    let (id, name) = if badge == 0 {
        (0, String::new())
    } else {
        let (name, _) = resolve(badge).ok_or("no such session (log in again)")?;
        if auth::principal_of(badge) < auth::P_FIRST {
            return Err(String::from("only people have passkeys"));
        }
        (auth::principal_of(badge), name)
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

fn key_register(badge: u64, raw: &[u8]) -> Result<String, String> {
    let (h, rest) = head(raw, 3).ok_or("malformed registration")?;
    let (cdj, att) = piece(rest, true).ok_or("malformed registration")?;
    let c = webauthn::client(cdj)?;
    let (name, _) = resolve(badge).ok_or("no such session (log in again)")?;
    let me = auth::principal_of(badge);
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
    let mut copy = p.clone();
    save(&mut copy)?;
    let uv = if cred.verified { "" } else { " (the authenticator did not verify the person)" };
    audit_line(&mut st, "passkey", &name, &alloc::format!("added {label} for {}{uv}", h[0]));
    Ok(alloc::format!("passkey {label} added for {}{uv}", h[0]))
}

fn key_login(raw: &[u8]) -> Result<(u64, String), String> {
    let (h, rest) = head(raw, 3).ok_or("malformed login")?;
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
                    if p.token.is_empty() {
                        x.push(String::from("no token: cannot log in"));
                    }
                    x.join(", ")
                };
                t.push_str(&alloc::format!("{:<4} {:<7} {:<14} {:<28} {extra}\n", p.id, p.kind, p.name, p.tags.join(",")));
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
                save(&mut p)?;
                if !group {
                    let _ = local().mkdir(&alloc::format!("/home/{name}"));
                }
                let kind = p.kind.clone();
                st.principals.push(p);
                Ok(alloc::format!("{kind} {name} added{}\n", if group { "" } else { "; `user token` lets them log in, `store cat readme` welcomes them" }))
            }
        }
        ["del", name] => {
            let Some(i) = st.principals.iter().position(|p| p.name == *name) else { return Err(String::from("no such account")) };
            if *name == "admin" {
                return Err(String::from("admin stays (it is how the machine is recovered)"));
            }
            let p = st.principals.remove(i);
            let _ = machine().delete(p.node);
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
        ["token", name, secret] if *secret != "off" => {
            if secret.len() < 8 {
                return Err(String::from("a token needs at least 8 characters"));
            }
            let h = token_hash(secret);
            let Some(p) = st.principals.iter_mut().find(|p| p.name == *name && p.kind == "person") else { return Err(String::from("no such person")) };
            p.token = h;
            let mut p = p.clone();
            save(&mut p)?;
            Ok(alloc::format!("{name} can log in with the token\n"))
        }
        ["token", name, "off"] | ["untoken", name] => {
            let Some(p) = st.principals.iter_mut().find(|p| p.name == *name) else { return Err(String::from("no such person")) };
            p.token.clear();
            let mut p = p.clone();
            save(&mut p)?;
            Ok(alloc::format!("{name} cannot log in until a token is set\n"))
        }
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
            let Some(id) = st.by_name(name).map(|p| p.id) else { return Err(String::from("no such account")) };
            let before = st.sessions.len();
            st.sessions.retain(|s| s.principal != id);
            Ok(alloc::format!("{} session(s) ended\n", before - st.sessions.len()))
        }
        _ => Err(String::from(
            "usage: user list | sessions | add <name> [group] [tag...] | del <name> | token <name> <secret>|off\n\
             \x20      | tag <name> +tag|-tag... | join|leave <name> <group> | limit <name> memory|procs|store|nodes <n> | keys <name> | unkey <name> <n> | kick <name>",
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
        let who = decide(badge, "admin", "policy")?;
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
    let mut token = String::new();
    if let Ok(Some(data)) = s.read_path(LEGACY_TOKEN) {
        let t = String::from_utf8_lossy(&data).trim().to_lowercase();
        if t.len() == 64 {
            token = t;
        }
        if let Ok(id) = s.node(LEGACY_TOKEN) {
            let _ = s.delete(id);
        }
    }
    let had_token = !token.is_empty();
    let mut admin = Principal { id: st.next_id(), kind: String::from("person"), name: String::from("admin"), tags: alloc::vec![String::from("role:admin")], token, ..Principal::default() };
    if let Err(e) = save(&mut admin) {
        dprintln!("authd: cannot record admin ({e})");
        return;
    }
    st.principals.push(admin);
    let _ = s.mkdir("/home/admin");
    let mut admins = Principal { id: st.next_id(), kind: String::from("group"), name: String::from("admins"), tags: alloc::vec![String::from("role:admin")], members: alloc::vec![String::from("admin")], ..Principal::default() };
    let _ = save(&mut admins);
    st.principals.push(admins);
    audit_line(st, "init", "system", &alloc::format!("accounts created: admin{}, admins", if had_token { " (with the web token)" } else { "" }));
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
            auth::CHECK | auth::KEY_REGISTER => 1,
            auth::NOTE | auth::AUDIT => 2,
            _ => 0,
        };
        let n = if msg.len() > at { msg.bytes_at(at, &mut scratch) } else { 0 };
        let text = String::from_utf8_lossy(&scratch[..n]).into_owned();
        let reply = match label {
            auth::LOGIN => {
                let mut f = text.splitn(3, '\n');
                let (name, token, how) = (f.next().unwrap_or("").trim(), f.next().unwrap_or("").trim(), f.next().unwrap_or("web").trim());
                // Only the login services may open sessions: they hold the machine's badge.
                let r = if auth::is_machine(caller) { login(name, token, how) } else { Err(String::from("not a login service")) };
                match r {
                    Ok((badge, secret)) => ipc::Message::new(0).word(badge).bytes(secret.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            auth::SESSION => {
                let secret = text.trim();
                let st = lock_state();
                let found = (!secret.is_empty() && auth::is_machine(caller))
                    .then(|| st.sessions.iter().find(|s| s.secret == secret).map(|s| (s.badge, st.by_id(s.principal).map(|p| p.name.clone()).unwrap_or_default())))
                    .flatten();
                match found {
                    Some((badge, name)) => ipc::Message::new(0).word(badge).bytes(name.as_bytes()),
                    None => ipc::Message::new(1).bytes(b"no such session"),
                }
            }
            auth::LOGOUT => {
                // A session may end itself; the machine may end any.
                let badge = w0;
                if auth::is_machine(caller) || caller == badge {
                    let name = resolve(badge).map(|(n, _)| n).unwrap_or_default();
                    let mut st = lock_state();
                    let before = st.sessions.len();
                    st.sessions.retain(|s| s.badge != badge);
                    if st.sessions.len() < before {
                        audit_line(&mut st, "logout", &name, &alloc::format!("session {:#x}", auth::session_of(badge)));
                    }
                    ipc::Message::new(0)
                } else {
                    ipc::Message::new(1).bytes(b"not your session")
                }
            }
            auth::CHECK => {
                let (verb, what) = text.trim().split_once(' ').unwrap_or((text.trim(), ""));
                // Only the services ask about someone else's badge.
                let badge = if auth::is_machine(caller) { w0 } else { caller };
                let r = decide(badge, verb, what);
                match &r {
                    Ok(name) if matches!(verb, "run" | "use" | "admin") && auth::principal_of(badge) != auth::P_SYSTEM => audit(verb, name, what),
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
            auth::KEY_CHALLENGE => match if auth::is_machine(caller) { key_challenge(w0) } else { Err(String::from("not a login service")) } {
                Ok((id, ch, name)) => {
                    let mut b = ch.to_vec();
                    b.extend_from_slice(name.as_bytes());
                    ipc::Message::new(0).word(id as u64).bytes(&b)
                }
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            auth::KEY_REGISTER => match if auth::is_machine(caller) { key_register(w0, &scratch[..n]) } else { Err(String::from("not a login service")) } {
                Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            auth::KEY_LOGIN => match if auth::is_machine(caller) { key_login(&scratch[..n]) } else { Err(String::from("not a login service")) } {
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
                let r = match decide(caller, "admin", "users") {
                    Ok(who) => user_op(&line, &who),
                    Err(e) => {
                        audit("deny", &resolve(caller).map(|(n, _)| n).unwrap_or_default(), &alloc::format!("user {}", line.split_whitespace().next().unwrap_or("")));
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
            auth::LOCKED => {
                let mut st = lock_state();
                refresh(&mut st);
                let locked = st.principals.iter().any(|p| p.kind == "person" && !p.token.is_empty());
                ipc::Message::new(0).word(locked as u64)
            }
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
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}
