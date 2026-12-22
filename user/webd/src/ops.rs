//! Requests from a browser tab, one text frame each: `id<TAB>op<TAB>args`. Replies are text
//! frames `id<TAB>kind<TAB>payload` (`ok`, `rows` as TSV lines, `started`, `done`, `err`)
//! and, for program output, binary frames `[id as u32 LE][bytes]`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, fabric, pkg, procd, slots};
use prism_rt::{cap, ipc};
use prism_store::{Cluster, Entry, hex};

use crate::http::OP_TEXT;
use crate::{BIT_EXIT, OWN_PROCD, SHARED, Session, c_fabric, c_pkgd, c_procd, c_store, c_svc};

/// The machine's store: this node's casd first, the others through the fabric.
fn st() -> Cluster {
    Cluster::new(c_store(), c_fabric())
}

fn se(e: prism_store::Error) -> String {
    e.msg
}

type Frames = Vec<(u8, Vec<u8>)>;

fn errtext(r: &ipc::Reply) -> String {
    let mut b = [0u8; 400];
    let n = r.bytes_at(0, &mut b);
    let t = String::from_utf8_lossy(&b[..n]).into_owned();
    if t.is_empty() { alloc::format!("error {}", r.label()) } else { t }
}

/// A call whose reply is text at data[0].
fn text_call(m: ipc::Message<'static>, ep: CapSlot) -> Result<String, String> {
    let r = m.call(ep).map_err(|e| alloc::format!("{e:?}"))?;
    if r.label() != 0 {
        return Err(errtext(&r));
    }
    let mut b = [0u8; 936];
    let n = r.bytes_at(0, &mut b);
    Ok(String::from_utf8_lossy(&b[..n]).into_owned())
}

/// Space separated lines to TSV rows.
fn tsv(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        out.push_str(&line.split_whitespace().collect::<Vec<_>>().join("\t"));
        out.push('\n');
    }
    out
}

/// This node's name, asked of fabricd until it has one, then remembered.
pub fn self_node() -> String {
    let cached = SHARED.lock().node.clone();
    if !cached.is_empty() {
        return cached;
    }
    let Ok(r) = ipc::Message::new(fabric::SELF).call(c_fabric()) else { return String::new() };
    let mut b = [0u8; 128];
    let n = r.bytes_at(1 + fabric::NODE_WORDS, &mut b);
    let name = String::from_utf8_lossy(b[..n].split(|&c| c == 0).next().unwrap_or(b"")).into_owned();
    if !name.is_empty() {
        SHARED.lock().node = name.clone();
    }
    name
}

/// (name, the other 8 node words, features) per node, this node first.
fn nodes() -> Vec<(String, [u64; 8], String)> {
    let mut out = Vec::new();
    let Ok(r) = ipc::Message::new(fabric::NODES).call(c_fabric()) else { return out };
    let n = r.word(0) as usize;
    let mut names = [0u8; 936];
    let len = r.bytes_at(1 + n * fabric::NODE_WORDS, &mut names);
    let mut it = names[..len].split(|&b| b == 0);
    for i in 0..n {
        let name = String::from_utf8_lossy(it.next().unwrap_or(b"?")).into_owned();
        let features = String::from_utf8_lossy(it.next().unwrap_or(b"")).into_owned();
        let mut w = [0u64; 8];
        for (k, x) in w.iter_mut().enumerate() {
            *x = r.word(1 + i * fabric::NODE_WORDS + 1 + k);
        }
        out.push((name, w, features));
    }
    out
}

/// procd of `node`: ours, or a proxy we own.
fn procd_for(node: &str) -> Option<(CapSlot, bool)> {
    if node == self_node() {
        return Some((c_procd(), false));
    }
    let q = alloc::format!("procd@{node}");
    let r = ipc::Message::new(fabric::LOOKUP).bytes(q.as_bytes()).call(c_fabric()).ok()?;
    if r.label() != 0 {
        return None;
    }
    r.caps().first().map(|&c| (c, true))
}

/// A file of the web interface by its boot-image name (`ui/app.wasm`): the store's
/// installed `ui:<file>` node, which a `ui` package may have replaced.
pub fn package_file(name: &str) -> Option<Vec<u8>> {
    let (prefix, rest, _) = prism_store::identity(name);
    st().local.installed_bytes(&alloc::format!("{prefix}{rest}")).ok().flatten()
}

/// What the browser hears when it asks to change the system's configuration.
const CONSOLE_ONLY: &str = "system config can only be changed at the console (pkg, user, policy, net, route, cluster, svc)";

fn reply(id: &str, kind: &str, payload: &str) -> Frames {
    alloc::vec![(OP_TEXT, alloc::format!("{id}\t{kind}\t{payload}").into_bytes())]
}

pub fn handle(conn: usize, text: &str) -> Frames {
    let mut parts = text.splitn(3, '\t');
    let id = parts.next().unwrap_or("0");
    let op = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("");
    let r: Result<(&str, String), String> = match op {
        "run" => run(conn, id.parse().unwrap_or(0), rest).map(|s| match s.strip_prefix("workload\t") {
            Some(t) => ("ok", t.to_string()),
            None => ("started", s),
        }),
        "stdin" => stdin(conn, rest).map(|_| ("ok", String::new())),
        "ps" => ps().map(|s| ("rows", s)),
        "nodes" => Ok(("rows", node_rows())),
        "pkgs" => text_call(ipc::Message::new(pkg::LIST), c_pkgd()).map(|t| ("rows", tsv(&t))),
        "services" => text_call(ipc::Message::new(prism_abi::svc::LIST), c_svc()).map(|t| ("rows", tsv(&t))),
        "find" => find_rows(rest).map(|s| ("rows", s)),
        "tag" => tag_op(rest, true).map(|_| ("ok", String::new())),
        "untag" => tag_op(rest, false).map(|_| ("ok", String::new())),
        "ls" => ls(rest).map(|s| ("rows", s)),
        "cat" => cat(rest).map(|s| ("ok", s)),
        "fsinfo" => fsinfo().map(|s| ("ok", s)),
        "kill" => kill(rest).map(|_| ("ok", String::new())),
        // Packages and accounts are the system's configuration: changed at the machine's
        // console only (minimal-base proposal Section 4). The browser shows them.
        "pkg" | "useradd" | "invite" | "userdel" => Err(String::from(CONSOLE_ONLY)),
        "mkdir" => st().mkdir(rest).map(|_| ("ok", String::new())).map_err(se),
        "rm" => remove(rest).map(|_| ("ok", String::new())),
        "rmdir" => st().rmdir(rest).map(|_| ("ok", String::new())).map_err(se),
        "write" => write(rest).map(|_| ("ok", String::new())),
        "whoami" => Ok(("ok", alloc::format!("{}\t{}", self_node(), crate::caller_name()))),
        "audit" => audit_rows(rest).map(|s| ("rows", s)),
        "users" => user_call("rows").map(|s| ("rows", s)),
        "usage" => usage_text().map(|s| ("ok", s)),
        "zfs-pools" => zfs_pools().map(|s| ("rows", s)),
        "zfs-takeover" => zfs_takeover(rest).map(|s| ("ok", s)),
        _ => Err(alloc::format!("unknown op {op}")),
    };
    match r {
        Ok((kind, payload)) => reply(id, kind, &payload),
        Err(e) => reply(id, "err", &e),
    }
}

/// Start a program with a console badged `id`; "pid\tnode".
fn run(conn: usize, id: u64, line: &str) -> Result<String, String> {
    let mut words: Vec<&str> = line.split_whitespace().collect();
    let hint = match words.last() {
        Some(w) if w.starts_with('@') && words.len() > 1 => words.pop().map(|w| &w[1..]).unwrap_or(""),
        _ => "",
    };
    let program = *words.first().ok_or("empty command")?;
    let args = words[1..].join(" ");
    // procd's request is the fields joined by NULs: a command line holds none (nor any other
    // control character), so it cannot add a field (review D3).
    if line.chars().any(|c| c.is_control() && c != '\t') {
        return Err(String::from("a command line with a control character"));
    }
    let badge = {
        let mut sh = SHARED.lock();
        let b = sh.next_console;
        sh.next_console += 1;
        b
    };
    let con = cap::mint(0, slots::ARG0, 0, Rights::SEND, badge).map_err(|e| alloc::format!("console cap: {e:?}"))?;
    let blob = alloc::format!("{program}\0{args}\0\0{hint}\0");
    let r = ipc::Message::new(procd::RUN).bytes(blob.as_bytes()).cap(con).call(c_procd());
    let _ = cap::delete(con);
    let r = r.map_err(|e| alloc::format!("procd: {e:?}"))?;
    if r.label() != 0 {
        let t = errtext(&r);
        return Err(if t.contains("not installed") { alloc::format!("{program}: unknown command") } else { t });
    }
    let pid = r.word(0);
    let mut b = [0u8; 300];
    let n = r.bytes_at(2, &mut b);
    let text = String::from_utf8_lossy(&b[..n]).into_owned();
    if r.word(1) == procd::RUN_WORKLOAD {
        // The machine starts it; nothing to stream here.
        return Ok(alloc::format!("workload\t{text}"));
    }
    let node = text;
    // Exit notification from the procd that owns the process.
    let (pep, owned) = procd_for(&node).unwrap_or((c_procd(), false));
    let ntf = SHARED.lock().net_ntf;
    if let Ok(c) = cap::copy(0, ntf, 0, Rights::SEND) {
        let _ = ipc::Message::new(procd::SUBSCRIBE).word(pid).word(BIT_EXIT).cap(c).call(pep);
        let _ = cap::delete(c);
    }
    SHARED.lock().sessions.push(Session {
        id,
        badge,
        conn,
        pid,
        node: node.clone(),
        procd: if owned { Some(pep) } else { None },
        out: Vec::new(),
        input: Default::default(),
        subs: Vec::new(),
        done: false,
    });
    Ok(alloc::format!("{pid}\t{node}"))
}

/// Is `pid` still running according to its procd? (Finished commands stay listed for a
/// while with their final state.)
fn running(pep: CapSlot, pid: u64) -> bool {
    let Ok(r) = ipc::Message::new(procd::LIST).call(pep) else { return false };
    if r.label() != 0 {
        return false;
    }
    let n = r.word(0) as usize;
    (0..n).any(|i| r.word(1 + 4 * i) == pid && r.word(2 + 4 * i) == procd::STATE_RUNNING)
}

/// Mark sessions whose program is no longer running as done.
pub fn check_exits() {
    let live: Vec<(u64, u64, CapSlot)> = SHARED.lock().sessions.iter().filter(|s| !s.done).map(|s| (s.badge, s.pid, s.procd.unwrap_or(OWN_PROCD))).collect();
    for (badge, pid, pep) in live {
        let gone = !running(pep, pid);
        if gone {
            let mut sh = SHARED.lock();
            if let Some(s) = sh.sessions.iter_mut().find(|s| s.badge == badge) {
                s.done = true;
            }
        }
    }
}

/// Drop what a finished or abandoned session held.
pub fn release(s: Session) {
    for c in s.subs {
        let _ = cap::delete(c);
    }
    if let Some(p) = s.procd {
        let _ = cap::delete(p);
    }
}

/// "id\ttext": a line of input for a running program this connection started.
fn stdin(conn: usize, rest: &str) -> Result<(), String> {
    let (id, text) = rest.split_once('\t').ok_or("expected id and text")?;
    let id: u64 = id.parse().map_err(|_| "bad id")?;
    let mut sh = SHARED.lock();
    let s = sh.sessions.iter_mut().find(|s| s.id == id && s.conn == conn && !s.done).ok_or("no such program")?;
    s.input.extend(text.bytes());
    s.input.push_back(b'\r');
    let subs = s.subs.clone();
    drop(sh);
    for c in subs {
        let _ = ipc::signal(c, 1);
    }
    Ok(())
}

/// Every node's processes: node, pid, state, threads, cpu_ms, label, reason.
fn ps() -> Result<String, String> {
    let mut out = String::new();
    for (node, _, _) in nodes() {
        let Some((ep, owned)) = procd_for(&node) else { continue };
        if let Ok(r) = ipc::Message::new(procd::LIST).call(ep)
            && r.label() == 0
        {
            let n = r.word(0) as usize;
            let mut b = [0u8; prism_abi::IPC_DATA_BYTES];
            let len = r.bytes_at(1 + 4 * n, &mut b);
            let mut names = b[..len].split(|&c| c == 0);
            for i in 0..n {
                let w = |k: usize| r.word(1 + 4 * i + k);
                let state = match w(1) {
                    procd::STATE_RUNNING => "running",
                    procd::STATE_EXITED => "exited",
                    procd::STATE_KILLED => "killed",
                    procd::STATE_MOVED => "moved",
                    _ => "?",
                };
                let label = String::from_utf8_lossy(names.next().unwrap_or(b"?")).into_owned();
                let reason = String::from_utf8_lossy(names.next().unwrap_or(b"")).into_owned();
                let user = String::from_utf8_lossy(names.next().unwrap_or(b"")).into_owned();
                out.push_str(&alloc::format!("{node}\t{}\t{state}\t{}\t{}\t{label}\t{user}\t{reason}\n", w(0), w(2), w(3)));
            }
        }
        if owned {
            let _ = cap::delete(ep);
        }
    }
    Ok(out)
}

fn ipv4(v: u64) -> String {
    alloc::format!("{}.{}.{}.{}", (v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255)
}

/// name, ipv4, rtt_us, uptime_ms, free_mib, cpus, cpu_pct, runq, features.
fn node_rows() -> String {
    let mut out = String::new();
    for (name, w, features) in nodes() {
        let rtt = if w[1] == u64::MAX { String::from("-") } else { alloc::format!("{}", w[1]) };
        out.push_str(&alloc::format!("{name}\t{}\t{rtt}\t{}\t{}\t{}\t{}\t{}\t{features}\n", ipv4(w[0]), w[2], w[4], w[5], w[6], w[7]));
    }
    out
}

/// 1 when the web interface hides an entry until "Show system files" (the rule is
/// `prism_abi::store::hidden_file` / `system_folder`), else 0.
fn sys_flag(hidden: bool) -> char {
    if hidden { '1' } else { '0' }
}

/// The row of one node: id, size, name (its alias, or `#id`), tags (comma separated),
/// version, digest, owner, system (1/0).
fn node_row(s: &Cluster, id: u64) -> Option<String> {
    let stat = s.stat(id).ok()?;
    let label = s.label(id);
    let name = stat.aliases.first().cloned().unwrap_or_else(|| label.clone());
    let tags: Vec<&str> = stat.tags.iter().map(|t| t.as_str()).filter(|t| !t.starts_with("version:")).collect();
    let system = prism_abi::store::hidden_file(&stat.tags, &stat.owner_name, !stat.aliases.is_empty());
    Some(alloc::format!(
        "{label}\t{}\t{name}\t{}\t{}\t{}\t{}\t{}\n",
        stat.size,
        tags.join(","),
        stat.tag_value("version").unwrap_or(""),
        stat.digest.map(|d| hex(&d)).unwrap_or_default(),
        stat.owner_name,
        sys_flag(system)
    ))
}

/// The ZFS pools on this machine's disks, for an admin's Storage page: init asks authd
/// whether the session's badge may (`svc::ZFS_POOLS`), and the share service reads the
/// labels. Rows: name, GUID, the host in the labels, newest transaction group, when that
/// was written (seconds since 1970), `exported` | `ours` | `in-use`.
fn zfs_pools() -> Result<String, String> {
    session_only()?;
    text_call(ipc::Message::new(prism_abi::svc::ZFS_POOLS), c_svc())
}

/// An admin says the host that left a pool in use is gone: `<guid> <txg> <host>`, the last
/// two as the page showed them (docs/proposals/2026-12-22-zfs-takeover.md). Who says it
/// is the badge of the session's own capability to init: nothing here names anybody.
fn zfs_takeover(rest: &str) -> Result<String, String> {
    session_only()?;
    let mut words = rest.split_whitespace();
    let number = |t: &str| t.strip_prefix("0x").map_or_else(|| t.parse::<u64>().ok(), |h| u64::from_str_radix(h, 16).ok());
    let (Some(guid), Some(txg), Some(host), None) = (words.next().and_then(number), words.next().and_then(number), words.next(), words.next()) else {
        return Err(String::from("zfs-takeover <pool guid> <transaction group> <host name in its labels>"));
    };
    text_call(ipc::Message::new(prism_abi::svc::ZFS_TAKEOVER).word(guid).word(txg).bytes(host.as_bytes()), c_svc())
}

/// Not for a request that acts as the machine (webd's own capabilities carry no badge,
/// and init asks nobody about those).
fn session_only() -> Result<(), String> {
    if crate::caller_badge() == 0 { Err(String::from("not allowed: sign in as an admin")) } else { Ok(()) }
}

/// The account list for an admin's browser (authd's `user rows`): webd holds the machine's
/// authd capability, so it checks the person first. Only reading: account changes are
/// the console's.
fn user_call(line: &str) -> Result<String, String> {
    prism_rt::auth::require(crate::AUTHD, crate::caller_badge(), "admin", "users")?;
    let r = ipc::Message::new(prism_abi::auth::USER).bytes(line.as_bytes()).call(crate::AUTHD).map_err(|e| alloc::format!("authd: {e:?}"))?;
    let mut b = [0u8; prism_abi::IPC_DATA_BYTES];
    let n = r.bytes_at(0, &mut b);
    let t = String::from_utf8_lossy(&b[..n]).into_owned();
    if r.label() == 0 { Ok(t) } else { Err(t) }
}

/// The newest lines of the audit trail (admins only), newest first: time, node, event, who,
/// detail. `rest` = words every line must hold.
fn audit_rows(rest: &str) -> Result<String, String> {
    prism_rt::auth::require(crate::AUTHD, crate::caller_badge(), "admin", "audit")?;
    let mut lines: Vec<String> = Vec::new();
    let want = 200u64;
    while (lines.len() as u64) < want {
        let r = ipc::Message::new(prism_abi::auth::AUDIT).word(want - lines.len() as u64).word(lines.len() as u64).bytes(rest.trim().as_bytes()).call(crate::AUTHD).map_err(|e| alloc::format!("authd: {e:?}"))?;
        if r.label() != 0 {
            return Err(errtext(&r));
        }
        let n = r.word(0);
        let mut b = [0u8; prism_abi::IPC_DATA_BYTES];
        let k = r.bytes_at(1, &mut b);
        if n == 0 {
            break;
        }
        // Each page is oldest first; pages come newest first.
        let page: Vec<String> = String::from_utf8_lossy(&b[..k]).lines().map(String::from).collect();
        lines.extend(page.into_iter().rev());
    }
    let mut out = String::new();
    for l in lines {
        let mut w = l.split_whitespace();
        let (date, time, node, event, who) = (w.next().unwrap_or(""), w.next().unwrap_or(""), w.next().unwrap_or(""), w.next().unwrap_or(""), w.next().unwrap_or(""));
        let detail: Vec<&str> = w.collect();
        out.push_str(&alloc::format!("{date} {time}\t{node}\t{event}\t{who}\t{}\n", detail.join(" ").replace('\t', " ")));
    }
    Ok(out)
}

fn human(n: u64) -> String {
    match n {
        u64::MAX => String::from("no limit"),
        n if n >= 1 << 30 => alloc::format!("{:.1} GiB", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => alloc::format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => alloc::format!("{} KiB", n >> 10),
        n => alloc::format!("{n} B"),
    }
}

/// What the caller keeps in this node's store, against its quota.
fn usage_text() -> Result<String, String> {
    let [b, qb, n, qn, _] = prism_store::Store(c_store()).usage().map_err(se)?;
    Ok(if qb == u64::MAX {
        alloc::format!("{} in {n} files here", human(b))
    } else {
        alloc::format!("{} of {} in {n} of {qn} files here", human(b), human(qb))
    })
}

/// Nodes matching a tag query (empty = all), as rows (see `node_row`).
fn find_rows(query: &str) -> Result<String, String> {
    let s = st();
    let mut out = String::new();
    for id in s.find(query.trim()).map_err(se)? {
        if let Some(r) = node_row(&s, id) {
            out.push_str(&r);
        }
    }
    Ok(out)
}

/// "id\ttag"
fn tag_op(rest: &str, add: bool) -> Result<(), String> {
    let (id, tag) = rest.split_once('\t').ok_or("expected id and tag")?;
    let id: u64 = id.trim().trim_start_matches('#').parse().map_err(|_| "bad node id")?;
    if add { st().tag(id, tag.trim()) } else { st().untag(id, tag.trim()) }.map_err(se)
}

/// Deletes the node at a path (its content, tags and every alias).
fn remove(path: &str) -> Result<(), String> {
    let s = st();
    let id = s.node(path).map_err(se)?;
    s.delete(id).map_err(se)
}

/// Folder entries: kind (d/f), size, name, node id, tags, owner, system (1/0).
fn ls(path: &str) -> Result<String, String> {
    let path = if path.is_empty() { "/" } else { path };
    let s = st();
    let mut out = String::new();
    for e in s.list(path).map_err(se)? {
        let (tags, owner, system) = if e.folder {
            let full = if path.ends_with('/') { alloc::format!("{path}{}", e.name) } else { alloc::format!("{path}/{}", e.name) };
            (String::new(), String::new(), prism_abi::store::system_folder(&full))
        } else {
            s.stat(e.id).map(|st| (st.tags.join(","), st.owner_name.clone(), prism_abi::store::hidden_file(&st.tags, &st.owner_name, true))).unwrap_or_default()
        };
        out.push_str(&alloc::format!("{}\t{}\t{}\t{}\t{tags}\t{owner}\t{}\n", if e.folder { 'd' } else { 'f' }, e.size, e.name, if e.folder { 0 } else { e.id }, sys_flag(system)));
    }
    Ok(out)
}

/// The first 256 KiB of a node (by path, `#id` or `@digest`) as text.
fn cat(target: &str) -> Result<String, String> {
    let s = st();
    let id = s.node(target).map_err(se)?;
    let mut data = alloc::vec![0u8; (s.resolve(target).map_err(se)?.size as usize).min(256 << 10)];
    let n = s.read(prism_store::NODE | id, 0, &mut data).map_err(se)?;
    data.truncate(n);
    Ok(String::from_utf8_lossy(&data).into_owned())
}

/// Pool totals: generation, metadata pages used/total, segments used/total, segment bytes.
fn fsinfo() -> Result<String, String> {
    let i = st().info().map_err(se)?;
    Ok(alloc::format!("{}\t{}\t{}\t{}\t{}\t{}", i[0], i[1], i[2], i[3], i[4], i[5]))
}

/// "node\tpid"
fn kill(rest: &str) -> Result<(), String> {
    let (node, pid) = rest.split_once('\t').ok_or("expected node and pid")?;
    let pid: u64 = pid.trim().parse().map_err(|_| "bad pid")?;
    let (ep, owned) = procd_for(node.trim()).ok_or("node not found")?;
    let r = ipc::Message::new(procd::KILL).word(pid).call(ep).map_err(|e| alloc::format!("{e:?}"));
    if owned {
        let _ = cap::delete(ep);
    }
    let r = r?;
    if r.label() != 0 { Err(String::from("no such process")) } else { Ok(()) }
}

/// "path\ttext": replace a file's contents (a new node when there is none).
fn write(rest: &str) -> Result<(), String> {
    let (path, text) = rest.split_once('\t').ok_or("expected path and text")?;
    st().write_path(path, &[], text.as_bytes()).map(|_| ()).map_err(se)
}

// --- transfers ---------------------------------------------------------------------------------------

/// Open a node for download (by path, `#id` or `@digest`): (node id, size, file name).
pub fn open_file(target: &str) -> Result<(u64, u64, String), String> {
    if target.is_empty() {
        return Err(String::from("no path"));
    }
    let s = st();
    let r = s.resolve(target).map_err(se)?;
    let Entry::Node(id) = r.entry else { return Err(String::from("is a folder")) };
    let name = match target.rsplit('/').next() {
        Some(n) if target.starts_with('/') && !n.is_empty() => n.to_string(),
        _ => s.stat(id).ok().and_then(|st| st.aliases.first().and_then(|a| a.rsplit('/').next()).map(String::from)).unwrap_or_else(|| alloc::format!("node-{id}.bin")),
    };
    Ok((id, r.size, name))
}

/// A node by id or digest prefix, for download.
pub fn open_object(id: &str) -> Result<(u64, u64, String), String> {
    let t = if id.starts_with('#') || id.starts_with('@') || id.starts_with('/') { String::from(id) } else { alloc::format!("@{id}") };
    open_file(&t)
}

/// The node an upload to `path` writes: the one there (emptied), or a new one.
pub fn create_file(path: &str) -> Result<u64, String> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(String::from("expected an absolute path"));
    }
    let s = st();
    match s.resolve(path) {
        Ok(r) => match r.entry {
            Entry::Node(id) => s.truncate(prism_store::NODE | id, 0).map(|_| id).map_err(se),
            Entry::Folder(_) => Err(String::from("is a folder")),
        },
        Err(e) if e.not_found() => s.create(&[], Some(path), false).map_err(se),
        Err(e) => Err(se(e)),
    }
}

/// A new tagged node for an upload into the store; filed under `~/models` for models, else
/// `~/objects` (a person's home; the root for the machine). The alias is only for people.
pub fn begin_object(name: &str, tags: &str) -> Result<u64, String> {
    if name.is_empty() {
        return Err(String::from("expected a name"));
    }
    let tags: Vec<&str> = tags.split(',').map(|t| t.trim()).filter(|t| !t.is_empty()).collect();
    let tags = if tags.is_empty() { alloc::vec!["file"] } else { tags };
    let dir = if tags.contains(&"model") { "~/models" } else { "~/objects" };
    st().create(&tags, Some(&alloc::format!("{dir}/{name}")), true).map_err(se)
}

/// A finished upload: durable now (the end of a streamed write), and its digest (hex).
pub fn digest_of(id: u64) -> String {
    let s = st();
    let _ = s.fsync(prism_store::NODE | id);
    s.digest(id).map(|d| hex(&d)).unwrap_or_default()
}

/// Drops the node of an upload that did not complete.
pub fn discard(id: u64) {
    let _ = st().delete(id);
}
