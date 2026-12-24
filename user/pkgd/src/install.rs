//! Package groups and install manifests (minimal-base proposal, Sections 2 and 3).
//!
//! A group (`prism_install::packages`: linux, gpu, busybox, ...) is installed when every
//! file it needs is on the boot media (bundled) or installed in the store; what is missing
//! comes from the repository, one repository package per program. Then init starts the
//! optional services it brings (`svc start`).
//!
//! An install manifest names groups and once-per-machine configuration. pkgd applies the
//! host's (fw_cfg `opt/prism/install`, handed over by init) or else the boot media's
//! (`etc/install.toml`) once its store is open, and records its digest in the store
//! (`/etc/install.applied`, tag `install:applied`): it is applied again only when the
//! digest changes. Applying only adds: packages, networks and rules are never removed, and
//! something that is already there is left alone.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::{CapSlot, auth, procd, slots};
use prism_install::packages::{self, Package};
use prism_rt::{dprintln, ipc};

use crate::{STATE, store};

/// procd, as the console (init badges it so): networks and workloads.
const PROCD_CONSOLE: CapSlot = slots::ARG7;
/// authd, as the console: policy rules.
const AUTH_CONSOLE: CapSlot = slots::FIRST_FREE;

/// Where the record of the applied manifest lives, and its tag.
const RECORD: &str = "/etc/install.applied";
const RECORD_TAG: &str = "install:applied";

/// Whether a file is present: on the boot media, or installed in the store.
fn present(file: &str) -> Option<&'static str> {
    if crate::ramdisk_has(file) {
        return Some("bundled");
    }
    let (prefix, rest, _) = prism_abi::store::identity(file);
    let tag = alloc::format!("{prefix}{rest}");
    matches!(store::store().installed(&tag), Ok(Some(_))).then_some("installed")
}

/// `bundled`, `installed` or `missing` for a group, its dependencies included.
pub fn state(p: &Package) -> &'static str {
    let mut any_store = false;
    let all = packages::resolve(&[p.name]).unwrap_or_default();
    for (q, (file, repo)) in all.iter().flat_map(|q| packages::required(q).into_iter().map(move |r| (q, r))) {
        match present(&file) {
            // (A check workload's manifest may be absent: see install_one.)
            None if q.manifests.contains(&repo) => {}
            None => return "missing",
            Some("installed") => any_store = true,
            Some(_) => {}
        }
    }
    if any_store { "installed" } else { "bundled" }
}

/// `pkg::GROUPS`: one line per group.
pub fn groups_text() -> String {
    let mut out = String::new();
    for p in packages::PACKAGES {
        let deps = if p.deps.is_empty() { String::from("-") } else { p.deps.join(",") };
        out.push_str(&alloc::format!("{} {} {deps}\n", p.name, state(p)));
    }
    out
}

/// Whether `name` is a group (`pkg install linux`) rather than a repository package.
pub fn is_group(name: &str) -> bool {
    packages::find(name).is_some()
}

/// Install a group and its dependencies: fetch what is missing, start their services.
pub fn install_group(name: &str) -> Result<String, String> {
    let list = packages::resolve(&[name])?;
    let mut lines = Vec::new();
    for p in &list {
        lines.push(install_one(p)?);
    }
    Ok(lines.join("; "))
}

fn install_one(p: &Package) -> Result<String, String> {
    let mut fetched = Vec::new();
    for (file, repo) in packages::required(p) {
        if present(&file).is_some() || fetched.contains(&repo) {
            continue;
        }
        match crate::install(repo, false) {
            Ok(_) => fetched.push(repo),
            // A package's extra manifests are its check workloads: a production volume
            // carries none and its repository need not offer them. The package works
            // without them, so that is said and not a failure of the install.
            Err(e) if p.manifests.contains(&repo) => dprintln!("pkgd: {}: check workload {repo} is not on this node ({e}); left out", p.name),
            Err(e) => return Err(alloc::format!("{}: {file} is not on this node and the repository could not supply it ({e})", p.name)),
        }
    }
    // Repository-only programs (Frigate's optional application): when offered.
    for x in p.repo {
        if present(&alloc::format!("{x}.manifest.toml")).is_none() {
            match crate::install(x, false) {
                Ok(_) => fetched.push(x),
                Err(e) => dprintln!("pkgd: {}: {x} not installed ({e})", p.name),
            }
        }
    }
    let mut started = Vec::new();
    for svc in p.programs.iter().filter(|x| packages::SERVICES.contains(x)) {
        // (init says "<name> started from the ..." when it started one; linuxd with
        // instances as the default starts nothing.)
        let text = start_service(svc)?;
        if text.contains(" started from the ") {
            started.push(*svc);
        }
    }
    let mut out = alloc::format!("{} {}", p.name, if fetched.is_empty() { state(p) } else { "installed" });
    if !fetched.is_empty() {
        out.push_str(&alloc::format!(" (fetched {})", fetched.join(" ")));
    }
    if !started.is_empty() {
        out.push_str(&alloc::format!(" (started {})", started.join(" ")));
    }
    Ok(out)
}

/// Asks init to start an optional service (`svc::START`).
fn start_service(name: &str) -> Result<String, String> {
    let r = ipc::Message::new(prism_abi::svc::START).bytes(name.as_bytes()).call(crate::SVC).map_err(|e| alloc::format!("init: {e:?}"))?;
    let mut b = [0u8; 200];
    let n = r.bytes_at(0, &mut b);
    let t = String::from(core::str::from_utf8(&b[..n]).unwrap_or(""));
    if r.label() == 0 { Ok(t) } else { Err(alloc::format!("{name}: {t}")) }
}

fn reply_text(r: &ipc::Reply) -> String {
    let mut b = [0u8; prism_abi::IPC_DATA_BYTES];
    let n = r.bytes_at(0, &mut b);
    String::from_utf8_lossy(&b[..n]).into_owned()
}

/// Apply a manifest's text: packages, then networks, rules, fetches and workloads.
pub fn apply_text(text: &str) -> Result<String, String> {
    let m = prism_install::parse(text)?;
    for w in &m.warnings {
        dprintln!("pkgd: install manifest: {w}");
    }
    let mut out = Vec::new();
    let mut failed = Vec::new();
    // Every package first (dependencies resolved once), so a rule or workload below finds
    // what it names.
    for p in packages::resolve(&m.packages)? {
        match install_one(p) {
            Ok(t) => out.push(t),
            Err(e) => failed.push(e),
        }
    }
    for n in &m.networks {
        match define_network(n) {
            Ok(t) => out.push(t),
            Err(e) => failed.push(alloc::format!("network {}: {e}", n.name)),
        }
    }
    for s in &m.shares {
        match define_share(s) {
            Ok(t) => out.push(t),
            Err(e) => failed.push(alloc::format!("share {}: {e}", s.name)),
        }
    }
    for p in &m.policies {
        match add_rule(p) {
            Ok(t) => out.push(t),
            Err(e) => failed.push(e),
        }
    }
    for f in &m.fetches {
        // Large objects (models, root file systems) fetched into the store: not yet; the
        // console's `store fetch` does it by hand.
        dprintln!("pkgd: install manifest: [[fetch]] {} not implemented yet; use `store fetch` at the console", f.url);
        out.push(alloc::format!("fetch {} skipped (not implemented)", f.url));
    }
    for w in &m.starts {
        match start_workload(w) {
            Ok(t) => out.push(t),
            Err(e) => failed.push(alloc::format!("start {w}: {e}")),
        }
    }
    let name = if m.name.is_empty() { "unnamed" } else { m.name.as_str() };
    let mut text = alloc::format!("install manifest {name}: {}", if out.is_empty() { String::from("nothing beyond the base") } else { out.join("; ") });
    if !failed.is_empty() {
        text.push_str(&alloc::format!("; FAILED: {}", failed.join("; ")));
        return Err(text);
    }
    Ok(text)
}

fn define_network(n: &prism_install::Network) -> Result<String, String> {
    let list = ipc::Message::new(procd::NETWORKS).bytes(b"networks").call(PROCD_CONSOLE).map_err(|e| alloc::format!("procd: {e:?}"))?;
    let have = reply_text(&list);
    if have.lines().any(|l| l.split_whitespace().next() == Some(n.name.as_str())) {
        return Ok(alloc::format!("network {} already defined", n.name));
    }
    let vlan = n.vlan.ok_or("a network needs a vlan")?;
    let r = ipc::Message::new(procd::NETWORKS).bytes(alloc::format!("define {} vlan {vlan}", n.name).as_bytes()).call(PROCD_CONSOLE).map_err(|e| alloc::format!("procd: {e:?}"))?;
    let t = reply_text(&r);
    if r.label() != 0 {
        return Err(t);
    }
    Ok(alloc::format!("network {} vlan {vlan} defined", n.name))
}

/// A declared share record, through procd as the console (`share define`); one already
/// defined the same way is left alone (procd says `unchanged`).
fn define_share(s: &prism_install::Share) -> Result<String, String> {
    let r = ipc::Message::new(procd::SHARES).bytes(s.define_line().as_bytes()).call(PROCD_CONSOLE).map_err(|e| alloc::format!("procd: {e:?}"))?;
    let t = reply_text(&r);
    if r.label() != 0 {
        return Err(t);
    }
    Ok(alloc::format!("share {}: {}", s.name, t.trim()))
}

fn add_rule(p: &prism_install::Policy) -> Result<String, String> {
    let (verb, rule) = match p {
        prism_install::Policy::Allow(r) => ("allow", r),
        prism_install::Policy::Deny(r) => ("deny", r),
    };
    let line = alloc::format!("{verb} {}", rule.split_whitespace().collect::<Vec<_>>().join(" "));
    let list = ipc::Message::new(auth::RULE).bytes(b"list").call(AUTH_CONSOLE).map_err(|e| alloc::format!("authd: {e:?}"))?;
    // `policy list` prints `  n  allow use what to who`.
    if reply_text(&list).lines().any(|l| l.split_whitespace().skip(1).collect::<Vec<_>>().join(" ") == line) {
        return Ok(alloc::format!("rule `{line}` already there"));
    }
    let r = ipc::Message::new(auth::RULE).bytes(line.as_bytes()).call(AUTH_CONSOLE).map_err(|e| alloc::format!("authd: {e:?}"))?;
    let t = reply_text(&r);
    if r.label() != 0 {
        return Err(alloc::format!("rule `{line}`: {}", if t.is_empty() { "refused" } else { t.trim() }));
    }
    Ok(alloc::format!("rule `{line}` added"))
}

fn start_workload(w: &str) -> Result<String, String> {
    // `program\0args\0console_ref\0node_hint\0`: no arguments, the local console, no node
    // hint. No hint: a singleton becomes a workload the leader starts (with its networks:
    // the interfaces are the workload row's); a hint (`*` too) would be a pinned run.
    let req = alloc::format!("{w}\0\0\0\0");
    let r = ipc::Message::new(procd::RUN).bytes(req.as_bytes()).call(PROCD_CONSOLE).map_err(|e| alloc::format!("procd: {e:?}"))?;
    if r.label() != 0 {
        let mut b = [0u8; 300];
        let n = r.bytes_at(0, &mut b);
        return Err(String::from_utf8_lossy(&b[..n]).into_owned());
    }
    Ok(alloc::format!("{w} started"))
}

/// The digest recorded for the last manifest applied at boot.
fn recorded() -> Option<String> {
    let data = store::store().read_path(RECORD).ok()??;
    Some(String::from_utf8_lossy(&data).split_whitespace().next()?.to_string())
}

fn record(digest: &str, name: &str) {
    if let Err(e) = store::store().write_path(RECORD, &[RECORD_TAG], alloc::format!("{digest} {name}\n").as_bytes()) {
        dprintln!("pkgd: install manifest applied but not recorded ({e}): it is applied again next boot");
    }
}

/// At boot: the host's manifest if it gave one, else the boot media's; applied when its
/// digest differs from the one recorded.
pub fn apply_at_boot(host: Option<Vec<u8>>) {
    let (text, from) = match host {
        Some(t) if !t.is_empty() => (t, "the host (fw_cfg opt/prism/install)"),
        _ => match crate::ramdisk_file("etc/install.toml") {
            Some(t) => (t, "the boot media (etc/install.toml)"),
            None => {
                dprintln!("pkgd: no install manifest: the base only");
                return;
            }
        },
    };
    if !STATE.lock().stored {
        dprintln!("pkgd: install manifest from {from} not applied: no store");
        return;
    }
    let digest = crate::hex(blake3::hash(&text).as_bytes());
    let name = prism_install::parse(core::str::from_utf8(&text).unwrap_or("")).map(|m| m.name).unwrap_or_default();
    if recorded().as_deref() == Some(digest.as_str()) {
        dprintln!("pkgd: install manifest {name} from {from} already applied ({}..)", &digest[..12]);
        return;
    }
    let text = match core::str::from_utf8(&text) {
        Ok(t) => t,
        Err(_) => {
            dprintln!("pkgd: install manifest from {from} is not UTF-8; not applied");
            return;
        }
    };
    dprintln!("pkgd: applying install manifest {name} from {from} ({}..)", &digest[..12]);
    match apply_text(text) {
        Ok(t) => {
            dprintln!("pkgd: {t}");
            record(&digest, &name);
        }
        // Not recorded: the next boot tries again.
        Err(e) => dprintln!("pkgd: {e}"),
    }
}

/// `pkg apply <store path>`.
pub fn apply_path(path: &str) -> Result<String, String> {
    let data = store::store().read_path(path).map_err(|e| alloc::format!("{path}: {e}"))?.ok_or_else(|| alloc::format!("{path}: no such file"))?;
    apply_text(core::str::from_utf8(&data).map_err(|_| alloc::format!("{path}: not UTF-8"))?)
}
