//! Declared shares (docs/proposals/2026-11-05-cloud-store-shares.md 3.1, R2): a share is
//! machine configuration, a program declares which it uses, and an admin allows it.
//!
//! ```text
//! share define frigate-media //10.20.25.5/skydrive folder prismos-frigate rw
//! share shares
//! share undefine frigate-media
//! policy allow use share:frigate-media to svc:prism-frigate
//! ```
//!
//! A record is a store node at `/etc/shares/<name>` tagged `share-record
//! share-record:<name> backup` (never `share:<name>`: casd reads that tag as "shared with
//! the account or group <name>", which would let one named like the record rewrite it),
//! written by the machine (procd) after authd confirmed the caller is an admin, with the
//! attributes `target` (`//server[:port]/share`), `folders` (share-relative, comma
//! separated: all a program may see), `mode` (`ro` or `rw`: whether any program may write)
//! and `credential` (which line of the host's credential file to use; empty: the line named
//! like the record, then the `server/share` one). Passwords never appear here or in a
//! manifest: they come from the host (fw_cfg `opt/prism/share-credentials`).
//!
//! A native component names what it uses the same way (`mounts = ["spool=share:<record>/
//! <path>"]`, checked the same) and asks sharefsd for it by label (`share::MOUNT`).
//!
//! A component declares each share it uses (`[[component.share]] name = "frigate-media"
//! mode = "rw"`) and mounts a path inside it (`/media/frigate/recordings=share:frigate-media/
//! prismos-frigate/recordings`). procd refuses to start it unless the record exists, the
//! mode is one the record allows, every `share:` mount names a declared share and lies in
//! its folders, and its principal may `use share:<name>` (closed by default; a refusal is
//! in `user audit`). On the node it starts on, procd then tells sharefsd what the program's
//! badge may use (`share::GRANT`), and sharefsd holds it to the record's folders and mode.
//!
//! Legacy `share://server/share/path` mounts work only while the node allows them
//! (`shares-legacy`, init: on unless PRISM_SHARES_LEGACY=0 or the host says 0), with a
//! warning each time; off, a program with one does not start.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use prism_abi::share;
use prism_store::Cluster;

const DIR: &str = "/etc/shares";
/// The tag a record carries (with `RECORD:<name>`).
const RECORD: &str = "share-record";

/// Legacy `share://` mounts allowed (procd's `shares-legacy=1` argument from init; off
/// unless the host or the build turns them on).
pub static LEGACY: AtomicBool = AtomicBool::new(false);

fn store() -> Cluster {
    Cluster::new(crate::STORE, crate::FABRIC)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    /// `server[:port]/share` (no leading slashes).
    pub target: String,
    pub folders: Vec<String>,
    pub rw: bool,
    pub credential: String,
}

/// A record or share name: a lowercase letter, then lowercase letters, digits and `-`.
fn valid_name(name: &str) -> Result<(), String> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 32 || !b[0].is_ascii_lowercase() || !b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-') {
        return Err(alloc::format!("{name:?}: a share name is 1 to 32 characters: a lowercase letter, then letters, digits and -"));
    }
    Ok(())
}

/// A share-relative folder, cleaned: no empty, `.` or `..` parts.
fn clean_folder(dir: &str) -> Result<String, String> {
    let parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || parts.iter().any(|p| *p == "." || *p == "..") || dir.contains(',') {
        return Err(alloc::format!("folder {dir:?}: a folder inside the share (not its root, no `..`)"));
    }
    Ok(parts.join("/"))
}

/// `path` is `dir` or lies under it.
fn under(path: &str, dir: &str) -> bool {
    path == dir || path.starts_with(dir) && path.as_bytes().get(dir.len()) == Some(&b'/')
}

/// Every record, by name. Only nodes the machine wrote count: a person cannot declare a
/// share by writing a node with these tags.
fn definitions(s: &Cluster) -> Vec<(Record, Vec<u64>)> {
    let mut out: Vec<(Record, Vec<u64>)> = Vec::new();
    for id in s.find(RECORD).unwrap_or_default() {
        let Ok(st) = s.stat(id) else { continue };
        if st.owner >= prism_abi::auth::P_FIRST {
            continue;
        }
        let Some(name) = st.tag_value(RECORD) else { continue };
        let attr = |k: &str| s.get_attr(id, k).ok().flatten().and_then(|v| String::from_utf8(v).ok()).unwrap_or_default();
        let (target, folders, mode, credential) = (attr("target"), attr("folders"), attr("mode"), attr("credential"));
        let folders: Vec<String> = folders.split(',').filter(|f| !f.is_empty()).map(String::from).collect();
        if target.is_empty() || folders.is_empty() {
            continue;
        }
        let r = Record { name: name.to_string(), target, folders, rw: mode == "rw", credential };
        match out.iter_mut().find(|(o, _)| o.name == r.name) {
            Some((_, ids)) => ids.push(id),
            None => out.push((r, alloc::vec![id])),
        }
    }
    out.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    out
}

pub fn record(name: &str) -> Result<Record, String> {
    definitions(&store())
        .into_iter()
        .find(|(r, _)| r.name == name)
        .map(|(r, _)| r)
        .ok_or_else(|| alloc::format!("share {name} is not defined (an admin defines it: `share define {name} //server/share folder <dir> [rw]`)"))
}

/// `share define <name> //server[:port]/share folder <dir> [folder <dir>]... [rw] [credential <line>]`.
fn parse_define(words: &[&str]) -> Result<Record, String> {
    const USAGE: &str = "usage: share define <name> //server[:port]/share folder <dir> [folder <dir>]... [rw] [credential <name>]";
    let [name, target, rest @ ..] = words else { return Err(String::from(USAGE)) };
    valid_name(name)?;
    let target = target.strip_prefix("//").ok_or(USAGE)?.trim_end_matches('/');
    let Some((server, share_name)) = target.split_once('/') else { return Err(String::from(USAGE)) };
    if server.is_empty() || share_name.is_empty() || share_name.contains('/') {
        return Err(String::from(USAGE));
    }
    let mut r = Record { name: name.to_string(), target: target.to_string(), folders: Vec::new(), rw: false, credential: String::new() };
    let mut i = 0;
    while i < rest.len() {
        match (rest[i], rest.get(i + 1)) {
            ("folder", Some(d)) => {
                r.folders.push(clean_folder(d)?);
                i += 2;
            }
            ("credential", Some(c)) => {
                r.credential = c.to_string();
                i += 2;
            }
            ("rw", _) => {
                r.rw = true;
                i += 1;
            }
            ("ro", _) => {
                r.rw = false;
                i += 1;
            }
            _ => return Err(String::from(USAGE)),
        }
    }
    if r.folders.is_empty() {
        return Err(alloc::format!("{USAGE} (at least one folder: programs never see the whole share)"));
    }
    Ok(r)
}

fn define(r: Record) -> Result<String, String> {
    let s = store();
    let before = definitions(&s).into_iter().find(|(o, _)| o.name == r.name).map(|(o, _)| o);
    let tag = alloc::format!("{RECORD}:{}", r.name);
    let mode = if r.rw { "rw" } else { "ro" };
    let folders = r.folders.join(",");
    let text = alloc::format!("target=//{}\nfolders={folders}\nmode={mode}\ncredential={}\n", r.target, r.credential);
    let id = s.write_path(&alloc::format!("{DIR}/{}", r.name), &[RECORD, &tag, "backup"], text.as_bytes()).map_err(|e| e.msg)?;
    // A record written before the tag changed (`share share:<name>`): gone, so nobody it
    // was readable to as `share:<name>` keeps it.
    for old in s.find(&alloc::format!("share share:{}", r.name)).unwrap_or_default() {
        if old != id && s.stat(old).is_ok_and(|st| st.owner < prism_abi::auth::P_FIRST) {
            let _ = s.delete(old);
        }
    }
    for (k, v) in [("target", r.target.as_str()), ("folders", folders.as_str()), ("mode", mode), ("credential", r.credential.as_str())] {
        s.set_attr(id, k, v.as_bytes()).map_err(|e| e.msg)?;
    }
    Ok(match before {
        Some(b) if b == r => alloc::format!("{}: unchanged", r.name),
        Some(_) => alloc::format!("{}: changed (programs already running keep the old record until they restart)", r.name),
        None => alloc::format!(
            "{}: //{} folder(s) {} {mode}; closed by default (`policy allow use share:{} to svc:<workload>`)",
            r.name, r.target, r.folders.join(", "), r.name
        ),
    })
}

fn undefine(name: &str) -> Result<String, String> {
    let s = store();
    let (_, ids) = definitions(&s).into_iter().find(|(r, _)| r.name == name).ok_or_else(|| alloc::format!("share {name} is not defined"))?;
    for id in ids {
        s.delete(id).map_err(|e| e.msg)?;
    }
    Ok(alloc::format!("{name}: undefined (programs that declare it no longer start; running ones keep it until they end)"))
}

fn listing() -> String {
    let all = definitions(&store());
    if all.is_empty() {
        return String::from("no shares defined (`share define <name> //server/share folder <dir> [rw]`)\n");
    }
    let mut out = String::new();
    for (r, _) in all {
        out.push_str(&alloc::format!(
            "{:<16} //{}  folders {}  {}{}\n",
            r.name, r.target, r.folders.join(","), if r.rw { "rw" } else { "ro" },
            if r.credential.is_empty() { String::new() } else { alloc::format!("  credential {}", r.credential) }
        ));
    }
    out.push_str(&alloc::format!("legacy share:// mounts: {}\n", if LEGACY.load(Ordering::Relaxed) { "allowed (shares-legacy)" } else { "refused" }));
    out
}

/// `share define|undefine|shares` (procd::SHARES): admins only.
pub fn request(caller: u64, line: &str) -> Result<String, String> {
    prism_rt::auth::require(crate::AUTHD, caller, "admin", &alloc::format!("share {line}")).map_err(|e| alloc::format!("not allowed: {e}"))?;
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        ["define", rest @ ..] => define(parse_define(rest)?),
        ["undefine", name] => {
            valid_name(name)?;
            undefine(name)
        }
        ["shares"] | [] => Ok(listing()),
        _ => Err(String::from("usage: share define <name> //server/share folder <dir> [rw] | share undefine <name> | share shares")),
    }
}

/// A component's declared shares, `share=<name>:<ro|rw>` entries of its services.
fn declared(services: &[String]) -> Vec<(&str, bool)> {
    services.iter().filter_map(|s| s.strip_prefix("share=")).filter_map(|d| d.split_once(':')).map(|(n, m)| (n, m == "rw")).collect()
}

/// Before a component starts (every node it may land on sees the same answer): its declared
/// shares exist, allow its modes and are allowed to its principal; its `share:` mounts name
/// them and lie in their folders; legacy `share://` mounts only while allowed. Returns its
/// services with the `share:` mounts in the form linuxd and sharefsd take
/// (`share://@<name>/<path>`) and the `share` service when it declares any.
pub fn check(badge: u64, program: &str, services: Vec<String>) -> Result<Vec<String>, String> {
    let decl: Vec<(String, bool)> = declared(&services).into_iter().map(|(n, rw)| (String::from(n), rw)).collect();
    let mut records: Vec<(Record, bool)> = Vec::new();
    for (name, rw) in &decl {
        let r = record(name)?;
        if *rw && !r.rw {
            return Err(alloc::format!("{program} asks to write share {name}, which is read-only (`share define {name} ... rw` makes it writable)"));
        }
        if badge != 0 {
            prism_rt::auth::check(crate::AUTHD, badge, "use", &alloc::format!("share:{name}")).map_err(|e| {
                alloc::format!("not allowed: {e} (an admin grants it: `policy allow use share:{name} to svc:{program}`)")
            })?;
        }
        records.push((r, *rw));
    }
    let mut out = Vec::with_capacity(services.len() + 1);
    for s in services {
        let Some(spec) = s.strip_prefix("mount=") else {
            out.push(s);
            continue;
        };
        let (linux, rest) = spec.split_once('=').unwrap_or((spec, ""));
        let target = rest.split_whitespace().next().unwrap_or("");
        if target.starts_with("share://") {
            if !LEGACY.load(Ordering::Relaxed) {
                return Err(alloc::format!("{program}: legacy mount {linux}={target} refused (declare the share: `share define`, `[[component.share]]`, `share:<name>/<path>`)"));
            }
            prism_rt::dprintln!("procd: {program}: legacy share mount {linux}={target} (declare it: `share define`; refused once shares-legacy is off)");
            out.push(s);
            continue;
        }
        let Some(inside) = target.strip_prefix("share:") else {
            out.push(s);
            continue;
        };
        let (name, path) = inside.split_once('/').unwrap_or((inside, ""));
        let Some((r, _)) = records.iter().find(|(r, _)| r.name == name) else {
            return Err(alloc::format!("{program}: mount {linux} uses share {name}, which its component does not declare ([[component.share]] name = \"{name}\")"));
        };
        let path = clean_folder(path).map_err(|e| alloc::format!("{program}: mount {linux}: {e}"))?;
        if !r.folders.iter().any(|f| under(&path, f)) {
            return Err(alloc::format!("{program}: mount {linux} is outside share {name}'s folders ({})", r.folders.join(", ")));
        }
        let more = rest[rest.find(target).map(|i| i + target.len()).unwrap_or(rest.len())..].to_string();
        out.push(alloc::format!("mount={linux}=share://{}{name}/{path}{more}", share::DECLARED));
    }
    if !decl.is_empty() && !out.iter().any(|s| s == "share") {
        out.push(String::from("share"));
    }
    Ok(out)
}

/// On the node a component starts on, before it starts: sharefsd learns which declared
/// shares its badge may use, and how.
pub fn register(badge: u64, services: &[String]) -> Result<(), String> {
    for (name, rw) in declared(services) {
        let r = record(name)?;
        // Its mounts in this share, by label (a native program asks for them: share::MOUNT).
        let prefix = alloc::format!("share://{}{name}/", share::DECLARED);
        let mounts: Vec<String> = services
            .iter()
            .filter_map(|s| s.strip_prefix("mount="))
            .filter_map(|m| m.split_once('='))
            .filter_map(|(label, target)| target.split_whitespace().next().and_then(|t| t.strip_prefix(prefix.as_str())).map(|p| alloc::format!("{label}={p}")))
            .collect();
        let node = crate::NODE_NAME.lock().clone();
        let text = alloc::format!("{}\0{}\0{}\0{}\0{}\0{}", r.name, r.target, r.folders.join(","), r.credential, mounts.join(";"), node);
        // For the badge its sharefsd capability carries (never 0: the system's own programs
        // have auth::SYSTEM_PROGRAM, so no program has the bare capability's power).
        let reply = prism_rt::ipc::Message::new(share::GRANT).word(prism_abi::auth::program_badge(badge)).word((rw && r.rw) as u64).bytes(text.as_bytes()).call(crate::SHAREFS);
        match reply {
            Ok(m) if m.label() == 0 => {}
            Ok(m) => return Err(alloc::format!("sharefsd refused share {name} (errno {})", m.word(0))),
            Err(e) => return Err(alloc::format!("sharefsd: {e:?}")),
        }
    }
    Ok(())
}
