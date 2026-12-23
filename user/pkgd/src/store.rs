//! Packages in the node's store (`casd`, CasFS proposal Section 5.2). Everything is a node
//! with tags; nothing here relies on aliases, which are set only so people see a familiar
//! tree (`/bin/gpu`, `/pkg/gpu.tar`).
//!
//! - A package archive: `package:<name> archive <kind> version:<v> installed`, alias
//!   `/pkg/<name>.tar`.
//! - Each file of a package or of the boot image: its identity tag (`program:gpu`,
//!   `manifest:gpu`, `firmware:<f>`, `cuda:<f>`, `rootfs:<f>`, `ui:<f>`, from
//!   `store::identity`), what it is (`program`, `command`, `service`, `linux`, `manifest`,
//!   `firmware`, `cuda`, `rootfs`, `ui`), `version:<v>`, `installed`, and where it came from:
//!   `origin:<package>` or `ramdisk`. `procd`, `gpud` and `webd` find files by
//!   `<identity> installed`.
//! - `installed` is unique per identity (casd moves it), so installing a version or
//!   falling back to the boot image's copy is one tag change. The previous version stays as
//!   a node until `gc`, as the rollback target, and so does the newest boot-image copy.
//! - A flash wins: a boot-image file the store has not seen before takes `installed` over,
//!   even from a package; one it has seen leaves an installed package alone.
//! - Installed archives are re-hashed (`VERIFY`) when read back at boot; a mismatch is a
//!   security violation and the package is refused.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::{CapSlot, slots};
use prism_rt::dprintln;
use prism_store::{Store, hex, identity};

/// The store (init grants casd's endpoint here).
const CASD: CapSlot = slots::ARG5;

pub fn store() -> Store {
    Store(CASD)
}

/// An installed package read back from the store.
pub struct Record {
    pub name: String,
    pub version: String,
    pub kind: String,
    pub digest: String,
    /// How many files of it are installed.
    pub files: usize,
}

pub(crate) const KINDS: [&str; 9] = ["program", "command", "service", "linux", "ui", "kernel", "manifest", "firmware", "cuda"];

pub(crate) fn version_tag(v: &str) -> Option<String> {
    (v != "-" && !v.is_empty()).then(|| alloc::format!("version:{v}"))
}

/// The identity tag, what the file is (given the package or program kind), and its alias.
fn file_tags(fname: &str, kind: &str) -> (String, &'static str, String) {
    let (prefix, rest, dir) = identity(fname);
    let what = match prefix {
        "manifest:" => "manifest",
        "firmware:" => "firmware",
        "cuda:" => "cuda",
        "rootfs:" => "rootfs",
        "ui:" => "ui",
        "doc:" => "doc",
        _ => KINDS.iter().copied().find(|k| *k == kind).unwrap_or("program"),
    };
    let base = fname.rsplit('/').next().unwrap_or(fname);
    // Documents have no folder: they are found by tag (`store cat readme`).
    let alias = if dir.is_empty() { String::new() } else { alloc::format!("{dir}/{base}") };
    (alloc::format!("{prefix}{rest}"), what, alias)
}

/// Tags a file gets for what it says, beyond what it is: the welcome note is `readme
/// welcome`, so a new account finds it with `store cat readme`.
fn extra_tags(fname: &str) -> &'static [&'static str] {
    if fname.eq_ignore_ascii_case("doc/README.md") { &["readme", "welcome"] } else { &[] }
}

/// A package file's identity tag, what it is, its alias and its extra tags.
pub(crate) fn tags_of(fname: &str, kind: &str) -> (String, &'static str, String, &'static [&'static str]) {
    let (ident, what, alias) = file_tags(fname, kind);
    (ident, what, alias, extra_tags(fname))
}

fn alias_opt(alias: &str) -> Option<&str> {
    (!alias.is_empty()).then_some(alias)
}

fn e(err: prism_store::Error) -> String {
    err.to_string()
}

/// The installed packages, verified (boot).
pub fn restore() -> Result<Vec<Record>, String> {
    let s = store();
    let mut out = Vec::new();
    for id in s.find("archive installed").map_err(e)? {
        let st = s.stat(id).map_err(e)?;
        let Some(name) = st.tag_value("package") else { continue };
        if let Err(err) = s.verify(id) {
            dprintln!("pkgd: SECURITY VIOLATION: package {name} (node {id}) does not match its digest ({err}); refused");
            continue;
        }
        let files = s.find(&alloc::format!("origin:{name} installed")).map_err(e)?.len();
        let kind = st.tags.iter().find(|t| KINDS.contains(&t.as_str())).cloned().unwrap_or_else(|| String::from("program"));
        out.push(Record {
            name: name.to_string(),
            version: st.tag_value("version").unwrap_or("-").to_string(),
            kind,
            digest: hex(&st.digest.unwrap_or([0; 32])),
            files,
        });
    }
    Ok(out)
}

/// Stores a package archive and makes it the installed one; returns whether identical
/// content was already installed.
pub fn put_package(name: &str, version: &str, kind: &str, digest: &str, data: &[u8]) -> Result<bool, String> {
    let s = store();
    let tag = alloc::format!("package:{name}");
    if let Some(cur) = s.installed(&tag).map_err(e)?
        && s.stat(cur).ok().and_then(|st| st.digest).is_some_and(|d| hex(&d) == digest)
    {
        return Ok(true);
    }
    let mut tags = alloc::vec![tag.as_str(), "archive", kind];
    let v = version_tag(version);
    if let Some(v) = &v {
        tags.push(v);
    }
    tags.push("installed");
    s.put(&tags, Some(&alloc::format!("/pkg/{name}.tar")), true, data).map_err(e)?;
    Ok(false)
}

/// Stores one file of a package and makes it the installed copy of its identity.
pub fn put_file(package: &str, version: &str, kind: &str, fname: &str, data: &[u8]) -> Result<(), String> {
    let s = store();
    let (ident, what, alias) = file_tags(fname, kind);
    let origin = alloc::format!("origin:{package}");
    let digest = blake3::hash(data);
    if let Some(cur) = s.installed(&ident).map_err(e)?
        && let Ok(st) = s.stat(cur)
        && st.digest.is_some_and(|d| &d == digest.as_bytes())
        && st.has(&origin)
    {
        return Ok(());
    }
    let mut tags = alloc::vec![ident.as_str(), what, origin.as_str()];
    tags.extend_from_slice(extra_tags(fname));
    let v = version_tag(version);
    if let Some(v) = &v {
        tags.push(v);
    }
    tags.push("installed");
    s.put(&tags, alias_opt(&alias), true, data).map_err(e)?;
    Ok(())
}

/// Everything the boot image carries becomes a node tagged `ramdisk` (programs, manifests,
/// firmware, kernels, rootfs archives, the web interface), installed unless a package
/// installed its own copy. Returns (nodes written, bytes written).
pub fn seed_ramdisk(archive: &prism_tar::Archive, build: &str) -> Result<(usize, u64), String> {
    let s = store();
    let version = if build.is_empty() { String::from("-") } else { alloc::format!("0.1.0-{build}") };
    // Program kinds from their manifests.
    let mut kinds: Vec<(String, String)> = Vec::new();
    for en in archive.entries() {
        if let Some(stem) = en.name.strip_suffix(".manifest.toml") {
            let text = core::str::from_utf8(en.data).unwrap_or("");
            let kind = text.lines().find_map(|l| l.trim().strip_prefix("kind")).and_then(|r| r.split('"').nth(1)).unwrap_or("program");
            kinds.push((String::from(stem), String::from(kind)));
        }
    }
    let (mut n, mut bytes) = (0usize, 0u64);
    for en in archive.entries() {
        // install/: the installer's template, used from the ramdisk by init only.
        if matches!(en.name, "build.txt" | "pkg.conf") || en.data.is_empty() || en.name.starts_with("etc/") || en.name.starts_with("install/") {
            continue;
        }
        let kind = kinds.iter().find(|(k, _)| k == en.name).map(|(_, k)| k.as_str()).unwrap_or("program");
        let (ident, what, alias) = file_tags(en.name, kind);
        let digest = blake3::hash(en.data);
        let holder = s.installed(&ident).map_err(e)?;
        let known = s.find(&alloc::format!("{ident} ramdisk")).map_err(e)?.into_iter().find(|&id| s.stat(id).is_ok_and(|st| st.digest.is_some_and(|d| &d == digest.as_bytes())));
        if let Some(k) = known {
            // Seen before: an installed package (or this very node) stays installed. Another
            // boot image's copy does not: the image running now wins over one booted
            // before it (a rollback image and back left the older services installed,
            // and init ran them with this image's kernel).
            let other_image = holder.is_some_and(|h| h != k && s.stat(h).is_ok_and(|st| st.tags.iter().any(|t| t == "ramdisk")));
            if holder.is_none() || other_image {
                s.tag(k, "installed").map_err(e)?;
                if !alias.is_empty() {
                    let _ = s.alias_set(k, &alias, true);
                }
            }
            continue;
        }
        let mut tags = alloc::vec![ident.as_str(), what, "ramdisk"];
        tags.extend_from_slice(extra_tags(en.name));
        let v = version_tag(&version);
        if let Some(v) = &v {
            tags.push(v);
        }
        tags.push("installed");
        s.put(&tags, alias_opt(&alias), true, en.data).map_err(e)?;
        n += 1;
        bytes += en.data.len() as u64;
    }
    Ok((n, bytes))
}

/// Uninstalls a package: the archive and its files lose `installed`, and the boot image's
/// copy of each file (if any) becomes the installed one again.
pub fn remove_package(name: &str) -> Result<bool, String> {
    let s = store();
    let Some(archive) = s.installed(&alloc::format!("package:{name}")).map_err(e)? else { return Ok(false) };
    s.untag(archive, "installed").map_err(e)?;
    for id in s.find(&alloc::format!("origin:{name} installed")).map_err(e)? {
        let st = s.stat(id).map_err(e)?;
        s.untag(id, "installed").map_err(e)?;
        let Some(ident) = st.tags.iter().find(|t| prism_abi::store::IDENTITY_PREFIXES.iter().any(|p| t.starts_with(p))) else { continue };
        if let Some(&rd) = s.find(&alloc::format!("{ident} ramdisk")).map_err(e)?.last() {
            s.tag(rd, "installed").map_err(e)?;
            if let Some(alias) = st.aliases.first() {
                let _ = s.alias_set(rd, alias, true);
            }
        }
    }
    Ok(true)
}

/// After `version` of a package became the installed one (an update, a rollback): the
/// files of its other versions that this one does not have stop being installed. casd
/// moves `installed` among the nodes of one identity, so a file both versions have needs
/// nothing; a file only the other version had kept the tag, and procd went on finding it.
/// As in `remove_package`, the boot image's copy takes over if there is one; if not, the
/// path goes too. Returns how many. (Two versions with one version text cannot be told
/// apart here, and nothing is done.)
pub fn retire_others(name: &str, version: &str) -> Result<usize, String> {
    let s = store();
    let Some(v) = version_tag(version) else { return Ok(0) };
    let mut n = 0;
    for id in s.find(&alloc::format!("origin:{name} installed")).map_err(e)? {
        let st = s.stat(id).map_err(e)?;
        if st.has(&v) {
            continue;
        }
        s.untag(id, "installed").map_err(e)?;
        n += 1;
        let alias = st.aliases.first();
        let ramdisk = match st.tags.iter().find(|t| prism_abi::store::IDENTITY_PREFIXES.iter().any(|p| t.starts_with(p))) {
            Some(ident) => s.find(&alloc::format!("{ident} ramdisk")).map_err(e)?.last().copied(),
            None => None,
        };
        match (ramdisk, alias) {
            (Some(rd), alias) => {
                s.tag(rd, "installed").map_err(e)?;
                if let Some(a) = alias {
                    let _ = s.alias_set(rd, a, true);
                }
            }
            (None, Some(a)) => {
                let _ = s.alias_del(a);
            }
            (None, None) => {}
        }
    }
    Ok(n)
}

/// Reinstalls the previous version of a package: its archive and the files that came with
/// it get `installed` (and their aliases) back. Returns (version, kind, archive) of what is
/// installed now, or None when no previous version is kept (then the package is removed and
/// the boot image's copies are installed). The archive is not read: what comes back is
/// (version, kind, digest, files, a service's binary).
pub fn rollback_package(name: &str) -> Result<Option<(String, String, String, usize, Option<Vec<u8>>)>, String> {
    let s = store();
    let tag = alloc::format!("package:{name}");
    let current = s.installed(&tag).map_err(e)?;
    let Some(prev) = s.rollback(&tag).map_err(e)? else {
        if current.is_none() {
            return Err(alloc::format!("{name}: not installed"));
        }
        remove_package(name)?;
        return Ok(None);
    };
    let st = s.stat(prev).map_err(e)?;
    let version = st.tag_value("version").unwrap_or("-").to_string();
    let kind = st.tags.iter().find(|t| KINDS.contains(&t.as_str())).cloned().unwrap_or_else(|| String::from("program"));
    for id in s.find(&alloc::format!("origin:{name} version:{version}")).map_err(e)? {
        let fst = s.stat(id).map_err(e)?;
        let Some(ident) = fst.tags.iter().find(|t| prism_abi::store::IDENTITY_PREFIXES.iter().any(|p| t.starts_with(p))) else { continue };
        let alias = s.installed(ident).ok().flatten().and_then(|h| s.stat(h).ok()).and_then(|h| h.aliases.first().cloned());
        s.tag(id, "installed").map_err(e)?;
        if let Some(a) = alias {
            let _ = s.alias_set(id, &a, true);
        }
    }
    retire_others(name, &version)?;
    let files = s.find(&alloc::format!("origin:{name} installed")).map_err(e)?.len();
    let binary = if kind == "service" { s.installed_bytes(&alloc::format!("program:{name}")).map_err(e)? } else { None };
    Ok(Some((version, kind, hex(&st.digest.unwrap_or([0; 32])), files, binary)))
}

/// Drops nodes nothing uses any more: boot-image copies from earlier builds, and package
/// versions older than the previous one (which stays as the rollback target). Returns
/// (nodes, bytes).
pub fn gc() -> Result<(usize, u64), String> {
    let s = store();
    let (mut n, mut bytes) = (0usize, 0u64);
    let mut drop = |id: u64| -> Result<(), String> {
        let st = s.stat(id).map_err(e)?;
        s.delete(id).map_err(e)?;
        n += 1;
        bytes += st.size;
        Ok(())
    };
    // Per identity (or package), keep the newest uninstalled package version (the rollback
    // target) and the newest uninstalled boot-image copy (the fallback).
    let mut seen: Vec<String> = Vec::new();
    let mut old: Vec<(u64, u64, String)> = Vec::new();
    for q in ["archive -installed", "origin:* -installed", "ramdisk -installed"] {
        for id in s.find(q).map_err(e)? {
            let st = s.stat(id).map_err(e)?;
            let mut key = st.tags.iter().find(|t| prism_abi::store::IDENTITY_PREFIXES.iter().any(|p| t.starts_with(p))).cloned().unwrap_or_default();
            if st.has("ramdisk") {
                key.push_str("|ramdisk");
            }
            old.push((st.created, id, key));
        }
    }
    old.sort_by_key(|o| core::cmp::Reverse(o.0));
    for (_, id, key) in old {
        if seen.contains(&key) {
            drop(id)?;
        } else {
            seen.push(key);
        }
    }
    Ok((n, bytes))
}

/// "N nodes, M MiB of chunks".
pub fn summary() -> String {
    let s = store();
    match (s.find(""), s.info()) {
        (Ok(all), Ok(i)) => alloc::format!("{} node(s), {} MiB in chunk segments, generation {}", all.len(), (i[3] * i[5]) >> 20, i[0]),
        _ => String::from("unreadable"),
    }
}
