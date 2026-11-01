//! The object store (spec Sections 5.4 and 5.6): the content-addressed heart of the node's
//! storage, kept on the shared file system (`fsd`) so that everything durable is one tree.
//!
//! - Objects are files named by their BLAKE3 digest: `/cas/objects/<xx>/<rest>`. A new one
//!   is written to `/cas/tmp/<id>` and renamed into place, so an object is whole or absent.
//!   Identical content is stored once.
//! - Refs give objects their human face. `/cas/refs` holds one line per ref,
//!   `alias<TAB>version<TAB>tags<TAB>digest<TAB>installed<TAB>path`: the alias is the name
//!   people use (`bin/gpu`, `models/tinyllama-1.1b-chat-v1.0.Q8_0.gguf`, `pkg/gpu`), the
//!   tags say what it is (a package's kind, `model`, `firmware`, `cuda`, `ramdisk` for what
//!   the boot image carried, `package:<name>` for a file that came out of a package), and
//!   the path is where the object is reachable in the POSIX-looking tree: a hard link made
//!   by `fsd` (`/bin/gpu`, `/models/...`), so nothing is copied.
//! - Big objects (a model) arrive in frames: `put_begin`, `put_chunk`, `put_end` hash and
//!   store them chunk by chunk without holding them in memory.
//! - An object is re-hashed when it is read back; a mismatch is a security violation and the
//!   ref is refused, not loaded. `gc` drops objects no ref points at (a rebuilt ramdisk
//!   leaves the previous binaries behind).

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, fs, slots};
use prism_rt::{cap, dprintln, ipc, mem};

/// The shared file system (init grants fsd's endpoint here).
const FSD: CapSlot = slots::ARG5;
const OBJECTS: &str = "/cas/objects";
const TMP: &str = "/cas/tmp";
const REFS: &str = "/cas/refs";
/// Frame for whole-object reads and writes.
const CHUNK: usize = 4 << 20;

#[derive(Clone, Debug)]
pub struct Ref {
    pub name: String,
    pub version: String,
    pub tags: String,
    pub digest: String,
    pub installed: bool,
    /// Where the object is linked in the tree, or empty.
    pub path: String,
}

impl Ref {
    pub fn has_tag(&self, t: &str) -> bool {
        self.tags.split(',').any(|x| x == t)
    }
}

/// An installed package read back from the store.
pub struct Record {
    pub name: String,
    pub version: String,
    pub kind: String,
    pub digest: String,
    pub archive: Vec<u8>,
}

#[derive(Clone)]
pub struct ObjectInfo {
    pub digest: String,
    pub size: u64,
}

/// A streamed object on its way in.
struct Put {
    id: u64,
    name: String,
    version: String,
    tags: String,
    path: String,
    ino: u64,
    size: u64,
    hasher: blake3::Hasher,
}

pub struct Store {
    refs: Vec<Ref>,
    puts: Vec<Put>,
    next_put: u64,
}

// --- file system client ---------------------------------------------------------------------

fn call(m: ipc::Message<'static>) -> Result<ipc::Reply, String> {
    let r = m.call(FSD).map_err(|e| alloc::format!("fsd: {e:?}"))?;
    if r.label() != 0 {
        let mut b = [0u8; 96];
        let n = r.bytes_at(0, &mut b);
        return Err(alloc::format!("fs: {} (errno {})", String::from_utf8_lossy(&b[..n]), r.label()));
    }
    Ok(r)
}

/// (is a file, size) if `path` exists.
fn stat(path: &str) -> Option<(bool, u64)> {
    let r = ipc::Message::new(fs::STAT).bytes(path.as_bytes()).call(FSD).ok()?;
    if r.label() != 0 {
        return None;
    }
    Some((r.word(0) == fs::KIND_FILE, r.word(1)))
}

fn mkdir(path: &str) {
    let _ = ipc::Message::new(fs::MKDIR).bytes(path.as_bytes()).call(FSD);
}

/// Make every directory on the way to `path` (a file).
fn mkdir_parents(path: &str) {
    let mut acc = String::new();
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    for dir in parts.iter().take(parts.len().saturating_sub(1)) {
        acc.push('/');
        acc.push_str(dir);
        mkdir(&acc);
    }
}

fn open(path: &str, create: bool) -> Result<u64, String> {
    let flags = if create { fs::OPEN_CREATE | fs::OPEN_TRUNC } else { 0 };
    Ok(call(ipc::Message::new(fs::OPEN).word(flags).bytes(path.as_bytes()))?.word(0))
}

fn rename(from: &str, to: &str) -> Result<(), String> {
    let s = alloc::format!("{from}\0{to}");
    call(ipc::Message::new(fs::RENAME).bytes(s.as_bytes()))?;
    Ok(())
}

fn link(existing: &str, new: &str) -> Result<(), String> {
    let s = alloc::format!("{existing}\0{new}");
    call(ipc::Message::new(fs::LINK).bytes(s.as_bytes()))?;
    Ok(())
}

fn unlink(path: &str) {
    let _ = ipc::Message::new(fs::UNLINK).word(0).bytes(path.as_bytes()).call(FSD);
}

/// (is a directory, size, name) for each entry of a directory.
fn readdir(path: &str) -> Result<Vec<(bool, u64, String)>, String> {
    let mut out = Vec::new();
    let mut start = 0u64;
    loop {
        let r = call(ipc::Message::new(fs::READDIR).word(start).bytes(path.as_bytes()))?;
        let (n, total) = (r.word(0), r.word(1));
        let mut b = [0u8; 936];
        let k = r.bytes_at(2, &mut b);
        for e in b[..k].split(|&c| c == 0).filter(|e| !e.is_empty()) {
            let t = String::from_utf8_lossy(e).into_owned();
            let mut it = t.splitn(3, ' ');
            let (kind, size, name) = (it.next().unwrap_or("f"), it.next().unwrap_or("0"), it.next().unwrap_or(""));
            if !name.is_empty() {
                out.push((kind == "d", size.parse().unwrap_or(0), String::from(name)));
            }
        }
        start += n;
        if n == 0 || start >= total {
            break;
        }
    }
    Ok(out)
}

/// A small file's contents, through ordinary reads.
fn read_small(path: &str) -> Result<Vec<u8>, String> {
    let r = call(ipc::Message::new(fs::OPEN).word(0).bytes(path.as_bytes()))?;
    let (ino, size) = (r.word(0), r.word(1) as usize);
    let mut data = Vec::with_capacity(size);
    let mut buf = [0u8; fs::MAX_BYTES];
    while data.len() < size {
        let r = call(ipc::Message::new(fs::READ).word(ino).word(data.len() as u64).word(fs::MAX_BYTES as u64))?;
        let n = r.bytes_at(0, &mut buf);
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
    }
    Ok(data)
}

/// Write a small file whole, through ordinary writes.
fn write_small(path: &str, data: &[u8]) -> Result<(), String> {
    let ino = open(path, true)?;
    let mut off = 0u64;
    for chunk in data.chunks(fs::MAX_BYTES) {
        call(ipc::Message::new(fs::WRITE).word(ino).word(off).bytes(chunk))?;
        off += chunk.len() as u64;
    }
    Ok(())
}

/// A frame of `pages` pages mapped here: (cap, va).
fn frame(pages: u64) -> Result<(CapSlot, u64), String> {
    mem::alloc_mapped(pages).map_err(|e| alloc::format!("frame: {e:?}"))
}

fn drop_frame(cap: CapSlot, va: u64, pages: u64) {
    let _ = mem::unmap_from(0, va, pages);
    let _ = cap::delete(cap);
}

/// Write `data` as a whole file through a frame (the bulk path).
fn write_file(path: &str, data: &[u8]) -> Result<(), String> {
    let ino = open(path, true)?;
    let pages = (CHUNK as u64) / 4096;
    let (cap, va) = frame(pages)?;
    let mut off = 0usize;
    let r = (|| -> Result<(), String> {
        while off < data.len() {
            let n = (data.len() - off).min(CHUNK);
            // SAFETY: pages writable pages mapped at va; n <= CHUNK.
            unsafe { core::ptr::copy_nonoverlapping(data[off..].as_ptr(), va as *mut u8, n) };
            call(ipc::Message::new(fs::WRITE_FRAME).word(ino).word(off as u64).word(n as u64).cap(cap))?;
            off += n;
        }
        Ok(())
    })();
    drop_frame(cap, va, pages);
    r
}

/// Feed a file to `f` chunk by chunk (the bulk path); the bytes read.
fn read_file(path: &str, mut f: impl FnMut(&[u8])) -> Result<u64, String> {
    let ino = open(path, false)?;
    let pages = (CHUNK as u64) / 4096;
    let (cap, va) = frame(pages)?;
    let mut off = 0u64;
    let r = (|| -> Result<(), String> {
        loop {
            let r = call(ipc::Message::new(fs::READ_FRAME).word(ino).word(off).word(CHUNK as u64).word(0).cap(cap))?;
            let n = r.word(0) as usize;
            if n == 0 {
                break;
            }
            // SAFETY: pages pages mapped at va, the first n bytes just written by fsd.
            f(unsafe { core::slice::from_raw_parts(va as *const u8, n) });
            off += n as u64;
        }
        Ok(())
    })();
    drop_frame(cap, va, pages);
    r.map(|()| off)
}

// --- the store ----------------------------------------------------------------------------------

/// Where an object lives: `/cas/objects/<xx>/<rest>`.
pub fn object_path(digest: &str) -> String {
    if digest.len() >= 2 { alloc::format!("{OBJECTS}/{}/{}", &digest[..2], &digest[2..]) } else { alloc::format!("{OBJECTS}/?") }
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&alloc::format!("{x:02x}"));
    }
    s
}

/// The ref of a package archive: `pkg/<name>`; its archive is linked at `/pkg/<name>.tar`.
pub fn package_ref(name: &str) -> String {
    alloc::format!("pkg/{name}")
}

/// Where a file that came out of the ramdisk or a package belongs in the tree, by its
/// name inside the archive: `bin/`, `etc/manifests/`, `lib/firmware/`, `lib/cuda/`,
/// `lib/linux/`. The alias is this without the leading slash.
pub fn file_alias(fname: &str) -> String {
    if let Some(f) = fname.strip_prefix("fw/") {
        alloc::format!("lib/firmware/{f}")
    } else if let Some(f) = fname.strip_prefix("cuda/") {
        alloc::format!("lib/cuda/{f}")
    } else if fname.ends_with(".manifest.toml") {
        alloc::format!("etc/manifests/{fname}")
    } else if fname.ends_with("-rootfs.tar") {
        alloc::format!("lib/linux/{fname}")
    } else {
        alloc::format!("bin/{fname}")
    }
}

/// `alias@version`, or just the alias when the version is unknown (`-`).
pub fn label(name: &str, version: &str) -> String {
    if version == "-" { String::from(name) } else { alloc::format!("{name}@{version}") }
}

impl Store {
    /// Open (creating the directories), load the refs, and read back the installed packages.
    pub fn open() -> Result<(Store, Vec<Record>), String> {
        mkdir("/cas");
        mkdir(OBJECTS);
        mkdir(TMP);
        stat("/cas").ok_or("the shared file system is not mounted")?;
        let mut st = Store { refs: Vec::new(), puts: Vec::new(), next_put: 1 };
        if let Ok(text) = read_small(REFS) {
            for line in String::from_utf8_lossy(&text).lines() {
                let f: Vec<&str> = line.split('\t').collect();
                if f.len() >= 5 {
                    st.refs.push(Ref {
                        name: String::from(f[0]),
                        version: String::from(f[1]),
                        tags: String::from(f[2]),
                        digest: String::from(f[3]),
                        installed: f[4] == "1",
                        path: f.get(5).map(|s| String::from(*s)).unwrap_or_default(),
                    });
                }
            }
        }
        // Refs written before aliases had places: a package archive becomes `pkg/<name>`
        // at `/pkg/<name>.tar`, and anything else without a path is linked under /objects.
        let old: Vec<(usize, String, String, String)> = st
            .refs
            .iter()
            .enumerate()
            .filter(|(_, r)| r.path.is_empty() && !r.name.contains('/') && !r.has_tag("ramdisk") && !r.has_tag("model"))
            .map(|(i, r)| (i, r.name.clone(), r.tags.clone(), r.digest.clone()))
            .collect();
        for (i, name, tags, digest) in old {
            let is_pkg = tags.split(',').any(|t| matches!(t, "program" | "manifest" | "command" | "service" | "kernel" | "linux" | "ui"));
            let (alias, path) = if is_pkg { (package_ref(&name), alloc::format!("/pkg/{name}.tar")) } else { (name.clone(), alloc::format!("/objects/{name}")) };
            if Store::link_path(&path, &digest).is_ok() {
                st.refs[i].name = alias;
                st.refs[i].path = path;
            }
        }
        // Refs written before paths existed: models get their place under /models.
        let old_models: Vec<(String, String)> = st.refs.iter().filter(|r| r.path.is_empty() && r.installed && r.has_tag("model")).map(|r| (r.name.clone(), r.digest.clone())).collect();
        for (name, digest) in old_models {
            let path = alloc::format!("/models/{}", name.rsplit('/').next().unwrap_or(&name));
            if Store::link_path(&path, &digest).is_ok()
                && let Some(r) = st.refs.iter_mut().find(|r| r.name == name)
            {
                r.path = path;
            }
        }
        let _ = st.save_refs();
        // Leftovers of puts a reboot interrupted.
        if let Ok(entries) = readdir(TMP) {
            for (_, _, name) in entries {
                unlink(&alloc::format!("{TMP}/{name}"));
            }
        }
        let mut records = Vec::new();
        for r in st.refs.clone() {
            let Some(name) = r.name.strip_prefix("pkg/") else { continue };
            if !r.installed || r.has_tag("ramdisk") {
                continue;
            }
            let path = object_path(&r.digest);
            let mut archive = Vec::new();
            let mut hasher = blake3::Hasher::new();
            if let Err(e) = read_file(&path, |b| {
                hasher.update(b);
                archive.extend_from_slice(b);
            }) {
                dprintln!("cas: ref {} points at a missing object {}.. ({e})", r.name, &r.digest[..12]);
                continue;
            }
            let actual = hex(hasher.finalize().as_bytes());
            if actual != r.digest {
                dprintln!("cas: SECURITY VIOLATION: object {path} does not hash to its name ({}..); ref {} refused", &actual[..12], r.name);
                continue;
            }
            let kind = r.tags.split(',').next().unwrap_or("program").into();
            records.push(Record { name: String::from(name), version: r.version.clone(), kind, digest: r.digest.clone(), archive });
        }
        Ok((st, records))
    }

    fn save_refs(&self) -> Result<(), String> {
        let mut text = String::new();
        for r in &self.refs {
            text.push_str(&alloc::format!("{}\t{}\t{}\t{}\t{}\t{}\n", r.name, r.version, r.tags, r.digest, if r.installed { 1 } else { 0 }, r.path));
        }
        write_small(REFS, text.as_bytes())
    }

    /// Link the object at `path` in the tree (parents made, an older entry replaced).
    fn link_path(path: &str, digest: &str) -> Result<(), String> {
        if path.is_empty() {
            return Ok(());
        }
        mkdir_parents(path);
        unlink(path);
        link(&object_path(digest), path)
    }

    /// Point `name` at `digest` with its path (in memory; `save_refs` persists). An older
    /// ref of the same name loses its path when the new one differs.
    fn set_ref(&mut self, name: &str, version: &str, tags: &str, digest: &str, path: &str) {
        if let Some(old) = self.refs.iter().find(|r| r.name == name)
            && !old.path.is_empty()
            && old.path != path
        {
            unlink(&old.path);
        }
        self.refs.retain(|r| r.name != name);
        if let Err(e) = Store::link_path(path, digest) {
            dprintln!("cas: {name}: not linked at {path}: {e}");
        }
        self.refs.push(Ref { name: String::from(name), version: String::from(version), tags: String::from(tags), digest: String::from(digest), installed: true, path: String::from(path) });
    }

    pub fn has_object(digest: &str) -> bool {
        stat(&object_path(digest)).is_some_and(|(f, _)| f)
    }

    /// Write `data` as the object `digest` unless it is already there (true when it was).
    fn write_object(&mut self, digest: &str, data: &[u8]) -> Result<bool, String> {
        if Store::has_object(digest) {
            return Ok(true);
        }
        mkdir(&alloc::format!("{OBJECTS}/{}", &digest[..2]));
        let tmp = alloc::format!("{TMP}/put-{}", self.next_put);
        self.next_put += 1;
        write_file(&tmp, data)?;
        rename(&tmp, &object_path(digest))?;
        Ok(false)
    }

    /// Store `data` as the object `digest` (computed by the caller), give it the alias
    /// `name@version` with `tags`, and link it at `path` (empty = no path). True when the
    /// object was already there.
    pub fn put(&mut self, name: &str, version: &str, tags: &str, digest: &str, data: &[u8], path: &str) -> Result<bool, String> {
        let deduped = self.write_object(digest, data)?;
        self.set_ref(name, version, tags, digest, path);
        self.save_refs()?;
        Ok(deduped)
    }

    /// Everything the boot image carries becomes an object with an alias and a path
    /// (`/bin/gpu`, `/lib/firmware/...`), tagged `ramdisk` and by what it is, so the store is
    /// the node's whole picture. A file installed from a package keeps its ref. Returns
    /// (objects written, bytes written).
    pub fn seed_ramdisk(&mut self, archive: &prism_tar::Archive, build: &str) -> Result<(usize, u64), String> {
        let version = if build.is_empty() { String::from("-") } else { alloc::format!("0.1.0-{build}") };
        // Program kinds from their manifests.
        let mut kinds: Vec<(String, String)> = Vec::new();
        for e in archive.entries() {
            if let Some(stem) = e.name.strip_suffix(".manifest.toml") {
                let text = core::str::from_utf8(e.data).unwrap_or("");
                let kind = text.lines().find_map(|l| l.trim().strip_prefix("kind")).and_then(|r| r.split('"').nth(1)).unwrap_or("program");
                kinds.push((String::from(stem), String::from(kind)));
            }
        }
        let (mut n, mut bytes, mut changed) = (0usize, 0u64, false);
        for e in archive.entries() {
            if matches!(e.name, "build.txt" | "pkg.conf") || e.data.is_empty() || e.name.starts_with("ui/") || e.name.starts_with("etc/") {
                continue;
            }
            let tag = if e.name.ends_with(".manifest.toml") {
                "manifest"
            } else if e.name.starts_with("fw/") {
                "firmware"
            } else if e.name.starts_with("cuda/") {
                "cuda"
            } else {
                kinds.iter().find(|(s, _)| s == e.name).map(|(_, k)| k.as_str()).unwrap_or("program")
            };
            let alias = file_alias(e.name);
            let digest = hex(blake3::hash(e.data).as_bytes());
            if let Some(r) = self.refs.iter().find(|r| r.name == alias)
                && (!r.has_tag("ramdisk") || r.digest == digest)
            {
                continue;
            }
            if !self.write_object(&digest, e.data)? {
                n += 1;
                bytes += e.data.len() as u64;
            }
            let path = alloc::format!("/{alias}");
            self.set_ref(&alias, &version, &alloc::format!("{tag},ramdisk"), &digest, &path);
            changed = true;
        }
        if changed {
            self.save_refs()?;
        }
        Ok((n, bytes))
    }

    /// Mark a package removed: its archive ref stays (removed) so `verify` still covers the
    /// object; the files that came out of it lose their refs and paths.
    pub fn remove_package(&mut self, name: &str) -> Result<bool, String> {
        let archive = package_ref(name);
        let tag = alloc::format!("package:{name}");
        let mut found = false;
        for r in self.refs.iter_mut() {
            if r.name == archive {
                r.installed = false;
                found = true;
            }
        }
        let mut dropped = Vec::new();
        self.refs.retain(|r| {
            if r.has_tag(&tag) {
                dropped.push(r.path.clone());
                false
            } else {
                true
            }
        });
        for p in dropped.into_iter().filter(|p| !p.is_empty()) {
            unlink(&p);
        }
        if found {
            self.save_refs()?;
        }
        Ok(found)
    }

    pub fn objects(&self) -> Result<Vec<ObjectInfo>, String> {
        let mut out = Vec::new();
        for (is_dir, _, prefix) in readdir(OBJECTS)? {
            if !is_dir {
                continue;
            }
            for (d, size, rest) in readdir(&alloc::format!("{OBJECTS}/{prefix}"))? {
                if !d {
                    out.push(ObjectInfo { digest: alloc::format!("{prefix}{rest}"), size });
                }
            }
        }
        out.sort_by(|a, b| a.digest.cmp(&b.digest));
        Ok(out)
    }

    /// The refs pointing at `digest`: `alias@version [tags] path`, removed ones marked.
    pub fn tags_of(&self, digest: &str) -> String {
        let mut s = Vec::new();
        for r in &self.refs {
            if r.digest == digest {
                s.push(alloc::format!("{} [{}{}]{}", label(&r.name, &r.version), r.tags, if r.installed { "" } else { ",removed" }, if r.path.is_empty() { String::new() } else { alloc::format!(" {}", r.path) }));
            }
        }
        s.join(" ")
    }

    /// The listing behind `cas ls` and the web interface's Store pane: one line per ref,
    /// then one per object no ref points at, each
    /// `digest<TAB>size<TAB>alias<TAB>version<TAB>tags<TAB>path`.
    pub fn listing(&self, only_refs: bool) -> Result<String, String> {
        let objs = self.objects()?;
        let size_of = |d: &str| objs.iter().find(|o| o.digest == d).map(|o| o.size);
        let mut out = String::new();
        let mut refs: Vec<&Ref> = self.refs.iter().collect();
        refs.sort_by(|a, b| a.name.cmp(&b.name));
        for r in refs {
            let size = size_of(&r.digest).map(|s| alloc::format!("{s}")).unwrap_or_else(|| String::from("missing"));
            let tags = if r.installed { r.tags.clone() } else { alloc::format!("{},removed", r.tags) };
            out.push_str(&alloc::format!("{}\t{size}\t{}\t{}\t{tags}\t{}\n", r.digest, r.name, r.version, r.path));
        }
        if !only_refs {
            for o in &objs {
                if !self.refs.iter().any(|r| r.digest == o.digest) {
                    out.push_str(&alloc::format!("{}\t{}\t\t\t\t\n", o.digest, o.size));
                }
            }
        }
        Ok(out)
    }

    /// "N object(s), M MiB, K ref(s)".
    pub fn summary(&self) -> String {
        match self.objects() {
            Ok(objs) => {
                let bytes: u64 = objs.iter().map(|o| o.size).sum();
                alloc::format!("{} object(s), {} MiB, {} ref(s)", objs.len(), bytes >> 20, self.refs.len())
            }
            Err(e) => alloc::format!("unreadable ({e})"),
        }
    }

    /// Re-hash every object; (ok count, corrupt paths).
    pub fn verify(&self) -> Result<(usize, Vec<String>), String> {
        let mut ok = 0;
        let mut bad = Vec::new();
        for o in self.objects()? {
            let mut hasher = blake3::Hasher::new();
            let path = object_path(&o.digest);
            match read_file(&path, |b| {
                hasher.update(b);
            }) {
                Ok(_) if hex(hasher.finalize().as_bytes()) == o.digest => ok += 1,
                _ => bad.push(path),
            }
        }
        Ok((ok, bad))
    }

    /// Drop every object no ref points at (installed or removed). (objects, bytes) freed.
    pub fn gc(&self) -> Result<(usize, u64), String> {
        let (mut n, mut bytes) = (0usize, 0u64);
        for o in self.objects()? {
            if !self.refs.iter().any(|r| r.digest == o.digest) {
                unlink(&object_path(&o.digest));
                n += 1;
                bytes += o.size;
            }
        }
        Ok((n, bytes))
    }

    /// Start a streamed object for alias `name@version` with `tags`, to be linked at `path`
    /// (empty = none); the transfer id.
    pub fn put_begin(&mut self, name: &str, version: &str, tags: &str, path: &str) -> Result<u64, String> {
        let id = self.next_put;
        self.next_put += 1;
        let ino = open(&alloc::format!("{TMP}/put-{id}"), true)?;
        self.puts.push(Put { id, name: name.into(), version: version.into(), tags: tags.into(), path: path.into(), ino, size: 0, hasher: blake3::Hasher::new() });
        Ok(id)
    }

    /// Append the first `len` bytes of `frame` to transfer `id`.
    pub fn put_chunk(&mut self, id: u64, frame: CapSlot, len: usize) -> Result<(), String> {
        let p = self.puts.iter_mut().find(|p| p.id == id).ok_or("no such transfer")?;
        let (_, pages) = mem::frame_info(frame).map_err(|_| String::from("not a frame"))?;
        if ((pages * 4096) as usize) < len {
            return Err(String::from("frame smaller than the chunk"));
        }
        let va = mem::map_frame(frame, pages, Rights::READ).map_err(|_| String::from("map frame"))?;
        // SAFETY: pages read-only pages mapped at va, holding len bytes.
        p.hasher.update(unsafe { core::slice::from_raw_parts(va as *const u8, len) });
        let _ = mem::unmap_from(0, va, pages);
        call(ipc::Message::new(fs::WRITE_FRAME).word(p.ino).word(p.size).word(len as u64).cap(frame))?;
        p.size += len as u64;
        Ok(())
    }

    /// Finish transfer `id`: the object takes its digest's name, the ref and the path are
    /// made. (digest, size, already present).
    pub fn put_end(&mut self, id: u64) -> Result<(String, u64, bool), String> {
        let i = self.puts.iter().position(|p| p.id == id).ok_or("no such transfer")?;
        let p = self.puts.remove(i);
        let digest = hex(p.hasher.finalize().as_bytes());
        let tmp = alloc::format!("{TMP}/put-{id}");
        let deduped = Store::has_object(&digest);
        if deduped {
            unlink(&tmp);
        } else {
            mkdir(&alloc::format!("{OBJECTS}/{}", &digest[..2]));
            rename(&tmp, &object_path(&digest))?;
        }
        self.set_ref(&p.name, &p.version, &p.tags, &digest, &p.path);
        self.save_refs()?;
        Ok((digest, p.size, deduped))
    }

    pub fn put_abort(&mut self, id: u64) {
        if let Some(i) = self.puts.iter().position(|p| p.id == id) {
            self.puts.remove(i);
            unlink(&alloc::format!("{TMP}/put-{id}"));
        }
    }

    /// The digest an alias, a path or a digest prefix means.
    fn resolve(&self, what: &str) -> Option<String> {
        let what = what.trim();
        self.refs
            .iter()
            .find(|r| r.installed && (r.name == what || (!r.path.is_empty() && r.path == what) || r.name == what.trim_start_matches('/')))
            .map(|r| r.digest.clone())
            .or_else(|| self.objects().ok()?.into_iter().find(|o| o.digest.starts_with(what)).map(|o| o.digest))
    }

    /// An object by alias, path or digest prefix: (digest, size, object path, refs text,
    /// tree path).
    pub fn get(&self, what: &str) -> Option<(String, u64, String, String, String)> {
        let digest = self.resolve(what)?;
        let path = object_path(&digest);
        let (_, size) = stat(&path)?;
        let tree = self.refs.iter().find(|r| r.digest == digest && !r.path.is_empty()).map(|r| r.path.clone()).unwrap_or_default();
        Some((digest.clone(), size, path, self.tags_of(&digest), tree))
    }

    /// Link an object (by alias, path or digest prefix) at one more `path`. The alias keeps
    /// its first path as the canonical one; an object without an alias gets one named after
    /// the path.
    pub fn link(&mut self, what: &str, path: &str) -> Result<String, String> {
        if !path.starts_with('/') {
            return Err(String::from("expected an absolute path"));
        }
        let digest = self.resolve(what).ok_or_else(|| alloc::format!("{what}: no such object"))?;
        Store::link_path(path, &digest)?;
        match self.refs.iter_mut().find(|r| r.digest == digest && r.installed) {
            Some(r) => {
                if r.path.is_empty() {
                    r.path = String::from(path);
                }
            }
            None => {
                let alias = String::from(path.trim_start_matches('/'));
                self.refs.push(Ref { name: alias, version: String::from("-"), tags: String::from("file"), digest: digest.clone(), installed: true, path: String::from(path) });
            }
        }
        self.save_refs()?;
        Ok(digest)
    }
}
