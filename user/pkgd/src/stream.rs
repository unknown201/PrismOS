//! A package streamed from the repository into the store.
//!
//! A package of any size is taken without holding it: as the archive's bytes arrive they
//! are hashed, appended to the archive's node, and cut into the archive's files (tar),
//! each appended to a node of its own. pkgd keeps two write buffers of `BUFFER` bytes and
//! one tar header; nothing else grows with the package.
//!
//! Nothing of it can be seen until the whole archive has matched the index's digest: the
//! nodes carry `incoming` in place of `installed`, and procd, gpud and webd find files by
//! `<identity> installed`. On a mismatch, a short body or a lost connection the nodes are
//! deleted. When the digest matches the archive's node is marked verified (an attribute),
//! and only then do the files and the archive get `installed`. A node that restarts in
//! between finds the `incoming` nodes at boot (`recover`): a verified package is finished,
//! anything else is deleted.
//!
//! How much is taken: the index says the archive's size, and the stream is cut off there;
//! a file in it cannot be larger than what is left of the archive. The size itself must
//! fit the store: twice the archive (it is kept, as the rollback copy, beside its files)
//! and a reserve must be free.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::store as s;
use prism_rt::dprintln;

use crate::store::{store, tags_of};

/// A write to the store carries this much (two buffers of it are held).
const BUFFER: usize = 256 << 10;
/// Free store space that an install leaves alone.
const RESERVE: u64 = 64 << 20;
const BLOCK: usize = 512;
/// A path in a GNU long-name record.
const MAX_NAME: usize = 4096;

fn e(err: prism_store::Error) -> String {
    use alloc::string::ToString;
    err.to_string()
}

/// A node being written: appended to through a buffer.
struct Sink {
    id: u64,
    handle: u64,
    buf: Vec<u8>,
}

impl Sink {
    fn new(tags: &[&str]) -> Result<Sink, String> {
        let st = store();
        let id = st.create(tags, None, false).map_err(e)?;
        match st.open(id, s::OPEN_WRITE) {
            Ok((handle, _)) => Ok(Sink { id, handle, buf: Vec::with_capacity(BUFFER) }),
            Err(err) => {
                let _ = st.delete(id);
                Err(e(err))
            }
        }
    }

    fn write(&mut self, mut data: &[u8]) -> Result<(), String> {
        while !data.is_empty() {
            let n = (BUFFER - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..n]);
            data = &data[n..];
            if self.buf.len() == BUFFER {
                self.flush()?;
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), String> {
        if !self.buf.is_empty() {
            store().write(self.handle, u64::MAX, &self.buf).map_err(e)?;
            self.buf.clear();
        }
        Ok(())
    }

    /// The node's id and the digest the store has for it.
    fn close(mut self) -> Result<(u64, Option<[u8; 32]>), String> {
        self.flush()?;
        let (_, digest) = store().close(self.handle).map_err(e)?;
        Ok((self.id, digest))
    }
}

/// Where the tar reader is.
enum At {
    /// Collecting a 512-byte header.
    Header,
    /// In an entry's data: bytes left, padding after them.
    Data { left: u64, pad: u64 },
    /// In a GNU long-name record.
    Name { left: u64, pad: u64 },
    /// In an entry that is not kept (package.toml, a folder, a link).
    Skip { left: u64 },
    /// After the end mark: the archive's trailing zero blocks.
    End,
}

/// One streamed install.
pub struct Install {
    name: String,
    version: String,
    kind: String,
    size: u64,
    hasher: blake3::Hasher,
    got: u64,
    archive: Option<Sink>,
    file: Option<Sink>,
    /// The files written so far: (node, alias).
    files: Vec<(u64, String)>,
    at: At,
    head: [u8; BLOCK],
    head_len: usize,
    long_name: Vec<u8>,
    /// The most bytes this install held in its buffers at once.
    pub held: usize,
}

fn octal(field: &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for &b in field {
        match b {
            b'0'..=b'7' => v = v.checked_mul(8)?.checked_add((b - b'0') as u64)?,
            b' ' | 0 => {
                if v != 0 {
                    break;
                }
            }
            _ => return None,
        }
    }
    Some(v)
}

impl Install {
    /// Checks that the store has room for an archive of `size` bytes and starts its node.
    pub fn start(name: &str, version: &str, kind: &str, size: u64) -> Result<Install, String> {
        let i = store().info().map_err(e)?;
        let free = i[4].saturating_sub(i[3]) * i[5];
        let need = size.saturating_mul(2).saturating_add(RESERVE);
        if need > free {
            return Err(alloc::format!("{name}: {} MiB do not fit the store ({} MiB free; the archive and its files need {} MiB)", size >> 20, free >> 20, need >> 20));
        }
        let tag = alloc::format!("package:{name}");
        let v = crate::store::version_tag(version);
        let mut tags = alloc::vec![tag.as_str(), "archive", kind];
        if let Some(v) = &v {
            tags.push(v);
        }
        tags.push("incoming");
        Ok(Install {
            name: String::from(name),
            version: String::from(version),
            kind: String::from(kind),
            size,
            hasher: blake3::Hasher::new(),
            got: 0,
            archive: Some(Sink::new(&tags)?),
            file: None,
            files: Vec::new(),
            at: At::Header,
            head: [0; BLOCK],
            head_len: 0,
            long_name: Vec::new(),
            held: 0,
        })
    }

    /// The next bytes of the archive.
    pub fn feed(&mut self, data: &[u8]) -> Result<(), String> {
        self.got += data.len() as u64;
        if self.got > self.size {
            return Err(alloc::format!("{}: more than the index's {} bytes", self.name, self.size));
        }
        self.hasher.update(data);
        self.archive.as_mut().ok_or("no archive")?.write(data)?;
        self.cut(data)?;
        let held = self.archive.as_ref().map_or(0, |a| a.buf.len()) + self.file.as_ref().map_or(0, |f| f.buf.len()) + self.long_name.len();
        self.held = self.held.max(held);
        Ok(())
    }

    /// The tar reader: files out of the stream.
    fn cut(&mut self, mut data: &[u8]) -> Result<(), String> {
        while !data.is_empty() {
            match self.at {
                At::Header => {
                    let n = (BLOCK - self.head_len).min(data.len());
                    self.head[self.head_len..self.head_len + n].copy_from_slice(&data[..n]);
                    self.head_len += n;
                    data = &data[n..];
                    if self.head_len == BLOCK {
                        self.head_len = 0;
                        self.header()?;
                    }
                }
                At::Data { left, pad } => {
                    let n = left.min(data.len() as u64) as usize;
                    self.file.as_mut().ok_or("no file")?.write(&data[..n])?;
                    data = &data[n..];
                    let left = left - n as u64;
                    if left == 0 {
                        let file = self.file.take().ok_or("no file")?;
                        file.close()?;
                        self.at = if pad == 0 { At::Header } else { At::Skip { left: pad } };
                    } else {
                        self.at = At::Data { left, pad };
                    }
                }
                At::Name { left, pad } => {
                    let n = left.min(data.len() as u64) as usize;
                    self.long_name.extend_from_slice(&data[..n]);
                    data = &data[n..];
                    let left = left - n as u64;
                    self.at = if left != 0 {
                        At::Name { left, pad }
                    } else if pad == 0 {
                        At::Header
                    } else {
                        At::Skip { left: pad }
                    };
                }
                At::Skip { left } => {
                    let n = left.min(data.len() as u64) as usize;
                    data = &data[n..];
                    self.at = if left == n as u64 { At::Header } else { At::Skip { left: left - n as u64 } };
                }
                At::End => return if data.iter().all(|&b| b == 0) { Ok(()) } else { Err(alloc::format!("{}: data after the archive's end", self.name)) },
            }
        }
        Ok(())
    }

    /// A complete header is in `head`.
    fn header(&mut self) -> Result<(), String> {
        let hdr = self.head;
        if hdr.iter().all(|&b| b == 0) {
            self.at = At::End;
            return Ok(());
        }
        let bad = || alloc::format!("{}: not a tar archive", self.name);
        let size = octal(&hdr[124..136]).ok_or_else(bad)?;
        // No entry is larger than what is left of the archive.
        if size > self.size {
            return Err(alloc::format!("{}: an entry of {size} bytes in an archive of {}", self.name, self.size));
        }
        let pad = size.div_ceil(BLOCK as u64) * BLOCK as u64 - size;
        let typeflag = hdr[156];
        if typeflag == b'L' {
            if size == 0 || size > MAX_NAME as u64 {
                return Err(bad());
            }
            self.long_name.clear();
            self.at = At::Name { left: size, pad };
            return Ok(());
        }
        let long = core::mem::take(&mut self.long_name);
        let short_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let raw = if long.is_empty() { &hdr[..short_end] } else { &long[..long.iter().position(|&b| b == 0).unwrap_or(long.len())] };
        let fname = core::str::from_utf8(raw).map_err(|_| bad())?.trim_start_matches("./");
        // A name is one printable word (review 4, M8): the store splits a node's tags at
        // line ends, and a name with one in it (`netd\ninstalled`) gave its node tags of
        // the sender's choosing, `installed` among them, before a byte was verified.
        if fname.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(alloc::format!("{}: a file's name in the archive has a space or a control character in it", self.name));
        }
        let regular = typeflag == b'0' || typeflag == 0;
        if !regular || fname.is_empty() || fname == "package.toml" || size == 0 {
            self.at = if size + pad == 0 { At::Header } else { At::Skip { left: size + pad } };
            return Ok(());
        }
        // The file's node, with what an installed file carries but `installed`.
        let (ident, what, alias, extra) = tags_of(fname, &self.kind);
        // Review 4, M9: a program the boot image carries (the system's services among
        // them: init runs the installed `program:netd` at the next start) is replaced by
        // the package of its own name only, which for a service goes through the trial
        // of the service path. Any other package carrying one is refused once `strict`
        // names `packages`; until then pkgd says what it would have refused.
        if ident.starts_with("program:") && ident.strip_prefix("program:") != Some(self.name.as_str()) && store().find(&alloc::format!("{ident} ramdisk")).is_ok_and(|n| !n.is_empty()) {
            if crate::strict_packages() {
                return Err(alloc::format!("{}: its file {fname} would replace the boot image's program of that name: only the package named {fname} does that", self.name));
            }
            dprintln!("pkgd: {} carries {fname}, which replaces the boot image's program of that name: allowed; it would be refused with strict = packages", self.name);
        }
        let origin = alloc::format!("origin:{}", self.name);
        let v = crate::store::version_tag(&self.version);
        let mut tags = alloc::vec![ident.as_str(), what, origin.as_str()];
        tags.extend_from_slice(extra);
        if let Some(v) = &v {
            tags.push(v);
        }
        tags.push("incoming");
        let sink = Sink::new(&tags)?;
        self.files.push((sink.id, alias.clone()));
        // (Where the file goes is kept with it, for an install a restart interrupts.)
        if !alias.is_empty() {
            store().set_attr(sink.id, ALIAS, alias.as_bytes()).map_err(e)?;
        }
        self.file = Some(sink);
        self.at = At::Data { left: size, pad };
        Ok(())
    }

    /// The archive is all here: its length and digest are checked, and only then does
    /// anything of it become installed. Returns (files, bytes).
    pub fn finish(mut self, digest: &str) -> Result<(usize, u64), String> {
        if self.got != self.size {
            return Err(alloc::format!("{}: size {} does not match the index ({})", self.name, self.got, self.size));
        }
        if self.file.is_some() || matches!(self.at, At::Data { .. } | At::Name { .. }) {
            return Err(alloc::format!("{}: the archive ends inside a file", self.name));
        }
        let got = crate::hex(self.hasher.finalize().as_bytes());
        // (A digest of another length is no digest: it was sliced below, review 4 L11.)
        if digest.len() != 64 {
            return Err(alloc::format!("{}: the index's digest is not 64 hex digits", self.name));
        }
        if got != digest {
            return Err(alloc::format!("{}: BLAKE3 mismatch (got {}.., index {}..)", self.name, &got[..12], &digest[..12]));
        }
        if self.files.is_empty() {
            return Err(alloc::format!("{}: archive has no files", self.name));
        }
        let (archive, stored) = self.archive.take().ok_or("no archive")?.close()?;
        // (Left to `Drop` from here on a failure: the archive's node is in `self.files`' company.)
        self.files.push((archive, alloc::format!("/pkg/{}.tar", self.name)));
        if stored.is_some_and(|d| crate::hex(&d) != digest) {
            return Err(alloc::format!("{}: the store's digest of the archive differs from the index's", self.name));
        }
        let st = store();
        st.set_attr(archive, VERIFIED, b"1").map_err(e)?;
        let files = core::mem::take(&mut self.files);
        commit(&files)?;
        Ok((files.len() - 1, self.got))
    }
}

/// The attribute on an archive's node whose content matched the index.
const VERIFIED: &str = "pkg.verified";
/// The attribute on a file's node that says its alias.
const ALIAS: &str = "pkg.alias";

/// `installed` for each node (the archive last), its alias, and `incoming` gone.
fn commit(nodes: &[(u64, String)]) -> Result<(), String> {
    let st = store();
    for (id, alias) in nodes {
        st.tag(*id, "installed").map_err(e)?;
        if !alias.is_empty() {
            let _ = st.alias_set(*id, alias, true);
        }
        st.untag(*id, "incoming").map_err(e)?;
    }
    Ok(())
}

impl Drop for Install {
    /// An install that did not finish leaves nothing: its nodes are deleted.
    fn drop(&mut self) {
        let st = store();
        for sink in self.file.take().into_iter().chain(self.archive.take()) {
            let _ = st.close(sink.handle);
            let _ = st.delete(sink.id);
        }
        for (id, _) in self.files.drain(..) {
            let _ = st.delete(id);
        }
    }
}

/// At boot: what an interrupted install left. A package whose archive was verified is
/// finished (its files, then the archive); every other `incoming` node is deleted.
pub fn recover() {
    let st = store();
    let Ok(left) = st.find("incoming") else { return };
    if left.is_empty() {
        return;
    }
    let (mut finished, mut deleted) = (0usize, 0usize);
    let mut done: Vec<u64> = Vec::new();
    for &id in &left {
        let Ok(stat) = st.stat(id) else { continue };
        let (Some(name), true) = (stat.tag_value("package"), stat.has("archive")) else { continue };
        if !st.get_attr(id, VERIFIED).is_ok_and(|v| v.is_some()) {
            continue;
        }
        let version = stat.tag_value("version").unwrap_or("-");
        let mut nodes: Vec<(u64, String)> = Vec::new();
        for f in st.find(&alloc::format!("origin:{name} version:{version}")).unwrap_or_default() {
            let Ok(fs) = st.stat(f) else { continue };
            let alias = st.get_attr(f, ALIAS).ok().flatten().and_then(|a| String::from_utf8(a).ok()).unwrap_or_default();
            if fs.has("incoming") || !fs.has("installed") {
                nodes.push((f, alias));
            }
            done.push(f);
        }
        nodes.push((id, alloc::format!("/pkg/{name}.tar")));
        done.push(id);
        match commit(&nodes) {
            Ok(()) => {
                let _ = crate::store::retire_others(name, version);
                finished += 1;
                dprintln!("pkgd: {name} {version}: the install a restart interrupted is finished ({} files)", nodes.len() - 1);
            }
            Err(err) => dprintln!("pkgd: {name} {version}: an interrupted install could not be finished: {err}"),
        }
    }
    for id in left {
        if !done.contains(&id) && st.delete(id).is_ok() {
            deleted += 1;
        }
    }
    dprintln!("pkgd: interrupted installs: {finished} finished, {deleted} unverified node(s) deleted");
}
