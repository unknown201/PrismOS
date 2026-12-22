//! Client for the node's store (`casd`, `prism_abi::store`). Every program that keeps
//! something durable goes through this: `pkgd` (packages), `procd` (programs and manifests
//! by tag), `gpud` (firmware, kernels), `webd` (files), `linuxd` (the Linux view), the
//! `store` command and `llm` (models).
//!
//! Requests copy what they need out of the IPC buffer before returning, so results never
//! alias the buffer the next call overwrites.

#![no_std]

extern crate alloc;

pub mod cluster;

pub use cluster::Cluster;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::{CapSlot, store as s};
use prism_rt::{cap, ipc, mem};

/// This process, as the store is told with every handle and watch it makes, so that the
/// store ends them when procd says the process is gone, however it went (a kill closes
/// nothing itself). The kernel's pid: every process can ask for its own, and procd knows
/// it of every process it started. Asked each time and kept nowhere: a forked child has
/// its parent's memory. 0 (not said) if the kernel refuses.
fn holder() -> u64 {
    prism_rt::thread::process_kernel_pid(prism_abi::slots::SELF_PROCESS).unwrap_or(0)
}

pub use prism_abi::store::{FOLDER, NODE, identity};

#[derive(Clone, Debug)]
pub struct Error {
    /// errno from casd (5 EIO for a transport failure).
    pub errno: u64,
    pub msg: String,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} (errno {})", self.msg, self.errno)
    }
}

impl Error {
    pub fn not_found(&self) -> bool {
        self.errno == 2
    }
}

pub type R<T> = Result<T, Error>;

/// Where a FIND page ended: (tag set, node).
pub type Cursor = (u64, u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    Folder(u64),
    Node(u64),
}

#[derive(Clone, Copy, Debug)]
pub struct Resolved {
    pub entry: Entry,
    /// Bytes of a node; entries of a folder.
    pub size: u64,
    pub modified: u64,
    /// The node's `posix.mode` attribute, 0 when unset.
    pub mode: u32,
}

/// One owner's usage of a store: (name, bytes, nodes, byte quota, node quota).
pub type Usage = (String, u64, u64, u64, u64);

#[derive(Clone, Debug, Default)]
pub struct Stat {
    pub folder: bool,
    pub size: u64,
    pub owner: u32,
    /// The owner's name (`system` for the machine's nodes).
    pub owner_name: String,
    pub created: u64,
    pub modified: u64,
    pub changed: u64,
    pub chunk_avg: u32,
    pub digest: Option<[u8; 32]>,
    pub tags: Vec<String>,
    pub aliases: Vec<String>,
    pub truncated: bool,
}

impl Stat {
    pub fn has(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }

    /// The value of the first `key:value` tag with this key.
    pub fn tag_value(&self, key: &str) -> Option<&str> {
        self.tags.iter().find_map(|t| t.strip_prefix(key).and_then(|r| r.strip_prefix(':')))
    }
}

#[derive(Clone, Debug)]
pub struct ListEntry {
    pub folder: bool,
    pub id: u64,
    pub size: u64,
    pub name: String,
}

pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(b.len() * 2);
    for x in b {
        out.push(H[(x >> 4) as usize] as char);
        out.push(H[(x & 15) as usize] as char);
    }
    out
}

/// The store, reached through a capability to casd's endpoint.
#[derive(Clone, Copy)]
pub struct Store(pub CapSlot);

fn err(r: &ipc::Reply) -> Error {
    let mut b = [0u8; 200];
    let n = r.bytes_at(0, &mut b);
    Error { errno: r.label(), msg: String::from_utf8_lossy(&b[..n]).into_owned() }
}

/// A node's content as (chunk digest, length) in order.
pub type ChunkList = Vec<([u8; 32], u32)>;

fn bytes(r: &ipc::Reply, at: usize) -> Vec<u8> {
    let mut b = alloc::vec![0u8; prism_abi::IPC_DATA_BYTES];
    let n = r.bytes_at(at, &mut b);
    b.truncate(n);
    b
}

/// A mapped frame for bulk transfers, released on drop.
struct Frame {
    cap: CapSlot,
    va: u64,
    pages: u64,
}

impl Frame {
    fn new(len: usize) -> R<Frame> {
        let pages = (len as u64).div_ceil(4096).max(1);
        let (cap, va) = mem::alloc_mapped(pages).map_err(|e| Error { errno: 12, msg: alloc::format!("frame: {e:?}") })?;
        Ok(Frame { cap, va, pages })
    }

    fn slice(&mut self) -> &mut [u8] {
        // SAFETY: pages read-write pages mapped at va for the frame's lifetime.
        unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, (self.pages * 4096) as usize) }
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        let _ = mem::unmap_from(0, self.va, self.pages);
        let _ = cap::delete(self.cap);
    }
}

/// Largest piece moved through one frame (casd fills it in 1 MiB steps).
const BULK: usize = 32 << 20;

/// The frame reads and smaller bulk writes reuse (one per process): requests of a few KiB
/// to a few dozen KiB, such as linuxd's for every Linux `read` and `write` of a store file,
/// would otherwise pay for a new frame each.
const KEPT_BYTES: usize = 256 << 10;
static KEPT: spin::Mutex<Option<Frame>> = spin::Mutex::new(None);

/// In a forked child of a C program (user/prism-posix/src/fork.rs): the kept frame is the
/// parent's, mapped there and named by a capability the child does not hold.
pub fn after_fork() {
    // SAFETY: the one thread of a new process; a lock its copy shows held is nobody's.
    unsafe { KEPT.force_unlock() };
    core::mem::forget(KEPT.lock().take());
}

/// Runs `f` with the kept frame, or with one of `len` bytes (at most `KEPT_BYTES`) while
/// another thread of this process is using it.
fn with_kept<T>(len: usize, f: impl FnOnce(&mut Frame) -> R<T>) -> R<T> {
    let mut shared = KEPT.try_lock();
    match shared.as_deref_mut() {
        Some(slot) => {
            if slot.is_none() {
                *slot = Some(Frame::new(KEPT_BYTES)?);
            }
            f(slot.as_mut().unwrap())
        }
        None => f(&mut Frame::new(len.min(KEPT_BYTES))?),
    }
}

// --- latency accounting (diagnostics) ------------------------------------------------------

const LABELS: usize = 32;
/// Per request label: calls, microseconds in total, the longest, and calls over 100 ms.
static CALLS: [[core::sync::atomic::AtomicU64; 4]; LABELS] = [const { [const { core::sync::atomic::AtomicU64::new(0) }; 4] }; LABELS];

fn label_name(label: u64) -> &'static str {
    match label {
        s::RESOLVE => "resolve",
        s::STAT => "stat",
        s::CREATE => "create",
        s::OPEN => "open",
        s::AGENT => "agent",
        s::READ => "read",
        s::WRITE => "write",
        s::READ_FRAME => "read-frame",
        s::WRITE_FRAME => "write-frame",
        s::TRUNCATE => "truncate",
        s::FSYNC => "fsync",
        s::CLOSE => "close",
        s::FIND => "find",
        s::LIST => "list",
        _ => "other",
    }
}

/// The calls made since the last take, as one line ("open 120 in 3 ms avg, 220 ms max,
/// 2 slow; ..."), or an empty string when there were none.
pub fn take_latency_report() -> String {
    use core::sync::atomic::Ordering::Relaxed;
    let mut out = String::new();
    for (label, c) in CALLS.iter().enumerate() {
        let n = c[0].swap(0, Relaxed);
        let total = c[1].swap(0, Relaxed);
        let max = c[2].swap(0, Relaxed);
        let slow = c[3].swap(0, Relaxed);
        if n == 0 {
            continue;
        }
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(&alloc::format!("{} {} in {} ms avg, {} ms max, {} slow", label_name(label as u64), n, total / n / 1000, max / 1000, slow));
    }
    out
}

impl Store {
    /// procd's word that a process has ended (`HOLDER_GONE`): (handles closed, watches ended).
    pub fn holder_gone(&self, kernel_pid: u64) -> R<(u64, u64)> {
        let r = self.call(ipc::Message::new(s::HOLDER_GONE).word(kernel_pid))?;
        Ok((r.word(0), r.word(1)))
    }

    /// procd's word that `child` holds `handles` with `parent`, which started it
    /// (`SHARE`). Returns how many the store took.
    pub fn share(&self, parent: u64, child: u64, handles: &[u64]) -> R<usize> {
        let mut shared = 0;
        for some in handles.chunks(s::MAX_BYTES / 8) {
            let bytes: Vec<u8> = some.iter().flat_map(|h| h.to_le_bytes()).collect();
            shared += self.call(ipc::Message::new(s::SHARE).word(parent).word(child).bytes(&bytes))?.word(0) as usize;
        }
        Ok(shared)
    }

    /// A handle of this process goes to another over a socket (`LEND`).
    pub fn lend(&self, h: u64) -> R<()> {
        self.call(ipc::Message::new(s::LEND).word(h).word(holder())).map(|_| ())
    }

    /// A handle received over a socket is this process's too (`JOIN`).
    pub fn join(&self, h: u64) -> R<()> {
        self.call(ipc::Message::new(s::JOIN).word(h).word(holder())).map(|_| ())
    }

    /// The shared position of a handle (`POS`): `op` 0 reads it, 1 sets it to `value`,
    /// 2 adds `value` and returns what it was.
    pub fn pos(&self, h: u64, op: u64, value: u64) -> R<u64> {
        Ok(self.call(ipc::Message::new(s::POS).word(h).word(op).word(value))?.word(0))
    }

    /// procd's word that the node-wide linuxd opens files for a principal (`AGENT`).
    pub fn agent(&self, kernel_pid: u64, principal: u32) -> R<()> {
        self.call(ipc::Message::new(s::AGENT).word(kernel_pid).word(principal as u64)).map(|_| ())
    }

    /// procd's word that a process it started belongs to a workload (`HOLDER`).
    pub fn holder(&self, kernel_pid: u64, workload: u64, open_files: u64, principal: u32) -> R<()> {
        self.call(ipc::Message::new(s::HOLDER).word(kernel_pid).word(workload).word(open_files).word(principal as u64)).map(|_| ())
    }

    fn call(&self, m: ipc::Message<'static>) -> R<ipc::Reply> {
        let label = m.label() as usize;
        let started = prism_rt::sys::uptime_us();
        let r = m.call(self.0).map_err(|e| Error { errno: 5, msg: alloc::format!("casd: {e:?}") });
        let took = prism_rt::sys::uptime_us().saturating_sub(started);
        if label < LABELS {
            use core::sync::atomic::Ordering::Relaxed;
            let c = &CALLS[label];
            c[0].fetch_add(1, Relaxed);
            c[1].fetch_add(took, Relaxed);
            c[2].fetch_max(took, Relaxed);
            if took > 100_000 {
                c[3].fetch_add(1, Relaxed);
            }
        }
        let r = r?;
        if r.label() != 0 {
            return Err(err(&r));
        }
        Ok(r)
    }

    /// An alias path, `#<id>` or `@<digest prefix>`.
    pub fn resolve(&self, target: &str) -> R<Resolved> {
        let r = self.call(ipc::Message::new(s::RESOLVE).bytes(target.as_bytes()))?;
        let id = r.word(1);
        let entry = if r.word(0) == s::KIND_FOLDER { Entry::Folder(id & !FOLDER) } else { Entry::Node(id) };
        Ok(Resolved { entry, size: r.word(2), modified: r.word(3), mode: r.word(4) as u32 })
    }

    /// The node an alias (or `#id` / `@digest`) names.
    pub fn node(&self, target: &str) -> R<u64> {
        match self.resolve(target)?.entry {
            Entry::Node(n) => Ok(n),
            Entry::Folder(_) => Err(Error { errno: 21, msg: alloc::format!("{target}: is a folder") }),
        }
    }

    pub fn stat(&self, id: u64) -> R<Stat> {
        let r = self.call(ipc::Message::new(s::STAT).word(id))?;
        let flags = r.word(7);
        let mut st = Stat {
            folder: r.word(0) == s::KIND_FOLDER,
            size: r.word(1),
            owner: r.word(2) as u32,
            created: r.word(3),
            modified: r.word(4),
            changed: r.word(5),
            chunk_avg: r.word(6) as u32,
            truncated: flags & s::STAT_TRUNCATED != 0,
            ..Stat::default()
        };
        let b = bytes(&r, 8);
        if b.len() >= 32 {
            if flags & s::STAT_DIGEST != 0 {
                st.digest = Some(b[..32].try_into().unwrap());
            }
            let rest = String::from_utf8_lossy(&b[32..]).into_owned();
            let mut parts = rest.splitn(3, '\0');
            st.owner_name = String::from(parts.next().unwrap_or(""));
            let (tags, aliases) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            st.tags = tags.split('\n').filter(|t| !t.is_empty()).map(String::from).collect();
            st.aliases = aliases.split('\n').filter(|t| !t.is_empty()).map(String::from).collect();
        }
        Ok(st)
    }

    /// Sends the access table (authd, to its own node's store): in pieces that fit a
    /// request. Returns the people the store now knows.
    pub fn set_access(&self, text: &[u8]) -> R<u64> {
        let piece = s::room(2);
        let mut off = 0;
        loop {
            let end = (off + piece).min(text.len());
            let r = self.call(ipc::Message::new(s::ACCESS).word(off as u64).word(text.len() as u64).bytes(&text[off..end]))?;
            off = end;
            if off >= text.len() {
                return Ok(r.word(0));
            }
        }
    }

    /// A new node with tags and an optional alias (`replace` takes the alias over).
    pub fn create(&self, tags: &[&str], alias: Option<&str>, replace: bool) -> R<u64> {
        self.create_with(tags, alias, replace, None)
    }

    /// `create`, the node born with one attribute (text): no change of attributes is
    /// told to watchers after the creation.
    pub fn create_with(&self, tags: &[&str], alias: Option<&str>, replace: bool, attr: Option<(&str, &str)>) -> R<u64> {
        let mut body = alloc::format!("{}\0{}", tags.join("\n"), alias.unwrap_or(""));
        if let Some((key, value)) = attr {
            body = alloc::format!("{body}\0{key}\0{value}");
        }
        let r = self.call(ipc::Message::new(s::CREATE).word(if replace { s::CREATE_REPLACE } else { 0 }).bytes(body.as_bytes()))?;
        Ok(r.word(0))
    }

    /// (handle, size).
    pub fn open(&self, id: u64, flags: u64) -> R<(u64, u64)> {
        let r = self.call(ipc::Message::new(s::OPEN).word(id).word(flags).word(holder()))?;
        Ok((r.word(0), r.word(1)))
    }

    /// Reads into `out` at `off` (a handle or `NODE | id`); returns the bytes read.
    pub fn read(&self, h: u64, off: u64, out: &mut [u8]) -> R<usize> {
        let mut done = 0;
        while done < out.len() {
            let want = (out.len() - done).min(s::MAX_BYTES);
            let r = self.call(ipc::Message::new(s::READ).word(h).word(off + done as u64).word(want as u64))?;
            let n = r.bytes_at(0, &mut out[done..done + want]);
            done += n;
            if n < want {
                break;
            }
        }
        Ok(done)
    }

    /// Reads into `out` at `off` through a frame: one request per 256 KiB instead of one
    /// per `MAX_BYTES`. This store's own casd only (frames do not cross nodes).
    pub fn read_bulk(&self, h: u64, off: u64, out: &mut [u8]) -> R<usize> {
        with_kept(out.len(), |f| {
            let cap = f.slice().len();
            let mut done = 0;
            while done < out.len() {
                let want = (out.len() - done).min(cap);
                let n = self.read_frame(h, off + done as u64, want, f.cap, 0)?;
                out[done..done + n].copy_from_slice(&f.slice()[..n]);
                done += n;
                if n < want {
                    break;
                }
            }
            Ok(done)
        })
    }

    /// Writes `data` at `off` (u64::MAX appends); returns the new size.
    pub fn write(&self, h: u64, off: u64, data: &[u8]) -> R<u64> {
        if data.len() > s::MAX_BYTES * 4 {
            return self.write_bulk(h, off, data);
        }
        let mut size = 0;
        let mut done = 0;
        for piece in data.chunks(s::MAX_BYTES) {
            let at = if off == u64::MAX { u64::MAX } else { off + done as u64 };
            let r = self.call(ipc::Message::new(s::WRITE).word(h).word(at).bytes(piece))?;
            done += piece.len();
            size = r.word(1);
        }
        Ok(size)
    }

    /// One WRITE message (at most `MAX_BYTES`); returns the new size. Works through a
    /// fabric proxy (no frame).
    pub fn write_small(&self, h: u64, off: u64, data: &[u8]) -> R<u64> {
        Ok(self.call(ipc::Message::new(s::WRITE).word(h).word(off).bytes(data))?.word(1))
    }

    fn write_bulk(&self, h: u64, off: u64, data: &[u8]) -> R<u64> {
        if data.len() <= KEPT_BYTES {
            return with_kept(data.len(), |f| {
                f.slice()[..data.len()].copy_from_slice(data);
                Ok(self.write_frame(h, off, data.len(), f.cap)?.1)
            });
        }
        let mut f = Frame::new(data.len().min(BULK))?;
        let mut size = 0;
        for (i, piece) in data.chunks(BULK).enumerate() {
            f.slice()[..piece.len()].copy_from_slice(piece);
            let at = if off == u64::MAX { u64::MAX } else { off + (i * BULK) as u64 };
            size = self.write_frame(h, at, piece.len(), f.cap)?.1;
        }
        Ok(size)
    }

    /// Fills `frame` from `frame_off` with up to `len` bytes at `off`; returns the bytes read.
    pub fn read_frame(&self, h: u64, off: u64, len: usize, frame: CapSlot, frame_off: usize) -> R<usize> {
        let r = self.call(ipc::Message::new(s::READ_FRAME).word(h).word(off).word(len as u64).word(frame_off as u64).cap(frame))?;
        Ok(r.word(0) as usize)
    }

    /// Writes the first `len` bytes of `frame` at `off`; (bytes, new size).
    pub fn write_frame(&self, h: u64, off: u64, len: usize, frame: CapSlot) -> R<(u64, u64)> {
        let r = self.call(ipc::Message::new(s::WRITE_FRAME).word(h).word(off).word(len as u64).cap(frame))?;
        Ok((r.word(0), r.word(1)))
    }

    pub fn truncate(&self, h: u64, size: u64) -> R<()> {
        self.call(ipc::Message::new(s::TRUNCATE).word(h).word(size)).map(|_| ())
    }

    pub fn fsync(&self, h: u64) -> R<()> {
        self.call(ipc::Message::new(s::FSYNC).word(h)).map(|_| ())
    }

    /// (size, digest when known).
    pub fn close(&self, h: u64) -> R<(u64, Option<[u8; 32]>)> {
        let r = self.call(ipc::Message::new(s::CLOSE).word(h).word(holder()))?;
        let d = bytes(&r, 2);
        Ok((r.word(0), if r.word(1) == 1 && d.len() == 32 { Some(d[..].try_into().unwrap()) } else { None }))
    }

    pub fn tag(&self, id: u64, tag: &str) -> R<()> {
        self.call(ipc::Message::new(s::TAG).word(id).bytes(tag.as_bytes())).map(|_| ())
    }

    pub fn untag(&self, id: u64, tag: &str) -> R<()> {
        self.call(ipc::Message::new(s::UNTAG).word(id).bytes(tag.as_bytes())).map(|_| ())
    }

    pub fn set_attr(&self, id: u64, key: &str, value: &[u8]) -> R<()> {
        let mut b = Vec::with_capacity(key.len() + 1 + value.len());
        b.extend_from_slice(key.as_bytes());
        b.push(0);
        b.extend_from_slice(value);
        self.call(ipc::Message::new(s::SETATTR).word(id).bytes(&b)).map(|_| ())
    }

    pub fn get_attr(&self, id: u64, key: &str) -> R<Option<Vec<u8>>> {
        match self.call(ipc::Message::new(s::GETATTR).word(id).bytes(key.as_bytes())) {
            Ok(r) => Ok(Some(bytes(&r, 0))),
            Err(e) if e.not_found() => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn del_attr(&self, id: u64, key: &str) -> R<()> {
        self.call(ipc::Message::new(s::DELATTR).word(id).bytes(key.as_bytes())).map(|_| ())
    }

    pub fn attrs(&self, id: u64) -> R<Vec<(String, Vec<u8>)>> {
        let r = self.call(ipc::Message::new(s::ATTRS).word(id))?;
        let b = bytes(&r, 0);
        let parts: Vec<&[u8]> = b.split(|&c| c == 0).collect();
        Ok(parts.chunks(2).filter(|p| p.len() == 2 && !p[0].is_empty()).map(|p| (String::from_utf8_lossy(p[0]).into_owned(), p[1].to_vec())).collect())
    }

    /// One page of a tag query: (ids, next cursor).
    pub fn find_page(&self, query: &str, cursor: Option<Cursor>, max: usize) -> R<(Vec<u64>, Option<Cursor>)> {
        let (c, a, b) = match cursor {
            Some((a, b)) => (1, a, b),
            None => (0, 0, 0),
        };
        let r = self.call(ipc::Message::new(s::FIND).word(c).word(a).word(b).word(max.min(s::FIND_MAX) as u64).bytes(query.as_bytes()))?;
        let n = r.word(0) as usize;
        let ids = (0..n).map(|i| r.word(4 + i)).collect();
        Ok((ids, if r.word(1) == 1 { Some((r.word(2), r.word(3))) } else { None }))
    }

    /// Every node matching a tag query.
    pub fn find(&self, query: &str) -> R<Vec<u64>> {
        let mut out = Vec::new();
        let mut cursor = None;
        loop {
            let (ids, next) = self.find_page(query, cursor, s::FIND_MAX)?;
            out.extend(ids);
            match next {
                Some(c) => cursor = Some(c),
                None => return Ok(out),
            }
        }
    }

    /// The node holding `installed` with a unique tag (`program:gpu`), if any.
    pub fn installed(&self, tag: &str) -> R<Option<u64>> {
        match self.call(ipc::Message::new(s::INSTALLED).bytes(tag.as_bytes())) {
            Ok(r) => Ok(Some(r.word(0))),
            Err(e) if e.not_found() => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Every entry of a folder.
    pub fn list(&self, path: &str) -> R<Vec<ListEntry>> {
        let mut out: Vec<ListEntry> = Vec::new();
        loop {
            let after = out.last().map(|e| e.name.clone()).unwrap_or_default();
            let body = alloc::format!("{path}\0{after}");
            let r = self.call(ipc::Message::new(s::LIST).bytes(body.as_bytes()))?;
            let more = r.word(1) == 1;
            let b = bytes(&r, 2);
            for e in b.split(|&c| c == 0).filter(|e| !e.is_empty()) {
                let line = String::from_utf8_lossy(e);
                let mut p = line.splitn(4, ' ');
                let kind = p.next().unwrap_or("f");
                let id = p.next().and_then(|x| x.parse().ok()).unwrap_or(0);
                let size = p.next().and_then(|x| x.parse().ok()).unwrap_or(0);
                out.push(ListEntry { folder: kind == "d", id, size, name: p.next().unwrap_or("?").to_string() });
            }
            if !more || r.word(0) == 0 {
                return Ok(out);
            }
        }
    }

    /// Gives `id` the alias `path`; returns the node that lost it to us (0 = none).
    pub fn alias_set(&self, id: u64, path: &str, replace: bool) -> R<u64> {
        Ok(self.call(ipc::Message::new(s::ALIAS_SET).word(id).word(replace as u64).bytes(path.as_bytes()))?.word(0))
    }

    /// Removes an alias; returns the node it named.
    pub fn alias_del(&self, path: &str) -> R<u64> {
        Ok(self.call(ipc::Message::new(s::ALIAS_DEL).bytes(path.as_bytes()))?.word(0))
    }

    /// Moves an alias or folder; returns the node whose alias was replaced (0 = none).
    pub fn alias_move(&self, from: &str, to: &str, replace: bool) -> R<u64> {
        let body = alloc::format!("{from}\0{to}");
        Ok(self.call(ipc::Message::new(s::ALIAS_MOVE).word(replace as u64).bytes(body.as_bytes()))?.word(0))
    }

    /// Change notices for `path` (a folder: its entries too): `ntf` is signalled with `bits`
    /// when some are queued. Returns the watch.
    pub fn watch(&self, path: &str, ntf: CapSlot, bits: u64) -> R<u64> {
        Ok(self.call(ipc::Message::new(s::WATCH).word(bits).word(holder()).bytes(path.as_bytes()).cap(ntf))?.word(0))
    }

    /// The notices queued for a watch, (CHANGE_* bits, entry name) each, and whether some
    /// were dropped.
    pub fn watch_read(&self, watch: u64) -> R<(Vec<(u64, String)>, bool)> {
        let (mut out, mut lost) = (Vec::new(), false);
        loop {
            let r = self.call(ipc::Message::new(s::WATCH_READ).word(watch))?;
            lost |= r.word(1) == 1;
            for e in bytes(&r, 3).split(|&c| c == 0).filter(|e| !e.is_empty()) {
                let line = String::from_utf8_lossy(e);
                let (kind, name) = line.split_once(' ').unwrap_or((&line, ""));
                out.push((kind.parse().unwrap_or(0), name.to_string()));
            }
            if r.word(2) != 1 || r.word(0) == 0 {
                return Ok((out, lost));
            }
        }
    }

    pub fn unwatch(&self, watch: u64) -> R<()> {
        self.call(ipc::Message::new(s::UNWATCH).word(watch)).map(|_| ())
    }

    pub fn mkdir(&self, path: &str) -> R<()> {
        self.call(ipc::Message::new(s::MKDIR).bytes(path.as_bytes())).map(|_| ())
    }

    pub fn rmdir(&self, path: &str) -> R<()> {
        self.call(ipc::Message::new(s::RMDIR).bytes(path.as_bytes())).map(|_| ())
    }

    pub fn delete(&self, id: u64) -> R<()> {
        self.call(ipc::Message::new(s::DELETE).word(id)).map(|_| ())
    }

    /// `seq size time writer digest` lines.
    pub fn history(&self, id: u64) -> R<String> {
        let r = self.call(ipc::Message::new(s::HISTORY).word(id))?;
        Ok(String::from_utf8_lossy(&bytes(&r, 0)).into_owned())
    }

    pub fn restore(&self, id: u64, seq: u64) -> R<()> {
        self.call(ipc::Message::new(s::RESTORE).word(id).word(seq)).map(|_| ())
    }

    // --- replication (CasFS C7) --------------------------------------------------------------


    /// A node's content as (chunk digest, length); `None` when it is inline (read it).
    pub fn chunks(&self, id: u64) -> R<Option<ChunkList>> {
        let mut out = Vec::new();
        loop {
            let r = self.call(ipc::Message::new(s::CHUNKS).word(id).word(out.len() as u64))?;
            if r.word(1) == 1 {
                return Ok(None);
            }
            let total = r.word(0) as usize;
            let b = bytes(&r, 2);
            for e in b.as_chunks::<{ s::CHUNK_ENTRY }>().0 {
                out.push((e[..32].try_into().unwrap(), u32::from_le_bytes(e[32..36].try_into().unwrap())));
            }
            if out.len() >= total || b.is_empty() {
                return Ok(Some(out));
            }
        }
    }

    /// A chunk's bytes (`len` of them).
    pub fn chunk_read(&self, digest: &[u8; 32], len: u32) -> R<Vec<u8>> {
        let mut out = Vec::with_capacity(len as usize);
        while out.len() < len as usize {
            let r = self.call(ipc::Message::new(s::CHUNK_READ).word(out.len() as u64).word((len as usize - out.len()) as u64).bytes(digest))?;
            let b = bytes(&r, 0);
            if b.is_empty() {
                break;
            }
            out.extend_from_slice(&b);
        }
        Ok(out)
    }

    /// Which of `digests` this store lacks.
    pub fn sync_need(&self, digests: &[[u8; 32]]) -> R<Vec<bool>> {
        let mut out = Vec::new();
        for batch in digests.chunks(s::room(0) / 32) {
            let mut b = Vec::with_capacity(batch.len() * 32);
            for d in batch {
                b.extend_from_slice(d);
            }
            let r = self.call(ipc::Message::new(s::SYNC_NEED).bytes(&b))?;
            out.extend(bytes(&r, 0).iter().map(|&x| x != 0));
        }
        Ok(out)
    }

    /// Hand this store a chunk (it checks the digest).
    pub fn sync_chunk(&self, digest: &[u8; 32], data: &[u8]) -> R<()> {
        let mut slot = 0;
        let mut off = 0;
        loop {
            let end = (off + s::room(3)).min(data.len());
            let r = self.call(ipc::Message::new(s::SYNC_CHUNK).word(slot).word(data.len() as u64).word(off as u64).bytes(&data[off..end]))?;
            slot = r.word(0);
            off = end;
            if off >= data.len() {
                break;
            }
        }
        self.call(ipc::Message::new(s::SYNC_CHUNK_END).word(slot).bytes(digest)).map(|_| ())
    }

    /// Make `list` (chunks this store holds) node `id`'s content, whose digest is `digest`.
    pub fn sync_set(&self, id: u64, list: &[([u8; 32], u32)], digest: &[u8; 32]) -> R<()> {
        let mut slot = 0;
        for batch in list.chunks((s::room(1) / s::CHUNK_ENTRY).max(1)) {
            let mut b = Vec::with_capacity(batch.len() * s::CHUNK_ENTRY);
            for (d, len) in batch {
                b.extend_from_slice(d);
                b.extend_from_slice(&len.to_le_bytes());
            }
            slot = self.call(ipc::Message::new(s::SYNC_LIST).word(slot).bytes(&b))?.word(0);
        }
        self.call(ipc::Message::new(s::SYNC_SET).word(id).word(slot).bytes(digest)).map(|_| ())
    }

    pub fn digest(&self, id: u64) -> R<[u8; 32]> {
        let r = self.call(ipc::Message::new(s::DIGEST).word(id))?;
        let b = bytes(&r, 0);
        b.get(..32).and_then(|d| d.try_into().ok()).ok_or(Error { errno: 5, msg: String::from("short digest") })
    }

    pub fn verify(&self, id: u64) -> R<()> {
        self.call(ipc::Message::new(s::VERIFY).word(id)).map(|_| ())
    }

    pub fn info(&self) -> R<[u64; 16]> {
        let r = self.call(ipc::Message::new(s::INFO))?;
        let mut w = [0u64; 16];
        for (i, x) in w.iter_mut().enumerate() {
            *x = r.word(i);
        }
        Ok(w)
    }

    /// Runs the cleaner on up to `max` segments: (segments emptied, bytes moved).
    pub fn clean(&self, max: u64) -> R<(u64, u64)> {
        let r = self.call(ipc::Message::new(s::CLEAN).word(max))?;
        Ok((r.word(0), r.word(1)))
    }

    /// A snapshot operation (`s::SNAP_*`) on `name`; the reply text.
    pub fn snapshot(&self, op: u64, name: &str, query: &str) -> R<String> {
        let body = alloc::format!("{name}\0{query}");
        let r = self.call(ipc::Message::new(s::SNAPSHOT).word(op).bytes(body.as_bytes()))?;
        Ok(String::from_utf8_lossy(&bytes(&r, 0)).into_owned())
    }

    /// Where bytes went in casd since it started (`key value` lines; s::IO_STATS).
    pub fn io_stats(&self) -> R<String> {
        let r = self.call(ipc::Message::new(s::IO_STATS))?;
        Ok(String::from_utf8_lossy(&bytes(&r, 0)).into_owned())
    }

    /// The caller's home folder, and whether the caller is a service.
    pub fn home(&self) -> R<(bool, String)> {
        let r = self.call(ipc::Message::new(s::HOME))?;
        Ok((r.word(0) != 0, String::from_utf8_lossy(&bytes(&r, 1)).into_owned()))
    }

    /// What the caller keeps in this store and may keep: (bytes, byte quota, nodes, node
    /// quota, open handles); quotas are u64::MAX when there is none.
    pub fn usage(&self) -> R<[u64; 5]> {
        let r = self.call(ipc::Message::new(s::USAGE).word(0))?;
        Ok([r.word(0), r.word(1), r.word(2), r.word(3), r.word(4)])
    }

    /// Every owner's usage here (admins).
    pub fn usage_all(&self) -> R<Vec<Usage>> {
        let r = self.call(ipc::Message::new(s::USAGE).word(1))?;
        let text = String::from_utf8_lossy(&bytes(&r, 0)).into_owned();
        Ok(text
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split('\t').collect();
                Some((String::from(*f.first()?), f.get(1)?.parse().ok()?, f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?, f.get(4)?.parse().ok()?))
            })
            .collect())
    }

    /// Gives casd the secret of an encrypted pool (empty: there is none).
    pub fn unlock(&self, secret: &[u8]) -> R<()> {
        self.call(ipc::Message::new(s::UNLOCK).bytes(secret)).map(|_| ())
    }

    // --- conveniences ---------------------------------------------------------------------

    /// The whole content of a node.
    pub fn read_all(&self, id: u64) -> R<Vec<u8>> {
        let size = self.resolve(&alloc::format!("#{id}"))?.size as usize;
        if size <= s::MAX_BYTES * 4 {
            let mut out = alloc::vec![0u8; size];
            let n = self.read(NODE | id, 0, &mut out)?;
            out.truncate(n);
            return Ok(out);
        }
        let mut f = Frame::new(size.min(BULK))?;
        let mut out = Vec::with_capacity(size);
        while out.len() < size {
            let want = (size - out.len()).min(BULK);
            let n = self.read_frame(NODE | id, out.len() as u64, want, f.cap, 0)?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&f.slice()[..n]);
        }
        Ok(out)
    }

    /// A new node holding `data`; returns (id, digest).
    pub fn put(&self, tags: &[&str], alias: Option<&str>, replace: bool, data: &[u8]) -> R<(u64, Option<[u8; 32]>)> {
        let id = self.create(tags, alias, replace)?;
        let (h, _) = self.open(id, s::OPEN_WRITE)?;
        if !data.is_empty()
            && let Err(e) = self.write(h, 0, data)
        {
            let _ = self.close(h);
            let _ = self.delete(id);
            return Err(e);
        }
        let (_, d) = self.close(h)?;
        Ok((id, d))
    }

    /// Replaces the content of an existing node.
    pub fn rewrite(&self, id: u64, data: &[u8]) -> R<()> {
        let (h, _) = self.open(id, s::OPEN_WRITE | s::OPEN_TRUNC)?;
        let r = if data.is_empty() { Ok(0) } else { self.write(h, 0, data) };
        let c = self.close(h);
        r.and(c).map(|_| ())
    }

    /// The content of the installed node with a unique tag, if any.
    pub fn installed_bytes(&self, tag: &str) -> R<Option<Vec<u8>>> {
        match self.installed(tag)? {
            Some(id) => self.read_all(id).map(Some),
            None => Ok(None),
        }
    }

    /// What to run for an identity (`program:netd`), given the boot image's copy: the
    /// store's installed node, unless the boot image carries content the store has never
    /// seen as a `ramdisk` node (a new flash wins until a package is installed after it).
    /// Returns (bytes, "store" | "ramdisk"); None when neither has it.
    pub fn prefer(&self, ident: &str, ramdisk: Option<&[u8]>) -> Option<(Vec<u8>, &'static str)> {
        let from_ramdisk = || ramdisk.map(|r| (r.to_vec(), "ramdisk"));
        let Ok(Some(holder)) = self.installed(ident) else { return from_ramdisk() };
        let Ok(st) = self.stat(holder) else { return from_ramdisk() };
        if let Some(r) = ramdisk {
            let d = *blake3::hash(r).as_bytes();
            if st.digest == Some(d) {
                return from_ramdisk();
            }
            // What is installed is another boot image's copy (one booted since, say a
            // rollback image): this image's own copy runs, not that one. Only a package's
            // version (`pkg update`) outranks the image that is running.
            if st.tags.iter().any(|t| t == "ramdisk") {
                return from_ramdisk();
            }
            let seen = self.find(&alloc::format!("{ident} ramdisk")).unwrap_or_default().into_iter().any(|id| self.stat(id).is_ok_and(|s| s.digest == Some(d)));
            if !seen {
                return from_ramdisk();
            }
        }
        match self.read_all(holder) {
            Ok(b) => Some((b, "store")),
            Err(_) => from_ramdisk(),
        }
    }

    /// Moves `installed` for an identity back to the newest other version (a failed trial,
    /// `pkg rollback`). Returns the node now installed.
    pub fn rollback(&self, ident: &str) -> R<Option<u64>> {
        let current = self.installed(ident)?;
        let mut best: Option<(u64, u64)> = None;
        // (Not one that is still arriving: review 4, M8. A rollback during a download
        // made the half-received file the installed one.)
        for id in self.find(&alloc::format!("{ident} -installed -incoming"))? {
            let st = self.stat(id)?;
            if Some(id) != current && best.is_none_or(|(c, _)| st.created > c) {
                best = Some((st.created, id));
            }
        }
        let Some((_, prev)) = best else { return Ok(None) };
        self.tag(prev, "installed")?;
        if let Some(cur) = current
            && let Ok(st) = self.stat(cur)
            && let Some(alias) = st.aliases.first()
        {
            let _ = self.alias_set(prev, alias, true);
        }
        Ok(Some(prev))
    }

    /// The content at an alias, if there is a node there.
    pub fn read_path(&self, path: &str) -> R<Option<Vec<u8>>> {
        match self.resolve(path) {
            Ok(Resolved { entry: Entry::Node(n), .. }) => self.read_all(n).map(Some),
            Ok(_) => Ok(None),
            Err(e) if e.not_found() => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Writes `data` at an alias: the node there gets new content, or a new node with
    /// `tags` is made.
    pub fn write_path(&self, path: &str, tags: &[&str], data: &[u8]) -> R<u64> {
        match self.resolve(path) {
            Ok(Resolved { entry: Entry::Node(n), .. }) => self.rewrite(n, data).map(|_| n),
            Ok(_) => Err(Error { errno: 21, msg: alloc::format!("{path}: is a folder") }),
            Err(e) if e.not_found() => self.put(tags, Some(path), false, data).map(|(id, _)| id),
            Err(e) => Err(e),
        }
    }
}

