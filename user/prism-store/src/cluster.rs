//! The machine's store as one: every node's `casd`, reached through the fabric (One-machine
//! proposal Section 3.4.1, remote store access). A lookup tries this node's store first,
//! then the others. Every id it returns names the node that holds it (`REMOTE | tag << 44 |
//! id`, this node's included), so a later call goes straight there and an id stays valid
//! wherever its holder runs. Folder
//! listings and tag queries are merged across nodes. New nodes are created here (data lands
//! where the writer runs); a node tagged `backup` is also copied to another node by casd,
//! and when its own node is gone a lookup falls back to that copy.
//!
//! The federation lives in the client so that no casd ever waits on another casd (two
//! stores calling each other would deadlock until the fabric times out). Bulk transfers
//! cross nodes as word-sized requests: capabilities (frames) do not travel through the
//! fabric, so a remote store is slower for big files than the local one.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, fabric};
use prism_rt::{ipc, mem};
use spin::Mutex;

use crate::{Entry, Error, ListEntry, R, Resolved, Stat, Store};

/// An id or handle from another node's store.
pub const REMOTE: u64 = 1 << 60;
const TAG_SHIFT: u32 = 44;
const TAG_MASK: u64 = 0xffff << TAG_SHIFT;

/// A node with a store: (tag, node name, its store's endpoint through the fabric).
pub type Peer = (u16, String, CapSlot);

/// Peers seen through each fabric capability, and when (ms). The endpoints are fabricd's
/// proxies, badged with the badge of the capability that looked them up: a program acting
/// for several people (webd) keeps each person's apart, so one person's calls to another
/// node's store never travel with someone else's badge (review D3).
static PEERS: Mutex<Vec<(CapSlot, u64, Vec<Peer>)>> = Mutex::new(Vec::new());
/// This node's (tag, name), and the node name of the program's info page when it was read
/// (empty for services, which never move).
static ME: Mutex<Option<(String, u16, String)>> = Mutex::new(None);
const REFRESH_MS: u64 = 5000;

/// A node's short tag: the low 16 bits of its fabric id (its MAC).
fn tag_of(id: u64) -> u16 {
    id as u16
}

fn global(tag: u16, id: u64) -> u64 {
    REMOTE | ((tag as u64) << TAG_SHIFT) | id
}

/// (tag, the id as that node's store knows it) of a possibly remote id.
pub fn split(id: u64) -> (Option<u16>, u64) {
    if id & REMOTE == 0 {
        (None, id)
    } else {
        (Some(((id & TAG_MASK) >> TAG_SHIFT) as u16), id & !(REMOTE | TAG_MASK))
    }
}

#[derive(Clone, Copy)]
pub struct Cluster {
    pub local: Store,
    fabric: CapSlot,
}

impl Cluster {
    pub const fn new(local: CapSlot, fabric: CapSlot) -> Cluster {
        Cluster { local: Store(local), fabric }
    }

    // --- peers -------------------------------------------------------------------------------

    /// This node's (tag, name). Re-read when the program finds itself on another node (procd
    /// rewrites the info page when it moves a process).
    pub fn me(&self) -> (u16, String) {
        let here = prism_abi::ProgramInfo::current().node();
        if let Some((h, t, n)) = ME.lock().clone()
            && h == here
        {
            return (t, n);
        }
        PEERS.lock().clear();
        let m = match ipc::Message::new(fabric::SELF).call(self.fabric) {
            Ok(r) if r.label() == 0 => {
                let mut b = [0u8; 128];
                let n = r.bytes_at(1 + fabric::NODE_WORDS, &mut b);
                let name = b[..n].split(|&c| c == 0).next().map(|x| String::from_utf8_lossy(x).into_owned()).unwrap_or_default();
                (tag_of(r.word(1)), name)
            }
            _ => (0, String::new()),
        };
        *ME.lock() = Some((String::from(here), m.0, m.1.clone()));
        m
    }

    /// Every other node with a store: (tag, name, endpoint).
    pub fn peers(&self) -> Vec<Peer> {
        let now = prism_rt::sys::uptime_ms();
        if let Some((_, at, p)) = PEERS.lock().iter().find(|e| e.0 == self.fabric)
            && now < at + REFRESH_MS
        {
            return p.clone();
        }
        let (_, my_name) = self.me();
        // Node names and ids, then the nodes that registered a store.
        let mut ids: Vec<(String, u64)> = Vec::new();
        if let Ok(r) = ipc::Message::new(fabric::NODES).call(self.fabric)
            && r.label() == 0
        {
            let n = r.word(0) as usize;
            let mut b = alloc::vec![0u8; prism_abi::IPC_DATA_BYTES];
            let k = r.bytes_at(1 + n * fabric::NODE_WORDS, &mut b);
            let names: Vec<&[u8]> = b[..k].split(|&c| c == 0).collect();
            for i in 0..n {
                let name = names.get(i * 2).map(|x| String::from_utf8_lossy(x).into_owned()).unwrap_or_default();
                ids.push((name, r.word(1 + i * fabric::NODE_WORDS)));
            }
        }
        let mut with_store: Vec<String> = Vec::new();
        if let Ok(r) = ipc::Message::new(fabric::SERVICES).call(self.fabric)
            && r.label() == 0
        {
            let mut b = alloc::vec![0u8; prism_abi::IPC_DATA_BYTES];
            let k = r.bytes_at(1, &mut b);
            for e in b[..k].split(|&c| c == 0) {
                if let Some(node) = String::from_utf8_lossy(e).strip_prefix("store@") {
                    with_store.push(node.to_string());
                }
            }
        }
        let old = {
            let mut all = PEERS.lock();
            all.iter().position(|e| e.0 == self.fabric).map(|i| all.swap_remove(i).2).unwrap_or_default()
        };
        let mut peers = Vec::new();
        for name in with_store.into_iter().filter(|n| *n != my_name) {
            let Some(&(_, id)) = ids.iter().find(|(n, _)| *n == name) else { continue };
            let cap = match old.iter().find(|(_, n, _)| *n == name) {
                Some(&(_, _, c)) => Some(c),
                None => match ipc::Message::new(fabric::LOOKUP).bytes(alloc::format!("store@{name}").as_bytes()).call(self.fabric) {
                    Ok(r) if r.label() == 0 => r.caps().first().copied(),
                    _ => None,
                },
            };
            if let Some(c) = cap {
                peers.push((tag_of(id), name, c));
            }
        }
        // Proxies of nodes that left are given back.
        for (_, name, c) in &old {
            if !peers.iter().any(|(_, n, _)| n == name) {
                let _ = prism_rt::cap::delete(*c);
            }
        }
        PEERS.lock().push((self.fabric, now, peers.clone()));
        peers
    }

    /// The other nodes' store endpoints looked up through `fabric` are given back: its holder
    /// stops acting for whoever it was badged for (webd, when a person's session ends).
    pub fn forget(fabric: CapSlot) {
        let gone = {
            let mut all = PEERS.lock();
            all.iter().position(|e| e.0 == fabric).map(|i| all.swap_remove(i).2).unwrap_or_default()
        };
        for (_, _, c) in gone {
            let _ = prism_rt::cap::delete(c);
        }
    }

    fn peer(&self, tag: u16) -> R<Store> {
        self.peers().into_iter().find(|p| p.0 == tag).map(|p| Store(p.2)).ok_or(Error { errno: 2, msg: String::from("that node is not in the cluster now") })
    }

    /// The store holding `id`, the id it knows, and its node's tag.
    fn at(&self, id: u64) -> R<(Store, u64, Option<u16>)> {
        let me = self.me().0;
        match split(id) {
            (None, l) => Ok((self.local, l, Some(me))),
            (Some(t), l) if t == me => Ok((self.local, l, Some(t))),
            (Some(t), l) => Ok((self.peer(t)?, l, Some(t))),
        }
    }

    fn back(tag: Option<u16>, id: u64) -> u64 {
        match tag {
            Some(t) => global(t, id),
            None => id,
        }
    }

    fn here(&self, id: u64) -> u64 {
        global(self.me().0, id)
    }

    /// The node an id lives on, for people (`#5@prism-5fb6`).
    pub fn label(&self, id: u64) -> String {
        match split(id) {
            (None, l) => alloc::format!("#{l}"),
            (Some(t), l) if t == self.me().0 => alloc::format!("#{l}"),
            (Some(t), l) => {
                let name = self.peers().into_iter().find(|p| p.0 == t).map(|p| p.1).unwrap_or_else(|| alloc::format!("{t:04x}"));
                alloc::format!("#{l}@{name}")
            }
        }
    }

    // --- lookups -----------------------------------------------------------------------------

    /// A path (this node's store, then the others, then backup copies), `#id`, `#id@node`
    /// or `@digest`.
    pub fn resolve(&self, target: &str) -> R<Resolved> {
        let t = target.trim();
        if let Some(rest) = t.strip_prefix('#')
            && let Some((id, node)) = rest.split_once('@')
        {
            let p = self.peers().into_iter().find(|p| p.1 == node).ok_or(Error { errno: 2, msg: alloc::format!("no node {node}") })?;
            let r = Store(p.2).resolve(&alloc::format!("#{id}"))?;
            return Ok(Self::retag(r, Some(p.0)));
        }
        if let Some(id) = t.strip_prefix('#').and_then(|x| x.parse::<u64>().ok())
            && id & REMOTE != 0
        {
            let (s, l, tag) = self.at(id)?;
            return Ok(Self::retag(s.resolve(&alloc::format!("#{l}"))?, tag));
        }
        match self.local.resolve(t) {
            Err(e) if e.not_found() && t.starts_with('/') => {}
            Ok(r) => return Ok(Self::retag(r, Some(self.me().0))),
            other => return other,
        }
        for (tag, _, cap) in self.peers() {
            if let Ok(r) = Store(cap).resolve(t) {
                return Ok(Self::retag(r, Some(tag)));
            }
        }
        // The node holding it may be gone: a backup copy answers for it.
        let q = alloc::format!("backup-alias:{t}");
        if let Ok(Some(id)) = self.find(&q).map(|v| v.into_iter().next())
            && let Ok(r) = self.resolve(&alloc::format!("#{id}"))
        {
            return Ok(r);
        }
        Err(Error { errno: 2, msg: alloc::format!("{t}: not found on any node") })
    }

    fn retag(mut r: Resolved, tag: Option<u16>) -> Resolved {
        r.entry = match r.entry {
            Entry::Node(n) => Entry::Node(Self::back(tag, n)),
            Entry::Folder(f) => Entry::Folder(Self::back(tag, f)),
        };
        r
    }

    pub fn node(&self, target: &str) -> R<u64> {
        match self.resolve(target)?.entry {
            Entry::Node(n) => Ok(n),
            Entry::Folder(_) => Err(Error { errno: 21, msg: alloc::format!("{target}: is a folder") }),
        }
    }

    pub fn stat(&self, id: u64) -> R<Stat> {
        let (s, l, _) = self.at(id)?;
        s.stat(l)
    }

    /// A new node on this node (data lands where the writer runs).
    pub fn create(&self, tags: &[&str], alias: Option<&str>, replace: bool) -> R<u64> {
        self.local.create(tags, alias, replace).map(|id| self.here(id))
    }

    pub fn mkdir(&self, path: &str) -> R<()> {
        self.local.mkdir(path)
    }

    pub fn info(&self) -> R<[u64; 16]> {
        self.local.info()
    }

    /// Every node matching a tag query, on every node.
    pub fn find(&self, query: &str) -> R<Vec<u64>> {
        let mut out: Vec<u64> = self.local.find(query)?.into_iter().map(|i| self.here(i)).collect();
        for (tag, _, cap) in self.peers() {
            if let Ok(ids) = Store(cap).find(query) {
                out.extend(ids.into_iter().map(|i| global(tag, i)));
            }
        }
        Ok(out)
    }

    /// Records by tag query, on every node: each original, and a backup copy only while the
    /// node of its original is out of reach (then it stands in, once per original). casd
    /// never deletes a copy with its original, so a copy whose original's node is up is
    /// left over from a deleted record and must not bring it back.
    pub fn records(&self, query: &str) -> R<Vec<u64>> {
        let mut out = self.find(&alloc::format!("{query} -backup-copy"))?;
        let mut up: Vec<u16> = self.peers().iter().map(|p| p.0).collect();
        up.push(self.me().0);
        let mut origins: Vec<String> = Vec::new();
        for id in self.find(&alloc::format!("{query} backup-copy"))? {
            let Ok(st) = self.stat(id) else { continue };
            let Some(origin) = st.tag_value("backup-of") else { continue };
            let node = origin.split('.').next().and_then(|t| u16::from_str_radix(t, 16).ok());
            if node.is_none_or(|t| up.contains(&t)) || origins.iter().any(|o| o == origin) {
                continue;
            }
            origins.push(String::from(origin));
            out.push(id);
        }
        Ok(out)
    }

    /// The backup copies of a node (by its id from this client), on every node.
    pub fn copies_of(&self, id: u64) -> R<Vec<u64>> {
        let (tag, local) = match split(id) {
            (Some(t), l) => (t, l),
            (None, l) => (self.me().0, l),
        };
        self.find(&alloc::format!("backup-copy backup-of:{tag:04x}.{local}"))
    }

    /// A folder as the union of every node's folder at that path (this node's entries win a
    /// name clash).
    pub fn list(&self, path: &str) -> R<Vec<ListEntry>> {
        let mut found = false;
        let mut out: Vec<ListEntry> = match self.local.list(path) {
            Ok(v) => {
                found = true;
                v.into_iter().map(|mut e| {
                    e.id = self.here(e.id);
                    e
                })
                .collect()
            }
            Err(e) if e.not_found() => Vec::new(),
            Err(e) => return Err(e),
        };
        for (tag, _, cap) in self.peers() {
            if let Ok(v) = Store(cap).list(path) {
                found = true;
                for mut e in v {
                    if !out.iter().any(|x| x.name == e.name) {
                        e.id = global(tag, e.id);
                        out.push(e);
                    }
                }
            }
        }
        if !found {
            return Err(Error { errno: 2, msg: alloc::format!("{path}: not found on any node") });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn installed(&self, ident: &str) -> R<Option<u64>> {
        if let Some(id) = self.local.installed(ident)? {
            return Ok(Some(self.here(id)));
        }
        for (tag, _, cap) in self.peers() {
            if let Ok(Some(id)) = Store(cap).installed(ident) {
                return Ok(Some(global(tag, id)));
            }
        }
        Ok(None)
    }

    // --- content -----------------------------------------------------------------------------

    pub fn open(&self, id: u64, flags: u64) -> R<(u64, u64)> {
        let (s, l, tag) = self.at(id)?;
        let (h, size) = s.open(l, flags)?;
        Ok((Self::back(tag, h), size))
    }

    pub fn read(&self, h: u64, off: u64, out: &mut [u8]) -> R<usize> {
        let (s, l, tag) = self.at(h)?;
        if tag == Some(self.me().0) && out.len() > prism_abi::store::MAX_BYTES * 4 {
            return s.read_bulk(l, off, out);
        }
        s.read(l, off, out)
    }

    pub fn write(&self, h: u64, off: u64, data: &[u8]) -> R<u64> {
        let (s, l, tag) = self.at(h)?;
        if tag != Some(self.me().0) {
            // No frames across nodes: word-sized pieces.
            let mut size = 0;
            for (i, piece) in data.chunks(prism_abi::store::MAX_BYTES).enumerate() {
                let at = if off == u64::MAX { u64::MAX } else { off + (i * prism_abi::store::MAX_BYTES) as u64 };
                size = s.write_small(l, at, piece)?;
            }
            return Ok(size);
        }
        s.write(l, off, data)
    }

    /// Fills `frame` from `frame_off`; across nodes through word-sized reads.
    pub fn read_frame(&self, h: u64, off: u64, len: usize, frame: CapSlot, frame_off: usize) -> R<usize> {
        let (s, l, tag) = self.at(h)?;
        if tag == Some(self.me().0) {
            return s.read_frame(l, off, len, frame, frame_off);
        }
        with_frame(frame, frame_off + len, Rights::RW, |b| s.read(l, off, &mut b[frame_off..frame_off + len]))
    }

    /// Writes the first `len` bytes of `frame`; across nodes through word-sized writes.
    pub fn write_frame(&self, h: u64, off: u64, len: usize, frame: CapSlot) -> R<(u64, u64)> {
        let (s, l, tag) = self.at(h)?;
        if tag == Some(self.me().0) {
            return s.write_frame(l, off, len, frame);
        }
        let size = with_frame(frame, len, Rights::READ, |b| {
            let mut size = 0;
            for (i, piece) in b[..len].chunks(prism_abi::store::MAX_BYTES).enumerate() {
                let at = if off == u64::MAX { u64::MAX } else { off + (i * prism_abi::store::MAX_BYTES) as u64 };
                size = s.write_small(l, at, piece)?;
            }
            Ok(size)
        })?;
        Ok((len as u64, size))
    }

    pub fn truncate(&self, h: u64, size: u64) -> R<()> {
        let (s, l, _) = self.at(h)?;
        s.truncate(l, size)
    }

    pub fn fsync(&self, h: u64) -> R<()> {
        let (s, l, _) = self.at(h)?;
        s.fsync(l)
    }

    pub fn close(&self, h: u64) -> R<(u64, Option<[u8; 32]>)> {
        let (s, l, _) = self.at(h)?;
        s.close(l)
    }

    pub fn read_all(&self, id: u64) -> R<Vec<u8>> {
        let (s, l, tag) = self.at(id)?;
        if tag == Some(self.me().0) {
            return s.read_all(l);
        }
        let size = s.resolve(&alloc::format!("#{l}"))?.size as usize;
        let mut out = alloc::vec![0u8; size];
        let n = s.read(crate::NODE | l, 0, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    // --- metadata ----------------------------------------------------------------------------

    pub fn tag(&self, id: u64, t: &str) -> R<()> {
        let (s, l, _) = self.at(id)?;
        s.tag(l, t)
    }

    pub fn untag(&self, id: u64, t: &str) -> R<()> {
        let (s, l, _) = self.at(id)?;
        s.untag(l, t)
    }

    pub fn set_attr(&self, id: u64, k: &str, v: &[u8]) -> R<()> {
        let (s, l, _) = self.at(id)?;
        s.set_attr(l, k, v)
    }

    pub fn get_attr(&self, id: u64, k: &str) -> R<Option<Vec<u8>>> {
        let (s, l, _) = self.at(id)?;
        s.get_attr(l, k)
    }

    pub fn del_attr(&self, id: u64, k: &str) -> R<()> {
        let (s, l, _) = self.at(id)?;
        s.del_attr(l, k)
    }

    pub fn attrs(&self, id: u64) -> R<Vec<(String, Vec<u8>)>> {
        let (s, l, _) = self.at(id)?;
        s.attrs(l)
    }

    pub fn delete(&self, id: u64) -> R<()> {
        let (s, l, _) = self.at(id)?;
        s.delete(l)
    }

    pub fn history(&self, id: u64) -> R<String> {
        let (s, l, _) = self.at(id)?;
        s.history(l)
    }

    pub fn restore(&self, id: u64, seq: u64) -> R<()> {
        let (s, l, _) = self.at(id)?;
        s.restore(l, seq)
    }

    pub fn digest(&self, id: u64) -> R<[u8; 32]> {
        let (s, l, _) = self.at(id)?;
        s.digest(l)
    }

    pub fn verify(&self, id: u64) -> R<()> {
        let (s, l, _) = self.at(id)?;
        s.verify(l)
    }

    /// The store holding the path's folder or node: here when it exists here (or nowhere).
    fn owner_of(&self, path: &str) -> (Store, u16) {
        if self.local.resolve(path).is_ok() {
            return (self.local, self.me().0);
        }
        for (tag, _, cap) in self.peers() {
            if Store(cap).resolve(path).is_ok() {
                return (Store(cap), tag);
            }
        }
        (self.local, self.me().0)
    }

    pub fn alias_set(&self, id: u64, path: &str, replace: bool) -> R<u64> {
        let (s, l, tag) = self.at(id)?;
        Ok(Self::back(tag, s.alias_set(l, path, replace)?))
    }

    /// Removes an alias (on the node that holds it); returns the node it named.
    pub fn alias_del(&self, path: &str) -> R<u64> {
        let (s, tag) = self.owner_of(path);
        s.alias_del(path).map(|id| global(tag, id))
    }

    /// Moves an alias within the node that holds it; returns the node whose alias was
    /// replaced (0 = none).
    pub fn alias_move(&self, from: &str, to: &str, replace: bool) -> R<u64> {
        let (s, tag) = self.owner_of(from);
        s.alias_move(from, to, replace).map(|id| if id == 0 { 0 } else { global(tag, id) })
    }

    pub fn rmdir(&self, path: &str) -> R<()> {
        self.owner_of(path).0.rmdir(path)
    }

    // --- writes here ----------------------------------------------------------------------------

    /// Writes `data` at an alias: the node there (on whichever node holds it) gets new
    /// content, or a new node with `tags` is made on this node.
    pub fn write_path(&self, path: &str, tags: &[&str], data: &[u8]) -> R<u64> {
        match self.resolve(path) {
            Ok(Resolved { entry: Entry::Node(n), .. }) => {
                let (h, _) = self.open(n, prism_abi::store::OPEN_WRITE | prism_abi::store::OPEN_TRUNC)?;
                let r = if data.is_empty() { Ok(0) } else { self.write(h, 0, data) };
                let c = self.close(h);
                r.and(c).map(|_| n)
            }
            Ok(_) => Err(Error { errno: 21, msg: alloc::format!("{path}: is a folder") }),
            Err(e) if e.not_found() => self.local.put(tags, Some(path), false, data).map(|(id, _)| self.here(id)),
            Err(e) => Err(e),
        }
    }

    pub fn read_path(&self, path: &str) -> R<Option<Vec<u8>>> {
        match self.resolve(path) {
            Ok(Resolved { entry: Entry::Node(n), .. }) => self.read_all(n).map(Some),
            Ok(_) => Ok(None),
            Err(e) if e.not_found() => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// Runs `f` on a client frame mapped for `len` bytes.
fn with_frame<T>(frame: CapSlot, len: usize, rights: Rights, f: impl FnOnce(&mut [u8]) -> R<T>) -> R<T> {
    let (_, pages) = mem::frame_info(frame).map_err(|_| Error { errno: 22, msg: String::from("not a frame") })?;
    if len > (pages * 4096) as usize {
        return Err(Error { errno: 22, msg: String::from("frame smaller than the length") });
    }
    let va = mem::map_frame(frame, pages, rights).map_err(|_| Error { errno: 5, msg: String::from("map frame") })?;
    // SAFETY: pages pages mapped at va until unmapped below.
    let b = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, (pages * 4096) as usize) };
    let r = f(b);
    let _ = mem::unmap_from(0, va, pages);
    r
}
