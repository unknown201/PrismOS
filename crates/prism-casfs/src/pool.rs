//! The pool: nodes, tags, attributes, aliases and content over the tree and the chunks.
//!
//! Changes are visible as soon as a call returns. They become durable at a commit (a new
//! generation: dirty content is chunked, dirty tree pages are written, then the superblock)
//! or, for an explicit durability point, through the intent log. See proposal Sections 5-7
//! and 13-14.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::btree::{MAX_VAL, Tree};
use crate::cdc;
use crate::codec::{Dec, Enc, get_u32, get_u64};
use crate::crypt::{PoolKey, TAG};
use crate::data::{CHUNK_ENCRYPTED, Data, chunk_blocks};
use crate::dev::BlockDev;
use crate::ilog::{IntentLog, Op};
use crate::keys::{self, k, k1, k1s, k2, k2s, ks, num};
use crate::layout::*;
use crate::pages::PageAlloc;
use crate::policy::{Activity, CommitPolicy, TRIGGERS, Trigger};
use crate::query::{Query, valid_tag};
use crate::{BLOCK, Error, Result};

/// Objects up to this size are stored in the metadata, not as chunks.
pub const INLINE_MAX: usize = 3072;
const INLINE_PART: usize = 1024;
pub const MAX_TAGS: usize = 256;
pub const MAX_ALIASES: usize = 64;
pub const MAX_NAME: usize = 255;
pub const MAX_ATTR_KEY: usize = 64;
pub const MAX_ATTR_VALUE: usize = 64 << 10;
const INLINE_ATTRS: usize = 256;
const HISTORY_DEFAULT: u64 = 32;
const HISTORY_BYTES: u64 = 1 << 30;
const LIST_RUN: usize = 80;
/// Decrypted chunks kept (most recent first), up to this many bytes. A read of a chunk
/// not held here is a block-device round trip and a decryption on the pool's one serving
/// thread; with a Linux node's processes all reading the same configuration, database
/// and log files, four chunks (the old limit) missed almost every time.
const CHUNK_CACHE_BYTES: usize = 64 << 20;
/// What one `maintain` call may move (the cleaner's step between requests).
pub const MAINTAIN_STEP: u64 = 1 << 20;
/// Chunks just stored, kept apart from the read cache (oldest out first): what was written
/// is read again soon (ffmpeg's faststart reads a copy back and rewrites it; materialize
/// re-chunks around a change), and on a slow disk each miss is a request of its own (the
/// faststart bench: 397 MB of client misses per 800 MB written). Apart, so recordings
/// passing through do not push out what readers keep coming back to (a database's pages).
const RECENT_CHUNK_BYTES: usize = 16 << 20;
/// Small chunks (a paged file's pages, PAGE and below) have a cache of their own, least
/// recently used out: a database's pages are what its readers and its next checkpoint come
/// back to, and in the shared read cache recordings passing through pushed them out. A
/// checkpoint's page written into a stored 16 KiB page reads the other 12 KiB first: on a
/// slow disk a device request per page (apilat: 2.2 of a commit's 2.4 s were re-reads).
const PAGE_CACHE_BYTES: usize = 32 << 20;

/// A least-recently-used cache of chunks by number, with a byte budget.
#[derive(Default)]
struct ChunkLru {
    by_id: BTreeMap<u64, (Rc<Vec<u8>>, u64)>,
    by_age: BTreeMap<u64, u64>,
    stamp: u64,
    bytes: usize,
}

impl ChunkLru {
    fn get(&mut self, c: u64) -> Option<Rc<Vec<u8>>> {
        let (b, old) = self.by_id.get_mut(&c)?;
        self.by_age.remove(old);
        self.stamp += 1;
        *old = self.stamp;
        self.by_age.insert(self.stamp, c);
        Some(b.clone())
    }

    fn put(&mut self, c: u64, b: Rc<Vec<u8>>, budget: usize) {
        self.remove(c);
        while self.bytes + b.len() > budget {
            let Some((&age, &old)) = self.by_age.iter().next() else { break };
            self.by_age.remove(&age);
            if let Some((v, _)) = self.by_id.remove(&old) {
                self.bytes -= v.len();
            }
        }
        self.stamp += 1;
        self.bytes += b.len();
        self.by_age.insert(self.stamp, c);
        self.by_id.insert(c, (b, self.stamp));
    }

    fn remove(&mut self, c: u64) {
        if let Some((v, age)) = self.by_id.remove(&c) {
            self.by_age.remove(&age);
            self.bytes -= v.len();
        }
    }

    fn clear(&mut self) {
        *self = ChunkLru::default();
    }
}
/// A node's `chunk_avg` with this bit: fixed pages of the low bits' size (docs/proposals/
/// 2026-11-13-linuxd-waiting-core.md 5.5.1). A file is moved to pages of `PAGE` after
/// `PAGED_AFTER` commits in a row that changed at most `PAGED_MAX_CHANGE` inside it
/// without changing its size (a database's pages; WAL and journals change size).
pub const PAGED: u32 = 1 << 31;
pub const PAGE: u32 = 16 << 10;
const PAGED_AFTER: u8 = 3;
const PAGED_MIN_FILE: u64 = 1 << 20;
const PAGED_MAX_CHANGE: u64 = 64 << 10;
pub const ROOT_FOLDER: u64 = 1;
/// Tags whose holder together with `installed` is unique (proposal Section 5.2).
pub const UNIQUE_KINDS: [&str; 8] = ["program:", "manifest:", "firmware:", "cuda:", "rootfs:", "ui:", "package:", "doc:"];
pub const INSTALLED: &str = "installed";
const NODE_ZOMBIE: u32 = 1;

#[derive(Clone)]
pub struct FormatOptions {
    pub pool_id: [u8; 16],
    pub profile: ChunkProfile,
    /// Segment size in blocks (default 8192 = 32 MiB).
    pub seg_blocks: u64,
    pub time: u64,
    /// Encrypt the pool: the cluster secret (the content key is derived from it, the same
    /// on every node) and 28 random bytes (the salt and nonce of the superblock's seal).
    pub encrypt: Option<(Vec<u8>, [u8; 28])>,
}

impl Default for FormatOptions {
    fn default() -> FormatOptions {
        FormatOptions { pool_id: [0; 16], profile: ChunkProfile::DEFAULT, seg_blocks: 8192, time: 0, encrypt: None }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Handle(pub u64);

/// Where a [`Pool::find`] page ended: (tag set, node).
pub type FindCursor = (u32, u64);

/// One node of a snapshot: (node id, size, content digest).
pub type SnapEntry = (u64, u64, Option<[u8; 32]>);

#[derive(Clone, Copy, Debug, Default)]
pub struct OpenFlags {
    pub write: bool,
    pub truncate: bool,
    pub append: bool,
    /// Every write is durable before it returns.
    pub sync: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Folder(u64),
    Node(u64),
}

#[derive(Clone, Debug)]
pub struct Stat {
    pub id: u64,
    /// The content's BLAKE3, when known (see [`Pool::digest`]).
    pub digest: Option<[u8; 32]>,
    pub size: u64,
    pub owner: u32,
    pub created: u64,
    pub modified: u64,
    pub changed: u64,
    pub tags: Vec<String>,
    pub aliases: Vec<String>,
    pub chunk_avg: u32,
}

#[derive(Clone, Debug)]
pub struct Version {
    pub seq: u64,
    pub size: u64,
    pub time: u64,
    pub writer: u32,
    pub digest: Option<[u8; 32]>,
}

#[derive(Clone, Debug, Default)]
pub struct Info {
    pub generation: u64,
    pub pages_used: u64,
    pub pages_total: u64,
    pub segments_used: u64,
    pub segments_total: u64,
    pub segment_bytes: u64,
    pub commits: [u64; TRIGGERS],
    pub ilog_writes: u64,
    /// Segments the cleaner emptied, and the bytes it moved, since mount.
    pub cleaned_segments: u64,
    pub cleaned_bytes: u64,
    pub encrypted: bool,
    pub dirty_bytes: u64,
    pub dirty_pages: usize,
}

// ---------------------------------------------------------------------------------------
// Records

#[derive(Clone, Debug, Default)]
struct NodeRec {
    object: u64,
    owner: u32,
    set: u32,
    created: u64,
    modified: u64,
    changed: u64,
    flags: u32,
    chunk_avg: u32,
    /// Inline attributes: (key id, value) pairs.
    attrs: Vec<(u32, Vec<u8>)>,
}

impl NodeRec {
    fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new()
            .u64(self.object)
            .u32(self.owner)
            .u32(self.set)
            .u64(self.created)
            .u64(self.modified)
            .u64(self.changed)
            .u32(self.flags)
            .u32(self.chunk_avg)
            .u16(self.attrs.len() as u16);
        for (key, v) in &self.attrs {
            e = e.u32(*key).u16(v.len() as u16).raw(v);
        }
        e.done()
    }

    fn decode(b: &[u8]) -> Result<NodeRec> {
        let mut d = Dec::new(b);
        let mut n = NodeRec {
            object: d.u64()?,
            owner: d.u32()?,
            set: d.u32()?,
            created: d.u64()?,
            modified: d.u64()?,
            changed: d.u64()?,
            flags: d.u32()?,
            chunk_avg: d.u32()?,
            attrs: Vec::new(),
        };
        for _ in 0..d.u16()? {
            let key = d.u32()?;
            let len = d.u16()? as usize;
            n.attrs.push((key, d.take(len)?.to_vec()));
        }
        Ok(n)
    }
}

#[derive(Clone, Debug)]
struct ObjRec {
    digest: Option<[u8; 32]>,
    size: u64,
    refs: u64,
    created: u64,
    inline: bool,
}

impl ObjRec {
    fn encode(&self) -> Vec<u8> {
        Enc::new()
            .u8(self.digest.is_some() as u8)
            .raw(&self.digest.unwrap_or([0; 32]))
            .u64(self.size)
            .u64(self.refs)
            .u64(self.created)
            .u8(self.inline as u8)
            .done()
    }

    fn decode(b: &[u8]) -> Result<ObjRec> {
        let mut d = Dec::new(b);
        let known = d.u8()? != 0;
        let digest: [u8; 32] = d.take(32)?.try_into().unwrap();
        Ok(ObjRec {
            digest: known.then_some(digest),
            size: d.u64()?,
            refs: d.u64()?,
            created: d.u64()?,
            inline: d.u8()? != 0,
        })
    }
}

#[derive(Clone, Debug)]
struct ChunkRec {
    digest: [u8; 32],
    block: u64,
    len: u32,
    refs: u64,
}

impl ChunkRec {
    fn encode(&self) -> Vec<u8> {
        Enc::new().raw(&self.digest).u64(self.block).u32(self.len).u64(self.refs).done()
    }

    fn decode(b: &[u8]) -> Result<ChunkRec> {
        let mut d = Dec::new(b);
        Ok(ChunkRec { digest: d.take(32)?.try_into().unwrap(), block: d.u64()?, len: d.u32()?, refs: d.u64()? })
    }
}

#[derive(Clone, Debug)]
struct FolderRec {
    parent: u64,
    explicit: bool,
    children: u64,
    name: Vec<u8>,
}

impl FolderRec {
    fn encode(&self) -> Vec<u8> {
        Enc::new().u64(self.parent).u8(self.explicit as u8).u64(self.children).raw(&self.name).done()
    }

    fn decode(b: &[u8]) -> Result<FolderRec> {
        let mut d = Dec::new(b);
        Ok(FolderRec { parent: d.u64()?, explicit: d.u8()? != 0, children: d.u64()?, name: d.rest().to_vec() })
    }
}

fn entry_encode(e: &Entry) -> Vec<u8> {
    match e {
        Entry::Folder(id) => Enc::new().u8(1).u64(*id).done(),
        Entry::Node(id) => Enc::new().u8(2).u64(*id).done(),
    }
}

fn entry_decode(b: &[u8]) -> Result<Entry> {
    let mut d = Dec::new(b);
    match d.u8()? {
        1 => Ok(Entry::Folder(d.u64()?)),
        2 => Ok(Entry::Node(d.u64()?)),
        _ => Err(Error::Corrupt("alias entry")),
    }
}

/// Uncommitted content of a node: writes over its committed object.
struct Dirty {
    base: u64,
    base_size: u64,
    /// Bytes of the base still in the file (lowered by truncation).
    base_len: u64,
    size: u64,
    /// Non-overlapping written ranges by start offset.
    extents: BTreeMap<u64, Vec<u8>>,
    /// Lowest offset changed (written or truncated).
    lo: u64,
    /// Running hash while the content has been written strictly sequentially from zero.
    hasher: Option<blake3::Hasher>,
    hashed: u64,
    writer: u32,
    /// When the file was first changed since its last materialize (the pool's clock, ms).
    since: u64,
}

struct Open {
    node: u64,
    flags: OpenFlags,
    wrote: bool,
}

/// Where written bytes go, counted since the mount: what clients wrote, what of it became
/// new chunks or another reference to a stored one, what deletes and overwrites freed, and
/// what the cleaner moved to empty segments (its write amplification).
#[derive(Debug, Default, Clone, Copy)]
pub struct Flow {
    pub written: u64,
    pub chunk_new: u64,
    pub chunk_dup: u64,
    pub chunk_freed: u64,
    pub cleaned_bytes: u64,
    pub cleaned_segments: u64,
    /// Bytes clients read (read and read_at).
    pub read: u64,
    /// The decrypted-chunk cache: hits, and misses (chunks read from the device) by who
    /// asked: [client reads, materialize re-reading a file's stored chunks, anything else].
    pub cache_hits: u64,
    pub miss_bytes: [u64; 3],
    /// Files moved to fixed pages.
    pub paged_files: u64,
}

impl Flow {
    /// What happened between `before` and `self`.
    pub fn since(&self, before: &Flow) -> Flow {
        Flow {
            written: self.written - before.written,
            chunk_new: self.chunk_new - before.chunk_new,
            chunk_dup: self.chunk_dup - before.chunk_dup,
            chunk_freed: self.chunk_freed - before.chunk_freed,
            cleaned_bytes: self.cleaned_bytes - before.cleaned_bytes,
            cleaned_segments: self.cleaned_segments - before.cleaned_segments,
            read: self.read - before.read,
            cache_hits: self.cache_hits - before.cache_hits,
            miss_bytes: core::array::from_fn(|i| self.miss_bytes[i] - before.miss_bytes[i]),
            paged_files: self.paged_files - before.paged_files,
        }
    }
}

/// Where a request's time went (diagnostics: casd prints a slow request's): microseconds
/// per phase, from the pool's clock (`Pool::clock`), and what the phases worked on.
#[derive(Clone, Copy, Debug, Default)]
pub struct Phases {
    /// Taking the written bytes into the file's dirty extents.
    pub write_us: u64,
    pub commits: u64,
    /// Dirty files turned into chunks and objects (chunking, hashing, sealing, the data
    /// segments written), and how many files and bytes.
    pub materialize_us: u64,
    pub materialized_nodes: u64,
    pub materialized_bytes: u64,
    /// Dirty metadata pages written.
    pub tree_us: u64,
    pub tree_pages: u64,
    pub bitmap_us: u64,
    pub flush_data_us: u64,
    pub flush_tree_us: u64,
    pub superblock_us: u64,
    /// The segment cleaner: time, segments emptied, bytes moved.
    pub clean_us: u64,
    pub cleaned_bytes: u64,
    /// Bytes materialized ahead of commits (`materialize_ahead`).
    pub ahead_bytes: u64,
    /// Where materialize's time goes (all within `materialize_us` when a commit does it):
    /// content-defined cuts, BLAKE3 of chunks, sealing new chunks, reading stored chunks
    /// back (cache misses, device and decryption), and tree lookups and updates of chunks.
    pub cut_us: u64,
    pub hash_us: u64,
    pub seal_us: u64,
    pub reread_us: u64,
    pub chunk_tree_us: u64,
}

fn no_clock() -> u64 {
    0
}

pub struct Pool {
    tree: Tree,
    data: Data,
    sb: Superblock,
    ilog: IntentLog,
    pub policy: CommitPolicy,
    /// Microseconds of some monotonic clock, for `phases` (the host sets it; 0s by default).
    pub clock: fn() -> u64,
    /// Accumulated since the caller last reset it (`core::mem::take`).
    pub phases: Phases,
    /// Bytes through the pool since it was mounted (never reset; callers take differences).
    pub flow: Flow,
    /// `materialize_ahead` leaves a file open for writing until it is closed, unless it has
    /// this many dirty bytes or has been dirty this long (ms): a program that rewrites its
    /// file before closing it (ffmpeg's faststart moves the index to the front) would have
    /// its first version chunked and written for nothing (docs/proposals/
    /// 2026-11-13-linuxd-waiting-core.md 5.5). Commits are unchanged.
    pub ahead_open_bytes: u64,
    pub ahead_open_ms: u64,
    /// Who is reading chunks now (Flow::miss_bytes' index).
    reader: usize,
    /// Files changed by small overwrites in place, commit after commit (a database's
    /// pages): how many such materializes in a row (`SMALL_CHUNKS_AFTER` switches the file
    /// to small chunks).
    overwrites: BTreeMap<u64, u8>,
    /// The metadata and data devices' traffic and time (reset with `phases`).
    pub io_meta: Rc<core::cell::RefCell<crate::dev::IoStats>>,
    pub io_data: Rc<core::cell::RefCell<crate::dev::IoStats>>,
    region_gen: [u64; 2],
    handles: BTreeMap<u64, Open>,
    next_handle: u64,
    open_count: BTreeMap<u64, u32>,
    dirty: BTreeMap<u64, Dirty>,
    dirty_bytes: u64,
    free_segs: BTreeSet<u64>,
    pending_segs: Vec<u64>,
    replaying: bool,
    now: u64,
    last_change: Option<u64>,
    oldest_change: Option<u64>,
    last_commit: u64,
    commits: [u64; TRIGGERS],
    ilog_writes: u64,
    cleaned: (u64, u64),
    chunk_cache: Vec<(u64, Rc<Vec<u8>>)>,
    /// Chunks just stored (RECENT_CHUNK_BYTES, oldest first out), and their bytes.
    recent_chunks: alloc::collections::VecDeque<(u64, Rc<Vec<u8>>)>,
    recent_bytes: usize,
    /// Small chunks (pages): PAGE_CACHE_BYTES.
    page_cache: ChunkLru,
    tag_names: BTreeMap<u32, String>,
    /// The pool key of an encrypted pool.
    key: Option<PoolKey>,
    /// Chunks received from another node (`stage_chunk`), each holding a reference until
    /// `set_chunks` puts them in a node (or `release_staged`).
    staged: Vec<u64>,
}

fn split_path(path: &str) -> Result<Vec<&str>> {
    let rest = path.strip_prefix('/').ok_or(Error::Invalid("path (must start with /)"))?;
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    let parts: Vec<&str> = rest.trim_end_matches('/').split('/').collect();
    for p in &parts {
        if p.is_empty() || *p == "." || *p == ".." || p.len() > MAX_NAME || p.contains('\0') {
            return Err(Error::Invalid("path component"));
        }
    }
    Ok(parts)
}

/// A node's content as (chunk digest, raw length) in order.
pub type ChunkList = Vec<([u8; 32], u32)>;

/// Versions kept of a replicated node that has no history tag (the losing side of a sync).
const REPLICA_HISTORY: u64 = 4;

fn history_depth(tags: &[String]) -> Option<(u64, bool)> {
    for t in tags {
        if t == "history" {
            return Some((HISTORY_DEFAULT, true));
        }
        if let Some(n) = t.strip_prefix("history:")
            && let Ok(n) = n.parse::<u64>() {
                return Some((n.clamp(1, 1024), false));
            }
    }
    None
}

fn parse_size(s: &str) -> Option<u32> {
    let (n, mul) = match s.as_bytes().last()? {
        b'k' | b'K' => (&s[..s.len() - 1], 1u32 << 10),
        b'm' | b'M' => (&s[..s.len() - 1], 1 << 20),
        _ => (s, 1),
    };
    n.parse::<u32>().ok()?.checked_mul(mul)
}

impl Pool {
    // -----------------------------------------------------------------------------------
    // Format and mount

    pub fn format(mut meta: Box<dyn BlockDev>, mut data: Box<dyn BlockDev>, o: FormatOptions) -> Result<Pool> {
        let layout = MetaLayout::for_blocks(meta.blocks())?;
        if chunk_blocks(o.profile.max as usize) > o.seg_blocks {
            return Err(Error::Invalid("segment smaller than the largest chunk"));
        }
        let seg_count = Data::segments_for(data.blocks(), o.seg_blocks);
        if seg_count < 2 {
            return Err(Error::Invalid("data device too small for two segments"));
        }
        let z = zero_block();
        meta.write(0, &z)?;
        meta.write(1, &z)?;
        meta.write(layout.ilog_first, &z)?;
        for r in layout.bitmap {
            meta.write(r, &vec![0u8; layout.bitmap_blocks as usize * BLOCK])?;
        }
        let hdr = DataHeader { pool_id: o.pool_id, seg_blocks: o.seg_blocks, seg_count, profile: o.profile, created: o.time };
        data.write(0, &hdr.encode())?;
        data.flush()?;
        meta.flush()?;
        let mut ctr = [1u64; COUNTERS];
        ctr[CTR_FOLDER] = ROOT_FOLDER + 1;
        ctr[CTR_SET] = 1; // set 0 is the empty tag set
        let (flags, sealed, key) = match &o.encrypt {
            Some((secret, random)) => {
                let key = PoolKey::from_cluster_secret(secret);
                let sealed = key.seal(secret, random);
                (FLAG_ENCRYPTED, sealed, Some(key))
            }
            None => (0, [0; 96], None),
        };
        let sb = Superblock {
            flags,
            pool_id: o.pool_id,
            generation: 0,
            root: 0,
            layout,
            ctr,
            seg_blocks: o.seg_blocks,
            seg_count,
            open_seg: u64::MAX,
            open_off: 0,
            profile: o.profile,
            time: o.time,
            sealed_key: sealed,
        };
        let mut p = Pool::assemble(meta, data, sb, [0, 0]);
        p.key = key;
        p.now = o.time;
        p.put_folder(ROOT_FOLDER, &FolderRec { parent: 0, explicit: true, children: 0, name: Vec::new() })?;
        p.commit(Trigger::Explicit)?;
        Ok(p)
    }

    fn assemble(meta: Box<dyn BlockDev>, data: Box<dyn BlockDev>, sb: Superblock, region_gen: [u64; 2]) -> Pool {
        let io_meta = Rc::new(core::cell::RefCell::new(crate::dev::IoStats::default()));
        let io_data = Rc::new(core::cell::RefCell::new(crate::dev::IoStats::default()));
        let meta: Box<dyn BlockDev> = Box::new(crate::dev::Timed { inner: meta, stats: io_meta.clone() });
        let data: Box<dyn BlockDev> = Box::new(crate::dev::Timed { inner: data, stats: io_data.clone() });
        let l = sb.layout;
        let alloc = PageAlloc::new(l.pages_first, l.pages_count, sb.generation + 1);
        let tree = Tree::new(meta, alloc, sb.root, 2048);
        let free_segs = (0..sb.seg_count).collect();
        Pool {
            clock: no_clock,
            phases: Phases::default(),
            io_meta,
            io_data,
            tree,
            data: Data::new(data, sb.seg_blocks, sb.seg_count),
            ilog: IntentLog::new(l.ilog_first, l.ilog_blocks, sb.generation),
            sb,
            policy: CommitPolicy::default(),
            region_gen,
            handles: BTreeMap::new(),
            next_handle: 1,
            open_count: BTreeMap::new(),
            dirty: BTreeMap::new(),
            dirty_bytes: 0,
            free_segs,
            pending_segs: Vec::new(),
            replaying: false,
            now: 0,
            last_change: None,
            oldest_change: None,
            last_commit: 0,
            commits: [0; TRIGGERS],
            ilog_writes: 0,
            cleaned: (0, 0),
            flow: Flow::default(),
            ahead_open_bytes: 16 << 20,
            ahead_open_ms: 30_000,
            reader: 2,
            overwrites: BTreeMap::new(),
            chunk_cache: Vec::new(),
            recent_chunks: alloc::collections::VecDeque::new(),
            recent_bytes: 0,
            page_cache: ChunkLru::default(),
            staged: Vec::new(),
            tag_names: BTreeMap::new(),
            key: None,
        }
    }

    /// Mounts a pool that is not encrypted (an encrypted one answers `Error::Locked`).
    pub fn mount(meta: Box<dyn BlockDev>, data: Box<dyn BlockDev>, now: u64) -> Result<Pool> {
        Pool::mount_with(meta, data, now, None)
    }

    /// Whether the pool on these devices is encrypted (reads the superblocks only).
    pub fn is_encrypted_on(meta: &mut dyn BlockDev) -> Result<bool> {
        let mut b = zero_block();
        let mut best: Option<Superblock> = None;
        for slot in 0..2 {
            meta.read(slot, &mut b)?;
            if let Some(sb) = Superblock::decode(&b)
                && best.as_ref().is_none_or(|x| sb.generation > x.generation)
            {
                best = Some(sb);
            }
        }
        Ok(best.is_some_and(|sb| sb.flags & FLAG_ENCRYPTED != 0))
    }

    /// Mounts a pool; an encrypted one needs the operator's `secret`.
    pub fn mount_with(mut meta: Box<dyn BlockDev>, mut data: Box<dyn BlockDev>, now: u64, secret: Option<&[u8]>) -> Result<Pool> {
        let mut b = zero_block();
        let mut best: Option<Superblock> = None;
        for slot in 0..2 {
            meta.read(slot, &mut b)?;
            if let Some(sb) = Superblock::decode(&b)
                && sb.generation % 2 == slot && best.as_ref().is_none_or(|x| sb.generation > x.generation) {
                    best = Some(sb);
                }
        }
        let sb = best.ok_or(Error::Corrupt("no valid superblock (not a CasFS metadata partition)"))?;
        data.read(0, &mut b)?;
        let hdr = DataHeader::decode(&b)?;
        if hdr.pool_id != sb.pool_id || hdr.seg_blocks != sb.seg_blocks || hdr.seg_count != sb.seg_count {
            return Err(Error::Corrupt("data partition belongs to another pool"));
        }
        let key = if sb.flags & FLAG_ENCRYPTED != 0 { Some(PoolKey::unseal(secret.ok_or(Error::Locked)?, &sb.sealed_key)?) } else { None };
        let slot = (sb.generation % 2) as usize;
        let mut region_gen = [0u64; 2];
        region_gen[slot] = sb.generation;
        let l = sb.layout;
        let mut p = Pool::assemble(meta, data, sb, region_gen);
        p.key = key;
        p.now = now;
        let mut bm = vec![0u8; l.bitmap_blocks as usize * BLOCK];
        p.tree.dev.read(l.bitmap[slot], &mut bm)?;
        for i in 0..p.tree.alloc.blocks() {
            p.tree.alloc.load_block(i, &bm[i * BLOCK..(i + 1) * BLOCK]);
        }
        p.tree.alloc.touch_all(p.sb.generation);
        for (key, _) in p.tree.prefix(&k(keys::SEGMENT))? {
            p.free_segs.remove(&num(&key, 1));
        }
        p.free_segs.remove(&p.sb.open_seg);
        let ops = IntentLog::read(p.tree.dev.as_mut(), l.ilog_first, l.ilog_blocks, p.sb.generation, p.key.as_ref())?;
        if !ops.is_empty() {
            p.replaying = true;
            for op in ops {
                p.apply(op)?;
            }
            p.replaying = false;
            p.commit(Trigger::Explicit)?;
        }
        let zombies: Vec<u64> = p.tree.prefix(&k(keys::ZOMBIE))?.iter().map(|(key, _)| num(key, 1)).collect();
        if !zombies.is_empty() {
            for z in zombies {
                p.finish_delete(z)?;
            }
            p.commit(Trigger::Explicit)?;
        }
        Ok(p)
    }

    fn apply(&mut self, op: Op) -> Result<()> {
        match op {
            Op::Create { id, owner, tags, chunk_avg } => {
                let t: Vec<&str> = tags.iter().map(|s| s.as_str()).collect();
                self.create_with(id, owner, &t, chunk_avg).map(|_| ())
            }
            // (A write to a node that was removed while open, and is gone by now: nothing
            // to do again.)
            Op::Write { node, off, data } => match self.write_node(node, off, &data) {
                Err(Error::NotFound) => Ok(()),
                r => r,
            },
            Op::Truncate { node, size } => match self.truncate_node(node, size) {
                Err(Error::NotFound) => Ok(()),
                r => r,
            },
            Op::Tag { node, tag } => self.tag(node, &tag),
            Op::Untag { node, tag } => self.untag(node, &tag),
            Op::SetAttr { node, key, value } => self.set_attr(node, &key, &value),
            Op::DelAttr { node, key } => self.del_attr(node, &key),
            Op::AliasSet { node, path, replace } => self.alias_set(node, &path, replace),
            Op::AliasDel { path } => self.alias_del(&path),
            Op::AliasMove { from, to, replace } => self.alias_move(&from, &to, replace),
            Op::Mkdir { path } => self.mkdir(&path),
            Op::Rmdir { path } => self.rmdir(&path),
            Op::Delete { node } => self.delete(node),
            Op::Restore { node, seq } => self.restore(node, seq),
            Op::Time { now } => {
                self.now = now;
                Ok(())
            }
        }
    }

    // -----------------------------------------------------------------------------------
    // Time, change tracking, durability

    /// Sets the pool's clock (milliseconds; casd passes uptime-based wall time).
    pub fn set_time(&mut self, now: u64) {
        if now != self.now && !self.replaying && self.last_change.is_some() {
            self.ilog.record(&Op::Time { now });
        }
        self.now = now;
    }

    pub fn generation(&self) -> u64 {
        self.sb.generation
    }

    fn changed(&mut self, op: Op) {
        if self.replaying {
            return;
        }
        if self.last_change.is_none() {
            self.ilog.record(&Op::Time { now: self.now });
        }
        self.ilog.record(&op);
        self.last_change = Some(self.now);
        self.oldest_change.get_or_insert(self.now);
    }

    fn activity(&self) -> Activity {
        Activity {
            now: self.now,
            last_change: self.last_change,
            oldest_change: self.oldest_change,
            dirty_bytes: self.dirty_bytes,
            dirty_pages: self.tree.dirty_pages(),
            last_commit: self.last_commit,
        }
    }

    /// Commits if the heuristic says so; returns the trigger that fired.
    pub fn tick(&mut self) -> Result<Option<Trigger>> {
        match self.policy.decide(&self.activity()) {
            Some(t) => self.commit(t).map(|_| Some(t)),
            None => Ok(None),
        }
    }

    /// Milliseconds until [`Pool::tick`] may need to run (`None` when nothing is dirty).
    pub fn next_deadline(&self) -> Option<u64> {
        self.policy.next_deadline(&self.activity())
    }

    /// Makes everything so far durable: through the intent log when it fits, else a commit.
    pub fn durable(&mut self, why: Trigger) -> Result<()> {
        if self.replaying || self.last_change.is_none() {
            return Ok(());
        }
        if self.ilog.fits() && self.ilog.pending() <= 4 << 20 {
            // Chunk writes still combining go out first: the log's flush covers them.
            self.data.send()?;
            self.ilog.persist(self.tree.dev.as_mut(), self.key.as_ref())?;
            self.ilog_writes += 1;
            Ok(())
        } else {
            self.commit(why)
        }
    }

    /// Materializes dirty files ahead of the next commit, a bounded step at a time: at most
    /// about `budget` bytes of written data per call (one file at least), so the host can
    /// serve its queue between steps and the commit is left with little (a recording that
    /// keeps growing is chunked as it grows: materialize keeps a file's chunks before its
    /// first change). Nothing becomes durable here: the new chunks are reachable from the
    /// next commit's tree, as the commit's own are. Files kept with history are left to the
    /// commit (a step would record a partial version). Returns the bytes taken.
    pub fn materialize_ahead(&mut self, budget: u64) -> Result<u64> {
        let mut done = 0u64;
        let nodes: Vec<u64> = self.dirty.keys().copied().collect();
        for n in nodes {
            if done >= budget {
                break;
            }
            let Some(d) = self.dirty.get(&n) else { continue };
            let pending: u64 = d.extents.values().map(|v| v.len() as u64).sum();
            let since = d.since;
            if pending == 0 || history_depth(&self.node_tags(n)?).is_some() {
                continue;
            }
            let young = pending < self.ahead_open_bytes && self.now.saturating_sub(since) < self.ahead_open_ms;
            if young && self.handles.values().any(|o| o.node == n && o.flags.write) {
                continue;
            }
            self.materialize(n)?;
            self.dirty_bytes = self.dirty_bytes.saturating_sub(pending);
            self.phases.ahead_bytes += pending;
            done += pending;
        }
        Ok(done)
    }

    /// Is there written data a step of `materialize_ahead` could take?
    pub fn has_dirty_data(&self) -> bool {
        self.dirty.values().any(|d| !d.extents.is_empty())
    }

    /// Writes a new generation: dirty content becomes chunks and objects, dirty pages are
    /// written, then the bitmap and the superblock.
    pub fn commit(&mut self, why: Trigger) -> Result<()> {
        let clock = self.clock;
        let t0 = clock();
        let nodes: Vec<u64> = self.dirty.keys().copied().collect();
        self.phases.commits += 1;
        self.phases.materialized_nodes += nodes.len() as u64;
        self.phases.materialized_bytes += self.dirty_bytes;
        for n in nodes {
            self.materialize(n)?;
        }
        let t1 = clock();
        self.phases.tree_pages += self.tree.dirty_pages() as u64;
        let root = self.tree.write_dirty()?;
        let t2 = clock();
        let freed = self.tree.alloc.apply_pending();
        let generation = self.sb.generation + 1;
        let slot = (generation % 2) as usize;
        let l = self.sb.layout;
        let blocks: Vec<(u64, Vec<u8>)> = self.tree.alloc.changed_since(self.region_gen[slot]).into_iter()
            .map(|i| (l.bitmap[slot] + i as u64, self.tree.alloc.block_bytes(i, &freed)))
            .collect();
        let writes: Vec<(u64, &[u8])> = blocks.iter().map(|(b, d)| (*b, d.as_slice())).collect();
        self.tree.dev.write_many(&writes)?;
        let t3 = clock();
        self.data.flush()?;
        let t4 = clock();
        self.tree.dev.flush()?;
        let t5 = clock();
        let mut sb = self.sb.clone();
        sb.generation = generation;
        sb.root = root;
        sb.time = self.now;
        self.tree.dev.write(slot as u64, &sb.encode())?;
        self.tree.dev.flush()?;
        let t6 = clock();
        let p = &mut self.phases;
        p.materialize_us += t1 - t0;
        p.tree_us += t2 - t1;
        p.bitmap_us += t3 - t2;
        p.flush_data_us += t4 - t3;
        p.flush_tree_us += t5 - t4;
        p.superblock_us += t6 - t5;
        self.sb = sb;
        self.region_gen[slot] = generation;
        self.tree.alloc.release(&freed);
        self.tree.alloc.generation = generation + 1;
        self.free_segs.extend(self.pending_segs.drain(..));
        self.ilog.reset(generation);
        self.last_change = None;
        self.oldest_change = None;
        self.last_commit = self.now;
        self.dirty_bytes = 0;
        self.commits[why.index()] += 1;
        Ok(())
    }

    pub fn info(&self) -> Info {
        Info {
            generation: self.sb.generation,
            pages_used: self.tree.alloc.used(),
            pages_total: self.tree.alloc.count,
            segments_used: self.sb.seg_count - self.free_segs.len() as u64,
            segments_total: self.sb.seg_count,
            segment_bytes: self.sb.seg_blocks * BLOCK as u64,
            commits: self.commits,
            ilog_writes: self.ilog_writes,
            cleaned_segments: self.cleaned.0,
            cleaned_bytes: self.cleaned.1,
            encrypted: self.sb.flags & FLAG_ENCRYPTED != 0,
            dirty_bytes: self.dirty_bytes,
            dirty_pages: self.tree.dirty_pages(),
        }
    }

    // -----------------------------------------------------------------------------------
    // Tree record helpers

    fn get_node(&mut self, id: u64) -> Result<NodeRec> {
        match self.tree.get(&k1(keys::NODE, id))? {
            Some(v) => NodeRec::decode(&v),
            None => Err(Error::NotFound),
        }
    }

    /// A node visible to callers (not deleted).
    fn live_node(&mut self, id: u64) -> Result<NodeRec> {
        let n = self.get_node(id)?;
        if n.flags & NODE_ZOMBIE != 0 {
            return Err(Error::NotFound);
        }
        Ok(n)
    }

    fn put_node(&mut self, id: u64, n: &NodeRec) -> Result<()> {
        self.tree.put(&k1(keys::NODE, id), &n.encode())
    }

    fn get_obj(&mut self, o: u64) -> Result<ObjRec> {
        ObjRec::decode(&self.tree.get(&k1(keys::OBJECT, o))?.ok_or(Error::Corrupt("missing object"))?)
    }

    fn get_chunk(&mut self, c: u64) -> Result<ChunkRec> {
        ChunkRec::decode(&self.tree.get(&k1(keys::CHUNK, c))?.ok_or(Error::Corrupt("missing chunk"))?)
    }

    fn get_folder(&mut self, f: u64) -> Result<FolderRec> {
        FolderRec::decode(&self.tree.get(&k1(keys::FOLDER, f))?.ok_or(Error::Corrupt("missing folder"))?)
    }

    fn put_folder(&mut self, f: u64, r: &FolderRec) -> Result<()> {
        self.tree.put(&k1(keys::FOLDER, f), &r.encode())
    }

    fn next(&mut self, c: usize) -> u64 {
        let v = self.sb.ctr[c];
        self.sb.ctr[c] += 1;
        v
    }

    // -----------------------------------------------------------------------------------
    // Chunks and objects

    fn segment_live(&mut self, seg: u64, delta: i64) -> Result<()> {
        let key = k1(keys::SEGMENT, seg);
        let (live, sealed) = match self.tree.get(&key)? {
            Some(v) => (get_u64(&v, 0), v[8] != 0),
            None => (0, false),
        };
        let live = (live as i64 + delta) as u64;
        if live == 0 && sealed {
            self.tree.del(&key)?;
            self.pending_segs.push(seg);
        } else {
            self.tree.put(&key, &Enc::new().u64(live).u8(sealed as u8).done())?;
        }
        Ok(())
    }

    fn seal_open_segment(&mut self) -> Result<()> {
        let seg = self.sb.open_seg;
        if seg == u64::MAX {
            return Ok(());
        }
        let key = k1(keys::SEGMENT, seg);
        let live = self.tree.get(&key)?.map_or(0, |v| get_u64(&v, 0));
        if live == 0 {
            self.tree.del(&key)?;
            self.pending_segs.push(seg);
        } else {
            self.tree.put(&key, &Enc::new().u64(live).u8(1).done())?;
        }
        self.sb.open_seg = u64::MAX;
        Ok(())
    }

    /// Room for `blocks` in the open segment, opening a new one if needed. Returns the
    /// device block to write at.
    fn reserve(&mut self, blocks: u64) -> Result<u64> {
        if self.sb.open_seg == u64::MAX || self.sb.open_off + blocks > self.sb.seg_blocks {
            self.seal_open_segment()?;
            let seg = *self.free_segs.iter().next().ok_or(Error::NoSpace)?;
            self.free_segs.remove(&seg);
            self.sb.open_seg = seg;
            self.sb.open_off = 0;
            self.tree.put(&k1(keys::SEGMENT, seg), &Enc::new().u64(0).u8(0).done())?;
        }
        let at = self.data.block(self.sb.open_seg, self.sb.open_off);
        self.sb.open_off += blocks;
        Ok(at)
    }

    /// The segment cleaner: for up to `max` sealed segments less than half live (fewest live
    /// blocks first), copies their live chunks into the open segment and points the chunk
    /// records there. An emptied segment is freed by the next commit, so until then the
    /// committed generation still reads the old copies. Returns (segments emptied, bytes
    /// moved); the caller commits.
    pub fn clean(&mut self, max: usize) -> Result<(u64, u64)> {
        self.clean_budget(max, u64::MAX)
    }

    /// Free data segments, of all of them.
    pub fn free_segments(&self) -> (u64, u64) {
        (self.free_segs.len() as u64, self.sb.seg_count)
    }

    /// Space the cleaner could recover: the dead blocks of sealed segments (bytes).
    pub fn reclaimable(&mut self) -> Result<u64> {
        let mut dead = 0;
        for (_, v) in self.tree.prefix(&k(keys::SEGMENT))? {
            let (live, sealed) = (get_u64(&v, 0), v[8] != 0);
            if sealed {
                dead += self.sb.seg_blocks.saturating_sub(live);
            }
        }
        Ok(dead * crate::BLOCK as u64)
    }

    /// Background compaction, called on the host's tick: how much the cleaner moves now
    /// depends on how little space is free. With plenty free it cleans only when `idle` (no
    /// client waiting); below a quarter free it cleans even while busy, and more the less
    /// is left, in bounded steps so no request waits behind a whole pass. A recorder that
    /// never pauses (an NVR: every old segment deleted as a new one is written) leaves
    /// segments part-live that only the cleaner recovers; cleaning only when idle let the
    /// pool fill with dead data. Commits when it moved anything (emptied segments are free
    /// from then on). Returns (segments emptied, bytes moved).
    pub fn maintain(&mut self, idle: bool) -> Result<(u64, u64)> {
        let (free, total) = self.free_segments();
        let pct = free * 100 / total.max(1);
        // A bounded step whatever the pressure (MAINTAIN_STEP): the host calls again soon
        // while there is work (casd: the next tick in 30 ms), with requests served between
        // steps. 16 MiB in one step under pressure (8 MiB below 10% free) held every read
        // for seconds on a slow disk. Under pressure the steps come back to back, so the
        // cleaner still keeps up (tests/recording.rs).
        let budget: u64 = if pct < 25 || idle { MAINTAIN_STEP } else { 0 };
        if budget == 0 {
            return Ok((0, 0));
        }
        let r = self.clean_budget(1, budget)?;
        // An emptied segment is free only after a commit; moved chunks alone go with the
        // next one.
        if r.0 > 0 {
            self.commit(Trigger::Explicit)?;
        }
        Ok(r)
    }

    /// Would `maintain` do work now (free space below a quarter)?
    pub fn under_pressure(&self) -> bool {
        let (free, total) = self.free_segments();
        free * 100 / total.max(1) < 25
    }

    /// Before a write: at least `min` free segments while the cleaner can make them (a write
    /// never fails for space that dead data holds). Each step cleans a whole segment and
    /// commits; it stops when nothing more can be recovered.
    pub fn ensure_free(&mut self, min: u64) -> Result<()> {
        let mut tries = 0;
        while (self.free_segs.len() as u64) < min && tries < 64 {
            let (n, bytes) = self.clean_budget(1, u64::MAX)?;
            self.commit(Trigger::Explicit)?;
            if n == 0 && bytes == 0 {
                break;
            }
            tries += 1;
        }
        Ok(())
    }

    /// The cleaner with a budget: it stops once it has moved `budget` bytes, leaving the
    /// rest of a segment for the next call (the segment stays a candidate, with fewer live
    /// blocks). casd's single thread serves every store request, so a cleaner pass is time
    /// every waiting request waits: on piper a pass moved 12-16 MB in 1-1.5 s, tick after
    /// tick, while cameras were recording.
    pub fn clean_budget(&mut self, max: usize, budget: u64) -> Result<(u64, u64)> {
        let t0 = (self.clock)();
        let r = self.clean_inner(max, budget);
        self.phases.clean_us += (self.clock)() - t0;
        if let Ok((_, bytes)) = r {
            self.phases.cleaned_bytes += bytes;
        }
        r
    }

    fn clean_inner(&mut self, max: usize, budget: u64) -> Result<(u64, u64)> {
        let half = self.sb.seg_blocks / 2;
        let mut candidates: Vec<(u64, u64)> = Vec::new();
        for (key, v) in self.tree.prefix(&k(keys::SEGMENT))? {
            let (live, sealed) = (get_u64(&v, 0), v[8] != 0);
            let seg = num(&key, 1);
            if sealed && live < half && seg != self.sb.open_seg {
                candidates.push((live, seg));
            }
        }
        candidates.sort();
        candidates.truncate(max);
        if candidates.is_empty() {
            return Ok((0, 0));
        }
        let segs: Vec<u64> = candidates.iter().map(|&(_, s)| s).collect();
        let mut moving: Vec<(u64, ChunkRec)> = Vec::new();
        for (key, v) in self.tree.prefix(&k(keys::CHUNK))? {
            let r = ChunkRec::decode(&v)?;
            if segs.contains(&((r.block - 1) / self.sb.seg_blocks)) {
                moving.push((num(&key, 1), r));
            }
        }
        let mut bytes = 0;
        let mut complete = true;
        for (c, mut r) in moving {
            if bytes >= budget {
                complete = false;
                break;
            }
            let blocks = chunk_blocks(self.stored_len(r.len as usize));
            let old_seg = (r.block - 1) / self.sb.seg_blocks;
            let at = self.reserve(blocks)?;
            self.data.copy_blocks(r.block, at, blocks)?;
            r.block = at;
            self.tree.put(&k1(keys::CHUNK, c), &r.encode())?;
            self.segment_live(self.sb.open_seg, blocks as i64)?;
            self.segment_live(old_seg, -(blocks as i64))?;
            bytes += r.len as u64;
        }
        self.chunk_cache.clear();
        self.recent_chunks.clear();
        self.recent_bytes = 0;
        self.page_cache.clear();
        // Segments emptied: all of them, or none when the budget stopped it part way.
        let emptied = if complete { segs.len() as u64 } else { 0 };
        self.cleaned.0 += emptied;
        self.cleaned.1 += bytes;
        self.flow.cleaned_segments += emptied;
        self.flow.cleaned_bytes += bytes;
        if bytes > 0 {
            let now = self.now;
            self.last_change.get_or_insert(now);
            self.oldest_change.get_or_insert(now);
        }
        Ok((emptied, bytes))
    }

    /// Stores a chunk (or takes another reference to an identical one); returns its number.
    fn put_chunk(&mut self, raw: &[u8]) -> Result<u64> {
        let t0 = (self.clock)();
        let digest = *blake3::hash(raw).as_bytes();
        let t1 = (self.clock)();
        self.phases.hash_us += t1 - t0;
        if let Some(v) = self.tree.get(&ks(keys::CHUNKDIGEST, &digest))? {
            let c = get_u64(&v, 0);
            let mut r = self.get_chunk(c)?;
            r.refs += 1;
            self.flow.chunk_dup += raw.len() as u64;
            self.tree.put(&k1(keys::CHUNK, c), &r.encode())?;
            self.phases.chunk_tree_us += (self.clock)() - t1;
            return Ok(c);
        }
        let t2 = (self.clock)();
        self.phases.chunk_tree_us += t2 - t1;
        let (stored, hid, flags) = match &self.key {
            Some(k) => {
                let mut b = raw.to_vec();
                k.seal_content(b"chunk", &digest, &mut b);
                (b, k.header_id(&digest), CHUNK_ENCRYPTED)
            }
            None => (raw.to_vec(), digest, 0),
        };
        let t3 = (self.clock)();
        self.phases.seal_us += t3 - t2;
        let blocks = chunk_blocks(stored.len());
        let at = self.reserve(blocks)?;
        self.flow.chunk_new += raw.len() as u64;
        self.data.write_chunk(at, &hid, &stored, raw.len(), flags)?;
        let c = self.next(CTR_CHUNK);
        self.tree.put(&k1(keys::CHUNK, c), &ChunkRec { digest, block: at, len: raw.len() as u32, refs: 1 }.encode())?;
        self.tree.put(&ks(keys::CHUNKDIGEST, &digest), &c.to_le_bytes())?;
        self.segment_live(self.sb.open_seg, blocks as i64)?;
        self.remember_written(c, raw);
        Ok(c)
    }

    /// Keeps a chunk just stored for reads soon after (RECENT_CHUNK_BYTES).
    fn remember_written(&mut self, c: u64, raw: &[u8]) {
        if raw.len() <= PAGE as usize {
            self.page_cache.put(c, Rc::new(raw.to_vec()), PAGE_CACHE_BYTES);
            return;
        }
        if raw.len() > RECENT_CHUNK_BYTES / 4 {
            return;
        }
        while self.recent_bytes + raw.len() > RECENT_CHUNK_BYTES {
            match self.recent_chunks.pop_front() {
                Some((_, b)) => self.recent_bytes -= b.len(),
                None => break,
            }
        }
        self.recent_bytes += raw.len();
        self.recent_chunks.push_back((c, Rc::new(raw.to_vec())));
    }

    fn unref_chunk(&mut self, c: u64) -> Result<()> {
        let mut r = self.get_chunk(c)?;
        r.refs -= 1;
        if r.refs > 0 {
            return self.tree.put(&k1(keys::CHUNK, c), &r.encode());
        }
        self.tree.del(&k1(keys::CHUNK, c))?;
        self.tree.del(&ks(keys::CHUNKDIGEST, &r.digest))?;
        self.flow.chunk_freed += r.len as u64;
        self.chunk_cache.retain(|(n, _)| *n != c);
        self.page_cache.remove(c);
        if let Some(i) = self.recent_chunks.iter().position(|(n, _)| *n == c) {
            let (_, b) = self.recent_chunks.remove(i).unwrap();
            self.recent_bytes -= b.len();
        }
        let seg = (r.block - 1) / self.sb.seg_blocks;
        self.segment_live(seg, -(chunk_blocks(self.stored_len(r.len as usize)) as i64))
    }

    fn read_chunk(&mut self, c: u64) -> Result<Rc<Vec<u8>>> {
        if let Some(b) = self.page_cache.get(c) {
            self.flow.cache_hits += 1;
            return Ok(b);
        }
        // Read again: it moves to the read cache, where later reads (a re-chunk around
        // the next change) still find it once newer writes pushed it out of here.
        if let Some(i) = self.recent_chunks.iter().rposition(|(n, _)| *n == c) {
            let (_, b) = self.recent_chunks.remove(i).unwrap();
            self.recent_bytes -= b.len();
            self.flow.cache_hits += 1;
            self.cache_insert(c, b.clone());
            return Ok(b);
        }
        if let Some(i) = self.chunk_cache.iter().position(|(n, _)| *n == c) {
            let e = self.chunk_cache.remove(i);
            let b = e.1.clone();
            self.chunk_cache.insert(0, e);
            self.flow.cache_hits += 1;
            return Ok(b);
        }
        let t = (self.clock)();
        let r = self.get_chunk(c)?;
        let b = Rc::new(self.chunk_content(&r)?);
        if self.reader == 1 {
            self.phases.reread_us += (self.clock)() - t;
        }
        self.flow.miss_bytes[self.reader] += b.len() as u64;
        if b.len() <= PAGE as usize {
            self.page_cache.put(c, b.clone(), PAGE_CACHE_BYTES);
        } else {
            self.cache_insert(c, b.clone());
        }
        Ok(b)
    }

    /// Into the read cache, most recent first; least recently used chunks go until it
    /// fits the byte budget.
    fn cache_insert(&mut self, c: u64, b: Rc<Vec<u8>>) {
        let mut held: usize = self.chunk_cache.iter().map(|(_, v)| v.len()).sum();
        while held + b.len() > CHUNK_CACHE_BYTES && !self.chunk_cache.is_empty() {
            held -= self.chunk_cache.pop().map(|(_, v)| v.len()).unwrap_or(0);
        }
        self.chunk_cache.insert(0, (c, b));
    }

    /// Bytes a chunk of `raw` bytes occupies (the tag when encrypted).
    fn stored_len(&self, raw: usize) -> usize {
        raw + if self.key.is_some() { TAG } else { 0 }
    }

    /// A chunk's content, decrypted when the pool is encrypted.
    fn chunk_content(&mut self, r: &ChunkRec) -> Result<Vec<u8>> {
        let len = self.stored_len(r.len as usize);
        match self.key.clone() {
            Some(k) => {
                let mut b = self.data.read_chunk(r.block, len, &k.header_id(&r.digest))?;
                k.open_content(b"chunk", &r.digest, &mut b)?;
                Ok(b)
            }
            None => self.data.read_chunk(r.block, len, &r.digest),
        }
    }

    pub fn is_encrypted(&self) -> bool {
        self.key.is_some()
    }

    /// The chunk list of an object: (chunk, raw length) in order.
    fn chunk_list(&mut self, o: u64) -> Result<Vec<(u64, u32)>> {
        let mut out = Vec::new();
        for (_, v) in self.tree.prefix(&k1(keys::CHUNKLIST, o))? {
            for e in v.chunks(12) {
                out.push((get_u64(e, 0), get_u32(e, 8)));
            }
        }
        Ok(out)
    }

    /// A new object from a chunk list whose chunks already carry a reference for it.
    /// With a known digest an identical existing object is used instead.
    fn object_from_chunks(&mut self, list: &[(u64, u32)], size: u64, digest: Option<[u8; 32]>) -> Result<u64> {
        if let Some(d) = digest
            && let Some(existing) = self.object_by_digest(&d)? {
                for &(c, _) in list {
                    self.unref_chunk(c)?;
                }
                return Ok(existing);
            }
        let o = self.next(CTR_OBJECT);
        let mut off = 0u64;
        for run in list.chunks(LIST_RUN) {
            let mut v = Vec::with_capacity(run.len() * 12);
            for &(c, len) in run {
                v.extend_from_slice(&c.to_le_bytes());
                v.extend_from_slice(&len.to_le_bytes());
            }
            self.tree.put(&k2(keys::CHUNKLIST, o, off), &v)?;
            off += run.iter().map(|&(_, l)| l as u64).sum::<u64>();
        }
        debug_assert_eq!(off, size);
        self.tree.put(&k1(keys::OBJECT, o), &ObjRec { digest, size, refs: 1, created: self.now, inline: false }.encode())?;
        if let Some(d) = digest {
            self.tree.put(&ks(keys::DIGEST, &d), &o.to_le_bytes())?;
        }
        Ok(o)
    }

    fn object_by_digest(&mut self, d: &[u8; 32]) -> Result<Option<u64>> {
        let Some(v) = self.tree.get(&ks(keys::DIGEST, d))? else { return Ok(None) };
        let o = get_u64(&v, 0);
        let mut r = self.get_obj(o)?;
        r.refs += 1;
        self.tree.put(&k1(keys::OBJECT, o), &r.encode())?;
        Ok(Some(o))
    }

    fn object_inline(&mut self, bytes: &[u8]) -> Result<u64> {
        let d = *blake3::hash(bytes).as_bytes();
        if let Some(o) = self.object_by_digest(&d)? {
            return Ok(o);
        }
        let o = self.next(CTR_OBJECT);
        let mut stored = bytes.to_vec();
        if let Some(k) = &self.key {
            k.seal_content(b"inline", &d, &mut stored);
        }
        for (i, part) in stored.chunks(INLINE_PART).enumerate() {
            self.tree.put(&k2(keys::INLINE, o, i as u64), part)?;
        }
        let rec = ObjRec { digest: Some(d), size: bytes.len() as u64, refs: 1, created: self.now, inline: true };
        self.tree.put(&k1(keys::OBJECT, o), &rec.encode())?;
        self.tree.put(&ks(keys::DIGEST, &d), &o.to_le_bytes())?;
        Ok(o)
    }

    /// Stores bytes as an object (inline or chunked with the pool profile).
    fn object_from_bytes(&mut self, bytes: &[u8], profile: &ChunkProfile) -> Result<u64> {
        if bytes.len() <= INLINE_MAX {
            return self.object_inline(bytes);
        }
        let d = *blake3::hash(bytes).as_bytes();
        if let Some(o) = self.object_by_digest(&d)? {
            return Ok(o);
        }
        let mut list = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let n = cdc::cut(profile, &bytes[at..], true).unwrap();
            list.push((self.put_chunk(&bytes[at..at + n])?, n as u32));
            at += n;
        }
        self.object_from_chunks(&list, bytes.len() as u64, Some(d))
    }

    fn ref_object(&mut self, o: u64) -> Result<()> {
        let mut r = self.get_obj(o)?;
        r.refs += 1;
        self.tree.put(&k1(keys::OBJECT, o), &r.encode())
    }

    fn unref_object(&mut self, o: u64) -> Result<()> {
        if o == 0 {
            return Ok(());
        }
        let mut r = self.get_obj(o)?;
        r.refs -= 1;
        if r.refs > 0 {
            return self.tree.put(&k1(keys::OBJECT, o), &r.encode());
        }
        if r.inline {
            for (key, _) in self.tree.prefix(&k1(keys::INLINE, o))? {
                self.tree.del(&key)?;
            }
        } else {
            for (c, _) in self.chunk_list(o)? {
                self.unref_chunk(c)?;
            }
            for (key, _) in self.tree.prefix(&k1(keys::CHUNKLIST, o))? {
                self.tree.del(&key)?;
            }
        }
        if let Some(d) = r.digest
            && self.tree.get(&ks(keys::DIGEST, &d))?.is_some_and(|v| get_u64(&v, 0) == o) {
                self.tree.del(&ks(keys::DIGEST, &d))?;
            }
        self.tree.del(&k1(keys::OBJECT, o)).map(|_| ())
    }

    /// Reads `len` bytes of object `o` at `off` into `out` (zeros past the end are not
    /// produced: the result is clipped to the object).
    fn read_object(&mut self, o: u64, off: u64, len: usize, out: &mut Vec<u8>) -> Result<()> {
        if o == 0 || len == 0 {
            return Ok(());
        }
        let r = self.get_obj(o)?;
        if off >= r.size {
            return Ok(());
        }
        let end = r.size.min(off + len as u64);
        if r.inline {
            let mut all = Vec::new();
            for (_, v) in self.tree.prefix(&k1(keys::INLINE, o))? {
                all.extend_from_slice(&v);
            }
            if let Some(k) = &self.key {
                k.open_content(b"inline", &r.digest.ok_or(Error::Corrupt("inline object without digest"))?, &mut all)?;
            }
            out.extend_from_slice(&all[off as usize..end as usize]);
            return Ok(());
        }
        let (rk, rv) = self.tree.seek_le(&k2(keys::CHUNKLIST, o, off))?.ok_or(Error::Corrupt("chunk list"))?;
        if rk.len() != 17 || rk[0] != keys::CHUNKLIST || num(&rk, 1) != o {
            return Err(Error::Corrupt("chunk list"));
        }
        let mut at = num(&rk, 9);
        let mut run = rv;
        let mut i = 0;
        while at < end {
            if i * 12 >= run.len() {
                run = self.tree.get(&k2(keys::CHUNKLIST, o, at))?.ok_or(Error::Corrupt("chunk list run"))?;
                i = 0;
            }
            let c = get_u64(&run, i * 12);
            let clen = get_u32(&run, i * 12 + 8) as u64;
            if at + clen > off {
                let b = self.read_chunk(c)?;
                let from = off.max(at) - at;
                let to = (end - at).min(clen);
                out.extend_from_slice(&b[from as usize..to as usize]);
            }
            at += clen;
            i += 1;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------
    // Content: dirty state and materialization

    fn dirty_for(&mut self, node: u64) -> Result<&mut Dirty> {
        if !self.dirty.contains_key(&node) {
            // (Also a node removed while open: its handles write it until the last
            // closes. By its id alone it is not there: `write_at`, `truncate_at`.)
            let n = self.get_node(node)?;
            let size = if n.object == 0 { 0 } else { self.get_obj(n.object)?.size };
            self.dirty.insert(node, Dirty {
                base: n.object,
                base_size: size,
                base_len: size,
                size,
                extents: BTreeMap::new(),
                lo: u64::MAX,
                hasher: (size == 0).then(blake3::Hasher::new),
                hashed: 0,
                writer: n.owner,
                since: self.now,
            });
        }
        Ok(self.dirty.get_mut(&node).unwrap())
    }

    fn write_node(&mut self, node: u64, off: u64, data: &[u8]) -> Result<()> {
        let t0 = (self.clock)();
        let r = self.write_node_inner(node, off, data);
        self.phases.write_us += (self.clock)() - t0;
        r
    }

    fn write_node_inner(&mut self, node: u64, off: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let d = self.dirty_for(node)?;
        // (Review 4, M7: the sum wrapped for an offset near 2^64: an abort in a build
        // that checks, an extent past the end in one that does not.)
        let end = off.checked_add(data.len() as u64).ok_or(Error::Limit("a write past the largest file"))?;
        // Merge with every extent this one overlaps or touches.
        let mut start = off;
        let mut bytes = data.to_vec();
        let overl: Vec<u64> = d
            .extents
            .range(..=end)
            .filter(|(s, v)| **s + v.len() as u64 >= off)
            .map(|(s, _)| *s)
            .collect();
        for s in overl {
            let mut v = d.extents.remove(&s).unwrap();
            let vend = s + v.len() as u64;
            let tail = if vend > end { v[(end - s) as usize..].to_vec() } else { Vec::new() };
            if s < start {
                // Grow the earlier extent in place: sequential writes append, not copy.
                v.truncate((start - s) as usize);
                v.extend_from_slice(&bytes);
                bytes = v;
                start = s;
            }
            bytes.extend_from_slice(&tail);
        }
        d.extents.insert(start, bytes);
        d.size = d.size.max(end);
        d.lo = d.lo.min(off);
        match d.hasher.as_mut() {
            Some(h) if off == d.hashed => {
                h.update(data);
                d.hashed = end;
            }
            _ => d.hasher = None,
        }
        self.dirty_bytes += data.len() as u64;
        self.changed(Op::Write { node, off, data: data.to_vec() });
        Ok(())
    }

    fn truncate_node(&mut self, node: u64, size: u64) -> Result<()> {
        let d = self.dirty_for(node)?;
        if size < d.size {
            let keep: Vec<u64> = d.extents.keys().copied().collect();
            for s in keep {
                if s >= size {
                    d.extents.remove(&s);
                } else {
                    let v = d.extents.get_mut(&s).unwrap();
                    if s + v.len() as u64 > size {
                        v.truncate((size - s) as usize);
                    }
                }
            }
            d.base_len = d.base_len.min(size);
        }
        d.lo = d.lo.min(size.min(d.size));
        d.size = size;
        if size == 0 {
            d.hasher = Some(blake3::Hasher::new());
            d.hashed = 0;
        } else if d.hashed > size {
            d.hasher = None;
        }
        self.changed(Op::Truncate { node, size });
        Ok(())
    }

    /// Content of a node at `off`, whether committed or not.
    fn read_node(&mut self, node: u64, off: u64, len: usize) -> Result<Vec<u8>> {
        let Some(d) = self.dirty.get(&node) else {
            let n = self.get_node(node)?;
            let mut out = Vec::new();
            self.read_object(n.object, off, len, &mut out)?;
            return Ok(out);
        };
        if off >= d.size {
            return Ok(Vec::new());
        }
        let end = d.size.min(off.saturating_add(len as u64));
        let (base, base_len) = (d.base, d.base_len);
        let mut out = Vec::with_capacity((end - off) as usize);
        if off < base_len {
            self.read_object(base, off, (base_len.min(end) - off) as usize, &mut out)?;
        }
        out.resize((end - off) as usize, 0);
        let d = &self.dirty[&node];
        for (&s, v) in d.extents.range(..end) {
            let vend = s + v.len() as u64;
            if vend <= off {
                continue;
            }
            let from = s.max(off);
            let to = vend.min(end);
            out[(from - off) as usize..(to - off) as usize].copy_from_slice(&v[(from - s) as usize..(to - s) as usize]);
        }
        Ok(out)
    }

    fn profile_of(&self, n: &NodeRec) -> ChunkProfile {
        if n.chunk_avg & PAGED != 0 {
            // Fixed pages: every chunk exactly this size (but the file's last).
            let page = n.chunk_avg & !PAGED;
            return ChunkProfile { min: page, avg: page, max: page };
        }
        if n.chunk_avg == 0 { self.sb.profile } else { ChunkProfile::from_avg(n.chunk_avg).unwrap_or(self.sb.profile) }
    }

    /// Turns a node's dirty content into its new current object.
    fn materialize(&mut self, node: u64) -> Result<()> {
        self.reader = 1;
        let r = self.materialize_inner(node);
        self.reader = 2;
        r
    }

    /// The byte ranges of a dirty file that differ from its base: the written extents, and
    /// everything past the base's surviving bytes (truncated, then grown). Sorted, merged.
    fn changed_ranges(&self, node: u64) -> Vec<(u64, u64)> {
        let Some(d) = self.dirty.get(&node) else { return Vec::new() };
        let mut r: Vec<(u64, u64)> = d.extents.iter().map(|(s, v)| (*s, s + v.len() as u64)).filter(|(a, b)| a < b).collect();
        let kept = d.base_len.min(d.size);
        if d.size > kept {
            r.push((kept, d.size));
        }
        r.sort_unstable();
        let mut out: Vec<(u64, u64)> = Vec::new();
        for (a, b) in r {
            match out.last_mut() {
                Some(last) if a <= last.1 => last.1 = last.1.max(b),
                _ => out.push((a, b)),
            }
        }
        out
    }

    /// A dirty file's new chunk list, re-chunking only around what changed: the base's
    /// chunks are kept up to the old chunk holding a change, the content is chunked from
    /// there, and the base's chunks are taken again from the first cut that falls on one of
    /// their content-defined boundaries with nothing changed between it and the next change.
    /// A cut depends only on the bytes since the previous cut, so the list is exactly what
    /// chunking the whole file would give (tests/rechunk.rs), while a few 4 KiB writes in a
    /// large file re-chunk a few chunks instead of everything after the first of them (a
    /// database's pages: 63 MB of random writes made 2 GB of new chunks).
    #[allow(clippy::too_many_arguments)]
    fn rechunk(&mut self, node: u64, old: &[(u64, u32)], ranges: &[(u64, u64)], base_size: u64, base_len: u64, size: u64,
               profile: &ChunkProfile) -> Result<Vec<(u64, u32)>> {
        // Where each old chunk starts, and which old ends are content-defined cuts still
        // valid in the new file: within the surviving base bytes, and not the last chunk
        // (its end was the old end of file) unless the file still ends there.
        let mut starts = Vec::with_capacity(old.len());
        let mut e = 0u64;
        for &(_, l) in old {
            starts.push(e);
            e += l as u64;
        }
        let kept = base_len.min(size);
        let valid_end = |k: usize| -> bool {
            let end = starts[k] + old[k].1 as u64;
            end <= kept && (k + 1 < old.len() || (end == base_size && end == size))
        };
        let mut ends = BTreeMap::new();
        for k in 0..old.len() {
            if valid_end(k) {
                ends.insert(starts[k] + old[k].1 as u64, k + 1);
            }
        }
        let mut list: Vec<(u64, u32)> = Vec::new();
        let mut at = 0u64;
        let mut k = 0usize; // the old chunk that starts at `at`, while `at` is an old boundary
        let mut r = 0usize; // the first changed range not yet behind `at`
        while at < size {
            // The base's chunks while they end before the next change.
            let next_change = ranges.get(r).map_or(u64::MAX, |x| x.0);
            while k < old.len() && starts[k] == at && starts[k] + old[k].1 as u64 <= next_change && valid_end(k) {
                self.ref_chunk(old[k].0)?;
                list.push(old[k]);
                at += old[k].1 as u64;
                k += 1;
            }
            if at >= size {
                break;
            }
            // Chunk the content from `at` until a cut lands on a base boundary past the
            // changes it has covered, with no change starting before it.
            let mut buf: Vec<u8> = Vec::new();
            let mut buf_at = at;
            loop {
                if buf.len() < profile.max as usize && buf_at + (buf.len() as u64) < size {
                    let want = (profile.max as usize * 2).min((size - buf_at) as usize) - buf.len();
                    let more = self.read_node(node, buf_at + buf.len() as u64, want)?;
                    buf.extend_from_slice(&more);
                }
                let eof = buf_at + buf.len() as u64 >= size;
                let t = (self.clock)();
                let len = cdc::cut(profile, &buf, eof).ok_or(Error::Corrupt("chunker"))?;
                self.phases.cut_us += (self.clock)() - t;
                let c = self.put_chunk(&buf[..len])?;
                list.push((c, len as u32));
                buf.drain(..len);
                at += len as u64;
                buf_at = at;
                while r < ranges.len() && ranges[r].1 <= at {
                    r += 1;
                }
                if at >= size {
                    break;
                }
                let inside_change = ranges.get(r).is_some_and(|x| x.0 < at);
                if !inside_change && let Some(&j) = ends.get(&at) {
                    k = j;
                    break;
                }
            }
        }
        Ok(list)
    }

    fn materialize_inner(&mut self, node: u64) -> Result<()> {
        let Some(d) = self.dirty.get(&node) else { return Ok(()) };
        let (base, base_size, base_len, size, lo, writer) = (d.base, d.base_size, d.base_len, d.size, d.lo, d.writer);
        let digest = match &d.hasher {
            Some(h) if d.hashed == size => Some(*h.finalize().as_bytes()),
            _ => None,
        };
        let unchanged = lo == u64::MAX && size == base_size;
        let mut n = self.get_node(node)?;
        if unchanged {
            self.dirty.remove(&node);
            return Ok(());
        }
        let profile = self.profile_of(&n);
        let new = if size as usize <= INLINE_MAX {
            let bytes = self.read_node(node, 0, size as usize)?;
            self.object_inline(&bytes)?
        } else {
            let base_inline = base == 0 || self.get_obj(base)?.inline;
            let mut old = if base_inline { Vec::new() } else { self.chunk_list(base)? };
            let ranges = self.changed_ranges(node);
            // A file that keeps being changed by a few small writes inside it (a database)
            // rewrites a whole chunk around every write: about 130 KiB per 4 KiB page with
            // the pool's profile. After a few such commits in a row it moves to fixed pages
            // for good (one full re-chunk: the old boundaries are another profile's).
            // What changed inside the old content: a database also grows as it goes
            // (Frigate's: a segment's rows, then a checkpoint's pages scattered through it,
            // more than 64 KiB a commit), so growth does not count against it, and up to a
            // sixteenth of the file may change. Appending alone (a log, a recording) changes
            // nothing inside; a rewrite (ffmpeg's faststart) changes all of it.
            let inside: u64 = ranges.iter().map(|&(a, b)| b.min(base_size).saturating_sub(a)).sum();
            let in_place = !base_inline && base_size >= PAGED_MIN_FILE && size >= base_size && inside > 0
                && inside <= PAGED_MAX_CHANGE.max(base_size / 16) && n.chunk_avg & PAGED == 0;
            let mut profile = profile;
            if in_place {
                let k = self.overwrites.entry(node).or_insert(0);
                *k += 1;
                if *k >= PAGED_AFTER {
                    self.overwrites.remove(&node);
                    n.chunk_avg = PAGED | PAGE;
                    profile = self.profile_of(&n);
                    old.clear();
                    self.flow.paged_files += 1;
                }
            } else {
                self.overwrites.remove(&node);
            }
            let list = self.rechunk(node, &old, &ranges, base_size, base_len, size, &profile)?;
            self.object_from_chunks(&list, size, digest)?
        };
        self.dirty.remove(&node);
        if new == n.object {
            // Same content as before: drop the extra reference.
            self.unref_object(new)?;
            return Ok(());
        }
        let old = n.object;
        n.object = new;
        n.modified = self.now;
        n.changed = self.now;
        self.put_node(node, &n)?;
        self.retire(node, old, writer)
    }

    fn ref_chunk(&mut self, c: u64) -> Result<()> {
        let mut r = self.get_chunk(c)?;
        r.refs += 1;
        self.tree.put(&k1(keys::CHUNK, c), &r.encode())
    }

    /// The previous content of a node: kept as history if the node is tagged for it, else
    /// released.
    fn retire(&mut self, node: u64, old: u64, writer: u32) -> Result<()> {
        self.retire_keeping(node, old, writer, false)
    }

    /// `retire`; with `keep` the old content becomes a version even without a history tag
    /// (a replica's losing side: nothing is lost).
    fn retire_keeping(&mut self, node: u64, old: u64, writer: u32, keep: bool) -> Result<()> {
        if old == 0 {
            return Ok(());
        }
        let tags = self.node_tags(node)?;
        let depth = history_depth(&tags).or(keep.then_some((REPLICA_HISTORY, false)));
        let Some((depth, budget)) = depth else { return self.unref_object(old) };
        let size = self.get_obj(old)?.size;
        let seq = self.next(CTR_HISTORY);
        let rec = Enc::new().u64(old).u64(size).u64(self.now).u32(writer).done();
        self.tree.put(&k2(keys::HISTORY, node, seq), &rec)?;
        let mut versions = self.tree.prefix(&k1(keys::HISTORY, node))?;
        let mut total: u64 = versions.iter().map(|(_, v)| get_u64(v, 8)).sum();
        while versions.len() as u64 > depth || (budget && total > HISTORY_BYTES && versions.len() > 1) {
            let (key, v) = versions.remove(0);
            total -= get_u64(&v, 8);
            self.tree.del(&key)?;
            self.unref_object(get_u64(&v, 0))?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------
    // Nodes

    /// A new node with tags and an optional alias. A `chunk:<size>` tag picks the node's
    /// chunk profile.
    pub fn create(&mut self, owner: u32, tags: &[&str], alias: Option<&str>) -> Result<u64> {
        let mut avg = 0;
        for t in tags {
            if let Some(s) = t.strip_prefix("chunk:") {
                let a = parse_size(s).ok_or(Error::Invalid("chunk tag"))?;
                let p = ChunkProfile::from_avg(a)?;
                if chunk_blocks(p.max as usize) > self.sb.seg_blocks {
                    return Err(Error::Invalid("chunk size larger than the pool's segments allow"));
                }
                avg = a;
            }
        }
        let id = self.sb.ctr[CTR_NODE];
        self.create_with(id, owner, tags, avg)?;
        if let Some(a) = alias
            && let Err(e) = self.alias_set(id, a, false) {
                self.delete(id)?;
                return Err(e);
            }
        Ok(id)
    }

    fn create_with(&mut self, id: u64, owner: u32, tags: &[&str], chunk_avg: u32) -> Result<u64> {
        if tags.len() > MAX_TAGS {
            return Err(Error::Limit("tags per node"));
        }
        for t in tags {
            if !valid_tag(t) {
                return Err(Error::Invalid("tag"));
            }
        }
        self.sb.ctr[CTR_NODE] = self.sb.ctr[CTR_NODE].max(id + 1);
        let n = NodeRec { owner, created: self.now, modified: self.now, changed: self.now, chunk_avg, ..NodeRec::default() };
        self.put_node(id, &n)?;
        self.tree.put(&k2(keys::MEMBERS, 0, id), &[])?;
        self.changed(Op::Create { id, owner, tags: tags.iter().map(|t| t.to_string()).collect(), chunk_avg });
        self.set_tags(id, tags.iter().map(|t| t.to_string()).collect())?;
        Ok(id)
    }

    pub fn stat(&mut self, id: u64) -> Result<Stat> {
        self.live_node(id)?;
        self.stat_any(id)
    }

    /// A node's owner (also one deleted while open).
    pub fn owner(&mut self, id: u64) -> Result<u32> {
        Ok(self.get_node(id)?.owner)
    }

    /// What each owner keeps: (owner, bytes of current content, live nodes). One pass over
    /// every node, for quotas (casd keeps the totals up to date from then on).
    pub fn usage_by_owner(&mut self) -> Result<Vec<(u32, u64, u64)>> {
        let mut nodes = Vec::new();
        for (key, v) in self.tree.prefix(&k(keys::NODE))? {
            let n = NodeRec::decode(&v)?;
            if n.flags & NODE_ZOMBIE == 0 {
                nodes.push((num(&key, 1), n.owner));
            }
        }
        let mut out: Vec<(u32, u64, u64)> = Vec::new();
        for (id, owner) in nodes {
            let size = self.size(id).unwrap_or(0);
            match out.iter_mut().find(|o| o.0 == owner) {
                Some(o) => {
                    o.1 += size;
                    o.2 += 1;
                }
                None => out.push((owner, size, 1)),
            }
        }
        Ok(out)
    }

    /// A live node's owner and tags: what access checks need, without the aliases and
    /// sizes `stat` gathers.
    pub fn owner_tags(&mut self, id: u64) -> Result<(u32, Vec<String>)> {
        let n = self.live_node(id)?;
        Ok((n.owner, self.node_tags(id)?))
    }

    /// Stat of the node behind an open handle, also after it was deleted.
    pub fn stat_handle(&mut self, h: Handle) -> Result<Stat> {
        let id = self.node_of(h)?;
        self.stat_any(id)
    }

    fn stat_any(&mut self, id: u64) -> Result<Stat> {
        let n = self.get_node(id)?;
        let (size, digest) = match self.dirty.get(&id) {
            Some(d) => (d.size, None),
            None if n.object == 0 => (0, Some(*blake3::hash(&[]).as_bytes())),
            None => {
                let o = self.get_obj(n.object)?;
                (o.size, o.digest)
            }
        };
        Ok(Stat {
            id,
            digest,
            size,
            owner: n.owner,
            created: n.created,
            modified: n.modified,
            changed: n.changed,
            tags: self.node_tags(id)?,
            aliases: self.aliases_of(id)?,
            chunk_avg: if n.chunk_avg == 0 { self.sb.profile.avg } else { n.chunk_avg },
        })
    }

    /// The BLAKE3 of a node's current content, computing and recording it if unknown.
    pub fn digest(&mut self, id: u64) -> Result<[u8; 32]> {
        self.materialize(id)?;
        let n = self.live_node(id)?;
        if n.object == 0 {
            return Ok(*blake3::hash(&[]).as_bytes());
        }
        let mut o = self.get_obj(n.object)?;
        if let Some(d) = o.digest {
            return Ok(d);
        }
        let mut h = blake3::Hasher::new();
        let mut off = 0;
        while off < o.size {
            let mut b = Vec::new();
            self.read_object(n.object, off, 4 << 20, &mut b)?;
            h.update(&b);
            off += b.len() as u64;
        }
        let d = *h.finalize().as_bytes();
        o.digest = Some(d);
        self.tree.put(&k1(keys::OBJECT, n.object), &o.encode())?;
        if self.tree.get(&ks(keys::DIGEST, &d))?.is_none() {
            self.tree.put(&ks(keys::DIGEST, &d), &n.object.to_le_bytes())?;
        }
        Ok(d)
    }

    /// Re-reads every chunk of a node's content, checking each chunk and the whole object
    /// against their digests.
    pub fn verify(&mut self, id: u64) -> Result<()> {
        self.materialize(id)?;
        let n = self.live_node(id)?;
        if n.object == 0 {
            return Ok(());
        }
        let o = self.get_obj(n.object)?;
        let mut h = blake3::Hasher::new();
        if o.inline {
            let mut b = Vec::new();
            self.read_object(n.object, 0, o.size as usize, &mut b)?;
            h.update(&b);
        } else {
            for (c, _) in self.chunk_list(n.object)? {
                let r = self.get_chunk(c)?;
                let b = self.chunk_content(&r)?;
                if blake3::hash(&b).as_bytes() != &r.digest {
                    return Err(Error::Corrupt("chunk content (digest mismatch)"));
                }
                h.update(&b);
            }
        }
        match o.digest {
            Some(d) if &d != h.finalize().as_bytes() => Err(Error::Corrupt("object content (digest mismatch)")),
            _ => Ok(()),
        }
    }

    /// Removes a node: its aliases, tags, attributes, history and content. A node still
    /// open stays readable through its handles until they close.
    pub fn delete(&mut self, id: u64) -> Result<()> {
        self.live_node(id)?;
        for a in self.aliases_of(id)? {
            self.alias_del_inner(&a)?;
        }
        self.set_tags(id, Vec::new())?;
        self.changed(Op::Delete { node: id });
        if self.open_count.get(&id).copied().unwrap_or(0) > 0 {
            let mut n = self.get_node(id)?;
            n.flags |= NODE_ZOMBIE;
            self.put_node(id, &n)?;
            self.tree.put(&k1(keys::ZOMBIE, id), &[])?;
            return self.durable(Trigger::Explicit);
        }
        self.finish_delete(id)?;
        self.durable(Trigger::Explicit)
    }

    fn finish_delete(&mut self, id: u64) -> Result<()> {
        self.dirty.remove(&id);
        let n = self.get_node(id)?;
        for (key, v) in self.tree.prefix(&k1(keys::HISTORY, id))? {
            self.tree.del(&key)?;
            self.unref_object(get_u64(&v, 0))?;
        }
        for (key, v) in self.tree.prefix(&k1(keys::ATTR, id))? {
            self.release_attr_value(&v)?;
            self.tree.del(&key)?;
        }
        for (_, v) in &n.attrs {
            self.release_attr_value(v)?;
        }
        self.unref_object(n.object)?;
        self.tree.del(&k2(keys::MEMBERS, n.set as u64, id))?;
        self.tree.del(&k1(keys::NODE, id))?;
        self.tree.del(&k1(keys::ZOMBIE, id))?;
        Ok(())
    }

    // -----------------------------------------------------------------------------------
    // Handles

    pub fn open(&mut self, id: u64, flags: OpenFlags) -> Result<Handle> {
        self.live_node(id)?;
        if flags.truncate && flags.write {
            self.truncate_node(id, 0)?;
        }
        let h = self.next_handle;
        self.next_handle += 1;
        self.handles.insert(h, Open { node: id, flags, wrote: false });
        *self.open_count.entry(id).or_insert(0) += 1;
        Ok(Handle(h))
    }

    /// Does a write through this handle go to the end of its file, whatever offset it
    /// names (opened to append)?
    pub fn appends(&self, h: Handle) -> bool {
        self.handles.get(&h.0).is_some_and(|o| o.flags.append)
    }

    fn handle(&self, h: Handle) -> Result<&Open> {
        self.handles.get(&h.0).ok_or(Error::BadHandle)
    }

    /// Is a handle open on node `id`?
    pub fn is_open(&self, id: u64) -> bool {
        self.open_count.get(&id).copied().unwrap_or(0) > 0
    }

    pub fn node_of(&self, h: Handle) -> Result<u64> {
        Ok(self.handle(h)?.node)
    }

    pub fn size(&mut self, id: u64) -> Result<u64> {
        if let Some(d) = self.dirty.get(&id) {
            return Ok(d.size);
        }
        let n = self.get_node(id)?;
        Ok(if n.object == 0 { 0 } else { self.get_obj(n.object)?.size })
    }

    pub fn read(&mut self, h: Handle, off: u64, len: usize) -> Result<Vec<u8>> {
        let node = self.handle(h)?.node;
        self.reader = 0;
        let r = self.read_node(node, off, len);
        self.reader = 2;
        if let Ok(b) = &r {
            self.flow.read += b.len() as u64;
        }
        r
    }

    /// Writes at `off` (at the end for an append handle); returns the offset written at.
    pub fn write(&mut self, h: Handle, off: u64, data: &[u8]) -> Result<u64> {
        let o = self.handle(h)?;
        if !o.flags.write {
            return Err(Error::BadHandle);
        }
        let (node, flags) = (o.node, o.flags);
        self.flow.written += data.len() as u64;
        let at = if flags.append { self.size(node)? } else { off };
        self.write_node(node, at, data)?;
        self.handles.get_mut(&h.0).unwrap().wrote = true;
        if flags.sync || self.has_tag(node, "sync")? {
            self.durable(Trigger::Sync)?;
        } else if self.dirty_bytes >= self.policy.dirty_bytes {
            self.commit(Trigger::Pressure)?;
        }
        Ok(at)
    }

    pub fn truncate(&mut self, h: Handle, size: u64) -> Result<()> {
        let o = self.handle(h)?;
        if !o.flags.write {
            return Err(Error::BadHandle);
        }
        let node = o.node;
        self.truncate_node(node, size)?;
        self.handles.get_mut(&h.0).unwrap().wrote = true;
        Ok(())
    }

    pub fn fsync(&mut self, h: Handle) -> Result<()> {
        self.handle(h)?;
        self.durable(Trigger::Explicit)
    }

    /// Closes a handle. Closing a written handle is a durability point and returns the
    /// node's size and, when known without reading the content back (it was written
    /// sequentially, or is committed and hashed), its digest.
    pub fn close(&mut self, h: Handle) -> Result<Option<(u64, Option<[u8; 32]>)>> {
        let o = self.handles.remove(&h.0).ok_or(Error::BadHandle)?;
        let c = self.open_count.get_mut(&o.node).unwrap();
        *c -= 1;
        let last = *c == 0;
        if last {
            self.open_count.remove(&o.node);
        }
        if self.get_node(o.node)?.flags & NODE_ZOMBIE != 0 {
            if last {
                self.finish_delete(o.node)?;
            }
            return Ok(None);
        }
        if !o.wrote {
            return Ok(None);
        }
        let digest = self.known_digest(o.node)?;
        let size = self.size(o.node)?;
        self.durable(Trigger::Explicit)?;
        Ok(Some((size, digest)))
    }

    fn known_digest(&mut self, id: u64) -> Result<Option<[u8; 32]>> {
        if let Some(d) = self.dirty.get(&id) {
            return Ok(match &d.hasher {
                Some(h) if d.hashed == d.size => Some(*h.finalize().as_bytes()),
                _ => None,
            });
        }
        let n = self.get_node(id)?;
        if n.object == 0 {
            return Ok(Some(*blake3::hash(&[]).as_bytes()));
        }
        Ok(self.get_obj(n.object)?.digest)
    }

    // -----------------------------------------------------------------------------------
    // Tags

    fn tag_id(&mut self, t: &str, create: bool) -> Result<Option<u32>> {
        if let Some(v) = self.tree.get(&ks(keys::TAGNAME, t.as_bytes()))? {
            return Ok(Some(get_u32(&v, 0)));
        }
        if !create {
            return Ok(None);
        }
        let id = self.next(CTR_TAG) as u32;
        self.tree.put(&ks(keys::TAGNAME, t.as_bytes()), &id.to_le_bytes())?;
        self.tree.put(&k1(keys::TAGID, id as u64), &Enc::new().u64(0).raw(t.as_bytes()).done())?;
        Ok(Some(id))
    }

    fn tag_name(&mut self, id: u32) -> Result<String> {
        if let Some(n) = self.tag_names.get(&id) {
            return Ok(n.clone());
        }
        let v = self.tree.get(&k1(keys::TAGID, id as u64))?.ok_or(Error::Corrupt("tag id"))?;
        let name = String::from_utf8(v[8..].to_vec()).map_err(|_| Error::Corrupt("tag name"))?;
        self.tag_names.insert(id, name.clone());
        Ok(name)
    }

    fn tag_count(&mut self, id: u32) -> Result<u64> {
        Ok(self.tree.get(&k1(keys::TAGID, id as u64))?.map_or(0, |v| get_u64(&v, 0)))
    }

    fn tag_count_add(&mut self, id: u32, delta: i64) -> Result<()> {
        let key = k1(keys::TAGID, id as u64);
        let v = self.tree.get(&key)?.ok_or(Error::Corrupt("tag id"))?;
        let count = (get_u64(&v, 0) as i64 + delta) as u64;
        if count == 0 {
            self.tree.del(&key)?;
            self.tree.del(&ks(keys::TAGNAME, &v[8..]))?;
            self.tag_names.remove(&id);
        } else {
            self.tree.put(&key, &Enc::new().u64(count).raw(&v[8..]).done())?;
        }
        Ok(())
    }

    fn set_ids(&mut self, set: u32) -> Result<Vec<u32>> {
        if set == 0 {
            return Ok(Vec::new());
        }
        let v = self.tree.get(&k1(keys::TAGSET, set as u64))?.ok_or(Error::Corrupt("tag set"))?;
        Ok(v[8..].chunks(4).map(|c| get_u32(c, 0)).collect())
    }

    fn set_hash(ids: &[u32]) -> [u8; 8] {
        let mut h = blake3::Hasher::new();
        for i in ids {
            h.update(&i.to_le_bytes());
        }
        h.finalize().as_bytes()[..8].try_into().unwrap()
    }

    fn set_key(hash: &[u8; 8], set: u32) -> Vec<u8> {
        let mut key = ks(keys::SETKEY, hash);
        key.extend_from_slice(&(set as u64).to_be_bytes());
        key
    }

    /// The set id for exactly these (sorted) tag ids, created if new; adds one member.
    fn set_join(&mut self, ids: &[u32]) -> Result<u32> {
        if ids.is_empty() {
            return Ok(0);
        }
        let hash = Self::set_hash(ids);
        for (key, _) in self.tree.prefix(&ks(keys::SETKEY, &hash))? {
            let set = num(&key, 9) as u32;
            if self.set_ids(set)? == ids {
                let skey = k1(keys::TAGSET, set as u64);
                let mut v = self.tree.get(&skey)?.unwrap();
                let m = get_u64(&v, 0) + 1;
                v[..8].copy_from_slice(&m.to_le_bytes());
                self.tree.put(&skey, &v)?;
                return Ok(set);
            }
        }
        let set = self.next(CTR_SET) as u32;
        let mut v = Enc::new().u64(1);
        for i in ids {
            v = v.u32(*i);
        }
        self.tree.put(&k1(keys::TAGSET, set as u64), &v.done())?;
        self.tree.put(&Self::set_key(&hash, set), &[])?;
        for i in ids {
            self.tree.put(&k2(keys::TAG, *i as u64, set as u64), &[])?;
        }
        Ok(set)
    }

    fn set_leave(&mut self, set: u32) -> Result<()> {
        if set == 0 {
            return Ok(());
        }
        let skey = k1(keys::TAGSET, set as u64);
        let mut v = self.tree.get(&skey)?.ok_or(Error::Corrupt("tag set"))?;
        let m = get_u64(&v, 0) - 1;
        if m > 0 {
            v[..8].copy_from_slice(&m.to_le_bytes());
            return self.tree.put(&skey, &v);
        }
        let ids: Vec<u32> = v[8..].chunks(4).map(|c| get_u32(c, 0)).collect();
        let hash = Self::set_hash(&ids);
        self.tree.del(&Self::set_key(&hash, set))?;
        for i in &ids {
            self.tree.del(&k2(keys::TAG, *i as u64, set as u64))?;
        }
        self.tree.del(&skey)?;
        Ok(())
    }

    pub fn node_tags(&mut self, id: u64) -> Result<Vec<String>> {
        let n = self.get_node(id)?;
        let mut out = Vec::new();
        for i in self.set_ids(n.set)? {
            out.push(self.tag_name(i)?);
        }
        out.sort();
        Ok(out)
    }

    pub fn has_tag(&mut self, id: u64, t: &str) -> Result<bool> {
        let Some(tid) = self.tag_id(t, false)? else { return Ok(false) };
        let n = self.get_node(id)?;
        Ok(self.set_ids(n.set)?.binary_search(&tid).is_ok())
    }

    fn unique_keys(tags: &[String]) -> Vec<String> {
        if !tags.iter().any(|t| t == INSTALLED) {
            return Vec::new();
        }
        tags.iter().filter(|t| UNIQUE_KINDS.iter().any(|k| t.starts_with(k))).cloned().collect()
    }

    /// Replaces a node's tags (the core of tag/untag): moves it between tag sets, keeps tag
    /// counts and the `installed` uniqueness rule.
    fn set_tags(&mut self, id: u64, mut tags: Vec<String>) -> Result<()> {
        tags.sort();
        tags.dedup();
        if tags.len() > MAX_TAGS {
            return Err(Error::Limit("tags per node"));
        }
        for t in &tags {
            if !valid_tag(t) {
                return Err(Error::Invalid("tag"));
            }
        }
        let old_tags = self.node_tags(id)?;
        if old_tags == tags {
            return Ok(());
        }
        // Uniqueness first, while every old tag still has its id.
        let (before, after) = (Self::unique_keys(&old_tags), Self::unique_keys(&tags));
        for key in before.iter().filter(|k| !after.contains(k)) {
            if let Some(t) = self.tag_id(key, false)? {
                let ukey = k1(keys::UNIQUE, t as u64);
                if self.tree.get(&ukey)?.is_some_and(|v| get_u64(&v, 0) == id) {
                    self.tree.del(&ukey)?;
                }
            }
        }
        let mut ids = Vec::new();
        for t in &tags {
            ids.push(self.tag_id(t, true)?.unwrap());
        }
        ids.sort();
        let mut n = self.get_node(id)?;
        let old_ids = self.set_ids(n.set)?;
        for i in &ids {
            if old_ids.binary_search(i).is_err() {
                self.tag_count_add(*i, 1)?;
            }
        }
        for i in &old_ids {
            if ids.binary_search(i).is_err() {
                self.tag_count_add(*i, -1)?;
            }
        }
        self.tree.del(&k2(keys::MEMBERS, n.set as u64, id))?;
        self.set_leave(n.set)?;
        n.set = self.set_join(&ids)?;
        n.changed = self.now;
        self.tree.put(&k2(keys::MEMBERS, n.set as u64, id), &[])?;
        self.put_node(id, &n)?;
        for key in after.iter().filter(|k| !before.contains(k)) {
            let t = self.tag_id(key, false)?.unwrap();
            let ukey = k1(keys::UNIQUE, t as u64);
            if let Some(v) = self.tree.get(&ukey)? {
                let holder = get_u64(&v, 0);
                if holder != id && self.get_node(holder).is_ok() {
                    let mut ht = self.node_tags(holder)?;
                    ht.retain(|x| x != INSTALLED);
                    self.set_tags(holder, ht)?;
                }
            }
            self.tree.put(&ukey, &id.to_le_bytes())?;
        }
        Ok(())
    }

    /// The node holding `installed` together with a unique tag (`program:gpu`).
    pub fn installed(&mut self, unique_tag: &str) -> Result<Option<u64>> {
        let Some(t) = self.tag_id(unique_tag, false)? else { return Ok(None) };
        Ok(self.tree.get(&k1(keys::UNIQUE, t as u64))?.map(|v| get_u64(&v, 0)))
    }

    /// Adds a tag. Tagging a node `installed` (or adding a program:/service:/... tag to an
    /// installed node) takes `installed` away from the node that held that name before.
    pub fn tag(&mut self, id: u64, t: &str) -> Result<()> {
        self.live_node(id)?;
        let mut tags = self.node_tags(id)?;
        if tags.iter().any(|x| x == t) {
            return Ok(());
        }
        tags.push(t.to_string());
        self.set_tags(id, tags)?;
        self.changed(Op::Tag { node: id, tag: t.to_string() });
        self.durable(Trigger::Explicit)
    }

    pub fn untag(&mut self, id: u64, t: &str) -> Result<()> {
        self.live_node(id)?;
        let mut tags = self.node_tags(id)?;
        let n = tags.len();
        tags.retain(|x| x != t);
        if tags.len() == n {
            return Ok(());
        }
        self.set_tags(id, tags)?;
        self.changed(Op::Untag { node: id, tag: t.to_string() });
        self.durable(Trigger::Explicit)
    }

    /// Nodes matching a tag query, in (tag set, node) order, after `cursor` (exclusive).
    /// Returns the nodes and the cursor for the next page.
    pub fn find(&mut self, q: &str, cursor: Option<FindCursor>, max: usize) -> Result<(Vec<u64>, Option<FindCursor>)> {
        let q = Query::parse(q)?;
        // Candidate sets: from the rarest required tag, else from a prefix, else all.
        let mut sets: BTreeSet<u32> = BTreeSet::new();
        if !q.all.is_empty() {
            let mut best: Option<(u64, u32)> = None;
            for t in &q.all {
                let Some(id) = self.tag_id(t, false)? else { return Ok((Vec::new(), None)) };
                let c = self.tag_count(id)?;
                if best.is_none_or(|(bc, _)| c < bc) {
                    best = Some((c, id));
                }
            }
            for (key, _) in self.tree.prefix(&k1(keys::TAG, best.unwrap().1 as u64))? {
                sets.insert(num(&key, 9) as u32);
            }
        } else if let Some(p) = q.prefixes.first() {
            for (_, v) in self.tree.prefix(&ks(keys::TAGNAME, p.as_bytes()))? {
                for (key, _) in self.tree.prefix(&k1(keys::TAG, get_u32(&v, 0) as u64))? {
                    sets.insert(num(&key, 9) as u32);
                }
            }
        } else {
            sets.insert(0);
            for (key, _) in self.tree.prefix(&k(keys::TAGSET))? {
                sets.insert(num(&key, 1) as u32);
            }
        }
        let mut out = Vec::new();
        let mut last = None;
        let (cset, cnode) = cursor.unwrap_or((0, 0));
        for set in sets {
            if cursor.is_some() && set < cset {
                continue;
            }
            let mut names = Vec::new();
            for i in self.set_ids(set)? {
                names.push(self.tag_name(i)?);
            }
            let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
            if !q.matches(&refs) {
                continue;
            }
            let from = if cursor.is_some() && set == cset { cnode + 1 } else { 0 };
            let prefix = k1(keys::MEMBERS, set as u64);
            let mut full = false;
            self.tree.scan(&k2(keys::MEMBERS, set as u64, from), &mut |key, _| {
                if !key.starts_with(&prefix) {
                    return false;
                }
                if out.len() == max {
                    full = true;
                    return false;
                }
                let node = num(key, 9);
                out.push(node);
                last = Some((set, node));
                true
            })?;
            if full {
                return Ok((self.only_live(out), last));
            }
        }
        Ok((self.only_live(out), None))
    }

    /// Drops nodes deleted while still open (they stay in the empty tag set until closed).
    fn only_live(&mut self, ids: Vec<u64>) -> Vec<u64> {
        ids.into_iter().filter(|&id| self.live_node(id).is_ok()).collect()
    }

    // -----------------------------------------------------------------------------------
    // Attributes

    fn attr_key(&mut self, key: &str, create: bool) -> Result<Option<u32>> {
        if key.is_empty() || key.len() > MAX_ATTR_KEY {
            return Err(Error::Invalid("attribute name"));
        }
        if let Some(v) = self.tree.get(&ks(keys::ATTRKEY, key.as_bytes()))? {
            return Ok(Some(get_u32(&v, 0)));
        }
        if !create {
            return Ok(None);
        }
        let id = self.next(CTR_ATTR) as u32;
        self.tree.put(&ks(keys::ATTRKEY, key.as_bytes()), &id.to_le_bytes())?;
        self.tree.put(&k1(keys::ATTRKEYID, id as u64), key.as_bytes())?;
        Ok(Some(id))
    }

    /// Stored form of a value: 0 + bytes, or 1 + object number for large values.
    fn store_attr_value(&mut self, value: &[u8]) -> Result<Vec<u8>> {
        if value.len() < MAX_VAL {
            let mut v = vec![0u8];
            v.extend_from_slice(value);
            return Ok(v);
        }
        let p = self.sb.profile;
        let o = self.object_from_bytes(value, &p)?;
        Ok(Enc::new().u8(1).u64(o).done())
    }

    fn release_attr_value(&mut self, stored: &[u8]) -> Result<()> {
        if stored.first() == Some(&1) {
            self.unref_object(get_u64(stored, 1))?;
        }
        Ok(())
    }

    fn load_attr_value(&mut self, stored: &[u8]) -> Result<Vec<u8>> {
        match stored.first() {
            Some(0) => Ok(stored[1..].to_vec()),
            Some(1) => {
                let o = get_u64(stored, 1);
                let size = self.get_obj(o)?.size as usize;
                let mut out = Vec::new();
                self.read_object(o, 0, size, &mut out)?;
                Ok(out)
            }
            _ => Err(Error::Corrupt("attribute value")),
        }
    }

    pub fn set_attr(&mut self, id: u64, key: &str, value: &[u8]) -> Result<()> {
        if value.len() > MAX_ATTR_VALUE {
            return Err(Error::Limit("attribute value"));
        }
        let mut n = self.live_node(id)?;
        let kid = self.attr_key(key, true)?.unwrap();
        let stored = self.store_attr_value(value)?;
        // Remove the old value wherever it is.
        if let Some(i) = n.attrs.iter().position(|(k, _)| *k == kid) {
            let (_, old) = n.attrs.remove(i);
            self.release_attr_value(&old)?;
        } else if let Some(old) = self.tree.get(&k2(keys::ATTR, id, kid as u64))? {
            self.release_attr_value(&old)?;
            self.tree.del(&k2(keys::ATTR, id, kid as u64))?;
        }
        let inline_bytes: usize = n.attrs.iter().map(|(_, v)| 6 + v.len()).sum();
        if inline_bytes + 6 + stored.len() <= INLINE_ATTRS {
            n.attrs.push((kid, stored));
            n.attrs.sort_by_key(|(k, _)| *k);
        } else {
            self.tree.put(&k2(keys::ATTR, id, kid as u64), &stored)?;
        }
        n.changed = self.now;
        self.put_node(id, &n)?;
        self.changed(Op::SetAttr { node: id, key: key.to_string(), value: value.to_vec() });
        // What a Linux program sets with utimensat or chmod (`posix.mtime`, `posix.mode`)
        // is no more durable than those calls are on Linux: it is in the next commit or
        // the next explicit point. Made durable at once, each cost a flush of the disk,
        // and a copy of many small files spent most of its time in them (rsync sets both
        // on every file: VM 137's copy of the skydrive share ran at 19 files a second).
        if key.starts_with("posix.") {
            return Ok(());
        }
        self.durable(Trigger::Explicit)
    }

    pub fn get_attr(&mut self, id: u64, key: &str) -> Result<Option<Vec<u8>>> {
        let n = self.live_node(id)?;
        let Some(kid) = self.attr_key(key, false)? else { return Ok(None) };
        if let Some((_, v)) = n.attrs.iter().find(|(k, _)| *k == kid) {
            return self.load_attr_value(&v.clone()).map(Some);
        }
        match self.tree.get(&k2(keys::ATTR, id, kid as u64))? {
            Some(v) => self.load_attr_value(&v).map(Some),
            None => Ok(None),
        }
    }

    pub fn attrs(&mut self, id: u64) -> Result<Vec<(String, Vec<u8>)>> {
        let n = self.live_node(id)?;
        let mut stored: Vec<(u32, Vec<u8>)> = n.attrs.clone();
        for (key, v) in self.tree.prefix(&k1(keys::ATTR, id))? {
            stored.push((num(&key, 9) as u32, v));
        }
        let mut out = Vec::new();
        for (kid, v) in stored {
            let name = self.tree.get(&k1(keys::ATTRKEYID, kid as u64))?.ok_or(Error::Corrupt("attribute key"))?;
            out.push((String::from_utf8_lossy(&name).into_owned(), self.load_attr_value(&v)?));
        }
        out.sort();
        Ok(out)
    }

    pub fn del_attr(&mut self, id: u64, key: &str) -> Result<()> {
        let mut n = self.live_node(id)?;
        let Some(kid) = self.attr_key(key, false)? else { return Ok(()) };
        if let Some(i) = n.attrs.iter().position(|(k, _)| *k == kid) {
            let (_, old) = n.attrs.remove(i);
            self.release_attr_value(&old)?;
            self.put_node(id, &n)?;
        } else if let Some(old) = self.tree.get(&k2(keys::ATTR, id, kid as u64))? {
            self.release_attr_value(&old)?;
            self.tree.del(&k2(keys::ATTR, id, kid as u64))?;
        } else {
            return Ok(());
        }
        self.changed(Op::DelAttr { node: id, key: key.to_string() });
        self.durable(Trigger::Explicit)
    }

    // -----------------------------------------------------------------------------------
    // Aliases and folders

    fn lookup(&mut self, folder: u64, name: &str) -> Result<Option<Entry>> {
        match self.tree.get(&k1s(keys::ALIAS, folder, name.as_bytes()))? {
            Some(v) => entry_decode(&v).map(Some),
            None => Ok(None),
        }
    }

    pub fn resolve(&mut self, path: &str) -> Result<Entry> {
        let mut cur = Entry::Folder(ROOT_FOLDER);
        for part in split_path(path)? {
            let Entry::Folder(f) = cur else { return Err(Error::NotFolder) };
            cur = self.lookup(f, part)?.ok_or(Error::NotFound)?;
        }
        Ok(cur)
    }

    /// The folder for `parts`, creating implicit folders on the way when `create`.
    fn folder_for(&mut self, parts: &[&str], create: bool) -> Result<u64> {
        let mut f = ROOT_FOLDER;
        for part in parts {
            f = match self.lookup(f, part)? {
                Some(Entry::Folder(c)) => c,
                Some(Entry::Node(_)) => return Err(Error::NotFolder),
                None if create => {
                    let c = self.next(CTR_FOLDER);
                    self.put_folder(c, &FolderRec { parent: f, explicit: false, children: 0, name: part.as_bytes().to_vec() })?;
                    self.link_entry(f, part, &Entry::Folder(c))?;
                    c
                }
                None => return Err(Error::NotFound),
            };
        }
        Ok(f)
    }

    fn link_entry(&mut self, folder: u64, name: &str, e: &Entry) -> Result<()> {
        self.tree.put(&k1s(keys::ALIAS, folder, name.as_bytes()), &entry_encode(e))?;
        let mut r = self.get_folder(folder)?;
        r.children += 1;
        self.put_folder(folder, &r)
    }

    /// Removes an entry from a folder, then removes implicit folders left empty.
    fn unlink_entry(&mut self, folder: u64, name: &str) -> Result<()> {
        self.tree.del(&k1s(keys::ALIAS, folder, name.as_bytes()))?;
        let mut f = folder;
        loop {
            let mut r = self.get_folder(f)?;
            r.children -= 1;
            if r.children > 0 || r.explicit || f == ROOT_FOLDER {
                return self.put_folder(f, &r);
            }
            self.tree.del(&k1(keys::FOLDER, f))?;
            self.tree.del(&k1s(keys::ALIAS, r.parent, &r.name))?;
            f = r.parent;
        }
    }

    fn folder_path(&mut self, mut f: u64) -> Result<String> {
        let mut parts = Vec::new();
        while f != ROOT_FOLDER {
            let r = self.get_folder(f)?;
            parts.push(String::from_utf8_lossy(&r.name).into_owned());
            f = r.parent;
        }
        let mut s = String::new();
        for p in parts.iter().rev() {
            s.push('/');
            s.push_str(p);
        }
        Ok(s)
    }

    pub fn aliases_of(&mut self, id: u64) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for (key, _) in self.tree.prefix(&k1(keys::NODEALIAS, id))? {
            let folder = num(&key, 9);
            let mut p = self.folder_path(folder)?;
            p.push('/');
            p.push_str(&String::from_utf8_lossy(&key[17..]));
            out.push(p);
        }
        out.sort();
        Ok(out)
    }

    /// Gives a node the alias `path`. With `replace`, an alias of another node at that path
    /// is taken over (that node keeps existing).
    pub fn alias_set(&mut self, id: u64, path: &str, replace: bool) -> Result<()> {
        self.live_node(id)?;
        let parts = split_path(path)?;
        let (name, dirs) = parts.split_last().ok_or(Error::IsFolder)?;
        if self.tree.prefix(&k1(keys::NODEALIAS, id))?.len() >= MAX_ALIASES {
            return Err(Error::Limit("aliases per node"));
        }
        let folder = self.folder_for(dirs, true)?;
        let mut replaced = false;
        match self.lookup(folder, name)? {
            Some(Entry::Node(other)) if other == id => return Ok(()),
            Some(Entry::Node(other)) if replace => {
                self.tree.del(&k2s(keys::NODEALIAS, other, folder, name.as_bytes()))?;
                self.tree.put(&k1s(keys::ALIAS, folder, name.as_bytes()), &entry_encode(&Entry::Node(id)))?;
                replaced = true;
            }
            Some(Entry::Node(_)) => return Err(Error::Exists),
            Some(Entry::Folder(_)) => return Err(Error::IsFolder),
            None => self.link_entry(folder, name, &Entry::Node(id))?,
        }
        self.tree.put(&k2s(keys::NODEALIAS, id, folder, name.as_bytes()), &[])?;
        self.changed(Op::AliasSet { node: id, path: path.to_string(), replace });
        if replaced { self.durable(Trigger::Explicit) } else { Ok(()) }
    }

    fn alias_del_inner(&mut self, path: &str) -> Result<u64> {
        let parts = split_path(path)?;
        let (name, dirs) = parts.split_last().ok_or(Error::IsFolder)?;
        let folder = self.folder_for(dirs, false)?;
        match self.lookup(folder, name)? {
            Some(Entry::Node(id)) => {
                self.tree.del(&k2s(keys::NODEALIAS, id, folder, name.as_bytes()))?;
                self.unlink_entry(folder, name)?;
                Ok(id)
            }
            Some(Entry::Folder(_)) => Err(Error::IsFolder),
            None => Err(Error::NotFound),
        }
    }

    /// Removes an alias; the node stays.
    pub fn alias_del(&mut self, path: &str) -> Result<()> {
        self.alias_del_inner(path)?;
        self.changed(Op::AliasDel { path: path.to_string() });
        Ok(())
    }

    /// Moves an alias or a whole folder. With `replace`, a node alias at `to` is taken over
    /// (a move onto a folder is refused unless it is an empty folder and `replace`).
    pub fn alias_move(&mut self, from: &str, to: &str, replace: bool) -> Result<()> {
        let fp = split_path(from)?;
        let tp = split_path(to)?;
        let (fname, fdirs) = fp.split_last().ok_or(Error::Invalid("cannot move the root"))?;
        let (tname, tdirs) = tp.split_last().ok_or(Error::Invalid("cannot move onto the root"))?;
        let ffolder = self.folder_for(fdirs, false)?;
        let entry = self.lookup(ffolder, fname)?.ok_or(Error::NotFound)?;
        if fp == tp {
            return Ok(());
        }
        if let Entry::Folder(moving) = entry {
            let mut f = ROOT_FOLDER;
            for d in tdirs {
                match self.lookup(f, d)? {
                    Some(Entry::Folder(c)) if c == moving => return Err(Error::Invalid("move into itself")),
                    Some(Entry::Folder(c)) => f = c,
                    _ => break,
                }
            }
        }
        let tfolder = self.folder_for(tdirs, true)?;
        let mut replaced = false;
        match (self.lookup(tfolder, tname)?, &entry) {
            (None, _) => {}
            (Some(Entry::Node(other)), Entry::Node(_)) if replace => {
                self.tree.del(&k2s(keys::NODEALIAS, other, tfolder, tname.as_bytes()))?;
                self.unlink_entry(tfolder, tname)?;
                replaced = true;
            }
            (Some(Entry::Folder(f)), Entry::Folder(_)) if replace && self.get_folder(f)?.children == 0 => {
                self.tree.del(&k1(keys::FOLDER, f))?;
                self.unlink_entry(tfolder, tname)?;
            }
            (Some(Entry::Folder(_)), Entry::Node(_)) => return Err(Error::IsFolder),
            (Some(_), _) => return Err(Error::Exists),
        }
        // The target folder may have been removed by unlink_entry if it became empty and
        // implicit; recreate the chain.
        let tfolder = self.folder_for(tdirs, true)?;
        self.link_entry(tfolder, tname, &entry)?;
        match entry {
            Entry::Node(id) => {
                self.tree.del(&k2s(keys::NODEALIAS, id, ffolder, fname.as_bytes()))?;
                self.tree.put(&k2s(keys::NODEALIAS, id, tfolder, tname.as_bytes()), &[])?;
            }
            Entry::Folder(f) => {
                let mut r = self.get_folder(f)?;
                r.parent = tfolder;
                r.name = tname.as_bytes().to_vec();
                self.put_folder(f, &r)?;
            }
        }
        // Unlink the source last (its folder chain may vanish if implicit and now empty).
        let ffolder = self.folder_for(fdirs, false)?;
        self.unlink_entry(ffolder, fname)?;
        self.changed(Op::AliasMove { from: from.to_string(), to: to.to_string(), replace });
        if replaced { self.durable(Trigger::Explicit) } else { Ok(()) }
    }

    /// An explicit folder (kept when empty).
    pub fn mkdir(&mut self, path: &str) -> Result<()> {
        let parts = split_path(path)?;
        let (name, dirs) = parts.split_last().ok_or(Error::Exists)?;
        let parent = self.folder_for(dirs, true)?;
        match self.lookup(parent, name)? {
            Some(Entry::Folder(f)) => {
                let mut r = self.get_folder(f)?;
                if r.explicit {
                    return Err(Error::Exists);
                }
                r.explicit = true;
                self.put_folder(f, &r)?;
            }
            Some(Entry::Node(_)) => return Err(Error::Exists),
            None => {
                let f = self.next(CTR_FOLDER);
                self.put_folder(f, &FolderRec { parent, explicit: true, children: 0, name: name.as_bytes().to_vec() })?;
                self.link_entry(parent, name, &Entry::Folder(f))?;
            }
        }
        self.changed(Op::Mkdir { path: path.to_string() });
        Ok(())
    }

    pub fn rmdir(&mut self, path: &str) -> Result<()> {
        let parts = split_path(path)?;
        let (name, dirs) = parts.split_last().ok_or(Error::Invalid("cannot remove the root"))?;
        let parent = self.folder_for(dirs, false)?;
        let Some(Entry::Folder(f)) = self.lookup(parent, name)? else {
            return Err(Error::NotFolder);
        };
        if self.get_folder(f)?.children > 0 {
            return Err(Error::NotEmpty);
        }
        self.tree.del(&k1(keys::FOLDER, f))?;
        self.unlink_entry(parent, name)?;
        self.changed(Op::Rmdir { path: path.to_string() });
        Ok(())
    }

    /// The entries of a folder after `after` (exclusive), in name order.
    pub fn list(&mut self, path: &str, after: Option<&str>, max: usize) -> Result<Vec<(String, Entry)>> {
        let Entry::Folder(f) = self.resolve(path)? else { return Err(Error::NotFolder) };
        let prefix = k1(keys::ALIAS, f);
        let mut start = prefix.clone();
        if let Some(a) = after {
            start.extend_from_slice(a.as_bytes());
            start.push(0);
        }
        let mut raw = Vec::new();
        self.tree.scan(&start, &mut |key, v| {
            if !key.starts_with(&prefix) || raw.len() == max {
                return false;
            }
            raw.push((String::from_utf8_lossy(&key[9..]).into_owned(), v.to_vec()));
            true
        })?;
        raw.into_iter().map(|(n, v)| Ok((n, entry_decode(&v)?))).collect()
    }

    /// Whether a folder is explicit (made by `mkdir`) and how many entries it has.
    pub fn folder_info(&mut self, path: &str) -> Result<(bool, u64)> {
        let Entry::Folder(f) = self.resolve(path)? else { return Err(Error::NotFolder) };
        let r = self.get_folder(f)?;
        Ok((r.explicit, r.children))
    }

    // -----------------------------------------------------------------------------------
    // History

    pub fn history(&mut self, id: u64) -> Result<Vec<Version>> {
        self.live_node(id)?;
        let mut out = Vec::new();
        for (key, v) in self.tree.prefix(&k1(keys::HISTORY, id))? {
            let o = get_u64(&v, 0);
            out.push(Version {
                seq: num(&key, 9),
                size: get_u64(&v, 8),
                time: get_u64(&v, 16),
                writer: get_u32(&v, 24),
                digest: self.get_obj(o)?.digest,
            });
        }
        Ok(out)
    }

    /// Makes a previous version current; the current content becomes a version itself.
    pub fn restore(&mut self, id: u64, seq: u64) -> Result<()> {
        self.materialize(id)?;
        let mut n = self.live_node(id)?;
        let v = self.tree.get(&k2(keys::HISTORY, id, seq))?.ok_or(Error::NotFound)?;
        let o = get_u64(&v, 0);
        self.ref_object(o)?;
        let old = n.object;
        n.object = o;
        n.modified = self.now;
        n.changed = self.now;
        self.put_node(id, &n)?;
        let owner = n.owner;
        self.retire(id, old, owner)?;
        self.changed(Op::Restore { node: id, seq });
        self.durable(Trigger::Explicit)
    }

    // -----------------------------------------------------------------------------------
    // Replication (C7): a node's content travels as its chunk list; only the chunks the
    // other pool lacks travel as bytes. Chunk ids are content digests, so they are the same
    // in every pool of the machine.

    /// A node's content as (chunk digest, raw length) in order; `None` when it is stored
    /// inline (small: send its bytes).
    pub fn chunk_digests(&mut self, id: u64) -> Result<Option<ChunkList>> {
        self.materialize(id)?;
        let n = self.live_node(id)?;
        if n.object == 0 {
            return Ok(Some(Vec::new()));
        }
        if self.get_obj(n.object)?.inline {
            return Ok(None);
        }
        let mut out = Vec::new();
        for (c, len) in self.chunk_list(n.object)? {
            out.push((self.get_chunk(c)?.digest, len));
        }
        Ok(Some(out))
    }

    pub fn has_chunk(&mut self, digest: &[u8; 32]) -> Result<bool> {
        Ok(self.tree.get(&ks(keys::CHUNKDIGEST, digest))?.is_some())
    }

    /// A chunk's bytes by its digest (the last one read is kept: a replica reads a chunk in
    /// many small pieces).
    pub fn chunk_bytes(&mut self, digest: &[u8; 32]) -> Result<Rc<Vec<u8>>> {
        let v = self.tree.get(&ks(keys::CHUNKDIGEST, digest))?.ok_or(Error::NotFound)?;
        self.read_chunk(get_u64(&v, 0))
    }

    /// Stores a chunk that came from another pool (its digest is checked by the caller's
    /// promise only: `set_chunks` checks the whole content against the object digest).
    pub fn stage_chunk(&mut self, raw: &[u8]) -> Result<[u8; 32]> {
        let digest = *blake3::hash(raw).as_bytes();
        let c = self.put_chunk(raw)?;
        self.staged.push(c);
        Ok(digest)
    }

    /// Drops the references staged chunks hold (an abandoned transfer).
    pub fn release_staged(&mut self) -> Result<()> {
        for c in core::mem::take(&mut self.staged) {
            self.unref_chunk(c)?;
        }
        Ok(())
    }

    /// Makes the chunks `list` (all in this pool) a node's content, `digest` being the
    /// content's digest. The previous content becomes a version of the node (always: a
    /// replica's losing side is kept). Commits: staged chunks are not in the intent log.
    pub fn set_chunks(&mut self, id: u64, list: &[([u8; 32], u32)], digest: [u8; 32]) -> Result<()> {
        self.materialize(id)?;
        let mut n = self.live_node(id)?;
        let mut refs: Vec<(u64, u32)> = Vec::with_capacity(list.len());
        let mut size = 0u64;
        for (d, len) in list {
            let Some(v) = self.tree.get(&ks(keys::CHUNKDIGEST, d))? else {
                for &(c, _) in &refs {
                    self.unref_chunk(c)?;
                }
                return Err(Error::NotFound);
            };
            let c = get_u64(&v, 0);
            if self.get_chunk(c)?.len != *len {
                for &(c, _) in &refs {
                    self.unref_chunk(c)?;
                }
                return Err(Error::Corrupt("chunk length differs"));
            }
            self.ref_chunk(c)?;
            refs.push((c, *len));
            size += *len as u64;
        }
        let o = if refs.is_empty() { 0 } else { self.object_from_chunks(&refs, size, Some(digest))? };
        if o != 0 && o == n.object {
            self.unref_object(o)?;
        } else {
            let old = n.object;
            n.object = o;
            n.modified = self.now;
            n.changed = self.now;
            self.put_node(id, &n)?;
            let owner = n.owner;
            self.retire_keeping(id, old, owner, true)?;
        }
        self.release_staged()?;
        self.last_change.get_or_insert(self.now);
        self.oldest_change.get_or_insert(self.now);
        self.commit(Trigger::Explicit)
    }

    // -----------------------------------------------------------------------------------
    // Snapshots: a named set of (node, content) pairs. Each holds a reference to the
    // node's object, so a snapshot costs nothing until the nodes change, and the content it
    // names stays until the snapshot is dropped.

    fn snapshot_id(&mut self, name: &str) -> Result<Option<u64>> {
        Ok(self.tree.get(&ks(keys::SNAPNAME, name.as_bytes()))?.map(|v| get_u64(&v, 0)))
    }

    /// Snapshots every node matching `query` (all when empty); returns (nodes, bytes).
    pub fn snapshot(&mut self, name: &str, query: &str) -> Result<(u64, u64)> {
        if name.is_empty() || name.len() > MAX_NAME || name.contains(char::is_whitespace) {
            return Err(Error::Invalid("snapshot name"));
        }
        if self.snapshot_id(name)?.is_some() {
            return Err(Error::Exists);
        }
        let mut ids = Vec::new();
        let mut cursor = None;
        loop {
            let (page, next) = self.find(query, cursor, 1024)?;
            ids.extend(page);
            match next {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        let sid = self.next(CTR_SNAPSHOT);
        let (mut nodes, mut bytes) = (0u64, 0u64);
        for id in ids {
            self.materialize(id)?;
            let n = self.get_node(id)?;
            if n.object == 0 {
                continue;
            }
            self.ref_object(n.object)?;
            let size = self.get_obj(n.object)?.size;
            self.tree.put(&k2(keys::SNAPNODE, sid, id), &Enc::new().u64(n.object).u64(size).done())?;
            nodes += 1;
            bytes += size;
        }
        self.tree.put(&ks(keys::SNAPNAME, name.as_bytes()), &sid.to_le_bytes())?;
        self.tree.put(&k1(keys::SNAPSHOT, sid), &Enc::new().u64(self.now).u64(nodes).u64(bytes).raw(name.as_bytes()).done())?;
        self.commit(Trigger::Explicit)?;
        Ok((nodes, bytes))
    }

    /// (name, created, nodes, bytes) of every snapshot.
    pub fn snapshots(&mut self) -> Result<Vec<(String, u64, u64, u64)>> {
        let mut out = Vec::new();
        for (_, v) in self.tree.prefix(&k(keys::SNAPSHOT))? {
            out.push((String::from_utf8_lossy(&v[24..]).into_owned(), get_u64(&v, 0), get_u64(&v, 8), get_u64(&v, 16)));
        }
        Ok(out)
    }

    /// The (node, size, digest) entries of a snapshot.
    pub fn snapshot_nodes(&mut self, name: &str) -> Result<Vec<SnapEntry>> {
        let sid = self.snapshot_id(name)?.ok_or(Error::NotFound)?;
        let mut out = Vec::new();
        for (key, v) in self.tree.prefix(&k1(keys::SNAPNODE, sid))? {
            let digest = self.get_obj(get_u64(&v, 0))?.digest;
            out.push((num(&key, 9), get_u64(&v, 8), digest));
        }
        Ok(out)
    }

    pub fn drop_snapshot(&mut self, name: &str) -> Result<()> {
        let sid = self.snapshot_id(name)?.ok_or(Error::NotFound)?;
        for (key, v) in self.tree.prefix(&k1(keys::SNAPNODE, sid))? {
            self.tree.del(&key)?;
            self.unref_object(get_u64(&v, 0))?;
        }
        self.tree.del(&k1(keys::SNAPSHOT, sid))?;
        self.tree.del(&ks(keys::SNAPNAME, name.as_bytes()))?;
        self.commit(Trigger::Explicit)
    }

    /// Puts every node of a snapshot that still exists back to its content then (the
    /// current content goes to history when the node keeps history). Returns (restored,
    /// unchanged, gone).
    pub fn restore_snapshot(&mut self, name: &str) -> Result<(u64, u64, u64)> {
        let sid = self.snapshot_id(name)?.ok_or(Error::NotFound)?;
        let (mut restored, mut same, mut gone) = (0, 0, 0);
        for (key, v) in self.tree.prefix(&k1(keys::SNAPNODE, sid))? {
            let id = num(&key, 9);
            let obj = get_u64(&v, 0);
            if self.live_node(id).is_err() {
                gone += 1;
                continue;
            }
            self.materialize(id)?;
            let mut n = self.get_node(id)?;
            if n.object == obj {
                same += 1;
                continue;
            }
            self.ref_object(obj)?;
            let old = n.object;
            n.object = obj;
            n.modified = self.now;
            n.changed = self.now;
            self.put_node(id, &n)?;
            let owner = n.owner;
            self.retire(id, old, owner)?;
            restored += 1;
        }
        self.commit(Trigger::Explicit)?;
        Ok((restored, same, gone))
    }

    // -----------------------------------------------------------------------------------
    // Convenience

    /// Creates (or replaces the content of) a node from bytes in one call.
    pub fn put_bytes(&mut self, owner: u32, tags: &[&str], alias: Option<&str>, bytes: &[u8]) -> Result<u64> {
        let id = self.create(owner, tags, alias)?;
        let h = self.open(id, OpenFlags { write: true, ..OpenFlags::default() })?;
        self.write(h, 0, bytes)?;
        self.close(h)?;
        Ok(id)
    }

    /// Handle-free read for the path protocol (`fs`): up to `len` bytes at `off`.
    pub fn read_at(&mut self, id: u64, off: u64, len: usize) -> Result<Vec<u8>> {
        self.live_node(id)?;
        self.reader = 0;
        let r = self.read_node(id, off, len);
        self.reader = 2;
        if let Ok(b) = &r {
            self.flow.read += b.len() as u64;
        }
        r
    }

    /// Handle-free write for the path protocol; `off` u64::MAX appends. Returns the size.
    pub fn write_at(&mut self, id: u64, off: u64, data: &[u8]) -> Result<u64> {
        self.live_node(id)?;
        let at = if off == u64::MAX { self.size(id)? } else { off };
        self.write_node(id, at, data)?;
        if self.has_tag(id, "sync")? {
            self.durable(Trigger::Sync)?;
        } else if self.dirty_bytes >= self.policy.dirty_bytes {
            self.commit(Trigger::Pressure)?;
        }
        self.size(id)
    }

    pub fn truncate_at(&mut self, id: u64, size: u64) -> Result<()> {
        self.live_node(id)?;
        self.truncate_node(id, size)
    }

    /// Entries in folder `id` (an error if there is no such folder).
    pub fn folder_children(&mut self, id: u64) -> Result<u64> {
        match self.tree.get(&k1(keys::FOLDER, id))? {
            Some(v) => Ok(FolderRec::decode(&v)?.children),
            None => Err(Error::NotFound),
        }
    }

    /// A live node whose current content's digest starts with `prefix` (hex). A scan of
    /// every node: for lookups people type, not for services.
    pub fn node_by_digest_prefix(&mut self, prefix: &str) -> Result<Option<u64>> {
        let prefix = prefix.to_ascii_lowercase();
        if prefix.len() < 4 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid("digest prefix (at least 4 hex digits)"));
        }
        for (key, v) in self.tree.prefix(&k(keys::NODE))? {
            let n = NodeRec::decode(&v)?;
            if n.object == 0 || n.flags & NODE_ZOMBIE != 0 {
                continue;
            }
            if let Some(d) = self.get_obj(n.object)?.digest {
                let mut hex = String::with_capacity(64);
                for b in d {
                    hex.push_str(&alloc::format!("{b:02x}"));
                }
                if hex.starts_with(&prefix) {
                    return Ok(Some(num(&key, 1)));
                }
            }
        }
        Ok(None)
    }

    /// Bytes stored in chunks and metadata pages, for usage reports.
    pub fn usage(&self) -> (u64, u64) {
        let seg_bytes = self.sb.seg_blocks * BLOCK as u64;
        ((self.sb.seg_count - self.free_segs.len() as u64) * seg_bytes, self.tree.alloc.used() * BLOCK as u64)
    }

    pub fn read_all(&mut self, id: u64) -> Result<Vec<u8>> {
        self.live_node(id)?;
        let size = self.size(id)?;
        self.read_node(id, 0, size as usize)
    }
}
