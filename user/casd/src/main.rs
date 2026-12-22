//! `casd`: the node's store (CasFS proposal). It owns the `prism-meta` and `prism-data`
//! partitions through a `blkd` capability badged for exactly those two, mounts the CasFS
//! pool on them (formatting blank partitions) and serves it as the `store` protocol, the
//! node's one storage interface: nodes with tags and attributes, found by tag queries;
//! aliases as a tree for people and `linuxd`.
//!
//! Writes are visible at once and become durable by the pool's commit heuristic (quiet,
//! pressure, age) or at an explicit point (close, fsync, a replace, tag changes). A small
//! thread wakes the server with `store::TICK` when the next commit check is due, so every
//! pool operation runs on the serving thread and nothing is locked.
//!
//! Encryption at rest: the first message is init's `UNLOCK` with the host-supplied secret
//! (or none). Blank partitions are formatted encrypted when it carries one; without one
//! nothing is written: casd waits (setup mode) like an encrypted pool without the right
//! secret, or a disk without PrismOS partitions (until init installs them), answering only
//! `UNLOCK` (setup's, or `store unlock`).
//!
//! Every request is answered for its caller, the principal in the capability's badge
//! (`access`): people see their own nodes, what is shared with them and the machine's files,
//! within their quotas and limits; what the store refuses a person goes to the audit trail
//! (a thread of its own sends it to authd, so serving never waits on authd).

#![no_std]
#![no_main]

extern crate alloc;

mod access;
mod blkdev;
mod watch;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, auth, blk, slots, store as s};
use prism_casfs::pool::{Entry, FormatOptions, OpenFlags};
use prism_casfs::{BLOCK, BlockDev, Error, Handle, Pool};
use prism_rt::{cap, dprintln, ipc, mem, sys, thread};

use access::{Access, Caller, Class};
use blkdev::BlkDev;

prism_rt::entry!(main);

const BLK: CapSlot = slots::ARG1;
/// The fabric (backups to other nodes' stores).
const FABRIC: CapSlot = slots::ARG2;
/// authd, for the audit trail (the note thread only).
const AUTHD: CapSlot = slots::ARG3;

const ENOENT: u64 = 2;
const EIO: u64 = 5;
const EBADF: u64 = 9;
const ESTALE: u64 = 116;
const EACCES: u64 = 13;
const EEXIST: u64 = 17;
const ENOTDIR: u64 = 20;
const EISDIR: u64 = 21;
const EINVAL: u64 = 22;
const ENOSPC: u64 = 28;
const EFBIG: u64 = 27;
/// The largest offset and length a write or a truncate may name.
const FILE_BYTES_MAX: u64 = 1 << 62;
const ENOTEMPTY: u64 = 39;
const EDQUOT: u64 = s::EDQUOT;
const EMFILE: u64 = s::EMFILE;
const EAGAIN: u64 = s::EAGAIN;

/// Owner recorded for the nodes the machine makes (shown as `system`; people's nodes carry
/// their principal id).
const OWNER: u32 = 1;
/// Bytes moved per pool call when filling a client frame.
const PIECE: usize = 1 << 20;

/// The machine's clock (Unix ms), or a fixed epoch plus the uptime where it has none.
fn now_ms() -> u64 {
    match sys::wall_ms() {
        0 => 1_793_404_800_000 + sys::uptime_ms(),
        w => w,
    }
}

fn main(_arg: u64) {
    let ep = slots::ARG0;
    let mut msg = ipc::recv(ep).expect("recv");
    // init's first message carries the host's pool secret (empty: none).
    let mut unlock = None;
    if msg.label() == s::UNLOCK {
        let b = secret_of(&msg);
        unlock = Some(b);
    }
    let secret = unlock.clone().filter(|b| !b.is_empty());
    let mut pool = match open_pool(secret.as_deref()) {
        Ok(p) => {
            if unlock.is_some() {
                msg = ipc::Message::new(0).reply_recv(ep).expect("reply_recv");
            }
            p
        }
        Err(Open::Fatal(e)) => {
            dprintln!("casd: {e}; serving nothing");
            serve_none(ep, &e);
        }
        Err(why) => {
            match why {
                Open::Locked => dprintln!("casd: the pool is encrypted and {}; locked until it is unlocked (setup page, `store unlock`)", if secret.is_some() { "the host's secret is wrong" } else { "no secret was supplied" }),
                Open::Blank => dprintln!("casd: blank partitions and no cluster secret: formatting nothing until setup gives one"),
                _ => dprintln!("casd: no PrismOS partitions on the disk: waiting for an install"),
            }
            let reply = if unlock.is_some() { Some(why.reply()) } else { None };
            locked(ep, msg, reply)
        }
    };
    pool.policy.dirty_bytes = 8 << 20;
    pool.clock = uptime_us;
    prism_casfs::dev::set_clock(uptime_us);
    thread::spawn(tick_thread, ep as u64).expect("tick thread");
    thread::spawn(backup_thread, ep as u64).expect("backup thread");
    serve(&mut pool, ep, msg);
}


// --- refusals into the audit trail ---------------------------------------------------------

/// Refusals waiting for the note thread: (badge, text).
static NOTES: spin::Mutex<alloc::collections::VecDeque<(u64, String)>> = spin::Mutex::new(alloc::collections::VecDeque::new());
/// The note thread's notification (0 until it runs).
static NOTE_NTF: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// What was noted lately (principal, text, ms), so a program retrying does not flood the trail.
static NOTED: spin::Mutex<Vec<(u32, String, u64)>> = spin::Mutex::new(Vec::new());

fn start_notes() {
    if let Ok(ntf) = ipc::notification_create() {
        NOTE_NTF.store(ntf as u64, core::sync::atomic::Ordering::Relaxed);
        let _ = thread::spawn(note_thread, ntf as u64);
    }
}

/// Queue a refusal for the audit trail (once per principal and text every 10 s).
fn note(badge: u64, text: String) {
    let now = sys::uptime_ms();
    let p = auth::principal_of(badge);
    {
        let mut noted = NOTED.lock();
        noted.retain(|n| now < n.2 + 10_000);
        if noted.iter().any(|n| n.0 == p && n.1 == text) {
            return;
        }
        noted.push((p, text.clone(), now));
    }
    {
        let mut q = NOTES.lock();
        if q.len() >= 64 {
            return;
        }
        q.push_back((badge, text));
    }
    let ntf = NOTE_NTF.load(core::sync::atomic::Ordering::Relaxed);
    if ntf != 0 {
        let _ = ipc::signal(ntf as CapSlot, 1);
    }
}

extern "C" fn note_thread(ntf: u64) -> ! {
    loop {
        let _ = ipc::wait(ntf as CapSlot);
        loop {
            let next = NOTES.lock().pop_front();
            let Some((badge, text)) = next else { break };
            let _ = ipc::Message::new(auth::NOTE).word(badge).word(0).bytes(text.as_bytes()).call(AUTHD);
        }
    }
}

/// A request's name in the audit trail.
fn op_name(label: u64) -> &'static str {
    match label {
        s::RESOLVE => "lookup",
        s::CREATE => "create",
        s::OPEN => "open",
        s::WRITE | s::WRITE_FRAME => "write",
        s::TRUNCATE => "truncate",
        s::TAG => "tag",
        s::UNTAG => "untag",
        s::SETATTR | s::DELATTR => "attr",
        s::FIND => "find",
        s::LIST => "list",
        s::ALIAS_SET => "alias",
        s::ALIAS_DEL => "unalias",
        s::ALIAS_MOVE => "move",
        s::MKDIR => "mkdir",
        s::RMDIR => "rmdir",
        s::DELETE => "delete",
        s::RESTORE => "restore",
        s::SNAPSHOT => "snapshot",
        s::CLEAN => "clean",
        _ => "request",
    }
}

/// Transfers into this store in progress (replication, C7): chunks arriving in pieces and
/// chunk lists, by slot. A few at a time; the oldest goes when a new one needs room.
struct SyncState {
    next: u64,
    chunks: Vec<(u64, Vec<u8>)>,
    lists: Vec<(u64, prism_store::ChunkList)>,
}

impl SyncState {
    /// The slot `id`, or a new one (a chunk buffer of `len` bytes, or a list) when 0.
    fn slot(&mut self, id: u64, chunk: bool, len: usize) -> u64 {
        if id != 0 && (if chunk { self.chunks.iter().any(|c| c.0 == id) } else { self.lists.iter().any(|l| l.0 == id) }) {
            return id;
        }
        self.next += 1;
        let id = self.next;
        if chunk {
            if self.chunks.len() >= 4 {
                self.chunks.remove(0);
            }
            self.chunks.push((id, alloc::vec![0u8; len.min(8 << 20)]));
        } else {
            if self.lists.len() >= 4 {
                self.lists.remove(0);
            }
            self.lists.push((id, Vec::new()));
        }
        id
    }
}

static SYNC: spin::Mutex<SyncState> = spin::Mutex::new(SyncState { next: 0, chunks: Vec::new(), lists: Vec::new() });

/// This store's clock for replicated writes (`repl.lc`): wall time where the machine has a
/// clock, kept past every stamp seen from another node. Of two versions changed apart,
/// the higher stamp is the newer one.
static LCLOCK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn saw_clock(v: u64) {
    LCLOCK.fetch_max(v, core::sync::atomic::Ordering::Relaxed);
}

/// A write to a replicated node (an original or a copy) gets the next stamp: the machine's
/// clock (Unix ms) when it is ahead of the stamps seen so far, else one past them (a hybrid
/// logical clock): the newest write by wall time wins, and a stamp never goes backwards.
fn stamp(pool: &mut Pool, node: u64) {
    let replicated = pool.has_tag(node, "backup").unwrap_or(false) || pool.has_tag(node, "backup-copy").unwrap_or(false);
    if replicated {
        let wall = sys::wall_ms();
        let next = |cur: u64| cur.saturating_add(1).max(wall);
        let order = core::sync::atomic::Ordering::Relaxed;
        let lc = next(LCLOCK.try_update(order, order, |cur| Some(next(cur))).unwrap_or(0));
        let _ = pool.set_attr(node, "repl.lc", lc.to_string().as_bytes());
    }
}

/// Seconds between backup passes.
const BACKUP_EVERY_MS: u64 = 10_000;

/// Opt-in backups (One-machine proposal Section 3.4): every node here tagged `backup` gets a
/// copy in another node's store, made again whenever its content changes. The copy carries
/// `backup-copy`, `backup-of:<node>.<id>`, `backup-alias:<path>` and the original's own tags
/// (minus `backup`, `installed` and identity tags), filed under `/backups/<node><path>`;
/// when this node is gone, a lookup of the path anywhere in the cluster finds the copy. This
/// thread is an ordinary client of this store and of the others, so the serving thread never
/// waits on another node.
extern "C" fn backup_thread(ep: u64) -> ! {
    let cluster = prism_store::Cluster::new(ep as CapSlot, FABRIC);
    let ntf = ipc::notification_create().expect("backup notification");
    loop {
        let _ = ipc::timer_set(ntf, BACKUP_EVERY_MS, 1);
        let _ = ipc::wait(ntf);
        if let Err(e) = backup_pass(&cluster) {
            dprintln!("casd: backup: {e}");
        }
    }
}

/// What a copy must match: the content and the attributes (workload rows keep their state
/// in attributes), less the replication's own bookkeeping (`backup.*`, `repl.*`).
/// A node's attributes as (key, value).
type Attrs = Vec<(String, Vec<u8>)>;

fn fingerprint(st: prism_store::Store, id: u64) -> Result<(String, Attrs), String> {
    let attrs: Attrs = st.attrs(id).map_err(|e| e.msg)?.into_iter().filter(|(k, _)| !k.starts_with("backup.") && !k.starts_with("repl.")).collect();
    let mut fp = 0xcbf2_9ce4_8422_2325u64;
    for (k, v) in &attrs {
        for &b in k.as_bytes().iter().chain([0u8].iter()).chain(v.iter()).chain([0u8].iter()) {
            fp = (fp ^ b as u64).wrapping_mul(0x100_0000_01b3);
        }
    }
    Ok((alloc::format!("{}.{fp:016x}", hex(&st.digest(id).map_err(|e| e.msg)?)), attrs))
}

fn attr_text(st: prism_store::Store, id: u64, key: &str) -> Option<String> {
    st.get_attr(id, key).ok().flatten().map(|v| String::from_utf8_lossy(&v).into_owned())
}

/// Copy node `from` (in `src`) onto node `to` (in `dst`): the chunks `dst` lacks, then the
/// chunk list (small, inline content goes as bytes), then the attributes. Returns the bytes
/// that travelled.
fn transfer(src: prism_store::Store, from: u64, dst: prism_store::Store, to: u64, attrs: &[(String, Vec<u8>)]) -> Result<u64, String> {
    let mut sent = 0u64;
    match src.chunks(from).map_err(|e| e.msg)? {
        Some(list) => {
            let digests: Vec<[u8; 32]> = list.iter().map(|(d, _)| *d).collect();
            let need = dst.sync_need(&digests).map_err(|e| e.msg)?;
            for ((d, len), missing) in list.iter().zip(need) {
                if missing {
                    let data = src.chunk_read(d, *len).map_err(|e| e.msg)?;
                    dst.sync_chunk(d, &data).map_err(|e| e.msg)?;
                    sent += data.len() as u64;
                }
            }
            let digest = src.digest(from).map_err(|e| e.msg)?;
            dst.sync_set(to, &list, &digest).map_err(|e| e.msg)?;
        }
        None => {
            // Inline (a few KiB at most): as one chunk, so the other side keeps the version
            // it replaces as it does for chunked content.
            let data = src.read_all(from).map_err(|e| e.msg)?;
            let digest = *blake3::hash(&data).as_bytes();
            let list = if data.is_empty() { Vec::new() } else { alloc::vec![(digest, data.len() as u32)] };
            if !data.is_empty() && dst.sync_need(&[digest]).map_err(|e| e.msg)?.first() == Some(&true) {
                dst.sync_chunk(&digest, &data).map_err(|e| e.msg)?;
                sent += data.len() as u64;
            }
            dst.sync_set(to, &list, &digest).map_err(|e| e.msg)?;
        }
    }
    for (k, v) in attrs {
        if k.len() + v.len() + 2 <= s::MAX_BYTES {
            dst.set_attr(to, k, v).map_err(|e| e.msg)?;
        }
    }
    // Attributes the source no longer has go too (the bookkeeping stays).
    for (k, _) in dst.attrs(to).map_err(|e| e.msg)? {
        if !k.starts_with("backup.") && !k.starts_with("repl.") && !attrs.iter().any(|(a, _)| *a == k) {
            dst.del_attr(to, &k).map_err(|e| e.msg)?;
        }
    }
    Ok(sent)
}

/// One pass over this store's opted-in nodes (CasFS C7). Each `backup` node has a copy on
/// another node; a pass brings the side that changed since the last sync to the other.
/// The copy can change too: while this node was gone, writes to the path went to it. When
/// both changed, the higher Lamport stamp (`repl.lc`) is the newer version and wins; the
/// other is kept as a version of the node (`store history`), so nothing is lost.
fn backup_pass(c: &prism_store::Cluster) -> Result<(), String> {
    let peers = c.peers();
    if peers.is_empty() {
        return Ok(());
    }
    let (my_tag, my_name) = c.me();
    let local = c.local;
    for id in local.find("backup -backup-copy").map_err(|e| e.msg)? {
        // One node's trouble does not hold up the others.
        let r = (|| -> Result<(), String> {
            let st = local.stat(id).map_err(|e| e.msg)?;
            let (fp_here, attrs_here) = fingerprint(local, id)?;
            let synced_here = attr_text(local, id, "backup.digest");
            let at = attr_text(local, id, "backup.node");
            let alive = at.as_ref().and_then(|n| peers.iter().find(|p| &p.1 == n));
            let lc_here: u64 = attr_text(local, id, "repl.lc").and_then(|v| v.parse().ok()).unwrap_or(0);
            saw_clock(lc_here);
            let (_, peer_name, peer_cap) = alive.unwrap_or(&peers[0]).clone();
            let peer = prism_store::Store(peer_cap);
            let mark = alloc::format!("backup-of:{my_tag:04x}.{id}");
            let alias = st.aliases.first().cloned();
            let (copy, fresh) = match peer.find(&mark).map_err(|e| e.msg)?.first() {
                Some(&n) => (n, false),
                None => {
                    let mut tags: Vec<String> = alloc::vec![String::from("backup-copy"), mark.clone()];
                    if let Some(a) = &alias
                        && a.len() + 13 <= 128
                    {
                        tags.push(alloc::format!("backup-alias:{a}"));
                    }
                    for t in &st.tags {
                        if t != "backup" && t != "installed" && !s::IDENTITY_PREFIXES.iter().any(|p| t.starts_with(p)) && !t.starts_with("backup-") {
                            tags.push(t.clone());
                        }
                    }
                    let refs: Vec<&str> = tags.iter().map(|t| t.as_str()).collect();
                    let path = alias.as_ref().map(|a| alloc::format!("/backups/{my_name}{a}"));
                    (peer.create(&refs, path.as_deref(), true).map_err(|e| e.msg)?, true)
                }
            };
            // Which side changed since they last matched?
            let here_changed = synced_here.as_deref() != Some(fp_here.as_str());
            let (copy_changed, lc_there) = if fresh {
                (false, 0)
            } else {
                let (fp_there, _) = fingerprint(peer, copy)?;
                let synced_there = attr_text(peer, copy, "backup.synced");
                let lc: u64 = attr_text(peer, copy, "repl.lc").and_then(|v| v.parse().ok()).unwrap_or(0);
                saw_clock(lc);
                // A copy from before C7 has no `backup.synced`: it only ever followed.
                (synced_there.is_some_and(|s| s != fp_there), lc)
            };
            let pull = match (here_changed || fresh, copy_changed) {
                (false, false) => return Ok(()),
                (_, false) => false,
                (false, true) => true,
                (true, true) => {
                    dprintln!(
                        "casd: {} changed on both sides; the newer ({}) wins, the other is kept as a version",
                        alias.as_deref().unwrap_or("a node"),
                        if lc_there > lc_here { peer_name.as_str() } else { my_name.as_str() }
                    );
                    lc_there > lc_here
                }
            };
            let (sent, fp) = if pull {
                let (_, attrs_there) = fingerprint(peer, copy)?;
                let sent = transfer(peer, copy, local, id, &attrs_there)?;
                (sent, fingerprint(local, id)?.0)
            } else {
                (transfer(local, id, peer, copy, &attrs_here)?, fp_here)
            };
            let lc = lc_here.max(lc_there).to_string();
            local.set_attr(id, "backup.digest", fp.as_bytes()).map_err(|e| e.msg)?;
            local.set_attr(id, "backup.node", peer_name.as_bytes()).map_err(|e| e.msg)?;
            local.set_attr(id, "repl.lc", lc.as_bytes()).map_err(|e| e.msg)?;
            peer.set_attr(copy, "backup.synced", fp.as_bytes()).map_err(|e| e.msg)?;
            peer.set_attr(copy, "repl.lc", lc.as_bytes()).map_err(|e| e.msg)?;
            if pull {
                dprintln!("casd: {} updated from {peer_name} ({sent} bytes)", alias.as_deref().unwrap_or("a node"));
            } else {
                dprintln!("casd: backed up {} to {peer_name} ({sent} bytes sent)", alias.as_deref().unwrap_or("an unfiled node"));
            }
            Ok(())
        })();
        if let Err(e) = r {
            dprintln!("casd: backup of #{id}: {e}");
        }
    }
    Ok(())
}

fn secret_of(msg: &ipc::Reply) -> Vec<u8> {
    let mut b = alloc::vec![0u8; prism_abi::IPC_DATA_BYTES];
    let n = msg.bytes_at(0, &mut b);
    b.truncate(n);
    b
}

/// Serves only `UNLOCK` until a secret opens (or formats) the pool. `reply` answers `msg`
/// first when it was already handled. An empty secret only asks again (after an install:
/// partitions that were not there before).
fn locked(ep: CapSlot, mut msg: ipc::Reply, reply: Option<ipc::Message<'static>>) -> ! {
    if let Some(r) = reply {
        msg = r.reply_recv(ep).expect("reply_recv");
    }
    loop {
        let r = if msg.label() == s::UNLOCK {
            let secret = secret_of(&msg);
            match open_pool((!secret.is_empty()).then_some(secret.as_slice())) {
                Ok(p) => {
                    dprintln!("casd: unlocked");
                    let next = ipc::Message::new(0).reply_recv(ep).expect("reply_recv");
                    serve_after_unlock(p, ep, next);
                }
                Err(Open::Locked) if !secret.is_empty() => ipc::Message::new(EACCES).bytes(b"wrong secret"),
                Err(why) => why.reply(),
            }
        } else {
            ipc::Message::new(EACCES).bytes(b"store locked: the node is not set up, or its pool is encrypted (`store unlock <secret>`)")
        };
        msg = r.reply_recv(ep).expect("reply_recv");
    }
}

fn uptime_us() -> u64 {
    prism_rt::sys::uptime_us()
}

fn serve_after_unlock(mut pool: Pool, ep: CapSlot, msg: ipc::Reply) -> ! {
    pool.policy.dirty_bytes = 8 << 20;
    pool.clock = uptime_us;
    prism_casfs::dev::set_clock(uptime_us);
    thread::spawn(tick_thread, ep as u64).expect("tick thread");
    thread::spawn(backup_thread, ep as u64).expect("backup thread");
    serve(&mut pool, ep, msg);
}

enum Open {
    /// Encrypted, and no secret or the wrong one.
    Locked,
    /// Blank partitions and no secret to format them with.
    Blank,
    /// No PrismOS partitions on the disk (or no disk).
    NoDisk,
    Fatal(String),
}

impl Open {
    fn reply(self) -> ipc::Message<'static> {
        match self {
            Open::Locked => ipc::Message::new(EACCES).bytes(b"store locked"),
            Open::Blank => ipc::Message::new(s::EBLANK).bytes(b"blank: waiting for a cluster secret"),
            Open::NoDisk => ipc::Message::new(s::ENODISK).bytes(b"no PrismOS partitions on this disk"),
            Open::Fatal(e) => ipc::Message::new(EIO).bytes(e.as_bytes()),
        }
    }
}

impl From<String> for Open {
    fn from(s: String) -> Open {
        Open::Fatal(s)
    }
}

/// 28 bytes from rdrand (when the CPU has it) and timing jitter, through BLAKE3.
fn random28() -> [u8; 28] {
    let mut h = blake3::Hasher::new();
    let has_rdrand = core::arch::x86_64::__cpuid(1).ecx & (1 << 30) != 0;
    for _ in 0..64 {
        // SAFETY: rdtsc has no preconditions.
        h.update(&unsafe { core::arch::x86_64::_rdtsc() }.to_le_bytes());
        if has_rdrand {
            h.update(&rdrand().to_le_bytes());
        }
        sys::yield_now();
    }
    let mut out = [0u8; 28];
    h.finalize_xof().fill(&mut out);
    out
}

#[target_feature(enable = "rdrand")]
unsafe fn rdrand_inner() -> u64 {
    let mut v = 0u64;
    core::arch::x86_64::_rdrand64_step(&mut v);
    v
}

fn rdrand() -> u64 {
    // SAFETY: only called after the CPUID check in random28.
    unsafe { rdrand_inner() }
}

fn open_pool(secret: Option<&[u8]>) -> Result<Pool, Open> {
    let r = ipc::Message::new(blk::INFO).call(BLK).map_err(|e| alloc::format!("blkd: {e:?}"))?;
    let (meta_sectors, data_sectors) = (r.word(0), r.word(3));
    if r.label() != 0 || meta_sectors == 0 || data_sectors == 0 {
        return Err(Open::NoDisk);
    }
    let dev = |part, sectors| BlkDev::open(BLK, part, sectors).map_err(String::from);
    let mounted = Pool::mount_with(Box::new(dev(blk::PART_META, meta_sectors)?), Box::new(dev(blk::PART_DATA, data_sectors)?), now_ms(), secret);
    let pool = match mounted {
        Ok(p) => p,
        Err(Error::Locked) => return Err(Open::Locked),
        Err(e) => {
            // Format only partitions that hold nothing we recognise.
            let mut m = dev(blk::PART_META, meta_sectors)?;
            let mut d = dev(blk::PART_DATA, data_sectors)?;
            let mut b = alloc::vec![0u8; 2 * BLOCK];
            m.read(0, &mut b).map_err(|e| alloc::format!("read prism-meta: {e}"))?;
            let meta_used = &b[..8] == b"PRSMMET1" || &b[BLOCK..BLOCK + 8] == b"PRSMMET1";
            d.read(0, &mut b[..BLOCK]).map_err(|e| alloc::format!("read prism-data: {e}"))?;
            if &b[..8] == b"PRSMFS02" || &b[..8] == b"PRSMFS01" {
                return Err(Open::Fatal(String::from("prism-data still holds the old fsd file system; flash with --format to replace it")));
            }
            if meta_used || &b[..8] == b"PRSMDAT1" {
                return Err(Open::Fatal(alloc::format!("cannot mount the pool: {e}")));
            }
            // Nothing is written before setup gives the node its secret.
            let Some(secret) = secret else { return Err(Open::Blank) };
            let encrypt = Some((secret.to_vec(), random28()));
            let opts = FormatOptions { pool_id: pool_id(), time: now_ms(), encrypt, ..FormatOptions::default() };
            let p = Pool::format(Box::new(m), Box::new(d), opts).map_err(|e| alloc::format!("format: {e}"))?;
            dprintln!(
                "casd: formatted a new {}pool ({} MiB metadata, {} MiB data)",
                if p.is_encrypted() { "encrypted " } else { "" },
                meta_sectors / 2048,
                data_sectors / 2048
            );
            p
        }
    };
    let i = pool.info();
    let (data, meta) = pool.usage();
    dprintln!(
        "casd: {}pool generation {}, {} of {} MiB in chunks, {} KiB metadata",
        if pool.is_encrypted() { "encrypted " } else { "" },
        i.generation,
        data >> 20,
        (i.segments_total * i.segment_bytes) >> 20,
        meta >> 10
    );
    Ok(pool)
}

fn pool_id() -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    // SAFETY: rdtsc has no preconditions.
    h.update(&unsafe { core::arch::x86_64::_rdtsc() }.to_le_bytes());
    h.update(&sys::uptime_us().to_le_bytes());
    h.finalize().as_bytes()[..16].try_into().unwrap()
}

/// Answers everything with EIO (`why`), starting with the request already received.
fn serve_none(ep: CapSlot, why: &str) -> ! {
    loop {
        let _ = ipc::Message::new(EIO).bytes(alloc::format!("no store: {why}").as_bytes()).reply_recv(ep).expect("reply_recv");
    }
}

/// Wakes the server when the commit heuristic next needs a look.
extern "C" fn tick_thread(ep: u64) -> ! {
    let ep = ep as CapSlot;
    let ntf = ipc::notification_create().expect("tick notification");
    let mut wait = 1000;
    loop {
        let _ = ipc::timer_set(ntf, wait, 1);
        let _ = ipc::wait(ntf);
        wait = match ipc::Message::new(s::TICK).call(ep) {
            Ok(r) if r.word(0) != u64::MAX => r.word(0).clamp(20, 1000),
            _ => 1000,
        };
    }
}

/// This program's memory in use, KiB (pages of its budget).
fn memory_kib() -> u64 {
    prism_rt::mem::pool_info().map(|(left, all)| all.saturating_sub(left) * 4).unwrap_or(0)
}

/// A request, copied out of the IPC buffer before any pool work (the pool talks to blkd
/// through the same buffer).
struct Req {
    label: u64,
    w: [u64; 8],
    text: String,
    data: Vec<u8>,
    frame: Option<CapSlot>,
}

fn parse(msg: &ipc::Reply) -> Req {
    let label = msg.label();
    let mut w = [0u64; 8];
    // Words past the message's length are stale: only the ones sent count.
    for (i, x) in w.iter_mut().enumerate().take(msg.len().min(8)) {
        *x = msg.word(i);
    }
    // Where the byte payload starts, by request.
    let at = match label {
        s::WRITE => Some(2),
        s::CREATE | s::TAG | s::UNTAG | s::SETATTR | s::GETATTR | s::DELATTR | s::ALIAS_SET | s::ALIAS_MOVE => Some(match label {
            s::ALIAS_SET => 2,
            _ => 1,
        }),
        s::RESOLVE | s::LIST | s::ALIAS_DEL | s::MKDIR | s::RMDIR | s::INSTALLED | s::UNLOCK => Some(0),
        s::WATCH | s::SHARE => Some(2),
        s::SNAPSHOT => Some(1),
        s::FIND => Some(4),
        s::SYNC_NEED => Some(0),
        s::CHUNK_READ | s::SYNC_SET | s::ACCESS => Some(2),
        s::SYNC_CHUNK => Some(3),
        s::SYNC_CHUNK_END | s::SYNC_LIST => Some(1),
        _ => None,
    };
    let mut data = Vec::new();
    if let Some(at) = at
        && msg.len() > at
    {
        data = alloc::vec![0u8; prism_abi::IPC_DATA_BYTES];
        let n = msg.bytes_at(at, &mut data);
        data.truncate(n);
    }
    let text = String::from_utf8_lossy(&data).into_owned();
    Req { label, w, text, data, frame: msg.caps().first().copied() }
}

/// A reply: words, then bytes when the request returns bytes (always sent, even empty:
/// a client reading bytes from a reply without them would see a stale length).
#[derive(Default)]
struct Out {
    words: Vec<u64>,
    bytes: Option<Vec<u8>>,
}

fn words(w: &[u64]) -> Out {
    Out { words: w.to_vec(), bytes: None }
}

fn with_bytes(w: &[u64], b: Vec<u8>) -> Out {
    Out { words: w.to_vec(), bytes: Some(b) }
}

type R<T> = Result<T, (u64, String)>;

fn errno(e: Error) -> (u64, String) {
    let n = match e {
        Error::NotFound => ENOENT,
        Error::Exists => EEXIST,
        Error::NotFolder => ENOTDIR,
        Error::IsFolder => EISDIR,
        Error::NotEmpty => ENOTEMPTY,
        Error::NoSpace => ENOSPC,
        Error::BadHandle => EBADF,
        Error::Locked => EACCES,
        Error::Invalid(_) | Error::Limit(_) => EINVAL,
        Error::Io | Error::Corrupt(_) => EIO,
    };
    (n, e.to_string())
}

fn fail<T>(n: u64, why: &str) -> R<T> {
    Err((n, why.to_string()))
}

fn hex(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len() * 2);
    for x in b {
        out.push_str(&alloc::format!("{x:02x}"));
    }
    out
}

/// An absolute path with `.`, empty components and `..` resolved.
fn norm(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    let mut s = String::new();
    for p in parts {
        s.push('/');
        s.push_str(p);
    }
    if s.is_empty() {
        s.push('/');
    }
    s
}

fn pair(s: &str) -> (&str, &str) {
    s.split_once('\0').unwrap_or((s, ""))
}

/// Bytes that fit after `words` header words (a reply must also pass a fabric proxy).
fn room(words: usize) -> usize {
    s::room(words)
}

/// A folder path joined with a name in it.
fn join(path: &str, name: &str) -> String {
    if path == "/" { alloc::format!("/{name}") } else { alloc::format!("{path}/{name}") }
}

/// What a caller is told about a node it may not see: that there is none.
fn hidden<T>() -> R<T> {
    Err(errno(Error::NotFound))
}

/// Folder entries looked at, at most, to decide whether a folder shows.
const FOLDER_BUDGET: usize = 256;

struct Server<'a> {
    pool: &'a mut Pool,
    acc: &'a mut Access,
    c: Caller,
    badge: u64,
}

/// A watch a change concerns, as found before the change (`Server::watched`).
struct Hit {
    watch: u64,
    badge: u64,
    /// The entry of the watched folder (empty: the watched path itself).
    name: String,
    /// The change is further below that entry, which is a folder at `child`: it was
    /// there before the change, or not.
    deep: bool,
    child: String,
    was: bool,
}

impl Server<'_> {
    /// Ok when the caller may read the node; ENOENT (as for a node that does not exist)
    /// otherwise.
    fn see(&mut self, id: u64) -> R<()> {
        if self.c.full() {
            return Ok(());
        }
        let (owner, tags) = self.pool.owner_tags(id).map_err(errno)?;
        if self.acc.can_read(self.c, owner, &tags) { Ok(()) } else { hidden() }
    }

    fn visible(&mut self, id: u64) -> bool {
        self.see(id).is_ok()
    }

    fn writable(&mut self, id: u64) -> R<()> {
        if self.c.class == Class::Machine {
            return Ok(());
        }
        let (owner, tags) = self.pool.owner_tags(id).map_err(errno)?;
        if self.c.class == Class::Admin {
            return self.not_config(&tags);
        }
        if !self.acc.can_read(self.c, owner, &tags) {
            return hidden();
        }
        if self.acc.can_write(self.c, owner, &tags) { Ok(()) } else { fail(EACCES, "not yours to change (it is not shared with you for writing)") }
    }

    /// Tags, deletion: the owner's.
    fn shareable(&mut self, id: u64) -> R<()> {
        if self.c.class == Class::Machine {
            return Ok(());
        }
        let (owner, tags) = self.pool.owner_tags(id).map_err(errno)?;
        if self.c.class == Class::Admin {
            return self.not_config(&tags);
        }
        if !self.acc.can_read(self.c, owner, &tags) {
            return hidden();
        }
        if self.acc.can_share(self.c, owner) { Ok(()) } else { fail(EACCES, "only its owner may change its tags or delete it") }
    }

    /// An admin changes everything but the system's configuration: nodes that are system
    /// files or carry a machine tag (minimal-base proposal Section 4). That is the console's.
    fn not_config(&self, tags: &[String]) -> R<()> {
        if s::system_file(tags) || tags.iter().any(|t| s::machine_tag(t)) {
            fail(EACCES, "system config can only be changed at the console")
        } else {
            Ok(())
        }
    }

    /// `CLOSE` of a handle the caller may use (or of one whose process is gone).
    fn close(&mut self, handle: u64) -> R<Out> {
        self.acc.closed(handle);
        let node = self.pool.node_of(Handle(handle)).map_err(errno)?;
        // A node removed while it was open goes with its last handle: its owner has the
        // space back then.
        let removed = self.acc.removed_open.contains(&node).then(|| (self.pool.owner(node).unwrap_or(0), self.pool.size(node).unwrap_or(0)));
        let (size, digest) = match self.pool.close(Handle(handle)).map_err(errno)? {
            Some(r) => {
                stamp(self.pool, node);
                self.node_changed(node, s::CHANGE_CLOSED);
                r
            }
            None => match self.pool.stat(node) {
                Ok(st) => (st.size, st.digest),
                Err(_) => (0, None),
            },
        };
        if let Some((owner, bytes)) = removed
            && !self.pool.is_open(node)
        {
            self.acc.removed_open.remove(&node);
            self.acc.charge(owner, -(bytes as i64), -1);
        }
        Ok(with_bytes(&[size, digest.is_some() as u64], digest.unwrap_or([0; 32]).to_vec()))
    }

    fn machine_only(&self) -> R<()> {
        if self.c.class == Class::Machine { Ok(()) } else { fail(EACCES, "only the machine may do that") }
    }

    fn admin_only(&self) -> R<()> {
        if self.c.full() { Ok(()) } else { fail(EACCES, "only an admin may do that") }
    }

    /// A path as the caller names it: `~` is its home; normalised.
    fn path(&self, raw: &str) -> String {
        norm(&self.acc.expand(self.c, raw))
    }

    /// People arrange aliases and folders in their own home only.
    fn area(&self, path: &str) -> R<()> {
        if self.acc.in_area(self.c, path) { Ok(()) } else { fail(EACCES, "outside your home folder (~)") }
    }

    /// A handle word: the node it addresses must be readable (writable, for a write); a
    /// handle must be one the caller opened.
    fn target(&mut self, word: u64, write: bool) -> R<()> {
        if word & s::NODE != 0 {
            let id = word & !s::NODE;
            return if write { self.writable(id) } else { self.see(id) };
        }
        if self.acc.may_use(word, self.c) { Ok(()) } else { fail(EBADF, "not a handle of yours") }
    }

    /// The process a request names as the holder of a handle or a watch is one procd
    /// named for the caller's principal.
    fn own_process(&self, pid: u64) -> R<()> {
        if self.acc.is_process_of(pid, self.c) {
            return Ok(());
        }
        // Said the first eight times and then at each doubling: a program can ask as
        // often as it likes, and the console is everyone's.
        static REFUSED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        let n = REFUSED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
        if n <= 8 || n.is_power_of_two() {
            dprintln!("casd: principal {} named process {pid} as a holder: not one procd started for it; refused ({n} such refusals since the start)", self.c.principal);
        }
        fail(EINVAL, "the process named is not one of the caller's")
    }

    /// A write or a truncate through a handle: the caller may still write the file (the
    /// handle outlives the tag or the rule that allowed the open, the right does not). A
    /// file removed while open has nothing left to ask: its holders keep what they had.
    fn still_writable(&mut self, word: u64) -> R<()> {
        if word & s::NODE != 0 || self.c.class == Class::Machine {
            return Ok(());
        }
        match self.pool.node_of(Handle(word)).ok().filter(|id| self.pool.owner_tags(*id).is_ok()) {
            Some(id) => self.writable(id),
            None => Ok(()),
        }
    }

    /// Whether a folder shows to the caller: it leads to (or is in) its home, or it holds
    /// something the caller may read among the first `budget` entries looked at.
    fn folder_visible(&mut self, path: &str, budget: &mut usize) -> bool {
        if self.c.full() || self.acc.toward_home(self.c, path) {
            return true;
        }
        let mut after: Option<String> = None;
        loop {
            let Ok(entries) = self.pool.list(path, after.as_deref(), 64) else { return false };
            let full = entries.len() == 64;
            for (name, e) in entries {
                if *budget == 0 {
                    return false;
                }
                *budget -= 1;
                let seen = match e {
                    Entry::Node(id) => self.visible(id),
                    Entry::Folder(_) => {
                        let child = join(path, &name);
                        self.folder_visible(&child, budget)
                    }
                };
                if seen {
                    return true;
                }
                after = Some(name);
            }
            if !full {
                return false;
            }
        }
    }

    /// `folder_visible` with a fresh budget, spending what it walked.
    fn folder_shows(&mut self, path: &str) -> bool {
        let mut budget = FOLDER_BUDGET;
        let shows = self.folder_visible(path, &mut budget);
        self.acc.scan_spend(self.c, (FOLDER_BUDGET - budget) as u64);
        shows
    }

    /// A lookup that walks entries may start (the caller's scan budget is not spent).
    fn may_scan(&mut self) -> R<()> {
        if self.acc.scan_ok(self.c, sys::uptime_ms()) { Ok(()) } else { fail(EAGAIN, "too many lookups at once; slow down") }
    }

    /// The node a handle word addresses.
    fn node_of_word(&mut self, word: u64) -> R<u64> {
        if word & s::NODE != 0 { Ok(word & !s::NODE) } else { self.pool.node_of(Handle(word & !s::NODE)).map_err(errno) }
    }

    /// Before a write that ends at `end` (u64::MAX: appends `len`): the node's owner and
    /// size, once the owner's quota has room for what it grows by.
    fn quota_room(&mut self, id: u64, off: u64, len: u64) -> R<(u32, u64)> {
        // (Review 4, M7: no file is that large; the pool's own sums stay far from 2^64.)
        if (off != u64::MAX && off > FILE_BYTES_MAX) || len > FILE_BYTES_MAX {
            return fail(EFBIG, "past the largest file the store keeps");
        }
        let owner = self.pool.owner(id).map_err(errno)?;
        let old = self.pool.size(id).map_err(errno)?;
        let end = if off == u64::MAX { old.saturating_add(len) } else { off.saturating_add(len) };
        if end > old {
            self.acc.fits(owner, end - old, 0).map_err(|e| (EDQUOT, e))?;
        }
        Ok((owner, old))
    }

    /// Where a write through `word` at `off` lands, for the quota: at the end (u64::MAX)
    /// through a handle opened to append, whatever offset the request names. (Review 4,
    /// M6: the pool appends then; the quota was asked about the named offset, and a
    /// write "at 0" of what the file already held doubled it without being counted.)
    fn write_place(&self, word: u64, off: u64) -> u64 {
        if word & s::NODE == 0 && self.pool.appends(Handle(word)) { u64::MAX } else { off }
    }

    /// After a change to node `id`: charge its owner what its size changed by.
    fn settle(&mut self, id: u64, owner: u32, old: u64) {
        if let Ok(new) = self.pool.size(id) {
            self.acc.charge(owner, new as i64 - old as i64, 0);
        }
    }

    /// A path, `#id` or `@digest prefix`, as the caller may see it.
    fn resolve(&mut self, target: &str) -> R<Entry> {
        let t = target.trim();
        if let Some(id) = t.strip_prefix('#') {
            let id: u64 = id.parse().map_err(|_| (EINVAL, String::from("bad node id")))?;
            self.pool.stat(id).map_err(errno)?;
            self.see(id)?;
            return Ok(Entry::Node(id));
        }
        if let Some(prefix) = t.strip_prefix('@') {
            // A walk over every node.
            self.may_scan()?;
            let all = self.acc.total_nodes();
            self.acc.scan_spend(self.c, all);
            return match self.pool.node_by_digest_prefix(prefix).map_err(errno)? {
                Some(n) if self.visible(n) => Ok(Entry::Node(n)),
                _ => fail(ENOENT, "no node holds that content"),
            };
        }
        let path = self.path(t);
        let e = self.pool.resolve(&path).map_err(errno)?;
        match e {
            Entry::Node(n) => self.see(n)?,
            Entry::Folder(_) if self.c.full() || self.acc.toward_home(self.c, &path) => {}
            Entry::Folder(_) => {
                self.may_scan()?;
                if !self.folder_shows(&path) {
                    return hidden();
                }
            }
        }
        Ok(e)
    }

    /// The checks that only need the request's first word, before it is served.
    fn check(&mut self, q: &Req) -> R<()> {
        let w0 = q.w[0];
        match q.label {
            s::FSYNC if w0 == 0 => Ok(()),
            s::TRUNCATE | s::FSYNC => self.target(w0, true),
            s::SETATTR | s::DELATTR | s::RESTORE => self.writable(w0),
            s::GETATTR | s::ATTRS | s::HISTORY | s::DIGEST | s::VERIFY => self.see(w0),
            s::DELETE => self.shareable(w0),
            s::CHUNKS | s::CHUNK_READ | s::SYNC_NEED | s::SYNC_CHUNK | s::SYNC_CHUNK_END | s::SYNC_LIST | s::SYNC_SET | s::TICK | s::DURABLE => self.machine_only(),
            s::CLEAN | s::SNAPSHOT => self.admin_only(),
            s::FIND | s::LIST => self.may_scan(),
            _ => Ok(()),
        }
    }

    fn open_flags(f: u64) -> OpenFlags {
        OpenFlags { write: f & s::OPEN_WRITE != 0, truncate: f & s::OPEN_TRUNC != 0, append: f & s::OPEN_APPEND != 0, sync: f & s::OPEN_SYNC != 0 }
    }

    fn read(&mut self, h: u64, off: u64, len: usize) -> R<Vec<u8>> {
        if h & s::NODE != 0 { self.pool.read_at(h & !s::NODE, off, len) } else { self.pool.read(Handle(h), off, len) }.map_err(errno)
    }

    /// Returns the new size.
    fn write(&mut self, h: u64, off: u64, data: &[u8]) -> R<u64> {
        if h & s::NODE != 0 {
            return self.pool.write_at(h & !s::NODE, off, data).map_err(errno);
        }
        let h = Handle(h);
        let n = self.pool.node_of(h).map_err(errno)?;
        // u64::MAX appends, as for node addressing.
        let off = if off == u64::MAX { self.pool.size(n).map_err(errno)? } else { off };
        self.pool.write(h, off, data).map_err(errno)?;
        self.pool.size(n).map_err(errno)
    }

    /// The watches a change at `path` concerns (`watch.rs`); asked before the change.
    fn watched(&mut self, path: &str) -> Vec<Hit> {
        if watch::none() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        for (id, badge, at) in watch::matching(path) {
            let rest = if path.len() == at.len() { "" } else { &path[if at == "/" { 1 } else { at.len() + 1 }..] };
            let (name, deep) = match rest.split_once('/') {
                Some((first, _)) => (first, true),
                None => (rest, false),
            };
            let child = join(&at, name);
            let was = deep && self.pool.resolve(&child).is_ok();
            hits.push(Hit { watch: id, badge, name: String::from(name), deep, child, was });
        }
        hits
    }

    /// After the change: queues `kind` for those of `hits` whose watcher may know. A
    /// watcher is told of what its own principal did, of a change to a node it may read
    /// (`who`: the node's owner and tags), and of everything when it may do everything.
    fn changed(&mut self, hits: Vec<Hit>, kind: u64, who: Option<&(u32, Vec<String>)>) {
        for h in hits {
            let wc = self.acc.caller(h.badge);
            let own = wc.class != Class::Guest && wc.principal == self.c.principal;
            if !(wc.full() || own || who.is_some_and(|(owner, tags)| self.acc.can_read(wc, *owner, tags))) {
                continue;
            }
            let kind = if h.deep {
                // Below an entry folder: only that the folder came or went is the
                // watched folder's change.
                match (h.was, self.pool.resolve(&h.child).is_ok()) {
                    (false, true) => s::CHANGE_CREATED | s::CHANGE_FOLDER,
                    (true, false) => s::CHANGE_REMOVED | s::CHANGE_FOLDER,
                    _ => continue,
                }
            } else {
                kind
            };
            watch::push(h.watch, kind, &h.name);
        }
    }

    /// A change to a node's content or attributes: told under each of its names.
    fn node_changed(&mut self, node: u64, kind: u64) {
        if watch::none() {
            return;
        }
        let Ok(st) = self.pool.stat(node) else { return };
        let who = self.pool.owner_tags(node).ok();
        for alias in st.aliases {
            let hits = self.watched(&alias);
            self.changed(hits, kind, who.as_ref());
        }
    }

    fn handle(&mut self, q: Req) -> R<Out> {
        self.check(&q)?;
        let w = q.w;
        match q.label {
            s::RESOLVE => match self.resolve(&q.text)? {
                Entry::Folder(f) => {
                    let n = self.pool.folder_children(f).map_err(errno)?;
                    Ok(words(&[s::KIND_FOLDER, s::FOLDER | f, n, 0]))
                }
                Entry::Node(n) => {
                    let st = self.pool.stat(n).map_err(errno)?;
                    let mode = self.pool.get_attr(n, "posix.mode").ok().flatten().and_then(|v| u64::from_str_radix(core::str::from_utf8(&v).ok()?.trim(), 8).ok()).unwrap_or(0);
                    // A time a program set (`posix.mtime`, "<its ms>@<the store's ms then>")
                    // stands until the node is modified again.
                    let modified = self.pool.get_attr(n, "posix.mtime").ok().flatten().and_then(|v| prism_abi::store::set_mtime(&v, st.modified)).unwrap_or(st.modified);
                    Ok(words(&[s::KIND_NODE, n, st.size, modified, mode]))
                }
            },
            s::STAT if w[0] & s::FOLDER != 0 => {
                let n = self.pool.folder_children(w[0] & !s::FOLDER).map_err(errno)?;
                Ok(with_bytes(&[s::KIND_FOLDER, n, 0, 0, 0, 0, 0, 0], alloc::vec![0; 32]))
            }
            s::STAT => {
                if w[0] & s::HANDLE != 0 {
                    if !self.acc.may_use(w[0] & !s::HANDLE, self.c) {
                        return fail(EBADF, "not a handle of yours");
                    }
                } else {
                    self.see(w[0])?;
                }
                let st = if w[0] & s::HANDLE != 0 { self.pool.stat_handle(Handle(w[0] & !s::HANDLE)) } else { self.pool.stat(w[0]) }.map_err(errno)?;
                let mut b = st.digest.unwrap_or([0; 32]).to_vec();
                let tail = alloc::format!("{}\0{}\0{}", self.acc.name_of(st.owner), st.tags.join("\n"), st.aliases.join("\n"));
                let mut flags = if st.digest.is_some() { s::STAT_DIGEST } else { 0 };
                let fit = room(8) - 32;
                if tail.len() > fit {
                    flags |= s::STAT_TRUNCATED;
                    b.extend_from_slice(&tail.as_bytes()[..fit]);
                } else {
                    b.extend_from_slice(tail.as_bytes());
                }
                Ok(with_bytes(&[s::KIND_NODE, st.size, st.owner as u64, st.created, st.modified, st.changed, st.chunk_avg as u64, flags], b))
            }
            s::CREATE => {
                let (tags, alias) = pair(&q.text);
                // After the name, optionally one attribute the node is born with
                // (`key`, NUL, `value`): a watcher then sees a creation and no change of
                // attributes after it (a file made with a mode, as `open(O_CREAT)` does).
                let (alias, born) = match alias.split_once('\0') {
                    Some((alias, attr)) => (alias, attr.split_once('\0')),
                    None => (alias, None),
                };
                let tags: Vec<&str> = tags.split('\n').filter(|t| !t.is_empty()).collect();
                let Some(owner) = self.acc.owner_for(self.c, OWNER) else { return fail(EACCES, "only the machine, people and services this store knows may create") };
                if let Some(t) = tags.iter().find(|t| !self.acc.may_tag(self.c, t)) {
                    return fail(EACCES, &alloc::format!("the tag {t} is the machine's to set"));
                }
                let alias = if alias.trim().is_empty() { String::new() } else { self.path(alias) };
                if !alias.is_empty() {
                    self.area(&alias)?;
                }
                self.acc.fits(owner, 0, 1).map_err(|e| (EDQUOT, e))?;
                let hits = if alias.is_empty() { Vec::new() } else { self.watched(&alias) };
                let id = self.pool.create(owner, &tags, None).map_err(errno)?;
                if !alias.is_empty()
                    && let Err(e) = self.pool.alias_set(id, &alias, w[0] & s::CREATE_REPLACE != 0)
                {
                    let _ = self.pool.delete(id);
                    return Err(errno(e));
                }
                if let Some((key, value)) = born
                    && let Err(e) = self.pool.set_attr(id, key, value.as_bytes())
                {
                    let _ = self.pool.delete(id);
                    return Err(errno(e));
                }
                self.acc.charge(owner, 0, 1);
                let who = self.pool.owner_tags(id).ok();
                self.changed(hits, s::CHANGE_CREATED, who.as_ref());
                Ok(words(&[id]))
            }
            s::OPEN => {
                if w[1] & (s::OPEN_WRITE | s::OPEN_TRUNC | s::OPEN_APPEND) != 0 {
                    self.writable(w[0])?;
                } else {
                    self.see(w[0])?;
                }
                if let Err(e) = self.acc.may_open(self.c, w[2]) {
                    // Said on the console, at most every five seconds: who is at which
                    // limit, and what casd's memory is with that many open.
                    static SAID: [core::sync::atomic::AtomicU64; 2] = [core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0)];
                    let said = &SAID[(e == EMFILE) as usize];
                    let now = prism_rt::sys::uptime_ms();
                    if now.saturating_sub(said.load(core::sync::atomic::Ordering::Relaxed)) >= 5000 || said.load(core::sync::atomic::Ordering::Relaxed) == 0 {
                        said.store(now.max(1), core::sync::atomic::Ordering::Relaxed);
                        let (procs, workloads, open) = self.acc.held();
                        let (wopen, wlimit, wprocs, own) = self.acc.workload(w[2]);
                        dprintln!("casd: open files: principal {} is at its {} limit: its workload has {wopen} of {wlimit} open in {wprocs} process(es), this process {own}, the person {}; {open} open in all, {workloads} workload(s), {procs} process(es) named; casd's memory {} KiB",
                            self.c.principal, if e == EMFILE { "workload's" } else { "person's" }, self.acc.handles_of(self.c.principal), memory_kib());
                    }
                    return fail(e, if e == EMFILE { "too many open files in this workload" } else { "too many open files for this person" });
                }
                // The holder: the caller's own process, or nobody when this store does not
                // know the process (the caller on another node names its pid there; so
                // can a program here, and such a handle is its principal's to lose, see
                // `Access::loose`). A process of another principal's is refused.
                let kind = self.acc.holder_kind(w[2], self.c);
                if kind == access::Holder::Other {
                    self.own_process(w[2])?;
                }
                let holder = if kind == access::Holder::Own { w[2] } else { 0 };
                let before = if w[1] & s::OPEN_TRUNC != 0 && w[1] & s::OPEN_WRITE != 0 { Some((self.pool.owner(w[0]).map_err(errno)?, self.pool.size(w[0]).map_err(errno)?)) } else { None };
                let h = self.pool.open(w[0], Self::open_flags(w[1])).map_err(errno)?;
                if let Some((owner, old)) = before {
                    self.settle(w[0], owner, old);
                }
                self.acc.opened(h.0, self.c, holder);
                if kind == access::Holder::Unknown {
                    let (n, taken, near) = self.acc.loose(h.0, self.c.principal);
                    if taken <= 8 || taken.is_power_of_two() {
                        dprintln!("casd: principal {} opened a file as process {}, which procd named nobody's here: held by nobody, counted for the principal ({n} such now, {taken} taken since the start)", self.c.principal, w[2]);
                    }
                    if near {
                        dprintln!("casd: principal {} holds {n} files held by nobody, which nears its limit of {} open files; only their close releases them", self.c.principal, access::HANDLES_PER_PERSON);
                    }
                }
                let size = self.pool.size(w[0]).map_err(errno)?;
                Ok(words(&[h.0, size]))
            }
            s::READ => {
                self.target(w[0], false)?;
                let b = self.read(w[0], w[1], (w[2] as usize).min(s::MAX_BYTES))?;
                Ok(with_bytes(&[], b))
            }
            s::WRITE => {
                self.target(w[0], true)?;
                self.still_writable(w[0])?;
                let id = self.node_of_word(w[0])?;
                let (owner, old) = self.quota_room(id, self.write_place(w[0], w[1]), q.data.len() as u64)?;
                let size = self.write(w[0], w[1], &q.data)?;
                self.acc.charge(owner, size as i64 - old as i64, 0);
                self.node_changed(id, s::CHANGE_MODIFIED);
                Ok(words(&[q.data.len() as u64, size]))
            }
            s::READ_FRAME => {
                let frame = q.frame.ok_or((EINVAL, String::from("no frame")))?;
                let r = self.target(w[0], false).and_then(|_| self.read_frame(w[0], w[1], w[2] as usize, frame, w[3] as usize));
                let _ = cap::delete(frame);
                r.map(|k| words(&[k as u64]))
            }
            s::WRITE_FRAME => {
                let frame = q.frame.ok_or((EINVAL, String::from("no frame")))?;
                let r = self.write_frame_checked(w[0], w[1], w[2], frame);
                let _ = cap::delete(frame);
                r.map(|size| words(&[w[2], size]))
            }
            s::TRUNCATE => {
                self.still_writable(w[0])?;
                let id = self.node_of_word(w[0])?;
                let (owner, old) = self.quota_room(id, 0, w[1])?;
                if w[0] & s::NODE != 0 { self.pool.truncate_at(w[0] & !s::NODE, w[1]) } else { self.pool.truncate(Handle(w[0]), w[1]) }.map_err(errno)?;
                self.settle(id, owner, old);
                self.node_changed(id, s::CHANGE_MODIFIED);
                Ok(Out::default())
            }
            s::DURABLE => self.pool.durable(prism_casfs::Trigger::Explicit).map(|_| Out::default()).map_err(errno),
            s::IO_STATS => {
                let f = self.pool.flow;
                let io: [u64; 4] = core::array::from_fn(|i| IO_TOTAL[i].load(core::sync::atomic::Ordering::Relaxed) * 4096);
                let t = alloc::format!(
                    "casd_clients_wrote {}\ncasd_chunks_new {}\ncasd_chunks_dup {}\ncasd_freed {}\ncasd_cleaner_moved {}\ncasd_clients_read {}\ncasd_cache_hits {}\ncasd_miss_client {}\ncasd_miss_materialize {}\ncasd_miss_other {}\ndata_dev_wrote {}\ndata_dev_read {}\nmeta_dev_wrote {}\nmeta_dev_read {}\n",
                    f.written, f.chunk_new, f.chunk_dup, f.chunk_freed, f.cleaned_bytes, f.read, f.cache_hits, f.miss_bytes[0], f.miss_bytes[1], f.miss_bytes[2],
                    io[0], io[1], io[2], io[3]);
                Ok(with_bytes(&[], t.into_bytes()))
            }
            s::FSYNC if w[0] & s::NODE != 0 => self.pool.durable(prism_casfs::Trigger::Explicit).map(|_| Out::default()).map_err(errno),
            // A handle, a node address (linuxd's descriptors) or 0 (sync, a directory): the
            // pool's durability is whole, so each makes everything written so far durable.
            s::FSYNC if w[0] == 0 || w[0] & s::NODE != 0 => self.pool.durable(prism_casfs::Trigger::Explicit).map(|_| Out::default()).map_err(errno),
            s::FSYNC => self.pool.fsync(Handle(w[0])).map(|_| Out::default()).map_err(errno),
            s::CLOSE => {
                if !self.acc.may_use(w[0], self.c) {
                    return fail(EBADF, "not a handle of yours");
                }
                // (A handle held by nobody is closed by whoever may use it.)
                if !self.acc.is_loose(w[0]) {
                    self.own_process(w[1])?;
                }
                let held = self.acc.holds(w[0], w[1]);
                if !self.acc.leave(w[0], w[1]) {
                    if !held && !self.acc.shared(w[0]) {
                        // Not one of its holders, and no child's word on its way explains it.
                        dprintln!("casd: handle {} closed by process {}, which does not hold it: it stays open", w[0], w[1]);
                    }
                    // Others hold it still: it stays open, at the size it has.
                    let node = self.pool.node_of(Handle(w[0])).map_err(errno)?;
                    return Ok(words(&[self.pool.stat(node).map(|st| st.size).unwrap_or(0), 0]));
                }
                self.close(w[0])
            }
            s::SHARE => {
                if self.c.class != Class::Machine || self.c.principal != auth::P_SYSTEM {
                    return fail(EACCES, "only procd says that a child holds its parent's files");
                }
                let shared = q.data.chunks_exact(8).filter(|h| self.acc.share(u64::from_le_bytes((*h).try_into().unwrap()), w[0], w[1])).count();
                Ok(words(&[shared as u64]))
            }
            s::LEND | s::JOIN => {
                if !self.acc.may_use(w[0], self.c) {
                    return fail(EBADF, "not a handle of yours");
                }
                self.own_process(w[1])?;
                let done = if q.label == s::LEND { self.acc.lend(w[0], w[1]) } else { self.acc.join(w[0], w[1]) };
                if !done {
                    return fail(ESTALE, if q.label == s::LEND { "not a holder of this handle" } else { "nothing of this handle is on its way" });
                }
                Ok(Out::default())
            }
            s::POS => {
                if !self.acc.may_use(w[0], self.c) || self.pool.node_of(Handle(w[0])).is_err() {
                    return fail(EBADF, "not a handle of yours");
                }
                match self.acc.pos(w[0], w[1], w[2]) {
                    Some(at) => Ok(words(&[at])),
                    None => fail(EINVAL, "no such position request"),
                }
            }
            s::HOLDER => {
                if self.c.class != Class::Machine || self.c.principal != auth::P_SYSTEM {
                    return fail(EACCES, "only procd names a process's workload");
                }
                self.acc.named(w[0], w[1], w[2], w[3] as u32);
                Ok(Out::default())
            }
            s::AGENT => {
                if self.c.class != Class::Machine || self.c.principal != auth::P_SYSTEM {
                    return fail(EACCES, "only procd names the node-wide linuxd");
                }
                self.acc.agent(w[0], w[1] as u32);
                Ok(Out::default())
            }
            s::HOLDER_GONE => {
                if self.c.class != Class::Machine || self.c.principal != auth::P_SYSTEM {
                    return fail(EACCES, "only procd says that a process is gone");
                }
                // What the process had open closes as if it had closed it (a written file's
                // close is a durability point all the same); its watches end.
                let held = if w[0] == 0 { Vec::new() } else { self.acc.held_by(w[0]) };
                let mut closed = 0u64;
                for &h in &held {
                    // (A handle others hold too stays open for them.)
                    if self.acc.drop_holder(h, w[0]) {
                        let _ = self.close(h);
                        closed += 1;
                    }
                }
                let watches = if w[0] == 0 { 0 } else { watch::holder_gone(w[0]) };
                self.acc.gone(w[0]);
                Ok(words(&[closed, watches as u64]))
            }
            s::TAG | s::UNTAG => {
                let tag = q.text.trim();
                self.shareable(w[0])?;
                if !self.acc.may_tag(self.c, tag) {
                    return fail(EACCES, &alloc::format!("the tag {tag} is the machine's to set"));
                }
                if q.label == s::TAG { self.pool.tag(w[0], tag) } else { self.pool.untag(w[0], tag) }.map(|_| Out::default()).map_err(errno)
            }
            s::HOME => match self.acc.home(self.c) {
                Some(h) => Ok(with_bytes(&[self.acc.is_service(self.c) as u64], h.into_bytes())),
                None => fail(ENOENT, "no home folder"),
            },
            s::USAGE if w[0] == 1 => {
                self.admin_only()?;
                let mut t = self.acc.usage_text();
                t.truncate(room(0));
                Ok(with_bytes(&[], t.into_bytes()))
            }
            s::USAGE => {
                let owner = if self.c.class == Class::Machine { OWNER } else { self.c.principal };
                let (b, n) = self.acc.usage(owner);
                let (qb, qn) = self.acc.quota(owner);
                Ok(words(&[b, qb, n, qn, self.acc.handles_of(self.c.principal) as u64]))
            }
            s::ACCESS => {
                if self.c.class != Class::Machine || self.c.principal != auth::P_SYSTEM {
                    return fail(EACCES, "the access table comes from authd");
                }
                self.acc.load(w[0] as usize, w[1] as usize, &q.data);
                Ok(words(&[self.acc.people() as u64]))
            }
            s::SETATTR => {
                let i = q.data.iter().position(|&b| b == 0).unwrap_or(q.data.len());
                let key = String::from_utf8_lossy(&q.data[..i]).into_owned();
                let value = q.data.get(i + 1..).unwrap_or(&[]);
                self.pool.set_attr(w[0], &key, value).map_err(errno)?;
                self.node_changed(w[0], s::CHANGE_ATTR);
                Ok(Out::default())
            }
            s::GETATTR => match self.pool.get_attr(w[0], &q.text).map_err(errno)? {
                Some(v) => Ok(with_bytes(&[], v)),
                None => fail(ENOENT, "no such attribute"),
            },
            s::DELATTR => {
                self.pool.del_attr(w[0], &q.text).map_err(errno)?;
                self.node_changed(w[0], s::CHANGE_ATTR);
                Ok(Out::default())
            }
            s::ATTRS => {
                let mut b = Vec::new();
                for (k, v) in self.pool.attrs(w[0]).map_err(errno)? {
                    if b.len() + k.len() + v.len() + 2 > room(0) {
                        break;
                    }
                    b.extend_from_slice(k.as_bytes());
                    b.push(0);
                    b.extend_from_slice(&v);
                    b.push(0);
                }
                Ok(with_bytes(&[], b))
            }
            s::FIND => {
                let mut next = (w[0] == 1).then_some((w[1] as u32, w[2]));
                let max = (w[3] as usize).clamp(1, s::FIND_MAX);
                // Only what the caller may read: pages until the reply is full or the query
                // is done.
                let mut ids = Vec::new();
                loop {
                    let (found, cursor) = self.pool.find(&q.text, next, max - ids.len()).map_err(errno)?;
                    self.acc.scan_spend(self.c, found.len() as u64);
                    for id in found {
                        if self.visible(id) {
                            ids.push(id);
                        }
                    }
                    next = cursor;
                    if next.is_none() || ids.len() >= max {
                        break;
                    }
                }
                let mut out = alloc::vec![ids.len() as u64, next.is_some() as u64, next.map_or(0, |c| c.0 as u64), next.map_or(0, |c| c.1)];
                out.extend(ids);
                Ok(words(&out))
            }
            s::LIST => {
                let (path, after) = pair(&q.text);
                let path = self.path(path);
                let mut cur = (!after.is_empty()).then(|| String::from(after));
                if !self.c.full() && matches!(self.pool.resolve(&path), Ok(Entry::Folder(_))) && !self.folder_shows(&path) {
                    return hidden();
                }
                // Entries the caller may see, up to 64 or a reply's room; invisible ones are
                // skipped (pages are read until the reply is full or the folder ends).
                let mut b = Vec::new();
                let mut n = 0u64;
                let mut more = false;
                'pages: loop {
                    let entries = self.pool.list(&path, cur.as_deref(), 64).map_err(errno)?;
                    let full = entries.len() == 64;
                    for (name, e) in entries {
                        let show = self.c.full()
                            || match e {
                                Entry::Node(id) => self.visible(id),
                                Entry::Folder(_) => {
                                    let child = join(&path, &name);
                                    self.folder_shows(&child)
                                }
                            };
                        if show {
                            let line = match e {
                                Entry::Folder(f) => alloc::format!("d {} 0 {name}\0", s::FOLDER | f),
                                Entry::Node(id) => alloc::format!("f {id} {} {name}\0", self.pool.size(id).unwrap_or(0)),
                            };
                            if n == 64 || b.len() + line.len() > room(2) {
                                more = true;
                                break 'pages;
                            }
                            b.extend_from_slice(line.as_bytes());
                            n += 1;
                        }
                        cur = Some(name);
                    }
                    if !full {
                        break;
                    }
                }
                Ok(with_bytes(&[n, more as u64], b))
            }
            s::ALIAS_SET => {
                let path = self.path(&q.text);
                self.area(&path)?;
                self.see(w[0])?;
                let before = match self.pool.resolve(&path) {
                    Ok(Entry::Node(o)) if o != w[0] => o,
                    _ => 0,
                };
                let hits = self.watched(&path);
                self.pool.alias_set(w[0], &path, w[1] == 1).map_err(errno)?;
                let who = self.pool.owner_tags(w[0]).ok();
                self.changed(hits, s::CHANGE_CREATED, who.as_ref());
                Ok(words(&[before]))
            }
            s::ALIAS_DEL => {
                let path = self.path(&q.text);
                self.area(&path)?;
                let Entry::Node(n) = self.pool.resolve(&path).map_err(errno)? else { return fail(EISDIR, "is a folder") };
                let hits = self.watched(&path);
                self.pool.alias_del(&path).map_err(errno)?;
                let who = self.pool.owner_tags(n).ok();
                self.changed(hits, s::CHANGE_REMOVED, who.as_ref());
                Ok(words(&[n]))
            }
            s::ALIAS_MOVE => {
                let (from, to) = pair(&q.text);
                let (from, to) = (self.path(from), self.path(to));
                self.area(&from)?;
                self.area(&to)?;
                let src = self.pool.resolve(&from).map_err(errno)?;
                let replaced = match self.pool.resolve(&to) {
                    Ok(Entry::Node(o)) if Entry::Node(o) != src => o,
                    _ => 0,
                };
                let (left, arrived) = (self.watched(&from), self.watched(&to));
                self.pool.alias_move(&from, &to, w[0] == 1).map_err(errno)?;
                let (who, folder) = match src {
                    Entry::Node(n) => (self.pool.owner_tags(n).ok(), 0),
                    Entry::Folder(_) => (None, s::CHANGE_FOLDER),
                };
                self.changed(left, s::CHANGE_MOVED_FROM | folder, who.as_ref());
                self.changed(arrived, s::CHANGE_MOVED_TO | folder, who.as_ref());
                Ok(words(&[replaced]))
            }
            s::MKDIR | s::RMDIR => {
                let path = self.path(&q.text);
                self.area(&path)?;
                let hits = self.watched(&path);
                if q.label == s::MKDIR { self.pool.mkdir(&path) } else { self.pool.rmdir(&path) }.map_err(errno)?;
                self.changed(hits, if q.label == s::MKDIR { s::CHANGE_CREATED } else { s::CHANGE_REMOVED } | s::CHANGE_FOLDER, None);
                Ok(Out::default())
            }
            s::DELETE => {
                let (owner, size) = (self.pool.owner(w[0]).map_err(errno)?, self.pool.size(w[0]).map_err(errno)?);
                let mut hits = Vec::new();
                let mut who = None;
                if !watch::none() {
                    who = self.pool.owner_tags(w[0]).ok();
                    for alias in self.pool.stat(w[0]).map(|st| st.aliases).unwrap_or_default() {
                        hits.extend(self.watched(&alias));
                    }
                }
                // Open somewhere: the names go now, the content with the last handle, in
                // whichever process that is (`close`); it counts as its owner's until then.
                let open = self.pool.is_open(w[0]);
                self.pool.delete(w[0]).map_err(errno)?;
                if open {
                    self.acc.removed_open.insert(w[0]);
                } else {
                    self.acc.charge(owner, -(size as i64), -1);
                }
                self.changed(hits, s::CHANGE_REMOVED, who.as_ref());
                Ok(Out::default())
            }
            s::WATCH => {
                let ntf = q.frame.ok_or((EINVAL, String::from("no notification")))?;
                // Only what the caller may look up; a guest has nothing of its own to watch.
                // The capability must be a notification (anything else would only be kept,
                // pinning its object, and never signalled).
                let r = if !cap::identify(ntf).is_ok_and(|(kind, _)| kind == prism_abi::ObjectKind::Notification) {
                    fail(EINVAL, "not a notification")
                } else if self.c.class == Class::Guest {
                    fail(EACCES, "guests cannot watch")
                } else if let Err(e) = self.own_process(w[1]) {
                    Err(e)
                } else {
                    self.resolve(&q.text).map(|_| ())
                };
                if let Err(e) = r {
                    let _ = cap::delete(ntf);
                    return Err(e);
                }
                let path = self.path(q.text.trim());
                match watch::add(self.badge, w[1], path, ntf, w[0]) {
                    Some(id) => Ok(words(&[id])),
                    None => {
                        let _ = cap::delete(ntf);
                        fail(ENOSPC, "no room for another watch")
                    }
                }
            }
            s::WATCH_READ => match watch::read(self.badge, w[0], room(3)) {
                Some((n, lost, more, b)) => Ok(with_bytes(&[n, lost as u64, more as u64], b)),
                None => fail(ENOENT, "no such watch"),
            },
            s::UNWATCH => {
                if watch::remove(self.badge, w[0]) { Ok(Out::default()) } else { fail(ENOENT, "no such watch") }
            }
            s::HISTORY => {
                let mut b = String::new();
                for v in self.pool.history(w[0]).map_err(errno)? {
                    let line = alloc::format!("{} {} {} {} {}\n", v.seq, v.size, v.time, v.writer, v.digest.map(|d| hex(&d)).unwrap_or_default());
                    if b.len() + line.len() > room(0) {
                        break;
                    }
                    b.push_str(&line);
                }
                Ok(with_bytes(&[], b.into_bytes()))
            }
            s::RESTORE => {
                let (owner, old) = (self.pool.owner(w[0]).map_err(errno)?, self.pool.size(w[0]).map_err(errno)?);
                self.pool.restore(w[0], w[1]).map_err(errno)?;
                self.settle(w[0], owner, old);
                Ok(Out::default())
            }
            s::CHUNKS => {
                let first = w[1] as usize;
                match self.pool.chunk_digests(w[0]).map_err(errno)? {
                    None => Ok(with_bytes(&[0, 1], Vec::new())),
                    Some(list) => {
                        let fit = room(2) / s::CHUNK_ENTRY;
                        let mut b = Vec::new();
                        for (d, len) in list.iter().skip(first).take(fit) {
                            b.extend_from_slice(d);
                            b.extend_from_slice(&len.to_le_bytes());
                        }
                        Ok(with_bytes(&[list.len() as u64, 0], b))
                    }
                }
            }
            s::CHUNK_READ => {
                let d: [u8; 32] = q.data.get(..32).and_then(|d| d.try_into().ok()).ok_or((EINVAL, String::from("digest")))?;
                let all = self.pool.chunk_bytes(&d).map_err(errno)?;
                let off = (w[0] as usize).min(all.len());
                let end = (off + (w[1] as usize).min(room(0))).min(all.len());
                Ok(with_bytes(&[], all[off..end].to_vec()))
            }
            s::SYNC_NEED => {
                let mut out = Vec::new();
                for d in q.data.as_chunks::<32>().0 {
                    out.push(!self.pool.has_chunk(d).map_err(errno)? as u8);
                }
                Ok(with_bytes(&[], out))
            }
            s::SYNC_CHUNK => {
                let mut st = SYNC.lock();
                let slot = st.slot(w[0], true, w[1] as usize);
                let buf = &mut st.chunks.iter_mut().find(|c| c.0 == slot).unwrap().1;
                let off = w[2] as usize;
                if off + q.data.len() > buf.len() {
                    return fail(EINVAL, "chunk piece past its end");
                }
                buf[off..off + q.data.len()].copy_from_slice(&q.data);
                Ok(words(&[slot]))
            }
            s::SYNC_CHUNK_END => {
                let buf = {
                    let mut st = SYNC.lock();
                    let i = st.chunks.iter().position(|c| c.0 == w[0]).ok_or((ENOENT, String::from("no such chunk upload")))?;
                    st.chunks.remove(i).1
                };
                if blake3::hash(&buf).as_bytes()[..] != q.data[..q.data.len().min(32)] {
                    return fail(EIO, "chunk does not match its digest");
                }
                self.pool.stage_chunk(&buf).map_err(errno)?;
                Ok(Out::default())
            }
            s::SYNC_LIST => {
                let mut st = SYNC.lock();
                let slot = st.slot(w[0], false, 0);
                let list = &mut st.lists.iter_mut().find(|l| l.0 == slot).unwrap().1;
                for e in q.data.as_chunks::<{ s::CHUNK_ENTRY }>().0 {
                    list.push((e[..32].try_into().unwrap(), u32::from_le_bytes(e[32..36].try_into().unwrap())));
                }
                Ok(words(&[slot]))
            }
            s::SYNC_SET => {
                let list = {
                    let mut st = SYNC.lock();
                    match st.lists.iter().position(|l| l.0 == w[1]) {
                        Some(i) => st.lists.remove(i).1,
                        None if w[1] == 0 => Vec::new(),
                        None => return fail(ENOENT, "no such chunk list"),
                    }
                };
                let d: [u8; 32] = q.data.get(..32).and_then(|d| d.try_into().ok()).ok_or((EINVAL, String::from("digest")))?;
                let (owner, old) = (self.pool.owner(w[0]).map_err(errno)?, self.pool.size(w[0]).map_err(errno)?);
                self.pool.set_chunks(w[0], &list, d).map_err(errno)?;
                self.settle(w[0], owner, old);
                Ok(Out::default())
            }
            s::DIGEST => self.pool.digest(w[0]).map(|d| with_bytes(&[], d.to_vec())).map_err(errno),
            s::VERIFY => self.pool.verify(w[0]).map(|_| Out::default()).map_err(errno),
            s::INFO => {
                let i = self.pool.info();
                let mut out = alloc::vec![i.generation, i.pages_used, i.pages_total, i.segments_used, i.segments_total, i.segment_bytes];
                out.extend(i.commits);
                out.push(i.ilog_writes);
                out.push(i.cleaned_segments);
                out.push(i.cleaned_bytes);
                out.push(i.encrypted as u64);
                // Dead data in sealed segments, which only the cleaner gives back.
                out.push(self.pool.reclaimable().unwrap_or(0));
                Ok(words(&out))
            }
            s::INSTALLED => match self.pool.installed(q.text.trim()).map_err(errno)? {
                Some(n) if self.pool.stat(n).is_ok() && self.visible(n) => Ok(words(&[n])),
                _ => fail(ENOENT, "nothing installed with that tag"),
            },
            s::TICK => {
                if let Err(e) = self.pool.tick() {
                    dprintln!("casd: commit failed: {e}");
                }
                // Written data is chunked ahead of the commit, a few MiB per tick, with the
                // queue served between ticks: a commit's materialize (1.2 s with five
                // cameras recording) held every stat and lookup behind it. While anything
                // is left, the next tick comes soon.
                let mut ahead_left = false;
                match self.pool.materialize_ahead(AHEAD_BUDGET) {
                    Ok(n) => {
                        AHEAD_BYTES.fetch_add(n, core::sync::atomic::Ordering::Relaxed);
                        ahead_left = self.pool.has_dirty_data();
                    }
                    Err(e) => dprintln!("casd: materializing ahead: {e}"),
                }
                // Idle: nothing waiting to commit and no client request for a while, so
                // compact a little (CLEAN_BUDGET) of the segment most worth it. Every
                // request waits for a pass (one thread): unbounded passes of 1-1.5 s, tick
                // after tick while cameras recorded, held a segment write 20 s on piper.
                // Under space pressure (`Pool::maintain`) it cleans while busy too, more the
                // less is free: a recorder that never pauses would otherwise fill the pool
                // with dead data.
                let quiet = now_ms().saturating_sub(LAST_CLIENT_MS.load(core::sync::atomic::Ordering::Relaxed)) >= CLEAN_QUIET_MS;
                match self.pool.maintain(quiet && self.pool.next_deadline().is_none()) {
                    Ok((n, bytes)) if n > 0 => dprintln!("casd: cleaner emptied {n} segment(s), moved {} KiB", bytes >> 10),
                    Ok(_) => {}
                    Err(e) => dprintln!("casd: cleaner: {e}"),
                }
                // The cleaner works in bounded steps (`Pool::maintain`): under pressure the
                // next one comes soon, with the queue served in between.
                let more = ahead_left || self.pool.under_pressure();
                let next = self.pool.next_deadline().unwrap_or(u64::MAX);
                Ok(words(&[if more { next.min(AHEAD_TICK_MS) } else { next }]))
            }
            s::UNLOCK => Ok(with_bytes(&[], b"already unlocked".to_vec())),
            s::CLEAN => {
                let (n, bytes) = self.pool.clean((w[0] as usize).clamp(1, 1024)).map_err(errno)?;
                self.pool.commit(prism_casfs::Trigger::Explicit).map_err(errno)?;
                Ok(words(&[n, bytes]))
            }
            s::SNAPSHOT => {
                let (name, query) = pair(&q.text);
                let text = match w[0] {
                    s::SNAP_CREATE => {
                        let (n, b) = self.pool.snapshot(name, query).map_err(errno)?;
                        alloc::format!("{n} {b}")
                    }
                    s::SNAP_LIST => {
                        let mut t = String::new();
                        for (n, c, k, b) in self.pool.snapshots().map_err(errno)? {
                            t.push_str(&alloc::format!("{n} {c} {k} {b}\n"));
                        }
                        t
                    }
                    s::SNAP_SHOW => {
                        let mut t = String::new();
                        for (id, size, d) in self.pool.snapshot_nodes(name).map_err(errno)? {
                            let line = alloc::format!("{id} {size} {}\n", d.map(|d| hex(&d)).unwrap_or_default());
                            if t.len() + line.len() > room(0) {
                                break;
                            }
                            t.push_str(&line);
                        }
                        t
                    }
                    s::SNAP_DROP => {
                        self.pool.drop_snapshot(name).map_err(errno)?;
                        String::new()
                    }
                    s::SNAP_RESTORE => {
                        let (r, same, gone) = self.pool.restore_snapshot(name).map_err(errno)?;
                        // Many nodes changed: count again.
                        if let Ok(u) = self.pool.usage_by_owner() {
                            self.acc.set_usage(u);
                        }
                        alloc::format!("{r} {same} {gone}")
                    }
                    _ => return fail(EINVAL, "unknown snapshot operation"),
                };
                Ok(with_bytes(&[], text.into_bytes()))
            }
            l => {
                dprintln!("casd: unknown request {l}");
                fail(EINVAL, "unknown request")
            }
        }
    }

    fn read_frame(&mut self, h: u64, off: u64, len: usize, frame: CapSlot, frame_off: usize) -> R<usize> {
        let (_, pages) = mem::frame_info(frame).map_err(|_| (EINVAL, String::from("not a frame")))?;
        // (Checked: a sum that wrapped passed this test, in a build without overflow checks.)
        if frame_off.checked_add(len).is_none_or(|end| end > (pages * 4096) as usize) {
            return fail(EINVAL, "frame smaller than the length");
        }
        let va = mem::map_frame(frame, pages, Rights::RW).map_err(|_| (EIO, String::from("map frame")))?;
        // SAFETY: pages pages mapped read-write at va until unmapped below; range checked.
        let out = unsafe { core::slice::from_raw_parts_mut((va as usize + frame_off) as *mut u8, len) };
        let mut done = 0;
        let r = loop {
            if done == len {
                break Ok(done);
            }
            match self.read(h, off + done as u64, (len - done).min(PIECE)) {
                Ok(b) if b.is_empty() => break Ok(done),
                Ok(b) => {
                    out[done..done + b.len()].copy_from_slice(&b);
                    done += b.len();
                }
                Err(e) => break Err(e),
            }
        };
        let _ = mem::unmap_from(0, va, pages);
        r
    }

    /// WRITE_FRAME with the access check and the owner's quota.
    fn write_frame_checked(&mut self, h: u64, off: u64, len: u64, frame: CapSlot) -> R<u64> {
        self.target(h, true)?;
        self.still_writable(h)?;
        let id = self.node_of_word(h)?;
        let (owner, old) = self.quota_room(id, self.write_place(h, off), len)?;
        let size = self.write_frame(h, off, len as usize, frame)?;
        self.acc.charge(owner, size as i64 - old as i64, 0);
        self.node_changed(id, s::CHANGE_MODIFIED);
        Ok(size)
    }

    fn write_frame(&mut self, h: u64, off: u64, len: usize, frame: CapSlot) -> R<u64> {
        let (_, pages) = mem::frame_info(frame).map_err(|_| (EINVAL, String::from("not a frame")))?;
        if len > (pages * 4096) as usize {
            return fail(EINVAL, "frame smaller than the length");
        }
        let va = mem::map_frame(frame, pages, Rights::READ).map_err(|_| (EIO, String::from("map frame")))?;
        // SAFETY: pages read-only pages mapped at va until unmapped below; range checked.
        let data = unsafe { core::slice::from_raw_parts(va as *const u8, len) };
        let r = self.write(h, off, data);
        let _ = mem::unmap_from(0, va, pages);
        r
    }
}

/// casd serves every request on one thread: what each kind of request costs here (work,
/// not counting the time it queued), and how much of each 30 s this thread was busy. Set
/// against linuxd's own store latencies (`store calls in 30 s`), it tells queueing behind
/// other requests from work.
static WORK: spin::Mutex<([(u64, u64, u64); 64], u64, u64)> = spin::Mutex::new(([(0, 0, 0); 64], 0, 0));

/// How long clients must have been quiet before the cleaner runs with space to spare (ms;
/// under pressure it runs anyway: `Pool::maintain`).
const CLEAN_QUIET_MS: u64 = 2000;
/// Written data chunked ahead of a commit per tick (bytes), and the tick's interval while
/// some is left (ms; docs/proposals/2026-11-13-linuxd-waiting-core.md 5.2).
const AHEAD_BUDGET: u64 = 1 << 20;
/// Bytes materialized ahead since the last work line (the 30 s summary).
static AHEAD_BYTES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Device blocks since casd started: data written, read; metadata written, read.
static IO_TOTAL: [core::sync::atomic::AtomicU64; 4] = [const { core::sync::atomic::AtomicU64::new(0) }; 4];
const AHEAD_TICK_MS: u64 = 30;
/// When casd last served a request other than its own tick (ms, `now_ms`).
static LAST_CLIENT_MS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Counts a request; true when this one ended a 30 s summary (printed).
fn work_done(label: u64, us: u64) -> bool {
    let now = prism_rt::sys::uptime_us();
    let mut w = WORK.lock();
    let i = (label as usize).min(63);
    w.0[i].0 += 1;
    w.0[i].1 += us;
    w.0[i].2 = w.0[i].2.max(us);
    w.1 += us;
    if w.2 == 0 {
        w.2 = now;
    }
    if now.saturating_sub(w.2) >= 30_000_000 {
        let mut line = String::new();
        for (l, &(n, total, max)) in w.0.iter().enumerate() {
            if n > 0 {
                line.push_str(&alloc::format!("{} {} in {} ms avg, {} ms max; ", op_name(l as u64), n, total / n / 1000, max / 1000));
            }
        }
        let c: [u64; 4] = core::array::from_fn(|i| prism_rt::mem::CALLS[i].swap(0, core::sync::atomic::Ordering::Relaxed));
        let slabs = prism_rt::mem::heap::small_slabs();
        let ahead = AHEAD_BYTES.swap(0, core::sync::atomic::Ordering::Relaxed);
        dprintln!("casd: work in 30 s (one thread, busy {}%; {} maps, {} unmaps; {} KiB of small-block slabs; {} KiB chunked ahead of commits): {line}", w.1 * 100 / now.saturating_sub(w.2).max(1), c[0], c[1] + c[2], slabs.iter().sum::<usize>() * 64, ahead >> 10);
        *w = ([(0, 0, 0); 64], 0, now);
        return true;
    }
    false
}

fn serve(pool: &mut Pool, ep: CapSlot, msg: ipc::Reply) -> ! {
    // The first request, read before anything else touches the IPC buffer: counting usage
    // below reads the disk through blkd, which would overwrite it.
    let mut next = (msg.badge(), parse(&msg));
    // Who is who: empty until this node's authd sends the table (people are then guests).
    let mut acc = Access::default();
    // Device blocks (data written, read; metadata written, read) and the pool's byte flow at
    // the last 30 s byte summary.
    let mut io_acc = [0u64; 4];
    let mut flow_at = pool.flow;
    // What every owner keeps, counted once; kept up to date by every change from here on.
    match pool.usage_by_owner() {
        Ok(u) => acc.set_usage(u),
        Err(e) => dprintln!("casd: cannot count usage ({e}); quotas start from zero"),
    }
    let i = pool.info();
    acc.default_bytes = i.segments_total * i.segment_bytes / 4;
    start_notes();
    loop {
        let (badge, req) = next;
        let c = acc.caller(badge);
        // What a refusal is about, for the audit trail (people's refusals only).
        let about = (c.class != Class::Machine).then(|| match req.label {
            s::RESOLVE | s::LIST | s::CREATE | s::ALIAS_SET | s::ALIAS_DEL | s::ALIAS_MOVE | s::MKDIR | s::RMDIR | s::FIND => {
                let t: String = req.text.chars().take(80).map(|ch| if ch == '\0' { ' ' } else { ch }).collect();
                (req.label, t)
            }
            l => (l, alloc::format!("#{}", req.w[0] & !(s::NODE | s::HANDLE))),
        });
        pool.set_time(now_ms());
        let label = req.label;
        // A write needs a free segment for what it adds: if dead data holds the space, the
        // cleaner makes some first (rare: the tick keeps ahead of it under pressure).
        if matches!(label, s::WRITE | s::WRITE_FRAME | s::CREATE) && pool.free_segments().0 < 2 {
            if let Err(e) = pool.ensure_free(2) {
                dprintln!("casd: making space: {e}");
            }
        }
        if label != s::TICK {
            LAST_CLIENT_MS.store(now_ms(), core::sync::atomic::Ordering::Relaxed);
        }
        pool.phases = Default::default();
        {
            // The devices' traffic since the last reset (the last request's and any cleaner
            // pass or tick between), kept for the 30 s byte summary.
            let (d, m) = (*pool.io_data.borrow(), *pool.io_meta.borrow());
            for (i, (a, v)) in io_acc.iter_mut().zip([d.write_blocks, d.read_blocks, m.write_blocks, m.read_blocks]).enumerate() {
                *a += v;
                IO_TOTAL[i].fetch_add(v, core::sync::atomic::Ordering::Relaxed);
            }
        }
        *pool.io_meta.borrow_mut() = Default::default();
        *pool.io_data.borrow_mut() = Default::default();
        let started = prism_rt::sys::uptime_us();
        let r = Server { pool: &mut *pool, acc: &mut acc, c, badge }.handle(req);
        let took = prism_rt::sys::uptime_us().saturating_sub(started);
        if work_done(label, took) {
            // Where the bytes went (docs/proposals/2026-11-13-linuxd-waiting-core.md 5.5):
            // the device's writes against what clients wrote is the store's amplification.
            let f = pool.flow.since(&flow_at);
            let kib = |blocks: u64| blocks * 4;
            let (procs, workloads, open) = acc.held();
            let (heap_mapped, heap_free) = prism_rt::mem::heap::big_heap();
            dprintln!("casd: open files: {open} open, {workloads} workload(s), {procs} process(es) named; casd's memory {} KiB (heap {} KiB mapped, {} KiB of it free)", memory_kib(), heap_mapped >> 10, heap_free >> 10);
            let (watches, queued) = watch::totals();
            if watches != 0 {
                dprintln!("casd: watches: {watches} held, {} KiB of notices queued", queued / 1024);
            }
            dprintln!("casd: bytes in 30 s: clients wrote {} KiB; chunks new {} KiB, already stored {} KiB, freed {} KiB; cleaner moved {} KiB emptying {} segment(s); clients read {} KiB; chunk cache {} hits, misses read {} KiB for clients, {} KiB for materialize, {} KiB other; data device wrote {} KiB, read {} KiB; metadata device wrote {} KiB, read {} KiB",
                f.written >> 10, f.chunk_new >> 10, f.chunk_dup >> 10, f.chunk_freed >> 10, f.cleaned_bytes >> 10, f.cleaned_segments,
                f.read >> 10, f.cache_hits, f.miss_bytes[0] >> 10, f.miss_bytes[1] >> 10, f.miss_bytes[2] >> 10,
                kib(io_acc[0]), kib(io_acc[1]), kib(io_acc[2]), kib(io_acc[3]));
            flow_at = pool.flow;
            io_acc = [0; 4];
        }
        // A request over a second says where its time went (on piper one write took 25.7 s).
        if took >= 1_000_000 {
            let (p, m, d) = (pool.phases, *pool.io_meta.borrow(), *pool.io_data.borrow());
            dprintln!("casd: slow {} {} ms: write {} ms; {} commit(s): materialize {} ms ({} files, {} KiB; cut {} ms, hash {} ms, seal {} ms, re-read {} ms, chunk records {} ms), tree {} ms ({} pages), bitmap {} ms, flush data {} ms, flush meta {} ms, superblock {} ms; cleaner {} ms ({} KiB); data dev: {} writes {} KiB in {} ms, {} reads {} KiB in {} ms, {} flushes {} ms; meta dev: {} writes in {} ms, {} reads in {} ms, {} flushes {} ms",
                op_name(label), took / 1000, p.write_us / 1000, p.commits, p.materialize_us / 1000, p.materialized_nodes, p.materialized_bytes >> 10,
                p.cut_us / 1000, p.hash_us / 1000, p.seal_us / 1000, p.reread_us / 1000, p.chunk_tree_us / 1000, p.tree_us / 1000, p.tree_pages, p.bitmap_us / 1000, p.flush_data_us / 1000, p.flush_tree_us / 1000, p.superblock_us / 1000, p.clean_us / 1000, p.cleaned_bytes >> 10,
                d.writes, d.write_blocks * 4, d.write_us / 1000, d.reads, d.read_blocks * 4, d.read_us / 1000, d.flushes, d.flush_us / 1000,
                m.writes, m.write_us / 1000, m.reads, m.read_us / 1000, m.flushes, m.flush_us / 1000);
        }
        if let (Err((n, why)), Some((label, what))) = (&r, about)
            && matches!(*n, EACCES | EDQUOT | EMFILE | s::ENFILE | EAGAIN)
        {
            note(badge, alloc::format!("store {} {what}: {why}", op_name(label)));
        }
        // Built only now: everything above may have used the IPC buffer.
        let reply = match r {
            Ok(out) => {
                let mut m = ipc::Message::new(0);
                for w in out.words {
                    m = m.word(w);
                }
                if let Some(b) = &out.bytes {
                    m = m.bytes(b);
                }
                m
            }
            Err((n, why)) => ipc::Message::new(n).bytes(why.as_bytes()),
        };
        let msg = reply.reply_recv(ep).expect("reply_recv");
        next = (msg.badge(), parse(&msg));
    }
}
