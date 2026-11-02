//! `casd`: the node's store (CasFS proposal, stage C2). It owns the `prism-meta` and
//! `prism-data` partitions through a `blkd` capability badged for exactly those two, mounts
//! the CasFS pool on them (formatting blank partitions), and serves the alias tree as the
//! path-based `fs` protocol that every client spoke to `fsd`. Directories are folders of the
//! alias tree; a file is a node with an alias. Unlinking a file's last alias deletes the
//! node when it carries no tags (a plain file); tagged nodes outlive their aliases.
//!
//! Writes are visible at once and become durable by the pool's commit heuristic (quiet,
//! pressure, age) or at an explicit point (a rename over an existing name, tag changes).
//! A small thread wakes the server with `fs::TICK` when the next commit check is due, so
//! every pool operation runs on the serving thread and nothing is locked.

#![no_std]
#![no_main]

extern crate alloc;

mod blkdev;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, blk, fs, slots};
use prism_casfs::pool::{Entry, FormatOptions};
use prism_casfs::{BLOCK, BlockDev, Error, Pool};
use prism_rt::{cap, dprintln, ipc, mem, sys, thread};

use blkdev::BlkDev;

prism_rt::entry!(main);

const BLK: CapSlot = slots::ARG1;

const ENOENT: u64 = 2;
const EIO: u64 = 5;
const EEXIST: u64 = 17;
const ENOTDIR: u64 = 20;
const EISDIR: u64 = 21;
const EINVAL: u64 = 22;
const ENOSPC: u64 = 28;
const ENOTEMPTY: u64 = 39;

/// Owner recorded for nodes made through the path protocol (`system`).
const OWNER: u32 = 1;
/// Bytes moved per pool call when filling a client frame.
const PIECE: usize = 1 << 20;

fn now_ms() -> u64 {
    1_793_404_800_000 + sys::uptime_ms()
}

fn main(_arg: u64) {
    let ep = slots::ARG0;
    let mut pool = match open_pool() {
        Ok(p) => p,
        Err(e) => {
            dprintln!("casd: {e}; serving nothing");
            serve_none(ep);
        }
    };
    pool.policy.dirty_bytes = 8 << 20;
    thread::spawn(tick_thread, ep as u64).expect("tick thread");
    serve(&mut pool, ep);
}

fn open_pool() -> Result<Pool, String> {
    let r = ipc::Message::new(blk::INFO).call(BLK).map_err(|e| alloc::format!("blkd: {e:?}"))?;
    let (meta_sectors, data_sectors) = (r.word(0), r.word(3));
    if r.label() != 0 || meta_sectors == 0 || data_sectors == 0 {
        return Err(String::from("no prism-meta/prism-data partitions"));
    }
    let dev = |part, sectors| BlkDev::open(BLK, part, sectors).map_err(String::from);
    let mounted = Pool::mount(Box::new(dev(blk::PART_META, meta_sectors)?), Box::new(dev(blk::PART_DATA, data_sectors)?), now_ms());
    let pool = match mounted {
        Ok(p) => p,
        Err(e) => {
            // Format only partitions that hold nothing we recognise.
            let mut m = dev(blk::PART_META, meta_sectors)?;
            let mut d = dev(blk::PART_DATA, data_sectors)?;
            let mut b = alloc::vec![0u8; 2 * BLOCK];
            m.read(0, &mut b).map_err(|e| alloc::format!("read prism-meta: {e}"))?;
            let meta_used = &b[..8] == b"PRSMMET1" || &b[BLOCK..BLOCK + 8] == b"PRSMMET1";
            d.read(0, &mut b[..BLOCK]).map_err(|e| alloc::format!("read prism-data: {e}"))?;
            if &b[..8] == b"PRSMFS02" || &b[..8] == b"PRSMFS01" {
                return Err(String::from("prism-data still holds the old fsd file system; flash with --format to replace it"));
            }
            if meta_used || &b[..8] == b"PRSMDAT1" {
                return Err(alloc::format!("cannot mount the pool: {e}"));
            }
            let opts = FormatOptions { pool_id: pool_id(), time: now_ms(), ..FormatOptions::default() };
            let p = Pool::format(Box::new(m), Box::new(d), opts).map_err(|e| alloc::format!("format: {e}"))?;
            dprintln!("casd: formatted a new pool ({} MiB metadata, {} MiB data)", meta_sectors / 2048, data_sectors / 2048);
            p
        }
    };
    let i = pool.info();
    let (data, meta) = pool.usage();
    dprintln!(
        "casd: pool generation {}, {} of {} MiB in chunks, {} KiB metadata",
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

fn serve_none(ep: CapSlot) -> ! {
    let _ = ipc::recv(ep).expect("recv");
    loop {
        let _ = ipc::Message::new(EIO).bytes(b"no store").reply_recv(ep).expect("reply_recv");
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
        wait = match ipc::Message::new(fs::TICK).call(ep) {
            Ok(r) if r.word(0) != u64::MAX => r.word(0).clamp(20, 1000),
            _ => 1000,
        };
    }
}

/// A request, copied out of the IPC buffer before any pool work (the pool talks to blkd
/// through the same buffer).
enum Req {
    Stat(String),
    Fstat(u64),
    Open(u64, String),
    Read(u64, u64, usize),
    Write(u64, u64, Vec<u8>),
    ReadFrame(u64, u64, usize, usize, Option<CapSlot>),
    WriteFrame(u64, u64, usize, Option<CapSlot>),
    Truncate(u64, u64),
    Mkdir(String),
    Unlink(bool, String),
    Rename(String, String),
    Link(String, String),
    Readdir(usize, String),
    Info,
    Tick,
    Unknown(u64),
}

fn text(msg: &ipc::Reply, at: usize) -> String {
    let mut b = [0u8; fs::MAX_BYTES];
    let n = msg.bytes_at(at, &mut b);
    String::from_utf8_lossy(&b[..n]).into_owned()
}

fn pair(s: &str) -> (String, String) {
    let (a, b) = s.split_once('\0').unwrap_or((s, ""));
    (a.to_string(), b.to_string())
}

fn parse(msg: &ipc::Reply) -> Req {
    let w = |i: usize| msg.word(i);
    match msg.label() {
        fs::STAT => Req::Stat(text(msg, 0)),
        fs::FSTAT => Req::Fstat(w(0)),
        fs::OPEN => Req::Open(w(0), text(msg, 1)),
        fs::READ => Req::Read(w(0), w(1), w(2) as usize),
        fs::WRITE => {
            let mut b = [0u8; fs::MAX_BYTES];
            let n = msg.bytes_at(2, &mut b);
            Req::Write(w(0), w(1), b[..n].to_vec())
        }
        // Words past the message's length are stale: the frame offset is optional.
        fs::READ_FRAME => Req::ReadFrame(w(0), w(1), w(2) as usize, if msg.len() > 3 { w(3) as usize } else { 0 }, msg.caps().first().copied()),
        fs::WRITE_FRAME => Req::WriteFrame(w(0), w(1), w(2) as usize, msg.caps().first().copied()),
        fs::TRUNCATE => Req::Truncate(w(0), w(1)),
        fs::MKDIR => Req::Mkdir(text(msg, 0)),
        fs::UNLINK => Req::Unlink(w(0) != 0, text(msg, 1)),
        fs::RENAME => {
            let (a, b) = pair(&text(msg, 0));
            Req::Rename(a, b)
        }
        fs::LINK => {
            let (a, b) = pair(&text(msg, 0));
            Req::Link(a, b)
        }
        fs::READDIR => Req::Readdir(w(0) as usize, text(msg, 1)),
        fs::INFO => Req::Info,
        fs::TICK => Req::Tick,
        other => Req::Unknown(other),
    }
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

type R<T> = Result<T, (u64, String)>;

fn errno(e: Error) -> (u64, String) {
    let n = match e {
        Error::NotFound => ENOENT,
        Error::Exists => EEXIST,
        Error::NotFolder => ENOTDIR,
        Error::IsFolder => EISDIR,
        Error::NotEmpty => ENOTEMPTY,
        Error::NoSpace => ENOSPC,
        Error::Invalid(_) | Error::Limit(_) | Error::BadHandle => EINVAL,
        Error::Io | Error::Corrupt(_) => EIO,
    };
    (n, e.to_string())
}

fn fail<T>(n: u64, why: &str) -> R<T> {
    Err((n, why.to_string()))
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

fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

struct Server<'a> {
    pool: &'a mut Pool,
}

impl Server<'_> {
    fn resolve(&mut self, path: &str) -> R<Entry> {
        self.pool.resolve(path).map_err(errno)
    }

    fn need_folder(&mut self, path: &str) -> R<()> {
        match self.resolve(path)? {
            Entry::Folder(_) => Ok(()),
            Entry::Node(_) => fail(ENOTDIR, "not a directory"),
        }
    }

    fn node(&mut self, ino: u64) -> R<u64> {
        if ino & fs::FOLDER_INO != 0 { fail(EISDIR, "is a directory") } else { Ok(ino) }
    }

    fn stat(&mut self, e: Entry) -> R<Out> {
        match e {
            Entry::Folder(f) => {
                self.pool.folder_children(f).map_err(errno)?;
                Ok(words(&[fs::KIND_DIR, 0, fs::FOLDER_INO | f, 0]))
            }
            Entry::Node(n) => {
                let s = self.pool.stat(n).map_err(errno)?;
                Ok(words(&[fs::KIND_FILE, s.size, n, s.modified / 1000]))
            }
        }
    }

    /// Deletes a plain (untagged) node that has lost its last alias.
    fn drop_orphan(&mut self, n: u64) -> R<()> {
        let s = self.pool.stat(n).map_err(errno)?;
        if s.aliases.is_empty() && s.tags.is_empty() {
            self.pool.delete(n).map_err(errno)?;
        }
        Ok(())
    }

    fn handle(&mut self, req: Req) -> R<Out> {
        match req {
            Req::Stat(p) => {
                let e = self.resolve(&norm(&p))?;
                self.stat(e)
            }
            Req::Fstat(i) if i & fs::FOLDER_INO != 0 => self.stat(Entry::Folder(i & !fs::FOLDER_INO)),
            Req::Fstat(i) => self.stat(Entry::Node(i)),
            Req::Open(flags, p) => {
                let p = norm(&p);
                match self.pool.resolve(&p) {
                    Ok(Entry::Folder(_)) => fail(EISDIR, "is a directory"),
                    Ok(Entry::Node(_)) if flags & fs::OPEN_EXCL != 0 => fail(EEXIST, "exists"),
                    Ok(Entry::Node(n)) => {
                        if flags & fs::OPEN_TRUNC != 0 {
                            self.pool.truncate_at(n, 0).map_err(errno)?;
                        }
                        let size = self.pool.size(n).map_err(errno)?;
                        Ok(words(&[n, size]))
                    }
                    Err(Error::NotFound) if flags & fs::OPEN_CREATE != 0 => {
                        if p == "/" {
                            return fail(EISDIR, "is a directory");
                        }
                        self.need_folder(parent(&p))?;
                        let n = self.pool.create(OWNER, &[], Some(&p)).map_err(errno)?;
                        Ok(words(&[n, 0]))
                    }
                    Err(e) => Err(errno(e)),
                }
            }
            Req::Read(i, off, max) => {
                let n = self.node(i)?;
                let bytes = self.pool.read_at(n, off, max.min(fs::MAX_BYTES)).map_err(errno)?;
                Ok(Out { words: Vec::new(), bytes: Some(bytes) })
            }
            Req::Write(i, off, data) => {
                let n = self.node(i)?;
                let size = self.pool.write_at(n, off, &data).map_err(errno)?;
                Ok(words(&[data.len() as u64, size]))
            }
            Req::ReadFrame(i, off, len, frame_off, frame) => {
                let frame = frame.ok_or((EINVAL, String::from("no frame")))?;
                let r = self.read_frame(i, off, len, frame, frame_off);
                let _ = cap::delete(frame);
                r.map(|k| words(&[k as u64]))
            }
            Req::WriteFrame(i, off, len, frame) => {
                let frame = frame.ok_or((EINVAL, String::from("no frame")))?;
                let r = self.write_frame(i, off, len, frame);
                let _ = cap::delete(frame);
                r.map(|(k, size)| words(&[k, size]))
            }
            Req::Truncate(i, size) => {
                let n = self.node(i)?;
                self.pool.truncate_at(n, size).map_err(errno)?;
                Ok(Out::default())
            }
            Req::Mkdir(p) => {
                let p = norm(&p);
                self.need_folder(parent(&p))?;
                self.pool.mkdir(&p).map_err(errno)?;
                Ok(Out::default())
            }
            Req::Unlink(true, p) => {
                self.pool.rmdir(&norm(&p)).map_err(errno)?;
                Ok(Out::default())
            }
            Req::Unlink(false, p) => {
                let p = norm(&p);
                let Entry::Node(n) = self.resolve(&p)? else { return fail(EISDIR, "is a directory") };
                self.pool.alias_del(&p).map_err(errno)?;
                self.drop_orphan(n)?;
                Ok(Out::default())
            }
            Req::Rename(from, to) => {
                let (from, to) = (norm(&from), norm(&to));
                let src = self.resolve(&from)?;
                let replaced = match self.pool.resolve(&to) {
                    Ok(Entry::Folder(_)) => return fail(EISDIR, "target is a directory"),
                    Ok(Entry::Node(o)) if Entry::Node(o) == src => return Ok(Out::default()),
                    Ok(Entry::Node(o)) => Some(o),
                    Err(Error::NotFound) => None,
                    Err(e) => return Err(errno(e)),
                };
                self.need_folder(parent(&to))?;
                self.pool.alias_move(&from, &to, true).map_err(errno)?;
                if let Some(o) = replaced {
                    self.drop_orphan(o)?;
                }
                Ok(Out::default())
            }
            Req::Link(existing, new) => {
                let new = norm(&new);
                let Entry::Node(n) = self.resolve(&norm(&existing))? else { return fail(EISDIR, "not a file") };
                self.need_folder(parent(&new))?;
                self.pool.alias_set(n, &new, false).map_err(errno)?;
                Ok(Out::default())
            }
            Req::Readdir(start, p) => self.readdir(&norm(&p), start),
            Req::Info => {
                let i = self.pool.info();
                let seg_blocks = i.segment_bytes / BLOCK as u64;
                Ok(words(&[
                    i.segments_total * seg_blocks,
                    (i.segments_total - i.segments_used) * seg_blocks,
                    BLOCK as u64,
                    i.pages_used,
                    i.pages_total,
                ]))
            }
            Req::Tick => {
                if let Err(e) = self.pool.tick() {
                    dprintln!("casd: commit failed: {e}");
                }
                Ok(words(&[self.pool.next_deadline().unwrap_or(u64::MAX)]))
            }
            Req::Unknown(l) => {
                dprintln!("casd: unknown request {l}");
                fail(EINVAL, "unknown request")
            }
        }
    }

    fn readdir(&mut self, path: &str, start: usize) -> R<Out> {
        let Entry::Folder(f) = self.resolve(path)? else { return fail(ENOTDIR, "not a directory") };
        let total = self.pool.folder_children(f).map_err(errno)?;
        let entries = self.pool.list(path, None, start + 64).map_err(errno)?;
        let mut text = String::new();
        let mut count = 0u64;
        for (name, e) in entries.into_iter().skip(start) {
            let (kind, size) = match e {
                Entry::Folder(_) => ('d', 0),
                Entry::Node(n) => ('f', self.pool.size(n).unwrap_or(0)),
            };
            let line = alloc::format!("{kind} {size} {name}\0");
            if text.len() + line.len() > fs::MAX_BYTES - 16 {
                break;
            }
            text.push_str(&line);
            count += 1;
        }
        Ok(Out { words: alloc::vec![count, total], bytes: Some(text.into_bytes()) })
    }

    fn read_frame(&mut self, i: u64, off: u64, len: usize, frame: CapSlot, frame_off: usize) -> R<usize> {
        let n = self.node(i)?;
        let (_, pages) = mem::frame_info(frame).map_err(|_| (EINVAL, String::from("not a frame")))?;
        if frame_off + len > (pages * 4096) as usize {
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
            match self.pool.read_at(n, off + done as u64, (len - done).min(PIECE)) {
                Ok(b) if b.is_empty() => break Ok(done),
                Ok(b) => {
                    out[done..done + b.len()].copy_from_slice(&b);
                    done += b.len();
                }
                Err(e) => break Err(errno(e)),
            }
        };
        let _ = mem::unmap_from(0, va, pages);
        r
    }

    fn write_frame(&mut self, i: u64, off: u64, len: usize, frame: CapSlot) -> R<(u64, u64)> {
        let n = self.node(i)?;
        let (_, pages) = mem::frame_info(frame).map_err(|_| (EINVAL, String::from("not a frame")))?;
        if len > (pages * 4096) as usize {
            return fail(EINVAL, "frame smaller than the length");
        }
        let va = mem::map_frame(frame, pages, Rights::READ).map_err(|_| (EIO, String::from("map frame")))?;
        // SAFETY: pages read-only pages mapped at va until unmapped below; range checked.
        let data = unsafe { core::slice::from_raw_parts(va as *const u8, len) };
        let r = self.pool.write_at(n, off, data).map_err(errno);
        let _ = mem::unmap_from(0, va, pages);
        r.map(|size| (len as u64, size))
    }
}

fn serve(pool: &mut Pool, ep: CapSlot) -> ! {
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        let req = parse(&msg);
        pool.set_time(now_ms());
        let r = Server { pool }.handle(req);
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
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}
