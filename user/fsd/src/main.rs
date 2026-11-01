//! `fsd`: the node's shared, persistent file system (spec Section 5.7) on the `prism-data`
//! partition served by `blkd`. Prism programs reach it through the `fs` protocol (the `fs`
//! command); `linuxd` mounts it at `/data` in every Linux process.
//!
//! On-disk layout (4 KiB blocks): block 0 superblock, then the block bitmap, the inode
//! table (1024 inodes of 128 bytes) and data blocks. Inodes hold 10 direct, one indirect
//! and one double-indirect pointer. Directories are arrays of 64-byte entries. Writes go
//! straight to the disk (write-through) in the order bitmap, data, inode, directory; there
//! is no journal.

#![no_std]
#![no_main]

extern crate alloc;

mod disk;

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, fs, slots};
use prism_rt::{cap, dprintln, ipc, mem, sys};

use disk::{Disk, Inode, KIND_DIR, KIND_FILE};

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

type R<T> = Result<T, (u64, &'static str)>;

fn now_s() -> u64 {
    1_793_404_800 + sys::uptime_us() / 1_000_000
}

fn main(_arg: u64) {
    let disk = match Disk::open(BLK) {
        Ok(d) => d,
        Err(e) => {
            dprintln!("fsd: {e}; serving nothing");
            serve_none(slots::ARG0);
        }
    };
    let mut fsys = Fs { d: disk };
    match fsys.mount() {
        Ok(fresh) => dprintln!(
            "fsd: {} MiB file system on prism-data{} ({} blocks free)",
            fsys.d.total_blocks * 4 / 1024,
            if fresh { ", freshly formatted" } else { "" },
            fsys.d.free_blocks()
        ),
        Err(e) => {
            dprintln!("fsd: {e}; serving nothing");
            serve_none(slots::ARG0);
        }
    }
    serve(&mut fsys, slots::ARG0);
}

fn serve_none(ep: CapSlot) -> ! {
    let _ = ipc::recv(ep).expect("recv");
    loop {
        let _ = ipc::Message::new(EIO).bytes(b"no file system").reply_recv(ep).expect("reply_recv");
    }
}

struct Fs {
    d: Disk,
}

impl Fs {
    /// Read the superblock, formatting the partition when it holds none. Returns true
    /// when it was formatted.
    fn mount(&mut self) -> Result<bool, String> {
        if self.d.read_superblock()? {
            return Ok(false);
        }
        self.d.format(now_s())?;
        Ok(true)
    }

    fn split(path: &str) -> Vec<&str> {
        path.split('/').filter(|p| !p.is_empty() && *p != ".").collect()
    }

    /// Resolve a path to an inode number.
    fn lookup(&mut self, path: &str) -> R<u64> {
        let mut cur = disk::ROOT_INO;
        for part in Self::split(path) {
            if part == ".." {
                continue;
            }
            let ino = self.d.read_inode(cur).map_err(|_| (EIO, "read inode"))?;
            if ino.kind != KIND_DIR {
                return Err((ENOTDIR, "not a directory"));
            }
            cur = self.d.dir_find(&ino, part).map_err(|_| (EIO, "read dir"))?.ok_or((ENOENT, "no such file"))?;
        }
        Ok(cur)
    }

    /// (parent inode, final name) of a path.
    fn parent_of(&mut self, path: &str) -> R<(u64, String)> {
        let parts = Self::split(path);
        let Some((last, dirs)) = parts.split_last() else { return Err((EINVAL, "root")) };
        if last.len() > disk::NAME_MAX || *last == ".." {
            return Err((EINVAL, "bad name"));
        }
        let parent_path = dirs.join("/");
        let parent = self.lookup(&parent_path)?;
        Ok((parent, String::from(*last)))
    }

    fn stat_reply(&mut self, ino_no: u64) -> R<ipc::Message<'static>> {
        let ino = self.d.read_inode(ino_no).map_err(|_| (EIO, "read inode"))?;
        if ino.kind == 0 {
            return Err((ENOENT, "no such inode"));
        }
        Ok(ipc::Message::new(0).word(ino.kind as u64).word(ino.size).word(ino_no).word(ino.mtime))
    }

    fn open(&mut self, flags: u64, path: &str) -> R<(u64, u64)> {
        match self.lookup(path) {
            Ok(n) => {
                if flags & fs::OPEN_EXCL != 0 {
                    return Err((EEXIST, "exists"));
                }
                let mut ino = self.d.read_inode(n).map_err(|_| (EIO, "read inode"))?;
                if ino.kind == KIND_DIR {
                    return Err((EISDIR, "is a directory"));
                }
                if flags & fs::OPEN_TRUNC != 0 && ino.size > 0 {
                    self.d.truncate(n, &mut ino, 0).map_err(|_| (EIO, "truncate"))?;
                    ino.mtime = now_s();
                    self.d.write_inode(n, &ino).map_err(|_| (EIO, "write inode"))?;
                }
                Ok((n, ino.size))
            }
            Err((ENOENT, _)) if flags & fs::OPEN_CREATE != 0 => {
                let (parent, name) = self.parent_of(path)?;
                let n = self.create(parent, &name, KIND_FILE)?;
                Ok((n, 0))
            }
            Err(e) => Err(e),
        }
    }

    fn create(&mut self, parent: u64, name: &str, kind: u32) -> R<u64> {
        let mut pino = self.d.read_inode(parent).map_err(|_| (EIO, "read inode"))?;
        if pino.kind != KIND_DIR {
            return Err((ENOTDIR, "not a directory"));
        }
        if self.d.dir_find(&pino, name).map_err(|_| (EIO, "read dir"))?.is_some() {
            return Err((EEXIST, "exists"));
        }
        let n = self.d.alloc_inode().map_err(|_| (EIO, "alloc"))?.ok_or((ENOSPC, "no free inode"))?;
        let ino = Inode { kind, mode: if kind == KIND_DIR { 0o755 } else { 0o644 }, size: 0, mtime: now_s(), nlink: 1, ..Inode::default() };
        self.d.write_inode(n, &ino).map_err(|_| (EIO, "write inode"))?;
        self.d.dir_add(parent, &mut pino, name, n, kind).map_err(|e| if e == "full" { (ENOSPC, "directory full") } else { (EIO, "write dir") })?;
        Ok(n)
    }

    fn read(&mut self, n: u64, off: u64, max: usize, out: &mut [u8]) -> R<usize> {
        let ino = self.d.read_inode(n).map_err(|_| (EIO, "read inode"))?;
        if ino.kind != KIND_FILE {
            return Err((EISDIR, "not a file"));
        }
        if off >= ino.size {
            return Ok(0);
        }
        let len = ((ino.size - off) as usize).min(max).min(out.len());
        self.d.read_data(&ino, off, &mut out[..len]).map_err(|_| (EIO, "read data"))?;
        Ok(len)
    }

    fn write(&mut self, n: u64, off: u64, data: &[u8]) -> R<(usize, u64)> {
        let mut ino = self.d.read_inode(n).map_err(|_| (EIO, "read inode"))?;
        if ino.kind != KIND_FILE {
            return Err((EISDIR, "not a file"));
        }
        let off = if off == u64::MAX { ino.size } else { off };
        self.d.write_data(n, &mut ino, off, data).map_err(|e| if e == "full" { (ENOSPC, "no space") } else { (EIO, "write data") })?;
        ino.mtime = now_s();
        self.d.write_inode(n, &ino).map_err(|_| (EIO, "write inode"))?;
        Ok((data.len(), ino.size))
    }

    fn read_frame(&mut self, n: u64, off: u64, len: usize, frame: CapSlot, frame_off: usize) -> R<usize> {
        let ino = self.d.read_inode(n).map_err(|_| (EIO, "read inode"))?;
        if ino.kind != KIND_FILE {
            return Err((EISDIR, "not a file"));
        }
        if off >= ino.size {
            return Ok(0);
        }
        self.d.read_frame(&ino, off, len, frame, frame_off).map_err(|_| (EIO, "read data"))
    }

    fn truncate(&mut self, n: u64, size: u64) -> R<()> {
        let mut ino = self.d.read_inode(n).map_err(|_| (EIO, "read inode"))?;
        if ino.kind != KIND_FILE {
            return Err((EISDIR, "not a file"));
        }
        self.d.truncate(n, &mut ino, size).map_err(|_| (EIO, "truncate"))?;
        ino.mtime = now_s();
        self.d.write_inode(n, &ino).map_err(|_| (EIO, "write inode"))?;
        Ok(())
    }

    fn mkdir(&mut self, path: &str) -> R<()> {
        let (parent, name) = self.parent_of(path)?;
        self.create(parent, &name, KIND_DIR)?;
        Ok(())
    }

    fn unlink(&mut self, path: &str, rmdir: bool) -> R<()> {
        let (parent, name) = self.parent_of(path)?;
        let mut pino = self.d.read_inode(parent).map_err(|_| (EIO, "read inode"))?;
        let n = self.d.dir_find(&pino, &name).map_err(|_| (EIO, "read dir"))?.ok_or((ENOENT, "no such file"))?;
        let mut ino = self.d.read_inode(n).map_err(|_| (EIO, "read inode"))?;
        if rmdir {
            if ino.kind != KIND_DIR {
                return Err((ENOTDIR, "not a directory"));
            }
            if self.d.dir_count(&ino).map_err(|_| (EIO, "read dir"))? > 0 {
                return Err((ENOTEMPTY, "directory not empty"));
            }
        } else if ino.kind == KIND_DIR {
            return Err((EISDIR, "is a directory"));
        }
        self.d.dir_remove(parent, &mut pino, &name).map_err(|_| (EIO, "write dir"))?;
        if ino.nlink > 1 {
            // Another name still reaches this file.
            ino.nlink -= 1;
            self.d.write_inode(n, &ino).map_err(|_| (EIO, "write inode"))?;
            return Ok(());
        }
        self.d.truncate(n, &mut ino, 0).map_err(|_| (EIO, "free blocks"))?;
        self.d.free_inode(n).map_err(|_| (EIO, "free inode"))?;
        Ok(())
    }

    /// A second name for a file (a hard link): the object store uses it to show an object
    /// at a human path without copying it.
    fn link(&mut self, existing: &str, new: &str) -> R<()> {
        let n = self.lookup(existing)?;
        let mut ino = self.d.read_inode(n).map_err(|_| (EIO, "read inode"))?;
        if ino.kind != KIND_FILE {
            return Err((EISDIR, "not a file"));
        }
        let (parent, name) = self.parent_of(new)?;
        let mut pino = self.d.read_inode(parent).map_err(|_| (EIO, "read inode"))?;
        if self.d.dir_find(&pino, &name).map_err(|_| (EIO, "read dir"))?.is_some() {
            return Err((EEXIST, "exists"));
        }
        self.d.dir_add(parent, &mut pino, &name, n, KIND_FILE).map_err(|_| (ENOSPC, "directory full"))?;
        ino.nlink += 1;
        self.d.write_inode(n, &ino).map_err(|_| (EIO, "write inode"))?;
        Ok(())
    }

    fn rename(&mut self, from: &str, to: &str) -> R<()> {
        let (fp, fname) = self.parent_of(from)?;
        let (tp, tname) = self.parent_of(to)?;
        let mut fpino = self.d.read_inode(fp).map_err(|_| (EIO, "read inode"))?;
        let n = self.d.dir_find(&fpino, &fname).map_err(|_| (EIO, "read dir"))?.ok_or((ENOENT, "no such file"))?;
        let kind = self.d.read_inode(n).map_err(|_| (EIO, "read inode"))?.kind;
        // Replace an existing target file.
        let mut tpino = self.d.read_inode(tp).map_err(|_| (EIO, "read inode"))?;
        if let Some(old) = self.d.dir_find(&tpino, &tname).map_err(|_| (EIO, "read dir"))? {
            if old == n {
                return Ok(());
            }
            let mut oino = self.d.read_inode(old).map_err(|_| (EIO, "read inode"))?;
            if oino.kind == KIND_DIR {
                return Err((EISDIR, "target is a directory"));
            }
            self.d.dir_remove(tp, &mut tpino, &tname).map_err(|_| (EIO, "write dir"))?;
            if oino.nlink > 1 {
                oino.nlink -= 1;
                self.d.write_inode(old, &oino).map_err(|_| (EIO, "write inode"))?;
            } else {
                self.d.truncate(old, &mut oino, 0).map_err(|_| (EIO, "free blocks"))?;
                self.d.free_inode(old).map_err(|_| (EIO, "free inode"))?;
            }
            tpino = self.d.read_inode(tp).map_err(|_| (EIO, "read inode"))?;
        }
        self.d.dir_add(tp, &mut tpino, &tname, n, kind).map_err(|_| (ENOSPC, "directory full"))?;
        fpino = self.d.read_inode(fp).map_err(|_| (EIO, "read inode"))?;
        self.d.dir_remove(fp, &mut fpino, &fname).map_err(|_| (EIO, "write dir"))?;
        Ok(())
    }

    fn readdir(&mut self, path: &str, start: usize) -> R<ipc::Message<'static>> {
        let n = self.lookup(path)?;
        let ino = self.d.read_inode(n).map_err(|_| (EIO, "read inode"))?;
        if ino.kind != KIND_DIR {
            return Err((ENOTDIR, "not a directory"));
        }
        let entries = self.d.dir_list(&ino).map_err(|_| (EIO, "read dir"))?;
        let mut text = String::new();
        let mut count = 0;
        for (name, child, kind) in entries.iter().skip(start) {
            let size = self.d.read_inode(*child).map(|i| i.size).unwrap_or(0);
            let line = alloc::format!("{} {} {}\0", if *kind == KIND_DIR { 'd' } else { 'f' }, size, name);
            if text.len() + line.len() > fs::MAX_BYTES {
                break;
            }
            text.push_str(&line);
            count += 1;
        }
        Ok(ipc::Message::new(0).word(count as u64).word(entries.len() as u64).bytes(text.as_bytes()))
    }
}

/// Write the operation's dirty blocks to the disk before its reply is built: the flush
/// talks to blkd through the same IPC buffer a reply would occupy.
fn flushed<T>(f: &mut Fs, r: R<T>) -> R<T> {
    match f.d.flush() {
        Ok(()) => r,
        Err(e) => {
            dprintln!("fsd: flush: {e}");
            Err((EIO, "flush"))
        }
    }
}

fn err(e: (u64, &str)) -> ipc::Message<'static> {
    ipc::Message::new(e.0).bytes(e.1.as_bytes())
}

fn serve(f: &mut Fs, ep: CapSlot) -> ! {
    let mut scratch = [0u8; 1024];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        let reply = match msg.label() {
            fs::STAT => {
                let n = msg.bytes_at(0, &mut scratch);
                let path = core::str::from_utf8(&scratch[..n]).unwrap_or("");
                match f.lookup(path).and_then(|n| f.stat_reply(n)) {
                    Ok(m) => m,
                    Err(e) => err(e),
                }
            }
            fs::FSTAT => match f.stat_reply(msg.word(0)) {
                Ok(m) => m,
                Err(e) => err(e),
            },
            fs::OPEN => {
                let flags = msg.word(0);
                let n = msg.bytes_at(1, &mut scratch);
                let path = String::from(core::str::from_utf8(&scratch[..n]).unwrap_or(""));
                let r = f.open(flags, &path);
                match flushed(f, r) {
                    Ok((ino, size)) => ipc::Message::new(0).word(ino).word(size),
                    Err(e) => err(e),
                }
            }
            fs::READ => {
                let (ino, off, max) = (msg.word(0), msg.word(1), msg.word(2) as usize);
                let mut buf = [0u8; fs::MAX_BYTES];
                match f.read(ino, off, max.min(fs::MAX_BYTES), &mut buf) {
                    Ok(k) => ipc::Message::new(0).bytes(&buf[..k]),
                    Err(e) => err(e),
                }
            }
            fs::WRITE => {
                let (ino, off) = (msg.word(0), msg.word(1));
                let n = msg.bytes_at(2, &mut scratch);
                let data = scratch[..n].to_vec();
                let r = f.write(ino, off, &data);
                match flushed(f, r) {
                    Ok((k, size)) => ipc::Message::new(0).word(k as u64).word(size),
                    Err(e) => err(e),
                }
            }
            fs::READ_FRAME => {
                let (ino, off, len) = (msg.word(0), msg.word(1), msg.word(2) as usize);
                let frame_off = if msg.len() > 3 { msg.word(3) as usize } else { 0 };
                match msg.caps().first().copied() {
                    Some(frame) => {
                        let r = f.read_frame(ino, off, len, frame, frame_off);
                        let _ = cap::delete(frame);
                        match r {
                            Ok(k) => ipc::Message::new(0).word(k as u64),
                            Err(e) => err(e),
                        }
                    }
                    None => err((EINVAL, "no frame")),
                }
            }
            fs::WRITE_FRAME => {
                let (ino, off, len) = (msg.word(0), msg.word(1), msg.word(2) as usize);
                match msg.caps().first().copied() {
                    Some(frame) => {
                        let r = match mem::frame_info(frame) {
                            Ok((_, pages)) if (pages * 4096) as usize >= len => match mem::map_frame(frame, pages, Rights::READ) {
                                Ok(va) => {
                                    // SAFETY: pages read-only pages mapped at va until unmapped below.
                                    let data = unsafe { core::slice::from_raw_parts(va as *const u8, len) };
                                    let r = f.write(ino, off, data);
                                    let r = flushed(f, r);
                                    let _ = mem::unmap_from(0, va, pages);
                                    r
                                }
                                Err(_) => Err((EIO, "map frame")),
                            },
                            Ok(_) => Err((EINVAL, "frame smaller than the length")),
                            Err(_) => Err((EINVAL, "not a frame")),
                        };
                        let _ = cap::delete(frame);
                        match r {
                            Ok((k, size)) => ipc::Message::new(0).word(k as u64).word(size),
                            Err(e) => err(e),
                        }
                    }
                    None => err((EINVAL, "no frame")),
                }
            }
            fs::TRUNCATE => {
                let r = f.truncate(msg.word(0), msg.word(1));
                match flushed(f, r) {
                    Ok(()) => ipc::Message::new(0),
                    Err(e) => err(e),
                }
            }
            fs::MKDIR => {
                let n = msg.bytes_at(0, &mut scratch);
                let path = String::from(core::str::from_utf8(&scratch[..n]).unwrap_or(""));
                let r = f.mkdir(&path);
                match flushed(f, r) {
                    Ok(()) => ipc::Message::new(0),
                    Err(e) => err(e),
                }
            }
            fs::UNLINK => {
                let rmdir = msg.word(0) != 0;
                let n = msg.bytes_at(1, &mut scratch);
                let path = String::from(core::str::from_utf8(&scratch[..n]).unwrap_or(""));
                let r = f.unlink(&path, rmdir);
                match flushed(f, r) {
                    Ok(()) => ipc::Message::new(0),
                    Err(e) => err(e),
                }
            }
            fs::RENAME => {
                let n = msg.bytes_at(0, &mut scratch);
                let both = String::from(core::str::from_utf8(&scratch[..n]).unwrap_or(""));
                let (from, to) = both.split_once('\0').unwrap_or((&both, ""));
                let r = f.rename(from, to);
                match flushed(f, r) {
                    Ok(()) => ipc::Message::new(0),
                    Err(e) => err(e),
                }
            }
            fs::LINK => {
                let n = msg.bytes_at(0, &mut scratch);
                let both = String::from(core::str::from_utf8(&scratch[..n]).unwrap_or(""));
                let (from, to) = both.split_once('\0').unwrap_or((&both, ""));
                let r = f.link(from, to);
                match flushed(f, r) {
                    Ok(()) => ipc::Message::new(0),
                    Err(e) => err(e),
                }
            }
            fs::READDIR => {
                let start = msg.word(0) as usize;
                let n = msg.bytes_at(1, &mut scratch);
                let path = String::from(core::str::from_utf8(&scratch[..n]).unwrap_or(""));
                match f.readdir(&path, start) {
                    Ok(m) => m,
                    Err(e) => err(e),
                }
            }
            fs::INFO => {
                // Gather first: block reads go through this thread's IPC buffer too.
                let (total, free, used) = (f.d.total_blocks, f.d.free_blocks(), f.d.inodes_used());
                ipc::Message::new(0).word(total).word(free).word(disk::BLOCK as u64).word(used).word(disk::INODES)
            }
            other => {
                dprintln!("fsd: unknown request {other}");
                ipc::Message::new(EINVAL).bytes(b"unknown request")
            }
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}
