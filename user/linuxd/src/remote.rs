//! Client for `fsd`, the node's shared file system, mounted at `/data` in every Linux
//! process (and wherever the manifest's `mounts` say). `fsd` is stateless per client: files
//! are addressed by inode number and the position lives in the Linux fd.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, fs, slots};
use prism_rt::ipc;

use crate::linux::EIO;

const FSD: CapSlot = slots::ARG2;

/// The default mount point inside Linux processes.
pub const MOUNT: &str = "/data";

pub struct Stat {
    pub is_dir: bool,
    pub size: u64,
    pub ino: u64,
    pub mtime: u64,
}

fn check(r: Result<ipc::Reply, prism_abi::Error>) -> Result<ipc::Reply, i64> {
    let r = r.map_err(|_| EIO)?;
    if r.label() != 0 {
        return Err(r.label() as i64);
    }
    Ok(r)
}

fn stat_from(r: &ipc::Reply) -> Stat {
    Stat { is_dir: r.word(0) == fs::KIND_DIR, size: r.word(1), ino: r.word(2), mtime: r.word(3) }
}

pub fn stat(path: &str) -> Result<Stat, i64> {
    Ok(stat_from(&check(ipc::Message::new(fs::STAT).bytes(path.as_bytes()).call(FSD))?))
}

pub fn fstat(ino: u64) -> Result<Stat, i64> {
    Ok(stat_from(&check(ipc::Message::new(fs::FSTAT).word(ino).call(FSD))?))
}

/// Returns (inode, size).
pub fn open(path: &str, flags: u64) -> Result<(u64, u64), i64> {
    let r = check(ipc::Message::new(fs::OPEN).word(flags).bytes(path.as_bytes()).call(FSD))?;
    Ok((r.word(0), r.word(1)))
}

pub fn read(ino: u64, off: u64, out: &mut [u8]) -> Result<usize, i64> {
    let mut done = 0;
    while done < out.len() {
        let want = (out.len() - done).min(fs::MAX_BYTES);
        let r = check(ipc::Message::new(fs::READ).word(ino).word(off + done as u64).word(want as u64).call(FSD))?;
        let n = r.bytes_at(0, &mut out[done..done + want]);
        if n == 0 {
            break;
        }
        done += n;
        if n < want {
            break;
        }
    }
    Ok(done)
}

/// `off` = u64::MAX appends. Returns bytes written.
pub fn write(ino: u64, off: u64, data: &[u8]) -> Result<usize, i64> {
    let mut done = 0;
    for chunk in data.chunks(fs::MAX_BYTES) {
        let at = if off == u64::MAX { u64::MAX } else { off + done as u64 };
        let r = check(ipc::Message::new(fs::WRITE).word(ino).word(at).bytes(chunk).call(FSD))?;
        done += r.word(0) as usize;
    }
    Ok(done)
}

pub fn truncate(ino: u64, size: u64) -> Result<(), i64> {
    check(ipc::Message::new(fs::TRUNCATE).word(ino).word(size).call(FSD)).map(|_| ())
}

pub fn mkdir(path: &str) -> Result<(), i64> {
    check(ipc::Message::new(fs::MKDIR).bytes(path.as_bytes()).call(FSD)).map(|_| ())
}

pub fn unlink(path: &str, rmdir: bool) -> Result<(), i64> {
    check(ipc::Message::new(fs::UNLINK).word(rmdir as u64).bytes(path.as_bytes()).call(FSD)).map(|_| ())
}

pub fn rename(from: &str, to: &str) -> Result<(), i64> {
    let both = alloc::format!("{from}\0{to}");
    check(ipc::Message::new(fs::RENAME).bytes(both.as_bytes()).call(FSD)).map(|_| ())
}

/// Every entry of a directory: (is_dir, size, name).
pub fn readdir(path: &str) -> Result<Vec<(bool, u64, String)>, i64> {
    let mut out = Vec::new();
    loop {
        let r = check(ipc::Message::new(fs::READDIR).word(out.len() as u64).bytes(path.as_bytes()).call(FSD))?;
        let (count, total) = (r.word(0), r.word(1));
        let mut b = [0u8; fs::MAX_BYTES];
        let n = r.bytes_at(2, &mut b);
        for e in b[..n].split(|&c| c == 0).filter(|e| !e.is_empty()) {
            let line = core::str::from_utf8(e).unwrap_or("f 0 ?");
            let mut parts = line.splitn(3, ' ');
            let kind = parts.next().unwrap_or("f");
            let size = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let name = String::from(parts.next().unwrap_or("?"));
            out.push((kind == "d", size, name));
        }
        if count == 0 || out.len() as u64 >= total {
            return Ok(out);
        }
    }
}
