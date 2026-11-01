//! The node's shared file system from the `llm` program: the model cache under `/models`.
//! Bulk transfers use frames (`fs::READ_FRAME`, `fs::WRITE_FRAME`).

use alloc::string::String;

use prism_abi::{CapSlot, fs, slots};
use prism_rt::ipc;

const FSD: CapSlot = slots::ARG6;

fn errtext(r: &ipc::Reply) -> String {
    let mut b = [0u8; 128];
    let n = r.bytes_at(0, &mut b);
    String::from(core::str::from_utf8(&b[..n]).unwrap_or("?"))
}

fn call(m: ipc::Message<'static>) -> Result<ipc::Reply, String> {
    let r = m.call(FSD).map_err(|e| alloc::format!("fsd: {e:?}"))?;
    if r.label() != 0 {
        return Err(alloc::format!("fs: {} (errno {})", errtext(&r), r.label()));
    }
    Ok(r)
}

/// (is a file, size) if `path` exists.
pub fn stat(path: &str) -> Option<(bool, u64)> {
    let r = ipc::Message::new(fs::STAT).bytes(path.as_bytes()).call(FSD).ok()?;
    if r.label() != 0 {
        return None;
    }
    Some((r.word(0) == fs::KIND_FILE, r.word(1)))
}

pub fn mkdir(path: &str) {
    let _ = ipc::Message::new(fs::MKDIR).bytes(path.as_bytes()).call(FSD);
}

/// Open (creating and truncating when `create`); the inode number.
pub fn open(path: &str, create: bool) -> Result<u64, String> {
    let flags = if create { fs::OPEN_CREATE | fs::OPEN_TRUNC } else { 0 };
    Ok(call(ipc::Message::new(fs::OPEN).word(flags).bytes(path.as_bytes()))?.word(0))
}

/// Up to `len` bytes from `off` into the frame at `frame_off`; 0 at the end of the file.
pub fn read_frame(ino: u64, off: u64, len: usize, frame: CapSlot, frame_off: usize) -> Result<usize, String> {
    Ok(call(ipc::Message::new(fs::READ_FRAME).word(ino).word(off).word(len as u64).word(frame_off as u64).cap(frame))?.word(0) as usize)
}

pub fn write_frame(ino: u64, off: u64, len: usize, frame: CapSlot) -> Result<(), String> {
    call(ipc::Message::new(fs::WRITE_FRAME).word(ino).word(off).word(len as u64).cap(frame))?;
    Ok(())
}

pub fn rename(from: &str, to: &str) -> Result<(), String> {
    let s = alloc::format!("{from}\0{to}");
    call(ipc::Message::new(fs::RENAME).bytes(s.as_bytes()))?;
    Ok(())
}

pub fn unlink(path: &str) {
    let _ = ipc::Message::new(fs::UNLINK).word(0).bytes(path.as_bytes()).call(FSD);
}
