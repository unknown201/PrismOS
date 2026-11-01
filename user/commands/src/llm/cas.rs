//! The node's object store through `pkgd`: models are objects tagged `model`, streamed in
//! chunk by chunk as they download and found again by name.

use alloc::string::String;

use prism_abi::{CapSlot, pkg, slots};
use prism_rt::ipc;

const PKGD: CapSlot = slots::ARG4;

fn errtext(r: &ipc::Reply) -> String {
    let mut b = [0u8; 200];
    let n = r.bytes_at(0, &mut b);
    String::from(core::str::from_utf8(&b[..n]).unwrap_or("?"))
}

fn call(m: ipc::Message<'static>) -> Result<ipc::Reply, String> {
    let r = m.call(PKGD).map_err(|e| alloc::format!("pkgd: {e:?}"))?;
    if r.label() != 0 {
        return Err(alloc::format!("store: {}", errtext(&r)));
    }
    Ok(r)
}

/// An object by ref name or digest prefix: (digest, size, path in the file system).
pub fn get(what: &str) -> Option<(String, u64, String)> {
    let r = call(ipc::Message::new(pkg::CAS_GET).bytes(what.as_bytes())).ok()?;
    let mut b = [0u8; 400];
    let n = r.bytes_at(1, &mut b);
    let mut parts = b[..n].split(|&c| c == 0);
    let digest = String::from(core::str::from_utf8(parts.next()?).ok()?);
    let path = String::from(core::str::from_utf8(parts.next()?).ok()?);
    Some((digest, r.word(0), path))
}

/// Start storing a new object named `name` (version `-`) with `tags`, linked at
/// `/models/<name>`; the transfer id.
pub fn put_begin(name: &str, tags: &str) -> Result<u64, String> {
    let s = alloc::format!("{name} - {tags} /models/{name}");
    Ok(call(ipc::Message::new(pkg::CAS_PUT_BEGIN).bytes(s.as_bytes()))?.word(0))
}

/// Append the first `len` bytes of `frame` to the transfer.
pub fn put_chunk(id: u64, frame: CapSlot, len: usize) -> Result<(), String> {
    call(ipc::Message::new(pkg::CAS_PUT_CHUNK).word(id).word(len as u64).cap(frame))?;
    Ok(())
}

/// Finish the transfer: (digest, size, already present).
pub fn put_end(id: u64) -> Result<(String, u64, bool), String> {
    let r = call(ipc::Message::new(pkg::CAS_PUT_END).word(id))?;
    let mut b = [0u8; 80];
    let n = r.bytes_at(2, &mut b);
    Ok((String::from(core::str::from_utf8(&b[..n]).unwrap_or("?")), r.word(0), r.word(1) != 0))
}

pub fn put_abort(id: u64) {
    let _ = ipc::Message::new(pkg::CAS_PUT_ABORT).word(id).call(PKGD);
}

/// The store listing (`cas ls`), one object per line, fetched page by page.
pub fn list() -> Result<String, String> {
    let mut text = String::new();
    loop {
        let r = call(ipc::Message::new(pkg::CAS).word(text.len() as u64).bytes(b"ls"))?;
        let total = r.word(0) as usize;
        let mut b = [0u8; 936];
        let n = r.bytes_at(1, &mut b);
        text.push_str(core::str::from_utf8(&b[..n]).unwrap_or(""));
        if n == 0 || text.len() >= total {
            break;
        }
    }
    Ok(text)
}
