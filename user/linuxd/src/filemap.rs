//! Shared mappings of mounted store files. Stable 64 KiB extents are shared by
//! inode across supervised processes. Reads/writes through Linux fds use the same
//! bytes; msync/fsync and final unmap write back through retained store authority.
use alloc::{sync::Arc, vec::Vec};
use crate::{linux::*, mm::{Mm, SharedFrame}, remote::MappedFile};
use spin::Mutex;

const CHUNK: u64 = 64 << 10;
const BUDGET: u64 = 128 << 20;
struct Chunk { offset: u64, frame: Arc<SharedFrame> }
struct File { ino: u64, file: MappedFile, chunks: Vec<Chunk> }
static FILES: Mutex<Vec<File>> = Mutex::new(Vec::new());

pub fn map(mm: &mut Mm, ino: u64, writable: bool, address: Option<u64>, offset: u64, length: u64, prot: u32) -> Result<u64, i64> {
    if !offset.is_multiple_of(4096) { return Err(EINVAL); }
    let length = length.checked_add(4095).ok_or(EINVAL)? & !4095;
    if length == 0 { return Err(EINVAL); }
    // Check the current caller, even when another principal already mapped it.
    let handle = MappedFile::open(ino, writable)?;
    let size = handle.size()?;
    let rounded_size = size.checked_add(4095).ok_or(EINVAL)? & !4095;
    if offset.checked_add(length).is_none_or(|end| end > rounded_size) { return Err(EINVAL); }
    let mut files = FILES.lock();
    let index = match files.iter().position(|f| f.ino == ino) {
        Some(index) => {
            if writable && !files[index].file.writable { files[index].file = handle; }
            index
        }
        None => { files.push(File { ino, file: handle, chunks: Vec::new() }); files.len() - 1 }
    };
    // Prepare every extent before replacing any existing guest mapping.
    let mut used = files.iter().map(|f| f.chunks.len() as u64 * CHUNK).sum::<u64>();
    let file = &mut files[index];
    let first = offset / CHUNK * CHUNK;
    let end = offset + length;
    let mut at = first;
    while at < end {
        if !file.chunks.iter().any(|c| c.offset == at) {
            if used + CHUNK > BUDGET { return Err(ENOMEM); }
            let frame = Arc::new(SharedFrame::new_for(CHUNK, crate::mm::SHARED_FILEMAP)?);
            let want = size.saturating_sub(at).min(CHUNK) as usize;
            let mut bytes = alloc::vec![0u8; want];
            let mut got = 0;
            while got < want {
                let count = file.file.read(at + got as u64, &mut bytes[got..])?;
                if count == 0 { return Err(EIO); }
                got += count;
            }
            frame.write(0, &bytes);
            file.chunks.push(Chunk { offset: at, frame });
            used += CHUNK;
        }
        at += CHUNK;
    }
    let start = mm.shared_range(address, length)?;
    let mut at = offset;
    while at < end {
        let chunk = file.chunks.iter().find(|c| c.offset == at / CHUNK * CHUNK).unwrap();
        let within = at - chunk.offset;
        let count = (CHUNK - within).min(end - at);
        let result = if writable { mm.map_shared(start + at - offset, &chunk.frame, within, count, prot) }
            else { mm.map_readonly_file(start + at - offset, &chunk.frame, within, count, prot) };
        if let Err(error) = result { mm.unmap(start, length); return Err(error); }
        at += count;
    }
    Ok(start)
}

pub fn overlay_read(ino: u64, offset: u64, out: &mut [u8]) {
    let files = FILES.lock();
    let Some(file) = files.iter().find(|f| f.ino == ino) else { return };
    let end = offset.saturating_add(out.len() as u64);
    for chunk in &file.chunks {
        let first = offset.max(chunk.offset);
        let last = end.min(chunk.offset + CHUNK);
        if first < last { chunk.frame.read(first - chunk.offset, &mut out[(first - offset) as usize..(last - offset) as usize]); }
    }
}

pub fn overlay_write(ino: u64, offset: u64, data: &[u8]) {
    let files = FILES.lock();
    let Some(file) = files.iter().find(|f| f.ino == ino) else { return };
    let end = offset.saturating_add(data.len() as u64);
    for chunk in &file.chunks {
        let first = offset.max(chunk.offset);
        let last = end.min(chunk.offset + CHUNK);
        if first < last { chunk.frame.write(first - chunk.offset, &data[(first - offset) as usize..(last - offset) as usize]); }
    }
}

fn flush(file: &File, only: Option<&[u64]>) -> Result<(), i64> {
    if !file.file.writable { return Ok(()); }
    let size = file.file.size()?;
    let mut bytes = alloc::vec![0u8; CHUNK as usize];
    for chunk in &file.chunks {
        if only.is_some_and(|ids| !ids.contains(&chunk.frame.id())) { continue; }
        let count = size.saturating_sub(chunk.offset).min(CHUNK) as usize;
        if count == 0 { continue; }
        chunk.frame.read(0, &mut bytes[..count]);
        file.file.write(chunk.offset, &bytes[..count])?;
    }
    Ok(())
}

pub fn flush_inode(ino: u64) -> Result<(), i64> {
    if let Some(file) = FILES.lock().iter().find(|f| f.ino == ino) { flush(file, None)?; }
    Ok(())
}
pub fn sync(mm: &mut Mm, address: u64, length: u64, flags: u64) -> Result<i64, i64> {
    if !address.is_multiple_of(4096) || flags & !7 != 0 || flags & 5 == 5 { return Err(EINVAL); }
    if !mm.check(address, length) { return Err(ENOMEM); }
    let ids = mm.shared_ids(address, length);
    for file in FILES.lock().iter() { flush(file, Some(&ids))?; }
    Ok(0)
}
/// Before the store file `ino` is resized to `new_size`. Growing a mapped file is fine
/// (SQLite grows its `-shm` file while region 0 stays mapped): the extents past the old
/// end hold zeros, as the store's new bytes do. Shrinking under a mapped extent would
/// need SIGBUS delivery, so it is refused.
pub fn before_truncate(ino: u64, new_size: u64) -> Result<(), i64> {
    let mut files = FILES.lock();
    let Some(index) = files.iter().position(|f| f.ino == ino) else { return Ok(()) };
    let old = files[index].file.size()?;
    let mapped = files[index].chunks.iter().any(|c| c.frame.mapped());
    if new_size < old && files[index].chunks.iter().any(|c| c.frame.mapped() && c.offset + CHUNK > new_size) {
        return Err(EBUSY);
    }
    flush(&files[index], None)?;
    if !mapped {
        files.remove(index);
    }
    Ok(())
}
/// Retain failed writeback so neither dirty bytes nor authority are silently lost.
pub fn collect() {
    FILES.lock().retain(|file| {
        if file.chunks.iter().any(|c| c.frame.mapped()) { return true; }
        match flush(file, None) {
            Ok(()) => false,
            Err(error) => { prism_rt::dprintln!("linuxd: shared file writeback failed: errno {error}"); true }
        }
    });
}
