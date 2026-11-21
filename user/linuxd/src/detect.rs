//! Authorized object detection for Linux programs (docs/frigate-gpu.md): a frame in, the
//! model's output out, through `detectd`. The endpoint stays inside linuxd; a program
//! holds no GPU address, kernel or capability, only this system call, and only when its
//! manifest asked for `gpu-detect` and its owner may use it.
use crate::{linux::*, task::Task};
use alloc::sync::Arc;
use prism_abi::{CapSlot, detect as p, linux::gpu_detect as api};
use prism_rt::{cap, ipc, mem};

struct Permit(CapSlot);
impl Drop for Permit {
    fn drop(&mut self) {
        let _ = cap::delete(self.0);
    }
}

/// The frame a process's requests travel in: the input, then the output from `output_at`.
struct Shared {
    frame: CapSlot,
    address: u64,
    pages: u64,
    input: usize,
    output_at: usize,
    output: usize,
}
impl Drop for Shared {
    fn drop(&mut self) {
        let _ = mem::unmap_from(0, self.address, self.pages);
        let _ = cap::delete(self.frame);
    }
}

/// A stream the process decodes on the card: the parser that makes its access units the
/// records gpud decodes (audit F8: the camera's bytes are parsed here, in the program's own
/// linuxd, never in gpud), and the frame the records go in and the pictures come back in.
struct Decode {
    session: u64,
    stream: prism_h264::client::Stream,
    frame: Option<DecodeFrame>,
}

/// A decode's frame: the record at its start, the picture from `picture_at`.
struct DecodeFrame {
    frame: CapSlot,
    address: u64,
    pages: u64,
    picture_at: usize,
}
impl Drop for DecodeFrame {
    fn drop(&mut self) {
        let _ = mem::unmap_from(0, self.address, self.pages);
        let _ = cap::delete(self.frame);
    }
}

/// The frame pictures another program left are fetched in (`api::PICTURE_GET`).
struct Fetch {
    frame: CapSlot,
    address: u64,
    pages: u64,
}
impl Drop for Fetch {
    fn drop(&mut self) {
        let _ = mem::unmap_from(0, self.address, self.pages);
        let _ = cap::delete(self.frame);
    }
}

pub struct Access {
    permit: Arc<Permit>,
    shared: Option<Shared>,
    decodes: alloc::vec::Vec<Decode>,
    fetch: Option<Fetch>,
}
impl Drop for Access {
    fn drop(&mut self) {
        // A process that ends leaves no session behind on the card.
        for d in &self.decodes {
            let _ = ipc::Message::new(p::DECODE_CLOSE).word(d.session).call(self.permit.0);
        }
    }
}

fn call(endpoint: CapSlot, message: ipc::Message<'static>) -> Result<ipc::Reply, i64> {
    let reply = message.call(endpoint).map_err(|_| EIO)?;
    match reply.label() {
        0 => Ok(reply),
        e if e <= 4095 => Err(e as i64),
        _ => Err(EIO),
    }
}

impl Access {
    /// Takes ownership of procd's transferred endpoint. It is never mapped into a guest.
    pub fn authorized(endpoint: CapSlot) -> Self {
        Self { permit: Arc::new(Permit(endpoint)), shared: None, decodes: alloc::vec::Vec::new(), fetch: None }
    }

    /// A child may detect too; its frames travel in a frame of its own, and the streams
    /// its parent decodes stay the parent's.
    pub fn fork(&self) -> Self {
        Self { permit: self.permit.clone(), shared: None, decodes: alloc::vec::Vec::new(), fetch: None }
    }
}

pub fn syscall(t: &mut Task, a: [u64; 6]) -> Result<i64, i64> {
    let access = t.detect.as_mut().ok_or(EACCES)?;
    match a[0] {
        api::INFO => {
            if a[2] < api::INFO_BYTES as u64 {
                return Err(EINVAL);
            }
            t.mm.output_slice(a[1], api::INFO_BYTES as u64)?;
            let reply = call(access.permit.0, ipc::Message::new(p::INFO))?;
            if reply.word(0) != p::VERSION {
                return Err(EIO);
            }
            // Version, input bytes, then the input's and the output's shapes: the place of
            // the output in linuxd's frame is not the program's business.
            let words = [reply.word(0), reply.word(1), reply.word(3), reply.word(4), reply.word(5), reply.word(6), reply.word(7), reply.word(8), reply.word(9), reply.word(10), reply.word(11)];
            let out = t.mm.output_slice(a[1], api::INFO_BYTES as u64)?;
            for (word, value) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
                *word = value.to_le_bytes();
            }
            Ok(0)
        }
        api::RUN => {
            let (input, input_len, output, output_len) = (a[1], a[2], a[3], a[4]);
            if access.shared.is_none() {
                let reply = call(access.permit.0, ipc::Message::new(p::INFO))?;
                let (inp, at, out) = (reply.word(1) as usize, reply.word(2) as usize, reply.word(3) as usize);
                if reply.word(0) != p::VERSION || inp == 0 || out == 0 || at < inp || at.checked_add(out).is_none_or(|end| end > p::MAX_FRAME) {
                    return Err(EIO);
                }
                let pages = ((at + out) as u64).div_ceil(4096);
                let (frame, address) = mem::alloc_mapped(pages).map_err(|_| ENOMEM)?;
                access.shared = Some(Shared { frame, address, pages, input: inp, output_at: at, output: out });
            }
            let s = access.shared.as_ref().unwrap();
            if input_len != s.input as u64 || output_len != s.output as u64 {
                return Err(EINVAL);
            }
            t.mm.output_slice(output, output_len)?;
            // SAFETY: the frame is mapped writable at `address` for the life of `Shared`,
            // and both ranges were checked against its size when it was made.
            let bytes = unsafe { core::slice::from_raw_parts_mut(s.address as *mut u8, s.output_at + s.output) };
            bytes[..s.input].copy_from_slice(t.mm.slice(input, input_len)?);
            let reply = call(access.permit.0, ipc::Message::new(p::DETECT).cap(s.frame))?;
            t.mm.output_slice(output, output_len)?.copy_from_slice(&bytes[s.output_at..]);
            Ok(reply.word(0).min(i64::MAX as u64) as i64)
        }
        api::DECODE_OPEN => {
            if access.decodes.len() >= api::DECODE_MAX_SESSIONS {
                return Err(EMFILE);
            }
            let session = call(access.permit.0, ipc::Message::new(p::DECODE_OPEN))?.word(0);
            if session == 0 || session > i64::MAX as u64 {
                return Err(EIO);
            }
            // The frame comes with the first picture, which says how large it has to be.
            access.decodes.push(Decode { session, stream: prism_h264::client::Stream::new(), frame: None });
            Ok(session as i64)
        }
        api::DECODE => {
            let (session, unit, unit_len, picture, size) = (a[1], a[2], a[3] as usize, a[4], a[5]);
            let (width, height) = ((size >> 16) as usize & 0xFFFF, size as usize & 0xFFFF);
            let wanted = picture != 0;
            if unit_len == 0 || unit_len > api::DECODE_MAX_UNIT || (wanted && (width == 0 || height == 0 || width % 2 != 0 || height % 2 != 0)) {
                return Err(EINVAL);
            }
            let picture_len = if wanted { width * height * 3 / 2 } else { 0 };
            let d = access.decodes.iter_mut().find(|d| d.session == session).ok_or(EBADF)?;
            if wanted {
                t.mm.output_slice(picture, picture_len as u64)?;
            }
            // The unit is parsed here, into the record gpud checks and decodes. A unit with no
            // picture, or before the stream's first IDR picture, is not sent.
            let record = match d.stream.unit(t.mm.slice(unit, unit_len as u64)?) {
                Ok(Some(record)) => record,
                Ok(None) => return Ok(0),
                Err(_) => {
                    d.stream.failed();
                    return Err(EIO);
                }
            };
            let record_len = record.len();
            if d.frame.as_ref().is_none_or(|f| record_len > f.picture_at || f.picture_at + picture_len > f.pages as usize * 4096) {
                // Room for records twice this one's size (key pictures are the large ones).
                let picture_at = (record_len * 2).clamp(512 << 10, api::DECODE_MAX_UNIT * 2).div_ceil(4096) * 4096;
                let pages = ((picture_at + picture_len.max(1)) as u64).div_ceil(4096);
                d.frame = None;
                let (frame, address) = mem::alloc_mapped(pages).map_err(|_| ENOMEM)?;
                d.frame = Some(DecodeFrame { frame, address, pages, picture_at });
            }
            let f = d.frame.as_ref().unwrap();
            // SAFETY: the frame is mapped writable at `address` for the life of the
            // `DecodeFrame`, and both ranges were checked against its size above.
            let bytes = unsafe { core::slice::from_raw_parts_mut(f.address as *mut u8, f.pages as usize * 4096) };
            record.write(&mut bytes[..f.picture_at]).ok_or(EIO)?;
            let request = ipc::Message::new(p::DECODE).word(session).word(record_len as u64).word(f.picture_at as u64).word(width as u64).word(height as u64).word(wanted as u64).cap(f.frame);
            let reply = match call(access.permit.0, request) {
                Ok(reply) => reply,
                Err(e) => {
                    // What follows cannot refer to this picture: wait for the next IDR.
                    d.stream.failed();
                    return Err(e);
                }
            };
            if reply.word(0) == 0 {
                return Ok(0);
            }
            if !wanted || (reply.word(4) as usize, reply.word(5) as usize) != (width, height) {
                return Ok(1);
            }
            t.mm.output_slice(picture, picture_len as u64)?.copy_from_slice(&bytes[f.picture_at..f.picture_at + picture_len]);
            Ok(2)
        }
        api::PICTURE_GET => {
            let (name, name_len, has, picture, picture_len) = (a[1], a[2], a[3], a[4], a[5] as usize);
            if name_len == 0 || name_len > p::PICTURE_NAME_MAX as u64 || picture_len == 0 || picture_len > p::PICTURE_MAX_BYTES {
                return Err(EINVAL);
            }
            let mut text = [0u8; p::PICTURE_NAME_MAX];
            let text = &mut text[..name_len as usize];
            text.copy_from_slice(t.mm.slice(name, name_len)?);
            t.mm.output_slice(picture, picture_len as u64)?;
            let pages = (picture_len as u64).div_ceil(4096);
            if access.fetch.as_ref().is_none_or(|f| f.pages < pages) {
                let (frame, address) = mem::alloc_mapped(pages).map_err(|_| ENOMEM)?;
                access.fetch = Some(Fetch { frame, address, pages });
            }
            let f = access.fetch.as_ref().unwrap();
            // The pictures are the program's owner's: detectd knows whose from the badge
            // procd put on this capability (nothing here can say otherwise).
            let reply = call(access.permit.0, ipc::Message::new(p::PICTURE_GET).word(0).word(has).word(picture_len as u64).bytes(text).cap(f.frame))?;
            let (sequence, written, width, height) = (reply.word(0), reply.word(1), reply.word(2) as usize, reply.word(3) as usize);
            if sequence == 0 || sequence == has {
                return Ok(0);
            }
            if written == 0 || width * height * 3 / 2 != picture_len {
                return Err(EMSGSIZE);
            }
            // SAFETY: the frame is mapped at `address` for the life of the `Fetch` and
            // holds at least `picture_len` bytes.
            let bytes = unsafe { core::slice::from_raw_parts(f.address as *const u8, picture_len) };
            t.mm.output_slice(picture, picture_len as u64)?.copy_from_slice(bytes);
            Ok(sequence.min(i64::MAX as u64) as i64)
        }
        api::DECODE_CLOSE => {
            let i = access.decodes.iter().position(|d| d.session == a[1]).ok_or(EBADF)?;
            let d = access.decodes.swap_remove(i);
            let _ = ipc::Message::new(p::DECODE_CLOSE).word(d.session).call(access.permit.0);
            Ok(0)
        }
        _ => Err(ENOSYS),
    }
}
