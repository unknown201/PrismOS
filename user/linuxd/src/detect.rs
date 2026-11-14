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

pub struct Access {
    permit: Arc<Permit>,
    shared: Option<Shared>,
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
        Self { permit: Arc::new(Permit(endpoint)), shared: None }
    }

    /// A child may detect too; its frames travel in a frame of its own.
    pub fn fork(&self) -> Self {
        Self { permit: self.permit.clone(), shared: None }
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
        _ => Err(ENOSYS),
    }
}
