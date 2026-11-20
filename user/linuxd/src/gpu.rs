//! Authorized GPU buffer access. Privileged driver authority stays inside linuxd;
//! each process binds lazily to an opaque, process-owned buffer context.
use crate::{linux::*, task::Task};
use alloc::sync::Arc;
use prism_abi::{CapSlot, auth, gpu::buffer as p, linux::gpu_buffer as api};
use prism_rt::{cap, ipc, mem};

struct Permit {
    endpoint: CapSlot,
    owner: u32,
}
impl Drop for Permit {
    fn drop(&mut self) {
        let _ = cap::delete(self.endpoint);
    }
}

struct Client(CapSlot);
impl Drop for Client {
    fn drop(&mut self) {
        let _ = ipc::Message::new(p::CLOSE).call(self.0);
        let _ = cap::delete(self.0);
    }
}

pub struct Access {
    permit: Arc<Permit>,
    client: Option<Client>,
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
    /// Takes ownership of procd's transferred endpoint: a permit badged with the program's
    /// principal (gpud binds for that principal alone, whatever linuxd says). It is never
    /// mapped into a guest. `owner` is only to check gpud's answer against.
    pub fn authorized(endpoint: CapSlot, owner: u64) -> Self {
        Self {
            permit: Arc::new(Permit {
                endpoint,
                owner: auth::principal_of(owner),
            }),
            client: None,
        }
    }

    pub fn fork(&self) -> Self {
        Self {
            permit: self.permit.clone(),
            client: None,
        }
    }

    pub fn reset(&mut self) {
        self.client = None;
    }

    fn endpoint(&mut self, process: CapSlot) -> Result<CapSlot, i64> {
        if self.client.is_none() {
            let reply = call(
                self.permit.endpoint,
                ipc::Message::new(p::BIND)
                    .word(0)
                    .cap(process),
            )?;
            let endpoint = reply.caps().first().copied().ok_or(EIO)?;
            self.client = Some(Client(endpoint));
        }
        Ok(self.client.as_ref().unwrap().0)
    }
}

struct Staging {
    frame: CapSlot,
    address: u64,
}
const STAGING_BYTES: usize = 64 << 10;
impl Staging {
    fn new() -> Result<Self, i64> {
        let (frame, address) =
            mem::alloc_mapped(STAGING_BYTES as u64 / 4096).map_err(|_| ENOMEM)?;
        Ok(Self { frame, address })
    }
    fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: this object's frame is mapped writable for its entire lifetime.
        unsafe { core::slice::from_raw_parts_mut(self.address as *mut u8, STAGING_BYTES) }
    }
}
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = mem::unmap_from(0, self.address, STAGING_BYTES as u64 / 4096);
        let _ = cap::delete(self.frame);
    }
}

pub fn syscall(t: &mut Task, a: [u64; 6]) -> Result<i64, i64> {
    let access = t.gpu.as_mut().ok_or(EACCES)?;
    if a[0] == api::RESET {
        access.reset();
        return Ok(0);
    }
    if !matches!(
        a[0],
        api::INFO | api::ALLOC | api::FREE | api::UPLOAD | api::DOWNLOAD
    ) {
        return Err(ENOSYS);
    }
    // Validate guest output before binding a context or changing device state.
    if a[0] == api::INFO {
        if a[2] < api::INFO_BYTES as u64 {
            return Err(EINVAL);
        }
        t.mm.output_slice(a[1], api::INFO_BYTES as u64)?;
    }
    let endpoint = access.endpoint(t.process)?;
    match a[0] {
        api::INFO => {
            let reply = call(endpoint, ipc::Message::new(p::INFO))?;
            if reply.word(0) != p::VERSION || reply.word(2) != access.permit.owner as u64 {
                return Err(EIO);
            }
            let out = t.mm.output_slice(a[1], api::INFO_BYTES as u64)?;
            for (i, word) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                word.copy_from_slice(&reply.word(i).to_le_bytes());
            }
            Ok(0)
        }
        api::ALLOC => {
            let handle = call(endpoint, ipc::Message::new(p::ALLOC).word(a[1]))?.word(0);
            if handle == 0 || handle > i64::MAX as u64 {
                let _ = call(endpoint, ipc::Message::new(p::FREE).word(handle));
                return Err(EIO);
            }
            Ok(handle as i64)
        }
        api::FREE => {
            call(endpoint, ipc::Message::new(p::FREE).word(a[1]))?;
            Ok(0)
        }
        api::UPLOAD | api::DOWNLOAD => {
            let (handle, offset, pointer, len) = (a[1], a[2], a[3], a[4]);
            if len > p::MAX_TRANSFER || offset.checked_add(len).is_none() {
                return Err(EINVAL);
            }
            let download = a[0] == api::DOWNLOAD;
            if download {
                t.mm.output_slice(pointer, len)?;
            } else {
                t.mm.slice(pointer, len)?;
            }
            call(
                endpoint,
                ipc::Message::new(p::CHECK_RANGE)
                    .word(handle)
                    .word(offset)
                    .word(len),
            )?;
            if len == 0 {
                return Ok(0);
            }
            let mut staging = Staging::new()?;
            let label = if download { p::DOWNLOAD } else { p::UPLOAD };
            let mut at = 0;
            while at < len {
                let bytes = (len - at).min(STAGING_BYTES as u64);
                if !download {
                    staging.bytes()[..bytes as usize]
                        .copy_from_slice(t.mm.slice(pointer + at, bytes)?);
                }
                call(
                    endpoint,
                    ipc::Message::new(label)
                        .word(handle)
                        .word(offset + at)
                        .word(bytes)
                        .word(0)
                        .cap(staging.frame),
                )?;
                if download {
                    t.mm.output_slice(pointer + at, bytes)?
                        .copy_from_slice(&staging.bytes()[..bytes as usize]);
                }
                at += bytes;
            }
            Ok(len as i64)
        }
        _ => Err(ENOSYS),
    }
}
