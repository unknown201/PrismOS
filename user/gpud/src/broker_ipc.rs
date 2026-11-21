//! Capability transport for the restricted buffer broker. Privileged legacy GPU
//! clients retain their existing interface; scoped endpoints can never call it.

use crate::{
    Gpu,
    broker::{Backend, Broker, Error},
    chan::Addr,
    chan::Rm,
    dma::Dma,
    gsp::Gsp,
};
use alloc::vec::Vec;
use prism_abi::{CapSlot, ObjectKind, Rights, gpu::buffer as p};
use prism_rt::{cap, dprintln, ipc, mem, thread};

pub struct Service {
    core: Broker,
    // A timed-out DMA may still access memory. Pin it until device recovery/reboot.
    quarantine: Vec<CapSlot>,
    zero_quarantine: Vec<Dma>,
    lanes: Vec<Option<Rm>>,
}
impl Default for Service {
    fn default() -> Self {
        Self {
            core: Broker::default(),
            quarantine: Vec::new(),
            zero_quarantine: Vec::new(),
            lanes: (0..crate::handles::PRIVATE_SPACES).map(|_| None).collect(),
        }
    }
}

fn channel<'a>(
    gpu: &'a mut Gpu,
    lanes: &'a mut [Option<Rm>],
    space: u32,
) -> Result<(&'a mut Gsp, &'a mut Rm), Error> {
    crate::ensure_channel(gpu);
    let (Some(gsp), Some(native)) = (gpu.gsp.as_mut(), gpu.rm.as_mut()) else {
        return Err(Error::Fault);
    };
    let slot = lanes.get_mut(space as usize).ok_or(Error::Invalid)?;
    if slot.is_none() {
        match native.private_context(gsp, space) {
            Ok(context) => *slot = Some(context),
            Err(e) => {
                dprintln!("gpud: private context {space}: {e}");
                native.dma_residency.poison();
                return Err(Error::Fault);
            }
        }
    }
    let context = slot.as_mut().unwrap();
    if !context.healthy() || !native.healthy() {
        return Err(Error::Fault);
    }
    Ok((gsp, context))
}

struct Hardware<'a> {
    gpu: &'a mut Gpu,
    quarantine: &'a mut Vec<Dma>,
    lanes: &'a mut [Option<Rm>],
}
impl Backend for Hardware<'_> {
    fn allocate(&mut self, space: u32, bytes: u64) -> Result<u64, Error> {
        let (gsp, rm) = channel(self.gpu, self.lanes, space)?;
        if bytes > rm.vram.available() {
            return Err(Error::Quota);
        }
        // Address-space or VRAM exhaustion is a refusal, not a DMA fault: it must not
        // poison the broker for every later caller.
        rm.vram_mapped(gsp, bytes).map(|(va, _)| va).map_err(|e| {
            dprintln!("gpud: buffer allocate: {e}");
            Error::Quota
        })
    }

    fn zero(&mut self, space: u32, address: u64, bytes: u64) -> Result<(), Error> {
        let staging = Dma::alloc(bytes.min(1 << 20) as usize).map_err(|_| Error::Quota)?;
        staging.as_mut().fill(0);
        let (gsp, rm) = channel(self.gpu, self.lanes, space)?;
        let mut at = 0;
        while at < bytes {
            let count = (bytes - at).min(staging.len as u64);
            if let Err(e) = rm.copy(gsp, Addr::Phys(staging.pa), Addr::Virt(address + at), count) {
                dprintln!("gpud: buffer scrub: {e}");
                self.quarantine.push(staging);
                return Err(Error::Fault);
            }
            at += count;
        }
        Ok(())
    }
}

impl Service {
    pub fn reap(&mut self) {
        for process in self
            .core
            .reap(|p| thread::process_info(p).is_ok_and(|(threads, _)| threads != 0))
        {
            let _ = cap::delete(process);
        }
    }

    /// The broker's: every BIND, and every request on a buffer context or a permit. A
    /// `gpu` program's raw capability (`p::RAW`) and the unbadged one ask the device itself.
    pub fn handles(msg: &ipc::Reply) -> bool {
        msg.label() == p::BIND || (msg.badge() != 0 && msg.badge() & p::RAW == 0)
    }

    /// The returned capability is copied in the reply, then deleted by the server.
    pub fn dispatch(
        &mut self,
        mut gpu: Option<&mut Gpu>,
        endpoint: CapSlot,
        msg: &ipc::Reply,
    ) -> (ipc::Message<'static>, Option<CapSlot>) {
        self.reap();
        if gpu
            .as_ref()
            .and_then(|g| g.rm.as_ref())
            .is_some_and(|rm| !rm.healthy())
            || self.lanes.iter().flatten().any(|rm| !rm.healthy())
        {
            self.core.poison();
        }
        let context = msg.badge();
        let caps = msg.caps().to_vec();
        let mut retained = false;
        let mut handed = None;
        let result = (|| {
            // BIND comes on a permit (procd's for a Linux program or a `gpu-buffer`
            // component) or a `gpu` program's raw capability, both badged with the program:
            // the owner is the badge's principal, whatever the request names. The unbadged
            // endpoint (detectd) and buffer contexts do not bind.
            let permit = context & p::PERMIT != 0;
            let raw = context & p::RAW != 0;
            if context == 0 || msg.label() == p::BIND && !permit && !raw {
                return Err(Error::Access);
            }
            if permit || raw {
                if msg.label() != p::BIND {
                    return Err(Error::Access);
                }
                if caps.len() != 1 {
                    return Err(Error::Invalid);
                }
                let owner = prism_abi::auth::principal_of(context & !(p::PERMIT | p::RAW));
                if !thread::process_info(caps[0]).is_ok_and(|(threads, _)| threads != 0) {
                    return Err(Error::Invalid);
                }
                let id = self.core.bind(owner, caps[0])?;
                match cap::mint(0, endpoint, 0, Rights::SEND | Rights::GRANT, id) {
                    Ok(client) => {
                        retained = true;
                        handed = Some(client);
                        return Ok(ipc::Message::new(0).cap(client));
                    }
                    Err(_) => {
                        let _ = self.core.close(id);
                        return Err(Error::Fault);
                    }
                }
            }
            let owner = self.core.owner(context)?;
            let space = self.core.space(context)?;
            let transfer = matches!(msg.label(), p::UPLOAD | p::DOWNLOAD);
            if caps.len() != usize::from(transfer) {
                return Err(Error::Invalid);
            }
            match msg.label() {
                p::INFO => Ok(ipc::Message::new(0)
                    .word(p::VERSION)
                    .word(gpu.is_some() as u64)
                    .word(owner as u64)
                    .word(self.core.usage(owner))
                    .word(self.core.limits().0)
                    .word(self.core.limits().1)
                    .word(self.core.healthy() as u64)
                    .word(context)),
                p::CHECK_RANGE => {
                    self.core
                        .range(context, msg.word(0), msg.word(1), msg.word(2))?;
                    Ok(ipc::Message::new(0))
                }
                p::ALLOC => {
                    let g = gpu.as_deref_mut().ok_or(Error::NoDevice)?;
                    let bytes = msg.word(0);
                    let handle = self.core.allocate(
                        context,
                        bytes,
                        &mut Hardware {
                            gpu: g,
                            quarantine: &mut self.zero_quarantine,
                            lanes: &mut self.lanes,
                        },
                    )?;
                    // `bytes` was read before the reply is built: the reply reuses the
                    // request's buffer.
                    Ok(ipc::Message::new(0).word(handle).word(bytes))
                }
                p::FREE => {
                    self.core.release(context, msg.word(0))?;
                    Ok(ipc::Message::new(0))
                }
                p::CLOSE => {
                    let process = self.core.close(context)?;
                    let _ = cap::delete(process);
                    Ok(ipc::Message::new(0))
                }
                p::UPLOAD | p::DOWNLOAD => {
                    let (offset, len, host_offset) = (msg.word(1), msg.word(2), msg.word(3));
                    if len > p::MAX_TRANSFER {
                        return Err(Error::Invalid);
                    }
                    let address = self.core.range(context, msg.word(0), offset, len)?;
                    let (kind, rights) = cap::identify(caps[0]).map_err(|_| Error::Invalid)?;
                    if kind != ObjectKind::Frame {
                        return Err(Error::Invalid);
                    }
                    let required = if msg.label() == p::UPLOAD {
                        Rights::READ
                    } else {
                        Rights::WRITE
                    };
                    if !rights.contains(required) {
                        return Err(Error::Access);
                    }
                    let (physical, pages) = mem::frame_info(caps[0]).map_err(|_| Error::Invalid)?;
                    let frame_len = pages.checked_mul(4096).ok_or(Error::Invalid)?;
                    if host_offset
                        .checked_add(len)
                        .is_none_or(|end| end > frame_len)
                    {
                        return Err(Error::Invalid);
                    }
                    if len == 0 {
                        return Ok(ipc::Message::new(0).word(0));
                    }
                    let g = gpu.as_deref_mut().ok_or(Error::NoDevice)?;
                    let (gsp, rm) = channel(g, &mut self.lanes, space)?;
                    let host = Addr::Phys(physical.checked_add(host_offset).ok_or(Error::Invalid)?);
                    let (src, dst) = if msg.label() == p::UPLOAD {
                        (host, Addr::Virt(address))
                    } else {
                        (Addr::Virt(address), host)
                    };
                    match rm.copy(gsp, src, dst, len) {
                        Ok(us) => Ok(ipc::Message::new(0).word(us)),
                        Err(e) => {
                            dprintln!("gpud: buffer transfer: {e}");
                            self.core.poison();
                            self.quarantine.push(caps[0]);
                            retained = true;
                            Err(Error::Fault)
                        }
                    }
                }
                _ => Err(Error::Access),
            }
        })();
        if !retained {
            for c in caps {
                let _ = cap::delete(c);
            }
        }
        (
            result.unwrap_or_else(|e| ipc::Message::new(e.errno()).bytes(e.text().as_bytes())),
            handed,
        )
    }
}
