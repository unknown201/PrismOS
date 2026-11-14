//! The GPU from a user program: `gpud`'s client protocol (`prism_abi::gpu`, stage G5).
//! VRAM allocation, frames shared with the card, copy-engine transfers, kernels from the
//! ramdisk's cubins, and launch lists that run a whole sequence of kernels in one request.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, gpu, slots};
use prism_rt::{cap, ipc, mem};

pub const GPUD: CapSlot = slots::ARG7;

/// One kernel launch for a launch list.
#[derive(Clone)]
pub struct Launch {
    pub kernel: u32,
    pub grid: [u32; 3],
    pub block: [u32; 3],
    pub params: Vec<u64>,
    /// `gpu::LAUNCH_NO_WAIT`, `gpu::LAUNCH_KEEP_CACHES`.
    pub flags: u32,
}

impl Launch {
    pub fn new(kernel: u32, grid: [u32; 3], block: [u32; 3], params: &[u64]) -> Launch {
        Launch { kernel, grid, block, params: params.to_vec(), flags: 0 }
    }
}

/// A frame of system memory mapped in this process and, through `Gpu::map`, in the GPU.
pub struct Frame {
    pub cap: CapSlot,
    pub va: u64,
    pub pages: u64,
    pub gpu_va: u64,
}

impl Frame {
    #[allow(clippy::mut_from_ref)] // shared with the card by design
    pub fn bytes(&self) -> &mut [u8] {
        // SAFETY: pages writable pages mapped at va for the life of the frame; the card may
        // write it too, so callers read after a completed launch.
        unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, (self.pages * 4096) as usize) }
    }
}

pub struct Gpu {
    list: Option<Frame>,
}

fn errtext(r: &ipc::Reply) -> String {
    let mut b = [0u8; 256];
    let n = r.bytes_at(0, &mut b);
    String::from(core::str::from_utf8(&b[..n]).unwrap_or("?"))
}

fn call(m: ipc::Message<'static>) -> Result<ipc::Reply, String> {
    let r = m.call(GPUD).map_err(|e| alloc::format!("gpud: {e:?}"))?;
    if r.label() != 0 {
        return Err(errtext(&r));
    }
    Ok(r)
}

impl Default for Gpu {
    fn default() -> Self {
        Self::new()
    }
}

impl Gpu {
    pub fn new() -> Gpu {
        Gpu { list: None }
    }

    /// A frame of `bytes` (rounded to pages), zeroed, mapped here but not yet on the GPU.
    pub fn frame(bytes: u64) -> Result<Frame, String> {
        let pages = bytes.div_ceil(4096).max(1);
        let (cap, va) = mem::alloc_mapped(pages).map_err(|e| alloc::format!("alloc {pages} pages: {e:?}"))?;
        Ok(Frame { cap, va, pages, gpu_va: 0 })
    }

    /// `bytes` of VRAM: the GPU virtual address.
    pub fn alloc(&self, bytes: u64) -> Result<u64, String> {
        Ok(call(ipc::Message::new(gpu::MEM_ALLOC).word(bytes))?.word(0))
    }

    /// Map a frame into the GPU; kernels can then read and write it at `frame.gpu_va`.
    pub fn map(&self, frame: &mut Frame) -> Result<u64, String> {
        let r = call(ipc::Message::new(gpu::MEM_MAP).cap(frame.cap))?;
        frame.gpu_va = r.word(0);
        Ok(frame.gpu_va)
    }

    /// Copy `bytes` from byte `off` of the frame into VRAM at `dst`; returns microseconds.
    pub fn upload(&self, dst: u64, frame: &Frame, off: u64, bytes: u64) -> Result<u64, String> {
        Ok(call(ipc::Message::new(gpu::MEM_UPLOAD).word(dst).word(bytes).word(off).cap(frame.cap))?.word(0))
    }

    pub fn download(&self, src: u64, frame: &Frame, bytes: u64) -> Result<u64, String> {
        Ok(call(ipc::Message::new(gpu::MEM_DOWNLOAD).word(src).word(bytes).cap(frame.cap))?.word(0))
    }

    /// Load `function` from the ramdisk's `cuda/<cubin>.cubin`: (kernel index, registers).
    pub fn kernel(&self, cubin: &str, function: &str) -> Result<(u32, u32), String> {
        let name = alloc::format!("{cubin}:{function}");
        let r = call(ipc::Message::new(gpu::KERNEL_LOAD).bytes(name.as_bytes()))?;
        Ok((r.word(0) as u32, r.word(1) as u32))
    }

    /// Run the launches in order and wait; returns microseconds.
    pub fn launch(&mut self, list: &[Launch]) -> Result<u64, String> {
        let needed = (list.len() * gpu::LAUNCH_ENTRY) as u64;
        if self.list.as_ref().is_none_or(|f| f.pages * 4096 < needed) {
            self.list = Some(Gpu::frame(needed.max(4096))?);
        }
        let f = self.list.as_ref().unwrap();
        let b = f.bytes();
        for (i, l) in list.iter().enumerate() {
            let e = &mut b[i * gpu::LAUNCH_ENTRY..(i + 1) * gpu::LAUNCH_ENTRY];
            e.fill(0);
            e[0..4].copy_from_slice(&l.kernel.to_le_bytes());
            for d in 0..3 {
                e[4 + d * 4..8 + d * 4].copy_from_slice(&l.grid[d].to_le_bytes());
                e[16 + d * 4..20 + d * 4].copy_from_slice(&l.block[d].to_le_bytes());
            }
            let n = l.params.len().min(gpu::LAUNCH_MAX_PARAMS);
            e[28..32].copy_from_slice(&(n as u32 | l.flags).to_le_bytes());
            for (p, v) in l.params.iter().take(n).enumerate() {
                e[32 + p * 8..40 + p * 8].copy_from_slice(&v.to_le_bytes());
            }
        }
        Ok(call(ipc::Message::new(gpu::LAUNCH_LIST).word(list.len() as u64).cap(f.cap))?.word(0))
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        let _ = mem::unmap_from(0, self.va, self.pages);
        let _ = cap::delete(self.cap);
    }
}

/// Keep `Rights` in scope for callers mapping frames read-only elsewhere.
pub const _RIGHTS: Rights = Rights::READ;
