//! Restricted GPU buffer ownership. No registers, GPU addresses or kernel submission
//! are exposed to clients. The retained VRAM pool is bounded and scrubbed on reuse.

use alloc::vec::Vec;
pub const MAX_CONTEXTS: u32 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Access,
    Invalid,
    Handle,
    Quota,
    NoDevice,
    Fault,
    Full,
}
impl Error {
    pub fn errno(self) -> u64 {
        match self {
            Self::Access => 13,
            Self::Invalid => 22,
            Self::Handle => 9,
            Self::Quota => 12,
            Self::NoDevice => 19,
            Self::Fault => 5,
            Self::Full => 28,
        }
    }
    pub fn text(self) -> &'static str {
        match self {
            Self::Access => "operation is not available to GPU buffer clients",
            Self::Invalid => "invalid GPU buffer range",
            Self::Handle => "unknown GPU context or buffer",
            Self::Quota => "GPU buffer quota exhausted",
            Self::NoDevice => "no GPU",
            Self::Fault => "GPU buffer broker requires device recovery",
            Self::Full => "GPU context limit reached",
        }
    }
}

pub trait Backend {
    fn allocate(&mut self, space: u32, bytes: u64) -> Result<u64, Error>;
    /// Must finish scrubbing before returning. On failure the caller quarantines VRAM.
    fn zero(&mut self, space: u32, address: u64, bytes: u64) -> Result<(), Error>;
}

struct Context {
    id: u64,
    owner: u32,
    process: u32,
    space: u32,
}
#[derive(Clone, Copy)]
struct Extent {
    address: u64,
    bytes: u64,
    space: u32,
}
struct Buffer {
    id: u64,
    context: u64,
    owner: u32,
    extent: Extent,
    len: u64,
}

pub struct Broker {
    contexts: Vec<Context>,
    buffers: Vec<Buffer>,
    free: Vec<Extent>,
    next_context: u64,
    next_buffer: u64,
    reserved: u64,
    owner_limit: u64,
    pool_limit: u64,
    poisoned: bool,
}

impl Default for Broker {
    fn default() -> Self {
        Self::new(256 << 20, 512 << 20)
    }
}

impl Broker {
    pub fn new(owner_limit: u64, pool_limit: u64) -> Self {
        Self {
            contexts: Vec::new(),
            buffers: Vec::new(),
            free: Vec::new(),
            next_context: 1,
            next_buffer: 1,
            reserved: 0,
            owner_limit,
            pool_limit,
            poisoned: false,
        }
    }

    pub fn bind(&mut self, owner: u32, process: u32) -> Result<u64, Error> {
        if self.contexts.len() >= MAX_CONTEXTS as usize
            || self.contexts.iter().filter(|c| c.owner == owner).count() >= 16
        {
            return Err(Error::Full);
        }
        let id = self.next_context;
        self.next_context = id.checked_add(1).ok_or(Error::Full)?;
        let space = (0..MAX_CONTEXTS)
            .find(|space| !self.contexts.iter().any(|c| c.space == *space))
            .ok_or(Error::Full)?;
        self.contexts.push(Context {
            id,
            owner,
            process,
            space,
        });
        Ok(id)
    }

    pub fn owner(&self, context: u64) -> Result<u32, Error> {
        self.contexts
            .iter()
            .find(|c| c.id == context)
            .map(|c| c.owner)
            .ok_or(Error::Handle)
    }

    pub fn space(&self, context: u64) -> Result<u32, Error> {
        self.contexts
            .iter()
            .find(|c| c.id == context)
            .map(|c| c.space)
            .ok_or(Error::Handle)
    }

    pub fn usage(&self, owner: u32) -> u64 {
        self.buffers
            .iter()
            .filter(|b| b.owner == owner)
            .map(|b| b.extent.bytes)
            .sum()
    }

    pub fn healthy(&self) -> bool {
        !self.poisoned
    }
    pub fn limits(&self) -> (u64, u64) {
        (self.owner_limit, self.pool_limit)
    }
    pub fn poison(&mut self) {
        self.poisoned = true;
        self.free.clear();
    }

    pub fn allocate(
        &mut self,
        context: u64,
        bytes: u64,
        backend: &mut impl Backend,
    ) -> Result<u64, Error> {
        let owner = self.owner(context)?;
        let space = self.space(context)?;
        if self.poisoned {
            return Err(Error::Fault);
        }
        let pages = bytes.checked_add(4095).ok_or(Error::Invalid)? & !4095;
        if pages == 0 {
            return Err(Error::Invalid);
        }
        if self
            .usage(owner)
            .checked_add(pages)
            .is_none_or(|n| n > self.owner_limit)
        {
            return Err(Error::Quota);
        }
        let id = self.next_buffer;
        let next = id.checked_add(1).ok_or(Error::Full)?;
        let extent = if let Some((i, _)) = self
            .free
            .iter()
            .enumerate()
            .filter(|(_, e)| e.space == space && e.bytes >= pages)
            .min_by_key(|(_, e)| e.bytes)
        {
            let available = self.free.remove(i);
            if available.bytes > pages {
                self.free.push(Extent {
                    address: available.address + pages,
                    bytes: available.bytes - pages,
                    space,
                });
            }
            Extent {
                address: available.address,
                bytes: pages,
                space,
            }
        } else {
            if self
                .reserved
                .checked_add(pages)
                .is_none_or(|n| n > self.pool_limit)
            {
                return Err(Error::Quota);
            }
            let address = match backend.allocate(space, pages) {
                Ok(address) => address,
                Err(e) => {
                    if e == Error::Fault {
                        self.poison();
                    }
                    return Err(e);
                }
            };
            if !address.is_multiple_of(4096) || address.checked_add(pages).is_none() {
                self.poison();
                return Err(Error::Fault);
            }
            self.reserved += pages;
            Extent {
                address,
                bytes: pages,
                space,
            }
        };
        if backend.zero(space, extent.address, extent.bytes).is_err() {
            self.poison();
            return Err(Error::Fault);
        }
        self.next_buffer = next;
        self.buffers.push(Buffer {
            id,
            context,
            owner,
            extent,
            len: bytes,
        });
        Ok(id)
    }

    /// GPU addresses stay inside gpud; callers must never return this value over IPC.
    pub fn range(&self, context: u64, buffer: u64, offset: u64, len: u64) -> Result<u64, Error> {
        self.owner(context)?;
        let b = self
            .buffers
            .iter()
            .find(|b| b.context == context && b.id == buffer)
            .ok_or(Error::Handle)?;
        if offset.checked_add(len).is_none_or(|end| end > b.len) {
            return Err(Error::Invalid);
        }
        if self.poisoned {
            return Err(Error::Fault);
        }
        b.extent.address.checked_add(offset).ok_or(Error::Invalid)
    }

    fn recycle(&mut self, extent: Extent) {
        if self.poisoned {
            return;
        }
        self.free.push(extent);
        self.free.sort_unstable_by_key(|e| (e.space, e.address));
        let mut i = 0;
        while i + 1 < self.free.len() {
            if self.free[i].space == self.free[i + 1].space
                && self.free[i].address.checked_add(self.free[i].bytes)
                    == Some(self.free[i + 1].address)
            {
                self.free[i].bytes += self.free.remove(i + 1).bytes;
            } else {
                i += 1;
            }
        }
    }

    pub fn release(&mut self, context: u64, buffer: u64) -> Result<(), Error> {
        self.owner(context)?;
        let i = self
            .buffers
            .iter()
            .position(|b| b.context == context && b.id == buffer)
            .ok_or(Error::Handle)?;
        let b = self.buffers.remove(i);
        self.recycle(b.extent);
        Ok(())
    }

    /// Returns the retained process capability for the transport to delete.
    pub fn close(&mut self, context: u64) -> Result<u32, Error> {
        let i = self
            .contexts
            .iter()
            .position(|c| c.id == context)
            .ok_or(Error::Handle)?;
        let c = self.contexts.remove(i);
        let mut i = 0;
        while i < self.buffers.len() {
            if self.buffers[i].context == context {
                let b = self.buffers.remove(i);
                self.recycle(b.extent);
            } else {
                i += 1;
            }
        }
        Ok(c.process)
    }

    pub fn reap(&mut self, mut alive: impl FnMut(u32) -> bool) -> Vec<u32> {
        let dead: Vec<u64> = self
            .contexts
            .iter()
            .filter(|c| !alive(c.process))
            .map(|c| c.id)
            .collect();
        dead.into_iter()
            .filter_map(|id| self.close(id).ok())
            .collect()
    }
}
