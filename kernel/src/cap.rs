//! Capabilities: unforgeable references to kernel objects with rights and a badge, stored
//! in a per-process table indexed by slot (spec Section 3.1).

use alloc::sync::Arc;
mod slots;

use prism_abi::{CapSlot, Error, ObjectKind, Rights};

use crate::mm::anon::AnonMem;
use crate::obj::{Endpoint, FrameObj, Interrupt, IoPortRange, MemoryPool, Notification, Process, Thread};

#[derive(Clone)]
pub enum Object {
    Process(Arc<Process>),
    Thread(Arc<Thread>),
    MemoryPool(Arc<MemoryPool>),
    Frame(Arc<FrameObj>),
    Anon(Arc<AnonMem>),
    IoPort(Arc<IoPortRange>),
    Endpoint(Arc<Endpoint>),
    Notification(Arc<Notification>),
    Interrupt(Arc<Interrupt>),
    IrqControl,
    /// Restart and power off (`Reboot`), apart from IRQ_CONTROL: the drivers hold that
    /// one, init alone this (review 3 H4 step 2).
    PowerControl,
}

impl Object {
    pub fn kind(&self) -> ObjectKind {
        match self {
            Object::Process(_) => ObjectKind::Process,
            Object::Thread(_) => ObjectKind::Thread,
            Object::MemoryPool(_) => ObjectKind::MemoryPool,
            Object::Frame(f) if f.device => ObjectKind::DeviceMemory,
            Object::Frame(_) => ObjectKind::Frame,
            Object::Anon(_) => ObjectKind::AnonMem,
            Object::IoPort(_) => ObjectKind::IoPort,
            Object::Endpoint(_) => ObjectKind::Endpoint,
            Object::Notification(_) => ObjectKind::Notification,
            Object::Interrupt(_) => ObjectKind::Interrupt,
            Object::IrqControl => ObjectKind::IrqControl,
            Object::PowerControl => ObjectKind::PowerControl,
        }
    }
}

#[derive(Clone)]
pub struct Capability {
    pub object: Object,
    pub rights: Rights,
    pub badge: u64,
}

impl Capability {
    pub fn new(object: Object, rights: Rights) -> Self {
        Capability {
            object,
            rights,
            badge: 0,
        }
    }

    pub fn require(&self, rights: Rights) -> Result<(), Error> {
        if self.rights.contains(rights) { Ok(()) } else { Err(Error::NoRights) }
    }
}

// A Linux personality retains frames for all supervised processes. A single
// Frigate interpreter has over 2,200 VMAs before forking its workers. Storage
// grows on demand; ordinary processes retain the small initial allocation.
// linuxd holds a frame capability per populated chunk of every program's memory, and
// one per root file system file read from the store: with Frigate's five cameras that
// passed 65 536 and every new frame failed (ENOMEM, programs segfaulted; 2026-11-15).
// That many is linuxd's (its creator asks for it, `ProcCreate`); every other process has
// `DEFAULT_SLOTS`, so a process cannot make the kernel heap hold a million-slot table.
pub const MAX_SLOTS: usize = prism_abi::CAP_SLOTS_MAX as usize;
pub const DEFAULT_SLOTS: usize = prism_abi::CAP_SLOTS_DEFAULT as usize;

pub struct CapTable {
    slots: slots::Slots<Capability>,
    /// The budget its storage is charged to (its process's; D4), and how many frames of
    /// it the storage has cost so far.
    pool: Option<Arc<MemoryPool>>,
    charged: usize,
}

impl Drop for CapTable {
    fn drop(&mut self) {
        if let Some(p) = &self.pool {
            p.refund(self.charged);
        }
    }
}

impl Default for CapTable {
    fn default() -> Self {
        Self::new()
    }
}

impl CapTable {
    pub fn new() -> Self {
        Self::with_limit(DEFAULT_SLOTS)
    }

    /// A table of at most `limit` slots (at most `MAX_SLOTS`).
    pub fn with_limit(limit: usize) -> Self {
        Self::charged_to(limit, None)
    }

    /// A table whose storage, as it grows, is charged to `pool` (4 KiB at a time).
    pub fn charged_to(limit: usize, pool: Option<Arc<MemoryPool>>) -> Self {
        CapTable { slots: slots::Slots::new(limit.min(MAX_SLOTS), prism_abi::CAP_SLOT_REACH as usize), pool, charged: 0 }
    }

    /// The budget this table's storage is charged to.
    pub fn pool_charged(&self) -> Option<Arc<MemoryPool>> {
        self.pool.clone()
    }

    /// Charge the storage the table has grown to (false: the budget is spent).
    fn settle(&mut self) -> bool {
        let Some(pool) = &self.pool else { return true };
        let need = (self.slots.extent() * core::mem::size_of::<Option<Capability>>()).div_ceil(4096);
        if need <= self.charged {
            return true;
        }
        if !pool.charge(need - self.charged) {
            return false;
        }
        self.charged = need;
        true
    }

    /// The most slots this table may have.
    pub fn limit(&self) -> usize {
        self.slots.limit()
    }

    /// The highest slot ever used + 1 (migration exports slots below it).
    pub fn extent(&self) -> usize {
        self.slots.extent()
    }

    /// Room for every slot below `extent` (at most the limit), whatever the slots in use:
    /// a migrated table's slots are placed where they were.
    pub fn reserve(&mut self, extent: usize) -> Result<(), Error> {
        self.slots.reserve(extent).map_err(|_| Error::OutOfSlots)?;
        if !self.settle() {
            return Err(Error::OutOfMemory);
        }
        Ok(())
    }

    pub fn get(&self, slot: CapSlot) -> Result<&Capability, Error> {
        self.slots.get(slot as usize).ok_or(Error::InvalidCap)
    }

    /// Insert at a specific slot (must be empty) or, with `slot == 0`, at any free slot.
    pub fn insert(&mut self, slot: CapSlot, cap: Capability) -> Result<CapSlot, Error> {
        let slot = self.slots.insert(slot as usize, cap).map(|slot| slot as CapSlot).map_err(|error| match error {
            slots::Error::Full => Error::OutOfSlots,
            slots::Error::Busy => Error::Busy,
            slots::Error::Invalid => Error::InvalidCap,
            slots::Error::TooFar => Error::InvalidArgument,
        })?;
        // A table that grew past what its budget has paid for: the budget pays, or the
        // capability does not stay (D4).
        if !self.settle() {
            let _ = self.slots.remove(slot as usize);
            return Err(Error::OutOfMemory);
        }
        Ok(slot)
    }

    pub fn remove(&mut self, slot: CapSlot) -> Result<Capability, Error> {
        self.slots.remove(slot as usize).map_err(|_| Error::InvalidCap)
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Typed lookups used by the syscall layer.
macro_rules! lookup_fn {
    ($name:ident, $variant:ident, $ty:ty) => {
        pub fn $name(&self, slot: CapSlot, rights: Rights) -> Result<(Arc<$ty>, &Capability), Error> {
            let cap = self.get(slot)?;
            match &cap.object {
                Object::$variant(o) => {
                    cap.require(rights)?;
                    Ok((o.clone(), cap))
                }
                _ => Err(Error::WrongObjectType),
            }
        }
    };
}

impl CapTable {
    lookup_fn!(process, Process, Process);
    lookup_fn!(thread, Thread, Thread);
    lookup_fn!(pool, MemoryPool, MemoryPool);
    lookup_fn!(frame, Frame, FrameObj);
    lookup_fn!(anon, Anon, AnonMem);
    lookup_fn!(ioport, IoPort, IoPortRange);
    lookup_fn!(endpoint, Endpoint, Endpoint);
    lookup_fn!(notification, Notification, Notification);
    lookup_fn!(interrupt, Interrupt, Interrupt);

    pub fn irq_control(&self, slot: CapSlot) -> Result<(), Error> {
        match &self.get(slot)?.object {
            Object::IrqControl => Ok(()),
            _ => Err(Error::WrongObjectType),
        }
    }

    pub fn power_control(&self, slot: CapSlot) -> Result<(), Error> {
        match &self.get(slot)?.object {
            Object::PowerControl => Ok(()),
            _ => Err(Error::WrongObjectType),
        }
    }
}
