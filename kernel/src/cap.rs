//! Capabilities: unforgeable references to kernel objects with rights and a badge, stored
//! in a per-process table indexed by slot (spec Section 3.1).

use alloc::sync::Arc;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Error, ObjectKind, Rights};

use crate::obj::{Endpoint, FrameObj, Interrupt, IoPortRange, MemoryPool, Notification, Process, Thread};

#[derive(Clone)]
pub enum Object {
    Process(Arc<Process>),
    Thread(Arc<Thread>),
    MemoryPool(Arc<MemoryPool>),
    Frame(Arc<FrameObj>),
    IoPort(Arc<IoPortRange>),
    Endpoint(Arc<Endpoint>),
    Notification(Arc<Notification>),
    Interrupt(Arc<Interrupt>),
    IrqControl,
}

impl Object {
    pub fn kind(&self) -> ObjectKind {
        match self {
            Object::Process(_) => ObjectKind::Process,
            Object::Thread(_) => ObjectKind::Thread,
            Object::MemoryPool(_) => ObjectKind::MemoryPool,
            Object::Frame(f) if f.device => ObjectKind::DeviceMemory,
            Object::Frame(_) => ObjectKind::Frame,
            Object::IoPort(_) => ObjectKind::IoPort,
            Object::Endpoint(_) => ObjectKind::Endpoint,
            Object::Notification(_) => ObjectKind::Notification,
            Object::Interrupt(_) => ObjectKind::Interrupt,
            Object::IrqControl => ObjectKind::IrqControl,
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

pub const MAX_SLOTS: usize = 4096;

pub struct CapTable {
    slots: Vec<Option<Capability>>,
}

impl Default for CapTable {
    fn default() -> Self {
        Self::new()
    }
}

impl CapTable {
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(64);
        slots.push(None); // slot 0 is CAP_NULL
        CapTable { slots }
    }

    pub fn get(&self, slot: CapSlot) -> Result<&Capability, Error> {
        self.slots
            .get(slot as usize)
            .and_then(|s| s.as_ref())
            .ok_or(Error::InvalidCap)
    }

    /// Insert at a specific slot (must be empty) or, with `slot == 0`, at any free slot.
    pub fn insert(&mut self, slot: CapSlot, cap: Capability) -> Result<CapSlot, Error> {
        if slot == 0 {
            if let Some(i) = self.slots.iter().skip(1).position(|s| s.is_none()) {
                let i = i + 1;
                self.slots[i] = Some(cap);
                return Ok(i as CapSlot);
            }
            if self.slots.len() >= MAX_SLOTS {
                return Err(Error::OutOfSlots);
            }
            self.slots.push(Some(cap));
            return Ok((self.slots.len() - 1) as CapSlot);
        }
        let i = slot as usize;
        if i >= MAX_SLOTS {
            return Err(Error::OutOfSlots);
        }
        if i >= self.slots.len() {
            self.slots.resize_with(i + 1, || None);
        }
        if self.slots[i].is_some() {
            return Err(Error::Busy);
        }
        self.slots[i] = Some(cap);
        Ok(slot)
    }

    pub fn remove(&mut self, slot: CapSlot) -> Result<Capability, Error> {
        if slot == 0 {
            return Err(Error::InvalidCap);
        }
        self.slots
            .get_mut(slot as usize)
            .and_then(|s| s.take())
            .ok_or(Error::InvalidCap)
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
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
}
