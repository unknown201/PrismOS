//! The machine's network card, whichever driver it takes: virtio-net (a guest) or an Intel
//! controller of the e1000e family (hardware, or QEMU's `-device e1000e`). The rest of the
//! service sees frames only.

use prism_abi::CapSlot;

use crate::{e1000, virtio};

pub enum Nic {
    Virtio(virtio::Nic),
    Intel(e1000::Nic),
}

macro_rules! each {
    ($self:expr, $n:ident => $e:expr) => {
        match $self {
            Nic::Virtio($n) => $e,
            Nic::Intel($n) => $e,
        }
    };
}

impl Nic {
    /// The first card a driver here takes. `irq_ntf` receives `irq_bits` on its interrupt.
    pub fn init(irq_ntf: CapSlot, irq_bits: u64) -> Option<Nic> {
        virtio::Nic::init(irq_ntf, irq_bits).map(Nic::Virtio).or_else(|| e1000::Nic::init(irq_ntf, irq_bits).map(Nic::Intel))
    }

    pub fn mac(&self) -> [u8; 6] {
        each!(self, n => n.mac)
    }

    pub fn irq_cap(&self) -> CapSlot {
        each!(self, n => n.irq_cap)
    }

    /// Take what the card's interrupt reported, before its rings are looked at.
    pub fn irq_clear(&mut self) {
        if let Nic::Intel(n) = self {
            n.irq_clear();
        }
    }

    pub fn rx_pop(&mut self) -> Option<(u16, &[u8])> {
        each!(self, n => n.rx_pop())
    }

    pub fn rx_buffer(&mut self, id: u16, len: usize) -> &[u8] {
        each!(self, n => n.rx_buffer(id, len))
    }

    pub fn rx_done(&mut self, id: u16) {
        each!(self, n => n.rx_done(id))
    }

    /// Tell the card of the frames queued and the receive buffers given back since the
    /// last flush (virtio: its notifications; the Intel driver writes its tail registers
    /// as it goes).
    pub fn flush(&mut self) {
        if let Nic::Virtio(n) = self {
            n.flush();
        }
    }

    pub fn tx_available(&mut self) -> bool {
        each!(self, n => n.tx_available())
    }

    pub fn tx_send(&mut self, len: usize, f: impl FnOnce(&mut [u8])) -> bool {
        each!(self, n => n.tx_send(len, f))
    }

    pub fn status(&self) -> u8 {
        each!(self, n => n.status())
    }
}
