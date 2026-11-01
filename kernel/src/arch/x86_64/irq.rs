//! User-space interrupt delivery: a vector is bound to a `Notification` and the I/O APIC
//! routes the GSI to it. On interrupt the kernel masks the pin, acknowledges the local
//! APIC and signals the notification; the driver services the device and calls `IrqAck`,
//! which unmasks the pin. A still-asserted level line then fires again at once.

use alloc::sync::Arc;

use spin::Mutex;

use super::apic;
use super::idt::{VECTOR_USER_BASE, VECTOR_USER_END};
use crate::obj::Notification;

struct Binding {
    /// None for MSI: nothing to mask or unmask.
    gsi: Option<u8>,
    ntf: Arc<Notification>,
    bits: u64,
}

const SLOTS: usize = (VECTOR_USER_END - VECTOR_USER_BASE) as usize;

static BINDINGS: Mutex<[Option<Binding>; SLOTS]> = Mutex::new([const { None }; SLOTS]);

/// Bind `gsi` to `ntf`; returns the vector used.
pub fn bind(gsi: u8, ntf: Arc<Notification>, bits: u64) -> Option<u8> {
    let mut b = BINDINGS.lock();
    let idx = b.iter().position(|s| s.is_none())?;
    b[idx] = Some(Binding { gsi: Some(gsi), ntf, bits });
    let vector = VECTOR_USER_BASE + idx as u8;
    apic::route_gsi(gsi, vector);
    Some(vector)
}

/// Allocate a vector for a message-signalled interrupt. Returns (vector, MSI address,
/// MSI data) for the driver to program into the device's MSI/MSI-X table.
pub fn bind_msi(ntf: Arc<Notification>, bits: u64) -> Option<(u8, u32, u32)> {
    let mut b = BINDINGS.lock();
    let idx = b.iter().position(|s| s.is_none())?;
    b[idx] = Some(Binding { gsi: None, ntf, bits });
    let vector = VECTOR_USER_BASE + idx as u8;
    let addr = 0xFEE0_0000 | (apic::bsp_id() << 12);
    Some((vector, addr, vector as u32))
}

pub fn unbind(vector: u8) {
    let mut b = BINDINGS.lock();
    let idx = (vector - VECTOR_USER_BASE) as usize;
    if let Some(Binding { gsi: Some(gsi), .. }) = b[idx].take() {
        // A restarted driver (init replaces a service in place) binds the line before the
        // old instance is destroyed: the line now belongs to the newer binding.
        let still_bound = b.iter().flatten().any(|x| x.gsi == Some(gsi));
        if !still_bound {
            apic::mask_gsi(gsi);
        }
    }
}

/// Driver finished servicing: let the line interrupt again.
pub fn ack(vector: u8) {
    let b = BINDINGS.lock();
    let idx = (vector - VECTOR_USER_BASE) as usize;
    if let Some(Binding { gsi: Some(gsi), .. }) = &b[idx] {
        apic::unmask_gsi(*gsi);
    }
}

pub fn on_user_irq(vector: u8) {
    let idx = (vector - VECTOR_USER_BASE) as usize;
    let target = {
        let b = BINDINGS.lock();
        b[idx].as_ref().map(|x| (x.gsi, x.ntf.clone(), x.bits))
    };
    match target {
        Some((gsi, ntf, bits)) => {
            if let Some(gsi) = gsi {
                apic::mask_gsi(gsi);
            }
            crate::ipc::notification_signal(&ntf, bits);
        }
        None => crate::kprintln!("irq: unbound vector {vector}"),
    }
}
