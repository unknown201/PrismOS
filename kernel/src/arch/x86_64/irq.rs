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
    gsi: u8,
    ntf: Arc<Notification>,
    bits: u64,
}

const SLOTS: usize = (VECTOR_USER_END - VECTOR_USER_BASE) as usize;

static BINDINGS: Mutex<[Option<Binding>; SLOTS]> = Mutex::new([const { None }; SLOTS]);

/// Bind `gsi` to `ntf`; returns the vector used.
pub fn bind(gsi: u8, ntf: Arc<Notification>, bits: u64) -> Option<u8> {
    let mut b = BINDINGS.lock();
    let idx = b.iter().position(|s| s.is_none())?;
    b[idx] = Some(Binding { gsi, ntf, bits });
    let vector = VECTOR_USER_BASE + idx as u8;
    apic::route_gsi(gsi, vector);
    Some(vector)
}

pub fn unbind(vector: u8) {
    let mut b = BINDINGS.lock();
    let idx = (vector - VECTOR_USER_BASE) as usize;
    if let Some(bd) = b[idx].take() {
        apic::mask_gsi(bd.gsi);
    }
}

/// Driver finished servicing: let the line interrupt again.
pub fn ack(vector: u8) {
    let b = BINDINGS.lock();
    let idx = (vector - VECTOR_USER_BASE) as usize;
    if let Some(bd) = &b[idx] {
        apic::unmask_gsi(bd.gsi);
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
            apic::mask_gsi(gsi);
            crate::ipc::notification_signal(&ntf, bits);
        }
        None => crate::kprintln!("irq: unbound vector {vector}"),
    }
}
