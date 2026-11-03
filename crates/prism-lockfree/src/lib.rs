//! Lock-free building blocks for the PrismOS kernel (SMP proposal, 2026-11-02).
//!
//! The kernel's model: every CPU owns its state (run queues, the objects homed on it) and is
//! the only one that touches it, with interrupts off, so that state needs no lock. CPUs talk
//! by messages: another CPU pushes work onto the owner's [`Inbox`] and the owner takes it on
//! its next kernel entry. What two CPUs do share is here, and none of it waits for another
//! CPU: an inbox push is one atomic swap, a pop never blocks, a frame claim is a
//! compare-and-swap on one bitmap word.
//!
//! `no_std` with `alloc`; tested on the host with real threads (`cargo test -p
//! prism-lockfree`).

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod bitmap;
mod inbox;
mod owned;

pub use bitmap::AtomicBitmap;
pub use inbox::Inbox;
pub use owned::Owned;
