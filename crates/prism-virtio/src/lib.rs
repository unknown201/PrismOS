//! virtio 1.0 ("modern") over PCI for PrismOS user-space drivers: device discovery, BAR
//! mapping through `DeviceMemory`, MSI-X, feature negotiation and split virtqueues with
//! descriptor chains. `netd` and `blkd` build on this.

#![no_std]

extern crate alloc;

pub mod pci;
pub mod queue;
pub mod transport;

pub use queue::{Buf, DmaBuf, Virtqueue};
pub use transport::Transport;

pub const VIRTIO_VENDOR: u16 = 0x1AF4;
/// virtio-net: transitional and modern ids.
pub const NET_IDS: [u16; 2] = [0x1000, 0x1041];
/// virtio-blk: transitional and modern ids.
pub const BLK_IDS: [u16; 2] = [0x1001, 0x1042];
pub const F_VERSION_1: u64 = 1 << 32;
