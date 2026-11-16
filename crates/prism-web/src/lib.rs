#![no_std]
extern crate alloc;
pub mod http;
pub mod json;
pub mod route;
pub mod proxy;
pub mod assertion;
pub mod login;
pub mod x509;
#[cfg(feature = "runtime")]
pub mod tls;
#[cfg(feature = "runtime")]
pub mod https;
#[cfg(feature = "runtime")]
pub mod certs;
#[cfg(feature = "runtime")]
pub mod acme;
#[cfg(feature = "runtime")]
pub mod entropy;
#[cfg(feature = "runtime")]
mod context {
    use core::sync::atomic::{AtomicU32, Ordering};
    static NET: AtomicU32 = AtomicU32::new(0);
    static STORE: AtomicU32 = AtomicU32::new(0);
    static FABRIC: AtomicU32 = AtomicU32::new(0);
    pub fn init(net: u32, store: u32, fabric: u32) {
        NET.store(net, Ordering::Relaxed); STORE.store(store, Ordering::Relaxed); FABRIC.store(fabric, Ordering::Relaxed);
    }
    pub fn netd() -> u32 { NET.load(Ordering::Relaxed) }
    pub fn store() -> u32 { STORE.load(Ordering::Relaxed) }
    pub fn fabric() -> u32 { FABRIC.load(Ordering::Relaxed) }
}
#[cfg(feature = "runtime")]
pub use context::{init, netd};
