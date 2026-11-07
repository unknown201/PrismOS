//! PrismOS extension, not a Linux CUDA/NVIDIA device ABI. Kept independent of
//! runtime dependencies so the freestanding C ABI library uses these same constants.
pub const SYSCALL: u64 = 0x5052_4700;
pub const INFO: u64 = 0; // args: output address, output capacity (>= INFO_BYTES)
pub const ALLOC: u64 = 1; // args: byte count; returns opaque handle
pub const FREE: u64 = 2; // args: handle
pub const UPLOAD: u64 = 3; // args: handle, buffer offset, user address, length
pub const DOWNLOAD: u64 = 4; // same argument layout
pub const RESET: u64 = 5; // revoke this process's handles; retain permission
/// Eight little-endian u64 words: version, device count, principal, live
/// principal bytes, principal limit, pool limit, health, context generation.
pub const INFO_BYTES: usize = 64;
