//! Freestanding ELF shared library for the implemented PrismOS buffer API.
#![no_std]

#[path = "../../crates/prism-abi/src/linux/gpu_buffer.rs"]
mod api;

#[repr(C)]
pub struct Info {
    pub version: u64,
    pub devices: u64,
    pub principal: u64,
    pub principal_bytes: u64,
    pub principal_limit: u64,
    pub pool_limit: u64,
    pub healthy: u64,
    pub generation: u64,
}
const _: () = assert!(core::mem::size_of::<Info>() == api::INFO_BYTES);

#[inline(always)]
fn call(op: u64, a: u64, b: u64, c: u64, d: u64) -> i64 {
    let result: i64;
    // SAFETY: syscall arguments are scalar values. linuxd validates user pointers
    // and authority; syscall clobbers rcx/r11 and may access caller memory.
    unsafe {
        core::arch::asm!("syscall", inlateout("rax") api::SYSCALL as i64 => result,
            in("rdi") op, in("rsi") a, in("rdx") b, in("r10") c, in("r8") d, in("r9") 0u64,
            lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    result
}

#[unsafe(no_mangle)]
pub extern "C" fn prism_gpu_info(output: *mut Info, capacity: u64) -> i64 {
    call(api::INFO, output as u64, capacity, 0, 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn prism_gpu_alloc(bytes: u64) -> i64 {
    call(api::ALLOC, bytes, 0, 0, 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn prism_gpu_free(handle: u64) -> i64 {
    call(api::FREE, handle, 0, 0, 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn prism_gpu_upload(handle: u64, offset: u64, source: *const u8, bytes: u64) -> i64 {
    call(api::UPLOAD, handle, offset, source as u64, bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn prism_gpu_download(
    handle: u64,
    offset: u64,
    destination: *mut u8,
    bytes: u64,
) -> i64 {
    call(api::DOWNLOAD, handle, offset, destination as u64, bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn prism_gpu_reset() -> i64 {
    call(api::RESET, 0, 0, 0, 0)
}
