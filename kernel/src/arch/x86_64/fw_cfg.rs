//! QEMU's fw_cfg (selector 0x510, data 0x511): a file the host passed with
//! `-fw_cfg name=<name>,string=...`. The kernel reads it only for its own switches (such as
//! `opt/prism/devmem-scope`); init reads the rest. Only under a hypervisor: on bare metal
//! those ports belong to something else.

use alloc::vec::Vec;
use x86_64::instructions::port::Port;

/// The file `name`, at most `max` bytes, if the host passed one.
pub fn file(name: &str, max: usize) -> Option<Vec<u8>> {
    if core::arch::x86_64::__cpuid(1).ecx & (1 << 31) == 0 {
        return None;
    }
    // SAFETY: the fw_cfg ports under a hypervisor; only the boot CPU runs this, before any
    // program (init reads them later).
    let select = |key: u16| unsafe { Port::<u16>::new(0x510).write(key) };
    let read = |n: usize| -> Vec<u8> { (0..n).map(|_| unsafe { Port::<u8>::new(0x511).read() }).collect() };
    select(0);
    if read(4) != b"QEMU" {
        return None;
    }
    select(0x19);
    let count = u32::from_be_bytes(read(4).try_into().ok()?);
    for _ in 0..count.min(512) {
        let e = read(64);
        let size = u32::from_be_bytes(e[0..4].try_into().ok()?) as usize;
        let key = u16::from_be_bytes(e[4..6].try_into().ok()?);
        let end = e[8..].iter().position(|&b| b == 0).map_or(64, |i| 8 + i);
        if &e[8..end] == name.as_bytes() {
            select(key);
            return Some(read(size.min(max)));
        }
    }
    None
}
