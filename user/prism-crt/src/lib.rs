//! `libprism_crt.a`: the Rust part of a native C program (docs/proposals/2026-11-29-native-node.md,
//! M0 and M1). The linker (`ld.lld`, driven by `cargo xtask build`) puts it below the
//! program's own objects; it brings the entry point the kernel enters, the runtime (heap,
//! panic handler) and the libc's bottom half, `__prism_call`.
//!
//! Start-up: the heap, then what a Linux kernel leaves on a new program's stack, built
//! here: the argument count, the words of the command line, an empty environment and an
//! auxiliary vector (where the program's own headers are, for the C library's
//! thread-local storage; the page size; 16 random bytes). The C side takes it from there
//! (`__prism_start_c`: libc/crt/start_musl.c calls musl's `__libc_start_main`,
//! start_nolibc.c calls `main` itself).
//!
//! No floating-point value crosses between this library and C: Rust for this target is
//! soft-float, C is compiled with SSE.
#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::ffi::c_char;

unsafe extern "C" {
    /// The C side of the start: it does not return.
    fn __prism_start_c(block: *const usize);
    /// The program's name for `argv[0]`: the build defines it per program (libc/crt/name.c).
    static __prism_program: [c_char; 0];
    /// The ELF header of the program as loaded (the linker's symbol).
    static __ehdr_start: [u8; 64];
}

const AT_NULL: usize = 0;
const AT_PHDR: usize = 3;
const AT_PHENT: usize = 4;
const AT_PHNUM: usize = 5;
const AT_PAGESZ: usize = 6;
const AT_RANDOM: usize = 25;

prism_rt::entry!(start);

fn start(_arg: u64) {
    // SAFETY: a NUL-terminated string the build linked in.
    let name = unsafe { core::ffi::CStr::from_ptr(__prism_program.as_ptr()) }.to_str().unwrap_or("program");
    let (argc, argv) = prism_posix::argv(name);
    let mut block: Vec<usize> = Vec::with_capacity(argc as usize + 16);
    block.push(argc as usize);
    // SAFETY: argv has argc pointers and a NULL after them.
    block.extend((0..=argc as usize).map(|i| unsafe { *argv.add(i) } as usize));
    // The environment: a spawned program's from its parent, otherwise empty (it will
    // come from the manifest).
    block.extend(prism_posix::environ().into_iter().map(|p| p as usize));
    block.push(0);
    // SAFETY: the program's own ELF header, mapped with its first segment.
    let header = unsafe { &*core::ptr::addr_of!(__ehdr_start) };
    let (phoff, phentsize, phnum) = (u64::from_le_bytes(header[32..40].try_into().unwrap()), u16::from_le_bytes([header[54], header[55]]), u16::from_le_bytes([header[56], header[57]]));
    let random: &'static mut [u8; 16] = alloc::boxed::Box::leak(alloc::boxed::Box::new([0u8; 16]));
    prism_posix::random(random);
    block.extend([AT_PHDR, header.as_ptr() as usize + phoff as usize, AT_PHENT, phentsize as usize, AT_PHNUM, phnum as usize, AT_PAGESZ, 4096, AT_RANDOM, random.as_ptr() as usize, AT_NULL, 0]);
    let block = block.leak();
    // From here on a fault is a signal (SIGSEGV and the like), not the thread's end.
    prism_posix::signal::init();
    // SAFETY: the block is laid out as the C side reads it and lives for the program.
    unsafe { __prism_start_c(block.as_ptr()) };
    prism_posix::exit(127)
}
