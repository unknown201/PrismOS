//! `libprism_crt.a`: the Rust part of a native C program (docs/proposals/2026-11-29-native-node.md,
//! M0). The linker (`ld.lld`, driven by `cargo xtask build`) puts it below the program's
//! own objects; it brings the entry point the kernel enters, the runtime (heap, panic
//! handler) and the libc's bottom half, `__prism_call`.
//!
//! Start-up today: the heap, then `main(argc, argv, envp)` with the words of the command
//! line and an empty environment, then the program's end with `main`'s result. When musl's
//! upper half is linked (M1) this becomes a call of its `__libc_start_main`.
//!
//! No floating-point value crosses between this library and C: Rust for this target is
//! soft-float, C is compiled with SSE.
#![no_std]

use core::ffi::{c_char, c_int};

unsafe extern "C" {
    /// The C program.
    fn main(argc: c_int, argv: *const *const u8, envp: *const *const u8) -> c_int;
    /// The program's name for `argv[0]`: the build defines it per program (libc/crt/name.c).
    static __prism_program: [c_char; 0];
}

prism_rt::entry!(start);

fn start(_arg: u64) {
    // SAFETY: a NUL-terminated string the build linked in.
    let name = unsafe { core::ffi::CStr::from_ptr(__prism_program.as_ptr()) }.to_str().unwrap_or("program");
    let (argc, argv) = prism_posix::argv(name);
    // The NULL that ends argv is also an empty environment.
    // SAFETY: argv has argc pointers and a NULL after them; `main` is the program's.
    let status = unsafe { main(argc, argv, argv.add(argc as usize)) };
    prism_posix::exit(status)
}
