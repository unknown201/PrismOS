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
//! The same code starts a dynamically linked program, as the entry point of the shared C
//! library (`libc.so`, "Dynamic linking" in the proposal): procd has loaded the program
//! at `PROGRAM_BASE` and the library at `LIBC_BASE` and starts the process here. The
//! auxiliary vector then names the program's headers and entry (read from its ELF header)
//! and the library's own base, and `__prism_start_c` is the library's (musl's dynamic
//! linker, libc/musl/ldso/prism_start.c), which ends by jumping to the program's `_start`
//! with the stack pointer at the block. That is why the block lies on the stack: what is
//! below it is the program's stack from then on.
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
    /// Copy `words` words at `block` to the top of the stack in use and call `f` with
    /// their new address; never returns.
    fn __prism_enter(block: *const usize, words: usize, f: unsafe extern "C" fn(*const usize), stack_top: usize) -> !;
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
const AT_BASE: usize = 7;
const AT_ENTRY: usize = 9;
const AT_UID: usize = 11;
const AT_EUID: usize = 12;
const AT_GID: usize = 13;
const AT_EGID: usize = 14;

core::arch::global_asm!(
    ".global __prism_enter",
    "__prism_enter:",
    // (The fourth argument: the top of the stack to run on, 0 for the one it is on.)
    "test rcx, rcx",
    "jz 2f",
    "mov rsp, rcx",
    "2:",
    "mov rcx, rsi",
    "lea rax, [rsi * 8]",
    "sub rsp, rax",
    "and rsp, -16",
    "mov rsi, rdi",
    "mov rdi, rsp",
    "mov r8, rsp",
    "cld",
    "rep movsq",
    "mov rdi, r8",
    "xor ebp, ebp",
    "call rdx",
    "ud2",
);
const AT_RANDOM: usize = 25;

/// What a C program's first thread runs on: 8 MiB, as a Linux program's by default.
const MAIN_STACK: usize = 8 << 20;

/// The top of a stack for `main`, or 0 to stay on the one procd made (256 KiB, which is
/// what a Rust program of the system needs; C programs assume megabytes: V8 alone takes
/// 984 KiB as given). Anonymous memory: a page costs memory when it is first touched. The
/// lowest page is never accessible, so running off the end is a fault, not a stray write.
fn main_stack() -> usize {
    const MMAP: i64 = 9;
    const MPROTECT: i64 = 10;
    const PROT_RW: i64 = 3;
    const MAP_PRIVATE_ANONYMOUS: i64 = 0x22;
    // SAFETY: calls of the C library's system layer with plain numbers.
    unsafe {
        let base = prism_posix::__prism_call(MMAP, 0, (MAIN_STACK + 4096) as i64, PROT_RW, MAP_PRIVATE_ANONYMOUS, -1, 0);
        if !(0..i64::MAX - (MAIN_STACK as i64 + 4096)).contains(&base) || base == 0 {
            return 0;
        }
        let _ = prism_posix::__prism_call(MPROTECT, base, 4096, 0, 0, 0, 0);
        base as usize + MAIN_STACK + 4096
    }
}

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
    // SAFETY: this object's own ELF header, mapped with its first segment.
    let own = unsafe { &*core::ptr::addr_of!(__ehdr_start) };
    // The program's header: this object's, unless this is the shared C library starting
    // a dynamically linked program, which procd put at its fixed base.
    let dynamic = own.as_ptr() as u64 == prism_abi::LIBC_BASE;
    // SAFETY: procd mapped the program's first segment, ELF header first, at that base.
    let header = if dynamic { unsafe { &*(prism_abi::PROGRAM_BASE as *const [u8; 64]) } } else { own };
    let (phoff, phentsize, phnum) = (u64::from_le_bytes(header[32..40].try_into().unwrap()), u16::from_le_bytes([header[54], header[55]]), u16::from_le_bytes([header[56], header[57]]));
    let random: &'static mut [u8; 16] = alloc::boxed::Box::leak(alloc::boxed::Box::new([0u8; 16]));
    prism_posix::random(random);
    block.extend([AT_PHDR, header.as_ptr() as usize + phoff as usize, AT_PHENT, phentsize as usize, AT_PHNUM, phnum as usize, AT_PAGESZ, 4096, AT_RANDOM, random.as_ptr() as usize]);
    if dynamic {
        let entry = u64::from_le_bytes(header[24..32].try_into().unwrap());
        // (The ids: musl's linker reads LD_LIBRARY_PATH and LD_PRELOAD only when all four
        // are there and equal in pairs.)
        block.extend([AT_BASE, own.as_ptr() as usize, AT_ENTRY, header.as_ptr() as usize + entry as usize, AT_UID, 1000, AT_EUID, 1000, AT_GID, 1000, AT_EGID, 1000]);
    }
    block.extend([AT_NULL, 0]);
    let block = block.leak();
    // From here on a fault is a signal (SIGSEGV and the like), not the thread's end.
    prism_posix::signal::init();
    // SAFETY: the block is laid out as the C side reads it; its copy on the stack lives
    // for the program, as the strings it points to do.
    unsafe { __prism_enter(block.as_ptr(), block.len(), __prism_start_c, main_stack()) }
}
