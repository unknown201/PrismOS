//! futex(2) with the word or the timeout on unmapped memory: the kernel answers futex
//! waits itself (kernel/src/futex.rs) and must never fault reading them. Built without
//! libc (tools/build_futex_fault.py: rustc and rust-lld on the host, no package container).
//!
//! Prints `futex-fault: OK` when every call got the answer Linux gives.
#![no_std]
#![no_main]

use core::arch::asm;

const SYS_WRITE: u64 = 1;
const SYS_MMAP: u64 = 9;
const SYS_MUNMAP: u64 = 11;
const SYS_FUTEX: u64 = 202;
const SYS_EXIT_GROUP: u64 = 231;
const PROT_RW: u64 = 3;
const MAP_PRIVATE_ANON: u64 = 0x22;
const FUTEX_WAIT_PRIVATE: u64 = 0x80;
const FUTEX_WAIT_BITSET_PRIVATE: u64 = 9 | 0x80;
const EFAULT: i64 = -14;
const ETIMEDOUT: i64 = -110;

unsafe fn sys(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> i64 {
    let r: i64;
    // SAFETY: the caller's; a Linux syscall clobbers rcx and r11 only.
    unsafe {
        asm!("syscall", inlateout("rax") n as i64 => r, in("rdi") a, in("rsi") b, in("rdx") c,
             in("r10") d, in("r8") e, in("r9") f, lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    r
}

fn print(s: &[u8]) {
    // SAFETY: a buffer we own.
    unsafe { sys(SYS_WRITE, 1, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn print_num(mut v: i64) {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    let neg = v < 0;
    if neg {
        v = -v;
    }
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    print(&buf[i..]);
}

fn exit(code: u64) -> ! {
    // SAFETY: ends the process.
    unsafe { sys(SYS_EXIT_GROUP, code, 0, 0, 0, 0, 0) };
    loop {}
}

fn expect(what: &[u8], got: i64, want: i64, failed: &mut bool) {
    print(b"futex-fault: ");
    print(what);
    print(b" -> ");
    print_num(got);
    if got == want {
        print(b" (ok)\n");
    } else {
        print(b" (FAIL, want ");
        print_num(want);
        print(b")\n");
        *failed = true;
    }
}

/// Two fresh pages, both touched; the second unmapped again. Returns the first.
fn page_then_hole() -> u64 {
    // SAFETY: anonymous memory of our own.
    unsafe {
        let base = sys(SYS_MMAP, 0, 8192, PROT_RW, MAP_PRIVATE_ANON, u64::MAX, 0);
        if base < 0 {
            print(b"futex-fault: mmap failed\n");
            exit(1);
        }
        let base = base as u64;
        core::ptr::write_volatile(base as *mut u64, 0);
        core::ptr::write_volatile((base + 4096) as *mut u64, 0);
        if sys(SYS_MUNMAP, base + 4096, 4096, 0, 0, 0, 0) != 0 {
            print(b"futex-fault: munmap failed\n");
            exit(1);
        }
        base
    }
}

/// The entry: the kernel starts us with rsp 16-byte aligned, a call expects it 8 off.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    core::arch::naked_asm!("xor ebp, ebp", "and rsp, -16", "call {main}", "ud2", main = sym main)
}

extern "C" fn main() -> ! {
    let mut failed = false;
    let base = page_then_hole();
    let word = base; // holds 0
    let ts = base + 4096 - 8; // tv_sec here, tv_nsec on the unmapped page
    // SAFETY: inside the mapped first page.
    unsafe { core::ptr::write_volatile(ts as *mut u64, 0) };

    // A sane timed wait first: the word matches, 1 ms on a mapped timespec.
    // SAFETY: syscalls on our own memory.
    unsafe {
        let good = base + 64;
        core::ptr::write_volatile(good as *mut u64, 0);
        core::ptr::write_volatile((good + 8) as *mut u64, 1_000_000);
        let r = sys(SYS_FUTEX, word, FUTEX_WAIT_PRIVATE, 0, good, 0, 0);
        expect(b"wait, 1 ms timeout", r, ETIMEDOUT, &mut failed);

        // The timespec runs into the unmapped page (the kernel read 16 bytes after
        // checking only the first page).
        let r = sys(SYS_FUTEX, word, FUTEX_WAIT_BITSET_PRIVATE, 0, ts, 0, 0xffff_ffff);
        expect(b"wait_bitset, timespec across into a hole", r, EFAULT, &mut failed);
        let r = sys(SYS_FUTEX, word, FUTEX_WAIT_PRIVATE, 0, ts, 0, 0);
        expect(b"wait, timespec across into a hole", r, EFAULT, &mut failed);

        // The timespec wholly unmapped, and the word unmapped.
        let r = sys(SYS_FUTEX, word, FUTEX_WAIT_PRIVATE, 0, base + 4096, 0, 0);
        expect(b"wait, timespec in the hole", r, EFAULT, &mut failed);
        let r = sys(SYS_FUTEX, base + 4096, FUTEX_WAIT_PRIVATE, 0, 0, 0, 0);
        expect(b"wait, word in the hole", r, EFAULT, &mut failed);
        let r = sys(SYS_FUTEX, base + 4096, FUTEX_WAIT_PRIVATE, 0, good, 0, 0);
        expect(b"timed wait, word in the hole", r, EFAULT, &mut failed);
    }
    if failed {
        print(b"futex-fault: FAILED\n");
        exit(1);
    }
    print(b"futex-fault: OK\n");
    exit(0);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    print(b"futex-fault: panic\n");
    exit(2);
}

/// Never called (panic=abort); core's prebuilt objects name it.
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() {}
