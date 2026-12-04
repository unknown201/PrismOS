//! madvise(2) as Linux programs use it (built without libc by tools/build_linux_rust.py):
//! MADV_DONTNEED leaves private memory reading zeros (eagerly and lazily populated, and in
//! a forked child without touching the parent's copy), shared memory as it was; the hints
//! programs rely on are accepted; other advice, an unaligned start and a hole are refused.
//! Prints `madvise-check: OK`.
#![no_std]
#![no_main]

use core::arch::asm;

const SYS_WRITE: u64 = 1;
const SYS_MMAP: u64 = 9;
const SYS_MUNMAP: u64 = 11;
const SYS_MADVISE: u64 = 28;
const SYS_FORK: u64 = 57;
const SYS_WAIT4: u64 = 61;
const SYS_EXIT_GROUP: u64 = 231;
const PROT_RW: u64 = 3;
const MAP_PRIVATE_ANON: u64 = 0x22;
const MAP_SHARED_ANON: u64 = 0x21;
const EINVAL: i64 = -22;
const ENOMEM: i64 = -12;

unsafe fn sys(n: u64, a: u64, b: u64, c: u64, d: u64) -> i64 {
    let r: i64;
    // SAFETY: the caller's; a Linux syscall clobbers rcx and r11 only.
    unsafe {
        asm!("syscall", inlateout("rax") n as i64 => r, in("rdi") a, in("rsi") b, in("rdx") c,
             in("r10") d, lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    r
}

fn call(n: u64, a: u64, b: u64, c: u64) -> i64 {
    // SAFETY: calls on numbers only, or with pointers to our own memory.
    unsafe { sys(n, a, b, c, 0) }
}

fn print(s: &[u8]) {
    call(SYS_WRITE, 1, s.as_ptr() as u64, s.len() as u64);
}

/// A line built up and written at once: the console is shared, and pieces written one by
/// one interleave with other programs' output (the test reads the pid from these lines).
struct Line {
    buf: [u8; 160],
    len: usize,
}

impl Line {
    fn new() -> Self {
        Line { buf: [0; 160], len: 0 }
    }
    fn s(&mut self, s: &[u8]) -> &mut Self {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s[..n]);
        self.len += n;
        self
    }
    fn n(&mut self, v: i64) -> &mut Self {
        let mut buf = [0u8; 24];
        let mut i = buf.len();
        let mut u = v.unsigned_abs();
        loop {
            i -= 1;
            buf[i] = b'0' + (u % 10) as u8;
            u /= 10;
            if u == 0 {
                break;
            }
        }
        if v < 0 {
            i -= 1;
            buf[i] = b'-';
        }
        self.s(&buf[i..])
    }
    fn out(&self) {
        print(&self.buf[..self.len]);
    }
}

fn exit(code: u64) -> ! {
    call(SYS_EXIT_GROUP, code, 0, 0);
    loop {}
}

fn expect(what: &[u8], got: i64, want: &[i64], failed: &mut bool) {
    let ok = want.contains(&got);
    Line::new().s(b"madvise-check: ").s(what).s(b" -> ").n(got).s(if ok { b" (ok)\n" } else { b" (FAIL)\n" }).out();
    *failed |= !ok;
}


fn mmap(len: u64, flags: u64) -> u64 {
    // SAFETY: an anonymous mapping of our own (mmap's 4th..6th arguments: flags, fd -1, 0).
    let r = unsafe { sys6(SYS_MMAP, 0, len, PROT_RW, flags, u64::MAX, 0) };
    if r < 0 {
        print(b"madvise-check: mmap failed\n");
        exit(1);
    }
    r as u64
}

unsafe fn sys6(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> i64 {
    let r: i64;
    // SAFETY: the caller's.
    unsafe {
        asm!("syscall", inlateout("rax") n as i64 => r, in("rdi") a, in("rsi") b, in("rdx") c,
             in("r10") d, in("r8") e, in("r9") f, lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    r
}

fn fill(at: u64, len: u64, v: u8) {
    for i in 0..len {
        // SAFETY: inside a mapping of ours.
        unsafe { core::ptr::write_volatile((at + i) as *mut u8, v) };
    }
}

/// The first offset in [at, at+len) that does not hold `v`, or -1.
fn differs(at: u64, len: u64, v: u8) -> i64 {
    for i in 0..len {
        // SAFETY: inside a mapping of ours.
        if unsafe { core::ptr::read_volatile((at + i) as *const u8) } != v {
            return i as i64;
        }
    }
    -1
}

fn madvise(at: u64, len: u64, advice: u64) -> i64 {
    call(SYS_MADVISE, at, len, advice)
}

/// The entry: the kernel starts us with rsp 16-byte aligned, a call expects it 8 off.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    core::arch::naked_asm!("xor ebp, ebp", "and rsp, -16", "call {main}", "ud2", main = sym main)
}

extern "C" fn main() -> ! {
    let mut failed = false;
    // 1. A small private mapping (populated up front), written, then DONTNEED: zeros.
    let small = mmap(64 << 10, MAP_PRIVATE_ANON);
    fill(small, 64 << 10, 0xab);
    expect(b"DONTNEED of 64 KiB private", madvise(small, 64 << 10, 4), &[0], &mut failed);
    expect(b"  reads zeros after (first non-zero offset, -1 = none)", differs(small, 64 << 10, 0), &[-1], &mut failed);
    // 2. A large one (populated on first touch): some pages touched, a middle part dropped.
    let big = mmap(4 << 20, MAP_PRIVATE_ANON);
    fill(big + (1 << 20), 256 << 10, 0x5a);
    fill(big + (3 << 20), 4096, 0x5a);
    expect(b"DONTNEED of 1..2 MiB of a 4 MiB private mapping", madvise(big + (1 << 20), 1 << 20, 4), &[0], &mut failed);
    expect(b"  the dropped part reads zeros", differs(big + (1 << 20), 1 << 20, 0), &[-1], &mut failed);
    expect(b"  the page outside it keeps its contents", differs(big + (3 << 20), 4096, 0x5a), &[-1], &mut failed);
    // 3. After fork: the child's DONTNEED is the child's (copy-on-write), not the parent's.
    fill(small, 4096, 0x11);
    let child = call(SYS_FORK, 0, 0, 0);
    if child == 0 {
        let ok = madvise(small, 4096, 4) == 0 && differs(small, 4096, 0) == -1;
        exit(if ok { 0 } else { 3 });
    }
    let mut status: i32 = 0;
    let r = call(SYS_WAIT4, child as u64, &mut status as *mut i32 as u64, 0);
    expect(b"a forked child's DONTNEED zeroes its copy (its exit status)", if r == child { ((status >> 8) & 0xff) as i64 } else { -1 }, &[0], &mut failed);
    expect(b"  and the parent's page keeps its contents", differs(small, 4096, 0x11), &[-1], &mut failed);
    // 4. Shared memory keeps its contents (later reads see the shared object).
    let shared = mmap(8192, MAP_SHARED_ANON);
    fill(shared, 8192, 0x22);
    expect(b"DONTNEED of shared memory", madvise(shared, 8192, 4), &[0], &mut failed);
    expect(b"  keeps its contents", differs(shared, 8192, 0x22), &[-1], &mut failed);
    // 5. Hints programs rely on: accepted (linuxd's list: NORMAL, RANDOM, SEQUENTIAL,
    // WILLNEED, FREE, DOFORK, MERGEABLE, UNMERGEABLE, HUGEPAGE, NOHUGEPAGE, DONTDUMP, DODUMP,
    // KEEPONFORK, COLD, PAGEOUT). Anything else: EINVAL.
    for advice in [0u64, 1, 2, 3, 8, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21] {
        let r = madvise(big, 4096, advice);
        if r != 0 {
            Line::new().s(b"madvise-check: hint ").n(advice as i64).s(b" -> ").n(r).s(b" (FAIL, want 0)\n").out();
            failed = true;
        }
    }
    expect(b"MADV_REMOVE (9) on private memory", madvise(big, 4096, 9), &[EINVAL], &mut failed);
    expect(b"MADV_DONTFORK (10)", madvise(big, 4096, 10), &[EINVAL], &mut failed);
    expect(b"MADV_WIPEONFORK (18)", madvise(big, 4096, 18), &[EINVAL], &mut failed);
    expect(b"advice 100", madvise(big, 4096, 100), &[EINVAL], &mut failed);
    expect(b"DONTNEED at an unaligned address", madvise(big + 1, 4096, 4), &[EINVAL], &mut failed);
    // A hole: unmap a page in the middle of `big`, then DONTNEED across it.
    call(SYS_MUNMAP, big + (2 << 20), 4096, 0);
    expect(b"DONTNEED across a hole", madvise(big + (2 << 20) - 4096, 3 * 4096, 4), &[ENOMEM], &mut failed);
    // 6. Mapping and unmapping without end does not use the address range up: 1200 times
    // 1 GiB (never touched), more than the whole range linuxd places mappings in. (The
    // place for the next mapping only went down: Frigate's mmap of a shared-memory frame
    // failed with ENOMEM after about a day.)
    let mut refused = 0;
    for _ in 0..1200 {
        // SAFETY: an anonymous mapping of our own, unmapped at once.
        let r = unsafe { sys6(SYS_MMAP, 0, 1 << 30, PROT_RW, MAP_PRIVATE_ANON, u64::MAX, 0) };
        if r < 0 {
            refused += 1;
        } else {
            call(SYS_MUNMAP, r as u64, 1 << 30, 0);
        }
    }
    expect(b"1200 x map and unmap 1 GiB (mappings refused)", refused, &[0], &mut failed);
    print(if failed { b"madvise-check: FAILED\n" } else { b"madvise-check: OK\n" });
    exit(failed as u64);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    print(b"madvise-check: panic\n");
    exit(2);
}

// No libc: the memory functions the compiler calls (byte loops through volatile accesses,
// which it cannot turn back into calls to themselves).

#[unsafe(no_mangle)]
unsafe extern "C" fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    for i in 0..n {
        // SAFETY: the compiler's call: n bytes valid at both, not overlapping.
        unsafe { core::ptr::write_volatile(dst.add(i), core::ptr::read_volatile(src.add(i))) };
    }
    dst
}

#[unsafe(no_mangle)]
unsafe extern "C" fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if (dst as usize) < (src as usize) {
        // SAFETY: as memcpy; forwards is safe when dst lies below src.
        return unsafe { memcpy(dst, src, n) };
    }
    for i in (0..n).rev() {
        // SAFETY: the compiler's call: n bytes valid at both.
        unsafe { core::ptr::write_volatile(dst.add(i), core::ptr::read_volatile(src.add(i))) };
    }
    dst
}

#[unsafe(no_mangle)]
unsafe extern "C" fn memset(dst: *mut u8, c: i32, n: usize) -> *mut u8 {
    for i in 0..n {
        // SAFETY: the compiler's call: n bytes valid at dst.
        unsafe { core::ptr::write_volatile(dst.add(i), c as u8) };
    }
    dst
}

#[unsafe(no_mangle)]
unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    for i in 0..n {
        // SAFETY: the compiler's call: n bytes valid at both.
        let (x, y) = unsafe { (core::ptr::read_volatile(a.add(i)), core::ptr::read_volatile(b.add(i))) };
        if x != y {
            return x as i32 - y as i32;
        }
    }
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn bcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    // SAFETY: as memcmp.
    unsafe { memcmp(a, b, n) }
}

/// Never called (panic=abort); core's prebuilt objects name it.
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() {}
