//! A signal taken between any two instructions (built without libc by
//! tools/build_linux_rust.py): one thread sends SIGURG to the main thread every 200 us, as
//! Go's runtime does to preempt a goroutine, while the main thread spins in code that makes
//! no system call and depends on what the handler changes: the status flags, the general
//! registers (rcx and r11 among them) and the SSE registers. The handler overwrites all of
//! them; after it returns the interrupted code must find its own.
//!
//! Found with Cloudreve (docs/app-compat-status.md): rflags did not travel through the
//! signal frame, so code interrupted between a compare and its branch took the branch the
//! handler's last compare chose, and Go programs died with corrupt heaps.
//! Prints `signal-async: OK`.
#![no_std]
#![no_main]

use core::arch::{asm, naked_asm};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const SYS_WRITE: u64 = 1;
const SYS_MMAP: u64 = 9;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_NANOSLEEP: u64 = 35;
const SYS_GETPID: u64 = 39;
const SYS_GETTID: u64 = 186;
const SYS_TGKILL: u64 = 234;
const SYS_EXIT_GROUP: u64 = 231;
const SIGURG: u64 = 23;
const SA_SIGINFO: u64 = 4;
const SA_RESTORER: u64 = 0x0400_0000;
/// CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM.
const THREAD_FLAGS: u64 = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x40000;

static HANDLED: AtomicU64 = AtomicU64::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
static PID: AtomicU64 = AtomicU64::new(0);
static VICTIM: AtomicU64 = AtomicU64::new(0);
/// The CPU has AVX and the system saves its state (CPUID: AVX and OSXSAVE; XCR0: SSE and AVX).
static AVX: AtomicBool = AtomicBool::new(false);

fn avx_enabled() -> bool {
    let c = core::arch::x86_64::__cpuid(1).ecx;
    if c & (1 << 27) == 0 || c & (1 << 28) == 0 {
        return false;
    }
    let lo: u32;
    // SAFETY: OSXSAVE is set, so XGETBV is defined.
    unsafe { asm!("xgetbv", in("ecx") 0u32, out("eax") lo, out("edx") _, options(nomem, nostack)) };
    lo & 6 == 6
}

unsafe fn sys6(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> i64 {
    let r: i64;
    // SAFETY: the caller's; a Linux syscall clobbers rcx and r11 only.
    unsafe {
        asm!("syscall", inlateout("rax") n as i64 => r, in("rdi") a, in("rsi") b, in("rdx") c,
             in("r10") d, in("r8") e, in("r9") f, lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    r
}

fn call(n: u64, a: u64, b: u64, c: u64) -> i64 {
    // SAFETY: calls on numbers only, or with pointers to our own memory.
    unsafe { sys6(n, a, b, c, 0, 0, 0) }
}

fn print(s: &[u8]) {
    call(SYS_WRITE, 1, s.as_ptr() as u64, s.len() as u64);
}

struct Line {
    buf: [u8; 200],
    len: usize,
}

impl Line {
    fn new() -> Self {
        Line { buf: [0; 200], len: 0 }
    }
    fn s(&mut self, s: &[u8]) -> &mut Self {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s[..n]);
        self.len += n;
        self
    }
    fn n(&mut self, mut u: u64) -> &mut Self {
        let mut buf = [0u8; 24];
        let mut i = buf.len();
        loop {
            i -= 1;
            buf[i] = b'0' + (u % 10) as u8;
            u /= 10;
            if u == 0 {
                break;
            }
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

/// The handler: leaves every status flag, every caller-saved general register and every SSE
/// register different from anything the spinning code holds.
extern "C" fn handler(_sig: u64, _info: u64, _context: u64) {
    HANDLED.fetch_add(1, Ordering::Relaxed);
    if AVX.load(Ordering::Relaxed) {
        // SAFETY: AVX is there and enabled (checked in `main`); every YMM register is zeroed.
        unsafe { asm!("vzeroall", options(nostack, nomem)) };
    }
    // SAFETY: registers only; all of them declared.
    unsafe {
        asm!(
            "pxor xmm0, xmm0", "pxor xmm1, xmm1", "pxor xmm2, xmm2", "pxor xmm3, xmm3",
            "pxor xmm4, xmm4", "pxor xmm5, xmm5", "pxor xmm6, xmm6", "pxor xmm7, xmm7",
            "pxor xmm8, xmm8", "pxor xmm9, xmm9", "pxor xmm10, xmm10", "pxor xmm11, xmm11",
            "pxor xmm12, xmm12", "pxor xmm13, xmm13", "pxor xmm14, xmm14", "pxor xmm15, xmm15",
            "mov rcx, 0x1111", "mov rdx, 0x1111", "mov rsi, 0x1111", "mov rdi, 0x1111",
            "mov r8, 0x1111", "mov r9, 0x1111", "mov r10, 0x1111", "mov r11, 0x1111",
            // ZF set, CF, SF and OF clear.
            "xor eax, eax",
            out("rax") _, out("rcx") _, out("rdx") _, out("rsi") _, out("rdi") _,
            out("r8") _, out("r9") _, out("r10") _, out("r11") _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _, out("xmm5") _,
            out("xmm6") _, out("xmm7") _, out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack, nomem),
        );
    }
}

/// `sa_restorer` (Linux needs one; linuxd returns through its own trampoline).
#[unsafe(naked)]
extern "C" fn restorer() -> ! {
    naked_asm!("mov eax, 15", "syscall", "ud2")
}

/// clone(flags in rdi, stack top in rsi): the child pops its function from its stack, calls
/// it and exits; the parent gets the thread id.
#[unsafe(naked)]
extern "C" fn spawn(_flags: u64, _stack: u64) -> i64 {
    naked_asm!(
        "mov eax, 56", "xor edx, edx", "xor r10d, r10d", "xor r8d, r8d", "syscall",
        "test rax, rax", "jnz 2f",
        "xor ebp, ebp", "pop rax", "call rax",
        "mov eax, 60", "xor edi, edi", "syscall", "ud2",
        "2:", "ret",
    )
}

extern "C" fn sender() {
    let (pid, victim) = (PID.load(Ordering::Relaxed), VICTIM.load(Ordering::Relaxed));
    let pause: [u64; 2] = [0, 200_000];
    while !STOP.load(Ordering::Relaxed) {
        if AVX.load(Ordering::Relaxed) {
            // This thread's own YMM values, different from the spinning thread's: a
            // context switch on one CPU must keep each thread's.
            // SAFETY: AVX is there and enabled.
            unsafe { asm!("vpcmpeqd ymm0, ymm0, ymm0", "vmovdqa ymm1, ymm0", "vmovdqa ymm9, ymm0", "vmovdqa ymm15, ymm0", out("ymm0") _, out("ymm1") _, out("ymm9") _, out("ymm15") _, options(nostack, nomem)) };
        }
        call(SYS_TGKILL, pid, victim, SIGURG);
        call(SYS_NANOSLEEP, pause.as_ptr() as u64, 0, 0);
    }
}

/// One spin of the flags case: OF, SF and CF are set and ZF cleared, then about two
/// million instructions that touch no flag (`lea`, `jrcxz`, `jmp`). The flags after.
fn spin_flags() -> u64 {
    let flags: u64;
    // SAFETY: registers and this function's own stack (pushfq/pop, balanced).
    unsafe {
        asm!(
            "mov eax, 0x7fffffff", "add eax, 1", "stc",
            "mov rcx, 700000",
            "2:", "lea rcx, [rcx - 1]", "jrcxz 3f", "jmp 2b",
            "3:", "pushfq", "pop rax",
            out("rax") flags, out("rcx") _,
        );
    }
    flags & 0x8C1
}

/// One spin of the registers case: constants in the general registers the handler
/// overwrites, a flag-free loop on rax, then how many no longer hold theirs.
fn spin_registers() -> u64 {
    let bad: u64;
    // SAFETY: registers only.
    unsafe {
        asm!(
            "mov rcx, 0x0c0c0c0c0c0c0c0c", "mov rdx, 0x0d0d0d0d0d0d0d0d", "mov rsi, 0x5151515151515151",
            "mov rdi, 0xd1d1d1d1d1d1d1d1", "mov r8, 0x0808080808080808", "mov r9, 0x0909090909090909",
            "mov r10, 0x1010101010101010", "mov r11, 0x1111111111111111", "mov r12, 0x1212121212121212",
            "mov r13, 0x1313131313131313", "mov r14, 0x1414141414141414", "mov r15, 0x1515151515151515",
            "mov rax, 700000",
            "2:", "sub rax, 1", "jnz 2b",
            "mov rax, 0x0c0c0c0c0c0c0c0c", "cmp rcx, rax", "setne cl", "movzx ecx, cl",
            "mov rax, 0x0d0d0d0d0d0d0d0d", "cmp rdx, rax", "setne al", "movzx eax, al", "add rcx, rax",
            "mov rax, 0x5151515151515151", "cmp rsi, rax", "setne al", "movzx eax, al", "add rcx, rax",
            "mov rax, 0xd1d1d1d1d1d1d1d1", "cmp rdi, rax", "setne al", "movzx eax, al", "add rcx, rax",
            "mov rax, 0x0808080808080808", "cmp r8, rax", "setne al", "movzx eax, al", "add rcx, rax",
            "mov rax, 0x0909090909090909", "cmp r9, rax", "setne al", "movzx eax, al", "add rcx, rax",
            "mov rax, 0x1010101010101010", "cmp r10, rax", "setne al", "movzx eax, al", "add rcx, rax",
            "mov rax, 0x1111111111111111", "cmp r11, rax", "setne al", "movzx eax, al", "add rcx, rax",
            "mov rax, 0x1212121212121212", "cmp r12, rax", "setne al", "movzx eax, al", "add rcx, rax",
            "mov rax, 0x1313131313131313", "cmp r13, rax", "setne al", "movzx eax, al", "add rcx, rax",
            "mov rax, 0x1414141414141414", "cmp r14, rax", "setne al", "movzx eax, al", "add rcx, rax",
            "mov rax, 0x1515151515151515", "cmp r15, rax", "setne al", "movzx eax, al", "add rcx, rax",
            out("rax") _, out("rcx") bad, out("rdx") _, out("rsi") _, out("rdi") _, out("r8") _, out("r9") _,
            out("r10") _, out("r11") _, out("r12") _, out("r13") _, out("r14") _, out("r15") _,
            options(nostack, nomem),
        );
    }
    bad
}

/// One spin of the SSE case: a different constant in each of xmm0..xmm15, a loop, then
/// how many no longer hold theirs.
fn spin_sse() -> u64 {
    let bad: u64;
    // SAFETY: registers only.
    unsafe {
        asm!(
            "mov rax, 0x0101010101010101",
            "movq xmm0, rax", "add rax, rax", "movq xmm1, rax", "add rax, 3", "movq xmm2, rax", "add rax, 5", "movq xmm3, rax",
            "add rax, 7", "movq xmm4, rax", "add rax, 11", "movq xmm5, rax", "add rax, 13", "movq xmm6, rax", "add rax, 17", "movq xmm7, rax",
            "add rax, 19", "movq xmm8, rax", "add rax, 23", "movq xmm9, rax", "add rax, 29", "movq xmm10, rax", "add rax, 31", "movq xmm11, rax",
            "add rax, 37", "movq xmm12, rax", "add rax, 41", "movq xmm13, rax", "add rax, 43", "movq xmm14, rax", "add rax, 47", "movq xmm15, rax",
            "mov rcx, 700000",
            "2:", "sub rcx, 1", "jnz 2b",
            "xor edx, edx",
            "mov rax, 0x0101010101010101",
            "movq rcx, xmm0", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, rax",
            "movq rcx, xmm1", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, 3",
            "movq rcx, xmm2", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, 5",
            "movq rcx, xmm3", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, 7",
            "movq rcx, xmm4", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, 11",
            "movq rcx, xmm5", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, 13",
            "movq rcx, xmm6", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, 17",
            "movq rcx, xmm7", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, 19",
            "movq rcx, xmm8", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, 23",
            "movq rcx, xmm9", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, 29",
            "movq rcx, xmm10", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, 31",
            "movq rcx, xmm11", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, 37",
            "movq rcx, xmm12", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, 41",
            "movq rcx, xmm13", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, 43",
            "movq rcx, xmm14", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx", "add rax, 47",
            "movq rcx, xmm15", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            out("rax") _, out("rcx") _, out("rdx") bad,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _, out("xmm5") _,
            out("xmm6") _, out("xmm7") _, out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack, nomem),
        );
    }
    bad
}

/// One spin of the AVX case: a different value in the upper half of each of ymm0..ymm15
/// (the half that fxsave does not keep), a loop, then how many no longer hold theirs.
fn spin_avx() -> u64 {
    let bad: u64;
    // SAFETY: registers only; only called when AVX is there and enabled.
    unsafe {
        asm!(
            "mov rax, 0x0707070707070707",
            "add rax, 3", "vmovq xmm0, rax", "vinsertf128 ymm0, ymm0, xmm0, 1",
            "add rax, 5", "vmovq xmm1, rax", "vinsertf128 ymm1, ymm1, xmm1, 1",
            "add rax, 7", "vmovq xmm2, rax", "vinsertf128 ymm2, ymm2, xmm2, 1",
            "add rax, 9", "vmovq xmm3, rax", "vinsertf128 ymm3, ymm3, xmm3, 1",
            "add rax, 11", "vmovq xmm4, rax", "vinsertf128 ymm4, ymm4, xmm4, 1",
            "add rax, 13", "vmovq xmm5, rax", "vinsertf128 ymm5, ymm5, xmm5, 1",
            "add rax, 15", "vmovq xmm6, rax", "vinsertf128 ymm6, ymm6, xmm6, 1",
            "add rax, 17", "vmovq xmm7, rax", "vinsertf128 ymm7, ymm7, xmm7, 1",
            "add rax, 19", "vmovq xmm8, rax", "vinsertf128 ymm8, ymm8, xmm8, 1",
            "add rax, 21", "vmovq xmm9, rax", "vinsertf128 ymm9, ymm9, xmm9, 1",
            "add rax, 23", "vmovq xmm10, rax", "vinsertf128 ymm10, ymm10, xmm10, 1",
            "add rax, 25", "vmovq xmm11, rax", "vinsertf128 ymm11, ymm11, xmm11, 1",
            "add rax, 27", "vmovq xmm12, rax", "vinsertf128 ymm12, ymm12, xmm12, 1",
            "add rax, 29", "vmovq xmm13, rax", "vinsertf128 ymm13, ymm13, xmm13, 1",
            "add rax, 31", "vmovq xmm14, rax", "vinsertf128 ymm14, ymm14, xmm14, 1",
            "add rax, 33", "vmovq xmm15, rax", "vinsertf128 ymm15, ymm15, xmm15, 1",
            "mov rcx, 700000",
            "2:", "sub rcx, 1", "jnz 2b",
            "xor edx, edx",
            "mov rax, 0x0707070707070707",
            "add rax, 3", "vextractf128 xmm0, ymm0, 1", "vmovq rcx, xmm0", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 5", "vextractf128 xmm1, ymm1, 1", "vmovq rcx, xmm1", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 7", "vextractf128 xmm2, ymm2, 1", "vmovq rcx, xmm2", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 9", "vextractf128 xmm3, ymm3, 1", "vmovq rcx, xmm3", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 11", "vextractf128 xmm4, ymm4, 1", "vmovq rcx, xmm4", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 13", "vextractf128 xmm5, ymm5, 1", "vmovq rcx, xmm5", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 15", "vextractf128 xmm6, ymm6, 1", "vmovq rcx, xmm6", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 17", "vextractf128 xmm7, ymm7, 1", "vmovq rcx, xmm7", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 19", "vextractf128 xmm8, ymm8, 1", "vmovq rcx, xmm8", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 21", "vextractf128 xmm9, ymm9, 1", "vmovq rcx, xmm9", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 23", "vextractf128 xmm10, ymm10, 1", "vmovq rcx, xmm10", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 25", "vextractf128 xmm11, ymm11, 1", "vmovq rcx, xmm11", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 27", "vextractf128 xmm12, ymm12, 1", "vmovq rcx, xmm12", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 29", "vextractf128 xmm13, ymm13, 1", "vmovq rcx, xmm13", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 31", "vextractf128 xmm14, ymm14, 1", "vmovq rcx, xmm14", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "add rax, 33", "vextractf128 xmm15, ymm15, 1", "vmovq rcx, xmm15", "cmp rcx, rax", "setne cl", "movzx ecx, cl", "add rdx, rcx",
            "vzeroupper",
            out("rax") _, out("rcx") _, out("rdx") bad,
            out("ymm0") _, out("ymm1") _, out("ymm2") _, out("ymm3") _, out("ymm4") _, out("ymm5") _, out("ymm6") _, out("ymm7") _, out("ymm8") _, out("ymm9") _, out("ymm10") _, out("ymm11") _, out("ymm12") _, out("ymm13") _, out("ymm14") _, out("ymm15") _,
            options(nostack, nomem),
        );
    }
    bad
}

/// The entry: the kernel starts us with rsp 16-byte aligned, a call expects it 8 off.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    naked_asm!("xor ebp, ebp", "and rsp, -16", "call {main}", "ud2", main = sym main)
}

/// `spins` rounds of one case with the signals coming: (rounds that came out wrong,
/// signals handled meanwhile).
fn case(name: &[u8], spins: u64, mut one: impl FnMut() -> bool) -> bool {
    let before = HANDLED.load(Ordering::Relaxed);
    let (mut wrong, mut rounds) = (0, 0);
    // At least `spins` rounds, and on until 30 signals have landed in them (on a busy
    // machine the sender runs seldom), within reason.
    while rounds < spins || (HANDLED.load(Ordering::Relaxed) - before < 30 && rounds < spins * 20) {
        if !one() {
            wrong += 1;
        }
        rounds += 1;
    }
    let spins = rounds;
    let handled = HANDLED.load(Ordering::Relaxed) - before;
    // Too few signals landed for the rounds to mean anything: not a pass.
    let ok = wrong == 0 && handled >= 20;
    Line::new().s(b"signal-async: ").s(name).s(b": ").n(wrong).s(b" wrong of ").n(spins).s(b" rounds, ").n(handled)
        .s(b" signals handled meanwhile").s(if ok { b" (ok)\n" } else { b" (FAIL)\n" }).out();
    ok
}

extern "C" fn main() -> ! {
    AVX.store(avx_enabled(), Ordering::Relaxed);
    PID.store(call(SYS_GETPID, 0, 0, 0) as u64, Ordering::Relaxed);
    VICTIM.store(call(SYS_GETTID, 0, 0, 0) as u64, Ordering::Relaxed);
    // struct sigaction: handler, flags, restorer, mask.
    let action: [u64; 4] = [handler as usize as u64, SA_SIGINFO | SA_RESTORER, restorer as usize as u64, 0];
    // SAFETY: a sigaction of ours; the mask is 8 bytes.
    if unsafe { sys6(SYS_RT_SIGACTION, SIGURG, action.as_ptr() as u64, 0, 8, 0, 0) } != 0 {
        print(b"signal-async: rt_sigaction failed\n");
        exit(1);
    }
    // The sender's stack, its function on top.
    // SAFETY: an anonymous mapping of our own.
    let stack = unsafe { sys6(SYS_MMAP, 0, 256 << 10, 3, 0x22, u64::MAX, 0) };
    if stack < 0 {
        print(b"signal-async: mmap failed\n");
        exit(1);
    }
    let top = stack as u64 + (256 << 10) - 16;
    // SAFETY: inside the mapping just made.
    unsafe { core::ptr::write(top as *mut u64, sender as usize as u64) };
    if spawn(THREAD_FLAGS, top) <= 0 {
        print(b"signal-async: clone failed\n");
        exit(1);
    }
    let mut ok = true;
    // CF, SF and OF set, ZF clear: 0x881 of the mask 0x8C1.
    ok &= case(b"status flags across a handler", 3000, || spin_flags() == 0x881);
    ok &= case(b"general registers across a handler", 3000, || spin_registers() == 0);
    ok &= case(b"SSE registers across a handler", 3000, || spin_sse() == 0);
    if AVX.load(Ordering::Relaxed) {
        ok &= case(b"AVX registers (upper halves) across a handler and another thread", 3000, || spin_avx() == 0);
    } else {
        print(b"signal-async: no AVX state on this machine: the AVX case is skipped\n");
    }
    STOP.store(true, Ordering::Relaxed);
    print(if ok { b"signal-async: OK\n" } else { b"signal-async: FAILED\n" });
    exit(if ok { 0 } else { 1 })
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

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    print(b"signal-async: panic
");
    exit(2)
}
