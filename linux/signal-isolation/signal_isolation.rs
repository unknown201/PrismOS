//! Signals and process groups between principals (ADR-018 step 1), built without libc
//! (tools/build_linux_rust.py). Under the node-wide linuxd every person's and every
//! service's Linux programs share one pid space; kill, tgkill, tkill and setpgid must reach
//! only the caller's own principal's processes.
//!
//!   signal-isolation target          (as a service: `run signal-target`) checks that signals
//!       within its own principal work (a child it forks, its own thread, kill(-1)), prints
//!       its pid and group, then waits 40 s with SIGUSR1 and SIGWINCH blocked and reports
//!       whether any arrived: `signal-isolation: target OK` when none did.
//!   signal-isolation attack PID PGID (another principal) every call must be refused:
//!       `signal-isolation: attack OK`.
#![no_std]
#![no_main]

use core::arch::asm;

const SYS_WRITE: u64 = 1;
const SYS_RT_SIGPROCMASK: u64 = 14;
const SYS_NANOSLEEP: u64 = 35;
const SYS_GETPID: u64 = 39;
const SYS_FORK: u64 = 57;
const SYS_WAIT4: u64 = 61;
const SYS_KILL: u64 = 62;
const SYS_SETPGID: u64 = 109;
const SYS_GETPGID: u64 = 121;
const SYS_RT_SIGPENDING: u64 = 127;
const SYS_GETTID: u64 = 186;
const SYS_TKILL: u64 = 200;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_TGKILL: u64 = 234;
const SIGKILL: u64 = 9;
const SIGUSR1: u64 = 10;
const SIGWINCH: u64 = 28;
const SIG_BLOCK: u64 = 0;
const EPERM: i64 = -1;
const ESRCH: i64 = -3;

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
    Line::new().s(b"signal-isolation: ").s(what).s(b" -> ").n(got).s(if ok { b" (ok)\n" } else { b" (FAIL)\n" }).out();
    *failed |= !ok;
}

fn sleep_ms(ms: u64) {
    let ts = [ms / 1000, (ms % 1000) * 1_000_000];
    call(SYS_NANOSLEEP, ts.as_ptr() as u64, 0, 0);
}

fn parse(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    s.iter().try_fold(0u64, |v, &c| c.is_ascii_digit().then(|| v * 10 + (c - b'0') as u64))
}

/// The entry: the stack holds argc, argv[]; a call expects rsp 8 off 16-byte alignment.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    core::arch::naked_asm!("xor ebp, ebp", "mov rdi, rsp", "and rsp, -16", "call {main}", "ud2", main = sym main)
}

extern "C" fn main(sp: *const u64) -> ! {
    let arg = |i: usize| -> &'static [u8] {
        // SAFETY: the kernel's initial stack: argc, then argc pointers to C strings.
        unsafe {
            if i as u64 >= *sp {
                return b"";
            }
            let p = *sp.add(1 + i) as *const u8;
            let mut n = 0;
            // Volatile: a plain loop becomes a call to strlen, which there is no libc for.
            while core::ptr::read_volatile(p.add(n)) != 0 {
                n += 1;
            }
            core::slice::from_raw_parts(p, n)
        }
    };
    match arg(1) {
        b"target" => target(),
        b"attack" | b"attack-separate" => match (parse(arg(2)), parse(arg(3))) {
            (Some(pid), Some(pgid)) => attack(pid, pgid, arg(1) == b"attack-separate"),
            _ => {
                print(b"signal-isolation: attack PID PGID\n");
                exit(2)
            }
        },
        b"gone" => {
            // kill(pid, 0) from another principal: EPERM while it lives, ESRCH once it is
            // gone. Up to 5 s for every pid named to be gone.
            let mut left = 0;
            for _ in 0..50 {
                left = 0;
                let mut i = 2;
                while let Some(pid) = parse(arg(i)) {
                    if call(SYS_KILL, pid, 0, 0) != ESRCH {
                        left = pid;
                    }
                    i += 1;
                }
                if left == 0 {
                    print(b"signal-isolation: gone OK\n");
                    exit(0);
                }
                sleep_ms(100);
            }
            Line::new().s(b"signal-isolation: gone FAILED (pid ").n(left as i64).s(b" still there)\n").out();
            exit(1)
        }
        _ => {
            print(b"signal-isolation: target, attack PID PGID, or gone PID...\n");
            exit(2)
        }
    }
}

fn target() -> ! {
    let mut failed = false;
    // Its own group (a session leader cannot: it already leads one).
    call(SYS_SETPGID, 0, 0, 0);
    let pid = call(SYS_GETPID, 0, 0, 0);
    let pgid = call(SYS_GETPGID, 0, 0, 0);
    let tid = call(SYS_GETTID, 0, 0, 0);
    // What another principal's signals would leave pending.
    let mask: u64 = (1 << (SIGUSR1 - 1)) | (1 << (SIGWINCH - 1));
    // SAFETY: rt_sigprocmask's fourth argument is the size of a sigset (8).
    unsafe { sys(SYS_RT_SIGPROCMASK, SIG_BLOCK, &mask as *const u64 as u64, 0, 8) };

    // The same principal: a child of ours, our own thread, kill(-1).
    let child = call(SYS_FORK, 0, 0, 0);
    if child == 0 {
        loop {
            sleep_ms(1000);
        }
    }
    expect(b"fork", if child > 0 { 0 } else { child }, &[0], &mut failed);
    expect(b"own: setpgid(child, child)", call(SYS_SETPGID, child as u64, child as u64, 0), &[0], &mut failed);
    expect(b"own: kill(-child, 0)", call(SYS_KILL, (-child) as u64, 0, 0), &[0], &mut failed);
    expect(b"own: kill(-1, 0)", call(SYS_KILL, u64::MAX, 0, 0), &[0], &mut failed);
    expect(b"own: tgkill(self, self, 0)", call(SYS_TGKILL, pid as u64, tid as u64, 0), &[0], &mut failed);
    expect(b"own: tkill(self, 0)", call(SYS_TKILL, tid as u64, 0, 0), &[0], &mut failed);
    expect(b"own: kill(child, SIGKILL)", call(SYS_KILL, child as u64, SIGKILL, 0), &[0], &mut failed);
    let mut status: i32 = 0;
    let r = call(SYS_WAIT4, child as u64, &mut status as *mut i32 as u64, 0);
    expect(b"own: wait4(child) killed by signal 9", if r == child && status & 0x7f == 9 { 0 } else { -1 }, &[0], &mut failed);
    print(if failed { b"signal-isolation: same-principal signals FAILED\n" } else { b"signal-isolation: same-principal signals OK\n" });

    // A child that lives as long as the wait: stopping the service (procd, the kernel's
    // ProcDestroy, never a Linux kill) must end it too.
    let sleeper = call(SYS_FORK, 0, 0, 0);
    if sleeper == 0 {
        loop {
            sleep_ms(1000);
        }
    }
    Line::new().s(b"signal-isolation: target pid ").n(pid).s(b" pgid ").n(pgid).s(b" sleeper ").n(sleeper).s(b" waiting\n").out();
    sleep_ms(40_000);
    if sleeper > 0 {
        call(SYS_KILL, sleeper as u64, SIGKILL, 0);
        call(SYS_WAIT4, sleeper as u64, 0, 0);
    }
    let mut pending: u64 = 0;
    // SAFETY: rt_sigpending(set, 8).
    unsafe { sys(SYS_RT_SIGPENDING, &mut pending as *mut u64 as u64, 8, 0, 0) };
    if pending & mask != 0 || failed {
        Line::new().s(b"signal-isolation: target FAILED (pending signal bits ").n(pending as i64).s(b")\n").out();
        exit(1);
    }
    print(b"signal-isolation: target OK (alive, no foreign signal)\n");
    exit(0);
}

/// `separate`: the target runs in another linuxd instance (ADR-018 step 3), so its pids are
/// not this one's at all: ESRCH (no such process here) is as good as EPERM.
fn attack(pid: u64, pgid: u64, separate: bool) -> ! {
    let mut failed = false;
    if separate {
        // Each instance numbers its own processes from 100: the target's number may well be
        // ours. What matters is that nothing of another instance can be reached by any
        // number: every pid but our own is ESRCH, and kill(-1) finds nobody.
        let me = call(SYS_GETPID, 0, 0, 0) as u64;
        let mut reached = 0i64;
        // pid 1 is this program's own first process (what Docker's init is to Frigate's
        // restart button), here ourselves: never another instance's.
        expect(b"separate: kill(1, 0) reaches our own first process", call(SYS_KILL, 1, 0, 0), &[0], &mut failed);
        for p in 2..1000u64 {
            if p != me && call(SYS_KILL, p, 0, 0) != ESRCH {
                reached = p as i64;
            }
        }
        expect(b"separate: kill(p, 0) for every p but our own (a pid reached, 0 = none)", reached, &[0], &mut failed);
        expect(b"separate: kill(-1, SIGWINCH)", call(SYS_KILL, u64::MAX, SIGWINCH, 0), &[ESRCH], &mut failed);
        if pid == me {
            print(if failed { b"signal-isolation: attack FAILED\n" } else { b"signal-isolation: attack OK (another instance: unreachable)\n" });
            exit(failed as u64);
        }
    }
    let neg = |v: u64| (-(v as i64)) as u64;
    expect(b"kill(pid, 0)", call(SYS_KILL, pid, 0, 0), if separate { &[EPERM, ESRCH] } else { &[EPERM] }, &mut failed);
    expect(b"kill(pid, SIGUSR1)", call(SYS_KILL, pid, SIGUSR1, 0), if separate { &[EPERM, ESRCH] } else { &[EPERM] }, &mut failed);
    expect(b"kill(pid, SIGKILL)", call(SYS_KILL, pid, SIGKILL, 0), if separate { &[EPERM, ESRCH] } else { &[EPERM] }, &mut failed);
    expect(b"tgkill(pid, pid, SIGUSR1)", call(SYS_TGKILL, pid, pid, SIGUSR1), if separate { &[EPERM, ESRCH] } else { &[EPERM] }, &mut failed);
    expect(b"tgkill(pid, pid, SIGKILL)", call(SYS_TGKILL, pid, pid, SIGKILL), if separate { &[EPERM, ESRCH] } else { &[EPERM] }, &mut failed);
    expect(b"tkill(pid, SIGKILL)", call(SYS_TKILL, pid, SIGKILL, 0), if separate { &[EPERM, ESRCH] } else { &[EPERM] }, &mut failed);
    expect(b"kill(-pgid, SIGUSR1)", call(SYS_KILL, neg(pgid), SIGUSR1, 0), if separate { &[EPERM, ESRCH] } else { &[EPERM] }, &mut failed);
    expect(b"kill(-pgid, SIGKILL)", call(SYS_KILL, neg(pgid), SIGKILL, 0), if separate { &[EPERM, ESRCH] } else { &[EPERM] }, &mut failed);
    expect(b"setpgid(pid, pid)", call(SYS_SETPGID, pid, pid, 0), if separate { &[EPERM, ESRCH] } else { &[EPERM] }, &mut failed);
    // Joining its group (a kill(-pgid) of theirs would then reach us): refused.
    expect(b"setpgid(0, pgid)", call(SYS_SETPGID, 0, pgid, 0), if separate { &[EPERM, ESRCH] } else { &[EPERM] }, &mut failed);
    // Every process we may signal: never the target (it holds SIGWINCH blocked, so one
    // would show as pending; ignored by default elsewhere). ESRCH: nobody of ours is left.
    expect(b"kill(-1, SIGWINCH)", call(SYS_KILL, u64::MAX, SIGWINCH, 0), &[0, ESRCH], &mut failed);
    if failed {
        print(b"signal-isolation: attack FAILED\n");
        exit(1);
    }
    print(b"signal-isolation: attack OK\n");
    exit(0);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    print(b"signal-isolation: panic\n");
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
