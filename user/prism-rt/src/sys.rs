//! Raw syscall wrappers. Thin and `#[inline]`; typed APIs live in the other modules.

use core::arch::asm;

use prism_abi::{Result, Syscall, decode};

#[inline(always)]
pub fn syscall0(n: Syscall) -> i64 {
    let ret: i64;
    // SAFETY: syscall instruction; the kernel preserves all registers except rax, rcx,
    // r11 and rdx (second return value).
    unsafe {
        asm!("syscall", inlateout("rax") n as u64 as i64 => ret,
             out("rcx") _, out("r11") _, out("rdx") _, options(nostack));
    }
    ret
}

#[inline(always)]
pub fn syscall1(n: Syscall, a: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!("syscall", inlateout("rax") n as u64 as i64 => ret, in("rdi") a,
             out("rcx") _, out("r11") _, out("rdx") _, options(nostack));
    }
    ret
}

#[inline(always)]
pub fn syscall2(n: Syscall, a: u64, b: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!("syscall", inlateout("rax") n as u64 as i64 => ret, in("rdi") a, in("rsi") b,
             out("rcx") _, out("r11") _, out("rdx") _, options(nostack));
    }
    ret
}

#[inline(always)]
pub fn syscall3(n: Syscall, a: u64, b: u64, c: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!("syscall", inlateout("rax") n as u64 as i64 => ret, in("rdi") a, in("rsi") b,
             inlateout("rdx") c => _, out("rcx") _, out("r11") _, options(nostack));
    }
    ret
}

/// Like `syscall1` but also returns the kernel's second result (rdx).
#[inline(always)]
pub fn syscall1_2(n: Syscall, a: u64) -> (i64, u64) {
    let ret: i64;
    let second: u64;
    unsafe {
        asm!("syscall", inlateout("rax") n as u64 as i64 => ret, in("rdi") a,
             out("rcx") _, out("r11") _, out("rdx") second, options(nostack));
    }
    (ret, second)
}

/// Like `syscall2` but also returns the kernel's second result (rdx).
#[inline(always)]
pub fn syscall2_2(n: Syscall, a: u64, b: u64) -> (i64, u64) {
    let ret: i64;
    let second: u64;
    unsafe {
        asm!("syscall", inlateout("rax") n as u64 as i64 => ret, in("rdi") a, in("rsi") b,
             out("rcx") _, out("r11") _, out("rdx") second, options(nostack));
    }
    (ret, second)
}

/// Like `syscall3` but also returns the kernel's second result (rdx).
#[inline(always)]
pub fn syscall3_2(n: Syscall, a: u64, b: u64, c: u64) -> (i64, u64) {
    let ret: i64;
    let second: u64;
    unsafe {
        asm!("syscall", inlateout("rax") n as u64 as i64 => ret, in("rdi") a, in("rsi") b,
             inlateout("rdx") c => second, out("rcx") _, out("r11") _, options(nostack));
    }
    (ret, second)
}

#[inline(always)]
pub fn syscall4(n: Syscall, a: u64, b: u64, c: u64, d: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!("syscall", inlateout("rax") n as u64 as i64 => ret, in("rdi") a, in("rsi") b,
             inlateout("rdx") c => _, in("r10") d, out("rcx") _, out("r11") _, options(nostack));
    }
    ret
}

#[inline(always)]
pub fn syscall5(n: Syscall, a: u64, b: u64, c: u64, d: u64, e: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!("syscall", inlateout("rax") n as u64 as i64 => ret, in("rdi") a, in("rsi") b,
             inlateout("rdx") c => _, in("r10") d, in("r8") e, out("rcx") _, out("r11") _,
             options(nostack));
    }
    ret
}

/// Five arguments, two results (rax, rdx).
#[inline(always)]
pub fn syscall5_2(n: Syscall, a: u64, b: u64, c: u64, d: u64, e: u64) -> (i64, u64) {
    let ret: i64;
    let second: u64;
    unsafe {
        asm!("syscall", inlateout("rax") n as u64 as i64 => ret, in("rdi") a, in("rsi") b,
             inlateout("rdx") c => second, in("r10") d, in("r8") e, out("rcx") _, out("r11") _,
             options(nostack));
    }
    (ret, second)
}

#[inline(always)]
pub fn syscall6(n: Syscall, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!("syscall", inlateout("rax") n as u64 as i64 => ret, in("rdi") a, in("rsi") b,
             inlateout("rdx") c => _, in("r10") d, in("r8") e, in("r9") f, out("rcx") _,
             out("r11") _, options(nostack));
    }
    ret
}

pub fn debug_log(s: &str) {
    syscall2(Syscall::DebugLog, s.as_ptr() as u64, s.len() as u64);
}

/// Raw bytes to the serial console, in one piece (the kernel's serial lock keeps them
/// apart from its own log lines and other CPUs' writes).
pub fn serial_write(bytes: &[u8]) {
    syscall2(Syscall::SerialWrite, bytes.as_ptr() as u64, bytes.len() as u64);
}

pub fn yield_now() {
    syscall0(Syscall::Yield);
}

pub fn thread_exit() -> ! {
    thread_exit_clearing(0)
}

/// End this thread; the kernel then writes 0 to the word at `clear` (0: none) and wakes
/// its futex waiters (`thread::futex_wait`): what a join waits for.
pub fn thread_exit_clearing(clear: u64) -> ! {
    // The blocks this thread kept for itself are the other threads' again.
    crate::mem::heap::thread_done();
    syscall1(Syscall::ThreadExit, clear);
    loop {
        core::hint::spin_loop();
    }
}

pub fn uptime_ms() -> u64 {
    syscall0(Syscall::Uptime) as u64
}

pub fn uptime_us() -> u64 {
    syscall0(Syscall::UptimeUs) as u64
}

/// Unix milliseconds (the machine's clock), or 0 when it has none.
pub fn wall_ms() -> u64 {
    syscall0(Syscall::WallMs) as u64
}

/// (idle microseconds, run-queue depth) of this node.
pub fn sys_info() -> (u64, u64) {
    let ret: i64;
    let runq: u64;
    unsafe {
        asm!("syscall", inlateout("rax") Syscall::SysInfo as u64 as i64 => ret,
             out("rcx") _, out("r11") _, out("rdx") runq, options(nostack));
    }
    (ret.max(0) as u64, runq)
}

/// Move this thread to CPU `cpu` and keep it there (never stolen or rehomed). Objects it
/// creates afterwards belong to that CPU.
pub fn cpu_pin(cpu: u32) -> Result<()> {
    check(syscall1(Syscall::CpuPin, cpu as u64)).map(|_| ())
}

/// The node's online CPUs (at least one).
pub fn cpu_count() -> u32 {
    let mut n = 0;
    while n < 256 && cpu_info(n).is_some() {
        n += 1;
    }
    n.max(1)
}

/// (idle microseconds since boot, waiting threads, busy percent over the last second) of
/// CPU `cpu` of this node; None past the last CPU.
pub fn cpu_info(cpu: u32) -> Option<(u64, u64, u64)> {
    let ret: i64;
    let queued: u64;
    let busy: u64;
    unsafe {
        asm!("syscall", inlateout("rax") Syscall::CpuInfo as u64 as i64 => ret, in("rdi") cpu as u64,
             out("rcx") _, out("r11") _, out("rdx") queued, out("rsi") busy, options(nostack));
    }
    (ret >= 0).then_some((ret as u64, queued, busy))
}

/// CPU `cpu`'s local APIC id (what CPUID's topology leaves are read against); None past
/// the last CPU.
pub fn cpu_apic_id(cpu: u32) -> Option<u32> {
    let id = syscall1(Syscall::CpuInfo, cpu as u64 | 1 << 32);
    (id >= 0).then_some(id as u32)
}

/// (lock acquisitions that waited, all acquisitions, threads handed to idle CPUs,
/// pages zeroed for fresh frames, microseconds spent zeroing them).
pub fn lock_stats() -> (u64, u64, u64, u64, u64) {
    let ret: i64;
    let taken: u64;
    let stolen: u64;
    let zeroed: u64;
    let zeroing_us: u64;
    unsafe {
        asm!("syscall", inlateout("rax") Syscall::LockStats as u64 as i64 => ret,
             out("rcx") _, out("r11") _, out("rdx") taken, out("rsi") stolen, out("r8") zeroed, out("r9") zeroing_us, options(nostack));
    }
    (ret.max(0) as u64, taken, stolen, zeroed, zeroing_us)
}

/// Kernel counters: (futex waits, wakes, timeouts, threads parked in a futex wait now,
/// mask of CPUs with undrained inbox messages).
pub fn kernel_stats() -> (u64, u64, u64, u64, u64) {
    let ret: i64;
    let (wakes, timeouts, parked, pending): (u64, u64, u64, u64);
    unsafe {
        asm!("syscall", inlateout("rax") Syscall::KernelStats as u64 as i64 => ret,
             out("rcx") _, out("r11") _, out("rdx") wakes, out("rsi") timeouts, out("r8") parked, out("r9") pending, options(nostack));
    }
    (ret.max(0) as u64, wakes, timeouts, parked, pending)
}

/// Physical memory: (free frames, total frames, frames holding page tables).
/// The kernel heap: (bytes in use, its size). Kernel objects, capability tables and
/// mapping records live there; it does not grow.
pub fn kernel_heap() -> (u64, u64) {
    let used: u64;
    let size: u64;
    unsafe {
        asm!("syscall", inlateout("rax") Syscall::MemStats as u64 as i64 => _,
             out("rcx") _, out("r11") _, out("rdx") _, out("rsi") _, out("r8") used, out("r9") size, options(nostack));
    }
    (used, size)
}

pub fn mem_stats() -> (u64, u64, u64) {
    let ret: i64;
    let total: u64;
    let tables: u64;
    unsafe {
        asm!("syscall", inlateout("rax") Syscall::MemStats as u64 as i64 => ret,
             out("rcx") _, out("r11") _, out("rdx") total, out("rsi") tables, options(nostack));
    }
    (ret.max(0) as u64, total, tables)
}

pub fn check(raw: i64) -> Result<u64> {
    decode(raw)
}
