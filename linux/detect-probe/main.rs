//! `detect-probe`: the `gpu_detect` system call from a Linux process, with nothing else in
//! the way (no libc, no Python). `run detect-probe [runs]` sends a fixed frame through
//! `detectd` and prints the time per frame and a checksum of the output, or the errno:
//! EACCES without `policy allow use service:gpu-detect to svc:detect-probe`, ENODEV on a
//! node without a GPU or without a model tagged `model onnx detector`.
//!
//! Built by tools/build_detect_probe.py into out/linux/detect-probe (a static ELF).
#![no_std]
#![no_main]

use core::arch::asm;
use core::fmt::Write;

const SYSCALL: u64 = 0x5052_4701;
const INFO: u64 = 0;
const RUN: u64 = 1;
const MAX_FRAME: usize = 4 << 20;
const MAX_OUTPUT: usize = 16 << 20;

static mut FRAME: [u8; MAX_FRAME] = [0; MAX_FRAME];
static mut OUTPUT: [u8; MAX_OUTPUT] = [0; MAX_OUTPUT];

fn syscall(n: u64, a: [u64; 5]) -> i64 {
    let r: i64;
    // SAFETY: the Linux system call convention; the kernel reads only what the call says.
    unsafe {
        asm!("syscall", inlateout("rax") n as i64 => r, in("rdi") a[0], in("rsi") a[1], in("rdx") a[2], in("r10") a[3], in("r8") a[4], out("rcx") _, out("r11") _, options(nostack));
    }
    r
}

struct Out;
impl Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        syscall(1, [1, s.as_ptr() as u64, s.len() as u64, 0, 0]);
        Ok(())
    }
}

fn now_us() -> u64 {
    let mut ts = [0u64; 2];
    syscall(228, [1, ts.as_mut_ptr() as u64, 0, 0, 0]); // clock_gettime(CLOCK_MONOTONIC)
    ts[0] * 1_000_000 + ts[1] / 1000
}

/// The byte of a frame at [y][x][c]: `detect check`'s pattern (element i of the
/// [1, C, H, W] float input), as the nearest byte.
fn pattern(i: usize) -> u8 {
    let v = ((i as u32).wrapping_mul(2654435761) >> 8) & 0xFFFF;
    ((v * 255 + 32767) / 65535) as u8
}

fn exit(code: u64) -> ! {
    syscall(231, [code, 0, 0, 0, 0]);
    loop {}
}

#[unsafe(no_mangle)]
pub extern "C" fn main(runs: u64) -> ! {
    let mut info = [0u64; 11];
    let r = syscall(SYSCALL, [INFO, info.as_mut_ptr() as u64, 88, 0, 0]);
    if r < 0 {
        let _ = writeln!(Out, "detect-probe: no detection: errno {}", -r);
        exit(1);
    }
    let (frame_bytes, output_bytes) = (info[1] as usize, info[2] as usize);
    let (c, h, w) = (info[4] as usize, info[5] as usize, info[6] as usize);
    let _ = writeln!(Out, "detect-probe: model input [1, {c}, {h}, {w}] as {frame_bytes} bytes, output {:?} as {output_bytes} bytes", &info[7..11]);
    if frame_bytes != c * h * w || frame_bytes > MAX_FRAME || output_bytes > MAX_OUTPUT {
        let _ = writeln!(Out, "detect-probe: sizes this probe does not handle");
        exit(1);
    }
    // SAFETY: one thread; the statics are used nowhere else.
    let (frame, output) = unsafe { (&mut *(&raw mut FRAME), &mut *(&raw mut OUTPUT)) };
    for y in 0..h {
        for x in 0..w {
            for ch in 0..c {
                frame[(y * w + x) * c + ch] = pattern(ch * h * w + y * w + x);
            }
        }
    }
    let (mut gpu, mut wall, mut best) = (0u64, 0u64, u64::MAX);
    for _ in 0..runs {
        let t0 = now_us();
        let r = syscall(SYSCALL, [RUN, frame.as_ptr() as u64, frame_bytes as u64, output.as_mut_ptr() as u64, output_bytes as u64]);
        let t = now_us() - t0;
        if r < 0 {
            let _ = writeln!(Out, "detect-probe: frame failed: errno {}", -r);
            exit(1);
        }
        gpu += r as u64;
        wall += t;
        best = best.min(t);
    }
    // The output as thousandths, summed: the same sum of the reference is what to expect.
    let mut sum = 0i64;
    let mut largest = 0i64;
    for v in output[..output_bytes].as_chunks::<4>().0 {
        let milli = (f32::from_le_bytes(*v) * 1000.0) as i64;
        sum += milli;
        largest = largest.max(milli);
    }
    let _ = writeln!(Out, "detect-probe: {runs} frames: {} us each on the GPU, {} us each for the caller (best {best}); output sum {sum} largest {largest} (thousandths)", gpu / runs, wall / runs);
    exit(0)
}

// The stack at entry holds argc, argv...: the first argument is the number of runs.
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, rsp",
    "and rsp, -16",
    "call {start}",
    start = sym start,
);

extern "C" fn start(stack: *const u64) -> ! {
    // SAFETY: the kernel's initial stack: argc, then argc pointers to NUL-terminated strings.
    let runs = unsafe {
        let argc = *stack;
        let mut n = 0u64;
        if argc > 1 {
            let mut p = *stack.add(2) as *const u8;
            while (*p).is_ascii_digit() {
                n = n * 10 + (*p - b'0') as u64;
                p = p.add(1);
            }
        }
        n
    };
    main(if runs == 0 { 20 } else { runs.min(10_000) })
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(2)
}
