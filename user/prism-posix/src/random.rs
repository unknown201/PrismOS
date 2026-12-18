//! Random bytes for `getrandom` and `/dev/urandom`, on every CPU.
//!
//! PrismOS has no random device and no kernel call for random bytes; each service that
//! needs them makes its own generator (webd's TLS: `crates/prism-web/src/entropy.rs`). This
//! is the same construction, in the libc: a ChaCha20 stream keyed with a BLAKE3 hash of
//! - the CPU's own generators where it has them: 32 words of RDSEED (a conditioned
//!   entropy source) and of RDRAND (a generator seeded from it);
//! - timing jitter always: the time stamp counter read around 512 yields and system
//!   calls, whose durations depend on everything else the machine is doing;
//! - the uptime, the wall clock and the program's own addresses.
//! The stream is keyed again every 64 KiB with fresh samples and the old stream folded in,
//! so a weak new sample never makes it worse. On a CPU with neither instruction (piper's
//! Westmere) the seed is jitter alone: unpredictable to another program, but not a hardware
//! source. That limit is the machine's, and the same one webd's TLS has today.

use core::arch::x86_64::{__cpuid, __cpuid_count, _rdtsc};

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use spin::Mutex;

static RNG: Mutex<Option<(ChaCha20Rng, usize)>> = Mutex::new(None);

/// In a forked child (`fork.rs`): its random bytes are not its parent's; it seeds anew.
pub(crate) fn after_fork() {
    // SAFETY: the one thread of a new process; a lock its copy shows held is nobody's.
    unsafe { RNG.force_unlock() };
    *RNG.lock() = None;
}
const REKEY_AFTER: usize = 64 * 1024;

fn step(f: impl Fn(&mut u64) -> i32) -> Option<u64> {
    let mut v = 0u64;
    (0..16).any(|_| f(&mut v) == 1).then_some(v)
}

fn seed() -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&prism_rt::sys::uptime_us().to_le_bytes());
    h.update(&prism_rt::sys::wall_ms().to_le_bytes());
    h.update(&(&RNG as *const _ as u64).to_le_bytes());
    let rdrand = __cpuid(1).ecx & (1 << 30) != 0;
    let rdseed = __cpuid(0).eax >= 7 && __cpuid_count(7, 0).ebx & (1 << 18) != 0;
    for i in 0..512u32 {
        // SAFETY: rdtsc is unprivileged.
        let t0 = unsafe { _rdtsc() };
        if i % 8 == 0 {
            prism_rt::sys::yield_now();
        } else {
            let _ = prism_rt::sys::uptime_us();
        }
        // SAFETY: as above.
        let t1 = unsafe { _rdtsc() };
        h.update(&(t1 - t0).to_le_bytes());
        h.update(&t1.to_le_bytes());
        if i % 16 == 0 {
            // SAFETY: each instruction only when CPUID reports it.
            if rdseed && let Some(r) = step(|v| unsafe { core::arch::x86_64::_rdseed64_step(v) }) {
                h.update(&r.to_le_bytes());
            }
            if rdrand && let Some(r) = step(|v| unsafe { core::arch::x86_64::_rdrand64_step(v) }) {
                h.update(&r.to_le_bytes());
            }
        }
    }
    *h.finalize().as_bytes()
}

/// Fill `out` with random bytes. Never fails.
pub fn fill(out: &mut [u8]) {
    let mut g = RNG.lock();
    if g.as_ref().is_none_or(|(_, used)| *used > REKEY_AFTER) {
        let mut s = seed();
        if let Some((old, _)) = g.as_mut() {
            let mut prev = [0u8; 32];
            old.fill_bytes(&mut prev);
            let mut h = blake3::Hasher::new();
            h.update(&s);
            h.update(&prev);
            s = *h.finalize().as_bytes();
        }
        *g = Some((ChaCha20Rng::from_seed(s), 0));
    }
    let (rng, used) = g.as_mut().unwrap();
    rng.fill_bytes(out);
    *used += out.len();
}
