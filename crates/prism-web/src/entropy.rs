//! Random bytes for TLS. The node has no random device yet, so the generator is a ChaCha20
//! stream keyed from the best entropy at hand: `rdrand` where the CPU has it (not on
//! piper's Westmere), otherwise timing jitter: the time stamp counter sampled around many
//! yields and IPC round trips, hashed with BLAKE3. The stream is re-keyed every 64 KiB with
//! fresh samples folded in.

use core::arch::x86_64::{__cpuid, _rdtsc};

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use spin::Mutex;

static RNG: Mutex<Option<(ChaCha20Rng, usize)>> = Mutex::new(None);

fn has_rdrand() -> bool {
    __cpuid(1).ecx & (1 << 30) != 0
}

fn rdrand() -> Option<u64> {
    let mut v = 0u64;
    for _ in 0..16 {
        // SAFETY: only called when cpuid says rdrand exists.
        if unsafe { core::arch::x86_64::_rdrand64_step(&mut v) } == 1 {
            return Some(v);
        }
    }
    None
}

/// Gather a seed: hardware randomness when available, timing jitter always.
fn seed() -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&prism_rt::sys::uptime_us().to_le_bytes());
    let use_rdrand = has_rdrand();
    for i in 0..512u32 {
        // SAFETY: rdtsc is unprivileged.
        let t0 = unsafe { _rdtsc() };
        if i % 8 == 0 {
            prism_rt::sys::yield_now();
        } else {
            // A syscall's timing varies with everything else the machine is doing.
            let _ = prism_rt::sys::uptime_us();
        }
        // SAFETY: as above.
        let t1 = unsafe { _rdtsc() };
        h.update(&(t1 - t0).to_le_bytes());
        h.update(&t1.to_le_bytes());
        if use_rdrand && i % 4 == 0 && let Some(r) = rdrand() {
            h.update(&r.to_le_bytes());
        }
    }
    *h.finalize().as_bytes()
}

/// Fill `buf` with random bytes.
pub fn fill(buf: &mut [u8]) {
    let mut g = RNG.lock();
    let need_key = match g.as_ref() {
        None => true,
        Some((_, used)) => *used > 64 * 1024,
    };
    if need_key {
        let mut s = seed();
        if let Some((old, _)) = g.as_mut() {
            // Fold the old stream in so a weak fresh sample never makes things worse.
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
    rng.fill_bytes(buf);
    *used += buf.len();
}

fn prism_getrandom(buf: &mut [u8]) -> Result<(), getrandom::Error> {
    fill(buf);
    Ok(())
}
getrandom::register_custom_getrandom!(prism_getrandom);
