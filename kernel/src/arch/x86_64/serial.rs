//! COM1 16550 UART. The kernel's primary debug channel and, through the console service,
//! the user's terminal on the Proxmox VM.
//!
//! Output is asynchronous. Writers append to a ring buffer under a lock held for the
//! copy only; idle CPUs and the timer tick push bytes to the UART as fast as it takes
//! them (`drain`). Nobody busy-waits on the UART with interrupts off any more: at
//! 115200 baud a byte is 87 us and a 4 KiB console chunk 350 ms, and a supervisor thread
//! stuck behind a console flood took its CPU's Linux world and every TLB shootdown with
//! it (piper, 2026-11-07). When the ring is full, bytes are dropped and counted; a user
//! program's writes (the console) stop at a high-water mark so the kernel's and the
//! supervisor's lines still get through. The panic path flushes synchronously.

use core::sync::atomic::{AtomicU64, Ordering};

use spin::Mutex;
use uart_16550::SerialPort;

const COM1: u16 = 0x3F8;
/// Bytes the ring holds (the console's `store cat` of a log is a few hundred KiB).
const RING: usize = 1 << 18;
/// What user programs may fill; the rest is kept for the kernel's own lines.
const USER_HIGH_WATER: usize = RING / 4 * 3;

static PORT: Mutex<Option<SerialPort>> = Mutex::new(None);

struct Ring {
    buf: [u8; RING],
    /// Bytes ever written and ever sent; the difference is what waits.
    written: usize,
    sent: usize,
}

static OUT: Mutex<Ring> = Mutex::new(Ring { buf: [0; RING], written: 0, sent: 0 });
/// Bytes dropped because the ring was full (diagnostics).
pub static DROPPED: AtomicU64 = AtomicU64::new(0);

impl Ring {
    fn pending(&self) -> usize {
        self.written - self.sent
    }

    fn push(&mut self, bytes: &[u8], limit: usize) -> usize {
        let room = limit.saturating_sub(self.pending());
        let n = bytes.len().min(room);
        for &b in &bytes[..n] {
            self.buf[self.written % RING] = b;
            self.written += 1;
        }
        if n < bytes.len() {
            DROPPED.fetch_add((bytes.len() - n) as u64, Ordering::Relaxed);
        }
        n
    }
}

pub fn init() {
    // SAFETY: COM1 is the standard legacy UART base; QEMU and Proxmox both provide it.
    let mut port = unsafe { SerialPort::new(COM1) };
    port.init();
    *PORT.lock() = Some(port);
}

/// Queue bytes for the UART. A `user` write (the console program) stops at the high-water
/// mark. Returns how many bytes were taken.
pub fn write(bytes: &[u8], user: bool) -> usize {
    x86_64::instructions::interrupts::without_interrupts(|| {
        OUT.lock().push(bytes, if user { USER_HIGH_WATER } else { RING })
    })
}

/// Push queued bytes to the UART as far as it takes them without waiting (from the idle
/// loop and the timer tick). True when at least one byte went out.
pub fn drain() -> bool {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let Some(mut port) = PORT.try_lock() else { return false };
        let Some(p) = port.as_mut() else { return false };
        let Some(mut r) = OUT.try_lock() else { return false };
        let mut any = false;
        while r.pending() > 0 {
            let b = r.buf[r.sent % RING];
            if p.try_send_raw(b).is_err() {
                break;
            }
            r.sent += 1;
            any = true;
        }
        any
    })
}

/// Everything queued, synchronously: the panic path, after `force_unlock`, with
/// interrupts off.
pub fn flush_sync() {
    let mut port = PORT.lock();
    let Some(p) = port.as_mut() else { return };
    let mut r = OUT.lock();
    while r.pending() > 0 {
        let b = r.buf[r.sent % RING];
        p.send_raw(b);
        r.sent += 1;
    }
}

pub fn with_port<R>(f: impl FnOnce(&mut SerialPort) -> R) -> Option<R> {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut guard = PORT.lock();
        guard.as_mut().map(f)
    })
}

/// Used only on the panic path, where the previous holders are never coming back.
pub fn force_unlock() {
    // SAFETY: called with interrupts disabled from the panic handler; any holder is dead.
    unsafe {
        PORT.force_unlock();
        OUT.force_unlock();
    }
}

/// Non-blocking read of one byte, if available.
#[allow(dead_code)]
pub fn try_read() -> Option<u8> {
    with_port(|p| p.try_receive().ok()).flatten()
}
