//! COM1 16550 UART. The kernel's primary debug channel and, through the console service,
//! the user's terminal on the Proxmox VM.

use spin::Mutex;
use uart_16550::SerialPort;

const COM1: u16 = 0x3F8;

static PORT: Mutex<Option<SerialPort>> = Mutex::new(None);

pub fn init() {
    // SAFETY: COM1 is the standard legacy UART base; QEMU and Proxmox both provide it.
    let mut port = unsafe { SerialPort::new(COM1) };
    port.init();
    *PORT.lock() = Some(port);
}

pub fn with_port<R>(f: impl FnOnce(&mut SerialPort) -> R) -> Option<R> {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut guard = PORT.lock();
        guard.as_mut().map(f)
    })
}

/// Used only on the panic path, where the previous holder is never coming back.
pub fn force_unlock() {
    // SAFETY: called with interrupts disabled from the panic handler; any holder is dead.
    unsafe { PORT.force_unlock() };
}

/// Non-blocking read of one byte, if available.
#[allow(dead_code)]
pub fn try_read() -> Option<u8> {
    with_port(|p| p.try_receive().ok()).flatten()
}
