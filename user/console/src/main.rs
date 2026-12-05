//! `console`: owns COM1, the PS/2 keyboard and the framebuffer. Serves the console
//! protocol (`prism_abi::console`) on the endpoint in `ARG0`.
//!
//! Three threads: the server loop (this one), an input thread that waits on the IRQ
//! notification, drains the UART and keyboard, and signals subscribers, and a draw thread
//! that shows the text on the framebuffer. The server loop only writes characters into a
//! grid in memory; drawing is the draw thread's, at the programs' priority, some 30 times
//! a second at most. (The server loop drew and scrolled the pixels itself: 130 ms a line
//! at 1280x800 under QEMU, 0.9 s for a `ps`, at the services' priority, and whatever
//! needed its CPU stood still that long: a Linux program's 100 ms sleep took 0.94 s.)

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use pc_keyboard::layouts::Us104Key;
use pc_keyboard::{DecodedKey, HandleControl, KeyCode, PS2Keyboard, ScancodeSet1};
use prism_abi::console::{CLEAR, MAX_BYTES, READ, SUBSCRIBE, WRITE};
use prism_abi::{CapSlot, PROGRAM_INFO_MAGIC, ProgramInfo, Rights, Syscall, slots};
use prism_fbtext::{Geometry, PixelFormat, TextGrid, TextRenderer};
use prism_rt::sys::{check, syscall3, syscall4};
use prism_rt::{cap, dprintln, ipc, mem, thread};
use spin::Mutex;

prism_rt::entry!(main);

const COM1: u64 = 0x3F8;
const IRQ_SERIAL: u64 = 4;
const IRQ_KEYBOARD: u64 = 1;

struct Shared {
    input: VecDeque<u8>,
    subscribers: Vec<CapSlot>,
}

static SHARED: Mutex<Shared> = Mutex::new(Shared {
    input: VecDeque::new(),
    subscribers: Vec::new(),
});

static IRQ_NTF: Mutex<CapSlot> = Mutex::new(0);

// --- the screen ----------------------------------------------------------------------------

/// The screen's text handed from the server loop to the draw thread without either
/// waiting for the other (they run at different priorities: a lock held by the preempted
/// draw thread would stop the server loop). Three copies: the one the server loop writes
/// next, the newest complete one, and the one the draw thread reads.
struct Frames(core::cell::UnsafeCell<[Vec<u8>; 3]>);
// SAFETY: a copy is touched only by the thread that holds its index (`NEWEST` hands
// indices over whole).
unsafe impl Sync for Frames {}
static FRAMES: Frames = Frames(core::cell::UnsafeCell::new([Vec::new(), Vec::new(), Vec::new()]));
/// The index of the newest complete copy; `FRESH` set when the draw thread has not taken it.
static NEWEST: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(1);
const FRESH: u8 = 0x80;
static DRAW_NTF: Mutex<CapSlot> = Mutex::new(0);
static RENDERER: Mutex<Option<TextRenderer<'static>>> = Mutex::new(None);

/// The server loop's side: the grid as it is now becomes the newest copy.
fn publish(grid: &TextGrid, back: &mut u8) {
    use core::sync::atomic::Ordering;
    // SAFETY: `back` is the server loop's own copy until the swap below.
    let frames = unsafe { &mut *FRAMES.0.get() };
    grid.copy_to(&mut frames[*back as usize]);
    *back = NEWEST.swap(*back | FRESH, Ordering::AcqRel) & 3;
    let _ = ipc::signal(*DRAW_NTF.lock(), 1);
}

extern "C" fn draw_thread(_arg: u64) -> ! {
    use core::sync::atomic::Ordering;
    let ntf = *DRAW_NTF.lock();
    let pace = ipc::notification_create().expect("pace notification");
    let mut renderer = RENDERER.lock().take().expect("renderer");
    let mut front = 2u8;
    // SAFETY: only lengths are read here; the copies were sized before this thread started.
    let mut shown = alloc::vec![b' '; unsafe { (&*FRAMES.0.get())[0].len() }];
    loop {
        let _ = ipc::wait(ntf);
        if NEWEST.load(Ordering::Acquire) & FRESH != 0 {
            front = NEWEST.swap(front, Ordering::AcqRel) & 3;
            // SAFETY: `front` is the draw thread's own copy until its next swap.
            let want = unsafe { &(&*FRAMES.0.get())[front as usize] };
            renderer.show(want, &mut shown);
        }
        // A burst of lines is drawn once, as it stands 30 ms on.
        if ipc::timer_set(pace, 30, 1).is_ok() {
            let _ = ipc::wait(pace);
        }
    }
}
/// Interrupt caps (serial, keyboard) for `IrqAck`.
static IRQ_CAPS: Mutex<(CapSlot, CapSlot)> = Mutex::new((0, 0));

fn irq_ack(slot: CapSlot) {
    let _ = check(prism_rt::sys::syscall1(Syscall::IrqAck, slot as u64));
}

// --- port I/O through the IoPort capability ------------------------------------------

fn inb(port: u64) -> u8 {
    check(syscall3(Syscall::IoPortIn, slots::IO_PORTS as u64, port, 1)).unwrap_or(0) as u8
}

fn outb(port: u64, v: u8) {
    let _ = check(syscall4(Syscall::IoPortOut, slots::IO_PORTS as u64, port, 1, v as u64));
}

// --- serial ------------------------------------------------------------------------------

fn serial_init() {
    outb(COM1 + 1, 0x00); // disable interrupts while configuring
    outb(COM1 + 3, 0x80); // DLAB
    outb(COM1, 0x01); // 115200 baud
    outb(COM1 + 1, 0x00);
    outb(COM1 + 3, 0x03); // 8N1
    outb(COM1 + 2, 0xC7); // FIFO on, clear, 14-byte threshold
    outb(COM1 + 4, 0x0B); // DTR, RTS, OUT2 (IRQ enable)
    outb(COM1 + 1, 0x01); // receive-data-available interrupt
}

/// Through the kernel, whose serial lock keeps a WRITE in one piece: the kernel log and
/// services on other CPUs write to the same port, and lines used to interleave mid-word.
fn serial_write(bytes: &[u8]) {
    prism_rt::sys::serial_write(bytes);
}

fn serial_drain(out: &mut VecDeque<u8>) -> bool {
    let mut any = false;
    while inb(COM1 + 5) & 0x01 != 0 {
        out.push_back(inb(COM1));
        any = true;
    }
    any
}

// --- input thread --------------------------------------------------------------------------

extern "C" fn input_thread(_arg: u64) -> ! {
    let ntf = *IRQ_NTF.lock();
    let mut kbd = PS2Keyboard::new(ScancodeSet1::new(), Us104Key, HandleControl::Ignore);
    loop {
        let bits = ipc::wait(ntf).unwrap_or(0);
        let mut pushed = false;
        let (irq_serial, irq_kbd) = *IRQ_CAPS.lock();
        if bits & (1 << IRQ_SERIAL) != 0 {
            let mut sh = SHARED.lock();
            pushed |= serial_drain(&mut sh.input);
            drop(sh);
            irq_ack(irq_serial);
        }
        if bits & (1 << IRQ_KEYBOARD) != 0 {
            // Drain the PS/2 output buffer while status bit 0 says data is pending.
            while inb(0x64) & 0x01 != 0 {
                let sc = inb(0x60);
                if let Ok(Some(ev)) = kbd.add_byte(sc)
                    && let Some(key) = kbd.process_keyevent(ev)
                {
                    let mut sh = SHARED.lock();
                    match key {
                        DecodedKey::Unicode(c) => {
                            let mut buf = [0u8; 4];
                            let s = c.encode_utf8(&mut buf);
                            sh.input.extend(s.bytes());
                            pushed = true;
                        }
                        DecodedKey::RawKey(KeyCode::ArrowUp) => {
                            sh.input.extend(b"\x1b[A");
                            pushed = true;
                        }
                        DecodedKey::RawKey(KeyCode::ArrowDown) => {
                            sh.input.extend(b"\x1b[B");
                            pushed = true;
                        }
                        DecodedKey::RawKey(_) => {}
                    }
                }
            }
            irq_ack(irq_kbd);
        }
        if pushed {
            let subs: Vec<CapSlot> = SHARED.lock().subscribers.clone();
            for s in subs {
                let _ = ipc::signal(s, 1);
            }
        }
    }
}

// --- server --------------------------------------------------------------------------------

fn main(_arg: u64) {
    let info = ProgramInfo::current();
    assert_eq!(info.magic, PROGRAM_INFO_MAGIC);

    // Framebuffer.
    let fb = &info.framebuffer;
    let mut renderer = PixelFormat::from_abi(fb.format).and_then(|format| {
        let va = mem::map_frame(slots::FRAMEBUFFER, fb.frames as u64, Rights::RW).ok()?;
        // SAFETY: `frames` pages of device memory were just mapped writable at va.
        let buf = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, fb.frames as usize * 4096) };
        Some(TextRenderer::new(
            buf,
            Geometry {
                width: fb.width as usize,
                height: fb.height as usize,
                stride: fb.stride as usize,
                bytes_per_pixel: fb.bytes_per_pixel as usize,
                format,
            },
        ))
    });

    // The text goes into a grid; the draw thread shows it (see the module text).
    let mut grid = renderer.as_ref().map(|r| TextGrid::new(r.columns(), r.rows()));
    let mut back = 0u8;
    if let Some(g) = &grid {
        // SAFETY: no other thread yet.
        for f in unsafe { (&mut *FRAMES.0.get()).iter_mut() } {
            *f = alloc::vec![b' '; g.len()];
        }
        *DRAW_NTF.lock() = ipc::notification_create().expect("draw notification");
        *RENDERER.lock() = renderer.take();
        let t = thread::spawn(draw_thread, 0).expect("draw thread");
        let _ = thread::set_priority(t, prism_abi::PRIORITY_DEFAULT);
    }

    serial_init();

    // Interrupts: one notification, a bit per IRQ.
    let ntf = ipc::notification_create().expect("irq notification");
    *IRQ_NTF.lock() = ntf;
    let irq_serial = check(syscall4(Syscall::IrqBind, slots::IRQ_CONTROL as u64, IRQ_SERIAL, ntf as u64, 1 << IRQ_SERIAL))
        .expect("bind serial irq") as CapSlot;
    let irq_kbd = check(syscall4(Syscall::IrqBind, slots::IRQ_CONTROL as u64, IRQ_KEYBOARD, ntf as u64, 1 << IRQ_KEYBOARD))
        .expect("bind keyboard irq") as CapSlot;
    *IRQ_CAPS.lock() = (irq_serial, irq_kbd);
    // Flush any stale keyboard byte so the controller raises fresh interrupts.
    while inb(0x64) & 0x01 != 0 {
        let _ = inb(0x60);
    }

    thread::spawn(input_thread, 0).expect("input thread");
    dprintln!("console: ready ({}x{} framebuffer, COM1, PS/2)", fb.width, fb.height);

    let ep = slots::ARG0;
    // Tells readers this is a new console (after a package update) with no subscribers yet.
    let instance = prism_rt::sys::uptime_ms().max(1);
    let mut scratch = [0u8; MAX_BYTES];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        // Keystrokes go only to the console's own capability (badge 0: the shell, and the
        // programs procd starts from it, which get a copy). One reached through the fabric
        // (`console@node`) carries its caller's badge: it may write, never read what is
        // typed (`store unlock <secret>`, a login).
        let reader = msg.badge() == 0;
        let reply = match msg.label() {
            READ | SUBSCRIBE if !reader => ipc::Message::new(1).bytes(b"not allowed: the console's input is its own"),
            WRITE => {
                let n = msg.bytes_at(0, &mut scratch);
                serial_write(&scratch[..n]);
                if let Some(g) = grid.as_mut() {
                    for &b in &scratch[..n] {
                        g.write_byte(b);
                    }
                    publish(g, &mut back);
                }
                ipc::Message::new(0)
            }
            READ => {
                let mut sh = SHARED.lock();
                let n = sh.input.len().min(MAX_BYTES);
                for (i, b) in sh.input.drain(..n).enumerate() {
                    scratch[i] = b;
                }
                drop(sh);
                ipc::Message::new(0).word(instance).bytes(&scratch[..n])
            }
            SUBSCRIBE => {
                let n = ipc::notification_create().expect("subscriber notification");
                // Keep a send-only copy for ourselves; give the client the wait side.
                let mine = cap::copy(0, n, 0, Rights::SEND).expect("copy");
                SHARED.lock().subscribers.push(mine);
                ipc::Message::new(0).cap(n)
            }
            CLEAR => {
                serial_write(b"\x1b[2J\x1b[H");
                if let Some(g) = grid.as_mut() {
                    g.clear();
                    publish(g, &mut back);
                }
                ipc::Message::new(0)
            }
            other => {
                dprintln!("console: unknown request {other}");
                ipc::Message::new(u64::MAX)
            }
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}
