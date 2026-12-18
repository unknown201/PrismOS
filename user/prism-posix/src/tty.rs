//! Console input: what a C program reads from descriptor 0 when it was started at a
//! console.
//!
//! The console service hands out what was typed as bytes, to the holders of the
//! console's own capability only (the shell and the programs started from it; a workload
//! gets none and reads the end of data). A thread of this library, started when the
//! program first reads or waits on the console, takes those bytes and does what a
//! terminal's line discipline does with them, by the `termios` settings the program can
//! read and change (`TCGETS`, `TCSETS`): in canonical mode (the default) a line is edited
//! with backspace, echoed, and given to `read` when Enter ends it, Ctrl-D ends the data;
//! out of canonical mode bytes are given as they come. What is ready to read is one of the
//! program's own waitable things (`local.rs`), so `poll` and `epoll` work on it.
//!
//! With ISIG set, Ctrl-C is SIGINT for the program (`signal.rs`): its handler runs, or by
//! default the program ends by that signal. Ctrl-Z and Ctrl-\ are bytes like any other.
//! The window size is fixed (`TIOCGWINSZ` in fs.rs); output processing is the console's.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use prism_abi::{console, slots};
use prism_rt::{ipc, thread};
use spin::{Mutex, Once};

use crate::local::Wake;
use crate::{EAGAIN, EFAULT, R, bytes, bytes_mut};

const ICRNL: u32 = 0x100;
const ISIG: u32 = 1;
const ICANON: u32 = 2;
const ECHO: u32 = 8;
const VINTR: usize = 0;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;

/// The kernel's `struct termios` as `TCGETS` carries it: four flag words, the line
/// discipline's number, 19 control characters.
#[derive(Clone, Copy)]
struct Termios {
    iflag: u32,
    oflag: u32,
    cflag: u32,
    lflag: u32,
    line: u8,
    cc: [u8; 19],
}

/// What a Linux terminal starts with: canonical, echoing, signals on, CR read as NL.
const DEFAULT: Termios = Termios {
    iflag: ICRNL | 0x400,
    oflag: 5,
    cflag: 0xbf,
    lflag: 0x8a3b,
    line: 0,
    // VINTR ^C, VQUIT ^\, VERASE DEL, VKILL ^U, VEOF ^D, VTIME 0, VMIN 1, then the rest.
    cc: [3, 0x1c, 0x7f, 0x15, 4, 0, 1, 0, 0x11, 0x13, 0x1a, 0, 0x12, 0x0f, 0x17, 0x16, 0, 0, 0],
};

struct State {
    termios: Termios,
    /// What `read` may take.
    ready: VecDeque<u8>,
    /// The line being typed (canonical mode).
    line: Vec<u8>,
    /// Ends of data typed (Ctrl-D on an empty line): each makes one `read` return 0.
    ends: u32,
    /// No input will ever come (the program holds no right to the console's input).
    closed: bool,
}

pub struct Tty {
    st: Mutex<State>,
    pub(crate) wake: Wake,
    started: AtomicBool,
}

static TTY: Once<Arc<Tty>> = Once::new();

/// The program's console input; its thread is started by the first call.
pub fn tty() -> Arc<Tty> {
    let t = TTY.call_once(|| Arc::new(Tty { st: Mutex::new(State { termios: DEFAULT, ready: VecDeque::new(), line: Vec::new(), ends: 0, closed: false }), wake: Wake::new(), started: AtomicBool::new(false) }));
    if !t.started.swap(true, Ordering::AcqRel) && thread::spawn(pump, 0).is_err() {
        t.st.lock().closed = true;
    }
    t.clone()
}

/// In a forked child (`fork.rs`): the terminal's settings stay; what was typed and not
/// read is the parent's, and so is the thread that reads the console.
pub(crate) fn after_fork() {
    if let Some(t) = TTY.get() {
        // SAFETY: the one thread of a new process; a lock its copy shows held is nobody's.
        unsafe { t.st.force_unlock() };
        let mut st = t.st.lock();
        st.ready.clear();
        st.line.clear();
        st.ends = 0;
        st.closed = false;
        t.started.store(false, Ordering::Release);
    }
}

/// The settings alone (an `ioctl` must not start the thread).
fn settings() -> &'static Arc<Tty> {
    TTY.call_once(|| Arc::new(Tty { st: Mutex::new(State { termios: DEFAULT, ready: VecDeque::new(), line: Vec::new(), ends: 0, closed: false }), wake: Wake::new(), started: AtomicBool::new(false) }))
}

fn echo(text: &[u8]) {
    let _ = ipc::Message::new(console::WRITE).bytes(text).call(slots::ARG0);
}

/// The thread: takes what is typed from the console service and feeds the discipline.
extern "C" fn pump(_arg: u64) -> ! {
    let t = settings().clone();
    let ntf = match ipc::Message::new(console::SUBSCRIBE).call(slots::ARG0) {
        Ok(r) if r.label() == 0 => r.caps().first().copied(),
        _ => None,
    };
    let Some(ntf) = ntf else {
        // Not the console's own capability: there is no input, now or later.
        t.st.lock().closed = true;
        t.wake.notify();
        prism_rt::sys::thread_exit()
    };
    let mut buf = [0u8; console::MAX_BYTES];
    loop {
        let n = match ipc::Message::new(console::READ).call(slots::ARG0) {
            Ok(r) if r.label() == 0 => r.bytes_at(1, &mut buf),
            _ => 0,
        };
        if n == 0 {
            // Woken by input; once a second anyway (a console restarted by an update
            // knows no subscribers, but still answers READ).
            let _ = ipc::timer_set(ntf, 1000, 2);
            let _ = ipc::wait(ntf);
            continue;
        }
        for &b in &buf[..n] {
            t.input(b);
        }
        t.wake.notify();
    }
}

impl Tty {
    /// One byte from the keyboard, by the settings as they are now.
    fn input(&self, byte: u8) {
        let mut st = self.st.lock();
        let tio = st.termios;
        let b = if byte == b'\r' && tio.iflag & ICRNL != 0 { b'\n' } else { byte };
        let echoing = tio.lflag & ECHO != 0;
        if tio.lflag & ISIG != 0 && b == tio.cc[VINTR] {
            // SIGINT: its handler at the program's next call (a read asleep on this
            // console is woken for it), or, by default, the program's end here and now.
            drop(st);
            echo(b"^C\r\n");
            crate::signal::from_outside(crate::signal::SIGINT);
            return;
        }
        if tio.lflag & ICANON == 0 {
            st.ready.push_back(b);
            drop(st);
            if echoing {
                echo(if b == b'\n' { b"\r\n" } else { core::slice::from_ref(&b) });
            }
            return;
        }
        if b == tio.cc[VERASE] || b == 8 {
            let erased = st.line.pop().is_some();
            drop(st);
            if erased && echoing {
                echo(b"\x08 \x08");
            }
        } else if b == tio.cc[VKILL] {
            let n = core::mem::take(&mut st.line).len();
            drop(st);
            if echoing {
                for _ in 0..n {
                    echo(b"\x08 \x08");
                }
            }
        } else if b == tio.cc[VEOF] {
            // What is typed so far is given without a newline; nothing typed: the end.
            let line = core::mem::take(&mut st.line);
            if line.is_empty() {
                st.ends += 1;
            } else {
                st.ready.extend(line);
            }
        } else if b == b'\n' {
            let line = core::mem::take(&mut st.line);
            st.ready.extend(line);
            st.ready.push_back(b'\n');
            drop(st);
            if echoing {
                echo(b"\r\n");
            }
        } else {
            st.line.push(b);
            drop(st);
            if echoing {
                echo(core::slice::from_ref(&b));
            }
        }
    }

    pub fn readable(&self) -> bool {
        let st = self.st.lock();
        !st.ready.is_empty() || st.ends > 0 || st.closed
    }

    pub fn closed(&self) -> bool {
        self.st.lock().closed
    }

    /// `read`: in canonical mode at most one line; otherwise what there is.
    pub fn read(&self, nonblock: bool, out: &mut [u8]) -> R {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            let seen = self.wake.version();
            {
                let mut st = self.st.lock();
                if !st.ready.is_empty() {
                    let canonical = st.termios.lflag & ICANON != 0;
                    let mut n = 0;
                    while n < out.len() {
                        let Some(b) = st.ready.pop_front() else { break };
                        out[n] = b;
                        n += 1;
                        if canonical && b == b'\n' {
                            break;
                        }
                    }
                    return Ok(n as i64);
                }
                if st.ends > 0 {
                    st.ends -= 1;
                    return Ok(0);
                }
                if st.closed {
                    return Ok(0);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if self.wake.sleep(seen, 0) {
                return Err(crate::signal::EINTR);
            }
        }
    }
}

/// `ioctl(TCGETS)` on a console descriptor.
pub fn get(out: i64) -> R {
    if out == 0 {
        return Err(EFAULT);
    }
    let t = settings().st.lock().termios;
    // SAFETY: the C library's `struct termios`, at least the kernel's 36 bytes.
    let b = unsafe { bytes_mut(out, 36)? };
    for (i, w) in [t.iflag, t.oflag, t.cflag, t.lflag].into_iter().enumerate() {
        b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    b[16] = t.line;
    b[17..36].copy_from_slice(&t.cc);
    Ok(0)
}

/// `ioctl(TCSETS)`, `TCSETSW`, `TCSETSF` (the last also drops what was typed and not read).
pub fn set(from: i64, flush: bool) -> R {
    // SAFETY: as `get`.
    let b = unsafe { bytes(from, 36)? };
    let word = |i: usize| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
    let mut cc = [0u8; 19];
    cc.copy_from_slice(&b[17..36]);
    let t = settings();
    let mut st = t.st.lock();
    let was_canonical = st.termios.lflag & ICANON != 0;
    st.termios = Termios { iflag: word(0), oflag: word(1), cflag: word(2), lflag: word(3), line: b[16], cc };
    if flush {
        st.ready.clear();
        st.line.clear();
        st.ends = 0;
    } else if was_canonical && st.termios.lflag & ICANON == 0 {
        // Leaving canonical mode: what was typed of the current line is readable now.
        let line = core::mem::take(&mut st.line);
        st.ready.extend(line);
    }
    drop(st);
    t.wake.notify();
    Ok(0)
}
