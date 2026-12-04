//! File contents as memory (`mmap` with a descriptor) and console input, through the
//! native libc's bottom half.
//!
//! `maps` runs with the other file cases of `run posix-check` (it needs the store).
//! `posix-check tty`, typed as a command so that the shell waits and the keyboard is the
//! program's, reads what the test types after each `posix-check: type` line.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use prism_posix::nr;

use crate::{Check, call, say};

const PAGE: usize = 4096;

fn c(s: &str) -> Vec<u8> {
    let mut v = Vec::from(s.as_bytes());
    v.push(0);
    v
}

/// In /var/posix-check (the working directory the file cases left).
pub fn maps(k: &mut Check) {
    let name = c("m.bin");
    call(nr::UNLINK, [name.as_ptr() as i64, 0, 0, 0, 0, 0]);
    let fd = call(nr::OPEN, [name.as_ptr() as i64, 2 | 0x40, 0o644, 0, 0, 0]);
    // Two pages and a part of a third.
    let data: Vec<u8> = (0..10_000u32).map(|i| (i.wrapping_mul(40503) >> 7) as u8).collect();
    let wrote = call(nr::WRITE, [fd, data.as_ptr() as i64, data.len() as i64, 0, 0, 0]);
    let at = call(nr::MMAP, [0, data.len() as i64, 1, 2, fd, 0]);
    k.step("mmap of a file, private and read-only", fd >= 3 && wrote == 10_000 && at > 0, format!("{at:#x}"));
    if at <= 0 {
        return;
    }
    // SAFETY: the mapping just made: three pages, readable.
    let m = unsafe { core::slice::from_raw_parts(at as *const u8, 3 * PAGE) };
    k.step("it holds the file's bytes, and zeroes after the file's end", m[..10_000] == data[..] && m[10_000..].iter().all(|&b| b == 0), String::new());
    let ro = call(nr::MPROTECT, [at, PAGE as i64, 3, 0, 0, 0]);
    k.step("a read-only mapping can be made writable like other memory (it is the program's copy)", ro == 0, format!("{ro}"));

    // From an offset, writable: the writes stay in memory.
    let w = call(nr::MMAP, [0, 2 * PAGE as i64, 3, 2, fd, PAGE as i64]);
    // SAFETY: the mapping just made: two pages, readable and writable.
    let wm = unsafe { core::slice::from_raw_parts_mut(w.max(at) as *mut u8, 2 * PAGE) };
    let same = w > 0 && wm[..10_000 - PAGE] == data[PAGE..];
    wm[0] = wm[0].wrapping_add(1);
    wm[5000] = 0xee;
    let mut back = [0u8; 1];
    let n = call(nr::PREAD64, [fd, back.as_mut_ptr() as i64, 1, PAGE as i64, 0, 0]);
    k.step("a private writable mapping from an offset: its writes do not reach the file", same && n == 1 && back[0] == data[PAGE] && wm[0] != data[PAGE], format!("{w:#x}"));
    // The file changes afterwards: the mapping is the program's copy and keeps what it had.
    let other = [0xaau8; 16];
    call(nr::PWRITE64, [fd, other.as_ptr() as i64, 16, 0, 0, 0]);
    k.step("a later write to the file does not change the copy", m[..16] == data[..16], String::new());

    let shared = call(nr::MMAP, [0, PAGE as i64, 1, 1, fd, 0]);
    let odd = call(nr::MMAP, [0, PAGE as i64, 1, 2, fd, 100]);
    let console = call(nr::MMAP, [0, PAGE as i64, 1, 2, 1, 0]);
    let closed = call(nr::MMAP, [0, PAGE as i64, 1, 2, 999, 0]);
    let wx = call(nr::MMAP, [0, PAGE as i64, 7, 2, fd, 0]);
    k.step(
        "refused: an offset inside a page (EINVAL), the console (ENODEV), no descriptor (EBADF), writable and executable (EACCES)",
        (odd, console, closed, wx) == (-22, -19, -9, -13),
        format!("{odd} {console} {closed} {wx}"),
    );
    // A shared mapping is the file as it is now (`c-posix-check` has the rest of it).
    // SAFETY: a page just mapped readable, if the call succeeded.
    let now = shared > 0 && unsafe { core::slice::from_raw_parts(shared as *const u8, 16) } == other;
    k.step("a shared mapping shows the file as it is now", now && call(nr::MUNMAP, [shared, PAGE as i64, 0, 0, 0, 0]) == 0, format!("{shared:#x}"));
    let wo = call(nr::OPEN, [name.as_ptr() as i64, 1, 0, 0, 0, 0]);
    let unreadable = call(nr::MMAP, [0, PAGE as i64, 1, 2, wo, 0]);
    k.step("a file open for writing only cannot be mapped (EACCES)", unreadable == -13, format!("{unreadable}"));
    call(nr::CLOSE, [wo, 0, 0, 0, 0, 0]);
    // The mapping outlives its descriptor.
    call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]);
    let un = (call(nr::MUNMAP, [at, 3 * PAGE as i64, 0, 0, 0, 0]), call(nr::MUNMAP, [w, 2 * PAGE as i64, 0, 0, 0, 0]));
    k.step("the mapping outlives the descriptor; munmap", m.len() == 3 * PAGE && un == (0, 0), format!("{un:?}"));
    call(nr::UNLINK, [name.as_ptr() as i64, 0, 0, 0, 0, 0]);
}

fn read_line(what: &str) -> (i64, [u8; 64]) {
    say(&format!("posix-check: type {what}\n"));
    let mut buf = [0u8; 64];
    let n = call(nr::READ, [0, buf.as_mut_ptr() as i64, 64, 0, 0, 0]);
    (n, buf)
}

pub fn tty(k: &mut Check) {
    const TCGETS: i64 = 0x5401;
    const TCSETS: i64 = 0x5402;
    let mut tio = [0u8; 36];
    let r = call(nr::IOCTL, [0, TCGETS, tio.as_mut_ptr() as i64, 0, 0, 0]);
    let lflag = u32::from_le_bytes(tio[12..16].try_into().unwrap());
    k.step("the console's settings: canonical, echoing, Ctrl-C is the interrupt key", r == 0 && lflag & 0xb == 0xb && tio[17] == 3, format!("{r} lflag {lflag:#x}"));
    let (quiet, _) = crate::io::poll(&[(0, 1)], 0);

    // The test types a line now; poll sleeps until it is complete.
    say("posix-check: type a line\n");
    let (ready, answers) = crate::io::poll(&[(0, 1)], 20_000);
    let mut buf = [0u8; 64];
    let n = call(nr::READ, [0, buf.as_mut_ptr() as i64, 64, 0, 0, 0]);
    k.step("nothing typed: not readable; a typed line: poll wakes, read gives it with its newline", quiet == 0 && ready == 1 && answers == [1] && &buf[..n.max(0) as usize] == b"hello\n", format!("{quiet} {ready} {n} {:?}", core::str::from_utf8(&buf[..n.max(0) as usize])));

    let (n, buf) = read_line("a line with a backspace");
    k.step("backspace takes the last character back", &buf[..n.max(0) as usize] == b"abc\n", format!("{n} {:?}", core::str::from_utf8(&buf[..n.max(0) as usize])));

    let (n, buf) = read_line("two lines at once");
    let (n2, buf2) = { let mut b = [0u8; 64]; (call(nr::READ, [0, b.as_mut_ptr() as i64, 64, 0, 0, 0]), b) };
    k.step("a read gives one line at a time", &buf[..n.max(0) as usize] == b"one\n" && &buf2[..n2.max(0) as usize] == b"two\n", format!("{n} {n2}"));

    // Out of canonical mode, without echo: a key is read when it is pressed.
    let mut raw = tio;
    raw[12..16].copy_from_slice(&(lflag & !0xa).to_le_bytes());
    let set = call(nr::IOCTL, [0, TCSETS, raw.as_ptr() as i64, 0, 0, 0]);
    let (n, buf) = read_line("one key");
    let back = call(nr::IOCTL, [0, TCSETS, tio.as_ptr() as i64, 0, 0, 0]);
    k.step("not canonical: one key is read at once, without a newline", set == 0 && back == 0 && n == 1 && buf[0] == b'q', format!("{set} {n} {:?}", buf[0] as char));

    let (n, _) = read_line("the end of data (Ctrl-D)");
    k.step("Ctrl-D on an empty line: read returns 0", n == 0, format!("{n}"));
    let odd = call(nr::IOCTL, [0, 0x5409, 0, 0, 0, 0]);
    k.step("an ioctl nobody implements is ENOTTY", odd == -25, format!("{odd}"));
}
