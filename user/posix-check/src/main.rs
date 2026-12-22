//! `posix-check`: the native libc's bottom half (`user/prism-posix`), asked the way musl
//! will ask it: by call number, with C strings and C structures. No C code and no musl
//! yet (M1 of docs/proposals/2026-11-29-native-node.md); this is the half that needs no C
//! compiler. Prints one line a step and `posix-check: OK`.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use prism_posix::{__prism_call, nr};

mod faults;
mod hostile;
mod io;
mod maps;
mod serve;
mod threads;
mod watch_abuse;

prism_rt::entry!(main);

pub(crate) fn call(n: i64, a: [i64; 6]) -> i64 {
    // SAFETY: every pointer passed below is to memory of this program, sized as the call wants.
    unsafe { __prism_call(n, a[0], a[1], a[2], a[3], a[4], a[5]) }
}

pub(crate) fn say(text: &str) {
    call(nr::WRITE, [1, text.as_ptr() as i64, text.len() as i64, 0, 0, 0]);
}

fn c(s: &str) -> Vec<u8> {
    let mut v = Vec::from(s.as_bytes());
    v.push(0);
    v
}

pub(crate) struct Check {
    pub(crate) failed: u32,
}

impl Check {
    pub(crate) fn step(&mut self, what: &str, ok: bool, detail: String) {
        if !ok {
            self.failed += 1;
        }
        say(&format!("posix-check: {} {what}{}{detail}\n", if ok { "ok  " } else { "FAIL" }, if detail.is_empty() { "" } else { ": " }));
    }
}

const PROT_RW: i64 = 3;
const MAP_PRIVATE_ANON: i64 = 0x22;
const MAP_FIXED: i64 = 0x10;

fn memory(k: &mut Check) {
    let len = 8i64 << 20;
    let at = call(nr::MMAP, [0, len, PROT_RW, MAP_PRIVATE_ANON, -1, 0]);
    k.step("mmap of 8 MiB", at > 0, format!("{at:#x}"));
    if at <= 0 {
        return;
    }
    // SAFETY: the mapping just made, 8 MiB, readable and writable.
    let m = unsafe { core::slice::from_raw_parts_mut(at as *mut u8, len as usize) };
    k.step("fresh memory reads zero", m.iter().step_by(4096).all(|&b| b == 0) && m[len as usize - 1] == 0, String::new());
    for (i, b) in m.iter_mut().enumerate().step_by(1021) {
        *b = (i % 251) as u8 + 1;
    }
    k.step("written memory keeps its contents", m.iter().enumerate().step_by(1021).all(|(i, &b)| b == (i % 251) as u8 + 1), String::new());
    // DONTNEED of the second megabyte: zero there, the rest as it was.
    let r = call(nr::MADVISE, [at + (1 << 20), 1 << 20, 4, 0, 0, 0]);
    k.step("madvise(DONTNEED) zeroes its range only", r == 0 && m[1 << 20..2 << 20].iter().all(|&b| b == 0) && m[0] == 1 && m[(2 << 20) + 1021 - (2 << 20) % 1021] != 0, format!("{r}"));
    // Read-only and back: the contents stay.
    let (ro, rw) = (call(nr::MPROTECT, [at, 1 << 20, 1, 0, 0, 0]), call(nr::MPROTECT, [at, 1 << 20, PROT_RW, 0, 0, 0]));
    m[5] = 77;
    k.step("mprotect to read-only and back keeps the contents", ro == 0 && rw == 0 && m[0] == 1 && m[5] == 77, format!("{ro} {rw}"));
    // A fixed mapping over part of it is fresh memory.
    let fixed = call(nr::MMAP, [at + (4 << 20), 1 << 20, PROT_RW, MAP_PRIVATE_ANON | MAP_FIXED, -1, 0]);
    k.step("MAP_FIXED over a mapping gives zeroed memory there", fixed == at + (4 << 20) && m[4 << 20..5 << 20].iter().all(|&b| b == 0), format!("{fixed:#x}"));
    let un = call(nr::MUNMAP, [at, len, 0, 0, 0, 0]);
    let again = call(nr::MMAP, [0, len, PROT_RW, MAP_PRIVATE_ANON, -1, 0]);
    // SAFETY: the new mapping.
    let m2 = unsafe { core::slice::from_raw_parts(again as *const u8, len as usize) };
    k.step("munmap, and the addresses mapped again read zero", un == 0 && again == at && m2.iter().step_by(509).all(|&b| b == 0), format!("{un} {again:#x}"));
    call(nr::MUNMAP, [again, len, 0, 0, 0, 0]);
    let exec = call(nr::MMAP, [0, 4096, 7, MAP_PRIVATE_ANON, -1, 0]);
    k.step("writable and executable memory is refused (EACCES)", exec == -13, format!("{exec}"));
    let hole = call(nr::MPROTECT, [at, 4096, 1, 0, 0, 0]);
    k.step("mprotect of unmapped addresses is ENOMEM", hole == -12, format!("{hole}"));
    let brk = call(nr::BRK, [0; 6]);
    k.step("no program break (malloc must use mmap)", brk == -12, format!("{brk}"));
}

fn time(k: &mut Check) {
    let mut ts = [0i64; 2];
    let p = ts.as_mut_ptr() as i64;
    let r = call(nr::CLOCK_GETTIME, [0, p, 0, 0, 0, 0]);
    k.step("the wall clock is past 2026", r == 0 && ts[0] > 1_767_225_600, format!("{} s", ts[0]));
    call(nr::CLOCK_GETTIME, [1, p, 0, 0, 0, 0]);
    let before = ts[0] * 1_000_000_000 + ts[1];
    let pause = [0i64, 20_000_000];
    let r = call(nr::NANOSLEEP, [pause.as_ptr() as i64, 0, 0, 0, 0, 0]);
    call(nr::CLOCK_GETTIME, [1, p, 0, 0, 0, 0]);
    let took = ts[0] * 1_000_000_000 + ts[1] - before;
    k.step("nanosleep of 20 ms on the monotonic clock", r == 0 && (20_000_000..200_000_000).contains(&took), format!("{} us", took / 1000));
    let r = call(nr::CLOCK_GETTIME, [99, p, 0, 0, 0, 0]);
    k.step("an unknown clock is EINVAL", r == -22, format!("{r}"));
}

const O_RDONLY: i64 = 0;
const O_WRONLY: i64 = 1;
const O_RDWR: i64 = 2;
const O_CREAT: i64 = 0x40;
const O_EXCL: i64 = 0x80;
const O_TRUNC: i64 = 0x200;
const O_APPEND: i64 = 0x400;
const O_DIRECTORY: i64 = 0x1_0000;

fn files(k: &mut Check) {
    let dir = c("/var/posix-check");
    let r = call(nr::MKDIR, [dir.as_ptr() as i64, 0o755, 0, 0, 0, 0]);
    k.step("mkdir /var/posix-check (or it exists)", r == 0 || r == -17, format!("{r}"));
    let r = call(nr::CHDIR, [dir.as_ptr() as i64, 0, 0, 0, 0, 0]);
    let mut cwd = [0u8; 64];
    let n = call(nr::GETCWD, [cwd.as_mut_ptr() as i64, 64, 0, 0, 0, 0]);
    k.step("chdir and getcwd", r == 0 && n == 17 && &cwd[..16] == b"/var/posix-check", format!("{r} {n}"));
    // Leftovers of an earlier run.
    for name in ["a.txt", "b.txt"] {
        call(nr::UNLINK, [c(name).as_ptr() as i64, 0, 0, 0, 0, 0]);
    }
    let a = c("a.txt");
    let fd = call(nr::OPEN, [a.as_ptr() as i64, O_RDWR | O_CREAT | O_EXCL, 0o644, 0, 0, 0]);
    k.step("open a new file (relative path, O_CREAT | O_EXCL)", fd >= 3, format!("fd {fd}"));
    let again = call(nr::OPEN, [a.as_ptr() as i64, O_RDWR | O_CREAT | O_EXCL, 0o644, 0, 0, 0]);
    k.step("O_EXCL on an existing file is EEXIST", again == -17, format!("{again}"));
    // 300 KiB in pieces of 7,001 bytes: more than one store message a write, and unaligned.
    let data: Vec<u8> = (0..300 * 1024u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect();
    let mut wrote = 0;
    for piece in data.chunks(7001) {
        let n = call(nr::WRITE, [fd, piece.as_ptr() as i64, piece.len() as i64, 0, 0, 0]);
        if n != piece.len() as i64 {
            break;
        }
        wrote += n as usize;
    }
    k.step("write 300 KiB in pieces", wrote == data.len(), format!("{wrote} bytes"));
    let mut st = [0u8; 144];
    let r = call(nr::FSTAT, [fd, st.as_mut_ptr() as i64, 0, 0, 0, 0]);
    let size = i64::from_le_bytes(st[48..56].try_into().unwrap());
    let mode = u32::from_le_bytes(st[24..28].try_into().unwrap());
    k.step("fstat: a regular file of that size", r == 0 && size == data.len() as i64 && mode & 0o170000 == 0o100000, format!("size {size}, mode {mode:o}"));
    let pos = call(nr::LSEEK, [fd, 0, 0, 0, 0, 0]);
    let mut back = alloc::vec![0u8; data.len()];
    let mut got = 0;
    while got < back.len() {
        let n = call(nr::READ, [fd, back[got..].as_mut_ptr() as i64, (back.len() - got).min(50_000) as i64, 0, 0, 0]);
        if n <= 0 {
            break;
        }
        got += n as usize;
    }
    k.step("seek to the start and read it all back", pos == 0 && got == data.len() && back == data, format!("{got} bytes"));
    let eof = call(nr::READ, [fd, back.as_mut_ptr() as i64, 10, 0, 0, 0]);
    k.step("a read at the end returns 0", eof == 0, format!("{eof}"));
    let mut part = [0u8; 100];
    let n = call(nr::PREAD64, [fd, part.as_mut_ptr() as i64, 100, 123_456, 0, 0]);
    k.step("pread at an offset", n == 100 && part[..] == data[123_456..123_556], format!("{n}"));
    // A second descriptor of the same open file shares its position.
    let dup = call(nr::FCNTL, [fd, 0, 0, 0, 0, 0]);
    call(nr::LSEEK, [fd, 1000, 0, 0, 0, 0]);
    let shared = call(nr::LSEEK, [dup, 0, 1, 0, 0, 0]);
    k.step("a duplicated descriptor shares the file position", dup > fd && shared == 1000, format!("fd {dup} at {shared}"));
    let r = (call(nr::FSYNC, [fd, 0, 0, 0, 0, 0]), call(nr::CLOSE, [dup, 0, 0, 0, 0, 0]), call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]));
    k.step("fsync and close", r == (0, 0, 0), format!("{r:?}"));
    let closed = call(nr::WRITE, [fd, data.as_ptr() as i64, 1, 0, 0, 0]);
    k.step("a closed descriptor is EBADF", closed == -9, format!("{closed}"));
    // Append, then truncate.
    let fd = call(nr::OPEN, [a.as_ptr() as i64, O_WRONLY | O_APPEND, 0, 0, 0, 0]);
    let n = call(nr::WRITE, [fd, b"tail".as_ptr() as i64, 4, 0, 0, 0]);
    let mut st = [0u8; 144];
    call(nr::STAT, [a.as_ptr() as i64, st.as_mut_ptr() as i64, 0, 0, 0, 0]);
    let size = i64::from_le_bytes(st[48..56].try_into().unwrap());
    k.step("O_APPEND writes at the end", n == 4 && size == data.len() as i64 + 4, format!("size {size}"));
    let t = call(nr::FTRUNCATE, [fd, 10, 0, 0, 0, 0]);
    call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]);
    call(nr::STAT, [a.as_ptr() as i64, st.as_mut_ptr() as i64, 0, 0, 0, 0]);
    let size = i64::from_le_bytes(st[48..56].try_into().unwrap());
    k.step("ftruncate to 10 bytes", t == 0 && size == 10, format!("size {size}"));
    let ro = call(nr::OPEN, [a.as_ptr() as i64, O_RDONLY, 0, 0, 0, 0]);
    let denied = call(nr::WRITE, [ro, data.as_ptr() as i64, 1, 0, 0, 0]);
    call(nr::CLOSE, [ro, 0, 0, 0, 0, 0]);
    k.step("a write to a read-only descriptor is EBADF", denied == -9, format!("{denied}"));
    let trunc = call(nr::OPEN, [a.as_ptr() as i64, O_WRONLY | O_TRUNC, 0, 0, 0, 0]);
    call(nr::CLOSE, [trunc, 0, 0, 0, 0, 0]);
    call(nr::STAT, [a.as_ptr() as i64, st.as_mut_ptr() as i64, 0, 0, 0, 0]);
    k.step("O_TRUNC empties the file", trunc >= 3 && i64::from_le_bytes(st[48..56].try_into().unwrap()) == 0, String::new());
    // Rename, then the folder's listing.
    let b = c("b.txt");
    let r = call(nr::RENAME, [a.as_ptr() as i64, b.as_ptr() as i64, 0, 0, 0, 0]);
    let old = call(nr::STAT, [a.as_ptr() as i64, st.as_mut_ptr() as i64, 0, 0, 0, 0]);
    k.step("rename; the old name is ENOENT", r == 0 && old == -2, format!("{r} {old}"));
    let d = call(nr::OPEN, [c(".").as_ptr() as i64, O_RDONLY | O_DIRECTORY, 0, 0, 0, 0]);
    let mut buf = [0u8; 2048];
    let n = call(nr::GETDENTS64, [d, buf.as_mut_ptr() as i64, buf.len() as i64, 0, 0, 0]);
    let mut names: Vec<String> = Vec::new();
    let mut at = 0usize;
    while n > 0 && at < n as usize {
        let reclen = u16::from_le_bytes(buf[at + 16..at + 18].try_into().unwrap()) as usize;
        let name = &buf[at + 19..at + reclen];
        names.push(String::from_utf8_lossy(&name[..name.iter().position(|&x| x == 0).unwrap_or(name.len())]).into_owned());
        at += reclen;
    }
    k.step("getdents64 lists the folder", d >= 3 && names.iter().any(|x| x == "b.txt") && !names.iter().any(|x| x == "a.txt") && names.iter().any(|x| x == "."), format!("{names:?}"));
    let at_fd = call(nr::NEWFSTATAT, [d, b.as_ptr() as i64, st.as_mut_ptr() as i64, 0, 0, 0]);
    k.step("fstatat relative to an open folder", at_fd == 0, format!("{at_fd}"));
    call(nr::CLOSE, [d, 0, 0, 0, 0, 0]);
    let notdir = call(nr::OPEN, [b.as_ptr() as i64, O_RDONLY | O_DIRECTORY, 0, 0, 0, 0]);
    k.step("O_DIRECTORY on a file is ENOTDIR", notdir == -20, format!("{notdir}"));
    let r = call(nr::UNLINK, [b.as_ptr() as i64, 0, 0, 0, 0, 0]);
    let gone = call(nr::ACCESS, [b.as_ptr() as i64, 0, 0, 0, 0, 0]);
    k.step("unlink; access then says ENOENT", r == 0 && gone == -2, format!("{r} {gone}"));
    let missing = call(nr::OPEN, [c("/var/posix-check/no/such/file").as_ptr() as i64, O_RDONLY, 0, 0, 0, 0]);
    k.step("opening a missing file is ENOENT", missing == -2, format!("{missing}"));
}

fn devices(k: &mut Check) {
    let null = call(nr::OPEN, [c("/dev/null").as_ptr() as i64, O_RDWR, 0, 0, 0, 0]);
    let mut b = [1u8; 4];
    let (w, r) = (call(nr::WRITE, [null, b.as_ptr() as i64, 4, 0, 0, 0]), call(nr::READ, [null, b.as_mut_ptr() as i64, 4, 0, 0, 0]));
    call(nr::CLOSE, [null, 0, 0, 0, 0, 0]);
    k.step("/dev/null takes writes and reads as empty", null >= 3 && w == 4 && r == 0, format!("{w} {r}"));
    let mut winsize = [0u16; 4];
    let tty = call(nr::IOCTL, [1, 0x5413, winsize.as_mut_ptr() as i64, 0, 0, 0]);
    k.step("standard output is a terminal (TIOCGWINSZ)", tty == 0 && winsize[1] == 80, format!("{} x {}", winsize[1], winsize[0]));
    let mut seed = [0u8; 32];
    let n = call(nr::GETRANDOM, [seed.as_mut_ptr() as i64, 32, 0, 0, 0, 0]);
    let mut other = [0u8; 32];
    call(nr::GETRANDOM, [other.as_mut_ptr() as i64, 32, 0, 0, 0, 0]);
    // 100 KiB more: past the point where the generator is keyed again.
    let mut big = alloc::vec![0u8; 100 << 10];
    let m = call(nr::GETRANDOM, [big.as_mut_ptr() as i64, big.len() as i64, 0, 0, 0, 0]);
    let ones: u32 = big.iter().map(|b| b.count_ones()).sum();
    let balanced = (ones as i64 - (big.len() as i64 * 4)).abs() < big.len() as i64 / 50;
    k.step("getrandom: 32 bytes twice differ, 100 KiB has half its bits set", n == 32 && seed != other && seed.iter().any(|&x| x != 0) && m == big.len() as i64 && balanced, format!("{n} {m}, {ones} of {} bits", big.len() * 8));
    let fd = call(nr::OPEN, [c("/dev/urandom").as_ptr() as i64, O_RDONLY, 0, 0, 0, 0]);
    let mut dev = [0u8; 16];
    let n = call(nr::READ, [fd, dev.as_mut_ptr() as i64, 16, 0, 0, 0]);
    call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]);
    k.step("/dev/urandom reads random bytes", n == 16 && dev.iter().any(|&x| x != 0) && dev[..] != seed[..16], format!("{n}"));
    let unknown = call(999, [0; 6]);
    k.step("a call nobody implements is ENOSYS", unknown == -38, format!("{unknown}"));
    // What C `main` will get.
    let (argc, argv) = prism_posix::argv("posix-check");
    // SAFETY: argc strings and a NULL after them, as `argv` documents.
    let last = unsafe { *argv.add(argc as usize) };
    k.step("argv ends with NULL", argc >= 1 && last.is_null(), format!("argc {argc}"));
}

fn main(_arg: u64) {
    let mut k = Check { failed: 0 };
    // `run posix-check threads [threads [rounds]]`: the thread and futex cases only.
    let mut words = prism_abi::ProgramInfo::current().args().split_whitespace();
    let first = words.next();
    if first == Some("faults") || first == Some("jit") || first == Some("jit-wx") {
        let what = first.unwrap();
        if what == "faults" {
            faults::no_jit(&mut k);
            faults::faults(&mut k);
        } else if what == "jit-wx" {
            faults::jit_wx(&mut k);
        } else {
            faults::jit(&mut k);
        }
        say(&if k.failed == 0 { format!("posix-check: {what} OK\n") } else { format!("posix-check: {what} FAILED ({} steps)\n", k.failed) });
        prism_posix::exit(if k.failed == 0 { 0 } else { 1 });
    }
    // `run posix-hostile`, `posix-hostile-locks`, `posix-hostile-offer`: what a program that
    // talks to procd and the store itself is refused (hostile.rs).
    if first == Some("hostile") {
        hostile::run(&mut k, words);
    }
    if first == Some("watch-abuse") {
        let folder = words.next().unwrap_or("/var/watch-abuse");
        let mut number = || words.next().and_then(|w| w.parse().ok()).unwrap_or(0);
        let (watches, changes) = (number(), number());
        watch_abuse::run(folder, watches, changes);
    }
    if first == Some("serve") {
        serve::run(&mut k);
    }
    // `posix-check tty` (typed as a command: the shell waits): console input.
    if first == Some("tty") {
        maps::tty(&mut k);
        say(&if k.failed == 0 { String::from("posix-check: tty OK
") } else { format!("posix-check: tty FAILED ({} steps)
", k.failed) });
        prism_posix::exit(if k.failed == 0 { 0 } else { 1 });
    }
    // `run posix-check io`: timerfd, pipes, socket pairs and poll.
    if first == Some("io") {
        io::run(&mut k);
        say(&if k.failed == 0 { String::from("posix-check: io OK\n") } else { format!("posix-check: io FAILED ({} steps)\n", k.failed) });
        prism_posix::exit(if k.failed == 0 { 0 } else { 1 });
    }
    if first == Some("threads") {
        let threads = words.next().and_then(|w| w.parse().ok()).unwrap_or(4);
        let rounds = words.next().and_then(|w| w.parse().ok()).unwrap_or(20_000);
        threads::run(&mut k, threads, rounds);
        say(&if k.failed == 0 { String::from("posix-check: threads OK\n") } else { format!("posix-check: threads FAILED ({} steps)\n", k.failed) });
        prism_posix::exit(if k.failed == 0 { 0 } else { 1 });
    }
    say("posix-check: the console, written through the call layer\n");
    memory(&mut k);
    time(&mut k);
    files(&mut k);
    maps::maps(&mut k);
    devices(&mut k);
    say(&if k.failed == 0 { String::from("posix-check: OK\n") } else { format!("posix-check: FAILED ({} steps)\n", k.failed) });
    prism_posix::exit(if k.failed == 0 { 0 } else { 1 });
}
