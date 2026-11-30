//! `run posix-check io`: the program's own waitable things through the native libc's
//! bottom half (M4): timerfd, pipes, socket pairs, `poll`, and each of them in an epoll
//! instance. Nothing here needs a network or the store.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, AtomicI64, Ordering};

use prism_posix::nr;
use prism_posix::thread::__prism_clone;

use crate::{Check, call};

const NONBLOCK: i64 = 0x800;
const POLLIN: u16 = 1;
const POLLOUT: u16 = 4;
const POLLERR: u16 = 8;
const POLLHUP: u16 = 0x10;
const POLLNVAL: u16 = 0x20;
const EPOLLIN: u32 = 1;
const EPOLLRDHUP: u32 = 0x2000;
const EPOLLET: u32 = 1 << 31;
const EAGAIN: i64 = -11;

pub(crate) fn now_us() -> i64 {
    let mut ts = [0i64; 2];
    call(nr::CLOCK_GETTIME, [1, ts.as_mut_ptr() as i64, 0, 0, 0, 0]);
    ts[0] * 1_000_000 + ts[1] / 1000
}

pub(crate) fn sleep_ms(ms: i64) {
    let nap = [ms / 1000, ms % 1000 * 1_000_000];
    call(nr::NANOSLEEP, [nap.as_ptr() as i64, 0, 0, 0, 0, 0]);
}

fn read(fd: i64, buf: &mut [u8]) -> i64 {
    call(nr::READ, [fd, buf.as_mut_ptr() as i64, buf.len() as i64, 0, 0, 0])
}

fn write(fd: i64, data: &[u8]) -> i64 {
    call(nr::WRITE, [fd, data.as_ptr() as i64, data.len() as i64, 0, 0, 0])
}

fn close(fd: i64) -> i64 {
    call(nr::CLOSE, [fd, 0, 0, 0, 0, 0])
}

/// `poll` on (descriptor, events): the call's result and each descriptor's answer.
pub(crate) fn poll(fds: &[(i64, u16)], timeout_ms: i64) -> (i64, Vec<u16>) {
    let mut raw = vec![0u8; fds.len() * 8];
    for (k, (fd, events)) in fds.iter().enumerate() {
        raw[k * 8..k * 8 + 4].copy_from_slice(&(*fd as i32).to_le_bytes());
        raw[k * 8 + 4..k * 8 + 6].copy_from_slice(&events.to_le_bytes());
    }
    let r = call(nr::POLL, [raw.as_mut_ptr() as i64, fds.len() as i64, timeout_ms, 0, 0, 0]);
    (r, (0..fds.len()).map(|k| u16::from_le_bytes([raw[k * 8 + 6], raw[k * 8 + 7]])).collect())
}

fn event(events: u32, data: u64) -> [u8; 12] {
    let mut e = [0u8; 12];
    e[..4].copy_from_slice(&events.to_le_bytes());
    e[4..].copy_from_slice(&data.to_le_bytes());
    e
}

/// One `epoll_wait` for one event: (the result, the event's bits, its data word).
fn wait_one(ep: i64, timeout_ms: i64) -> (i64, u32, u64) {
    let mut out = [0u8; 12];
    let n = call(nr::EPOLL_PWAIT, [ep, out.as_mut_ptr() as i64, 1, timeout_ms, 0, 0]);
    (n, u32::from_le_bytes(out[..4].try_into().unwrap()), u64::from_le_bytes(out[4..].try_into().unwrap()))
}

fn pair(call_nr: i64, a: [i64; 6]) -> (i64, i64, i64) {
    let mut fds = [0i32; 2];
    let mut args = a;
    let at = if call_nr == nr::SOCKETPAIR { 3 } else { 0 };
    args[at] = fds.as_mut_ptr() as i64;
    let r = call(call_nr, args);
    (r, fds[0] as i64, fds[1] as i64)
}

/// A thread that sleeps, then writes or closes: what wakes a blocked reader.
struct Later {
    fd: i64,
    after_ms: i64,
    /// What to write; empty: close the descriptor.
    data: &'static [u8],
    result: AtomicI64,
    done: AtomicI32,
}

unsafe extern "C" fn later(arg: *mut c_void) -> i32 {
    // SAFETY: the `Later` leaked for this thread.
    let l = unsafe { &*(arg as *const Later) };
    sleep_ms(l.after_ms);
    l.result.store(if l.data.is_empty() { close(l.fd) } else { write(l.fd, l.data) }, Ordering::Release);
    0
}

fn spawn_later(fd: i64, after_ms: i64, data: &'static [u8]) -> &'static Later {
    const THREAD: u64 = 0x100 | 0x200 | 0x400 | 0x800 | 0x1_0000 | 0x8_0000 | 0x10_0000 | 0x20_0000;
    const STACK: i64 = 256 << 10;
    let l: &'static Later = alloc::boxed::Box::leak(alloc::boxed::Box::new(Later { fd, after_ms, data, result: AtomicI64::new(i64::MIN), done: AtomicI32::new(-1) }));
    let stack = call(nr::MMAP, [0, STACK, 3, 0x22, -1, 0]);
    let tcb = alloc::boxed::Box::leak(alloc::boxed::Box::new([0u64; 8]));
    tcb[0] = tcb.as_ptr() as u64;
    let mut ptid = 0i32;
    // SAFETY: a fresh stack, leaked records, words of our own.
    unsafe { __prism_clone(later, (stack + STACK) as *mut c_void, THREAD, l as *const Later as *mut c_void, &mut ptid, tcb.as_ptr() as u64, l.done.as_ptr()) };
    l
}

fn join(l: &Later) -> i64 {
    loop {
        let v = l.done.load(Ordering::Acquire);
        if v == 0 {
            return l.result.load(Ordering::Acquire);
        }
        call(nr::FUTEX, [l.done.as_ptr() as i64, 128, v as i64, 0, 0, 0]);
    }
}

fn itimerspec(interval_ms: i64, value_ms: i64) -> [i64; 4] {
    [interval_ms / 1000, interval_ms % 1000 * 1_000_000, value_ms / 1000, value_ms % 1000 * 1_000_000]
}

fn timers(k: &mut Check) {
    let t = call(nr::TIMERFD_CREATE, [1, NONBLOCK, 0, 0, 0, 0]);
    let mut count = [0u8; 8];
    let idle = read(t, &mut count);
    k.step("timerfd_create; a timer that is not set reads EAGAIN", t >= 3 && idle == EAGAIN, format!("{t} {idle}"));
    let bad = call(nr::TIMERFD_CREATE, [99, 0, 0, 0, 0, 0]);
    let wrong = [0i64, 0, 0, 2_000_000_000];
    let bad_set = call(nr::TIMERFD_SETTIME, [t, 0, wrong.as_ptr() as i64, 0, 0, 0]);
    k.step("an unknown clock and a bad time are EINVAL", bad == -22 && bad_set == -22, format!("{bad} {bad_set}"));

    let once = itimerspec(0, 30);
    let before = now_us();
    let set = call(nr::TIMERFD_SETTIME, [t, 0, once.as_ptr() as i64, 0, 0, 0]);
    let mut left = [0i64; 4];
    let got = call(nr::TIMERFD_GETTIME, [t, left.as_mut_ptr() as i64, 0, 0, 0, 0]);
    let (early, _) = poll(&[(t, POLLIN)], 0);
    let (ready, answers) = poll(&[(t, POLLIN)], 1000);
    let took = now_us() - before;
    let n = read(t, &mut count);
    let again = read(t, &mut count);
    k.step(
        "a 30 ms timer: time left, poll waits for it, read gives 1 and then EAGAIN",
        set == 0 && got == 0 && left[2] == 0 && (1..=30_000_000).contains(&left[3]) && early == 0 && ready == 1 && answers[0] == POLLIN && (30_000..300_000).contains(&took) && n == 8 && u64::from_le_bytes(count) == 1 && again == EAGAIN,
        format!("left {} ns, poll {early} then {ready} after {took} us, read {n} {again}", left[3]),
    );

    let every = itimerspec(10, 10);
    call(nr::TIMERFD_SETTIME, [t, 0, every.as_ptr() as i64, 0, 0, 0]);
    sleep_ms(55);
    let n = read(t, &mut count);
    let expired = u64::from_le_bytes(count);
    k.step("a 10 ms interval timer read after 55 ms counts its expiries", n == 8 && (4..=8).contains(&expired), format!("{expired}"));
    let off = itimerspec(0, 0);
    let mut old = [0i64; 4];
    let r = call(nr::TIMERFD_SETTIME, [t, 0, off.as_ptr() as i64, old.as_mut_ptr() as i64, 0, 0]);
    sleep_ms(25);
    let quiet = read(t, &mut count);
    k.step("set to zero it stops, and tells what it was", r == 0 && old[1] == 10_000_000 && quiet == EAGAIN, format!("{r} interval {} ns, read {quiet}", old[1]));

    // In an epoll instance: the wait sleeps until the timer expires, with no other limit.
    let ep = call(nr::EPOLL_CREATE1, [0; 6]);
    let add = event(EPOLLIN, 4242);
    call(nr::EPOLL_CTL, [ep, 1, t, add.as_ptr() as i64, 0, 0]);
    let soon = itimerspec(0, 25);
    let before = now_us();
    call(nr::TIMERFD_SETTIME, [t, 0, soon.as_ptr() as i64, 0, 0, 0]);
    let (n, bits, data) = wait_one(ep, -1);
    let took = now_us() - before;
    k.step("epoll_wait without a timeout returns when a timerfd in it expires", n == 1 && bits == EPOLLIN && data == 4242 && (25_000..300_000).contains(&took), format!("{n} after {took} us"));
    read(t, &mut count);
    // An absolute time on the monotonic clock.
    let at = now_us() + 20_000;
    let abs = [0i64, 0, at / 1_000_000, at % 1_000_000 * 1000];
    call(nr::TIMERFD_SETTIME, [t, 1, abs.as_ptr() as i64, 0, 0, 0]);
    let (n, ..) = wait_one(ep, 1000);
    let late = now_us() - at;
    k.step("an absolute time is kept", n == 1 && (0..200_000).contains(&late), format!("{late} us after it"));
    close(t);
    close(ep);

    // A blocking read sleeps until the timer expires.
    let b = call(nr::TIMERFD_CREATE, [1, 0, 0, 0, 0, 0]);
    let before = now_us();
    call(nr::TIMERFD_SETTIME, [b, 0, soon.as_ptr() as i64, 0, 0, 0]);
    let n = read(b, &mut count);
    let took = now_us() - before;
    k.step("a blocking read of a timerfd waits for it", n == 8 && u64::from_le_bytes(count) == 1 && (25_000..300_000).contains(&took), format!("{n} after {took} us"));
    close(b);
}

fn pipes(k: &mut Check) {
    let (r, rd, wr) = pair(nr::PIPE2, [0, NONBLOCK, 0, 0, 0, 0]);
    let mut buf = [0u8; 4096];
    let empty = read(rd, &mut buf);
    let w = write(wr, b"hello pipe");
    let n = read(rd, &mut buf);
    k.step("pipe2: empty it reads EAGAIN, then what was written", r == 0 && rd >= 3 && wr >= 3 && empty == EAGAIN && w == 10 && n == 10 && &buf[..10] == b"hello pipe", format!("{r} {empty} {w} {n}"));
    let wrong_way = (read(wr, &mut buf), write(rd, b"x"));
    k.step("its ends go one way each (EBADF)", wrong_way == (-9, -9), format!("{wrong_way:?}"));

    // Fill it: 64 KiB, then EAGAIN; poll agrees; a read makes room.
    let chunk = [7u8; 4096];
    let mut filled = 0;
    while write(wr, &chunk) == 4096 {
        filled += 4096;
    }
    let full = write(wr, &chunk);
    let (_, a) = poll(&[(rd, POLLIN), (wr, POLLOUT)], 0);
    let took = read(rd, &mut buf);
    let (_, b) = poll(&[(wr, POLLOUT)], 0);
    k.step("a pipe holds 64 KiB; full it writes EAGAIN and is not writable until read from", filled == 65536 && full == EAGAIN && a == [POLLIN, 0] && took == 4096 && b == [POLLOUT], format!("{filled} bytes, {full}, poll {a:?} then {b:?}"));

    // The writer closes: the rest is read, then the end; poll says hang-up.
    close(wr);
    let mut rest = 0;
    loop {
        let n = read(rd, &mut buf);
        if n <= 0 {
            k.step("after the writer closed: the rest, then end of data, and POLLHUP", rest == 65536 - 4096 && n == 0 && poll(&[(rd, POLLIN)], 0).1[0] & POLLHUP != 0, format!("{rest} bytes, then {n}"));
            break;
        }
        rest += n;
    }
    close(rd);

    // The reader closes: a write is EPIPE (SIGPIPE is ignored here, see `run`).
    let (_, rd, wr) = pair(nr::PIPE2, [0, 0, 0, 0, 0, 0]);
    close(rd);
    let broken = write(wr, b"nobody");
    let (_, a) = poll(&[(wr, POLLOUT)], 0);
    k.step("a write with no reader left is EPIPE, and poll says POLLERR", broken == -32 && a[0] & POLLERR != 0, format!("{broken} {a:?}"));
    close(wr);

    // Blocking ends and another thread: a read sleeps until the write, then until the close.
    let (_, rd, wr) = pair(nr::PIPE, [0; 6]);
    let before = now_us();
    let writer = spawn_later(wr, 30, b"from another thread");
    let n = read(rd, &mut buf);
    let took = now_us() - before;
    let wrote = join(writer);
    k.step("a blocking read is woken by another thread's write", n == 19 && wrote == 19 && &buf[..19] == b"from another thread" && (30_000..300_000).contains(&took), format!("{n} after {took} us"));
    let closer = spawn_later(wr, 30, b"");
    let n = read(rd, &mut buf);
    k.step("and by the writer closing (end of data)", n == 0 && join(closer) == 0, format!("{n}"));
    close(rd);

    // Edge-triggered in an epoll instance: one report a write, also while still readable.
    let (_, rd, wr) = pair(nr::PIPE2, [0, NONBLOCK, 0, 0, 0, 0]);
    let ep = call(nr::EPOLL_CREATE1, [0; 6]);
    let add = event(EPOLLIN | EPOLLET, rd as u64);
    call(nr::EPOLL_CTL, [ep, 1, rd, add.as_ptr() as i64, 0, 0]);
    let nothing = wait_one(ep, 0).0;
    write(wr, b"a");
    let (first, second) = (wait_one(ep, 1000).0, wait_one(ep, 0).0);
    write(wr, b"b");
    let (third, fourth) = (wait_one(ep, 1000).0, wait_one(ep, 0).0);
    k.step("edge-triggered: one report for each write, also while it stays readable", (nothing, first, second, third, fourth) == (0, 1, 0, 1, 0), format!("{nothing} {first} {second} {third} {fourth}"));
    // A wait asleep in another thread's time is woken by the write.
    read(rd, &mut buf);
    let before = now_us();
    let writer = spawn_later(wr, 30, b"wake");
    let (n, _, data) = wait_one(ep, 2000);
    let took = now_us() - before;
    join(writer);
    k.step("epoll_wait asleep is woken by a write to a pipe in it", n == 1 && data == rd as u64 && (30_000..300_000).contains(&took), format!("{n} after {took} us"));
    close(rd);
    close(wr);
    close(ep);
}

fn pairs(k: &mut Check) {
    let (r, a, b) = pair(nr::SOCKETPAIR, [1, 1 | NONBLOCK, 0, 0, 0, 0]);
    let mut buf = [0u8; 64];
    let empty = read(a, &mut buf);
    let (w1, w2) = (write(a, b"to b"), write(b, b"to a!"));
    let (n1, first) = (read(b, &mut buf), buf[3]);
    let n2 = read(a, &mut buf);
    k.step("socketpair: a stream each way", r == 0 && empty == EAGAIN && w1 == 4 && w2 == 5 && n1 == 4 && first == b'b' && n2 == 5 && buf[4] == b'!', format!("{r} {empty} {w1} {w2} {n1} {n2}"));
    let wrong = pair(nr::SOCKETPAIR, [2, 1, 0, 0, 0, 0]).0;
    let dgram = pair(nr::SOCKETPAIR, [1, 2, 0, 0, 0, 0]).0;
    k.step("only AF_UNIX stream pairs exist (EAFNOSUPPORT, EOPNOTSUPP)", wrong == -97 && dgram == -95, format!("{wrong} {dgram}"));

    // In an epoll instance: readable, then the peer's shutdown of its writing side.
    let ep = call(nr::EPOLL_CREATE1, [0; 6]);
    let add = event(EPOLLIN | EPOLLRDHUP, 9);
    call(nr::EPOLL_CTL, [ep, 1, b, add.as_ptr() as i64, 0, 0]);
    let quiet = wait_one(ep, 0).0;
    write(a, b"last");
    let (n, bits, _) = wait_one(ep, 1000);
    let down = call(nr::SHUTDOWN, [a, 1, 0, 0, 0, 0]);
    let (n2, bits2, _) = wait_one(ep, 1000);
    let got = read(b, &mut buf);
    let end = read(b, &mut buf);
    let closed_write = write(a, b"x");
    let back = write(b, b"still");
    let heard = read(a, &mut buf);
    k.step(
        "shutdown of one side: the peer reads what was sent, then the end; the other way still works",
        quiet == 0 && n == 1 && bits == EPOLLIN && down == 0 && n2 == 1 && bits2 == EPOLLIN | EPOLLRDHUP && got == 4 && end == 0 && closed_write == -32 && back == 5 && heard == 5,
        format!("{quiet} {n} {bits:#x} {n2} {bits2:#x} {got} {end} {closed_write} {back} {heard}"),
    );
    close(a);
    let gone = write(b, b"x");
    let (_, answers) = poll(&[(b, POLLIN | POLLOUT)], 0);
    k.step("a closed peer: EPIPE, POLLHUP", gone == -32 && answers[0] & POLLHUP != 0, format!("{gone} {answers:?}"));
    close(b);
    close(ep);
}

fn polls(k: &mut Check) {
    let (_, rd, wr) = pair(nr::PIPE2, [0, NONBLOCK, 0, 0, 0, 0]);
    let before = now_us();
    let (n, answers) = poll(&[(rd, POLLIN)], 30);
    let took = now_us() - before;
    k.step("poll with nothing ready times out after its 30 ms", n == 0 && answers == [0] && (30_000..300_000).contains(&took), format!("{n} after {took} us"));
    let (n, answers) = poll(&[(-1, POLLIN), (999, POLLIN), (wr, POLLOUT), (1, POLLOUT)], 1000);
    k.step("a negative descriptor is skipped, one not open is POLLNVAL, the console is writable", n == 3 && answers == [0, POLLNVAL, POLLOUT, POLLOUT], format!("{n} {answers:?}"));
    let before = now_us();
    let writer = spawn_later(wr, 30, b"x");
    let (n, answers) = poll(&[(rd, POLLIN)], -1);
    let took = now_us() - before;
    join(writer);
    k.step("poll without a timeout is woken by another thread's write", n == 1 && answers == [POLLIN] && (30_000..300_000).contains(&took), format!("{n} after {took} us"));
    let ts = [0i64, 20_000_000];
    let mut raw = [0u8; 8];
    raw[..4].copy_from_slice(&(wr as i32).to_le_bytes());
    raw[4..6].copy_from_slice(&POLLIN.to_le_bytes());
    let before = now_us();
    let n = call(nr::PPOLL, [raw.as_mut_ptr() as i64, 1, ts.as_ptr() as i64, 0, 0, 0]);
    let took = now_us() - before;
    k.step("ppoll takes its timeout as a timespec", n == 0 && (20_000..300_000).contains(&took), format!("{n} after {took} us"));
    close(rd);
    close(wr);
    let semaphore = call(nr::EVENTFD2, [0, 1, 0, 0, 0, 0]);
    k.step("eventfd's semaphore mode is refused, not ignored (EINVAL)", semaphore == -22, format!("{semaphore}"));
    let _ = String::new();
}

pub fn run(k: &mut Check) {
    // A write nobody will read raises SIGPIPE as well as failing with EPIPE; these cases
    // are about the error, so the signal is ignored (`struct k_sigaction` with SIG_IGN).
    let ignore = [1u64, 0, 0, 0];
    call(13, [13, ignore.as_ptr() as i64, 0, 8, 0, 0]);
    timers(k);
    pipes(k);
    pairs(k);
    polls(k);
}
