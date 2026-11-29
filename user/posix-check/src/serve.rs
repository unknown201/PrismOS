//! `run posix-serve`: sockets, eventfd and epoll through the native libc's bottom half (M4),
//! then a tiny HTTP server on port 8080 in one epoll loop: the native twin of the Node and
//! bun servers measured under linuxd (tools/test_app_compat.py posix-serve --load).
//!
//! `GET /idle/<n>` makes the server open `n` connections to itself and keep them, quiet:
//! `n` more sockets registered in its epoll instance, for measuring what a wait costs
//! beside many idle connections (QEMU's user network on Windows carries no more than 64
//! connections from the host, so they cannot come from there).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};

use prism_posix::nr;
use prism_posix::thread::__prism_clone;

use crate::{Check, call, say};

const EPOLLIN: u32 = 1;
const EPOLLONESHOT: u32 = 1 << 30;
const EPOLLET: u32 = 1 << 31;
const NONBLOCK: i64 = 0x800;
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 18\r\nConnection: keep-alive\r\n\r\nhello from native\n";

fn event(events: u32, data: u64) -> [u8; 12] {
    let mut e = [0u8; 12];
    e[..4].copy_from_slice(&events.to_le_bytes());
    e[4..].copy_from_slice(&data.to_le_bytes());
    e
}

fn wait(ep: i64, out: &mut [u8], timeout: i64) -> i64 {
    call(nr::EPOLL_PWAIT, [ep, out.as_mut_ptr() as i64, (out.len() / 12) as i64, timeout, 0, 0])
}

fn now_us() -> i64 {
    let mut ts = [0i64; 2];
    call(nr::CLOCK_GETTIME, [1, ts.as_mut_ptr() as i64, 0, 0, 0, 0]);
    ts[0] * 1_000_000 + ts[1] / 1000
}

/// eventfd and epoll by themselves, before any socket.
fn waiting(k: &mut Check) -> i64 {
    let ep = call(nr::EPOLL_CREATE1, [0; 6]);
    let ev = call(nr::EVENTFD2, [0, NONBLOCK, 0, 0, 0, 0]);
    k.step("epoll_create1 and eventfd2", ep >= 3 && ev >= 3, format!("{ep} {ev}"));
    let add = event(EPOLLIN, 77);
    let r = call(nr::EPOLL_CTL, [ep, 1, ev, add.as_ptr() as i64, 0, 0]);
    let mut out = [0u8; 12 * 8];
    let before = now_us();
    let none = wait(ep, &mut out, 30);
    let took = now_us() - before;
    k.step("epoll_wait with nothing ready times out after its 30 ms", r == 0 && none == 0 && (30_000..300_000).contains(&took), format!("{none} after {took} us"));
    let one = 5u64.to_le_bytes();
    let w = call(nr::WRITE, [ev, one.as_ptr() as i64, 8, 0, 0, 0]);
    let n = wait(ep, &mut out, 1000);
    let data = u64::from_le_bytes(out[4..12].try_into().unwrap());
    k.step("a written eventfd is reported readable, with its data word", w == 8 && n == 1 && data == 77 && out[0] & 1 == 1, format!("{n} events, data {data}"));
    let again = wait(ep, &mut out, 0);
    k.step("level-triggered: reported again while it stays readable", again == 1, format!("{again}"));
    let mut v = [0u8; 8];
    let r = call(nr::READ, [ev, v.as_mut_ptr() as i64, 8, 0, 0, 0]);
    let empty = call(nr::READ, [ev, v.as_mut_ptr() as i64, 8, 0, 0, 0]);
    let after = wait(ep, &mut out, 0);
    k.step("read gives the count and empties it; then EAGAIN and not ready", r == 8 && v == one && empty == -11 && after == 0, format!("{r} {empty} {after}"));
    // Edge-triggered: one report per change.
    let edge = event(EPOLLIN | EPOLLET, 78);
    call(nr::EPOLL_CTL, [ep, 3, ev, edge.as_ptr() as i64, 0, 0]);
    call(nr::WRITE, [ev, one.as_ptr() as i64, 8, 0, 0, 0]);
    let (first, second) = (wait(ep, &mut out, 0), wait(ep, &mut out, 0));
    k.step("edge-triggered: reported once, not again until it changes", first == 1 && second == 0, format!("{first} {second}"));
    call(nr::READ, [ev, v.as_mut_ptr() as i64, 8, 0, 0, 0]);
    let del = call(nr::EPOLL_CTL, [ep, 2, ev, 0, 0, 0]);
    call(nr::WRITE, [ev, one.as_ptr() as i64, 8, 0, 0, 0]);
    let gone = wait(ep, &mut out, 0);
    k.step("removed from the set: no longer reported", del == 0 && gone == 0, format!("{del} {gone}"));
    call(nr::CLOSE, [ev, 0, 0, 0, 0, 0]);
    ep
}

/// What one waiting thread of `waiters` saw: events (or the error), and the data word.
struct Waiter {
    ep: i64,
    got: AtomicI32,
    data: AtomicU64,
    done: AtomicI32,
}

unsafe extern "C" fn waiter(arg: *mut c_void) -> i32 {
    // SAFETY: the `Waiter` leaked for this thread.
    let w = unsafe { &*(arg as *const Waiter) };
    let mut out = [0u8; 12];
    let n = wait(w.ep, &mut out, 3000);
    w.data.store(u64::from_le_bytes(out[4..12].try_into().unwrap()), Ordering::Release);
    w.got.store(n as i32, Ordering::Release);
    0
}

/// Three threads wait on one epoll instance, each for one event; three eventfds are then
/// written at once. Each thread must get one event and each eventfd be reported once: the
/// thread that polls takes one, and hands the turn to the next, which finds the rest.
fn waiters(k: &mut Check) {
    const THREAD: u64 = 0x100 | 0x200 | 0x400 | 0x800 | 0x1_0000 | 0x8_0000 | 0x10_0000 | 0x20_0000;
    const STACK: i64 = 256 << 10;
    let ep = call(nr::EPOLL_CREATE1, [0; 6]);
    let fds: Vec<i64> = (0..3).map(|_| call(nr::EVENTFD2, [0, NONBLOCK, 0, 0, 0, 0])).collect();
    for &fd in &fds {
        let add = event(EPOLLIN | EPOLLONESHOT, 1000 + fd as u64);
        call(nr::EPOLL_CTL, [ep, 1, fd, add.as_ptr() as i64, 0, 0]);
    }
    let threads: Vec<&'static Waiter> = (0..3)
        .map(|_| {
            let w: &'static Waiter = alloc::boxed::Box::leak(alloc::boxed::Box::new(Waiter { ep, got: AtomicI32::new(-1000), data: AtomicU64::new(0), done: AtomicI32::new(-1) }));
            let stack = call(nr::MMAP, [0, STACK, 3, 0x22, -1, 0]);
            // A thread pointer of its own (its first word its own address), as a C thread has.
            let tcb = alloc::boxed::Box::leak(alloc::boxed::Box::new([0u64; 8]));
            tcb[0] = tcb.as_ptr() as u64;
            let mut ptid = 0i32;
            // SAFETY: a fresh stack, leaked records, words of our own.
            unsafe { __prism_clone(waiter, (stack + STACK) as *mut c_void, THREAD, w as *const Waiter as *mut c_void, &mut ptid, tcb.as_ptr() as u64, w.done.as_ptr()) };
            w
        })
        .collect();
    // All three are waiting (one polls, two wait for their turn) before anything is ready.
    let nap = [0i64, 50_000_000];
    call(nr::NANOSLEEP, [nap.as_ptr() as i64, 0, 0, 0, 0, 0]);
    let early = threads.iter().filter(|w| w.got.load(Ordering::Acquire) != -1000).count();
    let one = 1u64.to_le_bytes();
    for &fd in &fds {
        call(nr::WRITE, [fd, one.as_ptr() as i64, 8, 0, 0, 0]);
    }
    for w in &threads {
        loop {
            let v = w.done.load(Ordering::Acquire);
            if v == 0 {
                break;
            }
            call(nr::FUTEX, [w.done.as_ptr() as i64, 128, v as i64, 0, 0, 0]);
        }
    }
    let got: Vec<i32> = threads.iter().map(|w| w.got.load(Ordering::Acquire)).collect();
    let mut data: Vec<u64> = threads.iter().map(|w| w.data.load(Ordering::Acquire)).collect();
    data.sort();
    let mut want: Vec<u64> = fds.iter().map(|&fd| 1000 + fd as u64).collect();
    want.sort();
    k.step("three threads wait on one epoll instance: one event each, each eventfd once", early == 0 && got == [1, 1, 1] && data == want, format!("{got:?} {data:?}, {early} returned early"));
    let mut out = [0u8; 12];
    let left = wait(ep, &mut out, 0);
    k.step("one-shot items are not reported again", left == 0, format!("{left}"));
    for &fd in &fds {
        call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]);
    }
    call(nr::CLOSE, [ep, 0, 0, 0, 0, 0]);
    let _ = AtomicU32::new(0);
}

fn sockaddr(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0] = 2;
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&ip);
    sa
}

/// Datagram sockets on the program's own network: two of them talk over the loopback
/// address, by `sendto`/`recvfrom`, connected, through `poll` and in an epoll instance.
fn datagrams(k: &mut Check) {
    const DGRAM: i64 = 2;
    let a = call(nr::SOCKET, [2, DGRAM | NONBLOCK, 0, 0, 0, 0]);
    let b = call(nr::SOCKET, [2, DGRAM | NONBLOCK, 0, 0, 0, 0]);
    let at = sockaddr([0, 0, 0, 0], 9000);
    let bound = call(nr::BIND, [a, at.as_ptr() as i64, 16, 0, 0, 0]);
    let again = call(nr::BIND, [b, at.as_ptr() as i64, 16, 0, 0, 0]);
    let mut buf = [0u8; 2048];
    let empty = call(nr::RECVFROM, [a, buf.as_mut_ptr() as i64, 2048, 0, 0, 0]);
    k.step("UDP sockets: bind to port 9000, a second bind of it is EADDRINUSE, nothing waiting is EAGAIN", a >= 3 && b >= 3 && bound == 0 && again == -98 && empty == -11, format!("{a} {b} {bound} {again} {empty}"));

    let home = sockaddr([127, 0, 0, 1], 9000);
    let sent = call(nr::SENDTO, [b, b"ping".as_ptr() as i64, 4, 0, home.as_ptr() as i64, 16]);
    let (ready, answers) = crate::io::poll(&[(a, 1)], 1000);
    let (mut from, mut from_len) = ([0u8; 16], 16u32);
    let got = call(nr::RECVFROM, [a, buf.as_mut_ptr() as i64, 2048, 0, from.as_mut_ptr() as i64, &mut from_len as *mut u32 as i64]);
    let (mut own, mut own_len) = ([0u8; 16], 16u32);
    let named = call(nr::GETSOCKNAME, [b, own.as_mut_ptr() as i64, &mut own_len as *mut u32 as i64, 0, 0, 0]);
    k.step(
        "sendto, poll, recvfrom: the datagram and its source port",
        sent == 4 && ready == 1 && answers == [1] && got == 4 && &buf[..4] == b"ping" && named == 0 && from[2..4] == own[2..4] && from[2..4] != [0, 0],
        format!("{sent} {ready} {got} from port {} (its socket says {})", u16::from_be_bytes([from[2], from[3]]), u16::from_be_bytes([own[2], own[3]])),
    );

    // The answer goes to the source; the asker is connected and reads with plain `read`.
    let connected = call(nr::CONNECT, [b, home.as_ptr() as i64, 16, 0, 0, 0]);
    let answered = call(nr::SENDTO, [a, b"pong!".as_ptr() as i64, 5, 0, from.as_ptr() as i64, 16]);
    let (ready, _) = crate::io::poll(&[(b, 1)], 1000);
    let got = call(nr::READ, [b, buf.as_mut_ptr() as i64, 2048, 0, 0, 0]);
    let big = [0u8; 2000];
    let too_big = call(nr::WRITE, [b, big.as_ptr() as i64, 2000, 0, 0, 0]);
    k.step("a connected UDP socket: write and read; a datagram over 1472 bytes is EMSGSIZE", connected == 0 && answered == 5 && ready == 1 && got == 5 && &buf[..5] == b"pong!" && too_big == -90, format!("{connected} {answered} {ready} {got} {too_big}"));

    // In an epoll instance, level-triggered.
    let ep = call(nr::EPOLL_CREATE1, [0; 6]);
    let add = event(EPOLLIN, 55);
    let r = call(nr::EPOLL_CTL, [ep, 1, a, add.as_ptr() as i64, 0, 0]);
    let mut out = [0u8; 12];
    let quiet = wait(ep, &mut out, 0);
    call(nr::WRITE, [b, b"one".as_ptr() as i64, 3, 0, 0, 0]);
    let (first, second) = (wait(ep, &mut out, 1000), wait(ep, &mut out, 0));
    let got = call(nr::READ, [a, buf.as_mut_ptr() as i64, 2048, 0, 0, 0]);
    let after = wait(ep, &mut out, 0);
    k.step("a UDP socket in an epoll instance: readable while a datagram waits, not after", r == 0 && quiet == 0 && first == 1 && second == 1 && got == 3 && after == 0, format!("{r} {quiet} {first} {second} {got} {after}"));
    for fd in [a, b, ep] {
        call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]);
    }
}

/// A name looked up the way a C library's resolver does it: the server from
/// `/etc/resolv.conf`, a query in a datagram, `poll` for the answer. The answer depends on
/// a resolver being reachable from the test machine: without one the step says so and
/// does not fail.
fn lookup(k: &mut Check) {
    let path = b"/etc/resolv.conf\0";
    let fd = call(nr::OPEN, [path.as_ptr() as i64, 0, 0, 0, 0, 0]);
    let mut text = [0u8; 128];
    let n = call(nr::READ, [fd, text.as_mut_ptr() as i64, 128, 0, 0, 0]);
    call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]);
    let line = core::str::from_utf8(&text[..n.max(0) as usize]).unwrap_or("");
    let server: Vec<u8> = line.trim().strip_prefix("nameserver ").map(|a| a.split('.').filter_map(|p| p.parse().ok()).collect()).unwrap_or_default();
    k.step("/etc/resolv.conf names the network's DNS server", fd >= 3 && server.len() == 4, format!("{:?}", line.trim()));
    if server.len() != 4 {
        return;
    }
    // An A query for example.com, id 0x5157, recursion desired.
    let mut q: Vec<u8> = Vec::from(&[0x51, 0x57, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0][..]);
    for label in ["example", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    let s = call(nr::SOCKET, [2, 2, 0, 0, 0, 0]);
    let to = sockaddr([server[0], server[1], server[2], server[3]], 53);
    let sent = call(nr::SENDTO, [s, q.as_ptr() as i64, q.len() as i64, 0, to.as_ptr() as i64, 16]);
    let (ready, _) = crate::io::poll(&[(s, 1)], 3000);
    if ready == 1 {
        let mut answer = [0u8; 512];
        let n = call(nr::RECVFROM, [s, answer.as_mut_ptr() as i64, 512, 0, 0, 0]);
        let ok = n >= 12 && answer[..2] == [0x51, 0x57] && answer[2] & 0x80 != 0;
        k.step("a DNS query in a datagram is answered", sent == q.len() as i64 && ok, format!("{n} bytes, rcode {}, {} answers", answer[3] & 15, u16::from_be_bytes([answer[6], answer[7]])));
    } else {
        say(&format!("posix-check: skip a DNS query in a datagram: sent {sent}, no answer in 3 s (no resolver reachable from here)\n"));
    }
    call(nr::CLOSE, [s, 0, 0, 0, 0, 0]);
}

pub fn run(k: &mut Check) -> ! {
    let ep = waiting(k);
    waiters(k);
    datagrams(k);
    lookup(k);
    let listener = call(nr::SOCKET, [2, 1 | NONBLOCK, 0, 0, 0, 0]);
    // sockaddr_in: AF_INET, port 8080, any address.
    let mut sa = [0u8; 16];
    sa[0] = 2;
    sa[2..4].copy_from_slice(&8080u16.to_be_bytes());
    let one = 1i32.to_le_bytes();
    let reuse = call(nr::SETSOCKOPT, [listener, 1, 2, one.as_ptr() as i64, 4, 0]);
    let bound = call(nr::BIND, [listener, sa.as_ptr() as i64, 16, 0, 0, 0]);
    let listening = call(nr::LISTEN, [listener, 64, 0, 0, 0, 0]);
    k.step("socket, SO_REUSEADDR, bind and listen on port 8080", listener >= 3 && reuse == 0 && bound == 0 && listening == 0, format!("{listener} {reuse} {bound} {listening}"));
    let nothing = call(nr::ACCEPT4, [listener, 0, 0, NONBLOCK, 0, 0]);
    k.step("accept on a non-blocking listener with nobody there is EAGAIN", nothing == -11, format!("{nothing}"));
    let add = event(EPOLLIN, listener as u64);
    let r = call(nr::EPOLL_CTL, [ep, 1, listener, add.as_ptr() as i64, 0, 0]);
    k.step("the listener is in the epoll set", r == 0, format!("{r}"));
    if k.failed != 0 {
        say(&format!("posix-check: serve FAILED ({} steps)\n", k.failed));
        prism_posix::exit(1);
    }
    say("posix-check: serving on 8080\n");

    // What each connection has received of its current request.
    let mut pending: BTreeMap<i64, Vec<u8>> = BTreeMap::new();
    let mut events = [0u8; 12 * 64];
    let mut buf = [0u8; 2048];
    let (mut requests, mut reported) = (0u64, 0u64);
    // `GET /idle/<n>`: connections to ourselves still to open, and the ones open (our end
    // of each; the server's end is accepted and registered like any other).
    let (mut to_open, mut idle): (usize, Vec<i64>) = (0, Vec::new());
    let mut home = [0u8; 16];
    home[0] = 2;
    home[2..4].copy_from_slice(&8080u16.to_be_bytes());
    home[4..8].copy_from_slice(&[127, 0, 0, 1]);
    loop {
        // A few at a time, so the listener's backlog always has room.
        let mut opened = 0;
        while to_open > 0 && opened < 16 {
            let c = call(nr::SOCKET, [2, 1 | NONBLOCK, 0, 0, 0, 0]);
            let r = call(nr::CONNECT, [c, home.as_ptr() as i64, 16, 0, 0, 0]);
            if c < 0 || (r != 0 && r != -115) {
                say(&format!("posix-check: idle connection {} failed: socket {c}, connect {r}\n", idle.len() + 1));
                to_open = 0;
                break;
            }
            idle.push(c);
            to_open -= 1;
            opened += 1;
            if to_open == 0 {
                say(&format!("posix-check: {} idle connections open\n", idle.len()));
            }
        }
        let n = wait(ep, &mut events, if to_open > 0 { 20 } else { -1 });
        for i in 0..n.max(0) as usize {
            let fd = u64::from_le_bytes(events[i * 12 + 4..i * 12 + 12].try_into().unwrap()) as i64;
            if fd == listener {
                loop {
                    let c = call(nr::ACCEPT4, [listener, 0, 0, NONBLOCK, 0, 0]);
                    if c < 0 {
                        break;
                    }
                    let add = event(EPOLLIN, c as u64);
                    call(nr::EPOLL_CTL, [ep, 1, c, add.as_ptr() as i64, 0, 0]);
                    pending.insert(c, Vec::new());
                }
                continue;
            }
            let got = call(nr::READ, [fd, buf.as_mut_ptr() as i64, buf.len() as i64, 0, 0, 0]);
            if got == -11 {
                continue;
            }
            if got <= 0 {
                call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]);
                pending.remove(&fd);
                continue;
            }
            let Some(have) = pending.get_mut(&fd) else { continue };
            have.extend_from_slice(&buf[..got as usize]);
            // One response for each complete request head (the tests send no bodies).
            while let Some(end) = have.windows(4).position(|w| w == b"\r\n\r\n") {
                if let Some(count) = have.strip_prefix(b"GET /idle/") {
                    to_open += core::str::from_utf8(&count[..count.iter().position(|b| !b.is_ascii_digit()).unwrap_or(0)]).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
                }
                have.drain(..end + 4);
                call(nr::WRITE, [fd, RESPONSE.as_ptr() as i64, RESPONSE.len() as i64, 0, 0, 0]);
                requests += 1;
            }
        }
        if requests >= reported + 20_000 {
            reported = requests;
            say(&format!("posix-check: {requests} requests answered\n"));
        }
        let _ = String::new();
    }
}
