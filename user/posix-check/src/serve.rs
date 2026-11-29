//! `run posix-serve`: sockets, eventfd and epoll through the native libc's bottom half (M4),
//! then a tiny HTTP server on port 8080 in one epoll loop: the native twin of the Node and
//! bun servers measured under linuxd (tools/test_app_compat.py posix-serve --load).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use prism_posix::nr;

use crate::{Check, call, say};

const EPOLLIN: u32 = 1;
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

pub fn run(k: &mut Check) -> ! {
    let ep = waiting(k);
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
    loop {
        let n = wait(ep, &mut events, -1);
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
