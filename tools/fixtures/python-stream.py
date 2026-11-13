"""A long TCP stream from outside, read the way FFmpeg's RTSP client reads a camera.

The test harness serves offset-stamped 4 KiB blocks on the host (10.0.2.2, QEMU's
user network): part as fast as it can, part paced like a camera. This side reads with a
non-blocking socket, poll() with 100 ms timeouts and FFmpeg's read sizes (one byte for
RTSP headers, four for an interleave header, then the frame, sometimes 64 KiB), sends a
keep-alive on the same socket now and then, and stalls for a few seconds at times (the
peer's window fills). Every block is checked: a byte lost, repeated or reordered on the
way in (virtio-net, smoltcp's reassembly, netd, linuxd's read-ahead) is reported with its
offset and what came instead.

`python-probe -S -B /stream.py <port> <MiB>`
"""
import random
import select
import socket
import struct
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 15999
MIB = int(sys.argv[2]) if len(sys.argv) > 2 else 24
BLOCK = 4096
TOTAL = MIB << 20
TABLE = bytes(range(256)) * 32


def block(n):
    # The offset, then the table rotated by the block number.
    r = n % 256
    return struct.pack('<Q', n * BLOCK) + (TABLE[r:] + TABLE[:r])[:BLOCK - 8]


def fail(msg):
    print(f'python-probe: external TCP stream FAILED: {msg}', flush=True)
    sys.exit(1)


rng = random.Random(7)
s = socket.create_connection(('10.0.2.2', PORT), 10)
s.sendall(struct.pack('<Q', TOTAL))
s.setblocking(False)
p = select.poll()
p.register(s.fileno(), select.POLLIN)

pending = bytearray()
checked = 0
received = 0
recent = []
stalls = 0
started = time.monotonic()
last_data = started
next_stall = started + 3
next_keepalive = started + 1


def recv(n):
    global received, last_data
    while True:
        if not p.poll(100):
            if time.monotonic() - last_data > 20:
                fail(f'no data for 20 s at offset {received}')
            continue
        try:
            d = s.recv(n)
        except BlockingIOError:
            continue
        if not d:
            return d
        received += len(d)
        last_data = time.monotonic()
        recent.append(len(d))
        del recent[:-12]
        return d


while checked < TOTAL:
    now = time.monotonic()
    if now >= next_keepalive:
        # FFmpeg's GET_PARAMETER keep-alive on the connection it is reading.
        try:
            s.send(b'GET_PARAMETER * RTSP/1.0\r\nCSeq: 1\r\n\r\n')
        except BlockingIOError:
            pass
        next_keepalive = now + 1
    if now >= next_stall:
        # The reader busy elsewhere: the host's sends fill the window.
        stalls += 1
        time.sleep(rng.choice((0.5, 1.5, 3.0)))
        next_stall = time.monotonic() + rng.uniform(2, 6)
    kind = rng.random()
    if kind < 0.2:
        want = 1
    elif kind < 0.4:
        want = 4
    elif kind < 0.8:
        want = rng.randint(5, 1500)
    else:
        want = 65536
    for _ in range(64 if want <= 4 else 1):
        d = recv(want)
        if not d:
            fail(f'connection closed at offset {received} of {TOTAL}')
        pending += d
    while len(pending) >= BLOCK:
        n = checked // BLOCK
        got = bytes(pending[:BLOCK])
        if got != block(n):
            at = next(i for i in range(BLOCK) if got[i] != block(n)[i])
            stamp = struct.unpack('<Q', got[:8])[0]
            fail(f'block at offset {checked} differs from byte {at} (its stamp says {stamp}; '
                 f'{stalls} stalls; last reads {recent}; {time.monotonic() - started:.1f} s)')
        del pending[:BLOCK]
        checked += BLOCK

# The host half-closed after the last block: nothing more may come.
s.setblocking(True)
s.settimeout(20)
extra = s.recv(1)
if extra:
    fail(f'bytes after the last block: {extra!r}')
s.close()
took = time.monotonic() - started
print(f'python-probe: external TCP stream OK ({MIB} MiB in {took:.1f} s, {stalls} stalls)', flush=True)
