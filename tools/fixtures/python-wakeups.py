"""Targeted wake-ups: many threads parked on different objects, woken one at a time.

linuxd re-checks only the parked threads whose wait involves what changed (a pipe, a
socket pair, an eventfd); a full pass once a second catches anything a targeted wake-up
missed. Every wake here must come well before that pass (0.4 s), or a notification
source is missing: poll on pipes, epoll on socket pairs, a dup'ed descriptor, and one
pipe waited on across a fork.
"""
import os
import select
import socket
import sys
import threading
import time

LIMIT = 0.4
late = []


def check(what, started):
    took = time.monotonic() - started
    if took > LIMIT:
        late.append(f'{what} woke after {took:.2f} s')


# 1. Poll on one pipe each.
pipes = [os.pipe() for _ in range(16)]
woken = [threading.Event() for _ in pipes]
def poller(i):
    p = select.poll()
    p.register(pipes[i][0], select.POLLIN)
    p.poll()
    os.read(pipes[i][0], 1)
    woken[i].set()
threads = [threading.Thread(target=poller, args=(i,), daemon=True) for i in range(len(pipes))]
for t in threads:
    t.start()
time.sleep(1.5)  # every thread parked
for i in range(len(pipes)):
    started = time.monotonic()
    os.write(pipes[i][1], b'x')
    if not woken[i].wait(5):
        late.append(f'poll on pipe {i} never woke')
    else:
        check(f'poll on pipe {i}', started)

# 2. epoll on one socket pair each.
pairs = [socket.socketpair() for _ in range(8)]
done = [threading.Event() for _ in pairs]
def epoller(i):
    ep = select.epoll()
    ep.register(pairs[i][0].fileno(), select.EPOLLIN)
    ep.poll()
    pairs[i][0].recv(1)
    done[i].set()
threads = [threading.Thread(target=epoller, args=(i,), daemon=True) for i in range(len(pairs))]
for t in threads:
    t.start()
time.sleep(1.5)
for i in range(len(pairs)):
    started = time.monotonic()
    pairs[i][1].send(b'y')
    if not done[i].wait(5):
        late.append(f'epoll on pair {i} never woke')
    else:
        check(f'epoll on pair {i}', started)

# 3. A dup'ed read end.
r, w = os.pipe()
d = os.dup(r)
got = threading.Event()
def dup_reader():
    select.select([d], [], [])
    got.set()
threading.Thread(target=dup_reader, daemon=True).start()
time.sleep(1.5)
started = time.monotonic()
os.write(w, b'z')
if not got.wait(5):
    late.append('dup never woke')
else:
    check('dup', started)

# 4. One pipe waited on across a fork: the child writes, a parent thread wakes.
r, w = os.pipe()
flag = threading.Event()
def fork_reader():
    os.read(r, 1)
    flag.set()
threading.Thread(target=fork_reader, daemon=True).start()
time.sleep(1.0)
pid = os.fork()
if pid == 0:
    time.sleep(1.0)
    os.write(w, b'f')
    os._exit(0)
os.waitpid(pid, 0)
started = time.monotonic()
if not flag.wait(5):
    late.append('pipe across fork never woke')
else:
    check('pipe across fork', started)

# 5. Frames through a pipe between two processes, as FFmpeg hands raw frames to Frigate's
# capture process: both ends block in turn (the pipe holds less than a frame), so each
# frame needs many wake-ups each way. A lost one costs the full pass (a second).
FRAME = 640 * 480 * 3 // 2
FRAMES = 20
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(w)
    buf = bytearray(FRAME)
    for _ in range(FRAMES):
        view = memoryview(buf)
        while view:
            n = os.readv(r, [view])
            if n == 0:
                os._exit(1)
            view = view[n:]
    os._exit(0)
os.close(r)
frame = b'f' * FRAME
started = time.monotonic()
for _ in range(FRAMES):
    view = memoryview(frame)
    while view:
        view = view[os.write(w, view):]
os.close(w)
_, status = os.waitpid(pid, 0)
took = time.monotonic() - started
print(f'python-probe: {FRAMES} frames through a pipe in {took:.2f} s', flush=True)
if status != 0:
    late.append(f'frame reader exited with {status}')
elif took > FRAMES * 0.25:
    late.append(f'{FRAMES} frames through a pipe took {took:.1f} s')

if late:
    print('python-probe: targeted wake-ups FAILED: ' + '; '.join(late[:6]), flush=True)
    sys.exit(1)
print('python-probe: targeted wake-ups OK', flush=True)
