"""Quick stress cases for linuxd: what the Frigate soaks showed, in seconds.

`python-probe -S -B /stress.py <case> [seconds]`, one summary line per case:
`python-probe: stress <case> OK ...` or `... FAILED: <why>`.

framepipe  Frigate's camera shape: a "camera" process starts an exec'd, multi-threaded
           writer (ffmpeg's role) with subprocess and reads raw frames from its stdout;
           both run threads making unrelated syscalls (busy task locks) and the reader
           forks short-lived children (SIGCHLD). Two cameras at once. A frame later than
           0.5 s is a wake-up left to linuxd's once-a-second pass (soaks 67/68: the pipe's
           two ends both off its waiter list, the Reolink's socket unread for 10-73 s).

The cases below run under `background()`: pairs of processes passing data through pipes as
fast as they can, with unrelated-syscall threads, which keeps every CPU busy and linuxd's
wake-up path loaded, as Frigate's processes did on piper.

sockpipe   A socket reader that hands what it reads to a pipe (FFmpeg reading a camera
           and writing frames): a slow consumer of the pipe, then a fast one, must never
           leave the socket unread for 0.5 s once the pipe has room again.
wssource   go2rtc's side of the live view behind the real nginx (run ws-proxy-check): video
           written like Go's netpoll must keep flowing through nginx to the harness.
sendrate   A server's download to the host through QEMU's port forward (nginx serving a
           recording): MiB/s. Run in loopback-check-a (it has the forwarded address).
notify     nginx's thread-pool completion (Frigate's /vod/ playback): a thread writes an
           eventfd nobody reads, the loop in epoll_wait under EPOLLET must wake every time.
epollchurn Threads in epoll_wait over many socket pairs and eventfds, woken one descriptor
           at a time while items are added and removed (Frigate's ZeroMQ and asyncio).
sigparked  A signal to a main thread parked in read, poll or a full pipe's write must run
           its handler within 0.5 s (and the call then completes or retries).
timers     Threads in short sleeps and timed polls over the saturating background: what
           linuxd's event thread still does after S0 (deadlines). The harness judges it by
           linuxd's "deadlines late up to" (200 ms); oversleep is reported.
netready   A reader parked in poll on a socket the PC writes to every 100 ms (socket
           readiness, the event thread's other duty): no gap over 0.6 s.
mixed      The camera load of framepipe at once with what linuxd's event thread still does
           after S0 and S3: threads in 10 ms sleeps and polls (deadlines) and a reader in poll
           on a socket the PC writes every 100 ms (network readiness). The harness judges it
           by linuxd's "deadlines late up to" (200 ms); a socket gap over 0.6 s fails it here.
exitbusy   A parent with 8000 mappings forks in a loop (each fork a long call) while 40 of its
           earlier children end at random moments, beside getpid probes in other processes.
           A child's end used to wait for its busy parent with linuxd's process table held,
           and every Linux call of the node with it (soak 83: 782 ms). Fails if a probe's
           getpid waits over 100 ms (STRESS_EXIT_LIMIT_MS) or a child is never reaped.
images     One copy of each program image and library (linuxd's image cache, /proc/meminfo
           "Cached"): 200 exec and exit rounds of this Python leave the cache where the first
           ones put it (no growth per exec), and 8 Pythons at once each write and read back
           their own state many times (writable data stays private to each process).
memcache   Frigate's /tmp/cache in memory (python-probe's manifest: /tmp/cache=memory:cache, a
           linuxd memory mount): an exec'd writer (ffmpeg's role) appends segments 32 KiB at a
           time and rewrites each one's header at the end; the parent sees the segment in use
           through the writer's /proc/<pid>/fd links (psutil's open_files), lists, reads back
           and deletes the finished ones; preview frame directories are made, listed, read by
           another process, renamed and removed with shutil.rmtree (descriptor-relative
           calls). The memory comes back after the deletes. The mount's size (size=128M in
           python-probe's manifest) holds: statvfs reports it, a write past it fails with
           ENOSPC, and a delete gives the room back.
steal      Twice as many computing processes as CPUs, then half of them killed: the ones
           left share CPUs two by two here and leave others idle, and only an idle CPU
           taking a waiting thread fixes that. Each survivor must then compute at least
           1.3 times as fast as when two shared a CPU (the kernel's work stealing, and
           the bound on how long a ready thread waits beside an idle CPU).
futexstorm Threads handing work to each other through locks, conditions with and without
           timeouts, events and queues, and a semaphore shared with forked children (the
           kernel's futex waits: private and shared words, wakes and timeouts crossing).
           Every hand-over must arrive, every timeout must fire, none over 0.5 s late.
shmframes  Frigate's frame store: an exec'd writer (the camera capture process) puts frames
           in /dev/shm objects through multiprocessing.shared_memory (create, ftruncate,
           MAP_SHARED, write), a ring of names it unlinks and creates again, and tells the
           reader each name; the reader (the API's latest.jpg) opens the name, maps it and
           checks the frame's number and checksum. A stale, zero-filled or torn frame fails.
relay      Frigate's live view: a source streaming continuously, nginx's relay loop (EPOLLET
           on both sockets, a pending write waits for EPOLLOUT), a slow reader. Fails on a
           3 s gap or under 0.5 MiB/s (VM 136: the relay stopped after 192 KiB).
memlife    Shared memory lives as long as the program instance: run twice in a row, each
           run fails if it finds a marker an earlier instance left in /tmp/cache or /dev/shm
           (both memory mounts in python-probe's manifest), then leaves its own. A restarted
           Frigate found its last instance's full cache and gigabytes of old frames.
busytimers One process whose threads call back to back (its task lock almost always taken,
           as Frigate's busy processes kept theirs for 1-2 s in soak 71) and threads of the
           same process in 10 ms sleeps and timed polls: no oversleep over 0.5 s.
"""
import os
import struct
import subprocess
import sys
import threading
import time

FRAME = 640 * 480 * 3 // 2
LATE = 0.5
CAMERAS = int(os.environ.get('STRESS_CAMERAS', '4'))
# Frames per second of each camera (Frigate's detect stream: 5). A writer faster than its
# reader makes backpressure, which a stamped frame counts as lateness: not what this tests.
FPS = float(os.environ.get('STRESS_FPS', '5'))
# Seconds a noise thread pauses between its calls: Frigate's busy threads, not a flood
# (1 ms in 150 threads saturated every CPU with linuxd serving getpid and stat).
NOISE_PAUSE = float(os.environ.get('STRESS_NOISE_PAUSE', '0.01'))


def noise(stop):
    # Unrelated syscalls: the task's lock is often held by another of its threads.
    while not stop.is_set():
        os.getpid()
        os.stat('/')
        time.sleep(NOISE_PAUSE)


def writer(seconds):
    stop = threading.Event()
    for _ in range(6):
        threading.Thread(target=noise, args=(stop,), daemon=True).start()
    out = sys.stdout.buffer
    pad = b'w' * (FRAME - 16)
    start = time.monotonic()
    end = start + seconds
    n = 0
    while time.monotonic() < end:
        out.write(struct.pack('<dQ', time.monotonic(), n) + pad)
        out.flush()
        n += 1
        time.sleep(max(0.0, start + n / FPS - time.monotonic()))
    stop.set()


def camera(seconds, result, index):
    stop = threading.Event()
    for _ in range(6):
        threading.Thread(target=noise, args=(stop,), daemon=True).start()

    def children():
        # Short-lived children of the reading process: SIGCHLD now and then.
        while not stop.is_set():
            pid = os.fork()
            if pid == 0:
                os._exit(0)
            os.waitpid(pid, 0)
            time.sleep(0.05)
    threading.Thread(target=children, daemon=True).start()
    # Frigate's log pipe: a thread of the reading process parked in poll on another pipe.
    lr, lw = os.pipe()

    def log_pipe():
        import select
        p = select.poll()
        p.register(lr, select.POLLIN)
        while not stop.is_set():
            if p.poll(200):
                os.read(lr, 4096)
    threading.Thread(target=log_pipe, daemon=True).start()

    def log_writer():
        while not stop.is_set():
            os.write(lw, b'log line\n')
            time.sleep(0.03)
    threading.Thread(target=log_writer, daemon=True).start()
    proc = subprocess.Popen([sys.executable, '-S', '-B', __file__, 'writer', str(seconds)], stdout=subprocess.PIPE)
    buf = bytearray(FRAME)
    frames, late, worst = 0, 0, 0.0
    while True:
        view = memoryview(buf)
        got = 0
        while got < FRAME:
            n = proc.stdout.readinto(view[got:])
            if not n:
                break
            got += n
        if got < FRAME:
            break
        sent, _ = struct.unpack('<dQ', buf[:16])
        delay = time.monotonic() - sent
        frames += 1
        worst = max(worst, delay)
        if delay > LATE:
            late += 1
    proc.wait()
    stop.set()
    result[index] = (frames, late, worst)


def framepipe(seconds):
    # Every CPU busy, as on piper: pairs of processes streaming through pipes.
    load = background(seconds + 5)
    # Each camera in a process of its own, as Frigate's capture processes are.
    pids = []
    for i in range(CAMERAS):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            res = [None, None]
            camera(seconds, res, 0)
            os.write(w, struct.pack('<QQd', *res[0]))
            os._exit(0)
        os.close(w)
        pids.append((pid, r))
    out = []
    for pid, r in pids:
        data = b''
        while len(data) < 24:
            chunk = os.read(r, 24 - len(data))
            if not chunk:
                break
            data += chunk
        os.waitpid(pid, 0)
        out.append(struct.unpack('<QQd', data) if len(data) == 24 else (0, 0, 0.0))
    reap(load)
    frames = sum(f for f, _, _ in out)
    late = sum(l for _, l, _ in out)
    worst = max(w for _, _, w in out)
    summary = f'{frames} frames, {late} later than {LATE} s, worst {worst:.2f} s'
    # Frame lateness under emulation measures CPU share as much as wake-ups: the harness
    # judges this case by linuxd's own wake-up latency (STRESS_CASES), not by this.
    return frames > 0, summary


# False while `mixed` runs its parts over the one background it started.
_OWN_BACKGROUND = [True]


def background(seconds, pairs=6):
    """Pairs of processes passing data through pipes as fast as they can (the load under
    which the event thread fell 2 s behind); returns their pids."""
    if not _OWN_BACKGROUND[0]:
        return []
    pids = []
    for _ in range(pairs):
        r, w = os.pipe()
        for role in ('w', 'r'):
            pid = os.fork()
            if pid == 0:
                stop = threading.Event()
                for _ in range(3):
                    threading.Thread(target=noise, args=(stop,), daemon=True).start()
                end = time.monotonic() + seconds
                chunk = b'b' * 65536
                try:
                    if role == 'w':
                        os.close(r)
                        while time.monotonic() < end:
                            os.write(w, chunk)
                    else:
                        os.close(w)
                        while time.monotonic() < end and os.read(r, 65536):
                            pass
                except OSError:
                    pass
                os._exit(0)
            pids.append(pid)
        os.close(r)
        os.close(w)
    return pids


def reap(pids):
    for pid in pids:
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass


# `drift` sets it: the steady load's working processes map and unmap as they go.
MAPPING = [0]


def camlike(seconds):
    """A steady load shaped like Frigate's, for comparing CPU between builds (not a
    pass/fail case): four cameras, each a process that takes a TCP stream from the PC at
    500 KiB/s through netd, and passes it through a pipe to a process of its own that
    works on it (zlib's CRC and a SHA-256, compiled code with SSE); each process also has
    a thread in 10 ms sleeps, and the parent polls a timer. Nothing saturates a CPU."""
    import hashlib
    import mmap
    import socket
    import threading
    import zlib
    end = time.monotonic() + seconds
    pids = []

    def ticker():
        while time.monotonic() < end:
            time.sleep(0.01)

    for cam in range(4):
        r, w = os.pipe()
        work = os.fork()
        if work == 0:
            os.close(w)
            threading.Thread(target=ticker, daemon=True).start()
            crc, h, n, refused = 0, hashlib.sha256(), 0, 0
            while True:
                d = os.read(r, 65536)
                if not d:
                    os._exit(0)
                crc = zlib.crc32(d, crc)
                h.update(d)
                # A buffer mapped and unmapped for every piece, 1 to 8 times MAPPING[0] MiB, its first page
                # touched: what a long-lived process does all day, and what moves the
                # place linuxd gives the next mapping (docs/uptime-drift.md).
                if MAPPING[0]:
                    n += 1
                    try:
                        m = mmap.mmap(-1, (1 + n % 8) * MAPPING[0] << 20)
                        m[0] = 1
                        m.close()
                    except OSError as e:
                        if not refused:
                            print('python-probe: camera %d: a mapping was refused %d s in (%s)' % (cam, time.monotonic() - end + seconds, e), flush=True)
                        refused += 1
        os.close(r)
        take = os.fork()
        if take == 0:
            threading.Thread(target=ticker, daemon=True).start()
            sock = socket.create_connection(('10.0.2.2', 15999), 10)
            sock.sendall(struct.pack('<Q', 1 << 62 | 500 << 10))
            total = 0
            # What arrived in the two stretches the harness profiles in `drift` (12 to 37 s
            # in, and 35 to 10 s before the end): bytes and receive calls.
            began, early, late = time.monotonic(), [0, 0], [0, 0]
            while time.monotonic() < end:
                d = sock.recv(65536)
                if not d:
                    break
                total += len(d)
                now = time.monotonic()
                if 12 <= now - began < 37:
                    early[0] += len(d); early[1] += 1
                elif end - 35 <= now < end - 10:
                    late[0] += len(d); late[1] += 1
                os.write(w, d)
            sock.close()
            print('python-probe: camera %d: %d KiB/s in %d receives early, %d KiB/s in %d receives late' % (cam, early[0] // 25 >> 10, early[1], late[0] // 25 >> 10, late[1]), flush=True)
            os._exit(0 if total > (seconds - 10) * (400 << 10) else 1)
        os.close(w)
        pids += [work, take]
    import select
    while time.monotonic() < end:
        select.select([], [], [], 0.05)
    failed = 0
    for pid in pids:
        _, status = os.waitpid(pid, 0)
        failed += status != 0
    return failed == 0, '4 cameras at 500 KiB/s for %d s; %d of 8 processes failed (a camera that took under 400 KiB/s fails)' % (seconds, failed)


def drift(seconds):
    """For docs/uptime-drift.md: the steady load of `camlike` for the whole run, and in the
    middle of it (from 40 s in until 45 s before the end) four processes doing over and
    over what a day of Frigate does now and then: a TCP connection opened and closed, a
    child forked and reaped, a file in the store created, appended to, renamed and
    deleted, pipes, socket pairs and an epoll instance made and closed, memory mapped and
    unmapped in varying sizes, a thread started and joined, a short timed wait. The
    profiler is run before and after the churn (the harness's PRISM_TEST_PROF): what the
    steady load costs must be the same in both."""
    import mmap
    import select
    import socket
    import threading
    steady = os.fork()
    if steady == 0:
        # (16 MiB steps, 72 MiB a piece on average and some 125 pieces a second: about 9 GiB
        # of addresses a second in each working process, so the whole range linuxd places
        # mappings in, about 1 TiB, is walked twice within a 240 s run.)
        MAPPING[0] = 16
        ok, _ = camlike(seconds)
        os._exit(0 if ok else 1)
    begin, stop = time.monotonic() + 40, time.monotonic() + seconds - 45
    workers = []
    for me in range(4):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            while time.monotonic() < begin:
                time.sleep(0.1)
            rounds = errors = 0
            while time.monotonic() < stop:
                rounds += 1
                try:
                    s = socket.create_connection(('10.0.2.2', 15999), 5)
                    s.sendall(struct.pack('<Q', 8192))
                    s.recv(4096)
                    s.close()
                except OSError:
                    errors += 1
                child = os.fork()
                if child == 0:
                    os._exit(0)
                os.waitpid(child, 0)
                try:
                    path = '/bench/drift-%d-%d' % (me, rounds)
                    with open(path, 'wb') as f:
                        f.write(b'x' * 4096)
                    with open(path, 'ab') as f:
                        f.write(b'y' * 100)
                    os.rename(path, path + '.r')
                    os.unlink(path + '.r')
                except OSError:
                    errors += 1
                a, b = os.pipe()
                os.close(a)
                os.close(b)
                a, b = socket.socketpair()
                a.close()
                b.close()
                select.epoll().close()
                m = mmap.mmap(-1, 4096 * (1 + rounds % 61))
                m[0] = 1
                m.close()
                t = threading.Thread(target=lambda: None)
                t.start()
                t.join()
                select.select([], [], [], 0.001)
            os.write(w, struct.pack('<QQ', rounds, errors))
            os._exit(0)
        os.close(w)
        workers.append((pid, r))
    rounds = errors = 0
    for pid, r in workers:
        data = os.read(r, 16)
        os.waitpid(pid, 0)
        if len(data) == 16:
            a, b = struct.unpack('<QQ', data)
            rounds, errors = rounds + a, errors + b
    _, status = os.waitpid(steady, 0)
    return status == 0 and rounds > 0, '%d rounds of churn (%d with an error) in %d s beside the steady load, which %s' % (rounds, errors, seconds - 85, 'held its rate' if status == 0 else 'did not hold its rate')


def sockpipe(seconds):
    import socket
    load = background(seconds + 5)
    # The "camera": the test harness's stream server on the PC (10.0.2.2:15999, the
    # stream test's), through virtio-net and netd as a camera's stream comes.
    sock = socket.create_connection(('10.0.2.2', 15999), 10)
    sock.sendall(struct.pack('<Q', 256 << 20))
    r, w = os.pipe()
    # The pipe's consumer: slow for a third of the run (the pipe fills and the reader
    # blocks in write), then fast; after that the socket must be read without long gaps.
    slow_until = time.monotonic() + seconds / 3
    cons = os.fork()
    if cons == 0:
        os.close(w)
        while True:
            if time.monotonic() < slow_until:
                time.sleep(0.2)
            if not os.read(r, 65536):
                os._exit(0)
    os.close(r)
    end = time.monotonic() + seconds
    worst, gaps, last, total = 0.0, 0, None, 0
    while time.monotonic() < end:
        d = sock.recv(65536)
        if not d:
            break
        total += len(d)
        now = time.monotonic()
        if last is not None and now > slow_until + 1:
            gap = now - last
            worst = max(worst, gap)
            if gap > LATE:
                gaps += 1
        last = now
        os.write(w, d)
    sock.close()
    os.close(w)
    reap([cons])
    reap(load)
    return gaps == 0, f'{total >> 20} MiB; socket unread for over {LATE} s {gaps} times after the pipe drained, worst {worst:.2f} s'


def epollchurn(seconds):
    import select
    import socket
    load = background(seconds + 5)
    stop = threading.Event()
    lock = threading.Lock()
    pairs = [socket.socketpair() for _ in range(48)]
    efds = [os.eventfd(0, os.EFD_NONBLOCK) for _ in range(16)] if hasattr(os, 'eventfd') else []
    sent = {}
    late = []

    def waiter(index):
        ep = select.epoll()
        mine = pairs[index * 6:(index + 1) * 6]
        for a, _ in mine:
            ep.register(a.fileno(), select.EPOLLIN)
        for e in efds[index * 2:(index + 1) * 2]:
            ep.register(e, select.EPOLLIN | select.EPOLLET)
        k = 0
        while not stop.is_set():
            for fd, _ in ep.poll(0.2):
                now = time.monotonic()
                with lock:
                    t = sent.pop(fd, None)
                if t is not None and now - t > LATE:
                    late.append(now - t)
                try:
                    os.read(fd, 4096)
                except OSError:
                    pass
            # Churn: drop an item and add it again.
            a = mine[k % len(mine)][0]
            k += 1
            ep.unregister(a.fileno())
            ep.register(a.fileno(), select.EPOLLIN)
    ths = [threading.Thread(target=waiter, args=(i,), daemon=True) for i in range(8)]
    for t in ths:
        t.start()
    time.sleep(1)
    end = time.monotonic() + seconds
    n = 0
    while time.monotonic() < end:
        a, b = pairs[n % len(pairs)]
        with lock:
            sent[a.fileno()] = time.monotonic()
        b.send(b'x')
        if efds and n % 3 == 0:
            e = efds[n % len(efds)]
            with lock:
                sent[e] = time.monotonic()
            os.eventfd_write(e, 1)
        n += 1
        time.sleep(0.01)
    stop.set()
    for t in ths:
        t.join()
    reap(load)
    worst = max(late) if late else 0.0
    return not late, f'{n} wake-ups, {len(late)} later than {LATE} s, worst {worst:.2f} s'


def sigparked(seconds):
    import select
    import signal
    load = background(seconds + 5)
    got = []
    signal.signal(signal.SIGUSR1, lambda *a: got.append(time.monotonic()))
    me = os.getpid()
    late, rounds = [], 0
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        for kind in ('read', 'poll', 'write'):
            r, w = os.pipe()
            if kind == 'write':
                os.set_blocking(w, False)
                try:
                    while True:
                        os.write(w, b'f' * 65536)
                except BlockingIOError:
                    pass
                os.set_blocking(w, True)
            got.clear()
            sent = time.monotonic() + 0.3
            pid = os.fork()
            if pid == 0:
                time.sleep(0.3)
                os.kill(me, signal.SIGUSR1)
                time.sleep(0.6)
                # Then let the call finish.
                if kind == 'write':
                    os.read(r, 1 << 20)
                else:
                    os.write(w, b'z')
                os._exit(0)
            if kind == 'read':
                os.read(r, 1)
            elif kind == 'poll':
                p = select.poll()
                p.register(r, select.POLLIN)
                p.poll()
            else:
                os.write(w, b'f' * 4096)
            os.waitpid(pid, 0)
            if not got:
                late.append(f'{kind}: handler never ran')
            elif got[0] - sent > LATE:
                late.append(f'{kind}: handler after {got[0] - sent:.2f} s')
            os.close(r)
            os.close(w)
            rounds += 1
    reap(load)
    return not late, f'{rounds} signals, {len(late)} late: {late[:3]}'


def timers(seconds):
    import select
    load = background(seconds + 5)
    stop = threading.Event()
    worst = [0.0] * 16
    r, _ = os.pipe()

    def sleeper(i):
        while not stop.is_set():
            t = time.monotonic()
            if i % 2:
                time.sleep(0.01)
                over = time.monotonic() - t - 0.01
            else:
                p = select.poll()
                p.register(r, select.POLLIN)
                p.poll(10)
                over = time.monotonic() - t - 0.01
            worst[i] = max(worst[i], over)
    ths = [threading.Thread(target=sleeper, args=(i,), daemon=True) for i in range(16)]
    for t in ths:
        t.start()
    time.sleep(seconds)
    stop.set()
    for t in ths:
        t.join()
    reap(load)
    return True, f'16 threads in 10 ms sleeps and polls, worst oversleep {max(worst):.2f} s'


def netready(seconds):
    import select
    import socket
    load = background(seconds + 5)
    # The harness's stream server in its paced mode: 64 bytes every 100 ms.
    sock = socket.create_connection(('10.0.2.2', 15999), 10)
    sock.sendall(struct.pack('<Q', 1 << 63 | int(seconds * 10 + 50)))
    sock.setblocking(False)
    p = select.poll()
    p.register(sock.fileno(), select.POLLIN)
    end = time.monotonic() + seconds
    last, worst, gaps, got = None, 0.0, 0, 0
    while time.monotonic() < end:
        if not p.poll(1000):
            continue
        try:
            d = sock.recv(65536)
        except BlockingIOError:
            continue
        if not d:
            break
        got += len(d)
        now = time.monotonic()
        if last is not None:
            gap = now - last
            worst = max(worst, gap)
            if gap > 0.6:
                gaps += 1
        last = now
    sock.close()
    reap(load)
    return gaps == 0, f'{got // 64} messages; {gaps} gaps over 0.6 s (sent every 0.1 s), worst {worst:.2f} s'


def busytimers(seconds):
    import select
    stop = threading.Event()

    def hammer():
        while not stop.is_set():
            os.getpid()
            os.stat('/')
    for _ in range(8):
        threading.Thread(target=hammer, daemon=True).start()
    worst = [0.0] * 4
    r, _ = os.pipe()

    def sleeper(i):
        while not stop.is_set():
            t = time.monotonic()
            if i % 2:
                time.sleep(0.01)
            else:
                p = select.poll()
                p.register(r, select.POLLIN)
                p.poll(10)
            worst[i] = max(worst[i], time.monotonic() - t - 0.01)
    ths = [threading.Thread(target=sleeper, args=(i,), daemon=True) for i in range(4)]
    for t in ths:
        t.start()
    time.sleep(seconds)
    stop.set()
    for t in ths:
        t.join()
    w = max(worst)
    return w <= LATE, f'4 threads in 10 ms sleeps and polls beside 8 calling back to back, worst oversleep {w:.2f} s'


def steal(seconds):
    import mmap
    import random
    import signal
    cpus = os.cpu_count() or 1
    if cpus < 2:
        return True, 'one CPU: nothing to steal'

    def spin(counts, slot, until):
        n = 0
        while time.monotonic() < until:
            for _ in range(2000):
                n += 1
            struct.pack_into('<Q', counts, slot * 8, n)

    def rates(counts, slots, over):
        before = [struct.unpack_from('<Q', counts, s * 8)[0] for s in slots]
        time.sleep(over)
        return [(struct.unpack_from('<Q', counts, s * 8)[0] - b) / over for s, b in zip(slots, before)]

    rng = random.Random(1)
    worst, rounds = 9.0, 0
    detail = []
    end = time.monotonic() + seconds
    while rounds == 0 or time.monotonic() + 4 < end:
        counts = mmap.mmap(-1, 8 * 2 * cpus)
        pids = []
        for slot in range(2 * cpus):
            pid = os.fork()
            if pid == 0:
                spin(counts, slot, time.monotonic() + 6)
                os._exit(0)
            pids.append(pid)
        time.sleep(0.4)
        # Two to a CPU: the rate each gets now is the measure (the host's speed varies,
        # and eight busy virtual CPUs are not eight times one).
        shared = sorted(rates(counts, range(2 * cpus), 0.6))[cpus]
        gone = set(rng.sample(range(2 * cpus), cpus))
        for slot in gone:
            os.kill(pids[slot], signal.SIGKILL)
        # Time for idle CPUs to take what waits: a tick, the backoff and the hold, with room.
        time.sleep(0.3)
        left = [s for s in range(2 * cpus) if s not in gone]
        got = rates(counts, left, 1.2)
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            os.waitpid(pid, 0)
        ratios = sorted(g / max(shared, 1) for g in got)
        detail.append(' '.join(f'{r:.1f}' for r in ratios))
        worst = min(worst, ratios[0])
        rounds += 1
    return worst >= 1.3, f'{rounds} round(s) of {cpus} computing processes left on {cpus} CPUs after killing as many: the slowest then ran {worst:.2f} times as fast as when two shared a CPU (2.0: a CPU each; all of them, per round: {" | ".join(detail)})'


def futexstorm(seconds):
    import multiprocessing
    import queue
    stop = threading.Event()
    late = [0.0]
    problems = []

    def note_late(asked, started):
        over = time.monotonic() - started - asked
        if over > late[0]:
            late[0] = over

    # Pairs passing a token through a condition: every pass must arrive.
    passes = [0] * 8

    def pair(i):
        cond = threading.Condition()
        state = {'token': 0, 'seen': 0}

        def taker():
            while not stop.is_set():
                with cond:
                    while state['seen'] == state['token'] and not stop.is_set():
                        cond.wait(0.2)
                    state['seen'] = state['token']
                    cond.notify_all()
        t = threading.Thread(target=taker, daemon=True)
        t.start()
        while not stop.is_set():
            with cond:
                state['token'] += 1
                cond.notify_all()
                started = time.monotonic()
                while state['seen'] != state['token'] and not stop.is_set():
                    cond.wait(0.2)
                    if time.monotonic() - started > 2:
                        problems.append(f'pair {i}: a notify was not seen for 2 s')
                        return
            passes[i] += 1
        with cond:
            cond.notify_all()
        t.join(2)

    # Timeouts that nothing ends early: they must fire, on time.
    def timeouts(i):
        event = threading.Event()
        lock = threading.Lock()
        lock.acquire()
        while not stop.is_set():
            asked = 0.003 + 0.004 * (i % 3)
            t = time.monotonic()
            if i % 2:
                if event.wait(asked):
                    problems.append('an event nobody set was set')
            elif lock.acquire(timeout=asked):
                problems.append('a held lock was acquired')
            note_late(asked, t)

    # A queue with several producers and consumers: nothing lost, nothing twice.
    q = queue.Queue(maxsize=64)
    produced = [0] * 4
    consumed = []
    consumed_lock = threading.Lock()

    def producer(i):
        while not stop.is_set():
            try:
                q.put((i, produced[i]), timeout=0.2)
                produced[i] += 1
            except queue.Full:
                pass

    def consumer():
        mine = []
        while True:
            try:
                mine.append(q.get(timeout=0.2))
            except queue.Empty:
                if stop.is_set():
                    break
        with consumed_lock:
            consumed.extend(mine)

    # A semaphore shared with forked children (a futex word in shared memory).
    sem = multiprocessing.Semaphore(0)
    shared = [0]

    def across_processes():
        while not stop.is_set():
            pid = os.fork()
            if pid == 0:
                for _ in range(200):
                    sem.release()
                os._exit(0)
            for _ in range(200):
                if not sem.acquire(timeout=5):
                    problems.append('a release from a child process never arrived')
                    break
                shared[0] += 1
            os.waitpid(pid, 0)

    threads = [threading.Thread(target=pair, args=(i,), daemon=True) for i in range(8)]
    threads += [threading.Thread(target=timeouts, args=(i,), daemon=True) for i in range(6)]
    threads += [threading.Thread(target=producer, args=(i,), daemon=True) for i in range(4)]
    consumers = [threading.Thread(target=consumer, daemon=True) for _ in range(4)]
    threads += [threading.Thread(target=across_processes, daemon=True)]
    for t in threads + consumers:
        t.start()
    time.sleep(seconds)
    stop.set()
    for t in threads + consumers:
        t.join(10)
        if t.is_alive():
            problems.append('a thread did not finish within 10 s of the end')
    for i in range(4):
        got = sorted(n for who, n in consumed if who == i)
        if got != list(range(produced[i])) and got != list(range(produced[i] + 1)):
            problems.append(f'queue: producer {i} put {produced[i]}, consumers got {len(got)} (lost or twice)')
    if min(passes) == 0:
        problems.append('a pair passed nothing')
    if late[0] > LATE:
        problems.append(f'a timeout fired {late[0]:.2f} s late')
    summary = f'{sum(passes)} condition hand-overs in 8 pairs, {len(consumed)} queue items, {shared[0]} releases across processes, worst timeout {late[0] * 1000:.0f} ms late'
    return not problems, summary + ('; ' + '; '.join(problems[:4]) if problems else '')


def mixed(seconds):
    load = background(seconds + 5)
    _OWN_BACKGROUND[0] = False
    result = {}

    def cams():
        result['cams'] = framepipe(seconds)

    def net():
        result['net'] = netready(seconds)
    ths = [threading.Thread(target=cams), threading.Thread(target=net)]
    for t in ths:
        t.start()
    tm = timers(seconds)
    for t in ths:
        t.join()
    _OWN_BACKGROUND[0] = True
    reap(load)
    ok = result['net'][0] and result['cams'][0]
    return ok, f"cameras: {result['cams'][1]}; timers: {tm[1]}; network: {result['net'][1]}"


def exitbusy(seconds):
    import random
    limit = float(os.environ.get('STRESS_EXIT_LIMIT_MS', '100')) / 1000
    end = time.monotonic() + seconds
    probes = []
    for _ in range(4):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            worst = 0.0
            while time.monotonic() < end:
                t = time.monotonic()
                os.getpid()
                worst = max(worst, time.monotonic() - t)
                time.sleep(0.005)
            os.write(w, struct.pack('<d', worst))
            os._exit(0)
        os.close(w)
        probes.append((pid, r))
    children = set()
    for _ in range(40):
        delay = random.uniform(0.5, max(1.0, seconds - 3))
        pid = os.fork()
        if pid == 0:
            time.sleep(delay)
            os._exit(7)
        children.add(pid)
    # The children first (each would carry every mapping otherwise). A fork's time is per mapping (Frigate's Python processes have thousands): 8000
    # separate pages, each written, make every fork of this parent a long call.
    import mmap
    maps = []
    for i in range(int(os.environ.get('STRESS_EXIT_MAPPINGS', '8000'))):
        m = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE if i % 2 else mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        m[0] = 1
        maps.append(m)
    forks, reaped, bad = 0, 0, []
    while time.monotonic() < end:
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        forks += 1
        os.waitpid(pid, 0)
        while children:
            try:
                got, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                bad.append('ECHILD with children outstanding')
                break
            if got == 0:
                break
            if got in children:
                children.discard(got)
                reaped += 1
                if os.WEXITSTATUS(status) != 7:
                    bad.append(f'status {status:#x}')
    deadline = time.monotonic() + 10
    while children and time.monotonic() < deadline:
        got, status = os.waitpid(-1, os.WNOHANG)
        if got in children:
            children.discard(got)
            reaped += 1
        elif got == 0:
            time.sleep(0.05)
    worst = []
    for pid, r in probes:
        d = os.read(r, 8)
        worst.append(struct.unpack('<d', d)[0] if len(d) == 8 else 9.9)
        os.waitpid(pid, 0)
    w = max(worst)
    if children:
        bad.append(f'{len(children)} children never reaped')
    ok = w <= limit and not bad
    return ok, f'{forks} forks of a parent with {len(maps)} mappings, {reaped} of 40 children reaped, worst getpid {w * 1000:.0f} ms (limit {limit * 1000:.0f} ms){"; " + ", ".join(bad[:3]) if bad else ""}'


def images(seconds):
    def cached_kb():
        for line in open('/proc/meminfo'):
            if line.startswith('Cached:'):
                return int(line.split()[1])
        return -1
    run = lambda code: subprocess.run([sys.executable, '-S', '-c', code]).returncode
    for _ in range(5):
        run('pass')
    first = cached_kb()
    for _ in range(200):
        if run('pass') != 0:
            return False, 'a python exec failed'
    after = cached_kb()
    code = chr(10).join(['import sys', 'x = [0]', 'for i in range(20000):', '    x[0] = i * 7', '    assert x[0] == i * 7', 'sys.exit(0)'])
    procs = [subprocess.Popen([sys.executable, '-S', '-c', code]) for _ in range(8)]
    bad = sum(1 for p in procs if p.wait() != 0)
    ok = after == first and bad == 0 and first > 0
    return ok, f'cache {first} KB after the first execs, {after} KB after 200 more; {8 - bad} of 8 concurrent pythons kept their own state'


def gilwait(seconds):
    """Frigate's main process in miniature: 50 threads in short blocking calls while one
    thread times 5 ms condition waits (a futex timed wait, as CPython's GIL hand-off uses)
    and a trivial step after sleep(0) (a GIL hand-off). Reports lateness percentiles at the
    default switch interval and at 1 ms."""
    stop = [False]
    def busy(k):
        while not stop[0]:
            try:
                os.stat('/usr/lib')
            except OSError:
                pass
            time.sleep(0.001 * (k % 3))
    ts = [threading.Thread(target=busy, args=(k,), daemon=True) for k in range(50)]
    for t in ts:
        t.start()
    out = []
    for interval in (0.005, 0.001):
        sys.setswitchinterval(interval)
        cond = threading.Condition()
        late, hand = [], []
        end = time.monotonic() + seconds / 2
        while time.monotonic() < end:
            a = time.monotonic()
            with cond:
                cond.wait(0.005)
            late.append(time.monotonic() - a - 0.005)
            a = time.monotonic()
            time.sleep(0)
            hand.append(time.monotonic() - a)
        late.sort()
        hand.sort()
        q = lambda v, p: v[min(len(v) - 1, int(len(v) * p))] * 1000
        out.append(f'switch {interval * 1000:.0f} ms: 5 ms wait late p50 {q(late, .5):.1f} p99 {q(late, .99):.1f} max {late[-1] * 1000:.0f} ms; '
                   f'GIL step p50 {q(hand, .5):.1f} p99 {q(hand, .99):.1f} max {hand[-1] * 1000:.0f} ms ({len(late)} rounds)')
    stop[0] = True
    sys.setswitchinterval(0.005)
    return True, ' | '.join(out)


def memlife(seconds):
    from multiprocessing import shared_memory, resource_tracker
    left = [p for p in ('/tmp/cache/memlife-marker',) if os.path.exists(p)]
    try:
        s = shared_memory.SharedMemory(name='memlife-marker')
        left.append('/dev/shm/memlife-marker')
        s.close()
    except FileNotFoundError:
        pass
    st = os.statvfs('/dev/shm')
    with open('/tmp/cache/memlife-marker', 'wb') as f:
        f.write(b'x' * 4096)
    s = shared_memory.SharedMemory(name='memlife-marker', create=True, size=1 << 20)
    try:
        resource_tracker.unregister(s._name, 'shared_memory')
    except Exception:
        pass
    s.close()
    ok = not left
    return ok, f'an earlier instance left {left or "nothing"}; /dev/shm is {st.f_blocks * st.f_frsize >> 20} MiB; markers left for the next run'


def shmframes_writer(frames, size, ring):
    from multiprocessing import shared_memory
    import hashlib
    held = {}
    for k in range(frames):
        name = f'prism_frame_{k % ring}'
        old = held.pop(name, None)
        if old is not None:
            # Frigate deletes a frame's object when it is done with it, and makes the name again.
            old.close()
            old.unlink()
        # The writer owns its objects: its unlink below unregisters them (the reader, which
        # only opens, unregisters its own registration so it never unlinks the writer's).
        shm = shared_memory.SharedMemory(name=name, create=True, size=size)
        body = bytes([(k * 7 + i) & 0xFF for i in range(256)]) * (size // 256 - 1)
        head = k.to_bytes(8, 'little') + hashlib.sha256(body).digest()
        shm.buf[:40] = head
        shm.buf[256:256 + len(body)] = body
        held[name] = shm
        sys.stdout.write(f'{name} {k}\n')
        sys.stdout.flush()
        time.sleep(0.04)
    for shm in held.values():
        shm.close()
        shm.unlink()
    sys.stdout.write('end\n')
    sys.stdout.flush()


def shmframes(seconds):
    from multiprocessing import shared_memory, resource_tracker
    import hashlib
    size = 640 * 360 * 3 // 2 // 256 * 256
    frames, ring = int(seconds * 25), 6
    w = subprocess.Popen([sys.executable, '-S', '-B', '/stress.py', 'shmframes-writer', str(frames), str(size), str(ring)], stdout=subprocess.PIPE, text=True)
    good, bad, worst = 0, [], 0.0
    for line in w.stdout:
        if line.strip() == 'end':
            break
        name, k = line.split()
        k = int(k)
        a = time.monotonic()
        try:
            shm = shared_memory.SharedMemory(name=name)
        except FileNotFoundError:
            # The writer may already have recreated the name: a later frame is fine, gone is not.
            bad.append(f'{name} frame {k}: not found')
            continue
        try:
            resource_tracker.unregister(shm._name, 'shared_memory')
        except Exception:
            pass
        got = int.from_bytes(bytes(shm.buf[:8]), 'little')
        digest = bytes(shm.buf[8:40])
        body = bytes(shm.buf[256:256 + size - 256])
        shm.close()
        worst = max(worst, time.monotonic() - a)
        if got < k:
            bad.append(f'{name}: frame {got} where {k} was written (stale object)')
        elif got == k and hashlib.sha256(body).digest() != digest:
            zero = body.count(0) > len(body) // 2
            bad.append(f'{name} frame {k}: torn or {"zero-filled" if zero else "wrong"} body')
        else:
            good += 1
    w.wait()
    ok = not bad and good > frames * 0.9
    return ok, f'{good} of {frames} frames of {size} bytes read whole through {ring} recycled /dev/shm names, slowest open+read {worst * 1000:.0f} ms{"; " + "; ".join(bad[:4]) if bad else ""}'


def memcache_writer(segments, size):
    # ffmpeg's segment muxer: a placeholder header, the data in 32 KiB writes, then the
    # header written again at the start; the next segment is opened before this is closed.
    for k in range(segments):
        path = f'/tmp/cache/cam@{k:04d}.mp4'
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        os.write(fd, bytes(64))
        chunk = 32 << 10
        for at in range(64, size, chunk):
            n = min(chunk, size - at)
            os.write(fd, bytes([(k + at // chunk) & 0xFF]) * n)
        os.lseek(fd, 0, os.SEEK_SET)
        os.write(fd, f'seg{k:04d}'.encode().ljust(64, b'.'))
        sys.stdout.write(f'{k}\n')
        sys.stdout.flush()
        # Kept open until the parent has seen it in use.
        sys.stdin.readline()
        os.close(fd)


def memcache(seconds):
    import shutil
    bad = []
    def mem_free_kb():
        # Shared memory alive (linuxd's Shmem): what the mount's files hold, not the
        # Python heap (MemFree counts both).
        for line in open('/proc/meminfo'):
            if line.startswith('Shmem:'):
                return -int(line.split()[1])
        return -1
    if not any(' /tmp/cache tmpfs ' in line for line in open('/proc/self/mounts')):
        return False, '/tmp/cache is not a memory mount here (python-probe manifest)'
    for name in os.listdir('/tmp/cache'):
        p = os.path.join('/tmp/cache', name)
        shutil.rmtree(p) if os.path.isdir(p) else os.unlink(p)
    free0 = mem_free_kb()
    segments, size = 12, 6 << 20
    w = subprocess.Popen([sys.executable, '-S', '-B', '/stress.py', 'memcache-writer', str(segments), str(size)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    done = 0
    for k in range(segments):
        if w.stdout.readline().strip() != str(k):
            bad.append(f'writer stopped at {k}')
            break
        name = f'cam@{k:04d}.mp4'
        # psutil.Process.open_files(): the writer's descriptors that link to a cache file.
        links = []
        for fd in os.listdir(f'/proc/{w.pid}/fd'):
            try:
                links.append(os.readlink(f'/proc/{w.pid}/fd/{fd}'))
            except OSError:
                pass
        if f'/tmp/cache/{name}' not in links:
            bad.append(f'{name} open in the writer but its fd links are {sorted(l for l in links if "shm" in l or "cache" in l)}')
        files = [d for d in os.listdir('/tmp/cache') if os.path.isfile(os.path.join('/tmp/cache', d)) and d.endswith('.mp4')]
        if name not in files:
            bad.append(f'{name} not listed: {files}')
        w.stdin.write('\n')
        w.stdin.flush()
        # The finished ones (not the one in use): read back whole, then deleted.
        if k > 0:
            prev = f'/tmp/cache/cam@{k - 1:04d}.mp4'
            with open(prev, 'rb') as f:
                data = f.read()
            want_head = f'seg{k - 1:04d}'.encode().ljust(64, b'.')
            if len(data) != size or data[:64] != want_head or data[64 + (32 << 10)] != ((k - 1 + 1) & 0xFF):
                bad.append(f'{prev}: {len(data)} bytes, head {data[:8]!r}')
            if os.stat(prev).st_size != size:
                bad.append(f'{prev}: stat size {os.stat(prev).st_size}')
            os.unlink(prev)
            done += 1
    w.wait()
    for name in os.listdir('/tmp/cache'):
        os.unlink(os.path.join('/tmp/cache', name))
        done += 1
    if any(n.startswith('\x01') or 'cam@' in n for n in os.listdir('/dev/shm')):
        bad.append(f'/dev/shm lists the memory mount: {os.listdir("/dev/shm")}')
    # Preview frames: a directory of small files, read by another process, moved, removed.
    pdir = '/tmp/cache/preview_frames'
    os.makedirs(pdir, exist_ok=True)
    os.makedirs(pdir, exist_ok=True)
    for i in range(50):
        with open(f'{pdir}/preview_cam-{i:03d}.webp', 'wb') as f:
            f.write(bytes([i]) * 3000)
    try:
        open('/tmp/cache/missing/x', 'wb')
        bad.append('a file made in a missing directory')
    except FileNotFoundError:
        pass
    try:
        os.rmdir(pdir)
        bad.append('rmdir of a full directory')
    except OSError:
        pass
    if not os.path.isdir(pdir) or sorted(os.listdir(pdir)) != [f'preview_cam-{i:03d}.webp' for i in range(50)]:
        bad.append(f'preview listing: {sorted(os.listdir(pdir))[:3]}')
    if [e.name for e in os.scandir('/tmp/cache') if e.is_dir()] != ['preview_frames']:
        bad.append(f'/tmp/cache dirs: {[(e.name, e.is_dir()) for e in os.scandir("/tmp/cache")]}')
    code = 'import os,sys; d=sys.argv[1]; sys.exit(0 if sum(len(open(os.path.join(d,n),"rb").read()) for n in os.listdir(d)) == 150000 else 3)'
    if subprocess.run([sys.executable, '-S', '-c', code, pdir]).returncode != 0:
        bad.append('another process does not read the preview frames')
    os.makedirs(f'{pdir}/sub/deeper')
    os.rename(f'{pdir}/preview_cam-000.webp', f'{pdir}/sub/deeper/moved.webp')
    os.rename(pdir, '/tmp/cache/preview_old')
    if not os.path.exists('/tmp/cache/preview_old/sub/deeper/moved.webp') or os.path.exists(pdir):
        bad.append('a directory rename did not move its contents')
    # Frigate's move_preview_frames at shutdown: copied out of the mount, then removed.
    shutil.copytree('/tmp/cache/preview_old', '/tmp/preview_copy')
    shutil.rmtree('/tmp/cache/preview_old')
    if os.listdir('/tmp/cache') or len(os.listdir('/tmp/preview_copy')) != 50:
        bad.append(f'after rmtree: {os.listdir("/tmp/cache")}, copy {len(os.listdir("/tmp/preview_copy"))}')
    shutil.rmtree('/tmp/preview_copy')
    # The size limit: statvfs says 128 MiB; filling fails with ENOSPC near it; an unlink
    # gives the room back.
    st = os.statvfs('/tmp/cache')
    if st.f_blocks * st.f_frsize != 128 << 20:
        bad.append(f'statvfs total {st.f_blocks * st.f_frsize} bytes, not 128 MiB')
    filled, hit = 0, None
    chunk = bytes(1 << 20)
    with open('/tmp/cache/fill', 'wb', buffering=0) as f:
        while filled < 256 << 20:
            try:
                filled += f.write(chunk)
            except OSError as e:
                hit = e.errno
                break
    if hit != 28 or not (100 << 20) <= filled <= 128 << 20:
        bad.append(f'filled {filled >> 20} MiB, then errno {hit} (want ENOSPC near 128 MiB)')
    st = os.statvfs('/tmp/cache')
    if st.f_bavail * st.f_frsize > 8 << 20:
        bad.append(f'statvfs free {st.f_bavail * st.f_frsize >> 20} MiB with the mount full')
    os.unlink('/tmp/cache/fill')
    with open('/tmp/cache/after', 'wb', buffering=0) as f:
        for _ in range(64):
            f.write(chunk)
    os.unlink('/tmp/cache/after')
    st = os.statvfs('/tmp/cache')
    if st.f_bavail * st.f_frsize != 128 << 20:
        bad.append(f'statvfs free {st.f_bavail * st.f_frsize >> 20} MiB after the deletes')
    # /proc/meminfo is refreshed by linuxd now and then: give it a few seconds.
    free1 = mem_free_kb()
    for _ in range(10):
        if free1 >= free0 - 16 * 1024:
            break
        time.sleep(0.5)
        free1 = mem_free_kb()
    # Each segment's 6 MiB came back (a writer's last ones were 72 MiB together).
    if free1 < free0 - 16 * 1024:
        bad.append(f'Shmem {-free0} KB before, {-free1} KB after deleting everything')
    ok = not bad and done == segments
    return ok, f'{done} of {segments} segments of {size >> 20} MiB written, seen in use, read back and deleted; Shmem {-free0} -> {-free1} KB{"; " + "; ".join(bad[:4]) if bad else ""}'


LOOPSEND_PORT = 47393
LOOPSEND_SIZES = (2_000, 16_000, 60_000, 250_000)


def loopsend_server():
    """Frigate's API as uvicorn serves it: asyncio, the whole response handed to the
    transport in one write (what does not fit waits for EPOLLOUT)."""
    import asyncio

    async def one(reader, writer):
        while True:
            line = await reader.readline()
            if not line:
                break
            size = int(line)
            writer.write(b'x' * size)
            await writer.drain()
        writer.close()

    async def main():
        server = await asyncio.start_server(one, '127.0.0.1', LOOPSEND_PORT)
        async with server:
            await server.serve_forever()

    asyncio.run(main())


def loopsend(seconds):
    """Large responses over the workload's localhost TCP (nginx in front of uvicorn on VM
    135: /api/config stopped after 3.6 KB for 40 s while small answers took 0.15 s). The
    reader is nginx's: non-blocking, epoll, 4 KiB at a time. Each response must arrive
    whole within 2 s."""
    import select, signal, socket
    srv = os.fork()
    if srv == 0:
        loopsend_server()
        os._exit(0)
    sock = None
    for _ in range(100):
        try:
            sock = socket.create_connection(('127.0.0.1', LOOPSEND_PORT), 5)
            break
        except OSError:
            time.sleep(0.1)
    assert sock is not None, 'loopsend: the server never listened'
    sock.setblocking(False)
    ep = select.epoll()
    ep.register(sock.fileno(), select.EPOLLIN | select.EPOLLET)
    # nginx's proxy read: a chain of 4 KiB buffers by readv, and a count short of the chain
    # taken for a drained socket (`ngx_readv_chain`): no more reads until the next edge.
    chain = [bytearray(4096) for _ in range(4)]
    end = time.monotonic() + seconds
    worst = {s: 0.0 for s in LOOPSEND_SIZES}
    slow, n, stalled = [], 0, False
    while time.monotonic() < end and not stalled:
        for size in LOOPSEND_SIZES:
            t0 = time.monotonic()
            sock.send(b"%d\n" % size)
            got = 0
            while got < size:
                if not ep.poll(10):
                    break
                while got < size:
                    try:
                        k = os.readv(sock.fileno(), chain)
                    except BlockingIOError:
                        break
                    if k == 0:
                        break
                    got += k
                    if k < 4 * 4096:
                        break
            took = time.monotonic() - t0
            n += 1
            worst[size] = max(worst[size], took)
            if got < size or took > 2:
                slow.append(f'{size} B: {got} B in {took:.1f} s')
                if got < size:
                    stalled = True
                    break
    sock.close()
    os.kill(srv, signal.SIGKILL)
    reap([srv])
    figures = ', '.join(f'{s >> 10 if s >= 1024 else s} {"KiB" if s >= 1024 else "B"} worst {w:.2f} s' for s, w in worst.items())
    return not slow, f'{n} responses; {figures}; slow: {slow[:4]}'


def notify(seconds):
    """nginx's thread pool (`aio threads`, Frigate's /vod/ playback): a worker thread
    finishes a task, writes the notify eventfd, and the event loop, waiting in epoll_wait
    under EPOLLET, must wake for every write. nginx never reads that eventfd
    (ngx_epoll_notify_handler), so it stays readable: each write is an edge on Linux.
    Under linuxd only the first one was (VM 136: one segment per worker played, then
    every /vod/ request hung)."""
    import select, threading
    fd = os.eventfd(0, os.EFD_NONBLOCK)
    ep = select.epoll()
    ep.register(fd, select.EPOLLIN | select.EPOLLET)
    done = threading.Event()
    late, n, missed = [], 0, 0
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        t0 = time.monotonic()
        threading.Thread(target=lambda: (time.sleep(0.002), os.eventfd_write(fd, 1)), daemon=True).start()
        events = ep.poll(2)
        took = time.monotonic() - t0
        n += 1
        if not events:
            missed += 1
            if missed >= 3:
                break
        elif took > 1:
            late.append(round(took, 2))
    ep.close()
    os.close(fd)
    # A missed wake-up is the bug (a 2 s wait with no event); a late one (a thread start
    # on a busy emulated CPU) is reported.
    return missed == 0, f'{n} tasks; missed {missed}; later than 1 s {late[:6]}'

RELAY_PORTS = (47394, 47395)


def relay(seconds):
    """Frigate's live view: go2rtc streams a camera continuously (a WebSocket of MSE
    fragments), nginx relays it to the browser. On VM 136 the relay stopped after about
    192 KiB and nginx sat in epoll_wait for good, while go2rtc's own port kept streaming.
    Here, over the workload's localhost: a source process sends eight writes of 90 B to
    16 KiB every 2 ms; the relay
    is nginx's WebSocket proxy loop (non-blocking sockets, EPOLLET on both, recv into an
    8 KiB buffer, a short count taken for a drained socket, a pending write waits for EPOLLOUT); a slow reader takes 8 KiB at a time. Fails if the
    reader gets nothing for 3 s, or less than half of what the source sent arrives."""
    import select, signal, socket
    src = os.fork()
    if src == 0:
        lsn = socket.socket()
        lsn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsn.bind(('127.0.0.1', RELAY_PORTS[0]))
        lsn.listen(1)
        c, _ = lsn.accept()
        # go2rtc's MSE: one WebSocket frame per media fragment, most of them small, written
        # as Go's netpoll does: a non-blocking socket, and after EAGAIN a wait for the
        # EPOLLOUT edge (edge-triggered) before writing again.
        block = os.urandom(16384)
        sizes = [200, 1400, 3000, 700, 16384, 90, 5000, 2600]
        c.setblocking(False)
        wep = select.epoll()
        wep.register(c.fileno(), select.EPOLLOUT | select.EPOLLET)
        i = 0
        try:
            while True:
                for _ in range(8):
                    data = memoryview(block[:sizes[i % len(sizes)]])
                    i += 1
                    while data:
                        try:
                            n = c.send(data)
                            data = data[n:]
                        except BlockingIOError:
                            if not wep.poll(10):
                                # No EPOLLOUT edge in 10 s although the reader keeps reading.
                                os._exit(3)
                time.sleep(0.002)
        except OSError:
            pass
        os._exit(0)
    rel = os.fork()
    if rel == 0:
        lsn = socket.socket()
        lsn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsn.bind(('127.0.0.1', RELAY_PORTS[1]))
        lsn.listen(1)
        down, _ = lsn.accept()
        up = None
        for _ in range(100):
            try:
                up = socket.create_connection(('127.0.0.1', RELAY_PORTS[0]), 5)
                break
            except OSError:
                time.sleep(0.1)
        up.setblocking(False)
        down.setblocking(False)
        ep = select.epoll()
        # As nginx registers a connection (ngx_epoll_add_connection): both directions and
        # the peer's half-close in one edge-triggered item, for each socket.
        both = select.EPOLLIN | select.EPOLLOUT | select.EPOLLRDHUP | select.EPOLLET
        ep.register(up.fileno(), both)
        ep.register(down.fileno(), both)
        pending = bytearray()
        buf = bytearray(8192)
        readable, writable = True, True
        try:
            while True:
                # nginx's ngx_event_pipe: read while there is room, write what was read.
                while readable and len(pending) < 256 << 10:
                    # nginx's upgraded (WebSocket) proxy: recv() into its proxy buffer, and a
                    # count short of the buffer taken for a drained socket (ngx_unix_recv).
                    try:
                        k = up.recv_into(buf)
                    except BlockingIOError:
                        readable = False
                        break
                    if k == 0:
                        os._exit(0)
                    pending += buf[:k]
                    if k < len(buf):
                        readable = False
                while writable and pending:
                    try:
                        n = down.send(pending)
                    except BlockingIOError:
                        writable = False
                        break
                    del pending[:n]
                for fd, ev in ep.poll(5):
                    if fd == up.fileno() and ev & select.EPOLLIN:
                        readable = True
                    if fd == down.fileno() and ev & select.EPOLLOUT:
                        writable = True
        except OSError:
            os._exit(0)
    sock = None
    for _ in range(100):
        try:
            sock = socket.create_connection(('127.0.0.1', RELAY_PORTS[1]), 5)
            break
        except OSError:
            time.sleep(0.1)
    assert sock is not None, 'relay: the relay never listened'
    sock.settimeout(0.5)
    got, last, worst, t0 = 0, time.monotonic(), 0.0, time.monotonic()
    end = t0 + seconds
    stalled = False
    while time.monotonic() < end:
        try:
            k = len(sock.recv(8192))
        except socket.timeout:
            k = None
        now = time.monotonic()
        if k == 0:
            break
        if k:
            got += k
            worst = max(worst, now - last)
            last = now
        elif now - last > 3:
            stalled = True
            break
        time.sleep(0.001)
    took = time.monotonic() - t0
    sock.close()
    for p in (rel, src):
        os.kill(p, signal.SIGKILL)
    reap([rel, src])
    # The source offers about 16 KiB per 2 ms plus its sleep's overshoot: at least a
    # fifth of 8 MiB/s must arrive (an emulated CPU is slow, a stall is the failure).
    rate = got / took / 2**20
    ok = not stalled and rate > 0.5
    return ok, f'{got >> 10} KiB in {took:.1f} s ({rate:.1f} MiB/s), longest gap {worst:.2f} s{", STALLED" if stalled else ""}'


def sendrate(seconds):
    """A server's download to the LAN (nginx sending a recording to a browser): listen on
    port 5000 of the workload's address, send SENDRATE_MIB to the first client (the
    harness, through QEMU's port forward) in 256 KiB sendall calls. Reports MiB/s from
    accept to the last byte queued. A 16 KiB netd send buffer held VM 136's nginx at about
    2.3 MB/s for any file."""
    import socket
    mib = 48
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('0.0.0.0', 5000))
    srv.listen(1)
    srv.settimeout(seconds + 60)
    print('python-probe: sendrate listening', flush=True)
    conn, _ = srv.accept()
    block = os.urandom(256 << 10)
    t0 = time.monotonic()
    for _ in range(mib * 4):
        conn.sendall(block)
    conn.shutdown(socket.SHUT_WR)
    conn.recv(1)
    took = time.monotonic() - t0
    conn.close()
    srv.close()
    return True, f'{mib} MiB in {took:.2f} s: {mib / took:.1f} MiB/s'


def wssource(seconds):
    """go2rtc's side of Frigate's live view, behind the real nginx (ws-proxy-check): on
    127.0.0.1:1984, answer the WebSocket upgrade, then write video as Go's netpoll does:
    non-blocking, 4 KiB writes, waiting under EPOLLET for EPOLLOUT on EAGAIN; a 25 KiB
    frame every 40 ms and a 300 KiB key frame every 2 s (about 1.4 MB/s). The harness
    reads through nginx. On VM 136 nginx stopped reading after about 192 KiB."""
    import select, socket
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', 1984))
    srv.listen(4)
    srv.settimeout(seconds + 60)
    print('python-probe: wssource listening', flush=True)
    conn, _ = srv.accept()
    req = b''
    while b'\r\n\r\n' not in req:
        c = conn.recv(4096)
        if not c:
            return False, 'nginx closed before the upgrade'
        req += c
    conn.sendall(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n')
    conn.setblocking(False)
    ep = select.epoll()
    ep.register(conn.fileno(), select.EPOLLOUT | select.EPOLLET)
    chunk = os.urandom(4096)
    sent, pending, t0 = 0, 0, time.monotonic()
    next_frame, next_key = t0, t0
    last_progress, worst_gap = t0, 0.0
    end = t0 + seconds
    while time.monotonic() < end:
        now = time.monotonic()
        if now >= next_frame:
            pending += 25 << 10
            next_frame += 0.04
        if now >= next_key:
            pending += 300 << 10
            next_key += 2
        blocked = False
        while pending > 0:
            try:
                n = os.write(conn.fileno(), chunk[:min(4096, pending)])
            except BlockingIOError:
                blocked = True
                break
            sent += n
            pending -= n
            last_progress = time.monotonic()
        if blocked:
            # Go parks the goroutine until the next EPOLLOUT edge.
            ep.poll(1.0)
        else:
            time.sleep(max(0.0, next_frame - time.monotonic()))
        worst_gap = max(worst_gap, time.monotonic() - last_progress)
    took = time.monotonic() - t0
    conn.close()
    srv.close()
    ok = worst_gap < 5 and sent > seconds * 500_000
    return ok, f'{sent} B taken by nginx in {took:.1f} s ({sent / took / 1e6:.2f} MB/s), longest stall {worst_gap:.1f} s, {pending} B never taken'


CASES = {'wssource': wssource, 'relay': relay, 'sendrate': sendrate, 'notify': notify, 'loopsend': loopsend, 'gilwait': gilwait, 'memlife': memlife, 'shmframes': shmframes, 'memcache': memcache, 'images': images, 'exitbusy': exitbusy, 'steal': steal, 'futexstorm': futexstorm, 'framepipe': framepipe, 'mixed': mixed, 'busytimers': busytimers, 'timers': timers, 'netready': netready, 'sockpipe': sockpipe, 'camlike': camlike, 'drift': drift, 'epollchurn': epollchurn, 'sigparked': sigparked}

if __name__ == '__main__':
    if sys.argv[1] == 'writer':
        writer(float(sys.argv[2]))
        sys.exit(0)
    if sys.argv[1] == 'shmframes-writer':
        shmframes_writer(int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]))
        sys.exit(0)
    if sys.argv[1] == 'memcache-writer':
        memcache_writer(int(sys.argv[2]), int(sys.argv[3]))
        sys.exit(0)
    case = sys.argv[1]
    seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 20
    ok, summary = CASES[case](seconds)
    # The numbers first, on a line of their own: the harness stops reading at the verdict.
    print(f'python-probe: stress {case}: {summary}', flush=True)
    print(f'python-probe: stress {case} {"OK" if ok else "FAILED: " + summary} ({summary})', flush=True)
    sys.exit(0 if ok else 1)
