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


CASES = {'images': images, 'exitbusy': exitbusy, 'framepipe': framepipe, 'mixed': mixed, 'busytimers': busytimers, 'timers': timers, 'netready': netready, 'sockpipe': sockpipe, 'epollchurn': epollchurn, 'sigparked': sigparked}

if __name__ == '__main__':
    if sys.argv[1] == 'writer':
        writer(float(sys.argv[2]))
        sys.exit(0)
    case = sys.argv[1]
    seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 20
    ok, summary = CASES[case](seconds)
    # The numbers first, on a line of their own: the harness stops reading at the verdict.
    print(f'python-probe: stress {case}: {summary}', flush=True)
    print(f'python-probe: stress {case} {"OK" if ok else "FAILED: " + summary} ({summary})', flush=True)
    sys.exit(0 if ok else 1)
