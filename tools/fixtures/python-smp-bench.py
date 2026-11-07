"""SMP scaling benchmark for linuxd: N forked workers each run one kind of work for a
fixed time and report how much they got done. Run with 1, 2, 4, 8 CPUs; the totals should
grow with the CPUs for every mode.

    python -S -B /smpbench.py MODE [WORKERS] [SECONDS]

MODE is one of
    cpu   pure interpreter work, no syscalls (the scheduler's share: should scale linearly)
    sys   getpid in a loop: one supervisor round trip per call (linuxd's syscall path)
    pipe  ping-pong with a forked child over two pipes (wake-ups between threads)
    mem   map, touch and unmap a MiB at a time (faults and the memory manager)
    file  write, read back and unlink a small file (the VFS and store path)
    threads  16 threads per worker: condition-variable and pipe ping-pong between
             threads, a thread polling a pipe (futex and pipe wake-ups inside a process)
    soak  every worker runs threads, pipe and file work at once with 32 threads for the
          whole time, reporting every 10 s (a liveness test with hundreds of threads)
    spawn fork a child that exits at once and wait for it (process creation and teardown)
    all   every mode in turn
"""
import os
import sys
import time

mode = sys.argv[1] if len(sys.argv) > 1 else 'all'
workers = int(sys.argv[2]) if len(sys.argv) > 2 else 4
seconds = float(sys.argv[3]) if len(sys.argv) > 3 else 5.0


def work_cpu(deadline):
    n = x = 0
    while True:
        for _ in range(2000):
            x = (x * 1103515245 + 12345) & 0x7fffffff
        n += 2000
        if time.monotonic() >= deadline:
            return n


def work_sys(deadline):
    n = 0
    getpid = os.getpid
    while True:
        for _ in range(500):
            getpid()
        n += 500
        if time.monotonic() >= deadline:
            return n


def work_pipe(deadline):
    a_r, a_w = os.pipe()
    b_r, b_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(a_w)
        os.close(b_r)
        while True:
            d = os.read(a_r, 1)
            if not d:
                os._exit(0)
            os.write(b_w, d)
    os.close(a_r)
    os.close(b_w)
    n = 0
    while True:
        for _ in range(100):
            os.write(a_w, b'x')
            os.read(b_r, 1)
        n += 100
        if time.monotonic() >= deadline:
            os.close(a_w)
            os.waitpid(pid, 0)
            return n


def work_mem(deadline):
    import mmap
    n = 0
    while True:
        m = mmap.mmap(-1, 1 << 20)
        for off in range(0, 1 << 20, 4096):
            m[off] = 1
        m.close()
        n += 256
        if time.monotonic() >= deadline:
            return n


def work_file(deadline):
    path = '/tmp/smpbench-%d' % os.getpid()
    data = b'x' * 4096
    n = 0
    while True:
        for _ in range(20):
            fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            os.write(fd, data)
            os.close(fd)
            fd = os.open(path, os.O_RDONLY)
            assert len(os.read(fd, 8192)) == 4096
            os.close(fd)
            os.unlink(path)
        n += 20
        if time.monotonic() >= deadline:
            return n


def work_threads(deadline, threads=16, report=None, kinds='cp', poll=True):
    """Half the threads pair up over a condition variable, the other half over a pipe; one
    more thread polls a pipe with a short timeout, as a server loop does."""
    import select
    import threading
    counts = [0] * threads
    stop = threading.Event()

    def condvar_pair(i, j):
        cv = threading.Condition()
        turn = [0]

        def side(me, other, slot):
            while not stop.is_set():
                with cv:
                    while turn[0] != me and not stop.is_set():
                        cv.wait(0.5)
                    turn[0] = other
                    cv.notify_all()
                counts[slot] += 1
        return [threading.Thread(target=side, args=(0, 1, i)), threading.Thread(target=side, args=(1, 0, j))]

    def pipe_pair(i, j):
        a_r, a_w = os.pipe()
        b_r, b_w = os.pipe()

        def ping(slot):
            while not stop.is_set():
                os.write(a_w, b'x')
                os.read(b_r, 1)
                counts[slot] += 1
            os.write(a_w, b'q')

        def pong(slot):
            while True:
                d = os.read(a_r, 1)
                if d != b'x':
                    return
                os.write(b_w, d)
                counts[slot] += 1
        return [threading.Thread(target=ping, args=(i,)), threading.Thread(target=pong, args=(j,))]

    def poller():
        r, w = os.pipe()
        while not stop.is_set():
            ready, _, _ = select.select([r], [], [], 0.02)
            if ready:
                os.read(r, 64)
            else:
                os.write(w, b'tick')

    workers = []
    for k in range(0, threads, 4):
        if 'c' in kinds:
            workers += condvar_pair(k, k + 1)
        if 'p' in kinds:
            workers += pipe_pair(k + 2, k + 3)
    if poll:
        workers.append(threading.Thread(target=poller))
    for t in workers:
        t.daemon = True
        t.start()
    last = time.monotonic()
    while time.monotonic() < deadline:
        time.sleep(0.05)
        if report and time.monotonic() - last >= 10:
            last = time.monotonic()
            report(sum(counts))
    stop.set()
    for t in workers:
        t.join(5)
    return sum(counts)


def work_soak(deadline):
    """Threads, pipes and files at once, the whole time, with a progress line every 10 s."""
    import threading
    out = {}

    def run_pipe():
        out['pipe'] = work_pipe(deadline)

    def run_file():
        out['file'] = work_file(deadline)

    def progress(n):
        print('python-probe: smp-bench soak pid %d alive, %d thread ops' % (os.getpid(), n), flush=True)

    side = [threading.Thread(target=run_pipe), threading.Thread(target=run_file)]
    for t in side:
        t.start()
    n = work_threads(deadline, threads=32, report=progress)
    for t in side:
        t.join()
    return n + out.get('pipe', 0) + out.get('file', 0)


def work_spawn(deadline):
    n = 0
    while True:
        for _ in range(5):
            pid = os.fork()
            if pid == 0:
                os._exit(0)
            os.waitpid(pid, 0)
        n += 5
        if time.monotonic() >= deadline:
            return n


def work_bigfork(deadline):
    # A large parent (a Frigate-sized interpreter): how long does each fork take?
    # 100 MiB per worker (Python's mmap is MAP_SHARED, so this memory is populated up
    # front): eight workers fit a 2 GiB guest with room for their forks.
    import mmap
    keep = []
    for _ in range(25):
        m = mmap.mmap(-1, 4 << 20)
        for off in range(0, 4 << 20, 4096):
            m[off] = 1
        keep.append(m)
    n = 0
    first = None
    while True:
        t0 = time.monotonic()
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        t1 = time.monotonic()
        os.waitpid(pid, 0)
        if first is None:
            first = (t1 - t0, time.monotonic() - t1)
            print('python-probe: smp-bench bigfork first fork %.3f s, exit+wait %.3f s' % first, flush=True)
        n += 1
        if time.monotonic() >= deadline:
            return n


WORK = {'cpu': work_cpu, 'sys': work_sys, 'pipe': work_pipe, 'mem': work_mem, 'file': work_file,
        'threads': work_threads, 'soak': work_soak, 'spawn': work_spawn, 'bigfork': work_bigfork,
        # Diagnostics: one kind of thread wake-up at a time, no polling thread.
        'tcv': lambda d: work_threads(d, kinds='c', poll=False),
        'tpipe': lambda d: work_threads(d, kinds='p', poll=False),
        'tpoll': lambda d: work_threads(d, kinds='', poll=True)}


def run(name):
    work = WORK[name]
    pipes = []
    deadline = time.monotonic() + seconds
    for _ in range(workers):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            try:
                count = work(deadline)
            except BaseException as exc:
                os.write(w, ('error %r' % (exc,)).encode())
                os._exit(1)
            os.write(w, str(count).encode())
            os._exit(0)
        os.close(w)
        pipes.append((pid, r))
    counts = []
    for pid, r in pipes:
        text = b''
        while True:
            chunk = os.read(r, 256)
            if not chunk:
                break
            text += chunk
        os.close(r)
        os.waitpid(pid, 0)
        if text.startswith(b'error'):
            print('python-probe: smp-bench %s worker %d failed: %s' % (name, pid, text.decode()), flush=True)
            return
        counts.append(int(text or b'0'))
    total = sum(counts)
    print('python-probe: smp-bench %s workers=%d seconds=%g ops=%d per_s=%d min=%d max=%d' % (
        name, workers, seconds, total, total / seconds, min(counts), max(counts)), flush=True)


if mode == 'all':
    for name in ('cpu', 'sys', 'pipe', 'mem', 'file', 'threads'):
        run(name)
else:
    run(mode)
print('python-probe: smp-bench done', flush=True)
