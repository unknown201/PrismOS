"""Read/write benchmark through linuxd: `python-probe -S -B /bench-io.py <dir> <seconds> [case,...]`.

Runs in its own store folder (python-probe's /bench mount: its own account and quota, never
Frigate's), each case for about `seconds` (or its byte budget), and prints per case one line
`bench-io: {json}` with throughput and latency percentiles, between `bench-io: case <name>
start <uptime>` and `... end <uptime>` lines so the host can attribute linuxd's, casd's and
blkd's 30 s summaries to it. Removes everything it wrote. Ends with `bench-io: done`.

Cases (tools/bench_io.py documents the reading):
  seqwrite    1 MiB writes to one file (up to 256 MiB), then fsync: MB/s without and with it
  seqread     that file read back in 1 MiB reads (cold: larger than casd's chunk cache)
  warmread    its last 16 MiB read back three times (warm: in casd's chunk cache)
  randread    4 KiB preads at random places in that file
  randwrite   4 KiB pwrites at random places in that file, fsync at the end
  meta        small files: create, write 4 KiB, close, stat, unlink
  dbappend    4 KiB appends with fsync every 8 (a database's journal)
  frigate     5 writers each appending 32 KiB pieces to a 4 MiB segment, then the
              recording copy: write it, read it back, rewrite it from 0 shifted, close, unlink
  mixed       4 writer threads appending 1 MiB, 4 reader threads reading 1 MiB at random
  enoent      stat of missing names: in the store folder and in the root file system
"""
import json
import os
import random
import sys
import threading
import time

BLOCK = 1 << 20


def io_counters():
    """linuxd's /proc/prism-io (made when opened): bytes programs wrote, casd's byte flow
    and its devices' traffic since they started; {} on a system without it."""
    try:
        with open('/proc/prism-io') as f:
            return {k: int(v) for k, v in (line.split() for line in f if line.strip())}
    except (OSError, ValueError):
        return {}


def uptime():
    with open('/proc/uptime') as f:
        return float(f.read().split()[0])


def pct(lat, p):
    if not lat:
        return 0.0
    s = sorted(lat)
    return s[min(len(s) - 1, int(len(s) * p / 100))] * 1000


def summary(name, nbytes, ops, secs, lat, **extra):
    d = {'case': name, 'MB/s': round(nbytes / secs / 1e6, 2) if secs else 0, 'ops/s': round(ops / secs, 1) if secs else 0,
         'ops': ops, 'bytes': nbytes, 'secs': round(secs, 3),
         'p50_ms': round(pct(lat, 50), 3), 'p95_ms': round(pct(lat, 95), 3), 'p99_ms': round(pct(lat, 99), 3),
         'max_ms': round(max(lat) * 1000, 3) if lat else 0}
    d.update(extra)
    return d


class Bench:
    def __init__(self, root, seconds):
        self.root, self.seconds = root, seconds
        self.big = os.path.join(root, 'big')

    def seqwrite(self):
        buf = os.urandom(BLOCK)
        lat, n = [], 0
        t0 = time.monotonic()
        fd = os.open(self.big, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        while n < 256 and time.monotonic() - t0 < self.seconds:
            a = time.monotonic()
            os.write(fd, buf)
            lat.append(time.monotonic() - a)
            n += 1
        t1 = time.monotonic()
        os.fsync(fd)
        t2 = time.monotonic()
        os.close(fd)
        # Committed, so the reads that follow read the device (casd keeps a file's
        # uncommitted bytes in memory).
        os.sync()
        return summary('seqwrite', n * BLOCK, n, t1 - t0, lat, fsync_ms=round((t2 - t1) * 1000, 1),
                       **{'MB/s_with_fsync': round(n * BLOCK / (t2 - t0) / 1e6, 2)})

    def seqread(self):
        lat, total = [], 0
        t0 = time.monotonic()
        with open(self.big, 'rb', buffering=0) as f:
            while True:
                a = time.monotonic()
                b = f.read(BLOCK)
                lat.append(time.monotonic() - a)
                if not b:
                    break
                total += len(b)
        return summary('seqread', total, len(lat), time.monotonic() - t0, lat)

    def warmread(self):
        size = os.path.getsize(self.big)
        start = max(0, size - 16 * BLOCK)
        lat, total = [], 0
        fd = os.open(self.big, os.O_RDONLY)
        os.pread(fd, 16 * BLOCK, start)
        t0 = time.monotonic()
        for _ in range(3):
            off = start
            while off < size:
                a = time.monotonic()
                b = os.pread(fd, BLOCK, off)
                lat.append(time.monotonic() - a)
                total += len(b)
                off += BLOCK
        os.close(fd)
        return summary('warmread', total, len(lat), time.monotonic() - t0, lat)

    def randread(self):
        size = os.path.getsize(self.big)
        fd = os.open(self.big, os.O_RDONLY)
        lat = []
        t0 = time.monotonic()
        while time.monotonic() - t0 < self.seconds:
            off = random.randrange(0, max(1, size - 4096)) & ~4095
            a = time.monotonic()
            os.pread(fd, 4096, off)
            lat.append(time.monotonic() - a)
        os.close(fd)
        return summary('randread', len(lat) * 4096, len(lat), time.monotonic() - t0, lat)

    def randwrite(self):
        size = os.path.getsize(self.big)
        fd = os.open(self.big, os.O_WRONLY)
        buf = os.urandom(4096)
        lat = []
        t0 = time.monotonic()
        while time.monotonic() - t0 < self.seconds:
            off = random.randrange(0, max(1, size - 4096)) & ~4095
            a = time.monotonic()
            os.pwrite(fd, buf, off)
            lat.append(time.monotonic() - a)
        t1 = time.monotonic()
        os.fsync(fd)
        t2 = time.monotonic()
        os.close(fd)
        return summary('randwrite', len(lat) * 4096, len(lat), t1 - t0, lat, fsync_ms=round((t2 - t1) * 1000, 1))

    def meta(self):
        d = os.path.join(self.root, 'meta')
        os.makedirs(d, exist_ok=True)
        buf = bytes(4096)
        lat = {'create': [], 'write': [], 'close': [], 'stat': [], 'unlink': []}
        t0 = time.monotonic()
        k = 0
        while time.monotonic() - t0 < self.seconds:
            p = os.path.join(d, f'f{k}')
            a = time.monotonic(); fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644); b = time.monotonic()
            os.write(fd, buf); c = time.monotonic()
            os.close(fd); e = time.monotonic()
            os.stat(p); g = time.monotonic()
            os.unlink(p); h = time.monotonic()
            for key, v in zip(lat, (b - a, c - b, e - c, g - e, h - g)):
                lat[key].append(v)
            k += 1
        secs = time.monotonic() - t0
        os.rmdir(d)
        every = [x for v in lat.values() for x in v]
        return summary('meta', k * 4096, k, secs, every, **{f'{key}_p50_ms': round(pct(v, 50), 3) for key, v in lat.items()},
                       **{f'{key}_p99_ms': round(pct(v, 99), 3) for key, v in lat.items()})

    def dbappend(self):
        p = os.path.join(self.root, 'journal')
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_APPEND, 0o644)
        buf = os.urandom(4096)
        lat, flat = [], []
        t0 = time.monotonic()
        n = 0
        while time.monotonic() - t0 < self.seconds:
            a = time.monotonic()
            os.write(fd, buf)
            lat.append(time.monotonic() - a)
            n += 1
            if n % 8 == 0:
                a = time.monotonic()
                os.fsync(fd)
                flat.append(time.monotonic() - a)
        secs = time.monotonic() - t0
        os.close(fd)
        os.unlink(p)
        return summary('dbappend', n * 4096, n, secs, lat, fsync_p50_ms=round(pct(flat, 50), 3), fsync_p99_ms=round(pct(flat, 99), 3),
                       fsync_max_ms=round(max(flat) * 1000, 3) if flat else 0)

    def frigate(self):
        piece = os.urandom(32 << 10)
        seg = 4 << 20
        lat, copies, total = [], [], [0]
        lock = threading.Lock()
        t0 = time.monotonic()

        def writer(w):
            k = 0
            while time.monotonic() - t0 < self.seconds:
                p = os.path.join(self.root, f'cam{w}-{k}.mp4')
                fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
                for _ in range(seg // len(piece)):
                    a = time.monotonic()
                    os.write(fd, piece)
                    with lock:
                        lat.append(time.monotonic() - a)
                        total[0] += len(piece)
                os.close(fd)
                # The recording copy (ffmpeg -c copy -movflags +faststart): write, read
                # back, rewrite from 0 shifted by the index, close; then the cache file goes.
                a = time.monotonic()
                q = p + '.copy'
                with open(p, 'rb') as f:
                    data = f.read()
                fd = os.open(q, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
                os.write(fd, data)
                os.pread(fd, len(data), 0)
                os.pwrite(fd, bytes(40000) + data, 0)
                os.close(fd)
                os.unlink(p)
                os.unlink(q)
                with lock:
                    copies.append(time.monotonic() - a)
                    total[0] += 2 * len(data)
                k += 1

        ts = [threading.Thread(target=writer, args=(w,)) for w in range(5)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        secs = time.monotonic() - t0
        return summary('frigate', total[0], len(lat), secs, lat, segments=len(copies), copy_p50_ms=round(pct(copies, 50), 1),
                       copy_p99_ms=round(pct(copies, 99), 1), copy_max_ms=round(max(copies) * 1000, 1) if copies else 0)

    def mixed(self):
        size = os.path.getsize(self.big)
        buf = os.urandom(BLOCK)
        wl, rl = [], []
        lock = threading.Lock()
        t0 = time.monotonic()

        def writer(w):
            p = os.path.join(self.root, f'mix{w}')
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_APPEND, 0o644)
            n = 0
            while time.monotonic() - t0 < self.seconds and n < 48:
                a = time.monotonic()
                os.write(fd, buf)
                with lock:
                    wl.append(time.monotonic() - a)
                n += 1
            os.close(fd)
            os.unlink(p)

        def reader():
            fd = os.open(self.big, os.O_RDONLY)
            while time.monotonic() - t0 < self.seconds:
                off = random.randrange(0, max(1, size - BLOCK))
                a = time.monotonic()
                os.pread(fd, BLOCK, off)
                with lock:
                    rl.append(time.monotonic() - a)
            os.close(fd)

        ts = [threading.Thread(target=writer, args=(w,)) for w in range(4)] + [threading.Thread(target=reader) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        secs = time.monotonic() - t0
        return summary('mixed', (len(wl) + len(rl)) * BLOCK, len(wl) + len(rl), secs, wl + rl,
                       write_MBps=round(len(wl) * BLOCK / secs / 1e6, 2), read_MBps=round(len(rl) * BLOCK / secs / 1e6, 2),
                       write_p99_ms=round(pct(wl, 99), 2), read_p99_ms=round(pct(rl, 99), 2))

    def apilat(self):
        """Frigate's API under recording load: the latency of a separate client's SQLite-style
        calls (stat, open, a few page reads, close of the database) while five camera
        processes write and copy segments (the frigate case's pattern) and a sixth writes a
        checkpoint's scattered pages into the database. Separate processes, as on VM 135."""
        db = os.path.join(self.root, 'api.db')
        with open(db, 'wb') as f:
            for _ in range(32):
                f.write(os.urandom(1 << 20))
        dbsize = os.path.getsize(db)
        end = time.monotonic() + self.seconds
        kids = []
        for w in range(6):
            pid = os.fork()
            if pid == 0:
                try:
                    if w < 5:
                        piece = os.urandom(32 << 10)
                        k = 0
                        while time.monotonic() < end:
                            p = os.path.join(self.root, f'api-cam{w}-{k}.mp4')
                            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
                            for _ in range((4 << 20) // len(piece)):
                                os.write(fd, piece)
                                time.sleep(0.01)
                            os.close(fd)
                            with open(p, 'rb') as f:
                                data = f.read()
                            q = p + '.copy'
                            fd = os.open(q, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
                            os.write(fd, data)
                            os.pread(fd, len(data), 0)
                            os.pwrite(fd, bytes(40000) + data, 0)
                            os.close(fd)
                            os.unlink(p)
                            os.unlink(q)
                            k += 1
                    else:
                        fd = os.open(db, os.O_WRONLY)
                        page = os.urandom(4096)
                        while time.monotonic() < end:
                            for _ in range(32):
                                os.pwrite(fd, page, random.randrange(0, dbsize // 4096) * 4096)
                            time.sleep(0.5)
                        os.close(fd)
                finally:
                    os._exit(0)
            kids.append(pid)
        lat = []
        t0 = time.monotonic()
        while time.monotonic() < end:
            a = time.monotonic()
            os.stat(db)
            fd = os.open(db, os.O_RDONLY)
            for _ in range(4):
                os.pread(fd, 4096, random.randrange(0, dbsize // 4096) * 4096)
            os.close(fd)
            lat.append(time.monotonic() - a)
            time.sleep(0.05)
        secs = time.monotonic() - t0
        for pid in kids:
            os.waitpid(pid, 0)
        os.unlink(db)
        return summary('apilat', 0, len(lat), secs, lat, over_1s=sum(1 for x in lat if x > 1), over_100ms=sum(1 for x in lat if x > 0.1))

    def enoent(self):
        store, rootfs = [], []
        t0 = time.monotonic()
        k = 0
        while time.monotonic() - t0 < self.seconds:
            for where, lat in ((self.root, store), ('/usr/lib', rootfs)):
                a = time.monotonic()
                try:
                    os.stat(os.path.join(where, f'missing-{k}.so'))
                except FileNotFoundError:
                    pass
                lat.append(time.monotonic() - a)
            k += 1
        secs = time.monotonic() - t0
        return summary('enoent', 0, len(store) + len(rootfs), secs, store + rootfs, store_p50_ms=round(pct(store, 50), 3),
                       store_p99_ms=round(pct(store, 99), 3), rootfs_p50_ms=round(pct(rootfs, 50), 3), rootfs_p99_ms=round(pct(rootfs, 99), 3))


CASES = ['seqwrite', 'seqread', 'warmread', 'randread', 'randwrite', 'meta', 'dbappend', 'frigate', 'mixed', 'apilat', 'enoent']


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else '/bench'
    seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 15
    chosen = sys.argv[3].split(',') if len(sys.argv) > 3 else CASES
    root = os.path.join(root, f'run-{os.getpid()}')
    os.makedirs(root, exist_ok=True)
    b = Bench(root, seconds)
    need_big = any(c in chosen for c in ('seqread', 'warmread', 'randread', 'randwrite', 'mixed'))
    order = [c for c in CASES if c in chosen]
    if need_big and 'seqwrite' not in order:
        order.insert(0, 'seqwrite')
    for c in order:
        print(f'bench-io: case {c} start {uptime():.3f}', flush=True)
        before = io_counters()
        try:
            r = getattr(b, c)()
        except OSError as e:
            r = {'case': c, 'error': f'{e.__class__.__name__}: {e}'}
        after = io_counters()
        # Exact for this case (also counts the system's other work meanwhile).
        r['io'] = {k: after[k] - before.get(k, 0) for k in after if k != 'shmem'}
        print(f'bench-io: case {c} end {uptime():.3f}', flush=True)
        print('bench-io: ' + json.dumps(r), flush=True)
        # Let the 30 s summaries of this case's work come out before the next one (their
        # windows are the host's to match).
        time.sleep(2)
    for name in os.listdir(root):
        os.unlink(os.path.join(root, name))
    os.rmdir(root)
    print('bench-io: done', flush=True)


if __name__ == '__main__':
    main()
