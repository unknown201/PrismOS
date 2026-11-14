"""Share read/write throughput and latency through sharefsd, from a Linux program. Works in
the share's scratch directory only (the one place sharefsd lets a program write), so it
runs unchanged against the test fixture (tools/smb_server.py) and the cloud store.

    python -S -B /share-bench.py [MOUNT] [MIB]

Prints one `share-bench:` line per measurement and, at the end, a `share-bench-json:` line
with all of them for tools/bench_share.py.
"""
import json
import os
import sys
import time

mount = sys.argv[1] if len(sys.argv) > 1 else '/mnt/share'
mib = int(sys.argv[2]) if len(sys.argv) > 2 else 32
results = {}


def report(key, value, unit, note=''):
    results[key] = value
    print('share-bench: %-28s %10.1f %s%s' % (key, value, unit, ('  (' + note + ')') if note else ''), flush=True)


def lat(key, fn, n):
    """Median and 95th percentile of n calls, in microseconds."""
    times = []
    for i in range(n):
        t = time.perf_counter()
        fn(i)
        times.append((time.perf_counter() - t) * 1e6)
    times.sort()
    report(key + '_p50_us', times[n // 2], 'us')
    report(key + '_p95_us', times[int(n * 0.95)], 'us')


# --- the network path alone: plain TCP to the same host (tools/smb_server.py's baseline) ---
baseline = os.environ.get('SHARE_BENCH_BASELINE', '10.0.2.2:14451')
if baseline:
    import socket
    import struct
    host, port = baseline.rsplit(':', 1)
    try:
        s = socket.create_connection((host, int(port)), 10)
    except OSError as exc:
        print('share-bench: no TCP baseline at %s (%s)' % (baseline, exc), flush=True)
    else:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        n = 32 << 20
        t = time.perf_counter()
        s.sendall(b'r' + struct.pack('<I', n))
        got = 0
        while got < n:
            got += len(s.recv(1 << 20))
        report('tcp_read_mib_s', n / (time.perf_counter() - t) / (1 << 20), 'MiB/s', 'plain socket, same host')
        chunk = b'w' * (1 << 20)
        t = time.perf_counter()
        s.sendall(b'w' + struct.pack('<I', n))
        for _ in range(n >> 20):
            s.sendall(chunk)
        assert s.recv(1) == b'k'
        report('tcp_write_mib_s', n / (time.perf_counter() - t) / (1 << 20), 'MiB/s', 'plain socket, same host')
        s.sendall(b'e' + struct.pack('<I', 200))
        times = []
        for _ in range(200):
            t = time.perf_counter()
            s.sendall(b'p')
            s.recv(1)
            times.append((time.perf_counter() - t) * 1e6)
        times.sort()
        report('tcp_rtt_p50_us', times[100], 'us', 'one-byte ping, plain socket')
        s.close()

t = time.perf_counter()
os.listdir(mount)
report('first_list_ms', (time.perf_counter() - t) * 1e3, 'ms', 'connect, negotiate, session, tree, list')
work = os.path.join(mount, 'prismos-scratch', 'bench-%d' % int(time.time() * 1000))
os.makedirs(work)
big = os.path.join(work, 'seq.bin')
block = bytes(range(256)) * 4096  # 1 MiB

# --- sequential writes, then reads, by request size -----------------------------------------
for size in (4 << 10, 64 << 10, 1 << 20):
    total = min(mib << 20, (4 << 20) if size == 4 << 10 else mib << 20)
    chunk = (block * ((size >> 20) + 1))[:size]
    fd = os.open(big, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
    t = time.perf_counter()
    for off in range(0, total, size):
        os.write(fd, chunk)
    os.fsync(fd)
    os.close(fd)
    dt = time.perf_counter() - t
    report('write_%dk_mib_s' % (size >> 10), total / dt / (1 << 20), 'MiB/s', '%d MiB in %d-byte writes' % (total >> 20, size))
    assert os.path.getsize(big) == total
    fd = os.open(big, os.O_RDONLY)
    t = time.perf_counter()
    got = 0
    while True:
        b = os.read(fd, size)
        if not b:
            break
        got += len(b)
    dt = time.perf_counter() - t
    os.close(fd)
    assert got == total, (got, total)
    report('read_%dk_mib_s' % (size >> 10), total / dt / (1 << 20), 'MiB/s', '%d MiB in %d-byte reads' % (total >> 20, size))

# Python's own buffered file reading (what most programs do): 8 KiB buffer, read in lines.
t = time.perf_counter()
with open(big, 'rb') as f:
    n = sum(len(b) for b in iter(lambda: f.read(8192), b''))
report('read_buffered_mib_s', n / (time.perf_counter() - t) / (1 << 20), 'MiB/s', 'open().read(8192) loop')

# --- small-operation latency -------------------------------------------------------------------
fd = os.open(big, os.O_RDONLY)
size = os.path.getsize(big)
lat('pread_4k', lambda i: os.pread(fd, 4096, (i * 7919 * 4096) % (size - 4096)), 200)
os.close(fd)
fd = os.open(big, os.O_WRONLY)
lat('pwrite_4k', lambda i: os.pwrite(fd, block[:4096], (i * 7919 * 4096) % (size - 4096)), 200)
os.close(fd)
lat('stat', lambda i: os.stat(big), 200)
lat('open_close', lambda i: os.close(os.open(big, os.O_RDONLY)), 200)

# --- many small files: create+write, list, read, delete ----------------------------------------
files = os.path.join(work, 'files')
os.mkdir(files)
count = 200
payload = b'x' * 4096


def create(i):
    with open(os.path.join(files, 'f%04d' % i), 'wb') as f:
        f.write(payload)


lat('create_4k_file', create, count)
t = time.perf_counter()
assert len(os.listdir(files)) == count
report('list_%d_ms' % count, (time.perf_counter() - t) * 1e3, 'ms', 'first listing')
t = time.perf_counter()
os.listdir(files)
report('list_%d_cached_ms' % count, (time.perf_counter() - t) * 1e3, 'ms', 'within the 1 s listing cache')


def read_small(i):
    with open(os.path.join(files, 'f%04d' % i), 'rb') as f:
        assert f.read() == payload


lat('read_4k_file', read_small, count)
lat('unlink', lambda i: os.unlink(os.path.join(files, 'f%04d' % i)), count)
os.rmdir(files)
os.unlink(big)
os.rmdir(work)
print('share-bench-json: ' + json.dumps(results, sort_keys=True), flush=True)
print('python-probe: SMB share benchmark OK', flush=True)
