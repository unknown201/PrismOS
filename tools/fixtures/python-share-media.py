"""Frigate's media on a share, as linux/frigate/frigate.manifest.toml mounts it: the store
at ROOT (/media/frigate, holding the native recorder's spool) with share mounts nested
inside it at ROOT/recordings, ROOT/clips and ROOT/exports.

    python -S -B /share-media.py check ROOT
        recordings/YYYY-MM-DD/HH/camera folders, a segment written, read back by sha256,
        moved from the store spool to the share (rename: EXDEV, then the copy fallback),
        statvfs of the share mounts (printed for the harness to compare with the server's
        disk), sendfile of a share file to a TCP socket (as nginx; the host's port 14451
        answers the SHA-256), mmap refused (ENODEV).
    python -S -B /share-media.py write ROOT SECONDS WRITERS
        WRITERS processes each writing 1 MiB chunks to its own file for SECONDS: MiB/s.
    python -S -B /share-media.py play ROOT SECONDS WRITERS
        playback beside recording: a 32 MiB file read back in 256 KiB preads (nginx-vod's
        reads of a segment) alone, then while WRITERS processes write 1 MiB every 1.3 s each
        (five cameras' rate): MiB/s for each, and the slowest 10 MiB.
    python -S -B /share-media.py outage ROOT
        works, then the harness stalls the server: an operation must fail (not hang) within
        about 20 s; the harness stops and restarts it: operations must work again.
    python -S -B /share-media.py lan ROOT
        the real cloud store: the folders, a probe file written, read back and deleted,
        the share's statvfs.
    python -S -B /share-media.py nocreds ROOT STORE_VIEW
        the share refuses the node (no credentials): each call fails at once, and nothing
        lands in the store folder underneath (STORE_VIEW mounts it).
    python -S -B /share-media.py list MOUNT
        the top-level names of a share (one line, for the harness to compare).
"""
import errno
import hashlib
import mmap
import os
import shutil
import socket
import struct
import sys
import time

MIB = 1 << 20


def keep_segment(cache_path, file_path):
    # As the recorder patch's prism_keep_segment (tools/build_frigate_runtime.py).
    try:
        os.replace(cache_path, file_path)
        return 'rename'
    except OSError as e:
        if e.errno != errno.EXDEV:
            raise
    partial = file_path + '.prism-partial'
    try:
        with open(cache_path, 'rb') as src, open(partial, 'wb') as dst:
            while chunk := src.read(MIB):
                dst.write(chunk)
        os.replace(partial, file_path)
    except BaseException:
        try:
            os.unlink(partial)
        except OSError:
            pass
        raise
    os.unlink(cache_path)
    return 'copy'


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while chunk := f.read(MIB):
            h.update(chunk)
    return h.hexdigest()


def statfs_line(path):
    v = os.statvfs(path)
    du = shutil.disk_usage(path)
    assert du.total == v.f_blocks * v.f_frsize and du.free == v.f_bavail * v.f_frsize
    return du


def camera_dir(root):
    now = time.gmtime()
    d = os.path.join(root, 'recordings', time.strftime('%Y-%m-%d', now), time.strftime('%H', now), 'front_door')
    os.makedirs(d, exist_ok=True)
    assert os.path.isdir(d)
    return d


def check(root):
    for sub in ('recordings', 'clips', 'exports'):
        assert os.path.isdir(os.path.join(root, sub)), sub + ' missing (the mount folder is made at start)'
    store = shutil.disk_usage(root)
    rec = statfs_line(os.path.join(root, 'recordings'))
    clips = statfs_line(os.path.join(root, 'clips'))
    assert (rec.total, clips.total) == (clips.total, rec.total)
    assert rec.total != store.total, 'share statfs answered with the store pool %r' % (store,)
    print('share-media-statfs: %d %d' % (rec.total, rec.free), flush=True)
    print('share-media: store %.1f GiB / share %.1f GiB total, %.1f GiB free' % (store.total / 2**30, rec.total / 2**30, rec.free / 2**30), flush=True)

    d = camera_dir(root)
    spool = os.path.join(root, 'spool')
    os.makedirs(spool, exist_ok=True)
    data = os.urandom(3 * MIB + 12345)
    want = hashlib.sha256(data).hexdigest()
    segment = os.path.join(spool, '%d.mp4' % int(time.time()))
    with open(segment, 'wb') as f:
        f.write(data)
    target = os.path.join(d, '00.00.mp4')
    t = time.monotonic()
    how = keep_segment(segment, target)
    took = time.monotonic() - t
    assert how == 'copy', 'a rename from the store to a share did not answer EXDEV'
    assert not os.path.exists(segment) and not os.path.exists(target + '.prism-partial')
    assert os.path.getsize(target) == len(data)
    assert sha(target) == want, 'segment changed on the way'
    print('share-media: %d-byte segment spool -> share by copy (EXDEV) in %.2f s, sha256 OK' % (len(data), took), flush=True)

    # A rename inside the share (one server, one tree): the clips mount from recordings.
    clip = os.path.join(root, 'clips', 'moved-%d.mp4' % int(time.time()))
    os.rename(target, clip)
    assert sha(clip) == want and not os.path.exists(target)

    # nginx serves clips and exports with sendfile to its TCP socket: here to the host's
    # baseline server (tools/smb_server.py, port 14451), which answers the bytes' SHA-256.
    with socket.create_connection(('10.0.2.2', 14451)) as out, open(clip, 'rb') as f:
        out.sendall(b'h' + struct.pack('<I', len(data)))
        sent = 0
        while sent < len(data):
            n = os.sendfile(out.fileno(), f.fileno(), sent, len(data) - sent)
            assert n > 0, 'sendfile stopped at %d' % sent
            sent += n
        digest = b''
        while len(digest) < 32:
            chunk = out.recv(32 - len(digest))
            assert chunk, 'the hash server closed'
            digest += chunk
    assert digest.hex() == want, 'sendfile did not send the file'
    print('share-media: sendfile of a share file to TCP (%d bytes, sha256 OK)' % sent, flush=True)

    with open(clip, 'rb') as f:
        try:
            mmap.mmap(f.fileno(), 0, mmap.MAP_SHARED, mmap.PROT_READ)
            raise AssertionError('a shared mapping of a share file was allowed')
        except OSError as e:
            assert e.errno == errno.ENODEV, e
    print('share-media: mmap of a share file refused (ENODEV) OK', flush=True)

    os.unlink(clip)
    assert not os.path.exists(clip)
    print('python-probe: share media check OK', flush=True)


def write(root, seconds, writers):
    d = camera_dir(root)
    chunk = os.urandom(MIB)
    r, w = os.pipe()
    children = []
    start = time.monotonic() + 0.5
    for i in range(writers):
        pid = os.fork()
        if pid == 0:
            os.close(r)
            name = os.path.join(d, 'bench-%d.bin' % i)
            n = 0
            while time.monotonic() < start:
                time.sleep(0.01)
            end = start + seconds
            with open(name, 'wb') as f:
                while time.monotonic() < end:
                    f.write(chunk)
                    n += 1
            took = time.monotonic() - start
            size = os.path.getsize(name)
            os.unlink(name)
            os.write(w, b'%d %d %.3f\n' % (i, size, took))
            os._exit(0 if size == n * MIB else 1)
        children.append(pid)
    os.close(w)
    for pid in children:
        _, status = os.waitpid(pid, 0)
        assert status == 0, 'writer failed: %d' % status
    lines = os.read(r, 4096).decode().split('\n')
    results = [tuple(float(x) for x in line.split()) for line in lines if line.strip()]
    assert len(results) == writers
    total = sum(size for _, size, _ in results)
    wall = max(took for _, _, took in results)
    for i, size, took in results:
        print('share-media: writer %d: %.0f MiB in %.1f s (%.2f MiB/s)' % (i, size / MIB, took, size / MIB / took), flush=True)
    print('share-media-write: %d writers, %.0f MiB in %.1f s: %.2f MiB/s total' % (writers, total / MIB, wall, total / MIB / wall), flush=True)
    print('python-probe: share media write OK', flush=True)


def play_read(path, seconds):
    """Read `path` front to back in 256 KiB preads, over and over, for `seconds`."""
    fd = os.open(path, os.O_RDONLY)
    size = os.fstat(fd).st_size
    total, slowest, t_end = 0, 0.0, time.monotonic() + seconds
    t0 = time.monotonic()
    while time.monotonic() < t_end:
        off, mark, t_mark = 0, 0, time.monotonic()
        while off < size:
            n = len(os.pread(fd, 256 << 10, off))
            assert n > 0, 'short file at %d' % off
            off += n
            total += n
            if off - mark >= 10 * MIB:
                slowest = max(slowest, time.monotonic() - t_mark)
                mark, t_mark = off, time.monotonic()
    os.close(fd)
    took = time.monotonic() - t0
    return total / MIB / took, slowest


def play(root, seconds, writers):
    d = camera_dir(root)
    name = os.path.join(d, 'play-source.mp4')
    with open(name, 'wb') as f:
        for _ in range(32):
            f.write(os.urandom(MIB))
    alone, alone_slow = play_read(name, seconds)
    print('share-media-play: alone %.2f MiB/s, slowest 10 MiB %.2f s' % (alone, alone_slow), flush=True)
    chunk = os.urandom(MIB)
    stop = os.path.join(d, 'play-stop')
    children = []
    for i in range(writers):
        pid = os.fork()
        if pid == 0:
            w = os.path.join(d, 'play-writer-%d.bin' % i)
            with open(w, 'wb') as f:
                while not os.path.exists(stop):
                    t = time.monotonic()
                    f.write(chunk)
                    time.sleep(max(0, 1.3 - (time.monotonic() - t)))
            os.unlink(w)
            os._exit(0)
        children.append(pid)
    time.sleep(2)
    loaded, loaded_slow = play_read(name, seconds)
    open(stop, 'wb').close()
    for pid in children:
        os.waitpid(pid, 0)
    os.unlink(stop)
    os.unlink(name)
    print('share-media-play: with %d writers %.2f MiB/s, slowest 10 MiB %.2f s' % (writers, loaded, loaded_slow), flush=True)
    print('python-probe: share media play OK', flush=True)


def attempt(d, i):
    name = os.path.join(d, 'outage-%d.bin' % i)
    with open(name, 'wb') as f:
        f.write(b'x' * 65536)
    with open(name, 'rb') as f:
        assert len(f.read()) == 65536
    os.unlink(name)
    os.listdir(d)


def outage(root):
    d = camera_dir(root)
    attempt(d, 0)
    print('share-media: outage ready', flush=True)
    # The harness stalls the server now: every request goes unanswered.
    i, worst = 1, 0.0
    deadline = time.monotonic() + 120
    while True:
        assert time.monotonic() < deadline, 'no error in 120 s of a stalled server'
        t = time.monotonic()
        try:
            attempt(d, i)
        except OSError as e:
            took = time.monotonic() - t
            print('share-media: outage error errno=%d (%s) after %.1f s' % (e.errno, errno.errorcode.get(e.errno, '?'), took), flush=True)
            assert took <= 25, 'an operation on a stalled share took %.1f s to fail' % took
            break
        i += 1
        time.sleep(0.2)
    # The harness stops the server, then starts it again a few seconds later.
    t0 = time.monotonic()
    errors = {}
    while True:
        assert time.monotonic() - t0 < 120, 'the share did not come back within 120 s'
        t = time.monotonic()
        try:
            attempt(d, i)
            break
        except OSError as e:
            took = time.monotonic() - t
            worst = max(worst, took)
            errors[e.errno] = errors.get(e.errno, 0) + 1
            time.sleep(0.5)
        i += 1
    print('share-media: recovered after %.1f s (errors while down %s, slowest failure %.1f s)' % (time.monotonic() - t0, {errno.errorcode.get(k, k): v for k, v in errors.items()}, worst), flush=True)
    assert worst <= 25
    print('python-probe: share media outage OK', flush=True)


def lan(root):
    for sub in ('recordings', 'clips', 'exports'):
        assert os.path.isdir(os.path.join(root, sub)), sub
    du = statfs_line(os.path.join(root, 'recordings'))
    store = shutil.disk_usage(root)
    assert du.total != store.total
    print('share-media-statfs: %d %d' % (du.total, du.free), flush=True)
    print('share-media: cloud store %.1f GiB total, %.1f GiB free' % (du.total / 2**30, du.free / 2**30), flush=True)
    data = os.urandom(4 * MIB)
    name = os.path.join(root, 'recordings', 'prismos-probe-%d.bin' % int(time.time()))
    t = time.monotonic()
    with open(name, 'wb') as f:
        f.write(data)
    wrote = time.monotonic() - t
    t = time.monotonic()
    assert sha(name) == hashlib.sha256(data).hexdigest()
    read = time.monotonic() - t
    os.unlink(name)
    assert not os.path.exists(name)
    print('share-media: probe file %d bytes written in %.2f s, read back (sha256 OK) in %.2f s, deleted' % (len(data), wrote, read), flush=True)
    print('python-probe: share media lan OK', flush=True)


def listing(mount):
    names = sorted(os.listdir(mount))
    print('share-media-list: ' + '\t'.join(names), flush=True)
    print('python-probe: share media list OK', flush=True)


def nocreds(root, store_view):
    # A node without the share's credentials: every call on the share mounts must fail at
    # once, and nothing may land in the store folder underneath (/store-view shows it).
    # As on VM 135: recordings from before the share, in the store folder underneath.
    old = os.path.join(store_view, 'recordings', '2026-11-14')
    os.makedirs(old, exist_ok=True)
    with open(os.path.join(old, 'old.mp4'), 'wb') as f:
        f.write(b'old recording')

    def store_state():
        return [(d, sorted(n)) for d, _, n in sorted(os.walk(store_view))]

    before = store_state()
    rec = os.path.join(root, 'recordings')
    target = os.path.join(rec, '2026-11-15', '05', 'front_door')
    calls = [
        ('stat', lambda: os.stat(rec)),
        ('listdir', lambda: os.listdir(rec)),
        ('mkdir', lambda: os.mkdir(os.path.join(rec, '2026-11-15'))),
        ('makedirs', lambda: os.makedirs(target, exist_ok=True)),
        ('open-write', lambda: open(os.path.join(rec, 'seg.mp4'), 'wb').write(b'x' * 65536)),
        ('statvfs', lambda: os.statvfs(rec)),
        ('disk_usage', lambda: shutil.disk_usage(rec)),
    ]
    for _ in range(2):
        for name, call in calls:
            t = time.monotonic()
            try:
                call()
                result = 'succeeded'
            except OSError as e:
                result = 'errno %d (%s)' % (e.errno, errno.errorcode.get(e.errno, '?'))
            took = (time.monotonic() - t) * 1000
            print('share-media: no credentials: %s -> %s in %.1f ms' % (name, result, took), flush=True)
            assert result != 'succeeded', name + ' succeeded without credentials'
            assert 'ENOENT' not in result, name + ' answered ENOENT, not the refusal'
            assert took < 5000, name + ' took %.0f ms' % took
    after = store_state()
    print('share-media: store folder under /media/frigate before %s after %s' % (before, after), flush=True)
    assert after == before, 'something was written into the store underneath'
    with open(os.path.join(old, 'old.mp4'), 'rb') as f:
        assert f.read() == b'old recording'
    print('python-probe: share media no credentials OK', flush=True)


mode = sys.argv[1]
if mode == 'check':
    check(sys.argv[2])
elif mode == 'write':
    write(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
elif mode == 'play':
    play(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
elif mode == 'outage':
    outage(sys.argv[2])
elif mode == 'lan':
    lan(sys.argv[2])
elif mode == 'nocreds':
    nocreds(sys.argv[2], sys.argv[3])
elif mode == 'list':
    listing(sys.argv[2])
else:
    raise SystemExit('unknown mode ' + mode)
