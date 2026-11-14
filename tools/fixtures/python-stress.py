"""Quick stress cases for linuxd: what the Frigate soaks showed, in seconds.

`python-probe -S -B /stress.py <case> [seconds]`, one summary line per case:
`python-probe: stress <case> OK ...` or `... FAILED: <why>`.

framepipe  Frigate's camera shape: a "camera" process starts an exec'd, multi-threaded
           writer (ffmpeg's role) with subprocess and reads raw frames from its stdout;
           both run threads making unrelated syscalls (busy task locks) and the reader
           forks short-lived children (SIGCHLD). Two cameras at once. A frame later than
           0.5 s is a wake-up left to linuxd's once-a-second pass (soaks 67/68: the pipe's
           two ends both off its waiter list, the Reolink's socket unread for 10-73 s).
"""
import os
import struct
import subprocess
import sys
import threading
import time

FRAME = 640 * 480 * 3 // 2
LATE = 0.5
CAMERAS = int(os.environ.get('STRESS_CAMERAS', '8'))
# 1: the writer goes as fast as the pipe lets it (both ends block in turn all the time).
FAST = int(os.environ.get('STRESS_FAST', '1'))


def noise(stop):
    # Unrelated syscalls: the task's lock is often held by another of its threads.
    while not stop.is_set():
        os.getpid()
        os.stat('/')
        time.sleep(0.001)


def writer(seconds):
    stop = threading.Event()
    for _ in range(6):
        threading.Thread(target=noise, args=(stop,), daemon=True).start()
    out = sys.stdout.buffer
    pad = b'w' * (FRAME - 16)
    end = time.monotonic() + seconds
    n = 0
    while time.monotonic() < end:
        out.write(struct.pack('<dQ', time.monotonic(), n) + pad)
        out.flush()
        n += 1
        if FAST == 0:
            time.sleep(0.02)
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
    frames = sum(f for f, _, _ in out)
    late = sum(l for _, l, _ in out)
    worst = max(w for _, _, w in out)
    summary = f'{frames} frames, {late} later than {LATE} s, worst {worst:.2f} s'
    if frames == 0 or late:
        return False, summary
    return True, summary


CASES = {'framepipe': framepipe}

if __name__ == '__main__':
    if sys.argv[1] == 'writer':
        writer(float(sys.argv[2]))
        sys.exit(0)
    case = sys.argv[1]
    seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 20
    ok, summary = CASES[case](seconds)
    print(f'python-probe: stress {case} {"OK" if ok else "FAILED: " + summary} ({summary})', flush=True)
    sys.exit(0 if ok else 1)
