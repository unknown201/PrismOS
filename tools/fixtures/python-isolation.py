"""Roadmap 4g isolation between Linux programs (one linuxd instance each, ADR-018).

    /isolation.py beat SECONDS   a program that must not notice the others: 10 Hz ticks and
                                 a stat of its own file each tick; fails on a gap over 1 s
    /isolation.py load           a busy program (forks, pipes, sleeps) until it is stopped
    /isolation.py outsider       another program: sees no foreign process in /proc, and
                                 kill(-1) reaches nothing outside itself
    /isolation.py hog            allocates until its budget says no (MemoryError), alone
"""
import os
import signal
import sys
import time

mode = sys.argv[1]
if mode == 'beat':
    seconds = float(sys.argv[2])
    path = '/tmp/isolation-beat'
    with open(path, 'w') as f:
        f.write('beat')
    print('python-probe: isolation beat started', flush=True)
    end = time.monotonic() + seconds
    last = time.monotonic()
    worst = 0.0
    ticks = 0
    while time.monotonic() < end:
        time.sleep(0.1)
        os.stat(path)
        now = time.monotonic()
        worst = max(worst, now - last)
        last = now
        ticks += 1
    verdict = 'OK' if worst < 1.0 else 'FAILED'
    print(f'python-probe: isolation beat {verdict} ({ticks} ticks, worst gap {worst:.2f} s)', flush=True)
elif mode == 'load':
    print(f'python-probe: isolation load up (pid {os.getpid()})', flush=True)
    while True:
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            for _ in range(200):
                os.write(w, b'x' * 512)
            os._exit(0)
        os.close(w)
        while os.read(r, 65536):
            pass
        os.close(r)
        os.waitpid(pid, 0)
elif mode == 'outsider':
    mine = {os.getpid()}
    seen = {int(p) for p in os.listdir('/proc') if p.isdigit()}
    assert seen == mine, f'/proc shows processes of another program: {sorted(seen - mine)}'
    signal.signal(signal.SIGUSR1, signal.SIG_IGN)
    try:
        os.kill(-1, signal.SIGUSR1)
        raise AssertionError('kill(-1) found a process outside this program')
    except ProcessLookupError:
        pass
    print('python-probe: isolation outsider OK', flush=True)
elif mode == 'hog':
    held = []
    try:
        while True:
            held.append(bytearray(16 << 20))
    except MemoryError:
        pass
    mib = len(held) * 16
    held.clear()
    print(f'python-probe: isolation hog stopped at {mib} MiB', flush=True)
else:
    raise SystemExit(f'unknown mode {mode}')
