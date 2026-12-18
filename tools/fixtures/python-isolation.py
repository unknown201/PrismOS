"""Roadmap 4g isolation between Linux programs (one linuxd instance each, ADR-018).

    /isolation.py beat SECONDS   a program that must not notice the others: 10 Hz ticks and
                                 a stat of its own file each tick; fails on a gap over 1 s
    /isolation.py console        eighty lines to the console in under a second
    /isolation.py load           a busy program (forks, pipes, sleeps) until it is stopped
    /isolation.py outsider       another program: sees no foreign process in /proc, and
                                 kill(-1) reaches nothing outside itself
    /isolation.py hog            allocates until its budget says no (MemoryError), alone
    /isolation.py hold           fills its budget (what sysinfo says is free) and holds it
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
    start = time.monotonic()
    end = start + seconds
    last = start
    worst = worst_at = 0.0
    ticks = 0
    gaps = []
    while time.monotonic() < end:
        time.sleep(0.1)
        slept = time.monotonic()
        os.stat(path)
        now = time.monotonic()
        gap = now - last
        if gap > worst:
            worst, worst_at = gap, last - start
        # Long gaps are kept and said at the end: a line written here would wait for the
        # console and count as the next tick's gap.
        if gap >= 0.4:
            gaps.append(f'python-probe: isolation beat gap {gap:.2f} s at {last - start:.1f} s (sleep {slept - last:.2f} s, stat {now - slept:.2f} s)')
        last = now
        ticks += 1
    for line in gaps[:20]:
        print(line, flush=True)
    verdict = 'OK' if worst < 1.0 else 'FAILED'
    print(f'python-probe: isolation beat {verdict} ({ticks} ticks, worst gap {worst:.2f} s at {worst_at:.1f} s)', flush=True)
elif mode == 'console':
    # Eighty lines (more than a screen, so that it scrolls), each its own write, once its
    # own start has settled: what a program's output costs it at the console (130 ms a
    # scrolled line when the console service scrolled the framebuffer in its server loop).
    time.sleep(2)
    started = time.monotonic()
    for i in range(80):
        print(f'python-probe: console line {i}', flush=True)
    took = time.monotonic() - started
    print(f"python-probe: console lines {'OK' if took < 1.0 else 'SLOW'} ({took * 1000:.0f} ms for 80)", flush=True)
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
    # /proc/1 is this program's own first process (a container's init), here ourselves.
    seen = {int(p) for p in os.listdir('/proc') if p.isdigit()} - {1}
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
elif mode == 'hold':
    # Its budget full, and kept so: what else runs on the node (the console's `stop`)
    # must still start.
    held = []
    page = os.sysconf('SC_PAGE_SIZE')
    while os.sysconf('SC_AVPHYS_PAGES') * page > 8 << 20:
        held.append(bytearray(4 << 20))
    print(f'python-probe: isolation hold full at {len(held) * 4} MiB, {os.sysconf("SC_AVPHYS_PAGES") * page >> 20} MiB left', flush=True)
    while True:
        time.sleep(1)
else:
    raise SystemExit(f'unknown mode {mode}')
