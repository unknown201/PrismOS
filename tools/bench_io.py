"""Read/write benchmark of the store through linuxd, with the cause counters beside it.

    python tools/bench_io.py local [--slow] [--seconds 15] [--cases a,b]   QEMU here (WHPX)
    python tools/bench_io.py vm135 [--seconds 15] [--cases a,b]            VM 135's console
    python tools/bench_io.py compare BEFORE.json AFTER.json

The guest side is tools/fixtures/bench-io.py, run by python-probe in its own store folder
(/var/python-probe/bench: its own account and quota, never Frigate's); it removes what it
wrote. Each run is written to out/bench-io/<commit>-<where>[-slow].json and printed as one
table. `--slow` throttles QEMU's disk to about piper's (40 MB/s, 70 requests/s). On VM 135
the tool only types `run python-probe ...` on the console (soak.sh's driver must be
attached, port 14702) and reads the serial log; stop Frigate first for quiet numbers.

Beside each case, exactly for its time (linuxd's /proc/prism-io, read by the guest at the
case's start and end): bytes programs wrote, bytes casd's clients read, new chunk bytes,
the data and metadata devices' bytes written and read, and what materialize re-read from
the device (prog_MB, casd_rd_MB, chunks_MB, dev_wr_MB, dev_rd_MB, meta_wr_MB, remat_MB);
wr_amp = device bytes written per byte programs wrote. casd's busy share comes from its
30 s summaries (the highest one overlapping the case: an estimate).
"""
import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / 'out'
VM_LOG = OUT / 'pr-serial.log'
LOCAL_LOG = OUT / 'linux-loader-serial.log'

CAUSES = {
    'linuxd': (re.compile(r'linuxd: programs wrote (\d+) KiB to the store, (\d+) KiB to shared memory'), ['prog_store_KiB', 'prog_memory_KiB']),
    'casd': (re.compile(r'casd: bytes in 30 s: clients wrote (\d+) KiB; chunks new (\d+) KiB, already stored (\d+) KiB, freed (\d+) KiB; '
                        r'cleaner moved (\d+) KiB emptying \d+ segment\(s\); clients read (\d+) KiB; chunk cache (\d+) hits, misses read (\d+) KiB '
                        r'for clients, (\d+) KiB for materialize, (\d+) KiB other; data device wrote (\d+) KiB, read (\d+) KiB; metadata device wrote (\d+) KiB'),
             ['casd_wrote_KiB', 'chunks_new_KiB', 'chunks_dup_KiB', 'freed_KiB', 'cleaner_KiB', 'casd_read_KiB', 'cache_hits', 'miss_client_KiB',
              'miss_materialize_KiB', 'miss_other_KiB', 'data_dev_wrote_KiB', 'data_dev_read_KiB', 'meta_dev_wrote_KiB']),
    'blkd': (re.compile(r'blkd: device in 30 s \(wrote (\d+) KiB, read (\d+) KiB'), ['dev_wrote_KiB', 'dev_read_KiB']),
    'busy': (re.compile(r'casd: work in 30 s \(one thread, busy (\d+)%'), ['casd_busy_pct']),
}
MARK = re.compile(r'bench-io: case (\w+) (start|end) ([\d.]+)')


def clean(data):
    return re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', data.decode('ascii', 'replace'))


def git_head():
    return subprocess.run(['git', 'log', '--format=%h', '-1'], cwd=ROOT, capture_output=True, text=True).stdout.strip()


def parse(text):
    """Cases (their JSON), their windows, and the cause lines placed in time."""
    results, windows, events = [], {}, []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = MARK.search(line)
        if m:
            windows.setdefault(m.group(1), {})[m.group(2)] = float(m.group(3))
            events.append((i, float(m.group(3))))
            continue
        if 'bench-io: {' in line:
            results.append(json.loads(line[line.index('{'):]))
    # A cause line's time: interpolated between the marks around it (its window: 30 s up to
    # then).
    causes = []
    for i, line in enumerate(lines):
        for kind, (rx, names) in CAUSES.items():
            m = rx.search(line)
            if not m:
                continue
            before = [e for e in events if e[0] < i]
            after = [e for e in events if e[0] > i]
            if not before:
                continue
            if after:
                (i0, t0), (i1, t1) = before[-1], after[0]
                t = t0 + (t1 - t0) * (i - i0) / max(1, i1 - i0)
            else:
                t = before[-1][1] + 1
            causes.append((t, kind, dict(zip(names, map(int, m.groups())))))
    return results, windows, causes


def attribute(results, windows, causes):
    """Each case's share of the cause lines (by overlap of its window with theirs)."""
    for r in results:
        w = windows.get(r['case'], {})
        if 'start' not in w or 'end' not in w:
            continue
        s, e = w['start'], w['end']
        acc, busy = {}, []
        for t, kind, vals in causes:
            overlap = max(0.0, min(e, t) - max(s, t - 30))
            if overlap <= 0:
                continue
            share = overlap / 30
            for k, v in vals.items():
                if k == 'casd_busy_pct':
                    busy.append(v)
                else:
                    acc[k] = acc.get(k, 0) + v * share
        r['causes'] = {k: round(v) for k, v in acc.items()}
        if busy:
            r['causes']['casd_busy_pct'] = max(busy)
        wrote = r['causes'].get('prog_store_KiB', 0)
        if wrote:
            r['causes']['dev_write_amp'] = round(r['causes'].get('dev_wrote_KiB', 0) / wrote, 2)
    totals = {}
    for _, kind, vals in causes:
        for k, v in vals.items():
            if k != 'casd_busy_pct':
                totals[k] = totals.get(k, 0) + v
    return totals


IO_COLS = [('programs_wrote_store', 'prog_MB'), ('casd_clients_read', 'casd_rd_MB'), ('casd_chunks_new', 'chunks_MB'),
           ('data_dev_wrote', 'dev_wr_MB'), ('data_dev_read', 'dev_rd_MB'), ('meta_dev_wrote', 'meta_wr_MB'), ('casd_miss_materialize', 'remat_MB')]


def table(run):
    cols = ['case', 'MB/s', 'ops/s', 'p50_ms', 'p95_ms', 'p99_ms', 'max_ms']
    print(f"{run['commit']} {run['where']} {run['when']}  store: {run.get('store', '?')}")
    print(' '.join(f'{c:>10}' for c in cols + [h for _, h in IO_COLS] + ['wr_amp', 'busy%']))
    for r in run['results']:
        if 'error' in r:
            print(f"{r['case']:>10} ERROR {r['error']}")
            continue
        io = r.get('io', {})
        cells = [str(r.get(c, '')) for c in cols] + [f"{io[k] / 1e6:.1f}" if k in io else '' for k, _ in IO_COLS]
        prog = io.get('programs_wrote_store', 0)
        cells.append(f"{(io.get('data_dev_wrote', 0) + io.get('meta_dev_wrote', 0)) / prog:.2f}" if prog > 1 << 20 else '')
        cells.append(str(r.get('causes', {}).get('casd_busy_pct', '')))
        print(' '.join(f'{c:>10}' for c in cells))
    print('totals over the run (exact):', json.dumps(run['totals']))


def run_local(args):
    env = dict(os.environ, PRISM_TEST_PORTS=os.environ.get('PRISM_TEST_PORTS', '500'), PRISM_TEST_ACCEL=os.environ.get('PRISM_TEST_ACCEL', 'whpx'))
    if args.slow:
        env['PRISM_TEST_QEMU_ARGS'] = (env.get('PRISM_TEST_QEMU_ARGS', '') + ' -set drive.disk0.throttling.bps-total=41943040'
                                       ' -set drive.disk0.throttling.iops-total=70').strip()
    spec = f'{args.seconds}' + (f':{args.cases}' if args.cases else '')
    p = subprocess.run([sys.executable, str(ROOT / 'tools/test_linux_loader.py'), '--python', '--bench-io', spec], cwd=ROOT, env=env)
    text = clean(LOCAL_LOG.read_bytes())
    where = 'local-slow' if args.slow else 'local'
    # The program in a linuxd instance of its own (the default); PRISM_LINUX_INSTANCE=0: the
    # node-wide linuxd (the host's fallback), for an A/B.
    if os.environ.get('PRISM_LINUX_INSTANCE') != '0':
        where += '-instance'
    return text, where, p.returncode


def run_vm(args):
    start = VM_LOG.stat().st_size
    store = console('store info', 15)
    cmd = f'run python-probe -S -B /bench-io.py /bench {args.seconds}' + (f' {args.cases}' if args.cases else '')
    s = socket.create_connection(('127.0.0.1', 14702), 5)
    s.sendall(cmd.encode())
    s.close()
    deadline = time.time() + 1200
    while time.time() < deadline:
        time.sleep(10)
        text = clean(VM_LOG.read_bytes()[start:])
        if 'bench-io: done' in text:
            time.sleep(35)  # the last case's 30 s summaries
            return clean(VM_LOG.read_bytes()[start:]), 'vm135', 0, store
    raise SystemExit('no `bench-io: done` from VM 135 within 20 minutes')


def console(cmd, wait):
    start = VM_LOG.stat().st_size
    s = socket.create_connection(('127.0.0.1', 14702), 5)
    s.sendall(cmd.encode())
    s.close()
    time.sleep(wait)
    text = clean(VM_LOG.read_bytes()[start:])
    keep = [l for l in text.splitlines() if re.search(r'^(chunks|metadata|reclaim|cleaner|store \()', l.strip())]
    return ' | '.join(l.strip() for l in keep)


def compare(a, b):
    ra = {r['case']: r for r in json.load(open(a))['results']}
    rb = {r['case']: r for r in json.load(open(b))['results']}
    print(f'{"case":>10} {"metric":>16} {"before":>10} {"after":>10} {"change":>8}')
    for case in ra:
        if case not in rb:
            continue
        for m in ('MB/s', 'ops/s', 'p50_ms', 'p99_ms', 'max_ms'):
            x, y = ra[case].get(m), rb[case].get(m)
            if isinstance(x, (int, float)) and isinstance(y, (int, float)):
                ch = f'{(y - x) / x * 100:+.0f}%' if x else ''
                print(f'{case:>10} {m:>16} {x:>10} {y:>10} {ch:>8}')
        for m, _ in IO_COLS:
            x, y = ra[case].get('io', {}).get(m), rb[case].get('io', {}).get(m)
            if isinstance(x, (int, float)) and isinstance(y, (int, float)):
                ch = f'{(y - x) / x * 100:+.0f}%' if x else ''
                print(f'{case:>10} {m:>16} {x:>10} {y:>10} {ch:>8}')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('where', choices=['local', 'vm135', 'compare'])
    ap.add_argument('files', nargs='*')
    ap.add_argument('--slow', action='store_true')
    ap.add_argument('--seconds', type=float, default=15)
    ap.add_argument('--cases', default='')
    args = ap.parse_args()
    if args.where == 'compare':
        compare(*args.files)
        return
    store = ''
    if args.where == 'local':
        text, where, rc = run_local(args)
    else:
        text, where, rc, store = run_vm(args)
    results, windows, causes = parse(text)
    totals = attribute(results, windows, causes)
    run = {'commit': git_head(), 'where': where, 'when': time.strftime('%Y-%m-%d %H:%M:%S'), 'seconds': args.seconds,
           'store': store, 'results': results, 'totals': totals}
    (OUT / 'bench-io').mkdir(parents=True, exist_ok=True)
    path = OUT / 'bench-io' / f"{run['commit']}-{where}.json"
    path.write_text(json.dumps(run, indent=1))
    table(run)
    print(f'written {path}')
    if not results:
        sys.exit(rc or 1)


if __name__ == '__main__':
    main()
