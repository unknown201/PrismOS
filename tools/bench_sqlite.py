"""Native SQLite against the same SQLite under linuxd (the POSIX version), in local QEMU.

    python tools/bench_sqlite.py [--seconds 10] [--cases a,b]     boot, run, report
    python tools/bench_sqlite.py --parse [LOG]                     report an earlier run's log

Builds nothing: run tools/build_sqlite.py, tools/build_python_probe.py --sqlite-bench and
`cargo xtask build --release` first (docs/sqlite-native.md). Boots the image through
tools/test_linux_loader.py --sqlite-bench, which runs the benchmark (user/sqlite-bench/c/
bench.c, one source for both) natively on the store, then under linuxd with exclusive and
with normal locking, then natively with fsync a no-op (what linuxd's fsync does today). Writes out/sqlite-bench/<commit>-local.json and
prints one table: per case and side, throughput, latency, and write amplification (device
bytes written, data plus metadata, per byte SQLite asked its VFS to write).
"""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / 'out'
LOG = OUT / 'linux-loader-serial.log'
HEADER = re.compile(r'sqlite-bench: SQLite (\S+) on VFS (\S+), .*?(, exclusive locking)?$')


def parse(text):
    runs, cur = [], None
    for line in re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', text).splitlines():
        line = line.split('prism> ')[-1].strip()
        m = HEADER.match(line)
        if m:
            vfs = m.group(2)
            side = {'prism-store': 'native', 'prism-store-nosync': 'native-nosync'}.get(vfs) or ('linuxd' if m.group(3) else 'linuxd-normal')
            cur = {'side': side, 'sqlite': m.group(1), 'cases': []}
            runs.append(cur)
        elif cur is not None and line.startswith('sqlite-bench: {'):
            cur['cases'].append(json.loads(line.split(': ', 1)[1]))
    # The first linuxd run is the short warm-up (the store's seeding after boot).
    if runs and runs[0]['side'] == 'linuxd' and all(c['case'] in ('insert', 'commit_wal') for c in runs[0]['cases']):
        runs = runs[1:]
    return runs


def table(runs):
    cols = ['ops/s', 'MB/s', 'p50_ms', 'p99_ms', 'max_ms', 'vfs_wrote', 'dev_wrote', 'wr_amp', 'syncs', 'checkpoint_ms']
    print(f"{'case':>18} {'side':>14} " + ' '.join(f'{c:>12}' for c in cols))
    names = []
    for r in runs:
        for c in r['cases']:
            if c['case'] not in names:
                names.append(c['case'])
    for name in names:
        for i, r in enumerate(runs):
            for c in r['cases']:
                if c['case'] != name:
                    continue
                cells = []
                for k in cols:
                    v = c.get(k, '')
                    if k in ('vfs_wrote', 'dev_wrote') and v != '':
                        v = f'{v / 1e6:.1f}M'
                    cells.append(str(v))
                print(f"{name:>18} {r['side'] + ('#2' if [x['side'] for x in runs[:i]].count(r['side']) else ''):>14} " + ' '.join(f'{x:>12}' for x in cells))


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--seconds', type=int, default=10)
    p.add_argument('--cases', default='')
    p.add_argument('--parse', nargs='?', const=str(LOG))
    a = p.parse_args()
    if a.parse:
        runs = parse(Path(a.parse).read_bytes().decode('utf-8', 'replace'))
        table(runs)
        return
    env = dict(os.environ, PRISM_TEST_PORTS=os.environ.get('PRISM_TEST_PORTS', '700'), PRISM_TEST_ACCEL=os.environ.get('PRISM_TEST_ACCEL', 'whpx'))
    spec = f'{a.seconds}' + (f':{a.cases}' if a.cases else '')
    rc = subprocess.run([sys.executable, str(ROOT / 'tools/test_linux_loader.py'), '--sqlite-bench', spec], cwd=ROOT, env=env).returncode
    runs = parse(LOG.read_bytes().decode('utf-8', 'replace'))
    commit = subprocess.run(['git', 'log', '--format=%h', '-1'], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    dest = OUT / 'sqlite-bench' / f'{commit}-local.json'
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps({'commit': commit, 'seconds': a.seconds, 'runs': runs}, indent=1))
    table(runs)
    print(f'written {dest}')
    sys.exit(rc)


if __name__ == '__main__':
    main()
