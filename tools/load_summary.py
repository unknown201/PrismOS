"""Medians of repeated `test_app_compat.py ... --load` runs: python tools/load_summary.py out/node-load/a*.txt"""
import re, statistics, sys
runs = {}
for path in sys.argv[1:]:
    for line in open(path, errors='replace'):
        m = re.match(r'(\S+): OK\s+load from this PC', line)
        if m:
            for c, r in re.findall(r'(\d+) connection\(s\): (\d+) requests/s', line):
                runs.setdefault((m[1], int(c)), []).append(int(r))
for (name, c), v in sorted(runs.items()):
    print(f'{name:20} {c:3} connection(s): median {statistics.median(v):.0f} requests/s of {len(v)} runs ({min(v)} to {max(v)})')
