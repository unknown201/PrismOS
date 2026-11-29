"""Name the kernel profiler's hot addresses (`top prof stop`: `prof: hot <pid> <program> <address> <samples>`).

    python tools/prof_symbols.py [LOG] [--top 12] [--base 0x400000]

Reads a serial log (default out/app-compat-serial.log) and, for each report in it, prints
each program's hottest functions: the samples of every address are added up per function
of target/x86_64-unknown-none/debug/<program> (llvm-nm from out/llvm/bin or the path).
A native program is a static PIE loaded at --base.
"""
import argparse
import bisect
import collections
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def symbols(program, profile):
    binary = ROOT / 'target/x86_64-unknown-none' / profile / program
    nm = ROOT / 'out/llvm/bin/llvm-nm.exe'
    nm = str(nm) if nm.exists() else shutil.which('llvm-nm') or shutil.which('nm')
    if not binary.exists() or not nm:
        return None
    table = []
    for line in subprocess.run([nm, '-C', '--defined-only', str(binary)], capture_output=True, text=True).stdout.splitlines():
        parts = line.split(' ', 2)
        if len(parts) == 3 and parts[1] in 'tTwW':
            table.append((int(parts[0], 16), parts[2]))
    table.sort()
    return table


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('log', nargs='?', default=str(ROOT / 'out/app-compat-serial.log'))
    parser.add_argument('--top', type=int, default=12)
    parser.add_argument('--base', type=lambda s: int(s, 0), default=0x400000)
    parser.add_argument('--profile', default='debug')
    options = parser.parse_args()
    text = Path(options.log).read_bytes().decode(errors='replace')
    tables, report = {}, None

    def flush():
        if not report:
            return
        for program, hot in report.items():
            if program not in tables:
                tables[program] = symbols(program, options.profile)
            table = tables[program]
            if not table:
                continue
            starts = [a for a, _ in table]
            per = collections.Counter()
            for address, samples in hot:
                i = bisect.bisect_right(starts, address - options.base) - 1
                per[table[i][1] if i >= 0 else hex(address)] += samples
            total = sum(per.values())
            print(f'  {program}: {total} samples in the listed addresses')
            for name, samples in per.most_common(options.top):
                print(f'    {samples:6d} {100 * samples / total:5.1f}%  {name[:150]}')

    for line in text.replace('\r', '').splitlines():
        if m := re.search(r'prof: (\d+) samples in (\d+) ms', line):
            flush()
            report = collections.defaultdict(list)
            print(line[line.index('prof:'):])
        elif (m := re.search(r'prof: hot \d+ (\S+) (0x[0-9a-f]+) (\d+)', line)) and report is not None:
            report[m.group(1)].append((int(m.group(2), 16), int(m.group(3))))
        elif (m := re.search(r'prof: proc (.*)', line)) and report is not None and float(line.rsplit(' ', 1)[-1].rstrip('%')) >= 1:
            print('  ' + m.group(1))
    flush()


if __name__ == '__main__':
    sys.exit(main())
