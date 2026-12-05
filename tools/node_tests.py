"""Group the results of Node's own tests (tools/build_node_tests.py) from a serial log.

    python tools/node_tests.py [out/app-compat-serial.log] [--failures]

Prints, for each module, how many tests passed, failed, timed out and skipped themselves,
then the failures grouped by the line that says what went wrong. --failures lists every
failed test under its group.
"""
import collections
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINE = re.compile(r'node-tests: (ok|FAIL|TIMEOUT|skip) (\w+)/test-([\w.-]+?)\.m?js (\d+) ms(?: \((.*)\))?')
MODULES = ['child-process', 'event-emitter', 'events', 'fs', 'net', 'http', 'stream', 'timers', 'buffer', 'crypto', 'zlib', 'worker', 'dns']


def module(name):
    return next((m for m in MODULES if name == m or name.startswith(m + '-')), 'other')


def reason(how, notes):
    """One line for a failure: the error's code or message with the numbers taken out."""
    if how and how.startswith('SIG'):
        return f'ended by {how}'
    text = ' '.join(notes)
    for pattern in (r'(spawn \S+ E[A-Z]+)', r"code: '(\w+)'", r'\b(E[A-Z]{3,}|ERR_[A-Z_0-9]+)\b', r'((?:Assertion|Type|Range|Reference|Syntax)?Error[^|]{0,80})', r'(Check failed[^|]{0,60})'):
        m = re.search(pattern, text)
        if m:
            return re.sub(r'\d+', 'N', m.group(1)).strip()
    return re.sub(r'\d+', 'N', notes[0][:80]) if notes else (how or 'no output')


def main():
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    log = Path(args[0]) if args else ROOT / 'out/app-compat-serial.log'
    lines = log.read_bytes().decode(errors='replace').replace('\r', '').split('\n')
    results, last = [], None
    for line in lines:
        m = LINE.search(line)
        if m:
            last = {'what': m.group(1), 'folder': m.group(2), 'name': m.group(3), 'ms': int(m.group(4)), 'how': m.group(5), 'notes': []}
            results.append(last)
        elif 'node-tests:   | ' in line and last:
            last['notes'].append(line.split('node-tests:   | ', 1)[1])
    table = collections.defaultdict(collections.Counter)
    for r in results:
        table[module(r['name'])][r['what']] += 1
        table['all'][r['what']] += 1
    print(f'{"module":16}{"tests":>7}{"ok":>7}{"FAIL":>7}{"TIMEOUT":>9}{"skip":>7}')
    for m in [*MODULES, 'other', 'all']:
        c = table.get(m)
        if c:
            print(f'{m:16}{sum(c.values()):>7}{c["ok"]:>7}{c["FAIL"]:>7}{c["TIMEOUT"]:>9}{c["skip"]:>7}')
    groups = collections.defaultdict(list)
    for r in results:
        if r['what'] == 'FAIL':
            groups[reason(r['how'], r['notes'])].append(r)
        elif r['what'] == 'TIMEOUT':
            groups['timed out'].append(r)
        elif r['what'] == 'skip':
            groups['skip: ' + re.sub(r'\d+', 'N', (r['notes'] or ['?'])[0])[:70]].append(r)
    print()
    for why, rs in sorted(groups.items(), key=lambda g: -len(g[1])):
        per = collections.Counter(module(r['name']) for r in rs)
        print(f'{len(rs):5}  {why}  [' + ', '.join(f'{m} {n}' for m, n in per.most_common()) + ']')
        if '--failures' in sys.argv and not why.startswith('skip'):
            for r in rs:
                print(f'         {r["folder"]}/test-{r["name"]}')
    done = [l for l in lines if 'node-tests: done' in l]
    print('\n' + (done[-1].strip() if done else f'not finished: {len(results)} results in the log'))


if __name__ == '__main__':
    main()
