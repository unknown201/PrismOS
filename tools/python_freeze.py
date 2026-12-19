"""CPython's frozen modules, made in QEMU: run `python-freeze`, fetch and split its output.

    python tools/build_python.py freeze && cargo xtask build && cargo xtask probe-boot --service redis
    python tools/python_freeze.py      # out/python-work/build/Python/frozen_modules/*.h

The frozen modules are Python's start-up code as C tables. CPython's build makes them by
running a helper on the build machine; that helper is the interpreter core, so here it
runs as a PrismOS program (tools/build_python.py has the reasons). It writes every header
into one file in the store, each after a line `@@@ <path>`; the file comes back through
the admin interface the way V8's snapshot does (tools/node_snapshot.py). QEMU only.
"""
import sys
from pathlib import Path

import node_snapshot

BUILD = Path(__file__).resolve().parents[1] / 'out/python-work/build'


def main():
    name = '/var/python-frozen.out'
    data = node_snapshot.fetch('run python-freeze', 'python-freeze: done', [name], 'python_freeze: python-freeze', seconds=300, least=100_000, tag='python-freeze')[name]
    parts = data.decode('ascii').split('@@@ ')[1:]
    for part in parts:
        path, _, text = part.partition('\n')
        if not path.startswith('Python/frozen_modules/') or '..' in path or not path.endswith('.h'):
            sys.exit(f'python_freeze: unexpected path {path!r}')
        target = BUILD / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding='ascii', newline='\n')
    print(f'python_freeze: {len(parts)} headers ({len(data)} bytes) in {BUILD / "Python/frozen_modules"}')


if __name__ == '__main__':
    main()
