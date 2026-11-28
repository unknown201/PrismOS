"""N12 (docs/proposals/2026-11-28-linux-declared-access.md): what a Linux program reaches.
    /declared.py connect HOST PORT   connect out: "declared: connect OK" or "... refused <why>"
    /declared.py store DIR           write and read back a file in a store mount
"""
import os
import socket
import sys

mode = sys.argv[1]
if mode == 'connect':
    host, port = sys.argv[2], int(sys.argv[3])
    try:
        s = socket.create_connection((host, port), timeout=10)
        s.sendall(b'declared\n')
        s.close()
        print('declared: connect OK', flush=True)
    except OSError as e:
        print(f'declared: connect refused ({e.__class__.__name__}: {e.errno})', flush=True)
elif mode == 'store':
    path = os.path.join(sys.argv[2], 'declared.txt')
    try:
        with open(path, 'w') as f:
            f.write('declared')
        with open(path) as f:
            ok = f.read() == 'declared'
        print('declared: store OK' if ok else 'declared: store read back wrong', flush=True)
    except OSError as e:
        print(f'declared: store refused ({e.__class__.__name__}: {e.errno})', flush=True)
else:
    raise SystemExit(f'unknown mode {mode}')
