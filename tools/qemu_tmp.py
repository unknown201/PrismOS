"""Starts a test's QEMU with a temp folder of its own for its throwaway disk overlays.

QEMU writes the overlays of `snapshot=on` drives to the temp folder and removes them when
it exits. A test ends its QEMU by killing it, so on Windows they stayed: several hundred
MiB a run, in the user's temp folder, until the system disk was full (a full disk shows
as i/o errors inside the next machine: "cannot mount the pool").

`popen(args, ...)` is `subprocess.Popen` for a QEMU command line. The temp folder is
out/qemu-tmp/<the ports on the command line>, so two runs on different ports (two
threads on one PC) never share one, and the leftovers are one run's at most: the folder
is emptied before each start. It is not emptied while the QEMU started with it last
still runs (its pid is kept in the folder); the new QEMU then gets a folder of its own
beside it.
"""
import os
import re
import shutil
import subprocess
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / 'out'


def alive(pid):
    """Is process `pid` a running QEMU?"""
    if os.name == 'nt':
        said = subprocess.run(['tasklist', '/FI', f'PID eq {pid}', '/FO', 'CSV', '/NH'], capture_output=True, text=True).stdout
        return 'qemu' in said.lower()
    try:
        return 'qemu' in Path(f'/proc/{pid}/cmdline').read_bytes().decode(errors='replace').lower()
    except OSError:
        return False


def folder(args):
    """An empty temp folder for the QEMU that `args` starts."""
    ports = re.findall(r':(\d{4,5})\b', ' '.join(str(a) for a in args))
    base = OUT / 'qemu-tmp' / ('-'.join(dict.fromkeys(ports)) or 'no-port')[:80]
    for n in range(100):
        at = base if n == 0 else base.with_name(f'{base.name}.{n}')
        try:
            pid = int((at / 'pid').read_text())
        except (OSError, ValueError):
            pid = 0
        if pid and alive(pid):
            continue
        shutil.rmtree(at, ignore_errors=True)
        at.mkdir(parents=True, exist_ok=True)
        return at
    raise RuntimeError(f'a hundred QEMUs run with temp folders at {base}')


def popen(args, **kwargs):
    at = folder(args)
    env = dict(kwargs.pop('env', None) or os.environ, TMP=str(at), TEMP=str(at), TMPDIR=str(at))
    process = subprocess.Popen(args, env=env, **kwargs)
    (at / 'pid').write_text(str(process.pid))
    return process
