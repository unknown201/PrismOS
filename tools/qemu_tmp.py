"""Where a test's QEMU keeps its throwaway disk overlays (`snapshot=on`).

QEMU writes them to the temp folder and removes them when it exits. A test ends its QEMU
by killing it, so on Windows they stayed: several hundred MiB a run, in the user's temp
folder, until the system disk was full (and a full disk shows as i/o errors inside the
next machine: "cannot mount the pool"). `env(port)` gives the environment to start QEMU
with: a folder of this serial port's own under out/, emptied first, so one run's
overlays are all that is ever left.
"""
import os
import shutil
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / 'out'


def env(port):
    folder = OUT / 'qemu-tmp' / str(port)
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True, exist_ok=True)
    return dict(os.environ, TMP=str(folder), TEMP=str(folder), TMPDIR=str(folder))
