"""Review 3, H1: a sibling thread rewrites the register words of this thread's IPC page
while linuxd's replies to it (signal delivery and rt_sigreturn, REPLY_REGISTERS) are being
applied. The kernel must read each reply once: with the old double read, a non-canonical
FS base or RIP reached ring 0 and the node panicked.
    /reply-race.py SECONDS
"""
import ctypes
import os
import signal
import sys
import threading
import time

seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 20
IPC_BUFFER_BASE = 0x7FFF_F000_0000
# ThreadBlock: 8 header words, then IpcBuffer: label, len+cap_count, badge, data[].
DATA = 64 + 24
R_RIP, R_RSP, R_FS_BASE = 7, 8, 15
BAD = ctypes.c_uint64(0xDEAD_0000_0000_0000)
stop = False


def flip():
    pages = []
    for index in range(1, 16):
        base = IPC_BUFFER_BASE + index * 4096
        pages += [base + DATA + 8 * w for w in (R_FS_BASE, R_RIP, R_RSP)]
    while not stop:
        for at in pages:
            try:
                ctypes.memmove(at, ctypes.addressof(BAD), 8)
            except Exception:
                pass


hits = 0


def handler(signum, frame):
    global hits
    hits += 1


signal.signal(signal.SIGUSR1, handler)
print('reply-race: flipping the register words of the sibling threads\' IPC pages', flush=True)
t = threading.Thread(target=flip, daemon=True)
t.start()
end = time.monotonic() + seconds
while time.monotonic() < end:
    os.kill(os.getpid(), signal.SIGUSR1)
stop = True
print(f'reply-race: survived {hits} signal round trips OK', flush=True)
