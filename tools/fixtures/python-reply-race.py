"""Review 3, H1: a sibling thread rewrites the register words of this thread's IPC page
while linuxd's replies to it (signal delivery and rt_sigreturn, REPLY_REGISTERS) are being
applied. The kernel must read each reply once: with the old double read, a non-canonical
FS base checked good and loaded bad reached ring 0 and the node panicked. The program may
die (its own registers made wrong); the node must not.
    /reply-race.py SECONDS
"""
import ctypes
import mmap
import os
import signal
import struct
import sys
import threading
import time

seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 20
IPC_BUFFER_BASE = 0x7FFF_F000_0000
# ThreadBlock: 8 header words, then IpcBuffer: label, len+cap_count, badge, data[].
DATA = 64 + 24
R_FS_BASE = 15
TARGET = IPC_BUFFER_BASE + DATA + 8 * R_FS_BASE  # the main thread's page (index 0)
BAD = 0xDEAD_0000_0000_0000

# A loop in machine code, so it runs without the interpreter lock, beside the main thread:
#   mov rax, TARGET; mov rdx, BAD
#   loop: mov rcx, [rax]; mov [rax], rdx; mov [rax], rcx; jmp loop
code = b'\x48\xb8' + struct.pack('<Q', TARGET) + b'\x48\xba' + struct.pack('<Q', BAD)
code += b'\x48\x8b\x08' + b'\x48\x89\x10' + b'\x48\x89\x08' + b'\xeb\xf5'
page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
page.write(code)
address = ctypes.addressof(ctypes.c_char.from_buffer(page))
flip = ctypes.CFUNCTYPE(None)(address)

hits = 0


def handler(signum, frame):
    global hits
    hits += 1


signal.signal(signal.SIGUSR1, handler)
print('reply-race: a sibling thread flips the main thread\'s FS base word', flush=True)
threading.Thread(target=flip, daemon=True).start()
end = time.monotonic() + seconds
while time.monotonic() < end:
    os.kill(os.getpid(), signal.SIGUSR1)
print(f'reply-race: survived {hits} signal round trips', flush=True)
os._exit(0)
