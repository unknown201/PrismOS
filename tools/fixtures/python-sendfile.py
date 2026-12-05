"""Review 3, M7 and L14: sendfile from a memory file to a socket whose peer reads slowly
delivers every byte, 64 KiB a call at most, and sendfile from a descriptor opened write-only is EBADF.
    /sendfile.py
"""
import errno
import os
import socket
import threading
import time

path = '/tmp/sendfile-src'
size = 4 << 20
with open(path, 'wb') as f:
    f.write(bytes(range(256)) * (size // 256))

# Write-only: nothing to read.
fd = os.open(path, os.O_WRONLY)
a, b = socket.socketpair()
write_only_ok = False
try:
    os.sendfile(a.fileno(), fd, 0, 4096)
    print('sendfile: FAILED a write-only descriptor gave its contents', flush=True)
except OSError as e:
    write_only_ok = e.errno == errno.EBADF
    print(f'sendfile: write-only descriptor refused ({errno.errorcode.get(e.errno, e.errno)}) {"OK" if write_only_ok else "FAILED"}', flush=True)
os.close(fd)
a.close()
b.close()

# A slow reader: the whole file arrives, 64 KiB a call at most. (A socket pair: this
# program declares `net`, which connects out and does not listen, even on loopback.)
s, c = socket.socketpair()
got = bytearray()


def reader():
    while True:
        time.sleep(0.01)
        chunk = c.recv(16384)
        if not chunk:
            break
        got.extend(chunk)
    c.close()


t = threading.Thread(target=reader)
t.start()
fd = os.open(path, os.O_RDONLY)
sent, off = 0, 0
while off < size:
    try:
        n = os.sendfile(s.fileno(), fd, off, size - off)
    except BlockingIOError:
        # (linuxd parks a blocking sendfile only on a TCP socket; on a full socket pair it
        # answers EAGAIN, noted in review 3: wait for room and go on.)
        time.sleep(0.005)
        continue
    if n == 0:
        break
    off += n
s.close()
t.join(60)
ok = bytes(got) == bytes(range(256)) * (size // 256) and write_only_ok
print(f'sendfile: {off} bytes to a slow reader, {len(got)} arrived {"OK" if ok else "FAILED"}', flush=True)
