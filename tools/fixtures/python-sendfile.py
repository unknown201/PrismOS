"""Review 3, M7 and L14: sendfile from a memory file to a blocking TCP socket whose peer
reads slowly delivers every byte (a call that finds the socket full waits and goes on,
64 KiB at a time), and sendfile from a descriptor opened write-only is EBADF.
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

# A slow reader on loopback TCP: the whole file arrives.
server = socket.socket()
server.bind(('127.0.0.1', 0))
server.listen(1)
port = server.getsockname()[1]
got = bytearray()


def reader():
    c, _ = server.accept()
    while True:
        time.sleep(0.01)
        chunk = c.recv(16384)
        if not chunk:
            break
        got.extend(chunk)
    c.close()


t = threading.Thread(target=reader)
t.start()
s = socket.create_connection(('127.0.0.1', port))
fd = os.open(path, os.O_RDONLY)
sent, off = 0, 0
while off < size:
    n = os.sendfile(s.fileno(), fd, off, size - off)
    if n == 0:
        break
    off += n
s.close()
t.join(60)
ok = bytes(got) == bytes(range(256)) * (size // 256) and write_only_ok
print(f'sendfile: {off} bytes to a slow reader, {len(got)} arrived {"OK" if ok else "FAILED"}', flush=True)
