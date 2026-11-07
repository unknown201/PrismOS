"""Coherence, permissions and lifetime of mounted MAP_SHARED files."""
import ctypes
import errno
import mmap
import os

path = '/config/shared-map-check'
fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
os.ftruncate(fd, 128 << 10)
first = mmap.mmap(fd, 128 << 10, flags=mmap.MAP_SHARED)
second = mmap.mmap(fd, 64 << 10, flags=mmap.MAP_SHARED, offset=4096)
first[65534:65538] = b'edge'
assert second[61438:61442] == b'edge'
assert os.pread(fd, 4, 65534) == b'edge'
os.pwrite(fd, b'file', 65534)
assert first[65534:65538] == b'file'
try:
    os.ftruncate(fd, 4096)
except OSError as error:
    assert error.errno == errno.EBUSY, error
else:
    raise AssertionError('truncate invalidated live mappings')
ready_r, ready_w = os.pipe()
child = os.fork()
if child == 0:
    os.close(ready_r)
    assert second[61438:61442] == b'file'
    second[61438:61442] = b'fork'
    os.write(ready_w, b'R')
    os._exit(0)
os.close(ready_w)
assert os.read(ready_r, 1) == b'R'
assert os.waitpid(child, 0)[1] == 0
os.close(ready_r)
assert first[65534:65538] == b'fork'
first.flush()
os.close(fd) # The mapping's native handle must outlive the Linux descriptor.
second.close()
first.close()
with open(path, 'rb') as file:
    file.seek(65534)
    assert file.read(4) == b'fork'
fd = os.open(path, os.O_RDONLY)
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
address = libc.mmap(None, 4096, mmap.PROT_READ, mmap.MAP_SHARED, fd, 0)
assert address != ctypes.c_void_p(-1).value
assert libc.mprotect(address, 4096, mmap.PROT_READ | mmap.PROT_WRITE) == -1
assert ctypes.get_errno() == errno.EACCES
os.close(fd)
os.unlink(path)
assert ctypes.string_at(address, 4) == b'\0' * 4
assert libc.munmap(address, 4096) == 0
fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
os.ftruncate(fd, 4096)
unlinked = mmap.mmap(fd, 4096, flags=mmap.MAP_SHARED)
os.unlink(path)
os.pwrite(fd, b'live', 0)
assert unlinked[:4] == b'live'
again = mmap.mmap(fd, 4096, flags=mmap.MAP_SHARED)
assert again[:4] == b'live'
again.close()
unlinked[:4] = b'gone'
unlinked.flush()
assert os.pread(fd, 4, 0) == b'gone'
os.close(fd)
unlinked[:4] = b'held'
unlinked.flush()
unlinked.close()
assert not os.path.exists(path)
print('python-probe: mounted shared file coherence, permissions and lifetime OK', flush=True)
