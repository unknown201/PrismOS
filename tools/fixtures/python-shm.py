"""Behavioral acceptance of linuxd shared frames and POSIX names in real CPython."""
import errno
import mmap
import os
import sys
import _posixshmem
assert sys.executable, 'CPython must be able to discover its executable for subprocess helpers'

name = '/prism-shm-probe'
if len(sys.argv) > 1:
    fd = _posixshmem.shm_open(name, os.O_RDWR, 0o600)
    memory = mmap.mmap(fd, 8192, flags=mmap.MAP_SHARED)
    assert memory[:4] == b'host'
    memory[:4] = b'exec'
    memory.close()
    os.close(fd)
    sys.exit(0)

shared = mmap.mmap(-1, 4096, flags=mmap.MAP_SHARED)
private = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE)
shared[:4] = private[:4] = b'host'
with open('/cow-template', 'r+b') as template:
    template.write(b'host')
pid = os.fork()
if pid == 0:
    shared[:4] = private[:4] = b'fork'
    with open('/cow-template', 'r+b') as template:
        template.write(b'fork')
    os._exit(0)
assert os.waitpid(pid, 0)[1] == 0
assert shared[:4] == b'fork' and private[:4] == b'host'
with open('/cow-template', 'rb') as template:
    assert template.read() == b'host'
shared.close()
private.close()
print('python-probe: anonymous shared/private fork OK', flush=True)

# A large shared anonymous mapping (nginx's VOD caches are 512 MiB of them): its pages
# stay shared across a fork wherever they are touched, and what it takes of free memory
# is said (with linuxd's PRISM_ANON_MEM only the touched pages).
def free_kib():
    with open('/proc/meminfo') as m:
        return next(int(l.split()[1]) for l in m if l.startswith('MemFree:'))
before = free_kib()
big = mmap.mmap(-1, 256 << 20, flags=mmap.MAP_SHARED)
big[0] = 1
big[200 << 20] = 2
pid = os.fork()
if pid == 0:
    assert big[0] == 1 and big[200 << 20] == 2
    big[100 << 20] = 3
    big[(256 << 20) - 1] = 4
    os._exit(0)
assert os.waitpid(pid, 0)[1] == 0
assert big[100 << 20] == 3 and big[(256 << 20) - 1] == 4 and big[50 << 20] == 0
taken = (before - free_kib()) >> 10
big.close()
print(f'python-probe: large shared anonymous mapping OK ({taken} MiB taken)', flush=True)

fd = _posixshmem.shm_open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
assert name[1:] in os.listdir('/dev/shm')
os.link('/dev/shm' + name, '/dev/shm/prism-shm-alias')
assert os.stat('/dev/shm/prism-shm-alias').st_ino == os.fstat(fd).st_ino
os.rename('/dev/shm/prism-shm-alias', '/dev/shm/prism-shm-renamed')
assert 'prism-shm-alias' not in os.listdir('/dev/shm')
os.unlink('/dev/shm/prism-shm-renamed')
os.ftruncate(fd, 8192)
memory = mmap.mmap(fd, 8192, flags=mmap.MAP_SHARED)
copy = mmap.mmap(fd, 8192, flags=mmap.MAP_PRIVATE)
memory[:4] = b'host'
assert copy[:4] == b'\0' * 4
assert os.pread(fd, 4, 0) == b'host'
os.pwrite(fd, b'page', 4096)
offset = mmap.mmap(fd, 4096, flags=mmap.MAP_SHARED, offset=4096)
assert offset[:4] == b'page'
assert os.fstat(fd).st_size == 8192
assert os.pwrite(fd, b'', 100000) == 0 and os.fstat(fd).st_size == 8192
try:
    os.ftruncate(fd, 0)
    raise AssertionError('mapped truncation silently left stale shared pages')
except OSError as error:
    assert error.errno == errno.EBUSY
try:
    os.ftruncate(fd, -1)
    raise AssertionError('negative shared-memory length was accepted')
except OSError as error:
    assert error.errno == errno.EINVAL
try:
    _posixshmem.shm_open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    raise AssertionError('O_EXCL accepted an existing name')
except FileExistsError:
    pass
readonly = _posixshmem.shm_open(name, os.O_RDONLY, 0o600)
try:
    mmap.mmap(readonly, 4096, flags=mmap.MAP_SHARED)
    raise AssertionError('writable mapping accepted a read-only fd')
except PermissionError:
    pass
os.close(readonly)
pid = os.fork()
if pid == 0:
    os.execve('/usr/bin/python3.11', ['/usr/bin/python3.11', '-S', '-B', '/shm.py', '--child'], {})
assert os.waitpid(pid, 0)[1] == 0
assert memory[:4] == b'exec'
os.ftruncate(fd, 12288)
grown = mmap.mmap(fd, 12288, flags=mmap.MAP_SHARED)
assert grown[:4] == b'exec' and grown[8192:8196] == b'\0' * 4
grown[8192:8196] = b'grow'
assert os.pread(fd, 4, 8192) == b'grow'
_posixshmem.shm_unlink(name)
try:
    _posixshmem.shm_open(name, os.O_RDWR, 0o600)
    raise AssertionError('unlinked name was reopened')
except FileNotFoundError:
    pass
replacement = _posixshmem.shm_open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
os.ftruncate(replacement, 4096)
replacement_map = mmap.mmap(replacement, 4096, flags=mmap.MAP_SHARED)
assert replacement_map[:4] == b'\0' * 4
assert memory[:4] == b'exec'
os.close(fd)
memory[:4] = b'live'
assert grown[:4] == b'live'
for mapping in (copy, offset, memory, grown, replacement_map):
    mapping.close()
os.ftruncate(replacement, 0)
os.ftruncate(replacement, 4096)
assert os.pread(replacement, 4, 0) == b'\0' * 4
os.close(replacement)
_posixshmem.shm_unlink(name)
print('python-probe: named shared memory and lifetime OK', flush=True)

import threading
result = []
thread = threading.Thread(target=lambda: result.append(sum(range(100))))
thread.start()
thread.join()
assert result == [4950]
print('python-probe: threads OK', flush=True)

import multiprocessing
from multiprocessing import shared_memory
import subprocess
captured = subprocess.run(['/usr/bin/python3.11', '-S', '-B', '-c', "print('subprocess output', flush=True)"],
                          check=True, capture_output=True)
assert captured.stdout == b'subprocess output\n' and captured.stderr == b''
print('python-probe: subprocess exec and pipes OK', flush=True)
block = shared_memory.SharedMemory(create=True, size=4096)
block.buf[:4] = b'base'
def child_api(name):
    other = shared_memory.SharedMemory(name=name)
    assert other.buf[:4] == b'base'
    other.buf[:4] = b'api!'
    other.close()
worker = multiprocessing.get_context('fork').Process(target=child_api, args=(block.name,))
worker.start()
worker.join()
assert worker.exitcode == 0 and block.buf[:4] == b'api!'
block.close()
block.unlink()
print('python-probe: multiprocessing SharedMemory OK', flush=True)
from multiprocessing import resource_tracker
import time
time.sleep(0.05)
assert os.waitpid(resource_tracker._resource_tracker._pid, os.WNOHANG)[0] == 0

lock = multiprocessing.Lock()
assert lock.acquire(False)
assert not lock.acquire(False)
lock.release()
event = multiprocessing.Event()
def notify():
    import time
    time.sleep(0.05)
    event.set()
worker = multiprocessing.get_context('fork').Process(target=notify)
worker.start()
assert event.wait(5)
worker.join()
assert worker.exitcode == 0
print('python-probe: process semaphore and event OK', flush=True)

queue = multiprocessing.get_context('fork').Queue()
def enqueue():
    queue.put(('camera-frame', 42, b'metadata'))
worker = multiprocessing.get_context('fork').Process(target=enqueue)
worker.start()
assert queue.get(timeout=5) == ('camera-frame', 42, b'metadata')
worker.join()
assert worker.exitcode == 0
queue.close()
queue.join_thread()
print('python-probe: multiprocessing queue OK', flush=True)

# An eventfd is one counter for every descriptor to it, in any process (ZeroMQ's mailbox
# signal after a fork): a write in the child wakes a blocked read in the parent, and
# epoll in the parent sees it.
import select
efd = os.eventfd(0)
pid = os.fork()
if pid == 0:
    time.sleep(0.2)
    os.eventfd_write(efd, 5)
    os._exit(0)
assert os.eventfd_read(efd) == 5
os.waitpid(pid, 0)
ep = select.epoll()
ep.register(efd, select.EPOLLIN)
pid = os.fork()
if pid == 0:
    os.eventfd_write(efd, 1)
    os._exit(0)
events = ep.poll(5)
assert any(fd == efd and ev & select.EPOLLIN for fd, ev in events), events
os.waitpid(pid, 0)
assert os.eventfd_read(efd) == 1
ep.close()
sem = os.eventfd(3, os.EFD_SEMAPHORE | os.EFD_NONBLOCK)
assert [os.eventfd_read(sem) for _ in range(3)] == [1, 1, 1]
try:
    os.eventfd_read(sem)
    raise AssertionError('semaphore eventfd read past zero')
except BlockingIOError:
    pass
os.close(sem)
os.close(efd)
print('python-probe: eventfd shared across fork OK', flush=True)
