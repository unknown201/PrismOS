"""The same name in two actual service principals must denote distinct memory."""
import mmap
import os
import sys
import time
import _posixshmem
import socket

name = '/prism-private-shm'
with open('/cow-template', 'rb') as template:
    assert template.read() == b'seed', 'a different process modified cached runtime files'
if sys.argv[1] == 'outsider':
    assert not os.path.exists('/tmp/prism-private-sock')
    assert 'prism-private-sock' not in os.listdir('/tmp')
    for address in ('/tmp/prism-private-sock', b'\0prism-private-sock'):
        outsider = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            outsider.connect(address)
            raise AssertionError('another principal connected to a private Unix listener')
        except (FileNotFoundError, ConnectionRefusedError):
            pass
        outsider.close()
    assert name[1:] not in os.listdir('/dev/shm')
    try:
        _posixshmem.shm_open(name, os.O_RDWR, 0o600)
        raise AssertionError('another principal opened a private shared-memory object')
    except FileNotFoundError:
        pass
    print('python-probe: shared-memory account isolation OK', flush=True)
else:
    # /proc/1 is this program's own first process (a container's init), here ourselves.
    assert {int(pid) for pid in os.listdir('/proc') if pid.isdigit()} - {1} == {os.getpid()}, 'procfs exposed another service principal'
    with open('/proc/1/stat') as file:
        assert file.read().startswith('%d (' % os.getpid()), '/proc/1 is not our first process'
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind('/tmp/prism-private-sock')
    listener.listen(1)
    abstract = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    abstract.bind(b'\0prism-private-sock')
    abstract.listen(1)
    with open('/cow-template', 'r+b') as template:
        template.write(sys.argv[1].encode() * 4)
    fd = _posixshmem.shm_open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    os.ftruncate(fd, 4096)
    memory = mmap.mmap(fd, 4096, flags=mmap.MAP_SHARED)
    assert memory[:4] == b'\0' * 4
    memory[:4] = sys.argv[1].encode() * 4
    print('python-probe: shared-memory owner ' + sys.argv[1] + ' OK', flush=True)
    time.sleep(60)
