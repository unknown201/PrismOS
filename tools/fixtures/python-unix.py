"""Named Unix stream socket acceptance using the unmodified CPython socket module."""
import array
import errno
import fcntl
import os
import select
import socket
import stat
import struct
import sys

path = '/tmp/prism-unix-test'
if len(sys.argv) > 1 and sys.argv[1] == '--child':
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(5)
    client.connect(path)
    assert client.getpeername() == path
    assert client.getsockname() == ''
    client.sendall(b'hello after exec')
    client.shutdown(socket.SHUT_WR)
    assert client.recv(32) == b'reply'
    assert client.recv(1) == b''
    client.close()
    sys.exit(0)

server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(path)
assert server.getsockname() == path
assert stat.S_ISSOCK(os.stat(path).st_mode)
assert 'prism-unix-test' in os.listdir('/tmp')
collision = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    collision.bind(path)
    raise AssertionError('duplicate bind succeeded')
except OSError as error:
    assert error.errno == errno.EADDRINUSE
collision.close()
server.listen(4)
server.settimeout(5)
pid = os.fork()
if pid == 0:
    server.close()
    os.execve('/usr/bin/python3.11', ['/usr/bin/python3.11', '-S', '-B', '/unix.py', '--child'], {})
connection, peer = server.accept()
connection.settimeout(5)
assert peer == '' and connection.getsockname() == path
assert struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)) == (pid, 0, 0)
received = b''
while True:
    data = connection.recv(64)
    if not data:
        break
    received += data
assert received == b'hello after exec'
connection.sendall(b'reply')
connection.shutdown(socket.SHUT_WR)
connection.close()
assert os.waitpid(pid, 0)[1] == 0
print('python-probe: named Unix fork/exec and half-close OK', flush=True)

client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.connect(path)
connection, _ = server.accept()
client.sendmsg([b'ab', b'cd'])
assert connection.recv(2, socket.MSG_PEEK) == b'ab'
assert connection.recv(2, socket.MSG_PEEK) == b'ab'
left, right = bytearray(2), bytearray(2)
count, control, flags, address = connection.recvmsg_into([left, right])
assert count == 4 and left == b'ab' and right == b'cd' and not control
client.setblocking(False)
try:
    client.recv(1)
    raise AssertionError('nonblocking receive did not return EAGAIN')
except BlockingIOError:
    pass
client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
assert client.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF) == 8192
sent = 0
while True:
    try:
        sent += client.send(b'x' * 32768)
    except BlockingIOError:
        break
assert sent == 8192
poll = select.poll()
poll.register(client, select.POLLOUT)
assert poll.poll(0) == []
assert connection.recv(4096) == b'x' * 4096
assert poll.poll(1000)
assert connection.recv(sent - 4096) == b'x' * (sent - 4096)
client.setblocking(True)
epoll = select.epoll()
epoll.register(connection, select.EPOLLIN | select.EPOLLET)
client.sendall(b'a')
assert epoll.poll(1)
assert connection.recv(1) == b'a'
try:
    connection.recv(1, socket.MSG_DONTWAIT)
except BlockingIOError:
    pass
else:
    raise AssertionError('MSG_DONTWAIT ignored')
client.sendall(b'b')
assert epoll.poll(1)
assert connection.recv(1) == b'b'
epoll.close()
os.write(client.fileno(), b'io')
assert os.read(connection.fileno(), 2) == b'io'
print('python-probe: Unix vectored I/O, backpressure and epoll OK', flush=True)

# Existing socketpair endpoint passing continues to work through a named connection.
first, second = socket.socketpair()
client.sendmsg([b'f'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [first.fileno()]))])
data, control, flags, _ = connection.recvmsg(1, socket.CMSG_SPACE(4), socket.MSG_CMSG_CLOEXEC)
assert data == b'f' and len(control) == 1 and not flags
passed = array.array('i')
passed.frombytes(control[0][2][:4])
assert not os.get_inheritable(passed[0])
os.write(passed[0], b'passed')
assert second.recv(6) == b'passed'
os.close(passed[0])
first.close()
second.close()
client.close()
assert connection.recv(1) == b''
connection.close()
duplicate = socket.socket(fileno=os.dup(server.fileno()))
server.close()
extra = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
extra.connect(path)
connection, _ = duplicate.accept()
connection.close()
extra.close()
duplicate.close()
assert stat.S_ISSOCK(os.stat(path).st_mode)
refused = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    refused.connect(path)
    raise AssertionError('closed listener accepted a connection')
except ConnectionRefusedError:
    pass
refused.close()
os.unlink(path)
assert not os.path.exists(path)
print('python-probe: Unix descriptors and pathname lifetime OK', flush=True)

address = b'\0prism\0abstract\0'
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(address)
server.listen(1)
assert server.getsockname() == address
client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.connect(address)
connection, _ = server.accept()
assert client.getpeername() == address
server.close()
replacement = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
replacement.bind(address)
client.sendall(b'old')
assert connection.recv(3) == b'old'
connection.close()
client.close()
replacement.close()

server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(b'\0prism-backlog')
server.listen(1)
server.setblocking(False)
try:
    server.accept()
    raise AssertionError('empty nonblocking accept succeeded')
except BlockingIOError:
    pass
one = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
one.connect(b'\0prism-backlog')
two = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
two.setblocking(False)
assert two.connect_ex(b'\0prism-backlog') == errno.EAGAIN
accepted, _ = server.accept()
accepted.close()
assert two.connect_ex(b'\0prism-backlog') == 0
accepted, _ = server.accept()
accepted.close()
for sock in (one, two, server):
    sock.close()
print('python-probe: abstract Unix addresses and backlog OK', flush=True)
