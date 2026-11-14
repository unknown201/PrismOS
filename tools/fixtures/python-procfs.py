"""Real process discovery, fork lifetime, relative proc paths and executable links."""
import os

def pids():
    return {int(name) for name in os.listdir('/proc') if name.isdigit()}

pid = os.getpid()
assert pid in pids()
with open('/proc/self/cmdline', 'rb') as file:
    assert b'/procfs.py' in file.read().split(b'\0')
with open('/proc/self/stat') as file:
    stat = file.read()
assert stat.startswith(str(pid) + ' (')
fields = stat[stat.rfind(')') + 2:].split()
assert int(fields[1]) == os.getppid()
assert int(fields[17]) >= 1  # num_threads (field 20)
assert int(fields[21]) > 0  # resident pages (field 24)
assert os.readlink('/proc/self/exe') == os.readlink('/proc/%d/exe' % pid)
with open('/cow-template', 'rb') as file:
    link = '/proc/self/fd/%d' % file.fileno()
    assert os.readlink(link) == '/cow-template'
    with open('/proc/self/fdinfo/%d' % file.fileno()) as info:
        assert info.readline().startswith('pos:\t')
        assert info.readline().startswith('flags:\t')
assert not os.path.lexists(link)
with open('/proc/stat') as file:
    cpu = file.readline().split()
    assert cpu[0] == 'cpu' and len(cpu) == 11, cpu
    assert all(int(value) >= 0 for value in cpu[1:])
with open('/proc/self/mounts') as file:
    assert any(line.split()[1] == '/dev/shm' for line in file)
with open('/proc/meminfo') as file:
    memory = {line.split(':')[0]: int(line.split()[1]) for line in file}
assert 0 < memory['MemAvailable'] <= memory['MemTotal']
directory = os.open('/proc', os.O_RDONLY | os.O_DIRECTORY)
fd = os.open('%d/status' % pid, os.O_RDONLY, dir_fd=directory)
assert ('Pid:\t%d\n' % pid).encode() in os.read(fd, 4096)
os.close(fd)
os.close(directory)
ready_r, ready_w = os.pipe()
wait_r, wait_w = os.pipe()
child = os.fork()
if child == 0:
    os.close(ready_r)
    os.close(wait_w)
    assert os.getpid() in pids()
    os.write(ready_w, b'R')
    assert os.read(wait_r, 1) == b'Q'
    os._exit(0)
os.close(ready_w)
os.close(wait_r)
assert os.read(ready_r, 1) == b'R'
assert child in pids()
with open('/proc/%d/status' % child) as file:
    assert 'PPid:\t%d\n' % pid in file.read()
os.write(wait_w, b'Q')
assert os.waitpid(child, 0)[1] == 0
assert child not in pids()
assert not os.path.exists('/proc/%d/stat' % child)

# /dev/stdin, /dev/fd/N and /proc/self/fd/N open what the descriptor refers to (FFmpeg
# reads `-i /dev/stdin` from the pipe Frigate feeds; it got the console, EAGAIN for ever).
import time
r, w = os.pipe()
child = os.fork()
if child == 0:
    os.dup2(r, 0)
    os.close(r)
    os.close(w)
    got = b''
    with open('/dev/stdin', 'rb', buffering=0) as stdin:
        got += stdin.read(5)
    fd = os.open('/proc/self/fd/0', os.O_RDONLY)
    got += os.read(fd, 5)
    os.close(fd)
    fd = os.open('/dev/fd/0', os.O_RDONLY)
    got += os.read(fd, 5)
    os._exit(0 if got == b'hello' + b'world' + b'again' else 3)
os.close(r)
for chunk in (b'hello', b'world', b'again'):
    os.write(w, chunk)
    time.sleep(0.2)
os.close(w)
assert os.waitpid(child, 0)[1] == 0, '/dev/stdin did not read the pipe'
print('python-probe: process discovery, fork lifetime and proc links OK', flush=True)
