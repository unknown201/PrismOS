"""Machine wall time and absolute realtime/monotonic wait conversion."""
import ctypes
import os
import select
import struct
import time

libc = ctypes.CDLL(None, use_errno=True)
libc.timerfd_create.argtypes = [ctypes.c_int, ctypes.c_int]
libc.timerfd_settime.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
libc.clock_nanosleep.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
for clock, deadline in [(time.CLOCK_REALTIME, time.time() - 1), (time.CLOCK_MONOTONIC, time.monotonic() + .02)]:
    fd = libc.timerfd_create(clock, os.O_CLOEXEC | os.O_NONBLOCK)
    assert fd >= 0, ctypes.get_errno()
    seconds = int(deadline)
    timer = ctypes.create_string_buffer(struct.pack('qqqq', 0, 0, seconds, int((deadline - seconds) * 1e9)))
    assert libc.timerfd_settime(fd, 1, timer, None) == 0, ctypes.get_errno()
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    assert poll.poll(2000), 'absolute timer did not expire'
    assert struct.unpack('Q', os.read(fd, 8))[0] >= 1
    os.close(fd)
past = ctypes.create_string_buffer(struct.pack('qq', int(time.time()) - 1, 0))
assert libc.clock_nanosleep(time.CLOCK_REALTIME, 1, past, None) == 0
with open('/proc/stat') as file:
    boot = next(int(line.split()[1]) for line in file if line.startswith('btime '))
assert abs((time.time() - time.monotonic()) - boot) < 2
print('python-probe: machine realtime and absolute waits OK ' + str(int(time.time())), flush=True)
