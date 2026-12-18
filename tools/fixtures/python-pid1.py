"""kill(1, ...) with no pid 1 in the program reaches its first process, as a container's
init would be reached under Docker (Frigate's restart button signals pid 1)."""
import os
import signal
import time

got = []
signal.signal(signal.SIGUSR1, lambda signum, _frame: got.append(signum))
assert os.getpid() != 1
child = os.fork()
if child == 0:
    try:
        os.kill(1, signal.SIGUSR1)
        os._exit(0)
    except OSError as error:
        os.write(2, ('kill(1) failed: %r\n' % error).encode())
        os._exit(1)
_, status = os.waitpid(child, 0)
assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status
deadline = time.monotonic() + 5
while not got and time.monotonic() < deadline:
    time.sleep(0.05)
assert got == [signal.SIGUSR1], got
# /proc/1 is the same process (psutil.Process(1), which the restart button reads first).
with open('/proc/1/stat') as file:
    stat = file.read()
assert stat.startswith('%d (' % os.getpid()), stat[:40]
assert '1' in os.listdir('/proc'), sorted(os.listdir('/proc'))[:20]
print('python-probe: kill(1) and /proc/1 reach the first process OK', flush=True)
