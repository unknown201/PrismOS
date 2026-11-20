"""The addresses a Linux program of a workload with networks of its own sends from
(tools/test_net_start.py): the source address netd gives a TCP connection towards each
network (non-blocking: read at once, whether or not anything answers), then it stays up as
the workload would."""
import socket
import time


def source(destination):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(False)
    try:
        code = s.connect_ex((destination, 7))
        name = s.getsockname()
        if not isinstance(name, tuple) or not isinstance(name[0], str):
            return f'odd-{code}-{name!r}'.replace(' ', '')
        return name[0]
    except OSError as e:
        return f'error-{e.errno}'
    finally:
        s.close()


print(f'python-probe: net-start lan={source("10.0.2.2")} cameras={source("10.9.125.1")}', flush=True)
while True:
    time.sleep(3600)
