"""A Linux program on two networks (VLAN proposal V4, tools/test_vlan.py).

vlan-py lists `lan` (10.0.2.60/24 via 10.0.2.2) and `cameras` (VLAN 125, 10.9.125.20/24,
listen = true). It serves `pong` on a wildcard listener (which must be on the cameras
network only), and reports what its connections to each side get, from itself and from a
forked child (the child inherits the networks).
"""
import os
import socket
import threading
import time

TARGETS = ['10.9.125.10', '10.0.2.51']


def serve(listener):
    while True:
        try:
            stream, _ = listener.accept()
            stream.sendall(b'pong')
            time.sleep(.2)
            stream.close()
        except OSError:
            time.sleep(.1)


def attempt(ip):
    s = socket.socket()
    s.settimeout(3)
    try:
        s.connect((ip, 7))
        data = s.recv(16)
        return 'answered' if b'pong' in data else 'closed'
    except ConnectionRefusedError:
        return 'refused'
    except OSError as e:
        return f'unreachable ({e.__class__.__name__})'
    finally:
        s.close()


listener = socket.socket()
listener.bind(('0.0.0.0', 7))
listener.listen(4)
threading.Thread(target=serve, args=(listener,), daemon=True).start()
print('vlan-py: listening on port 7', flush=True)

child = os.fork()
if child == 0:
    for _ in range(20):
        r = attempt(TARGETS[0])
        if r == 'answered':
            break
        time.sleep(2)
    print(f'vlan-py child: {TARGETS[0]} {r}', flush=True)
    os._exit(0)

last = {}
while True:
    for ip in TARGETS:
        r = attempt(ip)
        if last.get(ip) != r:
            print(f'vlan-py: {ip} {r}', flush=True)
            last[ip] = r
    time.sleep(2)
