"""Exercise actual smoltcp TCP on a workload's private localhost."""
import os
import socket
import sys
import threading
import time

port = 47391
if len(sys.argv) > 1 and sys.argv[1] == 'outsider':
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=2):
            raise AssertionError('connected to another workload localhost')
    except (ConnectionRefusedError, TimeoutError, OSError):
        pass
    print('python-probe: localhost workload isolation OK', flush=True)
else:
    listener = socket.socket()
    listener.bind(('127.0.0.1', port))
    listener.listen(4)
    assert listener.getsockname() == ('127.0.0.1', port), listener.getsockname()
    error = []
    def serve():
        try:
            stream, peer = listener.accept()
            assert peer[0] == '127.0.0.1', peer
            assert stream.getsockname() == ('127.0.0.1', port)
            assert stream.recv(4) == b'ping'
            stream.sendall(b'pong')
            stream.close()
        except BaseException as exc:
            error.append(exc)
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    with socket.create_connection(('127.0.0.1', port), timeout=5) as client:
        assert client.getpeername() == ('127.0.0.1', port)
        assert client.getsockname()[0] == '127.0.0.1'
        client.sendall(b'ping')
        assert client.recv(4) == b'pong'
    thread.join(5)
    assert not thread.is_alive()
    assert not error, error
    # Connections reset before the program accepts them must not use up the backlog
    # (netd left those backlog sockets Closed for good: FastAPI behind nginx refused
    # every connection after a burst of nginx's timed-out subrequests).
    reset_port = 5001  # a port netd traces (listener edges, accepts, backlog states)
    backlog = socket.socket()
    backlog.bind(('127.0.0.1', reset_port))
    backlog.listen(8)
    # A client that gives up while connecting (nginx's timed-out upstream connect) is
    # aborted by netd: the backlog socket that saw its SYN is reset.
    for _ in range(24):
        c = socket.socket()
        c.setblocking(False)
        c.connect_ex(('127.0.0.1', reset_port))
        c.close()
        time.sleep(0.02)
    time.sleep(0.5)
    # The program accepts whatever is queued (as a server does) while a new client
    # connects; the new client's bytes must reach an accepted socket.
    got = []
    def drain():
        backlog.settimeout(15)
        try:
            while not got:
                s, _ = backlog.accept()
                s.settimeout(0.5)
                try:
                    if s.recv(1) == b'x':
                        got.append(True)
                except OSError:
                    pass
                s.close()
        except OSError:
            pass
    drainer = threading.Thread(target=drain, daemon=True)
    drainer.start()
    client = None
    for _ in range(50):
        try:
            client = socket.create_connection(('127.0.0.1', reset_port), timeout=5)
            break
        except ConnectionRefusedError:
            time.sleep(0.2)
    assert client is not None, 'every connection refused after clients gave up while connecting'
    for _ in range(40):
        if got:
            break
        try:
            client.sendall(b'x')
        except OSError:
            break
        time.sleep(0.25)
    drainer.join(15)
    client.close()
    assert got, 'a new connection was never accepted after clients gave up while connecting'
    backlog.close()
    print('python-probe: localhost TCP exchange OK ' + (sys.argv[1] if len(sys.argv) > 1 else ''), flush=True)
    if len(sys.argv) > 1:
        time.sleep(60) # Keep each listener alive while the other workload binds.
    listener.close()
