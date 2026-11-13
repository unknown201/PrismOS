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
    # A stream read back byte for byte with reads of mixed sizes (tiny ones go through
    # linuxd's read-ahead, large ones through the bulk frame), as FFmpeg's RTSP reader does:
    # any byte repeated, lost or moved shows as a mismatch at its offset (Frigate's camera
    # streams turned to 'No frames received' and h264 errors while bytes kept arriving).
    def pattern(n):
        return bytes(((i * 2654435761) >> 13) & 0xFF for i in range(n))
    total = 3 << 20
    want = pattern(total)
    stream_port = port + 2
    srv = socket.socket()
    srv.bind(('127.0.0.1', stream_port))
    srv.listen(1)
    def send_stream():
        c, _ = srv.accept()
        sizes = [1, 333, 1460, 4096, 70000, 9000, 17]
        at, k = 0, 0
        while at < total:
            n = min(sizes[k % len(sizes)], total - at)
            c.sendall(want[at:at + n])
            at += n
            k += 1
        c.close()
    sender = threading.Thread(target=send_stream, daemon=True)
    sender.start()
    rx = socket.create_connection(('127.0.0.1', stream_port), timeout=20)
    got = bytearray()
    reads = [1, 4, 1023, 1, 100000, 7, 1024, 4096, 12, 65536, 1, 2000]
    k = 0
    while len(got) < total:
        chunk = rx.recv(reads[k % len(reads)])
        k += 1
        if not chunk:
            break
        got += chunk
    rx.close()
    sender.join(20)
    srv.close()
    assert len(got) == total, f'stream ended at {len(got)} of {total} bytes'
    if bytes(got) != want:
        bad = next(i for i in range(total) if got[i] != want[i])
        raise AssertionError(f'stream byte {bad} differs (read {k} times)')
    print('python-probe: localhost TCP exchange OK ' + (sys.argv[1] if len(sys.argv) > 1 else ''), flush=True)
    if len(sys.argv) > 1:
        time.sleep(60) # Keep each listener alive while the other workload binds.
    listener.close()
