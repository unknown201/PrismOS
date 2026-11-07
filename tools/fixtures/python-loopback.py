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
    print('python-probe: localhost TCP exchange OK ' + (sys.argv[1] if len(sys.argv) > 1 else ''), flush=True)
    if len(sys.argv) > 1:
        time.sleep(60) # Keep each listener alive while the other workload binds.
    listener.close()
