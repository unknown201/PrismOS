"""Frigate's pinned PyZMQ ABI: real IPC request/reply and multipart frame metadata."""
import os
import sys
sys.path.insert(0, '/opt/probe')
import zmq

assert zmq.__version__ == '26.2.1'
print('python-probe: PyZMQ native extension OK', flush=True)
endpoint = 'ipc:///tmp/prism-zmq-test'

def client():
    context = zmq.Context()
    socket = context.socket(zmq.REQ)
    socket.setsockopt(zmq.LINGER, 0)
    socket.setsockopt(zmq.RCVTIMEO, 5000)
    socket.setsockopt(zmq.SNDTIMEO, 5000)
    socket.connect(endpoint)
    socket.send_multipart([b'camera', b'42', b'frame-metadata'])
    assert socket.recv_multipart() == [b'ack', b'42']
    socket.close()
    context.term()

if len(sys.argv) > 1:
    client()
else:
    ready, notify = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(notify)
        assert os.read(ready, 1) == b'1'
        os.close(ready)
        os.execve('/usr/bin/python3.11', ['/usr/bin/python3.11', '-S', '-B', '/zmq.py', '--child'], {})
    os.close(ready)
    context = zmq.Context()
    server = context.socket(zmq.REP)
    server.setsockopt(zmq.LINGER, 0)
    server.setsockopt(zmq.RCVTIMEO, 5000)
    server.setsockopt(zmq.SNDTIMEO, 5000)
    server.bind(endpoint)
    os.write(notify, b'1')
    os.close(notify)
    assert server.recv_multipart() == [b'camera', b'42', b'frame-metadata']
    server.send_multipart([b'ack', b'42'])
    assert os.waitpid(pid, 0)[1] == 0
    server.close()
    context.term()
    print('python-probe: ZeroMQ IPC multipart request/reply OK', flush=True)
