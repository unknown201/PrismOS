"""Run upstream Frigate's unmodified IPC classes across separate native processes."""
import os
import sys
sys.path.insert(0, '/opt/probe')
from frigate.comms.inter_process import InterProcessCommunicator, InterProcessRequestor

if len(sys.argv) > 1:
    requestor = InterProcessRequestor()
    assert requestor.send_data('camera/objects', {'camera': 'front', 'count': 2}) == {'accepted': 2}
    assert requestor.send_data('camera/empty', None) == []
    requestor.stop()
else:
    os.makedirs('/tmp/cache', exist_ok=True)
    ready, notify = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(notify)
        assert os.read(ready, 1) == b'1'
        os.close(ready)
        os.execve('/usr/bin/python3.11', ['python3.11', '-S', '-B', '/frigate-ipc.py', '--child'], {})
    os.close(ready)
    communicator = InterProcessCommunicator()
    received = []

    def dispatch(topic, value):
        received.append((topic, value))
        if topic == 'camera/objects':
            return {'accepted': value['count']}
        return None

    communicator.subscribe(dispatch)
    os.write(notify, b'1')
    os.close(notify)
    assert os.waitpid(pid, 0)[1] == 0
    communicator.stop()
    assert received == [('camera/objects', {'camera': 'front', 'count': 2}), ('camera/empty', None)]
    assert not communicator.reader_thread.is_alive()
    print('python-probe: upstream Frigate IPC dispatch and shutdown OK', flush=True)
