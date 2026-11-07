"""Exercise libc's record-lock ABI across real processes and shared inodes."""
import errno
import fcntl
import os
import struct

path = os.environ.get('PRISM_LOCK_CHECK_PATH', '/dev/shm/record-lock-check')
fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
os.ftruncate(fd, 128)
fcntl.lockf(fd, fcntl.LOCK_EX, 16, 8)
ready_r, ready_w = os.pipe()
continue_r, continue_w = os.pipe()
pid = os.fork()
if pid == 0:
    try:
        os.close(ready_r)
        os.close(continue_w)
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 10)
        except OSError as error:
            assert error.errno in (errno.EACCES, errno.EAGAIN), error
        else:
            raise AssertionError('child bypassed parent lock')
        query = struct.pack('hh4xqqi4x', fcntl.F_WRLCK, os.SEEK_SET, 10, 1, 0)
        answer = struct.unpack('hh4xqqi4x', fcntl.fcntl(fd, fcntl.F_GETLK, query))
        assert answer == (fcntl.F_WRLCK, os.SEEK_SET, 8, 16, os.getppid()), answer
        os.write(ready_w, b'R')
        # Must park without preventing the parent from unlocking.
        fcntl.lockf(fd, fcntl.LOCK_EX, 1, 10)
        os.write(ready_w, b'L')
        assert os.read(continue_r, 1) == b'C'
        os.close(fd)  # Release the child's lock by closing the file.
        os.write(ready_w, b'D')
        os._exit(0)
    except BaseException:
        import traceback
        traceback.print_exc()
        os._exit(1)
os.close(ready_w)
os.close(continue_r)
assert os.read(ready_r, 1) == b'R'
fcntl.lockf(fd, fcntl.LOCK_UN, 16, 8)
assert os.read(ready_r, 1) == b'L'
try:
    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 10)
except OSError as error:
    assert error.errno in (errno.EACCES, errno.EAGAIN), error
else:
    raise AssertionError('parent bypassed child lock')
os.write(continue_w, b'C')
assert os.read(ready_r, 1) == b'D'
assert os.waitpid(pid, 0)[1] == 0
os.close(ready_r)
os.close(continue_w)
fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 10)
os.close(fd)
os.unlink(path)
print('python-probe: record lock contention, GETLK, blocking and close OK', flush=True)
