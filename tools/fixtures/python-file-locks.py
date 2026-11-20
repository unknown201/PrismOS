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

# flock(2): a whole-file lock another process cannot take, and a blocked one that is
# granted when the holder unlocks.
fd = os.open(path, os.O_RDWR)
fcntl.flock(fd, fcntl.LOCK_EX)
ready_r, ready_w = os.pipe()
pid = os.fork()
if pid == 0:
    try:
        os.close(ready_r)
        other = os.open(path, os.O_RDWR)
        try:
            fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except OSError as error:
            assert error.errno == errno.EWOULDBLOCK, error
        else:
            raise AssertionError('child bypassed parent flock')
        os.write(ready_w, b'R')
        fcntl.flock(other, fcntl.LOCK_SH)  # parks until the parent unlocks
        os.write(ready_w, b'L')
        fcntl.flock(other, fcntl.LOCK_UN)
        os._exit(0)
    except BaseException:
        import traceback
        traceback.print_exc()
        os._exit(1)
os.close(ready_w)
assert os.read(ready_r, 1) == b'R'
fcntl.flock(fd, fcntl.LOCK_UN)
assert os.read(ready_r, 1) == b'L'
assert os.waitpid(pid, 0)[1] == 0
os.close(ready_r)
try:
    fcntl.flock(fd, 0x40)  # not an operation
except OSError as error:
    assert error.errno == errno.EINVAL, error
else:
    raise AssertionError('flock accepted an unknown operation')
os.close(fd)
os.unlink(path)

# prctl(2): a protection PrismOS cannot give is refused, not claimed.
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
def prctl(*args):
    args = list(args) + [0] * (5 - len(args))
    ctypes.set_errno(0)
    r = libc.prctl(*args)
    return r, (ctypes.get_errno() if r < 0 else 0)
name = ctypes.create_string_buffer(b'probe')
assert prctl(22, 2) == (-1, errno.EINVAL), 'PR_SET_SECCOMP accepted'
assert prctl(1, 9) == (-1, errno.EINVAL), 'PR_SET_PDEATHSIG accepted'
assert prctl(36, 1) == (-1, errno.EINVAL), 'PR_SET_CHILD_SUBREAPER accepted'
assert prctl(38, 1) == (0, 0), 'PR_SET_NO_NEW_PRIVS refused'
assert prctl(39) == (1, 0), 'PR_GET_NO_NEW_PRIVS not 1'
assert prctl(21) == (0, 0), 'PR_GET_SECCOMP not 0'
assert prctl(15, ctypes.addressof(name)) == (0, 0), 'PR_SET_NAME refused'
assert prctl(0x7fff) == (-1, errno.EINVAL), 'unknown prctl option accepted'
print('python-probe: record lock contention, GETLK, blocking and close OK; flock and prctl OK', flush=True)
