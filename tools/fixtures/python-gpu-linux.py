"""The real linuxd/GPU broker handoff, including a non-machine service principal."""
import ctypes
import errno
import os
import sys
import time

libc = ctypes.CDLL('libc.so.6', use_errno=True)
libc.syscall.restype = ctypes.c_long
NUMBER = 0x50524700
INFO, ALLOC, FREE, UPLOAD, DOWNLOAD, RESET = range(6)
native = ctypes.CDLL('libprism-gpu.so.1')
u64 = ctypes.c_uint64
functions = {
    INFO: (native.prism_gpu_info, [ctypes.c_void_p, u64]),
    ALLOC: (native.prism_gpu_alloc, [u64]),
    FREE: (native.prism_gpu_free, [u64]),
    UPLOAD: (native.prism_gpu_upload, [u64, u64, ctypes.c_void_p, u64]),
    DOWNLOAD: (native.prism_gpu_download, [u64, u64, ctypes.c_void_p, u64]),
    RESET: (native.prism_gpu_reset, []),
}
for function, types in functions.values():
    function.argtypes = types
    function.restype = ctypes.c_int64

def call(op, *arguments):
    if op in functions:
        function, types = functions[op]
        result = function(*arguments[:len(types)])
        if result < 0:
            raise OSError(-result, 'native GPU buffer library')
        return result
    values = (op, *arguments)
    ctypes.set_errno(0)
    result = libc.syscall(ctypes.c_long(NUMBER), *[ctypes.c_uint64(v) for v in values])
    if result == -1:
        raise OSError(ctypes.get_errno(), 'GPU buffer syscall')
    return result

def denied(error, op, *arguments):
    try:
        call(op, *arguments)
        raise AssertionError('GPU operation unexpectedly succeeded')
    except OSError as exc:
        assert exc.errno == error, (exc.errno, error, op)

def info():
    words = (ctypes.c_uint64 * 8)()
    assert call(INFO, ctypes.addressof(words), ctypes.sizeof(words)) == 0
    assert words[0] == 1 and words[4] == 256 << 20 and words[5] == 512 << 20
    assert words[6] == 1 and words[7] > 0
    return list(words)

mode = sys.argv[1] if len(sys.argv) > 1 else 'service'
if mode == 'denied':
    for op in (INFO, ALLOC, FREE, UPLOAD, DOWNLOAD, RESET):
        denied(errno.EACCES, op, 0, 0, 0, 0)
    print('gpu-linux: ungranted Linux process denied OK', flush=True)
    sys.exit(0)

initial = info()
owner, generation = initial[2], initial[7]
assert owner >= 16, 'GPU workload is running with machine or console authority'
if mode in ('exec-child', 'exec-root'):
    assert owner == int(sys.argv[2]) and generation != int(sys.argv[3])
    assert initial[3] == 0
    if mode == 'exec-child':
        print('gpu-linux: fork and exec contexts are distinct OK', flush=True)
    else:
        print('gpu-linux: service principal, reset and exec lifetime OK', flush=True)
        time.sleep(60)
    sys.exit(0)

denied(errno.EFAULT, INFO, 1, 64)
denied(errno.EINVAL, INFO, 0, 63)
denied(errno.ENOSYS, 99)
denied(errno.EBADF, FREE, 0xffff)
denied(errno.EFAULT, UPLOAD, 0xffff, 0, 1, 4096)
denied(errno.EFAULT, DOWNLOAD, 0xffff, 0, 1, 4096)
denied(errno.EINVAL, UPLOAD, 0xffff, 0, 0, (16 << 20) + 1)
# Even without hardware, protected guest memory must fail before buffer lookup.
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                      ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mmap.restype = ctypes.c_void_p
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
protected = libc.mmap(None, 4096, 1, 0x22, -1, 0)  # PROT_READ, PRIVATE|ANONYMOUS
assert protected not in (None, ctypes.c_void_p(-1).value)
try:
    denied(errno.EFAULT, INFO, protected, 64)
    denied(errno.EFAULT, DOWNLOAD, 0xffff, 0, protected, 64)
    assert libc.mprotect(protected, 4096, 0) == 0
    denied(errno.EFAULT, UPLOAD, 0xffff, 0, protected, 64)
finally:
    assert libc.munmap(protected, 4096) == 0
parent_buffer = None
if initial[1]:
    size = 130123  # More than two staging chunks, with a partial tail.
    parent_buffer = call(ALLOC, size)
    pattern = bytes(i % 251 for i in range(size))
    source = ctypes.create_string_buffer(pattern, size)
    dest = ctypes.create_string_buffer(size)
    assert call(UPLOAD, parent_buffer, 0, ctypes.addressof(source), size) == size
    assert call(DOWNLOAD, parent_buffer, 0, ctypes.addressof(dest), size) == size
    assert dest.raw == pattern
    denied(errno.EINVAL, UPLOAD, parent_buffer, (1 << 64) - 1, ctypes.addressof(source), 2)
    denied(errno.EINVAL, DOWNLOAD, parent_buffer, size - 1, ctypes.addressof(dest), 2)
else:
    denied(errno.ENODEV, ALLOC, 4096)
    print('gpu-linux: no GPU reported without emulation OK', flush=True)

pid = os.fork()
if pid == 0:
    child = info()
    assert child[2] == owner and child[7] != generation
    if parent_buffer is not None:
        denied(errno.EBADF, FREE, parent_buffer)
    os.execve('/usr/bin/python3.11', ['python3.11', '-S', '-B', '/gpu-linux.py', 'exec-child', str(owner), str(child[7])], {})
assert os.waitpid(pid, 0)[1] == 0
assert info()[7] == generation, 'child reset its parent context'
assert call(RESET) == 0
fresh = info()
assert fresh[2] == owner and fresh[7] != generation and fresh[3] == 0
if parent_buffer is not None:
    denied(errno.EBADF, FREE, parent_buffer)
os.execve('/usr/bin/python3.11', ['python3.11', '-S', '-B', '/gpu-linux.py', 'exec-root', str(owner), str(fresh[7])], {})
