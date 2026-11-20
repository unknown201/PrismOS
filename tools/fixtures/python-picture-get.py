"""The pictures the native recorder leaves for a Linux program of its workload
(`linux::gpu_detect::PICTURE_GET`; tools/test_recorder.py --decode).

    picture-get.py <name> <width> <height> <pictures>

Fetches <pictures> pictures left under <name>, each newer than the one before and of the
size asked for. In QEMU there is no decoder: the recorder runs with `fake-pictures` and
every byte of a picture is its number in the stream, which is checked. Also checked: a
name nobody uses gives nothing, and a buffer of another size is refused."""
import ctypes
import errno
import sys
import time

SYSCALL, PICTURE_GET = 0x50524701, 5
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long


def get(name, has, buffer):
    label = (ctypes.c_char * len(name)).from_buffer_copy(name)
    result = libc.syscall(ctypes.c_long(SYSCALL), ctypes.c_long(PICTURE_GET), ctypes.c_void_p(ctypes.addressof(label)), ctypes.c_long(len(name)),
                          ctypes.c_long(has), ctypes.c_void_p(ctypes.addressof(buffer)), ctypes.c_long(len(buffer)))
    return -ctypes.get_errno() if result < 0 else result


name, width, height, wanted = sys.argv[1].encode(), int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
picture = ctypes.create_string_buffer(width * height * 3 // 2)
sequence, got, values, started, first = 0, 0, [], time.monotonic(), None
while got < wanted:
    assert time.monotonic() - started < 120, f'{got} picture(s) in 120 s'
    result = get(name, sequence, picture)
    assert result >= 0, f'PICTURE_GET: errno {-result}'
    if result == 0:
        time.sleep(0.05)
        continue
    assert result > sequence, (result, sequence)
    raw = picture.raw
    assert raw.count(raw[:1]) == len(raw), 'a picture whose bytes differ: not one the recorder made up whole'
    sequence, got = result, got + 1
    values.append(raw[0])
    first = first or time.monotonic()
took = time.monotonic() - first
assert len(set(values)) == len(values), f'the same picture twice: {values}'
# The same picture is not handed out again.
assert get(name, sequence, picture) in (0, sequence + 1), 'a picture that is not newer was written'
assert get(b'nobody-uses-this', 0, picture) == 0, 'a name nobody uses gave a picture'
small = ctypes.create_string_buffer(len(picture) // 2)
assert get(name, 0, small) == -errno.EMSGSIZE, 'a buffer of another size was not refused'
assert get(b'bad name', 0, picture) < 0, 'a name with a space was taken'
# Frigate's reader for such a camera (frigate/prism_decode.py --recorder): the same
# pictures on its standard output, one after another, with no FFmpeg (the command after
# `--` is one that fails at once, so only the recorder can have fed it).
import subprocess
reader = subprocess.Popen([sys.executable, '-S', '-B', '/prism_decode.py', str(width), str(height), '5', '--recorder', name.decode(), '--', '/bin/false'],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
frames = []
for _ in range(3):
    frame = reader.stdout.read(len(picture))
    assert len(frame) == len(picture) and frame.count(frame[:1]) == len(frame), f"the reader's frame {len(frames)}: {len(frame)} bytes"
    frames.append(frame[0])
reader.terminate()
reader.wait(10)
assert len(set(frames)) == 3, frames
print(f'python-probe: recorder pictures OK ({got} of {width}x{height} in {took:.1f} s after the first, numbers {values[0]}..{values[-1]})', flush=True)
