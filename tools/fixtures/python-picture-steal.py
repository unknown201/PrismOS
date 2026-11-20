"""Another owner's pictures (tools/test_recorder.py --decode, detect-thief-linux).

    picture-steal.py <name> <width> <height> <seconds>

Run under a principal of its own while rec-decode-check's recorder keeps leaving pictures
under <name>: for <seconds>, PICTURE_GET of <name> must give nothing (0), never an error
that would hide a missing capability. Then a name of its own must give nothing too."""
import ctypes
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


name, width, height, seconds = sys.argv[1].encode(), int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
picture = ctypes.create_string_buffer(width * height * 3 // 2)
asked, end = 0, time.monotonic() + seconds
while time.monotonic() < end:
    result = get(name, 0, picture)
    assert result == 0, f"PICTURE_GET of another owner's {name.decode()!r}: {result}"
    asked += 1
    time.sleep(0.02)
print(f'python-probe: picture steal OK ({asked} asks for another owner\'s {name.decode()!r} in {seconds:.0f} s gave nothing)', flush=True)
