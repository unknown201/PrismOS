"""Large test-pool images that take only the space of what was written to them.

    python tools/sparse_image.py make <file> <GiB>      a new image of that size, all holes
    python tools/sparse_image.py copy <from> <to>       a copy that keeps the holes

A pool the size of a real one (two 1.8 TiB disks) is a few hundred megabytes of blocks in
a file of that length. On NTFS a file is sparse only when flagged so, and Python's
truncate and copyfile both write the zeros out: these do not. `copy` is used by the test
harnesses for every image (a small image is copied whole).
"""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

# Smaller images are copied whole: they are not sparse, and asking is slower than copying.
WHOLE = 8 << 30


def make(path, size):
    path = Path(path)
    path.write_bytes(b'')
    if os.name == 'nt':
        subprocess.run(['fsutil', 'sparse', 'setflag', str(path)], check=True, stdout=subprocess.DEVNULL)
    with path.open('r+b') as f:
        f.truncate(size) if os.name != 'nt' else (f.seek(size - 1), f.write(bytes(1)))


def ranges(path):
    """The (offset, length) runs of `path` that hold data."""
    if os.name == 'nt':
        out = subprocess.run(['fsutil', 'sparse', 'queryrange', str(path)], check=True, capture_output=True, text=True).stdout
        return [(int(a, 16), int(b, 16)) for a, b in re.findall(r'Offset:\s*(0x[0-9a-fA-F]+)\s+Length:\s*(0x[0-9a-fA-F]+)', out)]
    found, size = [], os.path.getsize(path)
    with open(path, 'rb') as f:
        at = 0
        while at < size:
            try:
                start = os.lseek(f.fileno(), at, os.SEEK_DATA)
            except OSError:
                break
            end = os.lseek(f.fileno(), start, os.SEEK_HOLE)
            found.append((start, end - start))
            at = end
    return found


def copy(source, target):
    size = os.path.getsize(source)
    if size < WHOLE:
        shutil.copyfile(source, target)
        return
    make(target, size)
    with open(source, 'rb') as src, open(target, 'r+b') as dst:
        for offset, length in ranges(source):
            src.seek(offset)
            dst.seek(offset)
            while length:
                data = src.read(min(length, 8 << 20))
                if not data:
                    break
                dst.write(data)
                length -= len(data)


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == 'make':
        make(sys.argv[2], int(sys.argv[3]) << 30)
    elif len(sys.argv) == 4 and sys.argv[1] == 'copy':
        copy(sys.argv[2], sys.argv[3])
    else:
        raise SystemExit(__doc__)
