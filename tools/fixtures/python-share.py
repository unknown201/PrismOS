"""A remote share through sharefsd: list it, read a file, and write, read back, rename and
delete inside the scratch directory. The share is mounted by the share-check manifest
(`/mnt/skydrive=share://<server>/skydrive`).

    python -S -B /share.py [MOUNT] [READ_FILE]
"""
import os
import sys
import time

mount = sys.argv[1] if len(sys.argv) > 1 else '/mnt/skydrive'
sample = sys.argv[2] if len(sys.argv) > 2 else 'config/frigate/config.yaml'

names = sorted(os.listdir(mount))
assert names, 'empty share listing'
print('python-share: %d entries at the root, first %s' % (len(names), names[:5]), flush=True)
st = os.stat(mount)
assert os.path.isdir(mount) and (st.st_mode & 0o170000) == 0o040000

path = os.path.join(mount, sample)
with open(path, 'rb') as f:
    head = f.read(200)
    size = os.fstat(f.fileno()).st_size
    f.seek(max(size - 100, 0))
    tail = f.read()
assert head and tail, 'empty sample file'
assert os.path.getsize(path) == size
print('python-share: read %s (%d bytes): %r...' % (sample, size, head[:40]), flush=True)

# Reads outside the scratch directory are the only access the share allows.
try:
    open(os.path.join(mount, 'prismos-share-check-should-fail'), 'wb').close()
    raise AssertionError('a write outside the scratch directory was allowed')
except OSError as exc:
    assert exc.errno == 30, exc  # EROFS
print('python-share: write outside the scratch directory refused OK', flush=True)

scratch = os.path.join(mount, 'prismos-scratch')
os.makedirs(scratch, exist_ok=True)
stamp = '%d' % int(time.time())
name = os.path.join(scratch, 'share-check-%s.txt' % stamp)
payload = (('line %d\n' % i) for i in range(20000))
data = ''.join(payload).encode()
with open(name, 'wb') as f:
    f.write(data)
assert os.path.getsize(name) == len(data)
with open(name, 'rb') as f:
    back = f.read()
assert back == data, 'read back %d of %d bytes' % (len(back), len(data))
with open(name, 'r+b') as f:
    f.truncate(10)
assert os.path.getsize(name) == 10
renamed = name + '.renamed'
os.rename(name, renamed)
assert os.path.basename(renamed) in os.listdir(scratch)
os.unlink(renamed)
assert os.path.basename(renamed) not in os.listdir(scratch)
sub = os.path.join(scratch, 'dir-%s' % stamp)
os.mkdir(sub)
assert os.path.isdir(sub)
os.rmdir(sub)
print('python-probe: SMB share list, read and scratch write OK', flush=True)
