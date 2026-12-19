"""A ZFS dataset mounted read-only as a share, in local snapshot QEMU: the pool's disks are
USB disks beside the virtio system disk; a Linux program lists a folder and checksums
files through the share service, which reads the pool in place (crates/prism-zfs).

    python tools/test_zfs_mount.py <folder>

<folder> holds the pool's disks as vdev0.img, vdev1.img, ... (raw, or .qcow2; attached writable, and
required to be byte-identical afterwards), `pool.txt` with one line `<pool>:<dataset>
<folder> <folder>...` (what to define the share as), and `expected.sha256` (sha256sum
lines for files under those folders, relative to the dataset). The base test pool is made
by real OpenZFS (tools/zfs_vm.py with tools/fixtures/zfs-base.sh). Never deploys; needs
`cargo xtask build`.
"""
import hashlib
import os
import re
import shutil
import socket
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL = 14955 + PORTS


def digest(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def main():
    folder = Path(sys.argv[1]).resolve()
    disks = sorted(list(folder.glob('vdev*.qcow2')) + list(folder.glob('vdev*.img')))
    target, *folders = (folder / 'pool.txt').read_text().split()
    expected = [l.split(None, 1) for l in (folder / 'expected.sha256').read_text().splitlines() if l.strip()]
    before = [digest(d) for d in disks]
    varsfile = OUT / 'ovmf-vars-zfsmount.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '2048', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot',
            '-device', 'qemu-xhci,id=xhci']
    for i, d in enumerate(disks):
        args += ['-drive', f'if=none,id=pool{i},format={'qcow2' if d.suffix == '.qcow2' else 'raw'},file={d}', '-device', f'usb-storage,drive=pool{i},bus=xhci.0']
    with open(OUT / 'zfs-mount-serial.log', 'wb') as log:
        process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        try:
            serial, deadline = None, time.monotonic() + 30
            while serial is None:
                try:
                    serial = socket.create_connection(('127.0.0.1', SERIAL), 1)
                    serial.settimeout(.2)
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline: raise
                    time.sleep(.1)

            def until(marker, timeout=30, need=True):
                data, deadline = b'', time.monotonic() + timeout
                while not re.search(marker, data) and time.monotonic() < deadline:
                    try:
                        chunk = serial.recv(65536)
                        if not chunk: raise RuntimeError('QEMU serial closed')
                        data += chunk
                        log.write(chunk); log.flush()
                    except socket.timeout:
                        pass
                text = data.decode(errors='replace')
                assert re.search(marker, data) or not need, text[-3000:]
                return text

            def shell(line, marker=rb'prism> ', timeout=30, need=True):
                serial.sendall(line.encode() + bytes([13]))
                return until(marker, timeout, need)

            def run(command, timeout=120):
                text = shell('run zfs-check ' + command, rb'procd: \S+ zfs-check exited', timeout)
                return text.split('started zfs-check', 1)[-1].rsplit('procd:', 1)[0]

            until(rb'prism> ', 120)
            shell(f'share define zpool //zfs/{target} ' + ' '.join('folder ' + f for f in folders), rb'zpool: //')
            shell('policy allow use share:zpool to svc:zfs-check', rb'rule added')
            listing = run(f'ls -la /pool/{folders[0]}')
            print(listing.strip()[-1200:], flush=True)
            assert 'No such file' not in listing and 'denied' not in listing and 'error' not in listing.lower(), listing
            for want, path in expected:
                path = path.strip().lstrip('*')
                if not any(path.startswith(f + '/') for f in folders): continue
                out = run(f'sha256sum /pool/{path}')
                got = re.search(r'\b([0-9a-f]{64})\b', out)
                assert got and got[1] == want, f'{path}: expected {want}, read {out.strip()[-200:]}'
                print(f'zfs-mount: {path}: checksum equal to the pool host\'s', flush=True)
            # A folder of thousands of entries (a fat ZAP) lists whole, when the pool has one.
            if 'many' in folders:
                names = set(re.findall(r'file-with-a-long-enough-name-\d+\.txt', run('ls /pool/many', 300)))
                assert len(names) == 3000, f'{len(names)} of 3000 entries listed'
                print('zfs-mount: a folder of 3000 entries lists whole', flush=True)
            # Free space is the pool's (not zero, which programs take for a full disk).
            out = run(f"stat -f -c space,%S,%b,%f,%a /pool/{folders[0]}")
            figures = re.search(r'space,(\d+),(\d+),(\d+),(\d+)', out)
            assert figures, out
            unit, total, free, available = (int(figures[i]) for i in range(1, 5))
            assert 0 < available <= free < total, out
            print(f'zfs-mount: statfs: {total * unit >> 20} MiB in the pool, {free * unit >> 20} free, {available * unit >> 20} available', flush=True)
            # Nothing there can be changed.
            out = run(f'touch /pool/{folders[0]}/prismos-was-here')
            assert 'Read-only' in out or 'denied' in out or 'rror' in out, out
            print('zfs-mount: a write is refused')
        except BaseException:
            try: until(rb'no such marker', 4, need=False)
            except Exception: pass
            raise
        finally:
            process.kill()
            process.wait()
    after = [digest(d) for d in disks]
    assert before == after, 'a pool disk image changed'
    print('zfs-mount: the pool\'s disks are byte-identical afterwards')
    print('zfs-mount: OK')


if __name__ == '__main__':
    main()
