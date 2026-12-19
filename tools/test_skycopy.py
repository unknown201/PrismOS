"""Rehearsal of the copy of the host's data into PrismOS's store (roadmap Section 6):
rsync as a PrismOS workload (linux/skycopy) reading a declared SMB share and writing the
store, against tools/smb_server.py on this machine. Local snapshot QEMU; never deploys.

    python tools/build_alpine_service.py skycopy
    cargo xtask build
    cargo xtask probe-boot --service skycopy
    python tools/test_skycopy.py [--mib 1024] [--small 3000]

A mixed tree is made (large files, thousands of small ones, awkward names, empty files and
folders), copied folder by folder, one copy stopped part-way and run again, and then every
file is compared by checksum on both sides. Prints rates and what the store's metadata took.
"""
import argparse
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
SERIAL = 14855 + PORTS
FOLDERS = ['photos', 'backup', 'faa', 'nvr', 'code', 'config', 'torrent', 'images']


def make_tree(root, mib, small):
    """The source: (files, bytes). Deterministic sizes, random contents."""
    shutil.rmtree(root, ignore_errors=True)
    for f in FOLDERS:
        (root / f).mkdir(parents=True)
    files = total = 0

    def put(path, size):
        nonlocal files, total
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(os.urandom(size))
        files += 1
        total += size
    # One large file (a backup archive), and one a little over a chunk boundary.
    put(root / 'backup/archive.bin', (mib // 2) << 20)
    put(root / 'backup/odd size.bin', (3 << 20) + 12345)
    # Photos: files of one to a few MiB in dated folders, some names that need care.
    left, n = (mib // 2) << 20, 0
    while left > 0:
        size = min(left, (1 << 20) + (n * 7919 % (3 << 20)))
        put(root / f'photos/20{15 + n % 9}-0{1 + n % 9}/IMG_{n:05d}.jpg', size)
        left -= size
        n += 1
    put(root / 'photos/Whistler Jan 13 2019/video (1).mp4', 5 << 20)
    put(root / 'photos/caf\u00e9 \u2014 notes/r\u00e9sum\u00e9.txt', 4000)
    # Code: many small files, the store keeps those up to 3 KiB in its metadata.
    for i in range(small):
        put(root / f'code/project{i % 37}/src/dir{i % 11}/file{i}.rs', (i * 131) % 6000)
    put(root / 'code/empty-file', 0)
    (root / 'code/empty-folder').mkdir()
    put(root / 'config/app/settings.json', 2048)
    return files, total


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--mib', type=int, default=1024, help='MiB of large files in the tree')
    parser.add_argument('--small', type=int, default=3000, help='small files in the tree')
    parser.add_argument('--smp', default='2')
    parser.add_argument('--memory', default='2048')
    options = parser.parse_args()
    sys.path.insert(0, str(ROOT / 'tools'))
    import smb_server
    root = OUT / 'skycopy-src'
    files, total = make_tree(root, options.mib, options.small)
    print(f'skycopy: source tree {files} files, {total >> 20} MiB', flush=True)
    server = smb_server.Server(root, 'bench')
    server.start('127.0.0.1', 14450)
    varsfile = OUT / 'ovmf-vars-skycopy.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', options.memory, '-smp', options.smp, *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot',
            '-drive', f'if=none,id=probe-boot,format=raw,snapshot=on,file={OUT / "service-probe/boot.fat"}',
            '-device', 'ide-hd,drive=probe-boot,bootindex=0']
    # Every Linux program runs in a linuxd instance of its own (the default since the
    # 2026-11-21 design note); PRISM_LINUX_INSTANCE=0: the host's fallback, the node-wide
    # linuxd (fw_cfg opt/prism/linux-instance=0).
    if os.environ.get('PRISM_LINUX_INSTANCE') == '0':
        args += ['-fw_cfg', 'name=opt/prism/linux-instance,string=0']
    # N12: PRISM_LINUX_DECLARED=1 or 0 sets the host's opt/prism/linux-declared (unset: the
    # build's default): Linux programs reach the network and the store only as declared.
    if os.environ.get('PRISM_LINUX_DECLARED') in ('0', '1'):
        args += ['-fw_cfg', f"name=opt/prism/linux-declared,string={os.environ['PRISM_LINUX_DECLARED']}"]
    with open(OUT / 'skycopy-serial.log', 'wb') as log, open(OUT / 'skycopy-qemu.log', 'wb') as errors:
        process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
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

            def run(flags, folder, timeout):
                """One rsync run to its end: what it printed between its start and its exit."""
                text = shell(f'run skycopy {flags} /src/{folder}/ /dst/{folder}/', rb'procd: \S+ skycopy exited', timeout)
                body = text.split('started skycopy', 1)[-1].rsplit('procd:', 1)[0]
                assert 'rsync error' not in body and 'rsync: ' not in body, body[-2000:]
                return body

            def copy(folder, timeout):
                start = time.monotonic()
                body = run('-rt --partial --info=stats1', folder, timeout)
                return int(re.search(r'total size is ([\d,]+) ', body)[1].replace(',', '')), time.monotonic() - start

            until(rb'prism> ', 120)
            shell('share define skydrive //10.0.2.2:14450/bench ' + ' '.join('folder ' + f for f in FOLDERS), rb'skydrive: //')
            shell('policy allow use share:skydrive to svc:skycopy', rb'rule added')
            shell('user limit skycopy store 6000', timeout=10, need=False)
            before = shell('store info', timeout=10)
            # The many small files, then the photos.
            size, took = copy('code', 900)
            print(f'skycopy: code: {size >> 10} KiB in {options.small + 1} files, {took:.0f} s, {(options.small + 1) / took:.0f} files/s', flush=True)
            size, took = copy('photos', 900)
            first_photos = took
            print(f'skycopy: photos: {size >> 20} MiB in {took:.0f} s, {(size >> 20) / took:.1f} MiB/s', flush=True)
            copy('config', 120)
            # The large file, stopped part-way and run again.
            text = shell('run skycopy -rt --partial --info=stats1 /src/backup/ /dst/backup/', rb'procd: (\S+) skycopy started', 30)
            running = re.search(r'procd: (\S+) skycopy started', text)[1]
            time.sleep(2)
            text = shell(f'kill {running}', rb'procd: \S+ skycopy (exited|killed)', 30)
            assert 'total size is' not in text, 'the copy finished before it could be stopped: use a larger --mib'
            time.sleep(2)
            size, took = copy('backup', 900)
            print(f'skycopy: backup, killed after 2 s and run again: {size >> 20} MiB, the second run {took:.0f} s', flush=True)
            # Every file compared by checksum, both sides read whole; nothing may be named.
            differing = []
            noise = ('procd:', 'linuxd:', 'casd:', 'blkd:', 'netd:', 'sched:', 'sharefsd:', 'prism>', 'frames:', 'authd:', '(pid')
            for folder in ('code', 'photos', 'config', 'backup'):
                body = run('-rcn --info=name1', folder, 900)
                differing += [f'{folder}/{l.strip()}' for l in body.splitlines() if l.strip() and not l.strip().endswith('/') and not any(n in l for n in noise)]
            if differing:
                # Why: rsync's itemized reasons for one small folder, and what the store holds there.
                print(run('-rcni', 'config', 120)[-1500:], flush=True)
                print(shell('run busybox ls -la /data/skydrive/config/app /data/skydrive/code', rb'busybox exited', 60, need=False)[-2500:], flush=True)
                print(shell('run busybox sha256sum /data/skydrive/config/app/settings.json', rb'busybox exited', 60, need=False)[-600:], flush=True)
                import hashlib
                print('host sha256', hashlib.sha256((root / 'config/app/settings.json').read_bytes()).hexdigest(), flush=True)
            assert not differing, f'{len(differing)} file(s) differ after the copy: {differing[:10]}'
            # Modification times came along (a photo keeps its date; a second run can skip it).
            os.utime(root / 'config/app/settings.json', (1_500_000_000, 1_500_000_000))
            run('-rt --partial --info=stats1', 'config', 120)
            text = shell('run busybox stat -c mtime=%Y /data/skydrive/config/app/settings.json', rb'procd: \S+ busybox exited', 60)
            kept = int(re.search(r'mtime=(\d+)', text)[1])
            assert kept == 1_500_000_000, f'the copy has modification time {kept}, the source 1500000000'
            # A second copy finds nothing to do.
            size, took = copy('photos', 300)
            assert took < first_photos / 2, f'a second run of photos took {took:.0f} s, the first {first_photos:.0f} s: it copied again'
            print(f'skycopy: every file equal by checksum, times kept; a second run of photos took {took:.0f} s (the first {first_photos:.0f} s)', flush=True)
            after = shell('store info', timeout=10)
            pages = [int(m[1]) if (m := re.search(r'metadata\s+(\d+) of', t)) else 0 for t in (before, after)]
            print(f'skycopy: store metadata {(pages[1] - pages[0]) * 4} KiB for {files} files and {total >> 20} MiB ({(pages[1] - pages[0]) * 4096 / files:.0f} bytes a file overall)', flush=True)
            print(re.search(r'chunks\s+.*', after)[0].strip())
            print('skycopy: OK')
        except BaseException:
            try: until(rb'no such marker', 4, need=False)
            except Exception: pass
            raise
        finally:
            process.kill()
            process.wait()


if __name__ == '__main__':
    main()
