"""A ZFS dataset mounted writable as a share, in local snapshot QEMU, and real OpenZFS's
opinion of what PrismOS wrote.

    python tools/test_zfs_mount_rw.py [cut] [off] [load]     (cut and off unless said)

Copies of the base test pool (out/zfs-vm/base0.img, base1.img: made by real OpenZFS,
tools/fixtures/zfs-base.sh) are attached as USB disks beside the virtio system disk. The
host puts the pool on the block service's write list (QEMU `-fw_cfg
name=opt/prism/zfs-writable`, the pool's GUID: without that word the block service
refuses every write to a disk that is not PrismOS's, which tools/test_zfs_mount.py
checks). The share is declared writable; a Linux program (busybox, linux/zfs-write)
copies, makes, renames, cuts and removes files through the share service, which commits
them with crates/prism-zfs. The VM is then stopped dead, and OpenZFS in its own VM
(tools/zfs_vm.py) judges the disks: refuses them as in use by another system, imports
them when forced, finds every file as PrismOS left it, scrubs clean, writes on top, and
zdb finds no leak.

Never touches a real disk: the pool is two image files. Needs `cargo xtask build` (with
out/linux/busybox present) and the OpenZFS VM image (`python tools/zfs_vm.py --install`).
"""
import hashlib
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
VM = OUT / 'zfs-vm'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL = 14975 + PORTS
POOL = str(ROOT / 'target' / 'debug' / 'examples' / 'pool.exe')


def reader(disks, *command):
    """Our own reader on the image files (never the writer: this only reads)."""
    return subprocess.run([POOL, 'file', ','.join(str(d) for d in disks), *command], capture_output=True, text=True)


def main(mode):
    clean = mode == 'off'
    how = {'off': 'turned off', 'cut': 'power cut', 'load': 'load, then a power cut in the middle of a write'}[mode]
    extra = []
    disks = [OUT / 'zfs-mount-rw0.img', OUT / 'zfs-mount-rw1.img']
    for n, disk in enumerate(disks):
        shutil.copyfile(VM / f'base{n}.img', disk)
    subprocess.run(['cargo', 'build', '-q', '-p', 'prism-zfs', '--examples'], cwd=ROOT, check=True)
    guid = re.search(r'guid (\d+)', reader(disks, 'datasets').stdout)[1]
    # A file in the pool's other dataset (put there by our writer on the host; the base
    # pool's is empty), to be read beside the dataset that is written.
    beside = os.urandom(300000)
    (OUT / 'zfs-mount-rw-beside.bin').write_bytes(beside)
    put = subprocess.run([POOL.replace('pool.exe', 'rw.exe'), ','.join(str(d) for d in disks), 'mkdir', 'backup', '', 'docs', 'then', 'put', 'backup', 'docs', 'beside.bin', str(OUT / 'zfs-mount-rw-beside.bin')], capture_output=True, text=True)
    assert put.returncode == 0, put.stdout + put.stderr
    varsfile = OUT / 'ovmf-vars-zfsmountrw.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '2048', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            # The owner's word: this pool, and no other disk, may be written.
            '-fw_cfg', f'name=opt/prism/zfs-writable,string={guid}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot',
            '-device', 'qemu-xhci,id=xhci']
    for i, d in enumerate(disks):
        args += ['-drive', f'if=none,id=pool{i},format=raw,file={d}', '-device', f'usb-storage,drive=pool{i},bus=xhci.0']
    sums = {}
    with open(OUT / 'zfs-mount-rw-serial.log', 'wb') as log:
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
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

            def run(command, timeout=180, ok=True):
                text = shell('run zfs-write ' + command, rb'procd: \S+ zfs-write exited', timeout)
                out = text.split('started zfs-write', 1)[-1].rsplit('procd:', 1)[0]
                if ok:
                    assert not re.search(r'Read-only|denied|rror|No such|cannot|not permitted', out), f'{command}: {out.strip()[-600:]}'
                return out

            def checksum(path):
                got = re.search(r'\b([0-9a-f]{64})\b', run(f'sha256sum /pool/{path}'))
                assert got, path
                return got[1]

            boot = until(rb'prism> ', 120)
            assert 'is on the write list' in boot, 'the block service did not list the pool for writing:\n' + boot[-1500:]
            shell('share define zpool //zfs/tank:skydrive folder code folder many folder photos rw', rb'zpool: //')
            shell('policy allow use share:zpool to svc:zfs-write', rb'rule added')
            shell('policy allow write share:zpool to svc:zfs-write', rb'rule added|prism> ')
            # The pool's other dataset, for reading only.
            shell('share define zback //zfs/tank:backup folder docs', rb'zback: //')
            shell('policy allow use share:zback to svc:zfs-write', rb'rule added')
            original = {p: checksum(p) for p in ['code/text.log', 'photos/2024/random.bin', 'many/file-with-a-long-enough-name-5.txt']}
            # Copies (a read and a write of the same pool), a folder, a rename, a cut, removals.
            run('cp /pool/code/text.log /pool/code/ours-copy.log')
            run('mkdir /pool/photos/ours-dir')
            def available():
                # statfs: blocks available to the caller, and the block size.
                got = re.search('([0-9]+)_([0-9]+)', run('stat -f -c %a_%S /pool/photos'))
                assert got, 'statfs says nothing of the mount'
                return int(got[1]) * int(got[2]) // 1024
            before = available()
            run('cp /pool/photos/2024/random.bin /pool/photos/ours-dir/copy.bin')
            size = int(run('stat -c %s /pool/photos/2024/random.bin').split('prism> ')[-1].split()[0])
            # (What is free is taken again at each commit: changes are committed within
            # five seconds, as OpenZFS's transaction groups are.)
            time.sleep(7)
            used = before - available()
            # What cannot be compressed takes its size from what is free (and a little more).
            assert size // 1024 <= used <= size // 1024 * 5 // 4 + 256, f'a {size} byte file took {used} KiB of the free space'
            run('mv /pool/photos/ours-dir/copy.bin /pool/photos/ours-dir/renamed.bin')
            run('cp /pool/code/text.log /pool/code/ours-cut.log')
            run('truncate -s 300000 /pool/code/ours-cut.log')
            run('rm /pool/photos/small.bin')
            run('cp /pool/many/file-with-a-long-enough-name-5.txt /pool/many/ours-in-a-large-folder.txt')
            run('rm /pool/many/file-with-a-long-enough-name-7.txt')
            run('dd if=/dev/zero of=/pool/photos/ours-zeros.bin bs=1024 count=3000')
            run('mkdir /pool/photos/ours-gone')
            run('rmdir /pool/photos/ours-gone')
            # What PrismOS itself reads back, before anything else sees the pool.
            sums = {p: checksum(p) for p in ['code/ours-copy.log', 'photos/ours-dir/renamed.bin', 'code/ours-cut.log', 'many/ours-in-a-large-folder.txt', 'photos/ours-zeros.bin']}
            assert sums['code/ours-copy.log'] == original['code/text.log'], 'the copy reads differently from its source'
            assert sums['photos/ours-dir/renamed.bin'] == original['photos/2024/random.bin']
            assert sums['many/ours-in-a-large-folder.txt'] == original['many/file-with-a-long-enough-name-5.txt']
            assert sums['code/ours-cut.log'] == hashlib.sha256((b'a line of text that compresses very well indeed\n' * 200000)[:300000]).hexdigest()
            assert sums['photos/ours-zeros.bin'] == hashlib.sha256(bytes(3000 * 1024)).hexdigest()
            listing = run('ls -la /pool/photos /pool/photos/ours-dir')
            assert 'renamed.bin' in listing and 'small.bin' not in listing and 'ours-gone' not in listing and 'copy.bin' not in listing, listing
            gone = run('ls /pool/many/file-with-a-long-enough-name-7.txt', ok=False)
            assert 'No such file' in gone, gone
            # The other dataset, after all that was written beside it: read right, not written.
            got = re.search(r'\b([0-9a-f]{64})\b', run('sha256sum /back/beside.bin'))
            assert got and got[1] == hashlib.sha256(beside).hexdigest(), 'the dataset beside the written one reads wrong'
            refused = run('cp /back/beside.bin /back/ours.bin', ok=False)
            assert 'Read-only' in refused, refused
            print(f'zfs-mount-rw ({how}): PrismOS copied, renamed, cut and removed files on the pool, reads them back right, says what is free, and reads (only) the dataset beside it', flush=True)
            if mode == 'load':
                # A folder of 3000 files copied (a commit at each file made and each one
                # closed: thousands of transaction groups), a large file that cannot be
                # compressed, and then the power goes while another is being written.
                started = time.monotonic()
                run('cp -r /pool/many /pool/photos/many-copy', timeout=3000)
                print(f'zfs-mount-rw ({how}): 3000 files copied in {time.monotonic() - started:.0f} s', flush=True)
                started = time.monotonic()
                run('dd if=/dev/urandom of=/pool/photos/big.bin bs=1048576 count=120', timeout=1500)
                print(f'zfs-mount-rw ({how}): 120 MiB written in {time.monotonic() - started:.0f} s', flush=True)
                sums['photos/big.bin'] = checksum('photos/big.bin')
                serial.sendall(b'run zfs-write dd if=/dev/urandom of=/pool/photos/cut.bin bs=1048576 count=120' + bytes([13]))
                until(rb'started zfs-write', 60)
                time.sleep(8)
                extra = ['cd /tank/skydrive && [ $(ls photos/many-copy | wc -l) -eq 3000 ] && diff -r many photos/many-copy',
                         'cd /tank/skydrive && { [ ! -e photos/cut.bin ] || { [ $(stat -c %s photos/cut.bin) -le 125829120 ] && cat photos/cut.bin > /dev/null; }; }; ls -la photos | grep -c cut.bin; true']
            if mode == 'cut':
                # The power goes once the last change has had its commit: what is younger than
                # the commit interval may be lost to a power cut, as on OpenZFS without fsync.
                time.sleep(8)
            if clean:
                # Turned off as its owner would: the pool is committed and handed back first.
                text = shell('svc poweroff', rb'ZFS pool\(s\) handed back', 60)
                assert 'committed and handed back' in text, text[-800:]
                process.wait(60)
        except BaseException:
            try: until(rb'no such marker', 4, need=False)
            except Exception: pass
            raise
        finally:
            # (Else) stopped dead: the pool is left as a power cut would leave it.
            process.kill()
            process.wait()
    # Our own checker (read-only) on what is on the disks now.
    ours = reader(disks, 'check', 'data')
    assert ours.returncode == 0 and 'accounting:' not in ours.stdout and 'sound' in ours.stdout, ours.stdout[-3000:]
    print('zfs-mount-rw: our checker finds the pool sound' + (' and exported' if clean else ''), flush=True)
    # OpenZFS's opinion.
    expect = ' && '.join(f"echo '{digest}  /tank/skydrive/{path}' | sha256sum -c >/dev/null" for path, digest in sums.items())
    zdb = ("t=0; while [ $t -lt 6 ]; do zdb -e -p /dev/loop0 -p /dev/loop1 -bcc tank > /tmp/zdb.txt 2>&1; [ $? -lt 128 ] && break; t=$((t+1)); done; grep -q 'No leaks' /tmp/zdb.txt && "
           "! grep -i 'mismatch\\|leaked space\\|assert\\|checksum error\\|unreachable' /tmp/zdb.txt || { tail -30 /tmp/zdb.txt; false; }")
    # After a power cut the pool is still marked as PrismOS's: refused, then forced. Turned
    # off, it was handed back: OpenZFS imports it as any exported pool.
    importing = ['zpool import -d /dev/loop0 -d /dev/loop1 tank'] if clean else [
        "! zpool import -d /dev/loop0 -d /dev/loop1 tank 2>/tmp/refused; grep -q 'another system' /tmp/refused && grep -q hostid=50726973 /tmp/refused",
        'zpool import -f -d /dev/loop0 -d /dev/loop1 tank']
    commands = ['zgenhostid -f 0a0b0c0d', zdb, *importing, expect, *extra,
                'cd /tank/skydrive && [ ! -e photos/small.bin ] && [ ! -e photos/ours-gone ] && [ ! -e many/file-with-a-long-enough-name-7.txt ] && [ $(ls many | wc -l) -eq 3000 ] && [ $(stat -c %s code/ours-cut.log) -eq 300000 ]',
                "cd /tank/skydrive && [ \"$(stat -c '%a %u %g' code/ours-copy.log)\" = '644 1000 1000' ] && [ \"$(stat -c '%a %u %g %h' photos/ours-dir)\" = '755 0 0 2' ]",
                "[ $(zfs userspace -H -p -n -o objused tank/skydrive | awk '{s+=$1} END {print s}') -eq $(find /tank/skydrive -exec stat -c %i {} + | sort -u | wc -l) ]",
                "zpool scrub -w tank && zpool status tank | grep -q 'errors: No known data errors' && ! zpool status tank | grep -q 'repaired [1-9]'",
                'cd /tank/skydrive && dd if=/dev/urandom of=by-openzfs.bin bs=1k count=900 status=none && rm -r photos/ours-dir && echo more >> code/ours-copy.log && sync && zpool sync tank',
                "zpool scrub -w tank && zpool status tank | grep -q 'errors: No known data errors'", 'zpool export tank', zdb]
    args = [sys.executable, str(ROOT / 'tools' / 'zfs_vm.py'), '--log', str(VM / 'mount-rw-console.log'), '--disk', str(disks[0]), '--disk', str(disks[1]), '--'] + commands
    done = subprocess.run(args, capture_output=True, text=True)
    (OUT / 'zfs-mount-rw-judge.log').write_text(done.stdout + done.stderr)
    if done.returncode != 0:
        lines = done.stdout.splitlines()
        for at, line in enumerate(lines):
            if line.startswith('[') and line != '[0]':
                start = max(k for k in range(at) if lines[k].startswith('$ '))
                print('\n'.join(lines[start:at + 1])[-3000:])
        raise SystemExit('zfs-mount-rw: OpenZFS does not accept what PrismOS wrote')
    print(f'zfs-mount-rw ({how}): OpenZFS ' + ('imports the pool unforced' if clean else 'refuses the pool as in use by another system, imports it when forced') + ', finds every file as PrismOS left it, scrubs clean and writes on top', flush=True)


if __name__ == '__main__':
    for mode in (['cut', 'off'] if len(sys.argv) < 2 else sys.argv[1:]):
        main(mode)
    print('zfs-mount-rw: OK')
