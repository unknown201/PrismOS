"""A ZFS dataset mounted writable as a share, in local snapshot QEMU, and real OpenZFS's
opinion of what PrismOS wrote.

    python tools/test_zfs_mount_rw.py [cut] [off] [load] [metal]     (cut and off unless said)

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

`metal` is the same on a machine shaped like the one the pool lives in, with nothing a
hypervisor gives: the system on a SATA disk, an Intel network card, one pool disk on a
USB root port and the other behind a hub, and the write list not passed in from outside
but set by the owner at the console (`svc host set zfs-writable`, kept in the host record
on the boot partition) and in force after a restart. It then goes through what such a
machine lives through: a reset with the pool in use (PrismOS takes its own pool again,
writable), a pool disk that drops off the bus in the middle of a write and comes back, a
restart (the pool is handed back and taken again), and being turned off, after which
OpenZFS imports the pool unforced. It runs without an accelerator (under WHPX a guest
reset does not come back).

Never touches a real disk: the pool is two image files. Needs `cargo xtask build` (with
out/linux/busybox present) and the OpenZFS VM image (`python tools/zfs_vm.py --install`).
"""
import hashlib
import json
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
VM = OUT / 'zfs-vm'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL = 14975 + PORTS
QMP = 14976 + PORTS
POOL = str(ROOT / 'target' / 'debug' / 'examples' / 'pool.exe')


def reader(disks, *command):
    """Our own reader on the image files (never the writer: this only reads)."""
    return subprocess.run([POOL, 'file', ','.join(str(d) for d in disks), *command], capture_output=True, text=True)


def main(mode):
    metal = mode in ('metal', 'swap', 'takeover')
    clean = mode in ('off', 'metal', 'takeover')
    how = {'off': 'turned off', 'cut': 'power cut', 'load': 'load, then a power cut in the middle of a write', 'metal': 'as on the metal', 'swap': 'a pool disk swapped for another',
           'takeover': 'a pool left in use by a host that is gone'}[mode]
    extra = []
    word = []
    disks = [OUT / 'zfs-mount-rw0.img', OUT / 'zfs-mount-rw1.img']
    for n, disk in enumerate(disks):
        shutil.copyfile(VM / f'base{n}.img', disk)
    subprocess.run(['cargo', 'build', '-q', '-p', 'prism-zfs', '--examples'], cwd=ROOT, check=True)
    guid = re.search(r'guid (\d+)', reader(disks, 'datasets').stdout)[1]
    # A file in the pool's other dataset (put there by our writer on the host; the base
    # pool's is empty), to be read beside the dataset that is written.
    beside = os.urandom(300000)
    (OUT / 'zfs-mount-rw-beside.bin').write_bytes(beside)
    put = subprocess.run([POOL.replace('pool.exe', 'rw.exe'), ','.join(str(d) for d in disks), 'mkdir', 'backup', '', 'docs', 'then', 'put', 'backup', 'docs', 'beside.bin', str(OUT / 'zfs-mount-rw-beside.bin'),
                          # (Mode takeover: the host that wrote this never handed the pool back.)
                          *(['then', 'leave-open'] if mode == 'takeover' else [])], capture_output=True, text=True)
    assert put.returncode == 0, put.stdout + put.stderr
    if mode == 'takeover':
        # The word that the host is gone, as the test machines get it: from the
        # hypervisor, for the pool as its labels say it is (host "prismos": the writer
        # above; its newest transaction group). On a machine an admin says it in the web
        # interface (tools/test_zfs_takeover.py); the host record no longer holds it.
        left = re.search(r'at txg (\d+)', reader(disks, 'datasets').stdout)[1]
        word = ['-fw_cfg', f'name=opt/prism/zfs-takeover,string={guid}@prismos/{left}']
    varsfile = OUT / 'ovmf-vars-zfsmountrw.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '2048', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' and not metal else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none',
            '-device', 'qemu-xhci,id=xhci', *word]
    if metal:
        # No virtio device, and no word from a hypervisor about the pool. (The key of
        # PrismOS's own store still comes from outside here: the machine unlocking itself
        # is another piece of work.)
        args += ['-device', 'ide-hd,drive=disk0,bus=ide.2,bootindex=0', '-netdev', 'user,id=net0', '-device', 'e1000e,netdev=net0',
                 '-qmp', f'tcp:127.0.0.1:{QMP},server=on,wait=off', '-device', 'usb-hub,bus=xhci.0,port=2']
        for i, d in enumerate(disks):
            # (A -blockdev stays when its USB disk is unplugged.)
            args += ['-blockdev', f'driver=raw,node-name=pool{i},file.driver=file,file.filename={d}',
                     '-device', f'usb-storage,drive=pool{i},bus=xhci.0,id=pooldisk{i},port={["1", "2.3"][i]}']
        # Another disk of the same make and size, with a label of the same pool: the
        # pool's other disk as it once was (mode swap puts it where disk 0 was).
        other = OUT / 'zfs-mount-rw-other.img'
        shutil.copyfile(VM / 'base1.img', other)
        args += ['-blockdev', f'driver=raw,node-name=other0,file.driver=file,file.filename={other}']
    else:
        args += ['-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0', '-no-reboot',
                 # The owner's word: this pool, and no other disk, may be written.
                 '-fw_cfg', f'name=opt/prism/zfs-writable,string={guid}']
        for i, d in enumerate(disks):
            args += ['-drive', f'if=none,id=pool{i},format=raw,file={d}', '-device', f'usb-storage,drive=pool{i},bus=xhci.0']
    sums = {}
    with open(OUT / 'zfs-mount-rw-serial.log', 'wb') as log:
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

            def monitor(command, **arguments):
                qmp.write(json.dumps({'execute': command, 'arguments': arguments}) + '\n')
                qmp.flush()
                while True:
                    answer = json.loads(qmp.readline())
                    if 'return' in answer or 'error' in answer:
                        assert 'return' in answer, answer
                        return answer

            def bytes_of(path):
                # (The console's prompt comes before the number or after it, as the two race.)
                return int(re.findall(r'^(?:prism> )?([0-9]+)\s*$', run(f'stat -c %s /pool/{path}'), re.M)[-1])

            def declare(rw=True):
                said = shell('share define zpool //zfs/tank:skydrive folder code folder many folder photos rw')
                said += shell('policy allow use share:zpool to svc:zfs-write')
                said += shell('policy allow write share:zpool to svc:zfs-write')
                # The pool's other dataset, for reading only.
                said += shell('share define zback //zfs/tank:backup folder docs')
                said += shell('policy allow use share:zback to svc:zfs-write')
                # (The pool is mounted when its share is declared or first used.)
                said += shell('run zfs-write ls /pool/photos', rb'procd: [^ ]+ zfs-write exited', 180)
                assert ('dataset "skydrive" mounted for reading and writing' in said) == rw and (rw or 'dataset "skydrive" mounted read-only' in said), 'the pool is not mounted ' + ('writable' if rw else 'read-only') + ':\n' + said[-2500:]
                return said

            def booted(listed=True):
                boot = until(rb'prism> ', 400 if metal else 120)
                # The node's own workloads start after the prompt; let their lines pass.
                until(rb'no such marker', 8, need=False)
                assert ('is on the write list' in boot) == listed, 'the block service ' + ('did not list the pool' if listed else 'listed a pool nobody named') + ' for writing:\n' + boot[-1500:]
                return boot

            if metal:
                qmp = socket.create_connection(('127.0.0.1', QMP), 5).makefile('rw')
                qmp.readline()
                monitor('qmp_capabilities')
                boot = booted(listed=False)
                assert 'blkd: ahci port' in boot and re.search('usb port [0-9]+[.]3 ', boot) and 'a PrismOS disk' in boot, 'not the machine asked for:\n' + boot[-2500:]
                written = shell(f'svc host set zfs-writable {guid}')
                assert 'in the host record' in written, written[-600:]
                serial.sendall(b'svc reboot' + bytes([13]))
                print('zfs-mount-rw (as on the metal): the owner named the pool at the console; restarting', flush=True)
            boot = booted()
            if mode == 'takeover':
                # The pool is in use by another host (the labels say so). The hypervisor
                # says that host is gone, for the pool as it is: taken at its first mount,
                # after the share service watched it stay quiet. (That it is read-only
                # without the word, and every refusal: tools/test_zfs_takeover.py.)
                assert 'on the hypervisor\'s word' in boot, boot[-2500:]
                refused = shell(f'svc host set zfs-takeover {guid}')
                assert 'is not kept in the host record' in refused, refused[-600:]
                said = declare()
                assert 'it is taken over, on the owner\'s word' in said and 'the pool is this machine\'s' in said, said[-2500:]
                print('zfs-mount-rw (a pool left in use by a host that is gone): taken over at its first mount on the hypervisor\'s word, once', flush=True)
            else:
                declare()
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
            size = bytes_of('photos/2024/random.bin')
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
            if mode == 'swap':
                # A pool disk goes off the bus in the middle of a write, and what comes
                # back in its place is another disk of the same make and size (two alike
                # in one enclosure, put back the other way round). The USB layer cannot
                # tell them apart; the block service reads the label before anything is
                # written, takes the disk off the write list, and the write fails. Not
                # one byte reaches the other disk.
                time.sleep(8)
                before = hashlib.sha256(other.read_bytes()).hexdigest()
                serial.sendall(b'run zfs-write dd if=/dev/urandom of=/pool/photos/ours-swapped.bin bs=1048576 count=24' + bytes([13]))
                until(rb'started zfs-write', 60)
                time.sleep(1)
                monitor('device_del', id='pooldisk0')
                text = until(rb'stopped answering', 120)
                time.sleep(3)
                monitor('device_add', driver='usb-storage', drive='other0', bus='xhci.0', id='pooldisk0', port='1')
                text += until(rb'came back as another disk.*it is off the write list', 180)
                # (The mount goes on failing its commits; the machine is then stopped dead.)
                until(rb'no such marker', 20, need=False)
                process.kill()
                process.wait()
                assert hashlib.sha256(other.read_bytes()).hexdigest() == before, 'the disk that took the pool disk\'s place was written'
                print('zfs-mount-rw (a pool disk swapped for another): the disk that came back in a pool disk\'s place was told apart by its label and not written; the write failed', flush=True)
            if mode == 'metal':
                def same(when):
                    for path, digest in sums.items():
                        assert checksum(path) == digest, f'{when}, {path} reads differently'

                # A reset with the pool in use: nothing handed it back. It is still marked
                # as PrismOS's, and PrismOS takes its own pool again.
                time.sleep(8)
                monitor('system_reset')
                booted()
                declare()
                same('after a reset')
                run('cp /pool/code/text.log /pool/code/ours-after-reset.log')
                sums['code/ours-after-reset.log'] = checksum('code/ours-after-reset.log')
                assert sums['code/ours-after-reset.log'] == original['code/text.log']
                print('zfs-mount-rw (as on the metal): after a reset with the pool in use, PrismOS takes its pool again, finds what it wrote and writes on', flush=True)
                # A pool disk drops off the bus while a file is being written, and is back
                # some seconds later: the write that met the gap waits and completes.
                serial.sendall(b'run zfs-write dd if=/dev/urandom of=/pool/photos/ours-dropout.bin bs=1048576 count=24' + bytes([13]))
                until(rb'started zfs-write', 60)
                time.sleep(1)
                monitor('device_del', id='pooldisk0')
                gone = time.monotonic()
                # (The program may be done before its bytes are committed: the commit is
                # what meets the gap.)
                text = until(rb'stopped answering', 120, need=False)
                assert 'stopped answering' in text, 'no write met the missing disk:\n' + text[-2000:]
                # While the pool's disk is waited for, the block service answers for the
                # machine's own disk: a rule is written to the store (it used to wait with
                # everything else until the disk was back, or a minute).
                serial.sendall(b'policy allow use share:zback to svc:zfs-check' + bytes([13]))
                text += until(rb'rule added', 30)
                served = time.monotonic() - gone
                assert 'is back' not in text, text[-2000:]
                time.sleep(max(0, 9 - served))
                monitor('device_add', driver='usb-storage', drive='pool0', bus='xhci.0', id='pooldisk0', port='1')
                if not re.search(r'procd: \S+ zfs-write exited', text):
                    text += until(rb'procd: \S+ zfs-write exited', 900)
                if 'is back' not in text:
                    text += until(rb'is back; the command is given again', 120)
                time.sleep(8)
                assert not re.search(r'rror|cannot', text.split('started zfs-write', 1)[-1].rsplit('procd:', 1)[0]), text[-2000:]
                shell('')
                assert bytes_of('photos/ours-dropout.bin') == 24 << 20
                sums['photos/ours-dropout.bin'] = checksum('photos/ours-dropout.bin')
                print(f'zfs-mount-rw (as on the metal): a pool disk was gone from the bus for 9 s in the middle of a write; the write waited and completed, and the store was written meanwhile ({served:.0f} s after the disk went)', flush=True)
                # A restart: the pool is handed back first, and taken again.
                serial.sendall(b'svc reboot' + bytes([13]))
                until(rb'ZFS pool\(s\) handed back', 120)
                booted()
                declare()
                same('after a restart')
                run('cp /pool/code/text.log /pool/code/ours-after-restart.log')
                sums['code/ours-after-restart.log'] = checksum('code/ours-after-restart.log')
                print('zfs-mount-rw (as on the metal): a restart hands the pool back and takes it again', flush=True)
            if mode == 'cut':
                # The power goes once the last change has had its commit: what is younger than
                # the commit interval may be lost to a power cut, as on OpenZFS without fsync.
                time.sleep(8)
            if clean:
                # Turned off as its owner would: the pool is committed and handed back first.
                text = shell('svc poweroff', rb'ZFS pool\(s\) handed back', 120)
                assert 'committed and handed back' in text, text[-800:]
                process.wait(120)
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
    # The machine held the pool in its node's own name, with an id made from it (FNV-1a).
    held = re.search(r'is held as host "(prism-[0-9a-f]+)" [(]id ([0-9a-f]{8})[)]', (OUT / 'zfs-mount-rw-serial.log').read_text(errors='replace'))
    assert held, 'the share service did not say in whose name it holds the pool'
    node, hostid = held[1], 0x811c9dc5
    for byte in node.encode():
        hostid = ((hostid ^ byte) * 0x01000193) & 0xffffffff
    assert hostid == int(held[2], 16) and hostid != 0x50726973, held[0]
    # After a power cut the pool is still marked as PrismOS's: refused, then forced. Turned
    # off, it was handed back: OpenZFS imports it as any exported pool.
    importing = ['zpool import -d /dev/loop0 -d /dev/loop1 tank'] if clean else [
        f"! zpool import -d /dev/loop0 -d /dev/loop1 tank 2>/tmp/refused; grep -q 'another system' /tmp/refused && grep -q hostid={hostid:x} /tmp/refused; r=$?; cat /tmp/refused; [ $r = 0 ]",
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
