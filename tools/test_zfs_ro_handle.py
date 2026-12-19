"""Review 3, H3 in local snapshot QEMU: a ZFS share held writable by one program, and a
native program granted the same share read-only. The read-only grantee opens a file for
reading and must be refused WRITE, WRITE_FRAME and TRUNCATE through that handle (EBADF);
the writable grantee still writes, before and after.

    python tools/test_zfs_ro_handle.py

Copies of the base test pool (out/zfs-vm/base0.img, base1.img: made by real OpenZFS,
tools/fixtures/zfs-base.sh) are attached as USB disks; the host puts the pool on the write
list (fw_cfg zfs-writable). Never touches a real disk. Needs `cargo xtask build` with
out/linux/busybox present.
"""
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import time

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
VM = OUT / 'zfs-vm'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL = 14985 + PORTS
POOL = str(ROOT / 'target' / 'debug' / 'examples' / 'pool.exe')


def main():
    disks = [OUT / 'zfs-ro-handle0.img', OUT / 'zfs-ro-handle1.img']
    for n, disk in enumerate(disks):
        shutil.copyfile(VM / f'base{n}.img', disk)
    subprocess.run(['cargo', 'build', '-q', '-p', 'prism-zfs', '--examples'], cwd=ROOT, check=True)
    datasets = subprocess.run([POOL, 'file', ','.join(str(d) for d in disks), 'datasets'], capture_output=True, text=True).stdout
    guid = re.search(r'guid (\d+)', datasets)[1]
    varsfile = OUT / 'ovmf-vars-zfsrohandle.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '2048', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-fw_cfg', f'name=opt/prism/zfs-writable,string={guid}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot',
            '-device', 'qemu-xhci,id=xhci']
    for i, d in enumerate(disks):
        args += ['-drive', f'if=none,id=pool{i},format=raw,file={d}', '-device', f'usb-storage,drive=pool{i},bus=xhci.0']
    with open(OUT / 'zfs-ro-handle-serial.log', 'wb') as log:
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

            def until(marker, timeout=30):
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
                assert re.search(marker, data), text[-3000:]
                return text

            def shell(line, marker=rb'prism> ', timeout=30):
                serial.sendall(line.encode() + bytes([13]))
                return until(marker, timeout)

            def write(command):
                text = shell('run zfs-write ' + command, rb'procd: \S+ zfs-write exited', 180)
                out = text.split('started zfs-write', 1)[-1].rsplit('procd:', 1)[0]
                assert not re.search(r'Read-only|denied|rror|No such|cannot|not permitted', out), f'{command}: {out.strip()[-600:]}'

            boot = until(rb'prism> ', 180)
            assert 'is on the write list' in boot, 'the block service did not list the pool for writing:\n' + boot[-1500:]
            # (As tools/test_zfs_mount_rw.py defines them: zfs-write's manifest mounts both.)
            shell('share define zpool //zfs/tank:skydrive folder code folder many folder photos rw', rb'zpool: //')
            shell('share define zback //zfs/tank:backup folder docs', rb'zback: //')
            shell('policy allow use share:zback to svc:zfs-write', rb'rule added')
            shell('policy allow use share:zpool to svc:zfs-write', rb'rule added')
            shell('policy allow write share:zpool to svc:zfs-write', rb'rule added|prism> ')
            shell('policy allow use share:zpool to svc:zfs-ro-probe', rb'rule added')
            # The writable grantee opens the mount writable and writes.
            write('cp /pool/code/text.log /pool/code/rw-before.log')
            print('zfs-ro-handle: the writable grantee writes OK', flush=True)
            got = shell('run zfs-ro-probe', rb'zfs-ro: (OK|FAILED)[^\r\n]*', 120)
            line = re.search(r'zfs-ro: (OK|FAILED)[^\r\n]*', got)[0]
            assert line.startswith('zfs-ro: OK'), line
            print(f'zfs-ro-handle: the read-only grantee: {line}', flush=True)
            write('cp /pool/code/text.log /pool/code/rw-after.log')
            print('zfs-ro-handle: the writable grantee still writes OK', flush=True)
        finally:
            process.kill()
            process.wait()
    print('zfs-ro-handle: PASSED', flush=True)


if __name__ == '__main__':
    main()
