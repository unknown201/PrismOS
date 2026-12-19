"""Share passwords on a machine no hypervisor gives them to (roadmap Section 6.2), in local
snapshot QEMU: given at the console, kept in the host record encrypted under the cluster
secret, handed to the share service at the next start.

    python tools/test_share_credentials.py

Run it without PRISM_TEST_ACCEL (under WHPX a guest reset does not come back). Never
deploys; needs `cargo xtask build`.
"""
import os
import re
import shutil
import socket
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL = 14997 + PORTS


def main():
    varsfile = OUT / 'ovmf-vars-sharecred.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '2048', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on', '-device', 'virtio-blk-pci,drive=disk0',
            '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none']
    process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    with open(OUT / 'share-credentials-serial.log', 'wb') as log:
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

            def shell(line, marker=rb'prism> ', timeout=30):
                serial.sendall(line.encode() + bytes([13]))
                return until(marker, timeout)

            def settled():
                until(rb'prism> ', 180)
                # The node's own workloads start after the prompt; let their lines pass.
                until(rb'no such marker', 8, need=False)

            settled()
            assert 'no share credentials' in shell('svc host credentials')
            kept = shell('svc host credential nas.lan/media joe correct horse battery')
            assert 'kept for joe' in kept, kept[-600:]
            kept = shell('svc host credential backup joe2 s3cret')
            assert 'kept for joe2' in kept, kept[-600:]
            listed = shell('svc host credentials')
            assert 'nas.lan/media as joe' in listed and 'backup as joe2' in listed, listed[-600:]
            assert 'horse' not in listed and 's3cret' not in listed, 'a password is listed'
            print('share-credentials: two kept; the list names shares and users, no password', flush=True)
            assert 'usage' in shell('svc host credential nas.lan/other joe')
            assert 'no credential is kept' in shell('svc host credential nas.lan/none')
            serial.sendall(b'svc reboot' + bytes([13]))
            boot = until(rb'init: share credentials from the host record \(2 entries\)', 240)
            assert 'sharefsd: 2 share credentials' in boot, boot[-1500:]
            print('share-credentials: after a restart the share service has both, from the host record', flush=True)
            settled()
            assert 'removed' in shell('svc host credential backup')
            listed = shell('svc host credentials')
            assert 'nas.lan/media as joe' in listed and 'backup' not in listed.split('credentials', 1)[-1], listed[-600:]
            print('share-credentials: one removed, the other stays', flush=True)
            _ = boot
        except BaseException:
            try: until(rb'no such marker', 4, need=False)
            except Exception: pass
            raise
        finally:
            process.kill()
            process.wait()
    print('share-credentials: OK')


if __name__ == '__main__':
    main()
