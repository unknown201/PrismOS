"""A USB system disk that drops out and comes back, in local QEMU: PrismOS runs from a USB
disk (on a root port, or behind a hub with `hub` as the argument); the disk is unplugged
(QMP device_del), files are written while it is gone, it is plugged in again some seconds
later, and the writes complete and read back. blkd waits for the disk, takes it only when
it is the same one, and gives the interrupted command again.

    python tools/test_usb_dropout.py [hub]

Never deploys; needs `cargo xtask build` (and, for `hub`, `cargo xtask probe-boot --service
<any>` after it). The image is not written: the disk is a qcow2
overlay on it (out/usb-dropout.qcow2), which a -blockdev keeps across the unplug.
"""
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
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL = 14975 + PORTS
QMP = 14976 + PORTS
GONE_SECONDS = 4


def main():
    hub = sys.argv[1:] == ['hub']
    place = '2.3' if hub else '1'
    disk = f'usb-storage,drive=disk0,bus=xhci.0,id=usbdisk,port={place}'
    overlay = OUT / 'usb-dropout.qcow2'
    if overlay.exists():
        overlay.unlink()
    subprocess.run([str(QEMU.parent / 'qemu-img'), 'create', '-q', '-f', 'qcow2', '-F', 'raw', '-b', str(OUT / 'prismos.img'), str(overlay)], check=True)
    varsfile = OUT / 'ovmf-vars-usbdrop.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '2048', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-blockdev', f'driver=qcow2,node-name=disk0,file.driver=file,file.filename={overlay}',
            '-device', 'qemu-xhci,id=xhci', *(['-device', 'usb-hub,bus=xhci.0,port=2'] if hub else []),
            '-device', disk + ('' if hub else ',bootindex=0'),
            # The firmware does not start from a disk behind a hub: the boot volume of
            # `cargo xtask probe-boot` (any service) starts the system on the USB disk.
            *(['-drive', f'if=none,id=probe-boot,format=raw,snapshot=on,file={OUT / "service-probe/boot.fat"}', '-device', 'ide-hd,drive=probe-boot,bootindex=0'] if hub else []),
            '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-qmp', f'tcp:127.0.0.1:{QMP},server=on,wait=off',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot']
    with open(OUT / 'usb-dropout-serial.log', 'wb') as log:
        process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        try:
            def connect(port):
                deadline = time.monotonic() + 30
                while True:
                    try:
                        return socket.create_connection(('127.0.0.1', port), 1)
                    except OSError:
                        if process.poll() is not None or time.monotonic() >= deadline: raise
                        time.sleep(.1)

            serial = connect(SERIAL)
            serial.settimeout(.2)
            qmp = connect(QMP).makefile('rw')
            qmp.readline()

            def monitor(command, **arguments):
                qmp.write(json.dumps({'execute': command, 'arguments': arguments}) + '\n')
                qmp.flush()
                while True:
                    answer = json.loads(qmp.readline())
                    if 'return' in answer or 'error' in answer:
                        assert 'return' in answer, answer
                        return answer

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

            monitor('qmp_capabilities')
            until(rb'prism> ', 180)
            assert 'created' in shell('touch dropout-before')
            for round in (1, 2):
                monitor('device_del', id='usbdisk')
                time.sleep(1)
                started = time.monotonic()
                # Written while the disk is gone: the commands wait for it.
                serial.sendall(f'touch dropout-during-{round}'.encode() + bytes([13]))
                time.sleep(GONE_SECONDS)
                monitor('device_add', driver='usb-storage', drive='disk0', bus='xhci.0', id='usbdisk', port=place)
                text = until(rb'created dropout-during-\d[^\n]*\n[^\n]*prism> ', 90)
                assert 'is back' in text, text[-2000:]
                print(f'usb-dropout: round {round}: the disk was gone {GONE_SECONDS} s; the write waited {time.monotonic() - started:.1f} s and completed', flush=True)
                listing = shell('ls')
                assert f'dropout-during-{round}' in listing and 'dropout-before' in listing, listing[-1500:]
                assert 'created' in shell(f'touch dropout-after-{round}')
            # The store reads back whole after it all (its own checksums).
            text = shell('store verify', rb'prism> ', 300, need=False)
            print(text.strip()[-300:], flush=True)
        except BaseException:
            try: until(rb'no such marker', 4, need=False)
            except Exception: pass
            raise
        finally:
            process.kill()
            process.wait()
    print('usb-dropout: OK')


if __name__ == '__main__':
    main()
