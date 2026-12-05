"""The host record (single-guest roadmap, Section 6.2) in local snapshot QEMU: a machine's
own settings kept on its boot partition, for a machine no hypervisor passes them to.

    python tools/test_host_record.py

`svc host show` lists the settings; `svc host set shares-legacy 1` writes the record, the
node restarts (the same QEMU, so the snapshot keeps what was written), comes up with the
setting in effect (procd says so) and shows it as the host record's; a name that is not a
setting is refused; removing the line puts the default back. Run it without PRISM_TEST_ACCEL:
under WHPX a guest reset does not come back. Never deploys; needs `cargo
xtask build`.
"""
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL = 14995 + PORTS


def main():
    varsfile = OUT / 'ovmf-vars-hostrecord.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '2048', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on', '-device', 'virtio-blk-pci,drive=disk0',
            '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none']
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    with open(OUT / 'host-record-serial.log', 'wb') as log:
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
            shown = shell('svc host show')
            assert re.search(r'shares-legacy = -\s+\[not set\]', shown) and 'zfs-writable' in shown, shown[-1500:]
            print('host-record: nothing is set on a fresh image', flush=True)
            refused = shell('svc host set pool-key abc')
            assert 'not a host setting' in refused, refused[-600:]
            written = shell('svc host set shares-legacy 1')
            assert 'in the host record' in written, written[-600:]
            written = shell('svc host set zfs-writable cloud-store:skydrive tank')
            assert 'in the host record' in written, written[-600:]
            serial.sendall(b'svc reboot' + bytes([13]))
            # A restart, never a power-off (review 3, L1: the call's `how` word was left
            # unset, a leftover register chose).
            asked = until(rb'kernel: (reboot|power off) requested by ', 60)
            assert 'kernel: reboot requested' in asked, asked[-600:]
            boot = until(rb'procd: legacy share:// mounts allowed', 180)
            print('host-record: after a restart the setting is in effect (procd allows legacy share mounts)', flush=True)
            settled()
            shown = shell('svc host show')
            assert re.search(r'shares-legacy = 1\s+\[the host record\]', shown), shown[-1500:]
            assert re.search(r'zfs-writable = cloud-store:skydrive tank\s+\[the host record\]', shown), shown[-1500:]
            print('host-record: both settings are shown as the host record\'s', flush=True)
            removed = shell('svc host set shares-legacy')
            assert 'removed from the host record' in removed, removed[-600:]
            shown = shell('svc host show')
            assert re.search(r'shares-legacy = -\s+\[not set\]', shown) and 'cloud-store:skydrive tank' in shown, shown[-1500:]
            print('host-record: a removed setting is not set again; the other stays', flush=True)
            _ = boot
        except BaseException:
            try: until(rb'no such marker', 4, need=False)
            except Exception: pass
            raise
        finally:
            process.kill()
            process.wait()
    print('host-record: OK')


if __name__ == '__main__':
    main()
