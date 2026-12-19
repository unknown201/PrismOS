"""The host record (single-guest roadmap, Section 6.2) in local snapshot QEMU: a machine's
own settings kept on its boot partition, for a machine no hypervisor passes them to.
Values that turn a security default off are taken from the hypervisor only (review 3, M5).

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
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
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
    process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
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
            # Values that turn a security default off are taken from the hypervisor only
            # (review 3, M5): written to the host record they are said to be ignored.
            weakening = [('linux-instance', '0'), ('linux-declared', '0'), ('shares-legacy', '1'), ('gpud-store-reader', '0'), ('detectd-store-scoped', '0')]
            for name, value in weakening:
                written = shell(f'svc host set {name} {value}')
                assert 'is ignored there' in written, written[-600:]
            written = shell('svc host set zfs-writable cloud-store:skydrive tank')
            assert 'in effect at the next start' in written, written[-600:]
            serial.sendall(b'svc reboot' + bytes([13]))
            # A restart, never a power-off (review 3, L1: the call's `how` word was left
            # unset, a leftover register chose).
            asked = until(rb'kernel: (reboot|power off) requested by ', 60)
            assert 'kernel: reboot requested' in asked, asked[-600:]
            boot = until(rb'prism> ', 240)
            # (The node's own workloads start after the prompt; their lines count too.)
            boot += until(rb'no such marker', 8, need=False)
            for name, value in weakening:
                assert f"init: the host record's {name} = {value} turns a security default off: ignored" in boot, (name, boot[-3000:])
            # Their defaults stand: legacy shares off, instances, declared-only access,
            # gpud's reader store, detectd's scoped store.
            for fallback in ['procd: legacy share:// mounts allowed', 'linux-instance=0', 'whether declared or not (linux-declared=0)', "gpud: store as the machine's", 'detectd reads the store as the machine']:
                assert fallback not in boot, (fallback, boot[-3000:])
            print('host-record: each value that turns a security default off is ignored in the host record, and said so', flush=True)
            shown = shell('svc host show')
            assert re.search(r'shares-legacy = -\s+\[the host record\'s "1" is ignored', shown), shown[-1500:]
            assert re.search(r'zfs-writable = cloud-store:skydrive tank\s+\[the host record\]', shown), shown[-1500:]
            print('host-record: zfs-writable is taken from the host record; the ignored ones are shown so', flush=True)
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
    from_the_hypervisor()
    print('host-record: OK')


def from_the_hypervisor():
    # The same values from the hypervisor (fw_cfg) still turn each fallback on.
    varsfile = OUT / 'ovmf-vars-hostrecord-fw.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '2048', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on', '-device', 'virtio-blk-pci,drive=disk0',
            '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot']
    for name, value in [('linux-instance', '0'), ('linux-declared', '0'), ('shares-legacy', '1'), ('gpud-store-reader', '0'), ('detectd-store-scoped', '0')]:
        args += ['-fw_cfg', f'name=opt/prism/{name},string={value}']
    process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    with open(OUT / 'host-record-fw-serial.log', 'wb') as log:
        try:
            serial, deadline = None, time.monotonic() + 30
            while serial is None:
                try:
                    serial = socket.create_connection(('127.0.0.1', SERIAL), 1)
                    serial.settimeout(.2)
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline: raise
                    time.sleep(.1)
            data, deadline = b'', time.monotonic() + 240
            wanted = [b'procd: legacy share:// mounts allowed', b'linux-instance=0', b'whether declared or not (linux-declared=0)', b"gpud: store as the machine's", b'detectd reads the store as the machine']
            while time.monotonic() < deadline and not all(w in data for w in wanted):
                try:
                    chunk = serial.recv(65536)
                    if not chunk: raise RuntimeError('QEMU serial closed')
                    data += chunk
                    log.write(chunk); log.flush()
                except socket.timeout:
                    pass
            missing = [w for w in wanted if w not in data]
            assert not missing, (missing, data.decode(errors='replace')[-3000:])
            print('host-record: the same values from the hypervisor (fw_cfg) turn each fallback on', flush=True)
        finally:
            process.kill()
            process.wait()


if __name__ == '__main__':
    main()
