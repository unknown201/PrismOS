"""Local snapshot QEMU check of the base system (minimal-base proposal, step M2).

    cargo xtask build --install system/base.install.toml
    python -B tools/test_minimal_base.py

The image boots without linuxd, sharefsd, gpud and detectd: `svc list` lacks them, a Linux
program is refused with what to install, `ps` (which asks linuxd when it runs) still
answers, and the admin interface (webd, gate) comes up. `--full`: the default image instead
(every package): the four run. Never deploys or uploads.

PRISM_TEST_PORTS=n moves the serial port by n; PRISM_TEST_ACCEL=whpx runs at host speed.
"""
import argparse
import os
import secrets
import shutil
import socket
import subprocess
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL = 14855 + PORTS
OPTIONAL = ['linuxd', 'sharefsd', 'gpud', 'detectd']


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--full', action='store_true', help='the default (full) image: the optional services run')
    parser.add_argument('--probes', action='store_true', help='a base + dev-probes image: hello-linux is refused for want of linuxd')
    options = parser.parse_args()

    names = {m.name for m in tarfile.open(OUT / 'initrd.tar')}
    if options.full:
        assert set(OPTIONAL) <= names, 'build the default image first (cargo xtask build)'
    else:
        assert not set(OPTIONAL) & names, 'build the base first (cargo xtask build --install system/base.install.toml)'
        assert 'busybox.manifest.toml' not in names
        if options.probes:
            assert 'hello-linux.manifest.toml' in names, 'build base + dev-probes first'
    key = OUT / 'dev-pool.key'
    if not key.is_file():
        key.write_text(secrets.token_hex(32) + '\n')
    varsfile = OUT / 'ovmf-vars-minimal.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '1024', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={key}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot']
    log_path = OUT / ('minimal-full-serial.log' if options.full else 'minimal-base-serial.log')
    with open(log_path, 'wb') as log:
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        try:
            deadline = time.monotonic() + 30
            serial = None
            while serial is None:
                try:
                    serial = socket.create_connection(('127.0.0.1', SERIAL), 1)
                    serial.settimeout(.2)
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise
                    time.sleep(.1)
            seen = b''

            def until(marker, timeout=60):
                nonlocal seen
                data = b''
                end = time.monotonic() + timeout
                while marker not in data and time.monotonic() < end:
                    try:
                        chunk = serial.recv(65536)
                        if not chunk:
                            raise RuntimeError('QEMU serial closed')
                        data += chunk
                        log.write(chunk)
                        log.flush()
                    except socket.timeout:
                        pass
                seen += data
                assert marker in data, f'no {marker!r} within {timeout} s:\n' + data.decode(errors='replace')[-3000:]
                return data

            def command(line, expect, timeout=30):
                serial.sendall(line.encode() + b'\r')
                out = until(b'prism> ', timeout)
                assert expect in out, f'{line}: no {expect!r}:\n' + out.decode(errors='replace')[-3000:]
                return out

            until(b'prism> ', 120)
            boot = seen
            svc = command('svc list', b'SERVICE')
            listed = {line.split()[0] for line in svc.decode(errors='replace').splitlines() if line.split() and line.split()[0] != 'SERVICE'}
            for name in OPTIONAL:
                if options.full:
                    assert name in listed, f'svc list lacks {name}'
                else:
                    assert name not in listed, f'svc list has {name}'
                    assert f'init: {name}: not installed'.encode() in boot, f'init did not say {name} is not installed'
            print('svc list:', ' '.join(sorted(listed)))
            if not options.full:
                # busybox is not in the base: procd says which package has it.
                out = command('run busybox', b'pkg install busybox', 30)
                print('run busybox:', [l for l in out.decode(errors='replace').splitlines() if 'pkg install' in l][0].strip())
                if options.probes:
                    # A Linux program whose manifest is here (dev-probes) but whose layer is
                    # not: refused with what to install, not left blocking on linuxd.
                    out = command('run hello-linux', b'pkg install linux', 30)
                    print('run hello-linux:', [l for l in out.decode(errors='replace').splitlines() if 'pkg install' in l][0].strip())
                out = command('svc start linuxd', b'not installed', 30)
                out = command('svc start webd', b'not an optional service', 30)
            else:
                # The optional services started at boot, linuxd with its large slot table.
                command('run hello-linux', b'hello from a static musl binary', 60)
                command('svc start linuxd', b'already running', 30)
                print('run hello-linux: ok')
            # ps asks linuxd for its processes when it runs: it must answer either way.
            command('ps', b'PROGRAM', 30)
            # The admin interface: webd and gate are autostart workloads, placed by procd's
            # leader shortly after boot.
            end = time.monotonic() + 90
            while True:
                out = command('ps', b'PROGRAM', 30)
                text = out.decode(errors='replace')
                if 'webd' in text and 'gate' in text:
                    break
                assert time.monotonic() < end, 'webd and gate did not start:\n' + text
                time.sleep(3)
            print('webd and gate running')
            print('PASSED', 'full' if options.full else 'base')
        finally:
            process.kill()
            process.wait()


if __name__ == '__main__':
    main()
