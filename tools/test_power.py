"""Turning a node off, in local snapshot QEMU: `svc poweroff` at the console, and the
machine's power button (QMP system_powerdown), each of which must end QEMU (ACPI S5).

    python tools/test_power.py

Never deploys; needs `cargo xtask build`.
"""
import json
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
SERIAL = 14985 + PORTS
QMP = 14986 + PORTS


def run(how):
    varsfile = OUT / 'ovmf-vars-power.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '2048', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on', '-device', 'virtio-blk-pci,drive=disk0',
            '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-qmp', f'tcp:127.0.0.1:{QMP},server=on,wait=off',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none']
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
        qmp.write(json.dumps({'execute': 'qmp_capabilities'}) + '\n')
        qmp.flush()
        data, deadline = b'', time.monotonic() + 180
        with open(OUT / 'power-serial.log', 'ab') as log:
            def drain(seconds):
                nonlocal data
                until = time.monotonic() + seconds
                while time.monotonic() < until:
                    try:
                        chunk = serial.recv(65536)
                        if not chunk: return
                        data += chunk
                        log.write(chunk); log.flush()
                    except (socket.timeout, OSError):
                        pass
            while b'prism> ' not in data and time.monotonic() < deadline:
                drain(.5)
            assert b'prism> ' in data, data.decode(errors='replace')[-2000:]
            # The node's own workloads are up before it is turned off.
            drain(6)
            started = time.monotonic()
            if how == 'command':
                serial.sendall(b'svc poweroff\r')
            else:
                qmp.write(json.dumps({'execute': 'system_powerdown'}) + '\n')
                qmp.flush()
            # Read on while waiting: what was said last is lost once QEMU has gone.
            while process.poll() is None and time.monotonic() < started + 30:
                drain(.2)
            assert process.poll() is not None, f'{how}: the machine is still on\n' + data.decode(errors='replace')[-1500:]
        if how == 'button':
            assert b'power button was pressed' in data, data.decode(errors='replace')[-1500:]
        print(f'power: {how}: the machine was off {time.monotonic() - started:.1f} s later', flush=True)
    finally:
        process.kill()
        process.wait()


def main():
    (OUT / 'power-serial.log').write_bytes(b'')
    run('command')
    run('button')
    print('power: OK')


if __name__ == '__main__':
    main()
