"""A workload with networks of its own started at boot by an install manifest's [[start]],
as VM 136 starts prism-frigate (its failure in a linuxd instance: the workload got no
interface, recorderd only the node's address). Isolated QEMU snapshot; run after

    python tools/build_python_probe.py --sqlite
    cargo xtask build --release --install system/net-start-check.install.toml

    test_net_start.py [--instance on|off]

`on` (default): the Linux component in a linuxd instance of its own (its manifest's
`linux_instance = true`); `off`: every Linux program under the node-wide linuxd (fw_cfg
opt/prism/linux-instance=0, the fallback). Either way the workload's interfaces come up
(lan 10.0.2.61, cameras VLAN 125 10.9.125.21), the Linux program sends from them,
recorderd lists them, and a pinned run (`run net-start-check @*`, what pkgd's [[start]]
once sent) is refused instead of starting it without them."""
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

import dev_volume

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
# PRISM_TEST_PORTS=n moves the serial port by n (two checkouts at once).
SERIAL = 14910 + int(os.environ.get('PRISM_TEST_PORTS', '0'))
LAN, CAMERAS = '10.0.2.61', '10.9.125.21'


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--instance', choices=('on', 'off'), default='on')
    options = parser.parse_args()
    varsfile = OUT / 'ovmf-vars-net-start.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    accel = ['-accel', 'whpx'] if os.environ.get('PRISM_TEST_ACCEL', 'whpx') == 'whpx' else ['-cpu', 'Nehalem']
    args = [str(QEMU), *accel, '-machine', 'q35', '-m', '3072', '-smp', '4',
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on', '-device', 'virtio-blk-pci,drive=disk0',
            '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot', *dev_volume.args(OUT)]
    if options.instance == 'off':
        args += ['-fw_cfg', 'name=opt/prism/linux-instance,string=0']
    # N12: PRISM_LINUX_DECLARED=1 or 0 sets the host's opt/prism/linux-declared (unset: the
    # build's default): Linux programs reach the network and the store only as declared.
    if os.environ.get('PRISM_LINUX_DECLARED') in ('0', '1'):
        args += ['-fw_cfg', f"name=opt/prism/linux-declared,string={os.environ['PRISM_LINUX_DECLARED']}"]
    log_path = OUT / f'net-start-{options.instance}-serial.log'
    with open(log_path, 'wb') as log:
        process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        try:
            deadline = time.monotonic() + 30
            while True:
                try:
                    serial = socket.create_connection(('127.0.0.1', SERIAL), 1)
                    serial.settimeout(.2)
                    break
                except OSError:
                    if process.poll() is not None or time.monotonic() > deadline:
                        raise
                    time.sleep(.1)
            data = b''

            def until(pattern, timeout, start=0):
                nonlocal data
                end = time.monotonic() + timeout
                while time.monotonic() < end:
                    found = re.search(pattern, data[start:])
                    if found:
                        return found
                    try:
                        chunk = serial.recv(65536)
                    except socket.timeout:
                        continue
                    if not chunk:
                        raise RuntimeError('QEMU serial closed')
                    data += chunk
                    log.write(chunk)
                    log.flush()
                tail = data.decode(errors='replace')[-4000:]
                raise AssertionError(f'no {pattern!r} within {timeout} s (log {log_path}):\n{tail}')

            until(rb'pkgd: install manifest net-start-check: ', 180)
            print('net-start: the install manifest was applied', flush=True)
            # The whole line (a chunk may end inside it).
            linux = until(rb'python-probe: net-start lan=(\S+) cameras=(\S+?)\r?\n', 180)
            got = (linux.group(1).decode(), linux.group(2).decode())
            assert got == (LAN, CAMERAS), f'the Linux program sends from {got}, not its interfaces {(LAN, CAMERAS)}'
            print(f'net-start: the Linux program sends from lan {got[0]} and cameras {got[1]} OK', flush=True)
            native = until(rb'recorderd: network\(s\) ([^\r\n]*)\r?\n', 60)
            nets = native.group(1).decode().split()
            assert nets == [f'{LAN}/24', f'{CAMERAS}/24'], f'recorderd has {nets}, not its workload\'s interfaces'
            print(f'net-start: recorderd has {" ".join(nets)} OK', flush=True)
            text = data.decode(errors='replace')
            assert re.search(r'netd: net-start-check: interface \S+ up', text), 'no interface of its own in netd'
            assert re.search(r'netd: net-start-check\.cameras: interface \S+ up \(vlan 125\)', text), 'no cameras interface in netd'
            assert 'without its network' not in text, 'a start without its network was found and stopped'
            instance = 'linuxd: instance: program started' in text
            assert instance == (options.instance == 'on'), f'linuxd instance: {instance}, mode {options.instance}'
            print(f'net-start: interfaces lan and cameras (VLAN 125) up in netd; linuxd instance {"yes" if instance else "no"} OK', flush=True)
            # A pinned run of it (the `*` hint pkgd's [[start]] once sent) would run it with no
            # network of its own: refused.
            mark = len(data)
            serial.sendall(b'\r')
            until(rb'prism> ', 30, mark)
            mark = len(data)
            serial.sendall(b'run net-start-check @*\r')
            refusal = until(rb'(has networks of its own[^\r\n]*)|(started)', 60, mark)
            assert refusal.group(1), data[mark:].decode(errors='replace')
            print('net-start: a pinned run is refused (has networks of its own) OK', flush=True)
            print(f'net-start: a workload with networks of its own started by [[start]] OK (instance {options.instance})', flush=True)
        finally:
            process.kill()
            process.wait()


if __name__ == '__main__':
    sys.exit(main())
