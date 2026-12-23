"""An orderly restart and power-off, in local snapshot QEMU: before the machine goes down
its programs are ended, the store commits and the disk flushes, in that order; what was
written just before is there after the restart; the workloads run again.

    python tools/test_shutdown.py

Run it without PRISM_TEST_ACCEL (under WHPX a guest reset does not come back). Never
deploys; needs `cargo xtask build`.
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
SERIAL = 14999 + PORTS
ENDED = rb'procd: the machine is going down: (\d+) program\(s\) ended'
COMMITTED = rb'init: the store is committed and the disk flushed'


def main():
    varsfile = OUT / 'ovmf-vars-shutdown.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '2048', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on', '-device', 'virtio-blk-pci,drive=disk0',
            '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none']
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    with open(OUT / 'shutdown-serial.log', 'wb') as log:
        try:
            serial, deadline = None, time.monotonic() + 30
            while serial is None:
                try:
                    serial = socket.create_connection(('127.0.0.1', SERIAL), 1)
                    serial.settimeout(.2)
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline: raise
                    time.sleep(.1)

            def until(marker, timeout=30, need=True, while_running=False):
                data, deadline = b'', time.monotonic() + timeout
                while not re.search(marker, data) and time.monotonic() < deadline:
                    if while_running and process.poll() is not None:
                        break
                    try:
                        chunk = serial.recv(65536)
                        if not chunk: break
                        data += chunk
                        log.write(chunk); log.flush()
                    except socket.timeout:
                        pass
                    except OSError:
                        break
                text = data.decode(errors='replace')
                assert re.search(marker, data) or not need, text[-3000:]
                return text

            def shell(line, marker=rb'prism> ', timeout=30):
                serial.sendall(line.encode() + bytes([13]))
                return until(marker, timeout)

            def settled():
                until(rb'prism> ', 240)
                # The node's own workloads start after the prompt.
                until(rb'procd: workload webd at ', 120)
                until(rb'no such marker', 4, need=False)

            def in_order(text, what):
                ended, committed = re.search(ENDED, text.encode()), re.search(COMMITTED, text.encode())
                assert ended and committed and ended.start() < committed.start(), f'{what}: not ended and then committed\n' + text[-2500:]
                assert int(ended[1]) >= 2, f'{what}: only {ended[1].decode()} program(s) ended\n' + text[-2500:]
                return int(ended[1])

            settled()
            assert 'created' in shell('touch written-just-before-the-restart')
            serial.sendall(b'svc reboot' + bytes([13]))
            down = until(COMMITTED, 90)
            n = in_order(down, 'the restart')
            print(f'shutdown: restart: {n} programs ended, then the store committed and the disk flushed', flush=True)
            settled()
            listing = shell('ls')
            assert 'written-just-before-the-restart' in listing, listing[-1500:]
            running = shell('ps')
            assert re.search(r'webd\s+running', running) and re.search(r'gate\s+running', running), running[-1500:]
            print('shutdown: after the restart the file is there and the workloads run again', flush=True)
            assert 'created' in shell('touch written-just-before-power-off')
            serial.sendall(b'svc poweroff' + bytes([13]))
            down = until(rb'no such marker', 90, need=False, while_running=True)
            in_order(down, 'the power-off')
            for _ in range(100):
                if process.poll() is not None: break
                time.sleep(.2)
            assert process.poll() is not None, 'the machine is still on\n' + down[-1500:]
            print('shutdown: power-off: the same order, and the machine is off', flush=True)
        except BaseException:
            try: until(rb'no such marker', 4, need=False)
            except Exception: pass
            raise
        finally:
            process.kill()
            process.wait()
    print('shutdown: OK')


if __name__ == '__main__':
    main()
