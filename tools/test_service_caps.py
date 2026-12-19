"""N14: services hold only the store, network and fabric capabilities they use
(docs/proposals/2026-11-28-service-caps.md). Isolated QEMU snapshots; run after
`cargo xtask build`.

1. A default boot: the shell holds no network, fabric or pkgd capability; sharefsd's and
   pkgd's networks connect out only (each says what netd answered to a listen); pkgd still
   fetches the repository index from this PC (`pkg repo`, `pkg update`); gpud's store
   capability reads system files and writes nothing (the default since it was tried on the
   GPU; QEMU has no GPU: the firmware load itself is not tried here); detectd's store is
   its own service principal's (the default since it was tried on the GPU VM): it makes
   nothing, and its read check (the test's knob only) does not run.
2. A boot with the host's opt/prism/gpud-store-reader = 0 and detectd-store-scoped = 0
   (the fallbacks): gpud and detectd have the machine's store, as before, and say so.
3. A boot with opt/prism/detectd-store-check = 1 (the test's knob): detectd reads a node
   tagged `detector` and is refused an untagged node (the machine's, made at the console).
"""
import http.server
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
SERIAL, REPO = 14940 + PORTS, 14941 + PORTS
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'whpx')


def boot(name, extra):
    varsfile = OUT / f'ovmf-vars-{name}.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']), '-machine', 'q35', '-m', '2048', '-smp', '2',
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on', '-device', 'virtio-blk-pci,drive=disk0',
            '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}', *extra,
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot']
    p = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    end = time.monotonic() + 30
    while True:
        try:
            s = socket.create_connection(('127.0.0.1', SERIAL), 1)
            s.settimeout(.2)
            return p, s
        except OSError:
            if time.monotonic() > end or p.poll() is not None:
                raise
            time.sleep(.1)


class Serial:
    def __init__(self, sock, log):
        self.s, self.log, self.data = sock, log, b''

    def read_for(self, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                c = self.s.recv(65536)
            except socket.timeout:
                continue
            if not c:
                raise RuntimeError('serial closed')
            self.data += c
            self.log.write(c)
            self.log.flush()

    def until(self, pattern, timeout):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            m = re.search(pattern, self.data)
            if m:
                return m
            self.read_for(0.3)
        raise AssertionError(f'no {pattern!r} in {timeout} s:\n' + self.data.decode(errors='replace')[-3000:])

    def command(self, line, pattern, timeout=30):
        start = len(self.data)
        self.s.sendall(line.encode() + b'\r')
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            m = re.search(pattern, self.data[start:])
            if m:
                return m
            self.read_for(0.3)
        raise AssertionError(f'{line}: no {pattern!r}:\n' + self.data[start:].decode(errors='replace')[-3000:])


def main():
    # The package repository: an empty index, and what was asked of it.
    asked = []

    class Repo(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            body = b'# no packages\n'
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    repo = http.server.ThreadingHTTPServer(('127.0.0.1', REPO), Repo)
    threading.Thread(target=repo.serve_forever, daemon=True).start()

    with open(OUT / 'service-caps-serial.log', 'wb') as log:
        p, s = boot('service-caps', [])
        try:
            sl = Serial(s, log)
            sl.until(rb'prism> ', 120)
            sl.read_for(3)
            sl.until(rb'shell: holds no network, fabric or pkgd capability OK', 5)
            print('service-caps: the shell holds no network, fabric or pkgd capability OK', flush=True)
            sl.until(rb'pkgd: its network connects out only \(listen refused, label \d+\) OK', 5)
            print('service-caps: pkgd\'s network connects out only OK', flush=True)
            sl.until(rb'sharefsd: its network connects out only \(listen refused, label \d+\) OK', 30)
            print('service-caps: sharefsd\'s network connects out only OK', flush=True)
            sl.command(f'pkg repo 10.0.2.2:{REPO}', rb'prism> ')
            sl.command('pkg update', rb'prism> ', 60)
            assert '/index.txt' in asked, (asked, sl.data.decode(errors='replace')[-2000:])
            print('service-caps: pkgd fetches the repository index through it OK', flush=True)
            sl.until(rb'gpud: store as a reader: [^\r\n]*', 120)
            m = re.search(rb'gpud: store as a reader: [^\r\n]*', sl.data)
            assert m[0].endswith(b'system files read, writes refused OK'), m[0]
            print('service-caps: gpud (by default) reads system files, writes refused OK', flush=True)
            made = rb'detectd: store as its own principal \(reads `detector`, writes nothing\): create [^\r\n]*'
            m = sl.until(made, 30)
            assert m[0].endswith(b'refused OK'), m[0]
            print('service-caps: detectd (by default) has its own principal and may make nothing OK', flush=True)
            sl.read_for(5)
            assert b'detectd: store as its own principal: ' not in sl.data, 'the read check ran without the test knob'
            print('service-caps: detectd\'s read check does not run on a machine OK', flush=True)
        finally:
            p.kill()
            s.close()
        time.sleep(1)
        p, s = boot('service-caps-fallbacks', ['-fw_cfg', 'name=opt/prism/gpud-store-reader,string=0', '-fw_cfg', 'name=opt/prism/detectd-store-scoped,string=0'])
        try:
            sl = Serial(s, log)
            sl.until(rb"gpud: store as the machine's \(gpud-store-reader=0\)", 120)
            assert b'gpud: store as a reader' not in sl.data
            print("service-caps: gpud (gpud-store-reader=0) has the machine's store, as before OK", flush=True)
            sl.until(rb"detectd: store as the machine's", 60)
            assert b'detectd: store as its own principal' not in sl.data
            print("service-caps: detectd (detectd-store-scoped=0) has the machine's store, as before OK", flush=True)
        finally:
            p.kill()
            s.close()
        time.sleep(1)
        p, s = boot('service-caps-detectd', ['-fw_cfg', 'name=opt/prism/detectd-store-check,string=1'])
        try:
            sl = Serial(s, log)
            sl.until(rb'prism> ', 120)
            sl.command('store mkdir /n14', rb'prism> ')
            sl.command('store put /n14/untagged.txt not the model', rb'prism> ')
            sl.command('store put /n14/tagged.txt the model', rb'prism> ')
            sl.command('store tag /n14/tagged.txt detector', rb'prism> ')
            m = sl.until(rb'detectd: store as its own principal: [^\r\n]*', 200)
            assert m[0].endswith(b'the `detector` node read, the untagged one refused OK'), m[0]
            print('service-caps: detectd reads the `detector` node and is refused an untagged one OK', flush=True)
        finally:
            p.kill()
            s.close()
    repo.shutdown()
    print('service-caps: PASSED', flush=True)


if __name__ == '__main__':
    main()
