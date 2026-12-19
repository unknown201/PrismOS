"""How linuxd workloads scale with CPUs: boot the local image in QEMU (TCG, one host
thread per virtual CPU) once per CPU count and run /smpbench.py from the Python probe.

    python tools/bench_smp.py --smp 1,2,4,8 --workers 8 --seconds 5

Needs out/initrd.tar with the Python probe (build_python_probe.py, cargo xtask build).
`--image` benchmarks a copy of the image (keep a baseline while rebuilding). Never
deploys or uploads.
"""
import argparse
import os
import re
import shutil
import socket
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import time
from pathlib import Path

import dev_volume

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
SERIAL = int(os.environ.get('BENCH_SERIAL', 14656))
MODES = ('cpu', 'sys', 'pipe', 'mem', 'file', 'threads', 'spawn')


class Guest:
    def __init__(self, smp, image, log):
        varsfile = OUT / f'ovmf-vars-bench-{SERIAL}-{smp}.fd'
        shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
        args = [str(QEMU), '-machine', 'q35', '-m', '2048', '-smp', str(smp), '-cpu', 'Nehalem',
                '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
                '-drive', f'if=pflash,format=raw,file={varsfile}',
                '-drive', f'format=raw,file={image},if=none,id=disk0,snapshot=on',
                '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
                '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
                '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot', *(dev_volume.args(OUT) if Path(image) == OUT / 'prismos.img' else [])]
        # BENCH_MONITOR=port exposes the QEMU monitor (CPU registers of a stalled guest).
        if os.environ.get('BENCH_MONITOR'):
            args += ['-monitor', f"tcp:127.0.0.1:{os.environ['BENCH_MONITOR']},server=on,wait=off"]
        self.log = log
        self.errors = open(OUT / f'bench-smp-{SERIAL}-{smp}-qemu.log', 'wb')
        self.process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=self.errors, stderr=self.errors,
                                        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        self.serial = None
        deadline = time.monotonic() + 30
        while self.serial is None:
            try:
                self.serial = socket.create_connection(('127.0.0.1', SERIAL), 1)
                self.serial.settimeout(.2)
            except OSError:
                if self.process.poll() is not None or time.monotonic() >= deadline:
                    raise
                time.sleep(.1)

    def until(self, marker, timeout=60):
        data = b''
        deadline = time.monotonic() + timeout
        while marker not in data and time.monotonic() < deadline:
            try:
                chunk = self.serial.recv(65536)
                if not chunk:
                    raise RuntimeError('QEMU serial closed')
                data += chunk
                self.log.write(chunk)
                self.log.flush()
            except socket.timeout:
                pass
        if marker not in data:
            raise AssertionError('timed out waiting for %r:\n%s' % (marker, data.decode(errors='replace')[-3000:]))
        return data

    def send(self, line):
        self.serial.sendall(line.encode() + b'\r')

    def close(self):
        if self.serial:
            self.serial.close()
        self.process.terminate()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=10)
        self.errors.close()


def parse(line):
    fields = {}
    for word in line.split():
        if '=' in word:
            k, v = word.split('=', 1)
            try:
                fields[k] = float(v)
            except ValueError:
                fields[k] = v
    return fields


def cpu_lines(data):
    """The per-CPU rows of a `top` print-out (busy percent, run queue) and its lock line."""
    rows = []
    for line in data.decode(errors='replace').splitlines():
        m = re.match(r'\s*cpu(\d+)\s+(\d+)%\s+(\d+)', line)
        if m:
            rows.append(f'cpu{m[1]} {m[2]}% q{m[3]}')
        elif line.startswith('locks:'):
            rows.append(line.strip())
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--smp', default='1,2,4,8')
    parser.add_argument('--workers', type=int, default=8)
    parser.add_argument('--seconds', type=float, default=5)
    parser.add_argument('--modes', default=','.join(MODES))
    parser.add_argument('--image', default=str(OUT / 'prismos.img'))
    parser.add_argument('--label', default='')
    parser.add_argument('--stall', type=float, default=120, help='seconds after which a mode counts as stalled')
    options = parser.parse_args()
    modes = options.modes.split(',')
    results = {}
    tops = {}
    def boot(smp, log):
        guest = Guest(smp, options.image, log)
        # Boot messages from other services can split the prompt: once the workloads are
        # up, an empty line gets a whole prompt back.
        guest.until(b'procd: workload webd at', 120)
        guest.send('')
        guest.until(b'prism> ', 30)
        return guest

    with open(OUT / f'bench-smp-{SERIAL}-serial.log', 'wb') as log:
        for smp in [int(s) for s in options.smp.split(',')]:
            guest = boot(smp, log)
            try:
                for mode in modes:
                    guest.send(f'run python-probe -S -B /smpbench.py {mode} {options.workers} {options.seconds:g}')
                    # A `top` half way through shows how the work is spread over the CPUs.
                    time.sleep(options.seconds / 2 + 2)
                    guest.send('top')
                    try:
                        data = guest.until(b'python-probe: smp-bench %s ' % mode.encode(), options.stall)
                        data += guest.until(b'\n')
                    except AssertionError as exc:
                        # The workload stalled: note it and start the next mode on a fresh guest.
                        print(f'smp={smp} {mode}: stalled ({options.stall} s)', flush=True)
                        results[(mode, smp)] = {'stalled': True}
                        tops[(mode, smp)] = cpu_lines(str(exc).encode())
                        guest.close()
                        guest = boot(smp, log)
                        continue
                    line = data.decode(errors='replace').rsplit('python-probe: smp-bench %s ' % mode, 1)[1].split('\n')[0]
                    fields = parse(line)
                    results[(mode, smp)] = fields
                    tops[(mode, smp)] = cpu_lines(data)
                    print(f'smp={smp} {mode}: {line.strip()}', flush=True)
                    if 'failed' in line:
                        continue
                    guest.until(b'python-probe: smp-bench done', 60)
            finally:
                guest.close()
    smps = sorted({smp for _, smp in results})
    print()
    print(f'{options.label}ops/s by CPUs (speed-up over the first column in brackets)')
    print(f'{"mode":<6}' + ''.join(f'{"smp=" + str(s):>22}' for s in smps))
    for mode in modes:
        row = f'{mode:<6}'
        base = results.get((mode, smps[0]), {}).get('per_s')
        for smp in smps:
            f = results.get((mode, smp), {})
            if 'per_s' in f:
                rel = f' ({f["per_s"] / base:4.2f}x)' if base else ''
                row += f'{int(f["per_s"]):>14}{rel:>8}'
            else:
                row += f'{"stalled" if f.get("stalled") else "failed":>22}'
        print(row)
    print()
    for (mode, smp), rows in sorted(tops.items(), key=lambda kv: (kv[0][1], modes.index(kv[0][0]))):
        print(f'top during {mode} smp={smp}: ' + ' | '.join(rows))


if __name__ == '__main__':
    main()
