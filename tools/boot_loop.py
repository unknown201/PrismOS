"""Boots one or more builds in QEMU again and again and keeps what every run said.

    python tools/boot_loop.py --out out/loop/run1 --runs 50 --kind native NAME=DIR [NAME=DIR ...]

Each DIR holds a build's `boot.fat` (a `cargo xtask probe-boot` volume) and `prismos.img`,
copied there after building. The builds take turns, run by run, so that the PC is in the
same state for all of them. A run's folder (`--out`/NNN-NAME) keeps the guest's serial
output (`serial.log`) and QEMU's own output (`qemu.log`), never overwritten; `results.tsv`
has a line a run:

    run  build  outcome  seconds  qemu_exit  guest_bytes  detail

Outcomes: `ok`; `no-serial` (QEMU's serial port never answered: QEMU did not start or
went away at once: the host's side); `qemu-exited` (QEMU ended by itself during the run;
with -no-reboot that is also what a guest's reset looks like, so `guest_bytes` and the
log's end say which); `silent` (QEMU ran, the guest printed nothing for 60 s); `no-prompt`
(output, but no console prompt in 180 s); `step-failed` (the prompt came, a step did not
finish: `detail` names it).

Kinds: `native` (prompt, then `run c-sock-check` as tools/regress_native.sh runs it);
`boot` (prompt and procd's line that gate has its address, then 10 s). QEMU as
tools/test_app_compat.py starts it: ports from PRISM_TEST_PORTS, PRISM_TEST_ACCEL.
"""
import argparse
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qemu_tmp  # noqa: E402

QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL = 14855 + PORTS
BASE = 17000 + PORTS
KEY = Path(__file__).resolve().parents[1] / 'out' / 'dev-pool.key'


class Died(Exception):
    pass


def one(build, at, kind, memory):
    """One run of the build in folder `build`, its logs in `at`: (outcome, QEMU's exit code, bytes from the guest, detail)."""
    at.mkdir(parents=True)
    varsfile = at / 'ovmf-vars.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    # (The servers step's forwards, so that QEMU binds as many host ports as it does there.)
    forwards = ''.join(f',hostfwd=tcp:127.0.0.1:{BASE + k * 10 + i}-10.0.2.{17 + i}:{port}' for k, port in enumerate((80, 7777, 81, 5212)) for i in range(5)) if kind == 'boot' else ''
    args = [str(QEMU), '-machine', 'q35', '-m', memory, '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={build / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0' + forwards,
            '-device', 'virtio-net-pci,netdev=net0', '-fw_cfg', f'name=opt/prism/pool-key,file={KEY}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot',
            '-drive', f'if=none,id=probe-boot,format=raw,snapshot=on,file={build / "boot.fat"}',
            '-device', 'ide-hd,drive=probe-boot,bootindex=0']
    got = bytearray()
    with open(at / 'serial.log', 'wb') as log, open(at / 'qemu.log', 'wb') as errors:
        process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        serial = None
        try:
            deadline = time.monotonic() + 30
            while serial is None:
                try:
                    serial = socket.create_connection(('127.0.0.1', SERIAL), 1)
                    serial.settimeout(.2)
                except OSError as e:
                    if process.poll() is not None or time.monotonic() >= deadline:
                        return 'no-serial', process.poll(), 0, f'{type(e).__name__}: {e}'
                    time.sleep(.1)

            def until(marker, timeout, quiet=None):
                """Output until `marker`: False at the timeout, or when nothing at all has come for `quiet` seconds."""
                start = len(got)
                began = time.monotonic()
                while marker not in got[start:]:
                    now = time.monotonic()
                    if now - began >= timeout or (quiet and not got and now - began >= quiet):
                        return False
                    if process.poll() is not None:
                        raise Died(f'QEMU ended by itself (exit code {process.poll()})')
                    try:
                        chunk = serial.recv(65536)
                    except socket.timeout:
                        continue
                    except OSError as e:
                        raise Died(f'the serial connection: {type(e).__name__}: {e}')
                    if not chunk:
                        raise Died('the serial connection was closed')
                    got.extend(chunk)
                    log.write(chunk)
                    log.flush()
                return True

            def shell(line, marker, timeout):
                serial.sendall(line.encode() + bytes([13]))
                return until(marker.encode(), timeout)

            try:
                if not until(b'prism> ', 180, quiet=60):
                    return ('silent' if not got else 'no-prompt'), process.poll(), len(got), ''
                if kind == 'boot':
                    if b'procd: workload gate at' not in got and not until(b'procd: workload gate at', 90):
                        return 'step-failed', process.poll(), len(got), 'gate never had its address'
                    until(b'no such marker', 10)
                else:
                    shell('policy allow run program:c-sock-child to svc:c-sock-check', 'prism> ', 20)
                    shell('run c-sock-peer', 'prism> ', 20)
                    if not shell('run c-sock-check', 'sockets OK', 150):
                        return 'step-failed', process.poll(), len(got), 'c-sock-check: ' + bytes(got[-300:]).decode(errors='replace').replace('\r', '').replace('\n', ' | ')
                return 'ok', process.poll(), len(got), ''
            except Died as e:
                # (QEMU's exit code, once it has had a moment to end.)
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    pass
                return 'qemu-exited', process.poll(), len(got), str(e)
        finally:
            if serial is not None:
                serial.close()
            if process.poll() is None:
                process.kill()
            process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('builds', nargs='+', metavar='NAME=DIR')
    parser.add_argument('--out', required=True)
    parser.add_argument('--runs', type=int, default=50, help='runs of each build')
    parser.add_argument('--kind', choices=('native', 'boot'), default='native')
    parser.add_argument('--memory', default='4096')
    options = parser.parse_args()
    builds = [(b.partition('=')[0], Path(b.partition('=')[2]).resolve()) for b in options.builds]
    for name, folder in builds:
        for f in ('boot.fat', 'prismos.img'):
            if not (folder / f).is_file():
                sys.exit(f'boot_loop: {folder / f} is missing')
    out = Path(options.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    table = out / 'results.tsv'
    done = len(table.read_text().splitlines()) if table.is_file() else 0
    for run in range(options.runs):
        for name, folder in builds:
            done += 1
            began = time.monotonic()
            outcome, code, count, detail = one(folder, out / f'{done:03d}-{name}', options.kind, options.memory)
            line = f'{done}\t{name}\t{outcome}\t{time.monotonic() - began:.0f}\t{code}\t{count}\t{detail}'
            with open(table, 'a', encoding='utf-8') as f:
                f.write(line + '\n')
            print(line, flush=True)
            if outcome == 'ok':
                # (A passing run's logs are not needed; its line in the table stays.)
                shutil.rmtree(out / f'{done:03d}-{name}', ignore_errors=True)


if __name__ == '__main__':
    main()
