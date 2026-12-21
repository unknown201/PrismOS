"""The socket check (`run c-sock-check`) over and over, to catch a step that fails rarely.

    PRISM_TEST_PORTS=5900 PRISM_TEST_ACCEL=whpx python tools/loop_sock_check.py --runs 150 --per-boot 15

c-sock-check is a workload: when its instance ends, procd starts the next one, so one boot
gives run after run. Each boot's whole console is kept (out/sock-loop/boot-N.serial.log).
A run has failed when the check prints FAIL or FAILED, or when no run finishes for
--stall seconds; then `ps` is asked, the log is kept as fail-N.serial.log and the loop
ends. Build with PRISM_NET_HOLD_TRACE=1 to have netd say every change of a connection's
holders.
"""
import argparse
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qemu_tmp  # noqa: E402
import test_app_compat as h  # noqa: E402

FOLDER = h.OUT / 'sock-loop'


OTHER = {}


def boot(number, runs, stall, smp, step):
    """(runs passed, what failed or None)."""
    varsfile = FOLDER / 'ovmf-vars.fd'
    shutil.copyfile(h.QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(h.QEMU), '-machine', 'q35', '-m', '4096', '-smp', smp, *(['-accel', 'whpx'] if h.ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={h.QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={h.OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={h.OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{h.SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot',
            '-drive', f'if=none,id=probe-boot,format=raw,snapshot=on,file={h.OUT / "service-probe/boot.fat"}',
            '-device', 'ide-hd,drive=probe-boot,bootindex=0']
    path = FOLDER / f'boot-{number}.serial.log'
    with open(path, 'wb') as log, open(FOLDER / 'qemu.log', 'wb') as errors:
        process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        try:
            deadline, serial = time.monotonic() + 30, None
            while serial is None:
                try:
                    serial = socket.create_connection(('127.0.0.1', h.SERIAL), 1)
                    serial.settimeout(.2)
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline: raise
                    time.sleep(.1)
            t = h.Guest(serial, log)
            t.until(b'prism> ', 180)
            if b'procd: workload gate at' not in t.all: t.until(b'procd: workload gate at', 90, need=False)
            t.shell('policy allow run program:c-sock-child to svc:c-sock-check', timeout=20, need=False)
            t.shell('run c-sock-peer', timeout=20, need=False)
            at = len(t.all)
            t.shell('run c-sock-check', timeout=20, need=False)
            passed, last, datagram = 0, time.monotonic(), 0
            failed = None
            while passed < runs and failed is None:
                t.until(b'no such marker', 1, need=False)
                text = t.all[at:]
                # The loop is after one step (--step); a run that failed in another is
                # counted and said, and the loop goes on.
                fails = [m.decode(errors='replace') for m in re.findall(rb'c-posix-check: (FAIL [^\r\n]*|diag[^\r\n]*)', text)]
                others = [f for f in fails if step in f or f.startswith('diag')]
                known = [f for f in fails if f not in others]
                if len(known) > datagram:
                    for f in known[datagram:]:
                        print(f'boot {number}: another step failed: {f[:260]}', flush=True)
                        OTHER[f[5:60]] = OTHER.get(f[5:60], 0) + 1
                    datagram = len(known)
                done = text.count(b'c-posix-check: sockets OK') + text.count(b'c-posix-check: sockets FAILED')
                if done > passed: passed, last = done, time.monotonic()
                if others: failed = ' || '.join(others)[:700]
                elif time.monotonic() - last > stall: failed = f'no run finished for {stall} s after {passed} runs'
            if failed:
                t.until(b'no such marker', 5, need=False)
                t.shell('ps', timeout=20, need=False)
                t.until(b'no such marker', 3, need=False)
            return passed, failed, path
        finally:
            process.kill()
            process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--runs', type=int, default=150)
    parser.add_argument('--per-boot', type=int, default=15)
    parser.add_argument('--stall', type=int, default=120)
    parser.add_argument('--smp', default='2')
    parser.add_argument('--step', default='a connection outlives the killed process', help='text of the step the loop is after: its failure ends the loop')
    options = parser.parse_args()
    FOLDER.mkdir(parents=True, exist_ok=True)
    total, number = 0, 0
    while total < options.runs:
        number += 1
        passed, failed, path = boot(number, min(options.per_boot, options.runs - total), options.stall, options.smp, options.step)
        total += passed
        print(f'boot {number}: {passed} runs' + (f'; FAILED: {failed}' if failed else '') + f' ({total} in all)', flush=True)
        if failed:
            kept = FOLDER / f'fail-{number}.serial.log'
            shutil.copyfile(path, kept)
            print(f'loop_sock_check: a run failed after {total} runs (failures in other steps: {OTHER or "none"}); the console is in {kept}', flush=True)
            return 1
    print(f'loop_sock_check: {total} runs in {number} boots, none failed in the step; failures in other steps: {OTHER or "none"}', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
