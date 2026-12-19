"""Review 3, H4 step 1: DevMemCreate maps only device memory (a range inside one PCI memory
BAR the kernel enumerated at boot). Run after `cargo xtask build`; isolated QEMU snapshots.

Two boots, the host's opt/prism/devmem-scope switch off and then on, each with
opt/prism/devmem-probe = 1: init starts `hello --devmem-probe` holding a driver's
hardware capabilities, and it asks DevMemCreate for memory that is no device's: its own
RAM page, the boot ramdisk (boot memory, as the kernel image and boot page tables are),
the legacy BIOS area at 0xF0000, the local APIC, and a range that runs past the end of the AHCI controller's BAR5,
then for a page of that BAR (the control: device memory).

- Off: the probe's requests are mapped as before (RAM excepted: the allocator's RAM was
  always refused) and each is logged, "would be refused".
- On: they are refused and logged "refused"; the BAR page is still mapped.
- Both: the drivers work (blkd finds the disk and casd opens its pool, netd gets a lease,
  the shell answers) and no driver's request is logged outside a device.
- Both (H4 step 2): with IRQ_CONTROL the probe can neither restart nor turn off the machine
  nor read the power button (WrongObjectType: that takes init's PowerControl capability).

PRISM_TEST_NIC=e1000e tries the other network driver (QEMU's e1000, 82540EM, is not one netd takes).
"""
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
SERIAL = 14950 + PORTS
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'whpx')
NOT_DEVICE = ['ram', 'boot', 'bios', 'lapic', 'straddle']


def boot(scope):
    varsfile = OUT / f'ovmf-vars-devmem-{scope}.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-accel', ACCEL, '-machine', 'q35', '-m', '2048', '-smp', '2',
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0',
            '-device', os.environ.get('PRISM_TEST_NIC', 'virtio-net-pci') + ',netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-fw_cfg', 'name=opt/prism/devmem-probe,string=1',
            '-fw_cfg', f'name=opt/prism/devmem-scope,string={scope}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot']
    log_path = OUT / f'devmem-scope-{scope}-serial.log'
    data = b''
    p = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    try:
        end = time.monotonic() + 30
        while True:
            try:
                s = socket.create_connection(('127.0.0.1', SERIAL), 1)
                s.settimeout(.2)
                break
            except OSError:
                if time.monotonic() > end or p.poll() is not None:
                    raise
                time.sleep(.1)
        with open(log_path, 'wb') as log:
            def until(pattern, timeout):
                nonlocal data
                end = time.monotonic() + timeout
                while time.monotonic() < end:
                    m = re.search(pattern, data)
                    if m:
                        return m
                    try:
                        c = s.recv(65536)
                    except socket.timeout:
                        continue
                    if not c:
                        break
                    data += c
                    log.write(c)
                    log.flush()
                return None

            # The whole line (it may arrive in pieces).
            probe = until(rb'devmem-probe: ram=[^\r\n]*(?=\r?\n)', 240)
            until(rb'prism> ', 90)
            until(rb'netd: node: dhcp lease \d', 30)
            until(rb'casd: [^\r\n]*pool generation', 10)
            s.sendall(b'ps\r')
            until(rb'ps\r?\n[\s\S]*prism> ', 15)
            s.close()
    finally:
        p.kill()
        p.wait()
    return data.decode(errors='replace'), probe.group(0).decode(errors='replace') if probe else ''


def main():
    results = []

    def check(name, ok, detail=''):
        results.append((name, ok))
        print(f'devmem: {name:<70} {"ok" if ok else "FAILED"}', flush=True)
        if not ok and detail:
            print(detail[-3000:], flush=True)

    for scope in ('0', '1'):
        on = scope == '1'
        mode = 'on' if on else 'off'
        log, probe = boot(scope)
        got = dict(re.findall(r' (\w+)=(\S+)', probe))
        print(f'devmem [{mode}]: {probe}', flush=True)
        check(f'[{mode}] the kernel enumerated the PCI memory BARs', re.search(r'devmem: \d+ memory BAR\(s\) on \d+ PCI function', log) is not None, log[:4000])
        check(f'[{mode}] the switch is {mode}', ('refused (devmem-scope = 1)' if on else 'logged and allowed (devmem-scope off)') in log, log[:4000])
        check(f'[{mode}] the probe ran', bool(probe), log)
        for what in NOT_DEVICE:
            v = got.get(what, '?')
            if what == 'ram':
                ok = v != 'mapped'  # the allocator's RAM was always refused
            elif on:
                ok = v != 'mapped' and not v.startswith('?')
            else:
                ok = v == 'mapped'
            check(f'[{mode}] {what}: {"refused" if on or what == "ram" else "mapped as before"} ({v})', ok, probe)
        check(f'[{mode}] a page of the AHCI BAR (device memory) is mapped', got.get('bar') == 'mapped', probe)
        # Step 2: Reboot takes init's PowerControl capability, not a driver's IRQ_CONTROL.
        for what in ('button', 'poweroff', 'reboot'):
            check(f'[{mode}] with IRQ_CONTROL the probe cannot {what} ({got.get(what)})', got.get(what) == 'WrongObjectType', probe)
        word = 'refused' if on else 'would be refused'
        lines = re.findall(r'devmem: (\S+) mapped (\S+) \(\d+ page\(s\)\) outside any enumerated device: ([a-z ]+)', log)
        probe_lines = [l for l in lines if l[0].startswith('devmem-probe')]
        # RAM is refused before the scope check: four logged, not five.
        check(f'[{mode}] the probe\'s requests are logged "{word}"', len(probe_lines) >= 4 and all(l[2].strip() == word for l in probe_lines), '\n'.join(map(str, lines)))
        others = [l for l in lines if not l[0].startswith('devmem-probe')]
        check(f'[{mode}] no driver mapped anything outside a device', not others, '\n'.join(map(str, others)))
        check(f'[{mode}] the drivers work: blkd, casd\'s pool, netd\'s lease, the shell',
              'blkd: virtio-blk at pci' in log and re.search(r'casd: [^\r\n]*pool generation', log) is not None
              and re.search(r'netd: node: dhcp lease \d', log) is not None and 'prism> ' in log, log[-4000:])
    failed = [n for n, ok in results if not ok]
    print(f'devmem: {len(results) - len(failed)}/{len(results)} passed', flush=True)
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
