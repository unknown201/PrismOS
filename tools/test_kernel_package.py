#!/usr/bin/env python3
"""A kernel package on a machine without a TPM slot (security review 4, M5 C).

A machine whose TPM slot names the kernel seals ahead for a new kernel when pkgd writes
one to the boot partition (docs/proposals/2026-12-23-tpm-measured-unlock.md). This shows
the other side, which is every machine that exists today: with no TPM slot the notice
changes nothing.

- `pkg install kernel` writes the kernel to the boot partition;
- pkgd tells init, and init answers that there is no TPM slot and nothing to seal ahead;
- the host record is as it was (no slot line appears);
- `svc reboot`: the machine starts from the kernel that was written, and its store opens
  as before (the host's key).

The kernel in the package is the image's own (its slot file, out/kernel-slot.bin), served
from this PC, so what restarts is known to start. (The `kernel` package a development
image carries by itself is whatever `cargo xtask publish` last made, which can be far
older than the image.) Runs
on whatever image `cargo xtask build` made: with PRISM_BOOT_STUB=1 the start goes
through the measuring first stage, which says that there is no TPM.

Not shown here: anything with a TPM (tools/fixtures/tpm-unlock.sh, in a Linux VM with a
software TPM).
"""
import http.server
import re
import subprocess
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_app_install as base  # noqa: E402  (tar, boot on a disk)
import test_service_caps as vm  # noqa: E402

ROOT, OUT = vm.ROOT, vm.OUT


def main():
    folder = OUT / 'kernel-package-repo'
    folder.mkdir(exist_ok=True)
    body = base.tar({'package.toml': b'[package]\nname = "kernel"\nversion = "9.9.9"\nkind = "kernel"\n', 'kernel-x86_64': (OUT / 'kernel-slot.bin').read_bytes()})
    (folder / 'kernel-9.9.9.tar').write_bytes(body)
    digest = re.search(r'\b[0-9a-f]{64}\b', subprocess.run(['cargo', 'xtask', 'digest', folder / 'kernel-9.9.9.tar'], cwd=ROOT, capture_output=True, text=True, check=True).stdout)[0]
    (folder / 'index.txt').write_text(f'# name version kind file size blake3\nkernel 9.9.9 kernel kernel-9.9.9.tar {len(body)} {digest}\n', newline='\n')

    class Repo(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **k):
            super().__init__(*a, directory=str(folder), **k)

        def log_message(self, *a):
            pass

    repo = http.server.ThreadingHTTPServer(('127.0.0.1', vm.REPO), Repo)
    repo.daemon_threads = True
    threading.Thread(target=repo.serve_forever, daemon=True).start()
    ok = False
    disk = OUT / 'kernel-package-disk.qcow2'
    disk.unlink(missing_ok=True)
    subprocess.run([vm.QEMU.parent / ('qemu-img' + vm.QEMU.suffix), 'create', '-q', '-f', 'qcow2', '-F', 'raw', '-b', OUT / 'prismos.img', disk], check=True)
    with open(OUT / 'kernel-package-serial.log', 'wb') as log:
        p, s = base.boot(disk)

        def start():
            sl = vm.Serial(s, log)
            sl.until(rb'prism> ', 240)
            sl.read_for(3)
            return sl

        def said(sl, line, timeout=30):
            at = len(sl.data)
            sl.command(line, rb'prism> ', timeout)
            sl.read_for(0.5)
            return sl.data[at:].decode(errors='replace').replace('\r', '')

        try:
            sl = start()
            stub = b'prism-boot:' in sl.data
            print('kernel-package: first start', 'through the measuring first stage: ' + re.search(rb'prism-boot: [^\r\n]*', sl.data)[0].decode() if stub else '(no first stage in this image)', flush=True)
            before = said(sl, 'svc host show')
            assert 'no TPM slot' in before, 'the machine says it has a TPM slot:\n' + before
            said(sl, f'pkg repo 10.0.2.2:{vm.REPO}')
            at = len(sl.data)
            sl.command('pkg install kernel', rb'written to the ESP[^\r\n]*', 300)
            sl.until(rb'prism> ', 60)
            sl.read_for(2)
            text = sl.data[at:].decode(errors='replace').replace('\r', '')
            wrote = next((l for l in text.splitlines() if 'pkgd: kernel 9.9.9 written to the ESP' in l), None)
            told = next((l for l in text.splitlines() if 'pkgd: init:' in l), None)
            heard = next((l for l in text.splitlines() if 'init: the kernel on the boot partition changed' in l), None)
            print('kernel-package:', wrote, flush=True)
            print('kernel-package:', heard, flush=True)
            assert wrote, 'pkgd did not write the kernel:\n' + text
            assert told and heard and 'no TPM slot: nothing to seal ahead' in heard, 'init was not told, or did something on a machine without a TPM slot:\n' + text
            assert 'TPM' not in text.replace(told, '').replace(heard, ''), 'something else was said about a TPM:\n' + text
            after = said(sl, 'svc host show')
            assert 'no TPM slot' in after, 'a TPM slot appeared:\n' + after
            print('kernel-package: no TPM slot before or after', flush=True)
            try:
                sl.command('svc reboot', rb'kernel: reboot requested', 60)
            except (OSError, RuntimeError):
                pass
            p.wait(30) if p.poll() is None else None
            p.kill()
            s.close()
            p, s = base.boot(disk)
            sl = start()
            assert b'setup mode' not in sl.data, 'the machine came back in setup mode'
            assert b'TPM' not in sl.data.replace(b'no TPM: nothing is measured', b''), 'a TPM was spoken of at the second start'
            listed = said(sl, 'pkg list')
            line = next((l for l in listed.splitlines() if l.startswith('kernel') or ' kernel ' in l), '(not listed)')
            print('kernel-package: second start, from the kernel that was written: at the prompt, store open;', line.strip(), flush=True)
            ok = True
        finally:
            p.kill()
            repo.shutdown()
            p.wait(10)
            disk.unlink(missing_ok=True)
    print('kernel-package: PASS' if ok else 'kernel-package: FAIL')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
