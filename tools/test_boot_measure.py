#!/usr/bin/env python3
"""What init works out for a measured start, against this PC's own hashes (security
review 4, M5 C; docs/proposals/2026-12-23-tpm-measured-unlock.md).

A machine's TPM slot is sealed to PCR 9, which the first stage of a measured start
(boot/prism-boot) extends with the loader, the kernel's slot, the ramdisk and the
loader's settings. init decides that a start was measured, and seals ahead for a new
kernel, from its own hashes of those files on the boot partition. Here, with no TPM:

- on an image built with PRISM_BOOT_STUB=1: init's four hashes and its PCR 9 are the
  ones Python gets from the files the image was made of, and how long init took;
- a kernel package is installed (the same kernel's slot with its last bytes changed,
  which nothing reads): init's hash of the kernel and its PCR 9 at the next start are
  the changed file's, the other three as before;
- on an image without the first stage: init says it is not a measured image.

`opt/prism/boot-files` = 1 from the hypervisor makes init say it; a machine has no such
setting. Not shown: that the firmware's hashes, through the first stage, are the same
(tools/fixtures/tpm-unlock.sh, with a software TPM).
"""
import hashlib
import http.server
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_app_install as base  # noqa: E402
import test_service_caps as vm  # noqa: E402

ROOT, OUT = vm.ROOT, vm.OUT
NO_SETTINGS = b'PrismOS: no boot.json'


def sha(b):
    return hashlib.sha256(b).digest()


def pcr9(digests):
    pcr = bytes(32)
    for d in digests:
        pcr = sha(pcr + d)
    return pcr


def main():
    os.environ['PRISM_BOOT_FILES'] = '1'
    kernel = (OUT / 'kernel-slot.bin').read_bytes()
    changed = kernel[:-16] + b'a newer kernel!!'
    folder = OUT / 'boot-measure-repo'
    folder.mkdir(exist_ok=True)
    body = base.tar({'package.toml': b'[package]\nname = "kernel"\nversion = "9.9.9"\nkind = "kernel"\n', 'kernel-x86_64': changed})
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
    disk = OUT / 'boot-measure-disk.qcow2'
    disk.unlink(missing_ok=True)
    subprocess.run([vm.QEMU.parent / ('qemu-img' + vm.QEMU.suffix), 'create', '-q', '-f', 'qcow2', '-F', 'raw', '-b', OUT / 'prismos.img', disk], check=True)
    with open(OUT / 'boot-measure-serial.log', 'wb') as log:
        p, s = base.boot(disk)

        def start():
            sl = vm.Serial(s, log)
            sl.until(rb'prism> ', 240)
            sl.read_for(3)
            return sl

        def told(sl):
            line = re.search(rb'init: test: boot files: ([^\r\n]*)', sl.data)
            assert line, 'init said nothing of the boot files'
            took = re.search(rb'hashed in (\d+) ms', sl.data)
            return line[1].decode(), int(took[1]) if took else None

        try:
            sl = start()
            line, took = told(sl)
            if b'prism-boot:' not in sl.data:
                print('boot-measure: an image without the first stage:', line, flush=True)
                assert 'not the image of a measured start' in line, 'init took an image without the first stage as a measured one'
                ok = True
                return
            loader = (OUT / 'bootloader' / 'bin' / 'bootloader-x86_64-uefi.efi').read_bytes()
            ramdisk = (OUT / 'initrd.tar').read_bytes()
            want = [sha(loader), sha(kernel), sha(ramdisk), sha(NO_SETTINGS)]
            got = dict(zip(line.split()[0::2], line.split()[1::2]))
            for name, d in zip(['loader', 'kernel', 'ramdisk', 'settings'], want):
                assert got.get(name) == d.hex(), f"init's hash of the {name} is {got.get(name)}, this PC's is {d.hex()}"
            assert got.get('pcr9') == pcr9(want).hex(), f"init's PCR 9 is {got.get('pcr9')}, this PC's is {pcr9(want).hex()}"
            print(f"boot-measure: init's hashes of the loader ({len(loader)} bytes), the kernel's slot ({len(kernel)}), the ramdisk ({len(ramdisk)}) and the settings, and its PCR 9 ({got['pcr9'][:16]}..), are this PC's; init took {took} ms", flush=True)

            sl.command(f'pkg repo 10.0.2.2:{vm.REPO}', rb'prism> ')
            sl.command('pkg install kernel', rb'written to the ESP[^\r\n]*', 300)
            sl.until(rb'prism> ', 60)
            try:
                sl.command('svc reboot', rb'kernel: reboot requested', 60)
            except (OSError, RuntimeError):
                pass
            p.wait(30) if p.poll() is None else None
            p.kill()
            s.close()
            p, s = base.boot(disk)
            sl = start()
            line, took = told(sl)
            got = dict(zip(line.split()[0::2], line.split()[1::2]))
            want[1] = sha(changed)
            assert got.get('kernel') == want[1].hex(), f"after the kernel package init's hash of the kernel is {got.get('kernel')}, the package's kernel gives {want[1].hex()}"
            assert got.get('pcr9') == pcr9(want).hex() and got.get('loader') == want[0].hex() and got.get('ramdisk') == want[2].hex(), 'after the kernel package the other hashes or PCR 9 are not what this PC works out'
            print(f"boot-measure: after a kernel package: init's hash of the kernel and its PCR 9 ({got['pcr9'][:16]}..) are the new kernel's, the loader and ramdisk as before; init took {took} ms", flush=True)
            ok = True
        finally:
            p.kill()
            repo.shutdown()
            p.wait(10)
            disk.unlink(missing_ok=True)
            print('boot-measure: PASS' if ok else 'boot-measure: FAIL')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
