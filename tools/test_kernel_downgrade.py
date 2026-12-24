#!/usr/bin/env python3
"""An older kernel from the repository, and `pkg rollback kernel` (security round 6).

pkgd tells an older build from a newer one by the commit time in a version
(`0.1.0-<seconds>.<build>`, user/pkgd/src/updates.rs). A kernel, or a program the boot
image carries, that is older than what the machine has (or of no known age) is installed
with a line saying it would be refused, and is refused once `strict` names `packages`,
unless the admin says `pkg install <name> --older`. `pkg rollback` is the admin's word
already; for a kernel it now writes the kernel it names to the boot partition.

Three kernels are served from this PC, all the image's own (out/kernel-slot.bin) with a
different last 16 bytes of the slot's padding, which the loader never reads: so each
starts, and which one is on the boot partition can be read from the disk afterwards.

First start (no strict): a newer kernel is installed and rolled back with no version
before it: the boot image's own kernel (from its installer template) is on the boot
partition again, byte for byte.
Second start (no strict), from that kernel:
- a kernel newer than the image is installed without a word;
- an older one is installed, and pkgd says it would be refused;
- `pkg rollback kernel`: the newer one is the installed one again AND is on the boot
  partition (read from the disk after the machine is off).
Third start (strict = packages), from the kernel the rollback wrote:
- the older kernel is refused, and so is one of no known age; the disk is untouched;
- an older program of the boot image is refused before anything is fetched;
- `pkg install kernel --older` installs the older one; `pkg rollback kernel` works, and
  the kernel it names is the one on the boot partition.

Not shown: a machine with a TPM slot (the seal-ahead on a rollback goes through the same
call as an install's, which tools/fixtures/tpm-measured.sh exercises for an install).
"""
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
NEW, OLD, AGELESS = '0.1.0-4000000000.newer00', '0.1.0-1000000000.older00', '9.9.9'
MARK = {NEW: b'kernel: NEWER 00', OLD: b'kernel: OLDER 00', AGELESS: b'kernel: AGELESS0'}
QEMU_IMG = vm.QEMU.parent / ('qemu-img' + vm.QEMU.suffix)


def digest(path):
    return re.search(r'\b[0-9a-f]{64}\b', subprocess.run(['cargo', 'xtask', 'digest', path], cwd=ROOT, capture_output=True, text=True, check=True).stdout)[0]


def on_disk(disk, kernel, whole=False):
    """The last 16 bytes of the kernel's slot on the boot partition of `disk` (not running),
    or the whole slot."""
    raw = OUT / 'kernel-downgrade-head.raw'
    subprocess.run([QEMU_IMG, 'dd', '-O', 'raw', f'if={disk}', f'of={raw}', 'bs=1M', 'count=96'], check=True, capture_output=True)
    head = raw.read_bytes()
    raw.unlink()
    at = head.find(kernel[:4096])
    assert at > 0, 'the kernel file was not found at the start of the disk'
    return head[at:at + len(kernel)] if whole else head[at + len(kernel) - 16:at + len(kernel)]


def main():
    kernel = (OUT / 'kernel-slot.bin').read_bytes()
    folder = OUT / 'kernel-downgrade-repo'
    folder.mkdir(exist_ok=True)
    rows = {}
    for version, mark in MARK.items():
        body = base.tar({'package.toml': f'[package]\nname = "kernel"\nversion = "{version}"\nkind = "kernel"\n'.encode(), 'kernel-x86_64': kernel[:-16] + mark})
        (folder / f'kernel-{version}.tar').write_bytes(body)
        rows[version] = f'kernel {version} kernel kernel-{version}.tar {len(body)} {digest(folder / f"kernel-{version}.tar")}\n'
    # A program the boot image carries, older than the image: never fetched under strict.
    body = base.tar({'package.toml': b'[package]\nname = "hello"\nversion = "x"\nkind = "program"\n', 'hello': b'not a program'})
    (folder / 'hello-old.tar').write_bytes(body)
    hello = f'hello {OLD} program hello-old.tar {len(body)} {digest(folder / "hello-old.tar")}\n'

    def serve(version, more=''):
        (folder / 'index.txt').write_text('# name version kind file size blake3\n' + rows[version] + more, newline='\n')

    class Repo(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **k):
            super().__init__(*a, directory=str(folder), **k)

        def log_message(self, *a):
            pass

    repo = http.server.ThreadingHTTPServer(('127.0.0.1', vm.REPO), Repo)
    repo.daemon_threads = True
    threading.Thread(target=repo.serve_forever, daemon=True).start()
    ok = False
    disk = OUT / 'kernel-downgrade-disk.qcow2'
    disk.unlink(missing_ok=True)
    subprocess.run([QEMU_IMG, 'create', '-q', '-f', 'qcow2', '-F', 'raw', '-b', OUT / 'prismos.img', disk], check=True)
    assert on_disk(disk, kernel) == kernel[-16:], 'the fresh disk does not hold the image kernel where it was looked for'
    os.environ.pop('PRISM_STRICT', None)
    with open(OUT / 'kernel-downgrade-serial.log', 'wb') as log:
        p, s = base.boot(disk)

        def start():
            sl = vm.Serial(s, log)
            sl.until(rb'prism> ', 240)
            sl.read_for(3)
            return sl

        def said(sl, line, timeout=120):
            at = len(sl.data)
            sl.command(line, rb'prism> ', timeout)
            sl.read_for(2)
            return sl.data[at:].decode(errors='replace').replace('\r', '')

        def off(sl):
            try:
                sl.command('svc reboot', rb'kernel: reboot requested', 60)
            except (OSError, RuntimeError):
                pass
            p.wait(30) if p.poll() is None else None
            p.kill()
            s.close()

        try:
            # A rollback with no version before: the boot image's own kernel goes back.
            sl = start()
            said(sl, f'pkg repo 10.0.2.2:{vm.REPO}')
            serve(NEW)
            text = said(sl, 'pkg install kernel', 300)
            assert f'pkgd: kernel {NEW} written to the ESP' in text, 'the newer kernel was not written:\n' + text
            text = said(sl, 'pkg rollback kernel', 300)
            assert "the boot image's kernel is written to the ESP" in text and 'pkgd: kernel of the boot image written to the ESP' in text, 'a rollback with no version before did not write the boot image kernel:\n' + text
            off(sl)
            raw = on_disk(disk, kernel, whole=True)
            assert raw == kernel, "after a rollback to the boot image's kernel the boot partition does not hold it byte for byte"
            print("kernel-downgrade: rollback with no version before: the boot image's kernel is on the boot partition again, byte for byte", flush=True)

            p, s = base.boot(disk)
            sl = start()
            said(sl, f'pkg repo 10.0.2.2:{vm.REPO}')
            text = said(sl, 'pkg install kernel', 300)
            assert f'pkgd: kernel {NEW} written to the ESP' in text, 'the newer kernel was not written:\n' + text
            assert 'would be refused' not in text and 'older' not in text, 'something was said against a newer kernel:\n' + text
            print('kernel-downgrade: a kernel newer than the image: installed without a word', flush=True)
            serve(OLD)
            text = said(sl, 'pkg install kernel', 300)
            line = next((l for l in text.splitlines() if 'would be refused with strict = packages' in l), None)
            assert line and 'days older' in line and f'pkgd: kernel {OLD} written to the ESP' in text, 'an older kernel without strict: not installed, or nothing said:\n' + text
            print('kernel-downgrade: an older one, no strict:', line.strip(), flush=True)
            text = said(sl, 'pkg rollback kernel', 300)
            assert f'version {NEW} installed again (written to the ESP' in text and f'pkgd: kernel {NEW} written to the ESP' in text and 'pkgd: init:' in text, 'the rollback did not write the kernel, or init was not told:\n' + text
            print('kernel-downgrade: rollback:', next(l for l in text.splitlines() if 'installed again' in l).strip(), flush=True)
            off(sl)
            got = on_disk(disk, kernel)
            assert got == MARK[NEW], f'after the rollback the boot partition holds {got!r}, not the kernel the list names'
            print('kernel-downgrade: the machine is off; the boot partition holds the kernel the rollback named', flush=True)

            os.environ['PRISM_STRICT'] = 'packages'
            p, s = base.boot(disk)
            sl = start()
            assert b'setup mode' not in sl.data, 'the machine came back in setup mode'
            said(sl, f'pkg repo 10.0.2.2:{vm.REPO}')
            listed = said(sl, 'pkg info')
            assert NEW in listed, 'the list does not name the kernel that was rolled back to:\n' + listed
            print('kernel-downgrade: third start (strict = packages), from that kernel; the list names it', flush=True)
            serve(OLD, hello)
            text = said(sl, 'pkg install kernel', 300)
            assert 'refused' in text and 'days older' in text and 'written to the ESP' not in text, 'an older kernel under strict was not refused:\n' + text
            print('kernel-downgrade: strict:', next(l for l in text.splitlines() if 'refused' in l).strip(), flush=True)
            text = said(sl, 'pkg install hello', 300)
            assert 'refused' in text and 'program of the boot image' in text, 'an older boot-image program under strict was not refused:\n' + text
            assert 'run hello' not in text and b'not a program' not in sl.data, text
            print('kernel-downgrade: strict:', next(l for l in text.splitlines() if 'refused' in l).strip(), flush=True)
            serve(AGELESS)
            text = said(sl, 'pkg install kernel', 300)
            assert 'refused' in text and 'no known age' in text and 'written to the ESP' not in text, 'a kernel of no known age under strict was not refused:\n' + text
            print('kernel-downgrade: strict:', next(l for l in text.splitlines() if 'refused' in l).strip(), flush=True)
            serve(OLD)
            text = said(sl, 'pkg install kernel --older', 300)
            assert "on the admin's word" in text and f'pkgd: kernel {OLD} written to the ESP' in text, '--older did not install the older kernel:\n' + text
            print('kernel-downgrade: strict, with --older:', next(l for l in text.splitlines() if "admin's word" in l).strip(), flush=True)
            text = said(sl, 'pkg rollback kernel', 300)
            back = re.search(r'version (\S+) installed again \(written to the ESP', text)
            # (Which version the store calls the one before is the store's affair: here the
            # older one, installed twice, comes back. What counts is that the kernel it
            # names is the one written.)
            assert back and back[1] in MARK and f'pkgd: kernel {back[1]} written to the ESP' in text, 'the rollback under strict wrote no kernel:\n' + text
            print('kernel-downgrade: strict: rollback still works:', back[0], flush=True)
            off(sl)
            got = on_disk(disk, kernel)
            assert got == MARK[back[1]], f'after the second rollback the boot partition holds {got!r}, not the kernel the list names'
            print('kernel-downgrade: the machine is off; the boot partition holds the kernel that rollback named', flush=True)
            ok = True
        finally:
            p.kill()
            repo.shutdown()
            p.wait(10)
            disk.unlink(missing_ok=True)
            os.environ.pop('PRISM_STRICT', None)
    print('kernel-downgrade: PASS' if ok else 'kernel-downgrade: FAIL')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
