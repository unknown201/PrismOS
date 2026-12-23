#!/usr/bin/env python3
"""What tools/fixtures/tpm-measured.sh needs from this PC (security review 4, M5 C).

From an image built with PRISM_BOOT_STUB=1 (out/prismos.img):

- where the last byte of the kernel's slot and of the ramdisk are in the image (the
  scenario changes them with the machine off: bytes nothing reads, so the machine still
  starts, and its measurement is another);
- out/tpm-measured-repo.tar: a package repository with one kernel package (the image's
  own kernel with the last bytes of its slot changed), to attach to the Linux VM as its
  third disk.

Prints the two offsets as `KERNEL_LAST=<n>` and `RAMDISK_LAST=<n>`: they replace
@KERNEL_LAST@ and @RAMDISK_LAST@ in the scenario, as the pool key replaces @KEY@.
"""
import io
import re
import subprocess
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_app_install as base  # noqa: E402  (tar)

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / 'out'
ESP = 129 << 20


def whole(head, data):
    """Where `data` lies in one piece in `head`."""
    found, at = [], head.find(data[:65536])
    while at >= 0:
        if head[at:at + len(data)] == data:
            found.append(at)
        at = head.find(data[:65536], at + 1)
    return found


def last_bytes(head, kernel, ramdisk):
    """The offsets in the image of the last byte of the kernel's slot and of the ramdisk."""
    rd = whole(head, ramdisk)
    assert len(rd) == 1, f'the ramdisk is on the boot partition in one piece {len(rd)} times, not once'
    # (The ramdisk carries the kernel's slot too, for the installer: that copy is not the file.)
    k = [at for at in whole(head, kernel) if not rd[0] <= at < rd[0] + len(ramdisk)]
    assert len(k) == 1, f"the kernel's slot is on the boot partition in one piece {len(k)} times outside the ramdisk, not once"
    assert kernel[-1] == 0 and ramdisk[-1] == 0, 'a last byte is not zero: the scenario puts a zero back'
    return k[0] + len(kernel) - 1, rd[0] + len(ramdisk) - 1


def main():
    with open(OUT / 'prismos.img', 'rb') as f:
        head = f.read(ESP)
    kernel, ramdisk = (OUT / 'kernel-slot.bin').read_bytes(), (OUT / 'initrd.tar').read_bytes()
    assert head.find(b'LOADER  EFI') >= 0, 'this image has no loader.efi beside its kernel: build it with PRISM_BOOT_STUB=1'
    k, r = last_bytes(head, kernel, ramdisk)
    print(f'KERNEL_LAST={k}')
    print(f'RAMDISK_LAST={r}')
    body = base.tar({'package.toml': b'[package]\nname = "kernel"\nversion = "9.9.9"\nkind = "kernel"\n', 'kernel-x86_64': kernel[:-16] + b'a newer kernel!!'})
    scratch = OUT / 'tpm-measured-kernel.tar'
    scratch.write_bytes(body)
    digest = re.search(r'\b[0-9a-f]{64}\b', subprocess.run(['cargo', 'xtask', 'digest', scratch], cwd=ROOT, capture_output=True, text=True, check=True).stdout)[0]
    scratch.unlink()
    index = f'# name version kind file size blake3\nkernel 9.9.9 kernel kernel-9.9.9.tar {len(body)} {digest}\n'.encode()
    with tarfile.open(OUT / 'tpm-measured-repo.tar', 'w') as t:
        for name, data in (('index.txt', index), ('kernel-9.9.9.tar', body)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    print(f'out/tpm-measured-repo.tar written ({(OUT / "tpm-measured-repo.tar").stat().st_size} bytes): the Linux VM\'s third disk')


if __name__ == '__main__':
    main()
