"""The sustained write of tools/zfs_real_write.py, rehearsed on a test pool of a real
pool's size, and real OpenZFS's opinion of the result.

    python tools/test_zfs_real_write.py [big MiB]

Copies of the big test pool (out/zfs-vm/big0.img, big1.img: two sparse 1.8 TiB images,
tools/sparse_image.py and tools/fixtures/zfs-base.sh) are attached as USB disks to a
local snapshot QEMU with the pool on its write list; the driver writes its files (a 2 GiB
file among them: two levels of indirect blocks, some thirty commits), reads them back and
turns the machine off. OpenZFS in its own VM then imports the pool unforced, finds every
file with the checksum PrismOS read, the files that were there before untouched, scrubs
clean, and zdb finds no leak.

Never touches a real disk. Needs `cargo xtask build` and the OpenZFS VM image.
"""
import hashlib
import os
import re
import shutil
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sparse_image
import zfs_real_write

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
VM = OUT / 'zfs-vm'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL = 14975 + PORTS
POOL = str(ROOT / 'target' / 'debug' / 'examples' / 'pool.exe')


def main():
    big = int(sys.argv[1]) if len(sys.argv) > 1 else 2048
    disks = [OUT / 'zfs-real-write0.img', OUT / 'zfs-real-write1.img']
    for n, disk in enumerate(disks):
        sparse_image.copy(VM / f'big{n}.img', disk)
    subprocess.run(['cargo', 'build', '-q', '-p', 'prism-zfs', '--examples'], cwd=ROOT, check=True)
    listed = subprocess.run([POOL, 'file', ','.join(str(d) for d in disks), 'datasets'], capture_output=True, text=True)
    guid = re.search(r'guid (\d+)', listed.stdout)[1]
    varsfile = OUT / 'ovmf-vars-zfsrealwrite.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '2048', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-fw_cfg', f'name=opt/prism/zfs-writable,string={guid}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot',
            '-device', 'qemu-xhci,id=xhci']
    for i, d in enumerate(disks):
        args += ['-drive', f'if=none,id=pool{i},format=raw,file={d}', '-device', f'usb-storage,drive=pool{i},bus=xhci.0']
    process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    try:
        time.sleep(3)
        with open(OUT / 'zfs-real-write-serial.log', 'wb') as log:
            sums = zfs_real_write.drive(SERIAL, 'tank:skydrive', log, big)
        process.wait(120)
    finally:
        process.kill()
        process.wait()
    ours = subprocess.run([POOL, 'file', ','.join(str(d) for d in disks), 'check', 'data'], capture_output=True, text=True)
    assert ours.returncode == 0 and 'accounting:' not in ours.stdout and 'sound' in ours.stdout, ours.stdout[-3000:]
    print('zfs-real-write: our checker finds the pool sound and exported', flush=True)
    folder = zfs_real_write.FOLDER
    manifest = ''.join(f'{sums[path]}  {folder}/{path}\n' for path in sorted(sums))
    digest = hashlib.sha256(manifest.encode()).hexdigest()
    zdb = ("t=0; while [ $t -lt 6 ]; do zdb -e -p /dev/loop0 -p /dev/loop1 -bcc tank > /tmp/zdb.txt 2>&1; [ $? -lt 128 ] && break; t=$((t+1)); done; grep -q 'No leaks' /tmp/zdb.txt && "
           "! grep -i 'mismatch\\|leaked space\\|assert\\|checksum error\\|unreachable' /tmp/zdb.txt || { tail -30 /tmp/zdb.txt; false; }")
    commands = ['zgenhostid -f 0a0b0c0d', zdb, 'zpool import -d /dev/loop0 -d /dev/loop1 tank',
                f"cd /tank/skydrive && [ \"$(find {folder} -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1)\" = {digest} ]",
                f"cd /tank/skydrive && [ $(ls {folder}/many-kept | wc -l) -eq 2048 ] && [ ! -e {folder}/many ] && [ ! -e {folder}/seed.bin ] && [ $(stat -c %s {folder}/cut.bin) -eq 100000000 ] && [ $(ls many | wc -l) -eq 3000 ]",
                f"cd /tank/skydrive && [ $(du -sm {folder}/zeros.bin | cut -f1) -le 1 ] && [ $(du -sm {folder}/cut.bin | cut -f1) -le 97 ] && [ $(du -sm {folder}/big.bin | cut -f1) -ge {big} ]",
                "zpool scrub -w tank && zpool status tank | grep -q 'errors: No known data errors' && ! zpool status tank | grep -q 'repaired [1-9]'",
                f'cd /tank/skydrive && rm {folder}/big.bin && dd if=/dev/urandom of=by-openzfs.bin bs=1k count=900 status=none && sync && zpool sync tank',
                "zpool scrub -w tank && zpool status tank | grep -q 'errors: No known data errors'", 'zpool export tank', zdb]
    judged = subprocess.run([sys.executable, str(ROOT / 'tools' / 'zfs_vm.py'), '--log', str(VM / 'real-write-console.log'), '--disk', str(disks[0]), '--disk', str(disks[1]), '--'] + commands, capture_output=True, text=True)
    (OUT / 'zfs-real-write-judge.log').write_text(judged.stdout + judged.stderr)
    if judged.returncode != 0:
        lines = judged.stdout.splitlines()
        for at, line in enumerate(lines):
            if line.startswith('[') and line != '[0]':
                start = max(k for k in range(at) if lines[k].startswith('$ '))
                print('\n'.join(lines[start:at + 1])[-3000:])
        raise SystemExit('zfs-real-write: OpenZFS does not accept what PrismOS wrote')
    print('zfs-real-write: OpenZFS imports the pool unforced, finds every file as PrismOS read it, scrubs clean, frees the large file and writes on top; zdb finds no leak')
    print('zfs-real-write: OK')


if __name__ == '__main__':
    main()
