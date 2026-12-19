#!/usr/bin/env python3
"""Real OpenZFS in a throwaway Linux VM, as the judge of what prism-zfs writes.

    python tools/zfs_vm.py --install      # once: Alpine with ZFS onto out/zfs-vm/alpine.qcow2
    python tools/zfs_vm.py --disk out/zfs-vm/a.img --disk out/zfs-vm/b.img -- \
        "zpool import -d /dev -a" "zpool status" "zpool export -a"
    python tools/zfs_vm.py --script file.sh --disk ...     # one command per line

The install boots the Alpine "virt" ISO in QEMU and puts the system on its own image
(the ISO's kernel is older than the repository's ZFS module, so the kernel has to come
from the repository too). A run boots that image without keeping changes to it, attaches
pool image files as virtio disks (/dev/vdb, /dev/vdc, ...: /dev/vda is the system) and
runs shell commands, printing their output and exit status; it exits 1 if any failed
(prefix a command with '-' to allow it to fail). The VM never sees a real disk.
"""
import argparse
import os
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VM = ROOT / 'out' / 'zfs-vm'
# Which OpenZFS judges: PRISM_ZFS_VM=2.4 (the default; Alpine 3.24, OpenZFS 2.4.x) or
# PRISM_ZFS_VM=2.3 (Alpine 3.22, OpenZFS 2.3.x: the series the Proxmox host runs).
RELEASES = {
    '2.4': ('3.24', 'alpine-virt-3.24.4-x86_64.iso', '157d353f8e54252cad2d9812a0d56bb7fa2231fc154a110e1d180d7480ef8b4f', 'alpine.qcow2'),
    '2.3': ('3.22', 'alpine-virt-3.22.8-x86_64.iso', '93ccf2243ee4fc19c78063774f92ff3d328390bae76bda5bfeaf42db46ce5059', 'alpine-zfs-2.3.qcow2'),
}
ALPINE, ISO, ISO_SHA256, IMAGE = RELEASES[os.environ.get('PRISM_ZFS_VM', '2.4')]
ISO_URL = f'https://dl-cdn.alpinelinux.org/alpine/v{ALPINE}/releases/x86_64/{ISO}'
REPOSITORY = f'https://dl-cdn.alpinelinux.org/alpine/v{ALPINE}/main'
SYSTEM = VM / IMAGE
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'whpx')
MARK = '@@done'


class Guest:
    def __init__(self, disks, install=False, memory='2048', log=None):
        args = [str(QEMU), '-machine', 'q35', '-m', memory, '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else []),
                '-nographic', '-no-reboot', '-nic', 'user,model=virtio-net-pci']
        if install:
            iso = VM / ISO_URL.rsplit('/', 1)[1]
            if not iso.exists():
                raise SystemExit(f'{iso} is missing: download {ISO_URL} (sha256 {ISO_SHA256})')
            args += ['-cdrom', str(iso), '-boot', 'd', '-drive', f'file={SYSTEM},if=virtio,format=qcow2']
        else:
            if not SYSTEM.exists():
                raise SystemExit(f'{SYSTEM} is missing: run this tool with --install first')
            args += ['-drive', f'file={SYSTEM},if=virtio,format=qcow2,snapshot=on']
        for disk in disks:
            args += ['-drive', f'file={disk},if=virtio,format=raw,cache=writethrough']
        self.proc = qemu_tmp.popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.buffer = b''
        self.lock = threading.Condition()
        self.log = open(log, 'wb') if log else None
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        while True:
            chunk = self.proc.stdout.read1(4096)
            if not chunk:
                break
            if self.log:
                self.log.write(chunk)
                self.log.flush()
            with self.lock:
                self.buffer += chunk
                self.lock.notify_all()

    def wait_for(self, text, timeout):
        """Everything up to and including `text`, consumed from the console."""
        text, deadline = text.encode(), time.time() + timeout
        with self.lock:
            while text not in self.buffer:
                left = deadline - time.time()
                if left <= 0 or self.proc.poll() is not None and text not in self.buffer:
                    raise SystemExit(f'the VM did not print {text!r}; console tail:\n' + self.buffer[-2000:].decode(errors='replace'))
                self.lock.wait(min(left, 1))
            at = self.buffer.index(text) + len(text)
            out, self.buffer = self.buffer[:at], self.buffer[at:]
        return out.decode(errors='replace')

    def send(self, line):
        # Paced: the emulated serial port drops characters that arrive in a burst.
        data = line.encode() + b'\n'
        for at in range(0, len(data), 8):
            self.proc.stdin.write(data[at:at + 8])
            self.proc.stdin.flush()
            time.sleep(0.01)

    def login(self):
        self.wait_for('login:', 240)
        self.send('root')
        time.sleep(1)
        # No echo and no prompt: what comes back is only what commands print.
        self.send("stty -echo; export PS1=''; echo ready@@")
        self.wait_for('ready@@\r\n', 30)

    def run(self, command, timeout=900):
        """(exit status, output) of a shell command."""
        # One line, and no terminal input for the command: a program that reads the
        # console would swallow what we type next.
        self.send(f"( {command} ) </dev/null; rc=$?; echo; echo {MARK} $rc")
        out = self.wait_for(MARK, timeout)
        status = int(self.wait_for('\n', 10).strip())
        return status, out[:-len(MARK)].replace('\r\n', '\n').strip('\n')

    def must(self, steps):
        out = ''
        for step in steps:
            status, out = self.run(step)
            if status != 0:
                raise SystemExit(f'the VM failed at {step!r}:\n{out}')
        return out

    def stop(self):
        try:
            self.send('poweroff')
            self.proc.wait(60)
        except Exception:
            self.proc.kill()


def install(log):
    VM.mkdir(parents=True, exist_ok=True)
    subprocess.run([str(QEMU.with_name('qemu-img.exe')), 'create', '-q', '-f', 'qcow2', str(SYSTEM), '4G'], check=True)
    guest = Guest([], install=True, log=log)
    try:
        guest.login()
        print(guest.must([
            'ip link set eth0 up && udhcpc -i eth0 -q -n >/dev/null 2>&1',
            f'echo {REPOSITORY} > /etc/apk/repositories && apk update -q',
            # The system, with the repository's current kernel, on the disk; console on serial.
            'ERASE_DISKS=/dev/vda KERNELOPTS="console=ttyS0,115200" setup-disk -q -m sys -k virt /dev/vda 2>&1 | tail -5',
            'mount /dev/vda3 /mnt && apk --root /mnt add -q zfs zfs-virt 2>&1 | tail -3; ls /mnt/lib/modules/*/extra/zfs*',
            # One serial login only (the installer already enables it when the console is serial).
            "grep -q '^ttyS0' /mnt/etc/inittab || sed -i 's/^#ttyS0/ttyS0/' /mnt/etc/inittab; grep -c '^ttyS0' /mnt/etc/inittab",
            'echo zfs > /mnt/etc/modules && umount /mnt && sync',
        ]))
    finally:
        guest.stop()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--install', action='store_true', help='build the system image (downloads packages)')
    ap.add_argument('--disk', action='append', default=[], help='a pool image file (raw); they become /dev/vdb, /dev/vdc, ...')
    ap.add_argument('--script', help='a file with one command per line')
    ap.add_argument('--kill', action='store_true', help='end by stopping the VM dead, as a power cut would (pools stay imported, logs unreplayed)')
    ap.add_argument('--log', default=str(VM / 'console.log'))
    ap.add_argument('commands', nargs='*')
    options = ap.parse_args()
    if options.install:
        install(options.log)
        return
    commands = list(options.commands)
    if options.script:
        commands += [l for l in Path(options.script).read_text().splitlines() if l.strip() and not l.startswith('#')]
    guest = Guest(options.disk, log=options.log)
    failed = False
    try:
        guest.login()
        # Whole-disk vdevs would be partitioned (and need udev): a loop device over each
        # disk is taken as it is, so a pool's first label is at byte 0 of its image file.
        loops = [f'losetup /dev/loop{i} /dev/vd{chr(98 + i)}' for i in range(len(options.disk))]
        print('# ' + guest.must(['modprobe zfs', *loops, 'zfs version']).replace('\n', ' '), flush=True)
        for command in commands:
            allowed = command.startswith('-')
            status, out = guest.run(command.lstrip('-'))
            print(f'$ {command}\n{out}\n[{status}]', flush=True)
            failed |= status != 0 and not allowed
        if options.kill:
            guest.proc.kill()
    finally:
        guest.stop()
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
