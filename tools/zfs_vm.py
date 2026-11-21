#!/usr/bin/env python3
"""Real OpenZFS in a throwaway Linux VM, as the judge of what prism-zfs writes.

Boots the Alpine "virt" ISO in QEMU (nothing is installed: the system lives in memory),
adds the ZFS packages, attaches pool image files as virtio disks (/dev/vda, /dev/vdb, ...)
and runs shell commands, printing their output. The VM never sees a real disk.

    python tools/zfs_vm.py --disk out/zfs-vm/a.img --disk out/zfs-vm/b.img -- \
        "zpool import -d /dev -a" "zpool status" "zpool export -a"
    python tools/zfs_vm.py --script file.sh --disk ...     # one command per line

Each command's exit status is printed; the tool exits 1 if any failed (prefix a command
with '-' to allow it to fail). The ISO is out/zfs-vm/alpine-virt-*.iso (see ISO_URL).
"""
import argparse
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VM = ROOT / 'out' / 'zfs-vm'
ISO_URL = 'https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-virt-3.24.4-x86_64.iso'
ISO_SHA256 = '157d353f8e54252cad2d9812a0d56bb7fa2231fc154a110e1d180d7480ef8b4f'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'whpx')
MARK = '@@done'


class Guest:
    def __init__(self, disks, memory='2048', log=None):
        iso = VM / ISO_URL.rsplit('/', 1)[1]
        if not iso.exists():
            raise SystemExit(f'{iso} is missing: download {ISO_URL} (sha256 {ISO_SHA256})')
        args = [str(QEMU), '-machine', 'q35', '-m', memory, '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else []),
                '-nographic', '-no-reboot', '-cdrom', str(iso), '-boot', 'd', '-nic', 'user,model=virtio-net-pci']
        for disk in disks:
            args += ['-drive', f'file={disk},if=virtio,format=raw,cache=writethrough']
        self.proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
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
        self.proc.stdin.write(line.encode() + b'\n')
        self.proc.stdin.flush()

    def login(self):
        self.wait_for('login:', 240)
        self.send('root')
        time.sleep(1)
        # No echo and no prompt: what comes back is only what commands print.
        self.send("stty -echo; export PS1=''; echo ready@@")
        self.wait_for('ready@@\r\n', 30)

    def run(self, command, timeout=600):
        """(exit status, output) of a shell command."""
        # One line, and no terminal input for the command: a program that reads the
        # console would swallow what we type next.
        self.send(f"( {command} ) </dev/null; echo; echo {MARK} $?")
        out = self.wait_for(MARK, timeout)
        status = int(self.wait_for('\n', 10).strip())
        return status, out[:-len(MARK)].replace('\r\n', '\n').strip('\n')

    def setup_zfs(self):
        steps = ['ip link set eth0 up && udhcpc -i eth0 -q -n 2>&1 | tail -1',
                 "echo https://dl-cdn.alpinelinux.org/alpine/v3.24/main > /etc/apk/repositories",
                 'apk add -q zfs zfs-virt 2>&1 | tail -3', 'modprobe zfs', 'zfs version']
        for step in steps:
            status, out = self.run(step)
            if status != 0:
                raise SystemExit(f'VM setup failed at {step!r}:\n{out}')
        return out

    def stop(self):
        try:
            self.send('poweroff')
            self.proc.wait(60)
        except Exception:
            self.proc.kill()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--disk', action='append', default=[], help='a pool image file (raw); becomes /dev/vda, /dev/vdb, ...')
    ap.add_argument('--script', help='a file with one command per line')
    ap.add_argument('--log', default=str(VM / 'console.log'))
    ap.add_argument('commands', nargs='*')
    options = ap.parse_args()
    commands = list(options.commands)
    if options.script:
        commands += [l for l in Path(options.script).read_text().splitlines() if l.strip() and not l.startswith('#')]
    guest = Guest(options.disk, log=options.log)
    failed = False
    try:
        guest.login()
        print('# ' + guest.setup_zfs().replace('\n', ' '), flush=True)
        for command in commands:
            allowed = command.startswith('-')
            status, out = guest.run(command.lstrip('-'))
            print(f'$ {command}\n{out}\n[{status}]', flush=True)
            failed |= status != 0 and not allowed
    finally:
        guest.stop()
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
