"""Local QEMU checks of the base system and install manifests (minimal-base proposal, steps
M2 and M3).

    cargo xtask build --install system/base.install.toml
    python -B tools/test_minimal_base.py            # the base
    cargo xtask build --install tools/minimal-base/linux-busybox.install.toml
    python -B tools/test_minimal_base.py --apply    # a manifest applied, then a second boot
    cargo xtask build
    python -B tools/test_minimal_base.py --full     # the default image

- base: no linuxd, sharefsd, gpud or detectd; a Linux program is refused with what to
  install; `ps` still answers; the boot media's manifest (base) installs nothing; the
  admin interface (webd, gate) comes up.
- --probes (base + dev-probes): hello-linux is refused for want of linuxd.
- --apply: linux and busybox are bundled; the host's manifest (fw_cfg opt/prism/install,
  which wins over the boot media's) names them plus a network and a rule. After boot
  linuxd runs, `run busybox ls /` works, the network and rule exist, `pkg apply <store
  path>` adds a rule once. A second boot of the same disk (a qcow2 overlay over the image)
  does not apply the manifest again.
- --full: the default image; the four optional services run, a Linux program runs.

Never deploys or uploads. PRISM_TEST_PORTS=n moves the serial port by n;
PRISM_TEST_ACCEL=whpx runs at host speed.
"""
import argparse
import os
import secrets
import shutil
import socket
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL = 14855 + PORTS
OPTIONAL = ['linuxd', 'sharefsd', 'gpud', 'detectd']

HOST_MANIFEST = '''# tools/test_minimal_base.py --apply: handed over by the host (fw_cfg)
[install]
name = "host-test"
packages = ["linux", "busybox"]

[[network]]
name = "cameras"
vlan = 5

[[policy]]
allow = "use network:cameras to user:alice"

[[share]]
name = "ignored-by-this-version"
'''


class Guest:
    """One QEMU boot with the serial line on a TCP port."""

    def __init__(self, args, log_path):
        self.log = open(log_path, 'ab')
        self.process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        deadline = time.monotonic() + 30
        self.serial = None
        while self.serial is None:
            try:
                self.serial = socket.create_connection(('127.0.0.1', SERIAL), 1)
                self.serial.settimeout(.2)
            except OSError:
                if self.process.poll() is not None or time.monotonic() >= deadline:
                    raise
                time.sleep(.1)
        self.seen = b''

    def close(self):
        self.process.kill()
        self.process.wait()
        self.log.close()

    def until(self, marker, timeout=60):
        data = b''
        end = time.monotonic() + timeout
        while marker not in data and time.monotonic() < end:
            try:
                chunk = self.serial.recv(65536)
                if not chunk:
                    raise RuntimeError('QEMU serial closed')
                data += chunk
                self.log.write(chunk)
                self.log.flush()
            except socket.timeout:
                pass
        self.seen += data
        assert marker in data, f'no {marker!r} within {timeout} s:\n' + data.decode(errors='replace')[-3000:]
        return data

    def wait_seen(self, marker, timeout=120):
        """A boot line that may already have gone by, up to its end."""
        if marker not in self.seen:
            self.until(marker, timeout)
        at = self.seen.index(marker)
        end = time.monotonic() + 30
        while b'\n' not in self.seen[at:] and time.monotonic() < end:
            try:
                self.until(b'\n', 1)
            except AssertionError:
                pass
        return line_with(self.seen, marker.decode())

    def command(self, line, expect, timeout=30):
        self.serial.sendall(line.encode() + b'\r')
        out = self.until(b'prism> ', timeout)
        assert expect in out, f'{line}: no {expect!r}:\n' + out.decode(errors='replace')[-3000:]
        return out

    def services(self):
        svc = self.command('svc list', b'SERVICE')
        return {line.split()[0] for line in svc.decode(errors='replace').splitlines() if line.split() and line.split()[0] != 'SERVICE'}

    def busybox_ls(self):
        # The program's output follows the prompt: `ls /` lists the rootfs's test/.
        mark = len(self.seen)
        self.command('run busybox ls /', b'started busybox', 60)
        if b'\ntest' not in self.seen[mark:]:
            self.until(b'test', 60)
        print('run busybox ls /: ok')

    def admin_interface(self):
        # webd and gate are autostart workloads, placed by procd's leader after boot.
        end = time.monotonic() + 90
        while True:
            text = self.command('ps', b'PROGRAM', 30).decode(errors='replace')
            if 'webd' in text and 'gate' in text:
                break
            assert time.monotonic() < end, 'webd and gate did not start:\n' + text
            time.sleep(3)
        print('webd and gate running')


def utilities(g):
    """Each native utility (minimal-base step M5) once, over a small tree in the store."""
    def check(line, *expect, absent=()):
        out = g.command(line, b'prism> ', 30)
        text = out.decode(errors='replace')
        for e in expect:
            assert e in text, f'{line}: no {e!r}:\n{text}'
        for e in absent:
            assert e not in text, f'{line}: {e!r} should not be there:\n{text}'
        print(f'{line:<44} ok')

    check('mkdir -p /t/sub')
    check('store put /t/a.txt alpha\\nbeta gamma\\nGamma delta', 'wrote 28 bytes')
    check('ls /t', 'a.txt', 'sub/')
    check('cat /t/a.txt', 'alpha', 'beta gamma', 'Gamma delta')
    check('head -n 1 /t/a.txt', 'alpha', absent=('beta',))
    check('tail -n 1 /t/a.txt', 'Gamma delta', absent=('alpha',))
    check('wc /t/a.txt', '       2       5       28 /t/a.txt')
    check('wc -l /t/a.txt', '       2 /t/a.txt')
    check('grep -i gamma /t/a.txt', 'beta gamma', 'Gamma delta', absent=('alpha',))
    check('grep -n beta /t/a.txt', '2:beta gamma')
    check('grep -v a /t/a.txt', '(no match)')
    check('grep ^G.*a$ /t/a.txt', 'Gamma delta', absent=('beta gamma',))
    check('grep -c -i gamma /t/a.txt', '\r\n2\r\n')
    check('cp /t/a.txt /t/sub', 'to /t/sub/a.txt')
    check('grep -r -n delta /t', '/t/a.txt:3:Gamma delta', '/t/sub/a.txt:3:Gamma delta')
    check('grep -l -r alpha /t', '/t/a.txt', '/t/sub/a.txt')
    check('mv /t/sub/a.txt /t/b.txt', '/t/sub/a.txt -> /t/b.txt')
    check('ls /t/sub', '(empty)')
    check('touch /t/empty', 'created /t/empty')
    check('stat /t/empty', 'size     0 B')
    check('stat /t/b.txt', 'blake3:', 'aliases  /t/b.txt')
    check('du /t', '56 B  /t (3 files)')
    check('rm /t/b.txt', 'deleted /t/b.txt')
    check('ls /t', 'a.txt', 'empty', absent=('b.txt',))
    check('hexdump /t/a.txt', '00000000  61 6c 70 68 61 0a', '|alpha.beta gamma|', '0000001c')
    check('find readme', '1 node(s)')
    check('df', 'USE%', '%  ')
    check('date', 'UTC')
    t0 = time.monotonic()
    check('sleep 1')
    assert time.monotonic() - t0 >= 1, 'sleep 1 returned early'
    check('help', 'grep [-i -n -v -c -l -F -r]', 'hexdump')
    check('cat /t/missing', 'cat: /t/missing:')
    check('store ls /t', 'a.txt')
    check('store cat /t/a.txt', 'beta gamma')


def line_with(out, needle):
    return next(l.strip() for l in out.decode(errors='replace').splitlines() if needle in l)


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--full', action='store_true', help='the default (full) image: the optional services run')
    mode.add_argument('--probes', action='store_true', help='a base + dev-probes image: hello-linux is refused for want of linuxd')
    mode.add_argument('--config', action='store_true', help='the default image: a web admin cannot change system config, the console can (tools/test_console_config.py)')
    mode.add_argument('--apply', action='store_true', help='base + linux + busybox: a host manifest applied once, across two boots')
    parser.add_argument('--utils', action='store_true', help='with the base: each native file utility once')
    options = parser.parse_args()
    if options.config:
        import test_console_config
        return test_console_config.main()
    name ='full' if options.full else 'probes' if options.probes else 'apply' if options.apply else 'base'

    names = {m.name for m in tarfile.open(OUT / 'initrd.tar')}
    install = tarfile.open(OUT / 'initrd.tar').extractfile('etc/install.toml').read().decode()
    if options.full:
        assert set(OPTIONAL) <= names, 'build the default image first (cargo xtask build)'
    elif options.apply:
        assert 'linuxd' in names and 'busybox.manifest.toml' in names and 'gpud' not in names, \
            'build with --install tools/minimal-base/linux-busybox.install.toml first'
    else:
        assert not set(OPTIONAL) & names, 'build the base first (cargo xtask build --install system/base.install.toml)'
        assert 'busybox.manifest.toml' not in names
        if options.probes:
            assert 'hello-linux.manifest.toml' in names, 'build base + dev-probes first'
        else:
            assert 'name = "base"' in install
    key = OUT / 'dev-pool.key'
    if not key.is_file():
        key.write_text(secrets.token_hex(32) + '\n')
    varsfile = OUT / 'ovmf-vars-minimal.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    if options.apply:
        # Two boots of one disk: a fresh qcow2 overlay over the image keeps the first boot's
        # store for the second, and leaves the image alone.
        disk = OUT / 'minimal-apply.qcow2'
        disk.unlink(missing_ok=True)
        subprocess.run([str(QEMU.parent / 'qemu-img.exe'), 'create', '-q', '-f', 'qcow2', '-b', str(OUT / 'prismos.img'), '-F', 'raw', str(disk)], check=True)
        drive = f'format=qcow2,file={disk},if=none,id=disk0'
    else:
        drive = f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on'
    args = [str(QEMU), '-machine', 'q35', '-m', '1024', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', drive,
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={key}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot']
    if options.apply:
        host = OUT / 'minimal-host.install.toml'
        host.write_text(HOST_MANIFEST)
        args += ['-fw_cfg', f'name=opt/prism/install,file={host}']
    log_path = OUT / f'minimal-{name}-serial.log'
    log_path.unlink(missing_ok=True)

    g = Guest(args, log_path)
    try:
        g.until(b'prism> ', 120)
        boot = g.seen
        listed = g.services()
        for svc_name in OPTIONAL:
            if options.full or (options.apply and svc_name == 'linuxd'):
                assert svc_name in listed, f'svc list lacks {svc_name}'
            else:
                assert svc_name not in listed, f'svc list has {svc_name}'
                assert f'init: {svc_name}: not installed'.encode() in boot, f'init did not say {svc_name} is not installed'
        print('svc list:', ' '.join(sorted(listed)))
        if options.apply:
            applied = g.wait_seen(b'pkgd: install manifest host-test:')
            print(applied)
            assert 'FAILED' not in applied and 'linux bundled' in applied and 'busybox bundled' in applied
            assert 'network cameras vlan 5 defined' in applied and 'added' in applied
            assert b'unknown section [[share]], ignored' in g.seen
            g.busybox_ls()
            g.command('net networks', b'cameras', 30)
            g.command('policy', b'use network:cameras to user:alice', 30)
            out = g.command('pkg list', b'GROUP', 30)
            print('pkg list:', line_with(out, 'linux '), '|', line_with(out, 'busybox '), '|', line_with(out, 'gpu '))
            assert 'bundled' in line_with(out, 'busybox ') and 'not installed' in line_with(out, 'gpu ')
            # `pkg apply`: a manifest in the store, applied now; a second time adds nothing.
            g.command('store put /etc/extra.install.toml [install]\\nname = "extra"\\n[[policy]]\\nallow = "run program:busybox to user:alice"', b'prism> ', 30)
            print(line_with(g.command('pkg apply /etc/extra.install.toml', b'added', 60), 'install manifest extra'))
            print(line_with(g.command('pkg apply /etc/extra.install.toml', b'already there', 60), 'install manifest extra'))
            g.admin_interface()
            # Let the store settle before the power goes.
            time.sleep(5)
            g.close()
            # The second boot: the host's manifest is recorded as applied.
            g = Guest(args, log_path)
            g.until(b'prism> ', 120)
            print(g.wait_seen(b'already applied'))
            assert b'pkgd: applying install manifest' not in g.seen, 'applied again on the second boot'
            assert 'linuxd' in g.services()
            g.busybox_ls()
            g.command('net networks', b'cameras', 30)
            print('second boot: not applied again; linuxd, busybox, the network as before')
        elif not options.full:
            # The boot media's manifest is the base: nothing beyond it.
            g.wait_seen(b'install manifest base: nothing beyond the base')
            # busybox is not in the base: procd says which package has it.
            out = g.command('run busybox', b'pkg install busybox', 30)
            print('run busybox:', line_with(out, 'pkg install'))
            if options.probes:
                # A Linux program whose manifest is here (dev-probes) but whose layer is not:
                # refused with what to install, not left blocking on linuxd.
                out = g.command('run hello-linux', b'pkg install linux', 30)
                print('run hello-linux:', line_with(out, 'pkg install'))
            else:
                out = g.command('pkg list', b'GROUP', 30)
                assert 'not installed' in line_with(out, 'linux ') and 'not installed' in line_with(out, 'linux-tools ')
            g.command('svc start linuxd', b'not installed', 30)
            g.command('svc start webd', b'not an optional service', 30)
            if options.utils:
                utilities(g)
        else:
            # The boot media's manifest (full): every group is bundled.
            applied = g.wait_seen(b'pkgd: install manifest full:')
            assert 'FAILED' not in applied, applied
            # The optional services started at boot, linuxd with its large slot table.
            g.command('run hello-linux', b'hello from a static musl binary', 60)
            g.command('svc start linuxd', b'already running', 30)
            print('run hello-linux: ok')
        # ps asks linuxd for its processes when it runs: it must answer either way.
        g.command('ps', b'PROGRAM', 30)
        g.admin_interface()
        print('PASSED', name)
    finally:
        g.close()


if __name__ == '__main__':
    main()
