"""VLAN acceptance (proposal 2026-11-13, V2 and V3) in an isolated QEMU snapshot.
Run after cargo xtask build. Uses only Python's standard library and QEMU.

One node, QEMU's user network (10.0.2.0/24), the NIC's frames dumped to out/vlan-wire.pcap:

- `net define cameras vlan 125`; vlan-a (10.0.2.50) and vlan-b (10.0.2.52) list the
  `cameras` network, vlan-c (10.0.2.51) the untagged `lan`.
- vlan-a without `use network:cameras` does not start, and the refusal is audited; granted,
  it starts on VLAN 125.
- vlan-b reaches vlan-a (both on VLAN 125, looped tagged inside netd).
- vlan-c, on the same subnet but untagged, and the node itself cannot reach vlan-a, while
  the node reaches vlan-c (so the untagged path works).
- The wire carries vlan-a's frames tagged with VID 125 and never untagged.

With the python-probe runtime in out/linux (V4; `python tools/test_vlan.py prepare` adds
tools/fixtures/python-vlan.py to its root file system, then `cargo xtask build`): vlan-py, a
Linux program on `lan` (10.0.2.60) and `cameras` (10.9.125.20, listen = true), reaches
vlan-d on the VLAN and vlan-c on the LAN by destination, a forked child too, and its
wildcard listener answers on the VLAN but not on the LAN.
"""
import os
from pathlib import Path

import dev_volume
import shutil
import socket
import struct
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
# PRISM_TEST_PORTS=n moves the serial port by n (two checkouts at once), as test_linux_loader.
SERIAL = 14755 + int(os.environ.get("PRISM_TEST_PORTS", "0"))
PCAP = OUT / 'vlan-wire.pcap'
LINUX = OUT / 'linux'


def prepare():
    """Add python-vlan.py to the python-probe root file system as /vlan.py."""
    import io
    import tarfile
    rootfs = LINUX / 'python-probe-rootfs.tar'
    with tarfile.open(rootfs, 'a') as tar:
        if 'vlan.py' in tar.getnames():
            tar.close()
            rootfs.write_bytes(b''.join(_without(rootfs, 'vlan.py')))
    data = (ROOT / 'tools/fixtures/python-vlan.py').read_bytes()
    with tarfile.open(rootfs, 'a') as tar:
        info = tarfile.TarInfo('vlan.py')
        info.size = len(data)
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(data))
    print(f'vlan: added vlan.py to {rootfs}')


def _without(path, name):
    import io
    import tarfile
    out = io.BytesIO()
    with tarfile.open(path) as src, tarfile.open(fileobj=out, mode='w') as dst:
        for m in src.getmembers():
            if m.name != name:
                dst.addfile(m, src.extractfile(m) if m.isfile() else None)
    yield out.getvalue()


def connect(port):
    deadline = time.monotonic() + 60
    last_error = None
    while time.monotonic() < deadline:
        try:
            s = socket.create_connection(('127.0.0.1', port), 1)
            s.settimeout(.2)
            return s
        except OSError as e:
            last_error = e
            time.sleep(.1)
    raise RuntimeError(f'port {port} did not start: {last_error}')


def frames(path):
    """(dst, src, ethertype, vid or None, inner ethertype, payload) per frame of a pcap."""
    data = path.read_bytes()
    magic = struct.unpack('<I', data[:4])[0]
    order = '<' if magic in (0xa1b2c3d4, 0xa1b23c4d) else '>'
    at = 24
    while at + 16 <= len(data):
        _, _, incl, _ = struct.unpack(order + 'IIII', data[at:at + 16])
        f = data[at + 16:at + 16 + incl]
        at += 16 + incl
        if len(f) < 14:
            continue
        et = struct.unpack('>H', f[12:14])[0]
        if et == 0x8100 and len(f) >= 18:
            vid = struct.unpack('>H', f[14:16])[0] & 0xfff
            yield f[:6], f[6:12], et, vid, struct.unpack('>H', f[16:18])[0], f[18:]
        else:
            yield f[:6], f[6:12], et, None, et, f[14:]


# --netd-fault: with a netd built with PRISM_NETD_FAULT_TEST=1 (`PRISM_NETD_FAULT_TEST=1
# cargo xtask build`; it skips its frame check, so a read-only frame faults it as it once
# did). While vlan-mix runs (two networks: the VLAN and the LAN) a probe makes netd fault
# once: netd ends as a whole, init restarts it, procd brings every workload's interfaces
# up again under their ids, and vlan-mix reaches both networks again without restarting.
# Connections and listeners go with the netd that ended: the listening probes listen again.
FAULT = '--netd-fault' in sys.argv[1:]


def main():
    varsfile = OUT / 'ovmf-vars-vlan.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    if PCAP.exists():
        PCAP.unlink()
    args = [str(QEMU), '-machine', 'q35', '-m', '1024', '-smp', '2', '-cpu', 'Nehalem',
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0',
            '-device', os.environ.get('PRISM_TEST_NIC', 'virtio-net-pci') + ',netdev=net0',
            '-object', f'filter-dump,id=wire,netdev=net0,file={PCAP}',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off',
            '-display', 'none', '-no-reboot', *dev_volume.args(OUT)]
    # Every Linux program runs in a linuxd instance of its own (the default since the
    # 2026-11-21 design note); PRISM_LINUX_INSTANCE=0: the host's fallback, the node-wide
    # linuxd (fw_cfg opt/prism/linux-instance=0).
    if os.environ.get('PRISM_LINUX_INSTANCE') == '0':
        args += ['-fw_cfg', 'name=opt/prism/linux-instance,string=0']
    # N12: PRISM_LINUX_DECLARED=1 or 0 sets the host's opt/prism/linux-declared (unset: the
    # build's default): Linux programs reach the network and the store only as declared.
    if os.environ.get('PRISM_LINUX_DECLARED') in ('0', '1'):
        args += ['-fw_cfg', f"name=opt/prism/linux-declared,string={os.environ['PRISM_LINUX_DECLARED']}"]
    # Rules that are logged only until named (opt/prism/strict; review 4, M9 and M10).
    if os.environ.get('PRISM_STRICT'):
        args += ['-fw_cfg', f"name=opt/prism/strict,string={os.environ['PRISM_STRICT'].replace(',', ',,')}"]
    log = open(OUT / 'vlan-serial.log', 'wb')
    errors = open(OUT / 'vlan-qemu.log', 'wb')
    process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    serial = None
    seen = ''
    results = []

    def check(name, ok, detail=''):
        results.append((name, ok))
        print(f'vlan: {name:<58} {"ok" if ok else "FAILED"}', flush=True)
        if not ok and detail:
            print(detail[-2500:], flush=True)

    try:
        serial = connect(SERIAL)

        def pump(seconds):
            nonlocal seen
            end = time.monotonic() + seconds
            data = b''
            while time.monotonic() < end:
                try:
                    b = serial.recv(65536)
                    if not b:
                        raise RuntimeError('serial closed')
                    data += b
                    log.write(b)
                    log.flush()
                except socket.timeout:
                    pass
            text = data.decode(errors='replace')
            seen += text
            return text

        def wait_for(needle, seconds):
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                if needle in seen:
                    return True
                pump(.5)
            return needle in seen

        def wait_for_after(mark, needle, seconds):
            end = time.monotonic() + seconds
            while time.monotonic() < end and needle not in seen[mark:]:
                pump(.5)
            return needle in seen[mark:]

        def command(cmd, seconds=3):
            serial.sendall(cmd.encode() + b'\r')
            data = pump(seconds)
            print('>', cmd, '\n', data[-1200:], flush=True)
            return data

        def command_whole(cmd, seconds=30):
            # Its whole answer: up to the next prompt (a fixed few seconds lost the answer
            # when the boot's install manifest was still being applied: the 27/29 flake).
            mark = len(seen)
            serial.sendall(cmd.encode() + b'\r')
            end = time.monotonic() + seconds
            while time.monotonic() < end and 'prism> ' not in seen[mark:]:
                pump(.5)
            pump(.5)
            data = seen[mark:]
            print('>', cmd, '\n', data[-1200:], flush=True)
            return data

        if not wait_for('prism>', 60):
            raise RuntimeError('no shell prompt:\n' + seen[-3000:])
        # The leader acts 15 s after boot.
        pump(12)
        check('net define cameras vlan 125', 'VLAN 125 defined' in command_whole('net define cameras vlan 125'))
        check('net networks lists it', 'cameras' in command('net networks'))
        check('net define refuses a reserved name', 'built in' in command('net define lan vlan 7'))

        command('run vlan-a')
        check('vlan-a refused without use network:cameras',
              wait_for('workload vlan-a: not allowed', 30), seen)
        check('the refusal is audited', 'network:cameras' in command('user audit 40 network', 4))
        check('policy allow use network:cameras to svc:vlan-a',
              'rule added' in command('policy allow use network:cameras to svc:vlan-a'))
        check('vlan-a up on VLAN 125', wait_for('vlan-a: interface', 40) and '(vlan 125)' in seen, seen)
        check('vlan-a listens', wait_for('vlan-probe a: listening', 20), seen)

        command('policy allow use network:cameras to svc:vlan-b')
        command('run vlan-b')
        command('run vlan-c')
        # `frames`: its first answer is read through a read-only view of a frame, which netd
        # must refuse rather than write into (a fault took netd down), then read-write.
        command('run vlan-probe n connect 10.0.2.50 10.0.2.51' if FAULT else 'run vlan-probe n frames connect 10.0.2.50 10.0.2.51')
        check('vlan-b reaches vlan-a on the VLAN', wait_for('vlan-probe b: 10.0.2.50 answered', 60), seen)
        check('the node reaches vlan-c (untagged)', wait_for('vlan-probe n: 10.0.2.51 answered', 60), seen)
        if not FAULT:
            check('netd refuses a read-only frame for a receive, and reads into a writable one',
                  'vlan-probe: frames: a read-only view refused; the frame read 4 bytes' in seen, seen[-3000:])
        pump(10)
        check('vlan-c (untagged) cannot reach vlan-a',
              'vlan-probe c: 10.0.2.50 unreachable' in seen and 'vlan-probe c: 10.0.2.50 answered' not in seen, seen)
        check('the node cannot reach vlan-a',
              'vlan-probe n: 10.0.2.50 unreachable' in seen and 'vlan-probe n: 10.0.2.50 answered' not in seen, seen)
        check('net shows the VLAN interface', 'vlan 125' in command('net'))

        if (LINUX / 'python-probe').exists():
            command('policy allow use network:cameras to svc:vlan-d')
            command('policy allow use network:cameras to svc:vlan-py')
            command('run vlan-d')
            command('run vlan-py')
            check('vlan-py (Linux) listening', wait_for('vlan-py: listening on port 7', 180), seen)
            check('vlan-py reaches vlan-d on the VLAN', wait_for('vlan-py: 10.9.125.10 answered', 60), seen)
            check('vlan-py reaches vlan-c on the LAN', wait_for('vlan-py: 10.0.2.51 answered', 30), seen)
            check('its forked child reaches vlan-d', wait_for('vlan-py child: 10.9.125.10 answered', 60), seen)
            check('its wildcard listener answers on the VLAN', wait_for('vlan-probe d: 10.9.125.20 answered', 30), seen)
            check('and not on the LAN', wait_for('vlan-probe c: 10.0.2.60 refused', 30), seen)
            # A Linux component and native ones in one workload (Frigate with the native
            # recorder): they share the workload's interfaces, the native ones hold the
            # VLAN as their second network.
            command('policy allow use network:cameras to svc:vlan-mix')
            command('run vlan-mix')
            check('vlan-mix: its native component reaches vlan-d on the VLAN', wait_for('vlan-probe mix-vlan: 10.9.125.10 answered', 90), seen)
            check('vlan-mix: and vlan-c on the LAN', wait_for('vlan-probe mix-lan: 10.0.2.51 answered', 60), seen)
            listing = command_whole('net')
            check('vlan-mix: one interface per network for all its components', listing.count('10.9.125.21') == 1 and listing.count('10.0.2.61') == 1, listing)
            if FAULT:
                mark = len(seen)
                command('run vlan-probe f frames connect 10.0.2.51')
                check('netd faults: the whole process ends', wait_for_after(mark, 'the whole process ends', 30), seen[mark:])
                check('init restarts netd', wait_for_after(mark, 'init: netd restarted', 20), seen[mark:])
                check('procd brings the interfaces up again under their ids',
                      wait_for_after(mark, 'init: procd restored', 20) and ', 0 refused' in seen[mark:] and 'not restored' not in seen[mark:], seen[mark:])
                restart = time.monotonic()
                # vlan-mix's components connect every few seconds: vlan-d hears its VLAN
                # address, vlan-c its LAN address (each listening again first).
                check('after the restart vlan-mix reaches vlan-d on the VLAN', wait_for_after(mark, 'vlan-probe d: served 10.9.125.21 after listening again', 90), seen[mark:])
                check('and vlan-c on the LAN', wait_for_after(mark, 'vlan-probe c: served 10.0.2.61 after listening again', 60), seen[mark:])
                print(f'vlan: both networks reached again {time.monotonic() - restart:.1f} s after the interfaces were restored', flush=True)
                check('vlan-b reaches vlan-a on the VLAN again', wait_for_after(mark, 'vlan-probe a: served 10.0.2.52 after listening again', 60), seen[mark:])
                listing = command_whole('net')
                # Its interface lines only: the probes' `served <ip>` lines may be among them.
                interfaces = ' | '.join(l for l in listing.splitlines() if l.lstrip().startswith('workload '))
                check('after the restart: one interface per network for vlan-mix', interfaces.count('10.9.125.21') == 1 and interfaces.count('10.0.2.61') == 1, listing)
                # That first restart was at once. netd faults twice more within two minutes:
                # init waits before each restart, longer the second time (0.5 s, 1 s), says
                # so, and the networks come back as after the first.
                check('the first restart did not wait', 'init: netd ended' not in seen[mark:], seen[mark:])
                for n, delay in ((2, 500), (3, 1000)):
                    mark = len(seen)
                    command('run vlan-probe f frames connect 10.0.2.51')
                    check(f'netd faults again ({n})', wait_for_after(mark, 'the whole process ends', 30), seen[mark:])
                    said = f'init: netd ended {n} times, each within 120 s of the one before: started again in {delay} ms'
                    check(f'init waits {delay} ms before restart {n}, and says so', wait_for_after(mark, said, 10), seen[mark:])
                    check(f'then restarts it ({n})', wait_for_after(mark, 'init: netd restarted', 20) and seen[mark:].index(said) < seen[mark:].index('init: netd restarted'), seen[mark:])
                    check(f'procd brings the interfaces up again ({n})', wait_for_after(mark, 'init: procd restored', 20) and 'not restored' not in seen[mark:], seen[mark:])
                    check(f'vlan-c listens and is reached again ({n})', wait_for_after(mark, 'vlan-probe c: served 10.0.2.61 after listening again', 90), seen[mark:])
            # Stopped, the interfaces go when the last component does; started again, they
            # come back for all of them.
            mark = len(seen)
            command('stop vlan-mix', 8)
            check('vlan-mix stopped: every component ended', seen[mark:].count('ended with its workload') == 2 and 'vlan-mix/linux killed' in seen[mark:], seen[mark:])
            listing = command_whole('net')
            # Its interfaces only: a `tcp` line of vlan-d's may still name 10.9.125.21 as the
            # far end of a connection closing (LAST-ACK) after vlan-mix ended.
            interfaces = [l for l in listing.splitlines() if l.lstrip().startswith('workload ')]
            interfaces = ' | '.join(interfaces)
            check('vlan-mix stopped: its interfaces are gone', '10.9.125.21' not in interfaces and '10.0.2.61' not in interfaces, listing)
            mark = len(seen)
            command('run vlan-mix')
            check('vlan-mix again: the VLAN through the second network', wait_for_after(mark, 'vlan-probe mix-vlan: 10.9.125.10 answered', 90), seen[mark:])
            check('vlan-mix again: the LAN through the first', wait_for_after(mark, 'vlan-probe mix-lan: 10.0.2.51 answered', 60), seen[mark:])
        else:
            print('vlan: no out/linux/python-probe: the Linux (V4) checks are skipped', flush=True)
        # Security review 4, M10: a workload network's sockets have a limit (512). Without
        # `strict = sockets` netd says what it would refuse and refuses nothing; with it
        # (PRISM_STRICT=sockets, the hypervisor's opt/prism/strict) the 513th is refused.
        mark = len(seen)
        command('run vlan-many')
        check('vlan-many opened its sockets', wait_for_after(mark, 'vlan-probe m: many: closed', 90), seen[mark:])
        if 'sockets' in os.environ.get('PRISM_STRICT', ''):
            check('strict = sockets: the 513th socket of a workload network is refused',
                  'many: 512 sockets, the next was refused (24)' in seen[mark:] and 'one more is refused' in seen[mark:], seen[mark:])
        else:
            check('no strict: 520 sockets, none refused, and netd says what it would refuse',
                  'many: 520 sockets, none refused' in seen[mark:] and 'would be refused with strict = sockets' in seen[mark:], seen[mark:])
        check('net undefine cameras', 'undefined' in command('net undefine cameras'))
    finally:
        if serial:
            serial.close()
        process.kill()
        process.wait()
        log.close()
        errors.close()

    a_ip = bytes([10, 0, 2, 50])
    tagged = untagged = 0
    for dst, src, et, vid, inner, payload in frames(PCAP):
        # vlan-a's ARP (gratuitous or replies) says who has 10.0.2.50.
        if inner == 0x0806 and payload[14:18] == a_ip:
            if vid == 125:
                tagged += 1
            else:
                untagged += 1
    check(f'the wire carries vlan-a tagged VID 125 ({tagged} ARPs)', tagged > 0)
    check(f'and never untagged ({untagged})', untagged == 0)
    failed = [n for n, ok in results if not ok]
    print(f'vlan: {len(results) - len(failed)}/{len(results)} passed', flush=True)
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    if sys.argv[1:2] == ['prepare']:
        prepare()
    else:
        main()
