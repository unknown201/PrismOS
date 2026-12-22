"""Taking over a ZFS pool that another host left in use: the admin's one-shot word in the
web interface (docs/proposals/2026-12-22-zfs-takeover.md), in local snapshot QEMU.

    python tools/test_zfs_takeover.py [web] [hypervisor]        (both unless said)

Copies of the base test pool (out/zfs-vm/base0.img, base1.img) are left "in use" by a
host that never handed them back (crates/prism-zfs's rw example on the image files, as
host "prismos"), and attached as USB disks. Never touches a real disk or pool.

web: the pool is mounted read-only. An admin (alice, signed in through the gate with a
passkey) lists the pools (`zfs-pools`: name, GUID, the host in the labels, the newest
transaction group, when it was written) and says the host is gone (`zfs-takeover`):
  - someone who is not an admin is refused both (nothing is asked of the share service);
  - a word in the host record is refused at the console (`svc host set zfs-takeover`);
  - a pool that changed since the admin looked is refused (the image is written from
    outside between the look and the word: a second writer);
  - a wrong host name is refused;
  - a pool that is written while the share service watches it is refused;
  - the pool as it is, quiet: taken over, its shares writable at once, and a file is
    written through the share; the audit trail names alice, the pool, what its labels said
    and what came of each word;
  - a second word for the same pool is refused: it is this machine's.

hypervisor: the test machines' word (`-fw_cfg name=opt/prism/zfs-takeover`,
`<guid>@<host>/<txg>`): with what the labels say the pool is taken at its first mount;
with a transaction group that is not the pool's it stays read-only.

Needs `cargo xtask build` with out/linux/busybox present.
"""
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import json
import http.client
from pathlib import Path

import qemu_tmp  # noqa: E402
import test_admin_files as web  # noqa: E402  (its passkey sign-in and WebSocket client)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
VM = OUT / 'zfs-vm'
QEMU = web.QEMU
ACCEL = web.ACCEL
EXAMPLES = ROOT / 'target' / 'debug' / 'examples'
HOST = 'prismos'  # what the rw example writes into the labels


def images(disks, *command):
    """The host-side writer on the image copies (it refuses anything but a regular file)."""
    assert all(d.parent == OUT and d.name.startswith('zfs-takeover') for d in disks), disks
    r = subprocess.run([str(EXAMPLES / 'rw.exe'), ','.join(str(d) for d in disks), *command], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    return int(re.search(r'at txg (\d+) and still marked', r.stdout)[1])


def pool_of(disks):
    r = subprocess.run([str(EXAMPLES / 'pool.exe'), 'file', ','.join(str(d) for d in disks), 'datasets'], capture_output=True, text=True)
    got = re.search(r'guid (\d+)\) at txg (\d+)', r.stdout)
    assert got, r.stdout + r.stderr
    return int(got[1]), int(got[2])


class Machine:
    def __init__(self, name, disks, extra):
        self.log = open(OUT / f'zfs-takeover-{name}-serial.log', 'wb')
        varsfile = OUT / f'ovmf-vars-zfs-takeover-{web.PORTS}.fd'
        shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
        args = [str(QEMU), '-machine', 'q35', '-m', '2048', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
                '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
                '-drive', f'if=pflash,format=raw,file={varsfile}',
                '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
                '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
                '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
                '-serial', f'tcp:127.0.0.1:{web.SERIAL},server=on,wait=off', '-qmp', f'tcp:127.0.0.1:{web.QMP},server=on,wait=off',
                '-display', 'none', '-no-reboot', '-device', 'qemu-xhci,id=xhci', *extra]
        for i, d in enumerate(disks):
            # (cache=directsync: what the test writes into
            # it from outside is what the guest reads next.)
            args += ['-drive', f'if=none,id=pool{i},format=raw,file={d},cache=directsync', '-device', f'usb-storage,drive=pool{i},bus=xhci.0']
        self.process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        self.serial = web.connect(web.SERIAL)
        self.seen = b''

    def pump(self, seconds, until=None):
        end, data = time.monotonic() + seconds, b''
        while time.monotonic() < end:
            try:
                b = self.serial.recv(65536)
                if not b:
                    raise RuntimeError('serial closed')
                data += b
                self.log.write(b)
                self.log.flush()
                if until and re.search(until, data):
                    break
            except socket.timeout:
                pass
        self.seen += data
        return data.decode(errors='replace')

    def command(self, cmd, seconds=2, until=None):
        self.serial.sendall(cmd.encode() + b'\r')
        return self.pump(seconds, until)

    def boot(self):
        boot = self.pump(300 if ACCEL == 'tcg' else 120, until=rb'procd: workload webd at')
        boot += self.pump(6)
        assert 'prism>' in boot, boot[-3000:]
        return boot

    def declare(self, rw):
        said = self.command('share define zpool //zfs/tank:skydrive folder code folder many folder photos rw')
        said += self.command('policy allow use share:zpool to svc:zfs-write')
        said += self.command('policy allow write share:zpool to svc:zfs-write')
        said += self.command('share define zback //zfs/tank:backup folder docs')
        said += self.command('policy allow use share:zback to svc:zfs-write')
        said += self.command('run zfs-write ls /pool/photos', 180, rb'procd: [^ ]+ zfs-write exited')
        assert ('dataset "skydrive" mounted for reading and writing' in said) == rw and (rw or 'dataset "skydrive" mounted read-only' in said), f'the pool is not mounted {"writable" if rw else "read-only"}:\n' + said[-2500:]
        return said

    def run(self, command, seconds=120):
        return self.command(f'run zfs-write {command}', seconds, rb'procd: [^ ]+ zfs-write exited')

    def stop(self):
        try:
            self.serial.close()
        finally:
            self.process.terminate()
            self.process.wait(20)
            self.log.close()


def fresh(name):
    disks = [OUT / f'zfs-takeover-{name}{n}.img' for n in range(2)]
    for n, disk in enumerate(disks):
        shutil.copyfile(VM / f'base{n}.img', disk)
    txg = images(disks, 'touch', 'then', 'leave-open')
    guid, at = pool_of(disks)
    assert at == txg
    return disks, guid, txg


def by_web():
    disks, guid, txg = fresh('web')
    m = Machine('web', disks, ['-fw_cfg', f'name=opt/prism/zfs-writable,string={guid}'])
    try:
        m.boot()
        said = m.declare(rw=False)
        assert 'is not exported' in said and 'taken over' not in said, said[-2500:]
        assert 'Read-only' in m.run('cp /pool/code/text.log /pool/code/not-ours.log')
        print('PASS: a pool another host left in use is mounted read-only', flush=True)

        # The stored word is no more: refused at the console, and nothing is kept.
        refused = m.command(f'svc host set zfs-takeover {guid}', 4)
        assert 'is not kept in the host record' in refused and 'web interface' in refused, refused[-800:]
        shown = m.command('svc host show', 4)
        assert re.search(r'zfs-takeover = -\s+\[not set\]', shown), shown[-1500:]
        print('PASS: svc host set zfs-takeover is refused; the host record holds no such word', flush=True)

        m.command('cluster name gateway.test')
        m.command('cluster local', 4)
        m.command('user add alice person role:admin')
        m.command('user add bob person')
        alice = re.search(r'invite for alice: ([A-Z2-9-]+)', m.command('user invite alice'))[1]
        bob = re.search(r'invite for bob: ([A-Z2-9-]+)', m.command('user invite bob'))[1]
        gateway = re.search(r'gate\s+.*?(10\.0\.2\.\d+)', m.command('ps', 6))
        assert gateway
        qf = web.connect(web.QMP).makefile('rwb')
        json.loads(qf.readline())

        def qcommand(execute, arguments=None):
            qf.write((json.dumps({'execute': execute, 'arguments': arguments or {}}) + '\n').encode())
            qf.flush()
            while True:
                r = json.loads(qf.readline())
                if 'return' in r:
                    return r['return']
                if 'error' in r:
                    raise RuntimeError(r)

        qcommand('qmp_capabilities')
        for host, guest in [(web.HTTPS, 443), (web.HTTP, 80)]:
            assert not qcommand('human-monitor-command', {'command-line': f'hostfwd_add net0 tcp:127.0.0.1:{host}-{gateway[1]}:{guest}'})
        context = [ssl._create_unverified_context()]

        def request(host, path='/', method='GET', body=b'', cookie='', origin=None, extra=''):
            raw = socket.create_connection(('127.0.0.1', web.HTTPS), 15)
            raw.settimeout(20)
            sock = context[0].wrap_socket(raw, server_hostname=host)
            headers = (f'Cookie: {cookie}\r\n' if cookie else '') + (f'Origin: {origin}\r\n' if origin is not None else '') + extra
            sock.sendall(f'{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n{headers}\r\n'.encode() + body)
            reply = http.client.HTTPResponse(sock, method=method)
            reply.begin()
            data = reply.read()
            sock.close()
            return reply.status, dict((k.lower(), v) for k, v in reversed(reply.getheaders())), data

        status, _, ca = request(web.AUTH, '/ca.crt')
        assert status == 200
        context[0] = ssl.create_default_context(cadata=ca.decode())

        def call(ws, op, arg='', seconds=60):
            ws.sock.settimeout(seconds)
            _, kind, payload = web.ws_call(ws, f'7\t{op}\t{arg}'.encode()).decode().split('\t', 2)
            return kind, payload

        def pools(ws):
            kind, payload = call(ws, 'zfs-pools')
            assert kind == 'rows', (kind, payload)
            rows = [l.split('\t') for l in payload.splitlines() if l]
            assert len(rows) == 1 and len(rows[0]) == 7, rows
            return rows[0]

        # Someone who is not an admin: no session at the admin interface at all, or one
        # whose requests are refused; nothing of the pool's labels either way.
        try:
            cookie = web.sign_in(request, bob)
        except AssertionError as e:
            cookie = None
            print(f'PASS: bob (not an admin) gets no session at the admin interface ({str(e)[:60]})', flush=True)
        if cookie:
            ws = web.websocket(context[0], cookie)
            for op, arg in [('zfs-pools', ''), ('zfs-takeover', f'{guid:#x} {txg} {HOST}')]:
                kind, payload = call(ws, op, arg)
                assert kind != 'rows' and kind != 'ok' and 'not allowed' in payload and HOST not in payload, (op, kind, payload)
            ws.close()
            print('PASS: bob (signed in, not an admin) is refused the list of pools and the takeover', flush=True)
        assert b'it is taken over, on the owner' not in m.seen

        ws = web.websocket(context[0], web.sign_in(request, alice))
        row = pools(ws)
        assert row[0] == 'tank' and int(row[1], 16) == guid and row[2] == HOST and int(row[3]) == txg and row[5:] == ['in-use', 'read-only'], row
        assert abs(int(row[4]) - time.time()) < 3600, row
        print(f'PASS: alice sees the pool: {row}', flush=True)

        # A second writer between the look and the word: the pool is not as she saw it.
        moved = images(disks, 'touch', 'then', 'leave-open')
        assert moved > txg
        kind, payload = call(ws, 'zfs-takeover', f'{row[1]} {row[3]} {row[2]}')
        assert kind != 'ok' and 'is not as it was seen' in payload, (kind, payload)
        row = pools(ws)
        assert int(row[3]) == moved, row
        kind, payload = call(ws, 'zfs-takeover', f'{row[1]} {row[3]} another-host')
        assert kind != 'ok' and 'is not as it was seen' in payload, (kind, payload)
        print('PASS: refused when the pool changed since the admin looked, and for a host name its labels do not say', flush=True)

        # A writer while the share service watches (it looks, waits, looks again).
        writer = threading.Timer(2.5, lambda: images(disks, 'touch', 'then', 'leave-open'))
        writer.start()
        kind, payload = call(ws, 'zfs-takeover', f'{row[1]} {row[3]} {row[2]}')
        writer.join()
        assert kind != 'ok' and 'is being written' in payload, (kind, payload)
        assert 'Read-only' in m.run('cp /pool/code/text.log /pool/code/not-ours.log')
        print('PASS: refused when the pool is written while it is watched; it stays read-only', flush=True)

        row = pools(ws)
        began = time.monotonic()
        kind, payload = call(ws, 'zfs-takeover', f'{row[1]} {row[3]} {row[2]}')
        assert kind == 'ok' and 'is taken over from host' in payload and "this machine's" in payload, (kind, payload)
        took = time.monotonic() - began
        serial = m.pump(3)
        assert 'it is taken over, on the owner\'s word' in m.seen.decode(errors='replace'), serial[-2500:]
        copied = m.run('cp /pool/code/text.log /pool/code/ours-now.log')
        assert 'Read-only' not in copied and 'No such' not in copied, copied[-800:]
        listed = m.run('ls /pool/code')
        assert 'ours-now.log' in listed, listed[-800:]
        after = pools(ws)
        assert after[5:] == ['ours', 'writable'] and after[2] != HOST, after
        print(f'PASS: taken over on alice\'s word in {took:.0f} s (it is watched first); writable at once: {after}', flush=True)

        kind, payload = call(ws, 'zfs-takeover', f'{row[1]} {row[3]} {row[2]}')
        assert kind != 'ok' and 'is not taken over' in payload, (kind, payload)
        kind, payload = call(ws, 'zfs-takeover', f'{after[1]} {after[3]} {after[2]}')
        assert kind != 'ok' and 'is not taken over' in payload, (kind, payload)
        print('PASS: the word counted once: a second one is refused (the pool is this machine\'s)', flush=True)

        kind, payload = call(ws, 'audit')
        assert kind == 'rows', payload[:300]
        notes = [l for l in payload.splitlines() if 'zfs takeover pool' in l]
        assert any('alice' in l and f'host {HOST} txg {row[3]}: taken over' in l for l in notes), notes
        assert sum('alice' in l and ': refused' in l for l in notes) >= 4, notes
        assert not any('bob' in l and 'taken over' in l for l in notes), notes
        print(f'PASS: the audit trail has who, which pool, what its labels said and what came of it ({len(notes)} notes)', flush=True)
        ws.close()
    finally:
        m.stop()
    print('PASS: zfs takeover by an admin in the web interface', flush=True)


def by_hypervisor():
    for name, off, taken in [('hv', 0, True), ('hv-stale', -1, False)]:
        disks, guid, txg = fresh(name)
        m = Machine(name, disks, ['-fw_cfg', f'name=opt/prism/zfs-writable,string={guid}', '-fw_cfg', f'name=opt/prism/zfs-takeover,string={guid}@{HOST}/{txg + off}'])
        try:
            boot = m.boot()
            assert 'on the hypervisor\'s word' in boot and 'once' in boot, boot[-2500:]
            said = m.declare(rw=taken)
            assert ('it is taken over, on the owner\'s word' in said) == taken, said[-2500:]
            if not taken:
                assert 'is not as it was seen' in said, said[-2500:]
            print(f'PASS: the hypervisor\'s word {"with what the labels say: taken over at the first mount" if taken else "with another transaction group: not used, the pool stays read-only"}', flush=True)
        finally:
            m.stop()
    print('PASS: zfs takeover on a hypervisor\'s word, with the same checks', flush=True)


if __name__ == '__main__':
    modes = sys.argv[1:] or ['web', 'hypervisor']
    subprocess.run(['cargo', 'build', '-q', '-p', 'prism-zfs', '--examples'], cwd=ROOT, check=True)
    if 'web' in modes:
        by_web()
    if 'hypervisor' in modes:
        by_hypervisor()
