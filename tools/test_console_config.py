"""System config only from the console (minimal-base proposal Section 4, step M4), in a
QEMU snapshot of the default image (`cargo xtask build`). Run through
`python -B tools/test_minimal_base.py --config` or directly.

A web admin (alice: role:admin, a passkey session through the gate, as
tools/test_gateway_login.py makes one) tries each system config change: through webd's
own ops (pkg, useradd, a write to a machine-tagged record) and through the web `run` op
(policy allow, net define, pkg install, user add). Each is refused and the refusals are in
the audit trail. The same changes at the console succeed. Never deploys or uploads.
PRISM_TEST_PORTS=n moves every port by n; PRISM_TEST_ACCEL=whpx runs at host speed.
"""
import base64
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import time
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, urlencode

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL, QMP, HTTPS = 14955 + PORTS, 14956 + PORTS, 18943 + PORTS


def connect(port):
    deadline = time.monotonic() + 60
    while True:
        try:
            s = socket.create_connection(('127.0.0.1', port), 1)
            s.settimeout(.2)
            return s
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(.1)


def main():
    varsfile = OUT / 'ovmf-vars-config.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '1024', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off',
            '-qmp', f'tcp:127.0.0.1:{QMP},server=on,wait=off', '-display', 'none', '-no-reboot']
    # PRISM_LINUX_INSTANCE=0: the host's fallback, one node-wide linuxd (as test_linux_loader).
    if os.environ.get('PRISM_LINUX_INSTANCE') == '0':
        args += ['-fw_cfg', 'name=opt/prism/linux-instance,string=0']
    log = open(OUT / 'minimal-config-serial.log', 'wb')
    process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    serial = None
    try:
        serial = connect(SERIAL)

        def until(marker, seconds=60):
            end = time.monotonic() + seconds
            data = b''
            while marker not in data and time.monotonic() < end:
                try:
                    b = serial.recv(65536)
                    if not b:
                        raise RuntimeError('serial closed')
                    data += b
                    log.write(b)
                    log.flush()
                except socket.timeout:
                    pass
            assert marker in data, f'no {marker!r}:\n' + data.decode(errors='replace')[-2500:]
            return data.decode(errors='replace')

        def command(cmd, expect='', seconds=30):
            serial.sendall(cmd.encode() + b'\r')
            out = until(b'prism> ', seconds)
            assert expect in out, f'{cmd}: no {expect!r}:\n{out[-2500:]}'
            return out

        until(b'prism> ', 120)
        # The gate's web identity and a web admin (tools/test_gateway_login.py).
        command('cluster name gateway.test')
        command('cluster local', seconds=60)
        command('user add alice person role:admin')
        invite = re.search(r'invite for alice: ([A-Z2-9-]+)', command('user invite alice'))[1]
        # Something machine-tagged for the web admin to try to change.
        command('store put /t/sys.txt machine', 'wrote')
        command('store tag /t/sys.txt backup')
        end = time.monotonic() + 90
        while True:
            listing = command('ps')
            match = re.search(r'gate\s+.*?(10\.0\.2\.\d+)', listing)
            if match and 'webd' in listing:
                break
            assert time.monotonic() < end, listing
            time.sleep(3)
        qmp = connect(QMP)
        qmp.settimeout(10)
        qf = qmp.makefile('rwb')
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
        assert not qcommand('human-monitor-command', {'command-line': f'hostfwd_add net0 tcp:127.0.0.1:{HTTPS}-{match[1]}:443'})
        context = ssl._create_unverified_context()

        def request(host, path='/', method='GET', body=b'', cookie='', origin=None):
            raw = socket.create_connection(('127.0.0.1', HTTPS), 15)
            raw.settimeout(30)
            sock = context.wrap_socket(raw, server_hostname=host)
            headers = (f'Cookie: {cookie}\r\n' if cookie else '') + (f'Origin: {origin}\r\n' if origin is not None else '')
            sock.sendall(f'{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n{headers}\r\n'.encode() + body)
            reply = http.client.HTTPResponse(sock)
            reply.begin()
            data = reply.read()
            sock.close()
            return reply.status, dict((k.lower(), v) for k, v in reversed(reply.getheaders())), data
        authhost, admin = 'auth.gateway.test', 'admin.gateway.test'
        ao, mo = 'https://' + authhost, 'https://' + admin
        status, _, ca = request(authhost, '/ca.crt')
        assert status == 200
        context = ssl.create_default_context(cadata=ca.decode())

        def cookie_of(headers):
            return headers['set-cookie'].split(';')[0]

        def options(purpose, cookie='', invite=''):
            status, _, data = request(authhost, '/passkey/options?purpose=' + purpose, 'POST', invite.encode(), cookie, ao)
            assert status == 200, (status, data)
            return json.loads(data)
        # A software ES256 authenticator (test keys only).
        P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
        G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
             0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)

        def add(a, b):
            if a is None:
                return b
            if b is None:
                return a
            x, y = a
            u, v = b
            if x == u and (y + v) % P == 0:
                return None
            m = ((3 * x * x - 3) * pow(2 * y, -1, P) if a == b else (v - y) * pow(u - x, -1, P)) % P
            z = (m * m - x - u) % P
            return z, (m * (x - z) - y) % P

        def mul(n):
            r, a = None, G
            while n:
                if n & 1:
                    r = add(r, a)
                a = add(a, a)
                n >>= 1
            return r

        def b64(b):
            return base64.urlsafe_b64encode(b).decode().rstrip('=')

        def chead(major, n):
            if n < 24:
                return bytes([major * 32 + n])
            if n < 256:
                return bytes([major * 32 + 24, n])
            return bytes([major * 32 + 25]) + n.to_bytes(2, 'big')

        def cbor(x):
            if isinstance(x, int):
                return chead(0, x) if x >= 0 else chead(1, -x - 1)
            if isinstance(x, bytes):
                return chead(2, len(x)) + x
            if isinstance(x, str):
                return chead(3, len(x.encode())) + x.encode()
            return chead(5, len(x)) + b''.join(cbor(k) + cbor(v) for k, v in x.items())
        N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
        private = int.from_bytes(os.urandom(32), 'big') % (N - 1) + 1
        x, y = mul(private)
        credential = os.urandom(32)
        cdj = json.dumps(dict(type='webauthn.create', challenge=options('enroll', invite=invite)['challenge'], origin=ao, crossOrigin=False), separators=(',', ':')).encode()
        ad = hashlib.sha256(authhost.encode()).digest() + b'\x45' + bytes(4) + bytes(16) + len(credential).to_bytes(2, 'big') + credential + cbor({1: 2, 3: -7, -1: 1, -2: x.to_bytes(32, 'big'), -3: y.to_bytes(32, 'big')})
        att = cbor({'fmt': 'none', 'attStmt': {}, 'authData': ad})
        status, h, data = request(authhost, '/passkey/register', 'POST', ('test key\n' + b64(cdj) + '\n' + b64(att) + '\n' + invite).encode(), '', ao)
        assert status == 200, (status, data)
        signin = cookie_of(h)
        status, h, _ = request(admin)
        flow = cookie_of(h)
        authorize = urlsplit(h['location'])
        target = authorize.path + '?' + urlencode({k: v[0] for k, v in parse_qs(authorize.query).items()})
        status, h, _ = request(authhost, target, cookie=signin)
        callback = urlsplit(h['location'])
        status, h, data = request(admin, callback.path + '?' + callback.query, cookie=flow)
        assert status == 302, (status, data)
        admincookie = cookie_of(h)
        raw = socket.create_connection(('127.0.0.1', HTTPS), 15)
        raw.settimeout(30)
        ws = context.wrap_socket(raw, server_hostname=admin)
        ws.sendall(f'GET /ws HTTP/1.1\r\nHost: {admin}\r\nOrigin: {mo}\r\nCookie: {admincookie}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\n\r\n'.encode())
        head = b''
        while b'\r\n\r\n' not in head:
            head += ws.recv(4096)
        assert b'101 Switching Protocols' in head, head

        def take(n):
            b = b''
            while len(b) < n:
                p = ws.recv(n - len(b))
                assert p, 'websocket closed'
                b += p
            return b

        def ws_call(i, op, rest=''):
            body = f'{i}\t{op}\t{rest}'.encode()
            mask = os.urandom(4)
            ln = bytes([0x80 | len(body)]) if len(body) < 126 else bytes([0x80 | 126]) + len(body).to_bytes(2, 'big')
            ws.sendall(bytes([0x81]) + ln + mask + bytes(b ^ mask[k % 4] for k, b in enumerate(body)))
            # Frames until this request's answer (a run's output may come first).
            while True:
                h = take(2)
                n = h[1] & 127
                if n == 126:
                    n = int.from_bytes(take(2), 'big')
                elif n == 127:
                    n = int.from_bytes(take(8), 'big')
                frame = take(n).decode(errors='replace')
                if frame.startswith(f'{i}\t'):
                    return frame

        assert 'alice' in ws_call(1, 'whoami')
        print('web admin alice: logged in through the gate', flush=True)
        # webd's own write ops: refused outright.
        for i, (op, rest) in enumerate([('pkg', 'install\tlinux'), ('useradd', 'bob person'), ('invite', 'alice'), ('userdel', 'alice')], 10):
            r = ws_call(i, op, rest)
            assert '\terr\t' in r and 'system config can only be changed at the console' in r, r
            print(f'web {op:<8} refused: {r.split(chr(9))[2][:60]}', flush=True)
        # A write and a machine tag on system-tagged records: casd refuses an admin.
        r = ws_call(20, 'write', '/t/sys.txt\tfrom the web')
        assert '\terr\t' in r, r
        print('web write to a machine-tagged record refused:', r.split('\t')[2][:70], flush=True)
        r = ws_call(21, 'tag', '/t/sys.txt\troute')
        assert '\terr\t' in r, r
        # The web terminal (`run`): each command runs as alice and its service refuses it.
        tries = ['policy allow use service:gpu to user:alice', 'net define cams vlan 7', 'pkg install linux', 'user add bob person']
        for i, line in enumerate(tries, 30):
            r = ws_call(i, 'run', line)
            assert '\terr\t' not in r, r
        time.sleep(8)
        # Nothing changed; every refusal is in the audit trail.
        assert 'use service:gpu to user:alice' not in command('policy')
        listing = command('net networks')
        assert 'cams' not in listing, listing
        assert 'bob' not in command('user list')
        audit = command('user audit 60 deny', seconds=30)
        for what in ['policy allow use service:gpu', 'net define cams', 'pkg install linux', 'user add', 'system config can only be changed at the console']:
            assert what in audit, f'audit lacks {what!r}:\n{audit[-3000:]}'
        print('web run: policy allow, net define, pkg install, user add refused and audited', flush=True)
        # The same at the console.
        command('policy allow use service:gpu to user:alice', 'rule added')
        command('net define cams vlan 7', '')
        assert 'cams' in command('net networks')
        installed = command('pkg install linux', 'linux bundled')
        # With instances (the default) nothing node-wide starts; the fallback's linuxd runs
        # from boot. Either way nothing says it was started now.
        assert 'started linuxd' not in installed, installed[-1500:]
        command('user add bob person', 'bob')
        command('store put /t/sys.txt from the console', 'wrote')
        print('console: the same changes succeed', flush=True)
        # A web admin still does runtime work: read views and its own files.
        assert '\trows\t' in ws_call(40, 'ps')
        assert '\terr\t' not in ws_call(41, 'write', '/home/alice/note.txt\tmine')
        assert '\trows\t' in ws_call(42, 'users')
        print('web admin: ps, users and own files still work', flush=True)
        print('PASSED config', flush=True)
    finally:
        if serial:
            serial.close()
        process.kill()
        process.wait()
        log.close()


if __name__ == '__main__':
    main()
