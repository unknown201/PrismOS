"""Uploads through the gate into the admin interface (QEMU snapshot, no VM deployment).

Run after `cargo xtask build`. Signs in like test_gateway_login.py (a software passkey),
then PUTs bodies of 270 B to 1 MiB to admin.<cluster>/file, each one twice: with the body
in the same write as the request head, and with the body sent half a second after the
head (so the admin interface is already waiting for it when it comes). After every upload
the stored bytes are read back and compared, and the gate must still answer.

Before the fix, the first upload whose body webd had to wait for never finished (4 KiB
with the head was enough: the gate hands a body on a KiB at a time): webd looked for the
body again and again without waiting, at its realtime priority, and each look cost netd a
poll, so webd and netd's two threads held both CPUs and the gate, which had the body and
runs below them, never got to send it. Nothing else through the gate was answered either.
When an upload does not finish, the test prints `top` and a profile (`top prof`).

PRISM_TEST_PORTS=n moves every host port by n (two checkouts at once); PRISM_TEST_ACCEL=whpx
runs the guest at the host's speed. `--repeat n` runs the uploads n times in one boot.
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import time
from urllib.parse import urlsplit, parse_qs, urlencode, quote

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL, QMP, HTTPS = (p + PORTS for p in (14575, 14576, 18463))
AUTH, ADMIN = 'auth.gateway.test', 'admin.gateway.test'
AO, MO = 'https://' + AUTH, 'https://' + ADMIN
SIZES = [270, 4 << 10, 16 << 10, 64 << 10, 1 << 20]
# One upload, read back: far more than it takes (a second or two) and far less than a hang.
PATIENCE = 60 if ACCEL == 'whpx' else 240


def connect(port, seconds=60):
    deadline = time.monotonic() + seconds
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


def dev_key():
    p = OUT / 'dev-pool.key'
    if not p.is_file():
        p.write_text(os.urandom(32).hex() + '\n')
    return p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--repeat', type=int, default=1, help='run the uploads this many times in one boot')
    options = ap.parse_args()
    varsfile = OUT / f'ovmf-vars-gate-upload-{PORTS}.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '1024', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0',
            '-device', 'virtio-net-pci,netdev=net0', '-fw_cfg', f'name=opt/prism/pool-key,file={dev_key()}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off',
            '-qmp', f'tcp:127.0.0.1:{QMP},server=on,wait=off', '-display', 'none', '-no-reboot']
    log = open(OUT / f'gate-upload-serial-{PORTS}.log', 'wb')
    errors = open(OUT / f'gate-upload-qemu-{PORTS}.log', 'wb')
    process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    serial = None
    try:
        serial = connect(SERIAL)

        def pump(seconds, until=None):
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
                    if until and until in data:
                        break
                except socket.timeout:
                    pass
            return data.decode(errors='replace')

        boot = pump(300 if ACCEL == 'tcg' else 120, until=b'procd: workload webd at')
        boot += pump(5)
        assert 'prism>' in boot, boot[-3000:]

        def command(cmd, seconds=2):
            serial.sendall(cmd.encode() + b'\r')
            return pump(seconds)

        command('cluster name gateway.test')
        command('cluster local', 4)
        command('user add alice person role:admin')
        invite = re.search(r'invite for alice: ([A-Z2-9-]+)', command('user invite alice'))[1]
        listing = command('ps', 6)
        gateway = re.search(r'gate\s+.*?(10\.0\.2\.\d+)', listing)
        assert gateway, listing
        qmp = connect(QMP)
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
        assert not qcommand('human-monitor-command', {'command-line': f'hostfwd_add net0 tcp:127.0.0.1:{HTTPS}-{gateway[1]}:443'})
        context = ssl._create_unverified_context()

        def request(host, path='/', method='GET', body=b'', cookie='', origin=None, delay=None, patience=20):
            """One request on its own connection. `delay`: the body goes that many seconds
            after the head instead of with it."""
            raw = socket.create_connection(('127.0.0.1', HTTPS), 15)
            raw.settimeout(patience)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock = context.wrap_socket(raw, server_hostname=host)
            headers = (f'Cookie: {cookie}\r\n' if cookie else '') + (f'Origin: {origin}\r\n' if origin is not None else '')
            head = f'{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n{headers}\r\n'.encode()
            if delay is None:
                sock.sendall(head + body)
            else:
                sock.sendall(head)
                time.sleep(delay)
                sock.sendall(body)
            reply = http.client.HTTPResponse(sock, method=method)
            reply.begin()
            data = reply.read()
            sock.close()
            return reply.status, dict((k.lower(), v) for k, v in reversed(reply.getheaders())), data

        status, _, ca = request(AUTH, '/ca.crt')
        assert status == 200, (status, ca)
        context = ssl.create_default_context(cadata=ca.decode())
        cookie = sign_in(request, invite)
        print('PASS: signed in as alice through the gate', flush=True)
        status, _, data = request(ADMIN, '/file?path=' + quote('/home/alice/empty'), 'PUT', b'', cookie, MO)
        assert status == 200, (status, data)

        def stuck(what):
            """What the machine is doing when an upload does not finish."""
            for cmd, seconds in (('top', 6), ('top prof start', 15), ('top prof stop', 25)):
                try:
                    print(f'--- {cmd} ---\n' + command(cmd, seconds)[-6000:].replace('\r', ''), flush=True)
                except Exception as e:
                    print(f'{cmd}: {e}', flush=True)
            raise AssertionError(what)

        started = time.monotonic()
        for round_ in range(options.repeat):
            for delay in (None, 0.5):
                how = 'body with the head' if delay is None else f'body {delay} s after the head'
                for size in SIZES:
                    body = hashlib.shake_128(f'{round_} {delay} {size}'.encode()).digest(size)
                    path = '/file?path=' + quote(f'/home/alice/up-{size}-{"late" if delay else "with"}')
                    t = time.monotonic()
                    try:
                        status, _, data = request(ADMIN, path, 'PUT', body, cookie, MO, delay, PATIENCE)
                    except (socket.timeout, TimeoutError, ConnectionError, http.client.HTTPException, ssl.SSLError) as e:
                        stuck(f'PUT of {size} bytes, {how}: no answer in {time.monotonic() - t:.0f} s ({e!r})')
                    assert status == 200 and f'{size} bytes written'.encode() in data, (size, how, status, data[:200])
                    try:
                        status, _, stored = request(ADMIN, path, 'GET', b'', cookie, None, None, PATIENCE)
                        alive, _, _ = request(AUTH, '/ca.crt')
                    except (socket.timeout, TimeoutError, ConnectionError, http.client.HTTPException, ssl.SSLError) as e:
                        stuck(f'after the PUT of {size} bytes, {how}: the gate stopped answering ({e!r})')
                    assert status == 200 and stored == body, (size, how, status, len(stored))
                    assert alive == 200, alive
                    print(f'PASS: {size:>7} bytes, {how}: stored and read back in {time.monotonic() - t:.2f} s', flush=True)
        print(f'PASS: uploads through the gate ({options.repeat} x {2 * len(SIZES)} in {time.monotonic() - started:.0f} s)', flush=True)
    finally:
        if serial:
            serial.close()
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        log.close()
        errors.close()


def sign_in(request, invite):
    """Enroll a software ES256 passkey with the invite and run the admin login flow; the
    admin session cookie (as test_gateway_login.py does)."""
    def getcookie(headers):
        return headers['set-cookie'].split(';')[0]

    def options(purpose, cookie='', invite=''):
        status, _, data = request(AUTH, '/passkey/options?purpose=' + purpose, 'POST', invite.encode(), cookie, AO)
        assert status == 200, (status, data)
        return json.loads(data)
    P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
    N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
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
            major, n = (0, x) if x >= 0 else (1, -x - 1)
            return chead(major, n)
        if isinstance(x, bytes):
            return chead(2, len(x)) + x
        if isinstance(x, str):
            return chead(3, len(x.encode())) + x.encode()
        if isinstance(x, dict):
            return chead(5, len(x)) + b''.join(cbor(k) + cbor(v) for k, v in x.items())
        raise TypeError(x)
    private = int.from_bytes(os.urandom(32), 'big') % (N - 1) + 1
    x, y = mul(private)
    credential = os.urandom(32)

    def client(o, kind):
        return json.dumps(dict(type='webauthn.' + kind, challenge=o['challenge'], origin=AO, crossOrigin=False), separators=(',', ':')).encode()
    o = options('enroll', invite=invite)
    ad = hashlib.sha256(AUTH.encode()).digest() + b'\x45' + bytes(4) + bytes(16) + len(credential).to_bytes(2, 'big') + credential + \
        cbor({1: 2, 3: -7, -1: 1, -2: x.to_bytes(32, 'big'), -3: y.to_bytes(32, 'big')})
    att = cbor({'fmt': 'none', 'attStmt': {}, 'authData': ad})
    status, h, data = request(AUTH, '/passkey/register', 'POST', ('test key\n' + b64(client(o, 'create')) + '\n' + b64(att) + '\n' + invite).encode(), '', AO)
    assert status == 200, (status, data)
    signin = getcookie(h)
    status, h, data = request(ADMIN)
    assert status == 302, (status, data)
    flow = getcookie(h)
    authorize = urlsplit(h['location'])
    target = authorize.path + '?' + urlencode({k: v[0] for k, v in parse_qs(authorize.query).items()})
    status, h, data = request(AUTH, target, cookie=signin)
    assert status == 302, (status, data)
    callback = urlsplit(h['location'])
    status, h, data = request(ADMIN, callback.path + '?' + callback.query, cookie=flow)
    assert status == 302, (status, data)
    cookie = getcookie(h)
    assert cookie.startswith('__Host-prism_admin='), cookie
    return cookie


if __name__ == '__main__':
    main()
