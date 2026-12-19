"""The admin interface's file views, end to end through the gate (QEMU snapshot, no VM).

Run `python tools/test_admin_files.py --stage`, then `cargo xtask build`, then this (and
`--unstage` afterwards): the large media ride in the boot image's ui/ files, stored as the
machine's at /lib/ui, because a large request body through the gate stalls netd today (a
separate bug), so nothing here is PUT. Signs in like test_gateway_login.py (a software
passkey), writes small text files into the person's home, then checks the content endpoint through the gate:
Content-Type from the name, X-Content-Type-Options and the sandboxing CSP, HTTP ranges
(206 / Content-Range / 416, a range across the 256 KiB read frame, HEAD), and the system
mark on `ls`/`find` rows. With --screens it also drives a headless Microsoft Edge over the
DevTools protocol and saves screenshots of the Files pane, an image preview and the video
player under out/admin-files/.

PRISM_TEST_PORTS=n moves every host port by n (two checkouts at once); PRISM_TEST_ACCEL=whpx
runs the guest at the host's speed. Needs ffmpeg on PATH for the media files.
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
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit, parse_qs, urlencode, quote

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL, QMP, HTTPS, HTTP, DEVTOOLS = (p + PORTS for p in (14555, 14556, 18443, 18080, 19222))
EDGE = Path(os.environ.get('EDGE', r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'))
AUTH, ADMIN = 'auth.gateway.test', 'admin.gateway.test'
AO, MO = 'https://' + AUTH, 'https://' + ADMIN
SHOTS = OUT / 'admin-files'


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


def media_files(tmp):
    """(name, bytes): a PNG, an H.264 MP4 (> 256 KiB, so reads cross frames), a WebM, an SVG
    whose script must never run, an HTML file and bytes that are no video at all."""
    def ff(*args, out):
        subprocess.run(['ffmpeg', '-v', 'error', '-y', *args, str(tmp / out)], check=True)
        return (tmp / out).read_bytes()
    png = ff('-f', 'lavfi', '-i', 'testsrc2=size=640x360', '-frames:v', '1', out='testcard.png')
    mp4 = ff('-f', 'lavfi', '-i', 'testsrc2=size=640x360:rate=25', '-f', 'lavfi', '-i', 'sine=frequency=440',
             '-t', '6', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', '-b:v', '600k', '-c:a', 'aac', '-shortest',
             '-movflags', '+faststart', out='clip.mp4')
    webm = ff('-f', 'lavfi', '-i', 'testsrc=size=320x180:rate=25', '-t', '3', '-c:v', 'libvpx-vp9', '-b:v', '200k', out='clip.webm')
    assert len(mp4) > 300 << 10, len(mp4)
    return [('testcard.png', png), ('clip.mp4', mp4), ('clip.webm', webm)]


def small_files():
    """Written by alice (text): an SVG whose script must never run, an HTML file and bytes
    that are no video at all."""
    svg = (b'<svg xmlns="http://www.w3.org/2000/svg" width="200" height="120"><rect width="200" height="120" fill="#5cc8ff"/>'
           b'<text x="20" y="70" font-size="28">PrismOS</text><script>top.svgRan = 1</script></svg>')
    return [('logo.svg', svg), ('page.html', b'<script>alert(1)</script>'), ('broken.mkv', b'this is not a video\n' * 100)]


STAGE = OUT / 'ui'
STAGED = '/lib/ui/test-'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--screens', action='store_true', help='screenshots with headless Edge')
    ap.add_argument('--stage', action='store_true', help='write the large media into out/ui (then cargo xtask build)')
    ap.add_argument('--unstage', action='store_true', help='remove them from out/ui again')
    options = ap.parse_args()
    if options.stage or options.unstage:
        for p in STAGE.glob('test-*'):
            p.unlink()
        if options.stage:
            for name, data in media_files(Path(tempfile.mkdtemp(prefix='prism-admin-files-'))):
                (STAGE / f'test-{name}').write_bytes(data)
            print(f'staged in {STAGE}; now run cargo xtask build')
        return
    # The large media come with the image (the boot image's ui/ files are stored as the
    # machine's, at /lib/ui: system files), the small ones are uploaded by alice.
    large = {p.name[5:]: p.read_bytes() for p in STAGE.glob('test-*')}
    assert {'testcard.png', 'clip.mp4', 'clip.webm'} <= set(large), 'run with --stage, then cargo xtask build'
    files = small_files()
    varsfile = OUT / f'ovmf-vars-admin-files-{PORTS}.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '1024', '-smp', '2', *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0',
            '-device', 'virtio-net-pci,netdev=net0', '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off',
            '-qmp', f'tcp:127.0.0.1:{QMP},server=on,wait=off', '-display', 'none', '-no-reboot']
    log = open(OUT / f'admin-files-serial-{PORTS}.log', 'wb')
    errors = open(OUT / f'admin-files-qemu-{PORTS}.log', 'wb')
    process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    serial = None
    edge = None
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
        for host, guest in [(HTTPS, 443), (HTTP, 80)]:
            assert not qcommand('human-monitor-command', {'command-line': f'hostfwd_add net0 tcp:127.0.0.1:{host}-{gateway[1]}:{guest}'})
        context = ssl._create_unverified_context()

        def request(host, path='/', method='GET', body=b'', cookie='', origin=None, extra=''):
            raw = socket.create_connection(('127.0.0.1', HTTPS), 15)
            raw.settimeout(20)
            sock = context.wrap_socket(raw, server_hostname=host)
            headers = (f'Cookie: {cookie}\r\n' if cookie else '') + (f'Origin: {origin}\r\n' if origin is not None else '') + extra
            sock.sendall(f'{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n{headers}\r\n'.encode() + body)
            reply = http.client.HTTPResponse(sock, method=method)
            reply.begin()
            data = reply.read()
            sock.close()
            return reply.status, dict((k.lower(), v) for k, v in reversed(reply.getheaders())), data

        status, _, ca = request(AUTH, '/ca.crt')
        assert status == 200, (status, ca)
        context = ssl.create_default_context(cadata=ca.decode())
        admin_cookie = sign_in(request, invite)
        print('PASS: signed in as alice through the gate', flush=True)

        ws = websocket(context, admin_cookie)
        assert b'ok' in ws_call(ws, b'1\tmkdir\t/home/alice/media')
        # Written over the interface's socket (`write`, text): a request body through the gate
        # can stall netd today (a separate bug), so this test does not PUT.
        for name, data in files:
            assert b'\tok\t' in ws_call(ws, f'2\twrite\t/home/alice/media/{name}\t'.encode() + data), name
        print(f'PASS: wrote {", ".join(n for n, _ in files)} as alice', flush=True)

        def get(name, rng=None, inline=True, method='GET', cookie=admin_cookie):
            path = STAGED + name if name in large else '/home/alice/media/' + name
            q = f'/file?path={quote(path)}' + ('&inline=1' if inline else '')
            return request(ADMIN, q, method, b'', cookie, None, f'Range: {rng}\r\n' if rng else '')

        mp4 = large['clip.mp4']
        n = len(mp4)
        status, h, body = get('clip.mp4')
        assert status == 200 and body == mp4, (status, len(body))
        assert h['content-type'] == 'video/mp4' and h['accept-ranges'] == 'bytes' and h['x-content-type-options'] == 'nosniff', h
        assert 'sandbox' in h['content-security-policy'] and h['content-disposition'].startswith('inline;'), h
        assert get('clip.mp4', inline=False)[1]['content-disposition'].startswith('attachment;')
        for rng, lo, hi in [('bytes=100-', 100, n - 1), ('bytes=-500', n - 500, n - 1), ('bytes=262100-262200', 262100, 262200),
                            ('bytes=0-0', 0, 0), (f'bytes=1000-{n + 5000}', 1000, n - 1)]:
            status, h, body = get('clip.mp4', rng)
            assert status == 206, (rng, status, body[:200])
            assert h['content-range'] == f'bytes {lo}-{hi}/{n}' and int(h['content-length']) == hi - lo + 1, (rng, h)
            assert body == mp4[lo:hi + 1], (rng, len(body))
        for rng in [f'bytes={n}-', 'bytes=5-2', 'bytes=abc']:
            status, h, body = get('clip.mp4', rng)
            assert status == 416 and h['content-range'] == f'bytes */{n}' and body == b'', (rng, status, h)
        status, h, body = get('clip.mp4', 'bytes=0-1,5-9')
        assert status == 200 and body == mp4, ('multi-range serves the whole file', status)
        status, h, body = get('clip.mp4', method='HEAD')
        assert status == 200 and int(h['content-length']) == n and body == b'', (status, h)
        status, h, body = get('clip.mp4', 'bytes=10-19', method='HEAD')
        assert status == 206 and h['content-range'] == f'bytes 10-19/{n}' and body == b'', (status, h)
        print(f'PASS: ranges through the gate (206 open/suffix/across a frame/clamped, 416, multi-range 200, HEAD) on {n} bytes', flush=True)

        for name, ctype in [('testcard.png', 'image/png'), ('clip.webm', 'video/webm'), ('logo.svg', 'image/svg+xml'),
                            ('page.html', 'application/octet-stream'), ('broken.mkv', 'video/x-matroska')]:
            status, h, body = get(name)
            assert status == 200 and h['content-type'] == ctype and body == {**large, **dict(files)}[name], (name, status, h)
            assert h['x-content-type-options'] == 'nosniff' and 'sandbox' in h['content-security-policy'], (name, h)
        assert get('page.html')[1]['content-disposition'].startswith('attachment;'), 'HTML is never inline'
        status, _, _ = get('clip.mp4', 'bytes=0-9', cookie='')
        assert status in (302, 401), ('no session, no content', status)
        print('PASS: content types, nosniff, sandbox CSP; HTML never inline; no session gets nothing', flush=True)

        def rows(op, arg):
            reply = ws_call(ws, f'9\t{op}\t{arg}'.encode()).decode()
            _, kind, payload = reply.split('\t', 2)
            assert kind == 'rows', reply[:300]
            return [l.split('\t') for l in payload.splitlines() if l]

        root = {r[2]: r for r in rows('ls', '/')}
        assert all(len(r) == 7 for r in root.values()), root
        assert root['home'][6] == '0' and any(root[d][6] == '1' for d in ('bin', 'lib', 'etc') if d in root), root
        mine = {r[2]: r for r in rows('ls', '/home/alice/media')}
        assert all(mine[n][6] == '0' for n, _ in files), mine
        lib = {r[2]: r for r in rows('ls', '/lib/ui')}
        assert all(lib['test-' + n][6] == '1' for n in large), lib
        gate_row = rows('find', 'program:gate')
        assert gate_row and gate_row[0][7] == '1', gate_row
        print(f'PASS: system mark: / -> {sorted(k for k, r in root.items() if r[6] == "1")} hidden, home shown; program:gate hidden; uploads shown', flush=True)
        ws.close()

        if options.screens:
            edge = screens(admin_cookie)
        print('PASS: admin file views', flush=True)
    finally:
        if edge:
            edge.terminate()
        if serial:
            serial.close()
        process.terminate()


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


class WebSocket:
    """Just enough of a WebSocket client (RFC 6455) for webd's /ws and Edge's DevTools."""

    def __init__(self, sock):
        self.sock = sock

    def send(self, payload, opcode=1):
        mask = os.urandom(4)
        n = len(payload)
        head = bytes([0x80 | opcode])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + n.to_bytes(2, 'big')
        else:
            head += bytes([0x80 | 127]) + n.to_bytes(8, 'big')
        self.sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def take(self, n):
        b = b''
        while len(b) < n:
            p = self.sock.recv(n - len(b))
            assert p, 'websocket closed'
            b += p
        return b

    def recv(self):
        h = self.take(2)
        n = h[1] & 127
        if n == 126:
            n = int.from_bytes(self.take(2), 'big')
        elif n == 127:
            n = int.from_bytes(self.take(8), 'big')
        return h[0] & 15, self.take(n)

    def close(self):
        self.sock.close()


def handshake(sock, host, path, extra=''):
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\n{extra}Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n'.encode())
    head = b''
    while b'\r\n\r\n' not in head:
        head += sock.recv(1)
    assert b' 101 ' in head.split(b'\r\n')[0], head
    return WebSocket(sock)


def websocket(context, cookie):
    raw = socket.create_connection(('127.0.0.1', HTTPS), 15)
    raw.settimeout(30)
    return handshake(context.wrap_socket(raw, server_hostname=ADMIN), ADMIN, '/ws', f'Origin: {MO}\r\nCookie: {cookie}\r\n')


def ws_call(ws, body):
    ws.send(body)
    while True:
        op, data = ws.recv()
        if op == 1:
            return data


def screens(admin_cookie):
    """Headless Edge, admin.gateway.test mapped to the forwarded gate, the session cookie
    set: the Files pane (system files hidden, then shown), an image preview, the video
    player after a seek, and a format the browser cannot play."""
    SHOTS.mkdir(parents=True, exist_ok=True)
    profile = Path(tempfile.mkdtemp(prefix='prism-edge-'))
    edge = subprocess.Popen([str(EDGE), '--headless=new', f'--remote-debugging-port={DEVTOOLS}', f'--user-data-dir={profile}',
                             f'--host-resolver-rules=MAP {ADMIN} 127.0.0.1:{HTTPS}', '--ignore-certificate-errors', '--no-first-run',
                             '--autoplay-policy=no-user-gesture-required', '--window-size=1400,900', 'about:blank'],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 30
    while True:
        try:
            pages = json.load(urllib.request.urlopen(f'http://127.0.0.1:{DEVTOOLS}/json/list', timeout=2))
            page = next(p for p in pages if p['type'] == 'page')
            break
        except Exception:
            if time.monotonic() > deadline:
                raise
            time.sleep(.3)
    url = urlsplit(page['webSocketDebuggerUrl'])
    sock = socket.create_connection((url.hostname, url.port), 10)
    sock.settimeout(60)
    cdp = handshake(sock, f'{url.hostname}:{url.port}', url.path)
    ids = iter(range(1, 1 << 30))

    def call(method, **params):
        i = next(ids)
        cdp.send(json.dumps({'id': i, 'method': method, 'params': params}).encode())
        while True:
            _, data = cdp.recv()
            m = json.loads(data)
            if m.get('id') == i:
                assert 'error' not in m, (method, m)
                return m.get('result', {})

    def js(expr):
        r = call('Runtime.evaluate', expression=expr, awaitPromise=True, returnByValue=True)
        assert 'exceptionDetails' not in r, (expr, r)
        return r['result'].get('value')

    def until(expr, seconds=30):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if js(expr):
                return
            time.sleep(.25)
        raise AssertionError(f'never true: {expr}')

    def click(ev):
        until(f'!!document.querySelector(\'[data-ev="{ev}"]\')')
        js(f'document.querySelector(\'[data-ev="{ev}"]\').click()')

    def shot(name):
        data = call('Page.captureScreenshot', format='png')['data']
        (SHOTS / name).write_bytes(base64.b64decode(data))
        print(f'screenshot {SHOTS / name}', flush=True)

    call('Emulation.setDeviceMetricsOverride', width=1400, height=900, deviceScaleFactor=1, mobile=False)
    name, value = admin_cookie.split('=', 1)
    assert call('Network.setCookie', name=name, value=value, url=MO + '/', secure=True, httpOnly=True, sameSite='Lax', path='/')['success']
    call('Page.navigate', url=MO + '/')
    until('!!document.querySelector(\'[data-ev="tab:files"]\') && document.querySelector(".dot.on") !== null')
    click('tab:files')
    click('cd:/')
    until('document.querySelectorAll("#table tbody tr").length > 0')
    time.sleep(1)
    hidden = js('document.querySelector(".foot").textContent')
    assert 'system' in hidden and 'hidden' in hidden, hidden
    shot('1-files-root-system-hidden.png')
    click('sys')
    until('!!(document.querySelector(\'[data-ev="cd:/bin"]\') || document.querySelector(\'[data-ev="cd:/lib"]\'))')
    shot('2-files-root-system-shown.png')
    # The large media live with the machine's files (/lib/ui): shown while the switch is on.
    click('cd:/lib')
    click('cd:/lib/ui')
    until('!!document.querySelector(\'[data-ev="cat:/lib/ui/test-testcard.png"]\')')
    click('cat:/lib/ui/test-testcard.png')
    until('(() => { const i = document.querySelector("#viewer img.media"); return i && i.complete && i.naturalWidth > 0; })()')
    shot('3-image-preview.png')
    click('cat:/lib/ui/test-clip.mp4')
    until('(() => { const v = document.querySelector("#viewer video"); return v && v.readyState >= 1; })()')
    js('(() => { const v = document.querySelector("#viewer video"); v.muted = true; v.currentTime = 4; })()')
    until('(() => { const v = document.querySelector("#viewer video"); return v.readyState >= 2 && !v.seeking; })()')
    statuses = js('performance.getEntriesByType("resource").filter(e => e.name.includes("clip.mp4")).map(e => e.responseStatus)')
    print(f'video requests: {statuses}', flush=True)
    shot('4-video-player.png')
    click('sys')
    for step in ['cd:/', 'cd:/home', 'cd:/home/alice', 'cd:/home/alice/media']:
        click(step)
    until('!!document.querySelector(\'[data-ev="cat:/home/alice/media/logo.svg"]\')')
    click('cat:/home/alice/media/logo.svg')
    until('(() => { const i = document.querySelector("#viewer img.media"); return i && i.src.includes("logo.svg") && i.complete && i.naturalWidth > 0; })()')
    time.sleep(1)
    assert js('window.svgRan === undefined'), 'the SVG script ran'
    click('cat:/home/alice/media/broken.mkv')
    until('(() => { const f = document.querySelector("#viewer .fallback"); return f && !f.hidden; })()')
    shot('5-video-fallback.png')
    cdp.close()
    return edge


if __name__ == '__main__':
    main()
