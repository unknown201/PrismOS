"""G3 end-to-end acceptance in an isolated QEMU snapshot (no VM deployment).
Run after cargo xtask build. Uses only Python's standard library and QEMU.
"""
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

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
# PRISM_TEST_PORTS=n moves every port by n (two checkouts at once), as the other tests.
PORTS = int(os.environ.get("PRISM_TEST_PORTS", "0"))
SERIAL, QMP, HTTPS, HTTP = 14555 + PORTS, 14556 + PORTS, 18443 + PORTS, 18080 + PORTS

def connect(port):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            s = socket.create_connection(('127.0.0.1', port), 1)
            s.settimeout(.2)
            return s
        except OSError as e:
            last_error = e
            time.sleep(.1)
    raise RuntimeError(f'port {port} did not start: {last_error}')

def main():
    varsfile = OUT / 'ovmf-vars-g3.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '1024', '-smp', '2', '-cpu', 'Nehalem',
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0',
            '-device', 'virtio-net-pci,netdev=net0', '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off',
            '-qmp', f'tcp:127.0.0.1:{QMP},server=on,wait=off', '-display', 'none', '-no-reboot']
    log = open(OUT / 'g3-serial.log', 'wb')
    errors = open(OUT / 'g3-qemu.log', 'wb')
    process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    serial = None
    try:
        try: serial = connect(SERIAL)
        except Exception:
            print("QEMU exit:", process.poll(), "args:", args, flush=True)
            raise
        def pump(seconds):
            end = time.monotonic() + seconds
            data = b''
            while time.monotonic() < end:
                try:
                    b = serial.recv(65536)
                    if not b: raise RuntimeError('serial closed')
                    data += b; log.write(b); log.flush()
                except socket.timeout:
                    pass
            return data.decode(errors='replace')
        boot = pump(35)
        assert 'prism>' in boot, boot[-3000:]
        def command(cmd, seconds=2):
            serial.sendall(cmd.encode() + b'\r')
            data = pump(seconds)
            print(cmd, '\n', data[-1800:], flush=True)
            return data
        command('cluster name gateway.test')
        command('cluster local', 4)
        # The fabric is closed by default (audit 2026-11-21, N13): the backends say so.
        command('policy allow use service:fabric to svc:gate-one', 3)
        command('policy allow use service:fabric to svc:gate-two', 3)
        command('run gate-one', 3)
        command('run gate-two', 3)
        assert 'added' in command('route add one --to workload:gate-one:8080 --auth public --expose internet')
        assert 'added' in command('route add two --to workload:gate-two:8080 --auth public --expose internet')
        assert 'independent applications' in command('route add one --to workload:gate-two:8080 --path /other --auth public')
        assert 'added' in command('route add one --to workload:gate-one:8080 --path /prefix --auth public --strip yes --expose internet')
        assert 'added' in command('route add locked --to workload:gate-one:8080')
        command('route list')
        listing = command('ps', 6)
        match = re.search(r'gate\s+.*?(10\.0\.2\.\d+)', listing)
        assert match, listing
        gateway = match[1]
        qmp = connect(QMP); qf = qmp.makefile('rwb')
        json.loads(qf.readline())
        def qcommand(execute, arguments=None):
            qf.write((json.dumps({'execute': execute, 'arguments': arguments or {}})+'\n').encode()); qf.flush()
            while True:
                r = json.loads(qf.readline())
                if 'return' in r: return r['return']
                if 'error' in r: raise RuntimeError(r)
        qcommand('qmp_capabilities')
        for host, guest in [(HTTPS, 443), (HTTP, 80)]:
            result = qcommand('human-monitor-command', {'command-line': f'hostfwd_add net0 tcp:127.0.0.1:{host}-{gateway}:{guest}'})
            assert not result, result
        # Bootstrap the test CA from the signin leaf, then verify every test connection.
        raw = socket.create_connection(('127.0.0.1', HTTPS), 15)
        sock = ssl._create_unverified_context().wrap_socket(raw, server_hostname='auth.gateway.test')
        sock.sendall(b'GET /ca.crt HTTP/1.1\r\nHost: auth.gateway.test\r\n\r\n')
        response = http.client.HTTPResponse(sock); response.begin(); ca = response.read(); sock.close()
        assert response.status == 200, (response.status, ca)
        context = ssl.create_default_context(cadata=ca.decode())
        def tls(host):
            raw = socket.create_connection(('127.0.0.1',HTTPS),15); raw.settimeout(30)
            return context.wrap_socket(raw,server_hostname=host)
        def request(host, path='/', method='GET', body=b'', headers=''):
            sock = tls(host)
            sock.sendall(f'{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n{headers}\r\n'.encode()+body)
            reply = http.client.HTTPResponse(sock); reply.begin(); data = reply.read(); sock.close()
            return reply.status, data
        for host in ['one.gateway.test','two.gateway.test']:
            status,data = request(host)
            assert status == 200 and f'verified {host}'.encode() in data, (status,data)
        status,data=request('one.gateway.test','/prefix/test')
        assert status==200 and b'/test bytes=' in data,(status,data)
        print('PASS: two hosts, trusted wildcard TLS, verified backend assertions', flush=True)
        status,data = request('one.gateway.test','/upload','POST',b'z'*(1024*1024))
        assert status == 200 and b'bytes=1048576' in data, (status,data)
        assert request('one.gateway.test','/large') == (200,b'x'*(1024*1024))
        assert request('one.gateway.test','/chunked') == (200,b'abcdef')
        print('PASS: streamed upload/download and chunked response',flush=True)
        # Reuse the client TLS connection after a complete upstream response.
        sock=tls('one.gateway.test')
        for path in ['/first','/second']:
            sock.sendall(f'GET {path} HTTP/1.1\r\nHost: one.gateway.test\r\n\r\n'.encode())
            r=http.client.HTTPResponse(sock);r.begin();data=r.read();assert r.status==200 and path.encode() in data,(r.status,data)
        sock.close()
        assert request('locked.gateway.test')[0]==503
        sock=tls('one.gateway.test');sock.sendall(b'GET / HTTP/1.1\r\nHost: two.gateway.test\r\n\r\n')
        r=http.client.HTTPResponse(sock);r.begin();assert r.status==400;r.read();sock.close()
        status,data=request('one.gateway.test',headers='X-Prism-Assertion: forged\r\nX-Forwarded-User: admin\r\n')
        assert status==200,(status,data)
        sock=tls('one.gateway.test');sock.sendall(b'POST / HTTP/1.1\r\nHost: one.gateway.test\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n')
        r=http.client.HTTPResponse(sock);r.begin();assert r.status==400;r.read();sock.close()
        status,data=request('one.gateway.test','/%61pi/a%20b%c3%a9')
        assert status==200 and b' /api/a%20b%C3%A9 bytes=' in data,(status,data)
        assert request('one.gateway.test','/x%2Fy')[0]==400
        assert request('one.gateway.test','/%2e%2e/x')[0]==400
        print('PASS: keep-alive, fail-closed auth, SNI/Host mismatch, forged headers, ambiguous framing, escaped paths',flush=True)
        sock=tls('one.gateway.test');key=base64.b64encode(b'0123456789abcdef').decode()
        sock.sendall(f'GET /ws HTTP/1.1\r\nHost: one.gateway.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n'.encode())
        head=b''
        while b'\r\n\r\n' not in head: head+=sock.recv(4096)
        assert b'101 Switching Protocols' in head,head
        expected=base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest())
        assert expected in head,head
        payload=b'hello';mask=b'abcd';frame=b'\x81\x85'+mask+bytes(b^mask[i%4] for i,b in enumerate(payload));sock.sendall(frame)
        reply=b''
        while len(reply)<7: reply+=sock.recv(4096)
        assert reply==b'\x81\x05hello',reply;sock.close()
        print('PASS: WebSocket upgrade and bidirectional frames',flush=True)
        # HTTP redirects preserve the registered host, and internal addresses have no LAN path.
        con=http.client.HTTPConnection('127.0.0.1',HTTP,timeout=10)
        con.request('GET','/hello',headers={'Host':'one.gateway.test'})
        r=con.getresponse();assert r.status==308 and r.getheader('Location')=='https://one.gateway.test/hello';r.read();con.close()
        backend=re.search(r'gate-one\s+.*?(100\.64\.\d+\.\d+)',listing)[1]
        qcommand('human-monitor-command',{'command-line':f'hostfwd_add net0 tcp:127.0.0.1:18082-{backend}:8080'})
        blocked=socket.create_connection(('127.0.0.1',18082),3);blocked.settimeout(2)
        blocked.sendall(b'GET / HTTP/1.1\r\nHost: one.gateway.test\r\n\r\n')
        try:
            direct=blocked.recv(1024)
            assert not direct, direct
        except (socket.timeout,ConnectionResetError): pass
        blocked.close()
        detailed=command('ps -n')
        pid=re.search(r'gate\s+running\s+\S+\s+(\S+:\d+)',detailed)[1]
        assert 'killed' in command('kill '+pid,3)
        pump(8)
        assert request('one.gateway.test')[0]==200
        print('PASS: HTTP redirect, no direct LAN backend access, restart preserves signing key',flush=True)
        assert 'stop' in command('stop gate-two',4).lower()
        pump(4)
        status,data=request('two.gateway.test')
        assert status==503,(status,data)
        print('PASS: a stopped back end answers 503',flush=True)
        command('route remove one')
        pump(6)
        assert request('one.gateway.test')[0]==404
        print('G3 ACCEPTANCE PASSED',flush=True)
    finally:
        if serial: serial.close()
        process.terminate()
        try: process.wait(5)
        except subprocess.TimeoutExpired: process.kill();process.wait()
        log.close();errors.close()

if __name__=='__main__': main()
