"""The native nginx, checked in QEMU from the build PC.

    python tools/build_nginx.py
    cargo xtask build
    cargo xtask probe-boot --service nginx          # (the Linux-layer nginx, for the numbers)
    PRISM_TEST_PORTS=5900 PRISM_TEST_ACCEL=whpx python tools/test_nginx_native.py [--numbers]

`run nginx-check` starts nginx (master and two workers) with a backend behind it
(ports/nginx/check); this tool asks through QEMU's forwarded ports: static files, `return`
and rewrite with PCRE2, gzip, proxying with a WebSocket upgrade, TLS, the status page, a
reload by SIGHUP, a worker killed and replaced, and the guests' own site files when the
archive carries them. --numbers: requests a second against it and against the Linux
layer's nginx, the same way. The console is kept in out/nginx-check-serial.log.
"""
import argparse
import gzip
import hashlib
import http.client
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qemu_tmp  # noqa: E402
import test_app_compat as h  # noqa: E402
import trial_real_apps as trial  # noqa: E402

PORTS = [80, 443, 8100, 8101]
ADDRESSES = 4


def forwarded(port, address):
    return h.BASE + 200 + PORTS.index(port) * 10 + (address - 17)


def ask(port, path, headers=None, method='GET', timeout=60):
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    c.request(method, path, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    c.close()
    return r, data


def rate(port, path, size, seconds, connections):
    """Keep-alive GETs of `path` from `connections` threads: (requests a second, errors, median ms, p99 ms)."""
    counts, errors, times = [0] * connections, [], [[] for _ in range(connections)]
    stop = time.monotonic() + seconds

    def client(k):
        try:
            c = http.client.HTTPConnection('127.0.0.1', port, timeout=30)
            while time.monotonic() < stop:
                start = time.perf_counter()
                c.request('GET', path)
                r = c.getresponse()
                body = r.read()
                assert r.status == 200 and len(body) == size, (r.status, len(body))
                times[k].append((time.perf_counter() - start) * 1000)
                counts[k] += 1
            c.close()
        except Exception as e:  # noqa: BLE001
            errors.append(repr(e)[:120])
    threads = [threading.Thread(target=client, args=(k,)) for k in range(connections)]
    for th in threads: th.start()
    for th in threads: th.join()
    all_times = sorted(x for l in times for x in l) or [0]
    return sum(counts) / seconds, errors, all_times[len(all_times) // 2], all_times[int(len(all_times) * .99)]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--numbers', action='store_true', help='also requests a second, against the Linux layer\'s nginx too')
    parser.add_argument('--seconds', type=int, default=10)
    parser.add_argument('--smp', default='2')
    options = parser.parse_args()
    with tarfile.open(h.OUT / 'sdk-programs/nginx-check-app.tar') as archive:
        www = {m.name[len('check/www/'):]: archive.extractfile(m).read() for m in archive if m.isfile() and m.name.startswith('check/www/')}
        guests = sorted(m.name[len('guest/'):] for m in archive if m.isfile() and m.name.startswith('guest/'))
    varsfile = h.OUT / 'ovmf-vars-nginx.fd'
    shutil.copyfile(h.QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    forwards = ''.join(f',hostfwd=tcp:127.0.0.1:{forwarded(p, a)}-10.0.2.{a}:{p}' for p in PORTS for a in range(17, 17 + ADDRESSES))
    args = [str(h.QEMU), '-machine', 'q35', '-m', '4096', '-smp', options.smp, *(['-accel', 'whpx'] if h.ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={h.QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={h.OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0' + forwards,
            '-device', 'virtio-net-pci,netdev=net0', '-fw_cfg', f'name=opt/prism/pool-key,file={h.OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{h.SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot',
            '-drive', f'if=none,id=probe-boot,format=raw,snapshot=on,file={h.OUT / "service-probe/boot.fat"}',
            '-device', 'ide-hd,drive=probe-boot,bootindex=0']
    results = []

    def step(what, run):
        try:
            said = run()
            results.append(True)
            print(f'ok    {what}: {said}', flush=True)
        except Exception as e:  # noqa: BLE001
            results.append(False)
            print(f'FAIL  {what}: {type(e).__name__}: {str(e)[:500]}', flush=True)

    with open(h.OUT / 'nginx-check-serial.log', 'wb') as log, open(h.OUT / 'nginx-check-qemu.log', 'wb') as errors:
        process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        try:
            deadline, serial = time.monotonic() + 30, None
            while serial is None:
                try:
                    serial = socket.create_connection(('127.0.0.1', h.SERIAL), 1)
                    serial.settimeout(.2)
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline: raise
                    time.sleep(.1)
            t = h.Guest(serial, log)
            t.until(b'prism> ', 180)
            if b'procd: workload gate at' not in t.all: t.until(b'procd: workload gate at', 90, need=False)

            def start(name, marker, timeout=120):
                at = len(t.all)
                t.shell(f'run {name}', timeout=30, need=False)
                deadline = time.monotonic() + timeout
                while marker not in t.all[at:] and b': FAIL' not in t.all[at:] and time.monotonic() < deadline:
                    t.until(b'no such marker', 1, need=False)
                assert marker in t.all[at:], f'{name} did not say {marker.decode()!r}: ' + trial.clean(t.all[at:])[-1500:]
                lease = re.findall(rb'netd: ' + name.encode() + rb': dhcp lease 10\.0\.2\.(\d+)/', t.all)
                return int(lease[-1])

            address = start('nginx-check', b'nginx-check: started')
            said = [line for line in trial.clean(t.all).split('\n') if line.startswith('nginx-check: guest') and ('loads' in line or 'serves' in line)]
            for line in said: print('      ' + line, flush=True)
            port, tls = forwarded(80, address), forwarded(443, address)
            deadline = time.monotonic() + 30
            while True:
                try:
                    ask(port, '/', timeout=3)
                    break
                except OSError:
                    if time.monotonic() > deadline: raise
                    t.until(b'no such marker', 1, need=False)

            def static():
                r, data = ask(port, '/')
                assert r.status == 200 and data == www['index.html'] and r.getheader('Server', '').startswith('nginx/'), (r.status, len(data))
                server = r.getheader('Server')
                r, data = ask(port, '/docs/')
                assert r.status == 200 and data == www['docs/index.html']
                r, data = ask(port, '/files/blob.bin')
                assert r.status == 200 and hashlib.sha256(data).digest() == hashlib.sha256(www['files/blob.bin']).digest(), (r.status, len(data))
                r, part = ask(port, '/files/blob.bin', {'Range': 'bytes=1000000-1000999'})
                assert r.status == 206 and part == www['files/blob.bin'][1000000:1001000], r.status
                r, none = ask(port, '/files/blob.bin', method='HEAD')
                assert r.status == 200 and none == b'' and int(r.getheader('Content-Length')) == len(www['files/blob.bin'])
                modified = r.getheader('Last-Modified')
                r, none = ask(port, '/files/blob.bin', {'If-Modified-Since': modified})
                assert r.status == 304, r.status
                r, _ = ask(port, '/nothing-here')
                assert r.status == 404
                return f'{server}; index, a folder\'s index, 2 MiB byte for byte, a range (206), HEAD, If-Modified-Since (304), 404'
            step('static files', static)

            def returns():
                r, _ = ask(port, '/old')
                assert r.status == 301 and r.getheader('Location', '').endswith('/new'), (r.status, r.getheader('Location'))
                r, data = ask(port, '/teapot')
                assert r.status == 418 and data == b'short and stout\n', (r.status, data)
                r, data = ask(port, '/user/42/tea')
                assert r.status == 200 and data == b'user 42 wants tea\n', (r.status, data)
                r, data = ask(port, '/legacy/page.html')
                assert r.status == 200 and data == www['docs/page.html'], r.status
                return 'return 301 with Location, return 418 with a body, a regex location with a numbered and a named capture, rewrite ... last'
            step('return and rewrite (PCRE2)', returns)

            def gzips():
                r, data = ask(port, '/words.txt', {'Accept-Encoding': 'gzip'})
                assert r.status == 200 and r.getheader('Content-Encoding') == 'gzip' and 'Accept-Encoding' in r.getheader('Vary', ''), dict(r.getheaders())
                assert gzip.decompress(data) == www['words.txt']
                packed = len(data)
                r, data = ask(port, '/words.txt')
                assert r.getheader('Content-Encoding') is None and data == www['words.txt']
                r, js = ask(port, '/app.js', {'Accept-Encoding': 'gzip'})
                assert r.getheader('Content-Encoding') == 'gzip' and gzip.decompress(js) == www['app.js']
                r, blob = ask(port, '/files/blob.bin', {'Accept-Encoding': 'gzip'})
                assert r.getheader('Content-Encoding') is None and len(blob) == len(www['files/blob.bin'])
                return f'text {len(www["words.txt"]):,} bytes arrives as {packed:,} with Vary, and whole without the header; javascript too; a location with gzip off is not packed'
            step('gzip', gzips)

            def proxy():
                r, data = ask(port, '/healthz')
                assert r.status == 200 and data == b'ok\n' and r.getheader('X-Backend') == 'nginx-check', (r.status, data)
                r, head = ask(port, '/api/headers', {'Host': 'example.test'})
                assert b'Host: example.test' in head and b'X-Forwarded-For: 10.0.2.2' in head, head[:300]
                r, big = ask(port, '/api/big?3000000')
                assert r.status == 200 and len(big) == 3000000 and big[8192:8192 + 64] == big[:64], len(big)
                ws = trial.WebSocket(port)
                ws.send(1, b'hello through nginx')
                f = ws.frame(10)
                assert f == (1, b'hello through nginx'), f
                blob = bytes(range(256)) * 234
                ws.send(2, blob)
                f = ws.frame(20)
                assert f is not None and f[0] == 2 and f[1] == blob, f and (f[0], len(f[1]))
                ws.ping()
                closed = ws.close()
                assert closed, 'the close was not answered'
                return f'a small answer with the backend\'s header, Host and X-Forwarded-For passed on, 3,000,000 bytes through; WebSocket upgrade: text and {len(blob):,} binary bytes echoed, ping and pong, close'
            step('proxy_pass and a WebSocket upgrade', proxy)

            def secure():
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                c = http.client.HTTPSConnection('127.0.0.1', tls, timeout=30, context=context)
                c.request('GET', '/generation')
                r = c.getresponse()
                data = r.read()
                version, cipher = c.sock.version(), c.sock.cipher()[0]
                c.request('GET', '/files/blob.bin')
                blob = c.getresponse().read()
                c.close()
                assert r.status == 200 and data == b'generation one, over TLS\n' and blob == www['files/blob.bin'], (r.status, data, len(blob))
                return f'{version}, {cipher}; a small answer and 2 MiB byte for byte'
            step('TLS (Node\'s OpenSSL)', secure)

            def status():
                r, data = ask(port, '/status')
                assert r.status == 200 and b'Active connections' in data and b'server accepts handled requests' in data, data
                return ' '.join(data.decode().split())
            step('stub_status', status)

            def workers(tries=24):
                found = {}
                for _ in range(tries):
                    r, _ = ask(port, '/generation', timeout=10)
                    found[int(r.getheader('X-Worker'))] = found.get(int(r.getheader('X-Worker')), 0) + 1
                return found

            def reload():
                r, data = ask(port, '/generation')
                assert data == b'generation one\n', data
                before = workers()
                kept = http.client.HTTPConnection('127.0.0.1', port, timeout=30)   # a connection open across the reload
                kept.request('GET', '/generation')
                first = kept.getresponse().read()
                r, said = ask(port, '/control/reload')
                assert r.status == 200, said
                start, failed = time.monotonic(), 0
                while True:
                    try:
                        r, data = ask(port, '/generation', timeout=5)
                        if data == b'generation two\n': break
                    except OSError:
                        failed += 1
                    assert time.monotonic() - start < 20, f'still {data!r} 20 s after SIGHUP ({said.decode().strip()})'
                    time.sleep(.1)
                took = time.monotonic() - start
                time.sleep(1)
                after = workers()
                assert not set(before) & set(after), f'workers before {sorted(before)}, after {sorted(after)}'
                assert failed == 0, f'{failed} requests failed during the reload'
                return (f'{said.decode().strip()}; the new configuration answers after {took:.2f} s, no request failed meanwhile; '
                        f'workers {sorted(before)} gave way to {sorted(after)}; a connection opened before said {first.decode().strip()!r}')
            step('reload by SIGHUP', reload)

            def kill():
                before = workers()
                assert len(before) >= 1
                victim = max(before, key=before.get)
                # (The request that kills a worker may be in that worker's hands: then its
                # connection ends with the worker, and the master's log says what happened.)
                try:
                    r, said = ask(port, f'/control/kill?{victim}')
                    assert r.status == 200, said
                    how = 'the request that did it was answered by the other worker'
                except (OSError, http.client.HTTPException):
                    how = 'the request that did it was in that worker\'s hands and ended with it'
                start, failed, done = time.monotonic(), 0, 0
                while True:
                    try:
                        r, _ = ask(port, '/generation', timeout=5)
                        done += 1
                        pid = int(r.getheader('X-Worker'))
                        assert pid != victim, 'the killed worker answered'
                        if pid not in before: break
                    except OSError:
                        failed += 1
                    assert time.monotonic() - start < 20, f'no new worker answered in 20 s ({done} answers by the others, {failed} failed)'
                took = time.monotonic() - start
                after = workers()
                assert victim not in after and len(after) >= 2, f'after: {sorted(after)}'
                t.until(b'no such marker', 1, need=False)
                assert f'worker process {victim} exited on signal 9' in trial.clean(t.all), 'the master did not log the worker\'s end'
                return (f'workers {sorted(before)}; {victim} killed with SIGKILL ({how}); the master logged it and started another; the new worker ({pid}) answered {took:.2f} s later; '
                        f'{done} requests answered meanwhile, {failed} failed; now {sorted(after)}')
            step('a worker killed and replaced by the master', kill)

            def guest_files():
                assert guests, 'the archive carries no guest file (..\\app-compat-inputs is not there)'
                out = []
                for name in guests:
                    line = next((l for l in said if f'guest file {name} serves on port' in l), None)
                    assert line, f'{name} did not start: {said}'
                    gp = forwarded(int(line.rsplit(' ', 1)[1]), address)
                    paths = ['/', '/docs/', '/latest.json', '/healthz', '/api/status', '/requests', '/nothing-here']
                    codes = []
                    for path in paths:
                        r, data = ask(gp, path, {'Accept-Encoding': 'gzip'}, timeout=20)
                        codes.append(f'{path} {r.status}' + (' gzip' if r.getheader('Content-Encoding') == 'gzip' else ''))
                    extra = ''
                    if name == 'bricktag':
                        ws = trial.WebSocket(gp)
                        ws.send(1, b'through the guest file')
                        assert ws.frame(10) == (1, b'through the guest file')
                        ws.close()
                        extra = '; /ws upgrades and echoes through its proxy location'
                    out.append(f'{name}: ' + ', '.join(codes) + extra)
                return ' | '.join(out)
            step('the guests\' own site files, loaded as they are (root folder and port aside)', guest_files)

            t.until(b'no such marker', 1, need=False)
            text = trial.clean(t.all)
            bad = [l for l in text.split('\n') if ('[emerg]' in l or '[alert]' in l or '[crit]' in l or 'not implemented' in l or 'delivered as signal' in l) and 'exited on signal 9' not in l]
            print(f'      nginx\'s log on the console: {len([l for l in text.split(chr(10)) if "[notice]" in l])} notices; emerg, alert or crit lines (the killed worker aside) and calls not implemented: {len(bad)}', flush=True)
            for l in bad[:12]: print('        ' + l[:240], flush=True)

            if options.numbers:
                def numbers(name, p, cases):
                    for path, size in cases:
                        for connections in (1, 16):
                            per, errs, median, p99 = rate(p, path, size, options.seconds, connections)
                            print(f'      {name} {path} ({size:,} bytes), {connections} connection(s): {per:,.0f} requests a second, median {median:.2f} ms, p99 {p99:.2f} ms'
                                  + (f', {len(errs)} errors: {errs[0]}' if errs else ''), flush=True)
                            t.until(b'no such marker', .5, need=False)
                numbers('native', port, [('/', len(www['index.html'])), ('/files/blob.bin', len(www['files/blob.bin']))])
                # The Linux layer's nginx (out/linux/nginx-rootfs.tar) serves the store's /www:
                # a page of the same size as the native one's index is put there.
                try:
                    page = 'x' * (len(www['index.html']) - 1)
                    t.shell(f'store put /www/same-size.txt {page}', timeout=20)
                    t.shell('store tag /www/same-size.txt www', timeout=20)
                    other = start('nginx', b'netd: nginx: dhcp lease 10.', 60)
                    lp = forwarded(80, other)
                    r, data = None, b''
                    deadline = time.monotonic() + 60
                    while time.monotonic() < deadline:
                        try:
                            r, data = ask(lp, '/same-size.txt', timeout=3)
                            if r.status == 200: break
                        except OSError:
                            pass
                        t.until(b'no such marker', 1, need=False)
                    assert r is not None and r.status == 200, f'the Linux layer\'s nginx: {r and r.status}'
                    print(f'      the Linux layer\'s nginx: {r.getheader("Server")}', flush=True)
                    numbers('linux layer', lp, [('/same-size.txt', len(data))])
                except Exception as e:  # noqa: BLE001
                    print(f'      the Linux layer\'s nginx: not measured: {type(e).__name__}: {str(e)[:300]}', flush=True)
        finally:
            process.kill()
            process.wait()
    print(f'test_nginx_native: {sum(results)} of {len(results)} steps passed', flush=True)
    return 0 if all(results) else 1


if __name__ == '__main__':
    qemu_tmp.run('nginx-check', main, [h.OUT / 'nginx-check-serial.log', h.OUT / 'nginx-check-qemu.log'])
