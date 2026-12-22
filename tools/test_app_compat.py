"""Local snapshot QEMU check of the app-compatibility trials (docs/app-compat-status.md).

    python tools/build_app_compat.py ose bricktag cloudreve
    cargo xtask build
    cargo xtask probe-boot --service ose --service bricktag --service cloudreve
    python tools/test_app_compat.py nginx ose bricktag cloudreve

    python tools/build_app_compat.py node-probe bun-probe
    cargo xtask probe-boot --service node-probe --service bun-probe --service node-serve --service bun-serve
    python tools/test_app_compat.py node bun node-serve bun-serve
    python tools/test_app_compat.py node-bench bun-bench node-serve bun-serve --load      (figures)

Each name is a set of cases: a server is started under linuxd and asked over its forwarded
port; a runtime probe runs its scripts and must print their last line. Never deploys or
uploads; the disk image is opened with snapshot=on. Seconds per case, no load and no soak.
A failing case does not stop the others: every case's outcome is listed at the end, with
the Linux system calls linuxd refused meanwhile (`unsupported syscall`), in first-seen
order. PRISM_TEST_PORTS moves the host ports; PRISM_TEST_ACCEL=whpx runs at the host's speed;
PRISM_TEST_NIC=e1000e gives the guest an Intel 82574L instead of virtio-net.
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import sys
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL = 14855 + PORTS
BASE = 17000 + PORTS
# Workload addresses under QEMU's user network are handed out from 10.0.2.16 upward; the
# first is gate's (it answers on port 80 too), so a trial's is one of the next.
GUESTS = ['10.0.2.17', '10.0.2.18', '10.0.2.19', '10.0.2.20', '10.0.2.21']
SERVICE_PORTS = {'nginx': 80, 'ose': 7777, 'bricktag': 80, 'cloudreve': 5212, 'node-serve': 8080, 'bun-serve': 8080, 'posix-serve': 8080, 'node-native-serve': 8080, 'node-jitless-serve': 8080, 'node-stats-serve': 8080, 'node-files': 8080, 'node-files-linux': 8080}


def request(port, method, path, body=None, headers=None, timeout=60):
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    c.close()
    return r, data


def rootfs_file(name, path):
    with tarfile.open(OUT / f'linux/{name}-rootfs.tar') as archive:
        return archive.extractfile(path).read()


def same(port, path, want, what):
    start = time.monotonic()
    r, data = request(port, 'GET', path, timeout=300)
    assert r.status == 200 and hashlib.sha256(data).digest() == hashlib.sha256(want).digest(), f'{what}: status {r.status}, {len(data)} bytes of {len(want)}'
    return f'{what} {len(data)} bytes in {time.monotonic() - start:.1f} s'


def websocket_upgrade(port, path):
    """The server's answer to a WebSocket handshake (its status line and headers)."""
    with socket.create_connection(('127.0.0.1', port), 20) as s:
        s.settimeout(20)
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall(f'GET {path} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n'.encode())
        data = b''
        while b'\r\n\r\n' not in data:
            chunk = s.recv(4096)
            if not chunk: break
            data += chunk
        return data.decode(errors='replace')


def check_nginx(port, t):
    # Static serving as the package server (guest 127) uses it: files from the store under /www.
    # nginx reads what is tagged `www` (its manifest's `reads`), nothing else of the console's.
    t.shell('store put /www/app-compat.txt served by nginx from the store', timeout=20)
    t.shell('store tag /www/app-compat.txt www', timeout=20)
    r, data = request(port, 'GET', '/')
    assert r.status == 200 and r.getheader('Server', '').startswith('nginx') and b'app-compat.txt' in data, (r.status, r.getheader('Server'), data[:300])
    r, data = request(port, 'GET', '/app-compat.txt')
    assert r.status == 200 and data.strip() == b'served by nginx from the store', (r.status, data[:200])
    assert request(port, 'GET', '/no-such-file')[0].status == 404
    r, part = request(port, 'GET', '/app-compat.txt', headers={'Range': 'bytes=0-5'})
    assert r.status == 206 and part == b'served', (r.status, part)
    return 'GET / 200 (the folder listing), a file put in the store served whole and by range, 404 for a missing one'


def check_ose(port, t):
    said = [same(port, '/', rootfs_file('ose', 'web/index.html'), 'index.html')]
    wasm = next(n for n in tarfile.open(OUT / 'linux/ose-rootfs.tar').getnames() if n.endswith('_bg.wasm'))
    said.append(same(port, '/' + wasm.removeprefix('web/'), rootfs_file('ose', wasm), 'the client wasm'))
    # An unknown path is the client (index.html); a missing asset is 404.
    assert request(port, 'GET', '/some/client/route')[0].status == 200
    status = request(port, 'GET', '/assets/missing.glb')[0].status
    assert status == 404, status
    said.append('missing asset 404')
    for path in ('/ws', '/api/ws', '/game'):
        answer = websocket_upgrade(port, path)
        if answer.startswith('HTTP/1.1 101'):
            said.append(f'WebSocket upgrade on {path}: 101')
            break
    else:
        said.append('no WebSocket endpoint found at /ws, /api/ws or /game (not checked further)')
    return ', '.join(said)


def check_bricktag(port, t):
    said = [same(port, '/', rootfs_file('bricktag', 'www/index.html'), 'index.html through nginx')]
    wasm = next(n for n in tarfile.open(OUT / 'linux/bricktag-rootfs.tar').getnames() if n.endswith('_bg.wasm'))
    said.append(same(port, '/' + wasm.removeprefix('www/'), rootfs_file('bricktag', wasm), 'the client wasm'))
    r, data = request(port, 'GET', '/healthz')
    assert r.status == 200, (r.status, data[:200])
    said.append(f'/healthz 200 {data[:60]!r}')
    r, data = request(port, 'GET', '/api/status')
    assert r.status == 200, (r.status, data[:200])
    said.append(f'/api/status 200 {data[:120]!r}')
    answer = websocket_upgrade(port, '/ws')
    assert answer.startswith('HTTP/1.1 101'), answer[:200]
    said.append('WebSocket upgrade on /ws through nginx: 101')
    return ', '.join(said)


def check_cloudreve(port, t):
    r, data = request(port, 'GET', '/')
    assert r.status == 200 and b'<html' in data.lower(), (r.status, data[:200])
    said = [f'GET / 200 ({len(data)} bytes of HTML)']
    for version in ('v4', 'v3'):
        r, data = request(port, 'GET', f'/api/{version}/site/ping')
        if r.status == 200:
            answer = json.loads(data)
            assert answer.get('code') == 0, answer
            said.append(f'/api/{version}/site/ping {answer}')
            break
    else:
        raise AssertionError(f'no ping answer: {r.status} {data[:200]}')
    return ', '.join(said)


def check_hello(port, t):
    """The tiny HTTP server of a runtime probe (node-serve, bun-serve), asked from this PC."""
    r, data = request(port, 'GET', '/probe')
    assert r.status == 200 and data.startswith(b'hello from '), (r.status, data[:100])
    return f'GET /probe 200 {data!r}'


def check_node_serve(port, t):
    """node-serve: the hello answer, and its interfaces (getifaddrs over route netlink): loopback
    and one interface of its own that carries the address the request arrived on, with a MAC."""
    said = check_hello(port, t)
    r, data = request(port, 'GET', '/interfaces')
    assert r.status == 200, (r.status, data[:200])
    got = json.loads(data)
    names = sorted(got['interfaces'])
    assert names == ['eth0', 'lo'], names
    lo, eth = got['interfaces']['lo'][0], got['interfaces']['eth0'][0]
    assert (lo['address'], lo['netmask'], lo['internal']) == ('127.0.0.1', '255.0.0.0', True), lo
    assert eth['address'] == got['local'] and eth['family'] == 'IPv4' and not eth['internal'], (eth, got['local'])
    assert eth['mac'] != '00:00:00:00:00:00' and eth['netmask'].startswith('255.'), eth
    return f"{said}; interfaces lo 127.0.0.1/8, eth0 {eth['cidr']} {eth['mac']}"


CHECKS = {'nginx': check_nginx, 'ose': check_ose, 'bricktag': check_bricktag, 'cloudreve': check_cloudreve, 'node-serve': check_node_serve, 'bun-serve': check_hello, 'posix-serve': check_hello, 'node-native-serve': check_hello, 'node-jitless-serve': check_hello, 'node-stats-serve': check_hello, 'node-files': check_hello, 'node-files-linux': check_hello}
# Runtime probes: (console command, the line that says it worked, seconds to wait).
PROBES = {
    'node': [('run node-probe /probe/hello.js', b'node-probe: 1+1 = 2', 120),
             ('run node-probe /probe/features.js', b'node-features: done, 0 failed', 180)],
    'bun': [('run bun-probe /probe/hello.js', b'bun-probe: 1+1 = 2', 120)],
}
# Measurements (a figure each, not a gate): start-up time of a runtime, and with --load the
# requests a second of node-serve and bun-serve.
BENCH = {'node-bench': 'node-probe', 'bun-bench': 'bun-probe'}


def load(port, seconds, connections):
    """Keep-alive GETs from `connections` threads for `seconds`: (requests, errors, latencies ms)."""
    import threading
    counts, errors, times = [0] * connections, [], [[] for _ in range(connections)]
    stop = time.monotonic() + seconds

    def client(k):
        try:
            c = http.client.HTTPConnection('127.0.0.1', port, timeout=30)
            while time.monotonic() < stop:
                start = time.perf_counter()
                c.request('GET', '/')
                r = c.getresponse()
                body = r.read()
                assert r.status == 200 and body.startswith(b'hello from'), (r.status, body[:40])
                times[k].append((time.perf_counter() - start) * 1000)
                counts[k] += 1
            c.close()
        except Exception as e:
            errors.append(repr(e))
    threads = [threading.Thread(target=client, args=(k,)) for k in range(connections)]
    for th in threads: th.start()
    for th in threads: th.join()
    return sum(counts), errors, sorted(x for l in times for x in l)


def idle_connections(port, count, t):
    """Have posix-serve open `count` connections to itself and keep them, quiet (QEMU's
    user network on Windows carries no more than 64 connections from this PC)."""
    if count:
        request(port, 'GET', f'/idle/{count}')
        said = t.until(b'idle connections open', 60, also=(b'idle connection ',))
        assert f'{count} idle connections open'.encode() in said, said.decode(errors='replace')[-300:]


UNSUPPORTED = re.compile(rb'linuxd: (\S+): unsupported syscall (\d+) \(([^)]*)\)')


# Services with `jit = "write-execute"` in their manifests (ports/node/manifests, and the
# ones tools/build_node_app.py and tools/build_node_tests.py write).
WRITE_EXECUTE = ('node-areas', 'node-jitless-serve', 'node-links', 'node-native-bulk', 'node-native-echo', 'node-native-serve', 'node-native-spawn',
                 'node-stats-serve', 'node-watch', 'node-files', 'node-tests', 'node-diag')


class Guest:
    def __init__(self, serial, log):
        self.serial, self.log, self.all = serial, log, b''

    def until(self, marker, timeout=30, need=True, also=()):
        """Serial output until `marker` (or one of `also`, the signs of a failure)."""
        data, deadline = b'', time.monotonic() + timeout
        while marker not in data and not any(a in data for a in also) and time.monotonic() < deadline:
            try:
                chunk = self.serial.recv(65536)
                if not chunk: raise RuntimeError('QEMU serial closed')
                data += chunk
                self.all += chunk
                self.log.write(chunk); self.log.flush()
            except socket.timeout:
                pass
        assert marker in data or not need, data.decode(errors='replace')[-3000:]
        return data

    def shell(self, line, marker=b'prism> ', timeout=30, need=True, also=()):
        self.serial.sendall(line.encode() + bytes([13]))
        return self.until(marker, timeout, need, also)


def find_port(name, index, wait, t):
    """The forwarded port where the service answers HTTP (its address is one of GUESTS)."""
    deadline, last = time.monotonic() + wait, None
    while time.monotonic() < deadline:
        for i in range(len(GUESTS)):
            port = BASE + index * 10 + i
            try:
                request(port, 'GET', '/', timeout=3)
                return port
            except (OSError, http.client.HTTPException) as e:
                last = e
        t.until(b'no such marker', 1, need=False)
    raise AssertionError(f'{name} never answered on its forwarded ports: {last}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('names', nargs='*', choices=sorted(CHECKS) + sorted(PROBES) + sorted(BENCH))
    parser.add_argument('--keep', action='store_true', help='leave what --run started running (a workload is otherwise stopped once it has said its line, and what it started ends with it)')
    parser.add_argument('--run', action='append', default=[], metavar='COMMAND', help='also this console command (repeatable), passed when it prints --expect (or, written `COMMAND => TEXT`, that text)')
    parser.add_argument('--expect', default='done', help='the text a --run command prints when it has finished')
    parser.add_argument('--type', default='', help="keys for a --run command that reads the console: pieces separated by |, each typed when the command prints 'type ' (Python escapes: \r, \x7f, \x04)")
    parser.add_argument('--timeout', type=int, default=300, help='seconds a --run command may take')
    parser.add_argument('--load', action='store_true', help='node-serve, bun-serve: also requests a second from this PC, 1 and 16 keep-alive connections')
    parser.add_argument('--seconds', type=int, default=10, help='length of a load run')
    parser.add_argument('--idle', type=int, default=0, help='with --load: a 16-connection run more, beside this many open connections that stay quiet')
    parser.add_argument('--smp', default='2')
    parser.add_argument('--memory', default='4096')
    parser.add_argument('--wait', type=int, default=90, help='seconds a server has to answer on its port')
    parser.add_argument('--only', help='of the runtime probes, only commands containing this text')
    parser.add_argument('--before', action='append', default=[], metavar='COMMAND', help='a console command typed before the --run commands, its outcome not judged (a policy grant a test needs)')
    options = parser.parse_args()
    if options.run:
        # `command => text`: this command has finished when it prints that text instead.
        PROBES['run'] = [(c.partition(' => ')[0], (c.partition(' => ')[2] or options.expect).encode(), options.timeout) for c in options.run]
        options.names.append('run')
    varsfile = OUT / 'ovmf-vars-appcompat.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    services = [n for n in options.names if n in CHECKS]
    forwards = ''.join(f',hostfwd=tcp:127.0.0.1:{BASE + k * 10 + i}-{guest}:{SERVICE_PORTS[name]}' for k, name in enumerate(services) for i, guest in enumerate(GUESTS))
    args = [str(QEMU), '-machine', 'q35', '-m', options.memory, '-smp', options.smp, *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0' + forwards,
            '-device', os.environ.get('PRISM_TEST_NIC', 'virtio-net-pci') + ',netdev=net0', '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot']
    args += os.environ.get('PRISM_TEST_QEMU_ARGS', '').split()
    args += ['-drive', f'if=none,id=probe-boot,format=raw,snapshot=on,file={OUT / "service-probe/boot.fat"}',
             '-device', 'ide-hd,drive=probe-boot,bootindex=0']
    results = []
    with open(OUT / 'app-compat-serial.log', 'wb') as log, open(OUT / 'app-compat-qemu.log', 'wb') as errors:
        process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors,
                                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        try:
            deadline, serial = time.monotonic() + 30, None
            while serial is None:
                try:
                    serial = socket.create_connection(('127.0.0.1', SERIAL), 1)
                    serial.settimeout(.2)
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline: raise
                    time.sleep(.1)
            t = Guest(serial, log)
            t.until(b'prism> ', 180)
            # gate takes the first address (10.0.2.16) once it is up: only then the trials.
            if b'procd: workload gate at' not in t.all: t.until(b'procd: workload gate at', 90, need=False)
            # The services whose manifests ask for memory writable and executable at once
            # (`jit = "write-execute"`: native Node with its JIT on) run only with a rule
            # naming them (security review 4, M12): the rule, for each one this run names.
            asked = ' '.join(options.names + [c for c, _, _ in PROBES.get('run', ())]).split()
            for name in WRITE_EXECUTE:
                if name in asked and not os.environ.get('PRISM_TEST_NO_WX_RULE'):
                    t.shell(f'policy allow use service:jit-wx to svc:{name}', timeout=20, need=False)

            def case(name, what, run):
                at = len(t.all)
                try:
                    said = run()
                    results.append((name, what, True, said))
                    print(f'{name}: OK   {what}: {said}', flush=True)
                except Exception as e:
                    t.until(b'no such marker', 3, need=False)
                    results.append((name, what, False, str(e)[-1500:]))
                    print(f'{name}: FAIL {what}: {str(e)[-1500:]}', flush=True)
                refused = []
                for program, nr, call in UNSUPPORTED.findall(t.all[at:]):
                    entry = f'{call.decode()} ({nr.decode()})'
                    if entry not in refused: refused.append(entry)
                if refused: print(f'{name}: system calls refused meanwhile (ENOSYS), in order: ' + ', '.join(refused), flush=True)
                results[-1] += (refused,)

            for index, name in enumerate(services):
                def serve(name=name, index=index):
                    at = len(t.all)
                    t.shell(f'run {name}', timeout=30, need=False)
                    port = find_port(name, index, options.wait, t)
                    said = CHECKS[name](port, t)
                    # A program that died on the way and was started again by procd answers
                    # too: that is a failure of the first start, not a pass.
                    t.until(b'no such marker', 1, need=False)
                    died = [m.decode() for m in (b'SIGSEGV', b'fatal error:', b'delivered as signal 11', b'(its instance ended)') if m in t.all[at:]]
                    assert not died, f'it answered, but only after dying and being started again ({", ".join(died)}); {said}'
                    return said
                case(name, 'start and answer', serve)
                if results[-1][2] and options.load and CHECKS[name] in (check_hello, check_node_serve):
                    def loaded(name=name, index=index):
                        port, said = find_port(name, index, options.wait, t), []
                        # PRISM_TEST_PROF=1 (a kernel built with PRISM_KERNEL_PROF=1): where the
                        # CPUs were and how long each Linux call took, over the 16-connection run.
                        prof = bool(os.environ.get('PRISM_TEST_PROF'))
                        runs = [(16, 0)] if prof else [(1, 0), (16, 0)]
                        if options.idle and name == 'posix-serve': runs.append((16, options.idle))
                        for connections, idle in runs:
                            idle_connections(port, idle, t)
                            if prof: t.shell('top prof start', timeout=10, need=False)
                            n, errors, times = load(port, options.seconds, connections)
                            if prof:
                                t.shell('top prof stop', timeout=10, need=False)
                                t.until(b'no such marker', 8, need=False)
                            assert n and not errors, errors[:3]
                            said.append(f'{connections} connection(s){f" beside {idle} idle" if idle else ""}: {n / options.seconds:.0f} requests/s, median {times[len(times) // 2]:.2f} ms, p99 {times[int(len(times) * .99)]:.2f} ms')
                        # linuxd's own count of the program's calls (its 30 s summary), if one comes.
                        busiest = t.until(b'busiest calls', 35, need=False) + t.until(b'no such marker', 1, need=False)
                        for line in busiest.decode(errors='replace').replace(chr(13), '').splitlines():
                            if 'busiest calls' in line or ' syscalls and ' in line: said.append(line.strip()[:700])
                        return '; '.join(said)
                    case(name, f'load from this PC, {options.seconds} s a run', loaded)
                if results[-1][2] and name == 'cloudreve':
                    def again(name=name, index=index):
                        t.shell(f'stop {name}', timeout=30, need=False)
                        time.sleep(2)
                        # The first start made its settings and database; the second finds them.
                        assert b'conf.ini" not found, creating a new one' in t.all, 'the first start did not say it made conf.ini'
                        t.until(b'no such marker', 2, need=False)
                        at = len(t.all)
                        t.shell(f'run {name}', timeout=30, need=False)
                        said = CHECKS[name](find_port(name, index, options.wait, t), t)
                        # What it logged meanwhile (the serial port is read only while waiting).
                        t.until(b'no such marker', 2, need=False)
                        assert b'Listening to' in t.all[at:] and b'creating a new one' not in t.all[at:] and b'Insert default settings' not in t.all[at:], 'the second start did not find the first one\'s data'
                        return said + '; settings and database found, not made again'
                    case(name, 'restart on its data in the store', again)
                print(t.shell('ps', timeout=10, need=False).decode(errors='replace'), flush=True)
                t.shell(f'stop {name}', timeout=30, need=False)
                time.sleep(1)
            for name in options.names:
                program = BENCH.get(name)
                if not program: continue

                def startup(program=program):
                    took = []
                    for _ in range(4):
                        start = time.monotonic()
                        t.shell(f'run {program} /probe/empty.js', b'probe: started', 120)
                        took.append(time.monotonic() - start)
                        t.until(b'no such marker', 2, need=False)
                    return 'first ' + f'{took[0] * 1000:.0f} ms, then ' + ', '.join(f'{x * 1000:.0f}' for x in took[1:]) + ' ms (from the console command to the first line the script prints)'
                case(name, 'start-up time', startup)

            for command in options.before:
                t.shell(command, timeout=20, need=False)
            for name in options.names:
                for command, marker, timeout in PROBES.get(name, ()):
                    if options.only and options.only not in command: continue
                    def probe(command=command, marker=marker, timeout=timeout, name=name):
                        program = (command.split() + [command])[1]
                        # The program's end (procd's line), a fault or the marker, whichever is first.
                        # (`: fault `, as linuxd and the kernel word one: linuxd's 30 s summary counts
                        # `faults`, and a probe that ran into a summary was taken for failed.)
                        ends = (f'{program} exited'.encode(), f'{program} killed'.encode()) + (() if name == 'run' else (b': fault ', b'terminated'))
                        if options.type and not command.startswith('run '):
                            # A command that reads the console: each piece is typed when the
                            # command has asked for it (`... type ...`).
                            t.serial.sendall(command.encode() + bytes([13]))
                            data = b''
                            for i, piece in enumerate(options.type.split('|')):
                                while data.count(b': type ') <= i and not any(e in data for e in ends):
                                    more = t.until(b': type ', 30, need=False, also=ends)
                                    if not more: break
                                    data += more
                                time.sleep(.2)
                                t.serial.sendall(piece.encode().decode('unicode_escape').encode('latin1'))
                            if marker not in data: data += t.until(marker, timeout, need=False, also=ends)
                        else:
                            data = t.shell(command, marker, timeout, need=False, also=ends)
                        data += t.until(b'no such marker', 2, need=False)
                        text = data.decode(errors='replace').replace(chr(13), '')
                        lines = [l for l in text.splitlines() if l.strip() and 'unsupported syscall' not in l]
                        assert marker in data, 'no `' + marker.decode() + '`; last lines:\n' + '\n'.join(lines[-25:])
                        if name == 'run': print(chr(10).join(l for l in lines if program + ':' in l and 'linuxd' not in l), flush=True)
                        return next(l for l in lines if marker.decode() in l).strip()
                    case(name, command, probe)
                    if len(command.split()) > 1 and not options.keep: t.shell(f'stop {command.split()[1]}', timeout=15, need=False)
                    t.shell('', timeout=5, need=False)
            print(t.shell('ps', timeout=10, need=False).decode(errors='replace'), flush=True)
        finally:
            process.kill()
            process.wait()
    print()
    for name, what, ok, said, refused in results:
        print(f'{"PASS" if ok else "FAIL"}  {name}: {what}')
    return 0 if all(r[2] for r in results) else 1


if __name__ == '__main__':
    qemu_tmp.run('app-compat', main, [OUT / 'app-compat-serial.log', OUT / 'app-compat-qemu.log'])
