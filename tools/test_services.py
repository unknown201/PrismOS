"""Local snapshot QEMU check of small Linux services from the Proxmox inventory under linuxd.

Run the service's builder (tools/build_redis_probe.py), cargo xtask build and
cargo xtask probe-boot --service redis --service redis-bench first. Never
deploys or uploads; the disk image is opened with snapshot=on. Quick by design: each case
is seconds of protocol checks and a short load, not a soak.
"""
import argparse
import gzip
import hashlib
import http.client
import json
import os
import shutil
import socket
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL = 14755 + PORTS
# PRISM_TEST_NIC=e1000e: the network card an Intel 82574L instead of virtio-net (netd's
# e1000.rs, the driver for the bare-metal host's I219-V).
# PRISM_TEST_DISK=nvme: the system disk on an NVMe controller instead of virtio-blk (the
# bare-metal profile of the roadmap's Stage 6, one device at a time); nvme-small: one that
# takes 16 KiB a command, so every larger transfer is split; ahci: a SATA disk on q35's AHCI
# controller; usb: a USB disk (bulk-only) on an xHCI controller; usb-hub: that disk behind
# a hub; usb-hub2: behind a hub on a hub. Any other value is the QEMU
# device itself.
DISK = {'usb': 'usb-storage,drive=disk0,bus=xhci.0', 'usb-hub': 'usb-storage,drive=disk0,bus=xhci.0,port=2.3', 'usb-hub2': 'usb-storage,drive=disk0,bus=xhci.0,port=2.3.5', 'ahci': 'ide-hd,drive=disk0,bus=ide.2', 'nvme': 'nvme,drive=disk0,serial=prism0', 'nvme-small': 'nvme,drive=disk0,serial=prism0,mdts=2'}.get(os.environ.get('PRISM_TEST_DISK', ''), os.environ.get('PRISM_TEST_DISK') or 'virtio-blk-pci,drive=disk0')
# Workload addresses under QEMU's user network are handed out from 10.0.2.16 upward.
GUESTS = ['10.0.2.16', '10.0.2.17', '10.0.2.18']


class Resp:
    """A minimal Redis client (RESP2) over one connection."""
    def __init__(self, port, timeout=20):
        self.s = socket.create_connection(('127.0.0.1', port), timeout)
        self.s.settimeout(timeout)
        self.buf = b''

    def send(self, *commands):
        out = b''
        for c in commands:
            parts = [p if isinstance(p, bytes) else str(p).encode() for p in c]
            out += b'*%d\r\n' % len(parts) + b''.join(b'$%d\r\n%s\r\n' % (len(p), p) for p in parts)
        self.s.sendall(out)

    def line(self):
        while b'\r\n' not in self.buf:
            chunk = self.s.recv(65536)
            if not chunk: raise ConnectionError('redis closed the connection')
            self.buf += chunk
        line, self.buf = self.buf.split(b'\r\n', 1)
        return line

    def reply(self):
        line = self.line()
        kind, rest = line[:1], line[1:]
        if kind == b'+': return rest
        if kind == b'-': raise RuntimeError(rest.decode())
        if kind == b':': return int(rest)
        if kind == b'$':
            n = int(rest)
            if n < 0: return None
            while len(self.buf) < n + 2:
                chunk = self.s.recv(65536)
                if not chunk: raise ConnectionError('redis closed the connection')
                self.buf += chunk
            data, self.buf = self.buf[:n], self.buf[n + 2:]
            return data
        if kind == b'*': return [self.reply() for _ in range(int(rest))]
        raise ValueError(line)

    def call(self, *command):
        self.send(command)
        return self.reply()


def connect(base, wait):
    """The forwarded port that answers PING (the workload's address is one of GUESTS)."""
    deadline = time.monotonic() + wait
    last = None
    while time.monotonic() < deadline:
        for i in range(len(GUESTS)):
            try:
                r = Resp(base + i, 3)
                if r.call('PING') == b'PONG': return base + i
            except (OSError, RuntimeError, ValueError) as e:
                last = e
        time.sleep(1)
    raise AssertionError(f'redis never answered PING on the forwarded ports: {last}')


def redis_cases(port, seconds, report):
    r = Resp(port)
    assert r.call('SET', 'greeting', 'hello from PrismOS') == b'OK'
    assert r.call('GET', 'greeting') == b'hello from PrismOS'
    assert r.call('INCRBY', 'counter', 41) == 41 and r.call('INCR', 'counter') == 42
    assert r.call('RPUSH', 'list', 'a', 'b', 'c') == 3 and r.call('LRANGE', 'list', 0, -1) == [b'a', b'b', b'c']
    assert r.call('HSET', 'hash', 'k', 'v') == 1 and r.call('HGETALL', 'hash') == [b'k', b'v']
    assert r.call('SET', 'short', 'x', 'PX', 200) == b'OK'
    time.sleep(.6)
    assert r.call('GET', 'short') is None, 'a key outlived its expiry'
    big = os.urandom(4 << 20)
    assert r.call('SET', 'big', big) == b'OK' and r.call('GET', 'big') == big
    info = r.call('INFO', 'server').decode()
    report('basics OK (' + next(l for l in info.splitlines() if l.startswith('redis_version')) + ')')
    # Pipelined load on one connection, then many connections at once.
    done, start = 0, time.monotonic()
    while time.monotonic() - start < seconds:
        # (A million keys at most: as many keys as ten seconds allow is about 350 MiB at
        # 220,000 a second, which is redis's whole memory budget here, and it ended there.)
        r.send(*[('SET', f'k{(done + i) % 1000000}', 'v' * 64) for i in range(1000)])
        assert all(r.reply() == b'OK' for _ in range(1000))
        done += 1000
    rate = done / (time.monotonic() - start)
    report(f'pipelined SET: {done} in {seconds} s, {rate:.0f}/s')
    clients = [Resp(port) for _ in range(50)]
    rounds, start = 0, time.monotonic()
    while time.monotonic() - start < seconds:
        for i, c in enumerate(clients): c.send(('INCR', 'shared'), ('GET', f'k{i}'))
        for c in clients:
            c.reply(); assert c.reply() == b'v' * 64
        rounds += 1
    assert r.call('GET', 'shared') == str(rounds * 50).encode()
    report(f'50 connections: {rounds * 100} commands in {seconds} s, {rounds * 100 / (time.monotonic() - start):.0f}/s')
    for c in clients: c.s.close()
    assert r.call('DBSIZE') >= min(done, 1000000)
    # A snapshot in the foreground and one from a forked child (copy-on-write under load).
    assert r.call('SAVE') == b'OK'
    assert r.call('BGSAVE').startswith(b'Background saving')
    deadline = time.monotonic() + 60
    while True:
        r.call('SET', 'during-save', time.monotonic())
        persistence = r.call('INFO', 'persistence').decode()
        if 'rdb_bgsave_in_progress:0' in persistence or time.monotonic() > deadline: break
        time.sleep(.2)
    assert 'rdb_bgsave_in_progress:0' in persistence and 'rdb_last_bgsave_status:ok' in persistence, persistence
    report('SAVE and BGSAVE OK')
    return min(done, 1000000)


def request(port, method, path, body=None, headers=None, timeout=60):
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    c.close()
    return r, data


def site_connect(base, wait):
    """The forwarded port where nginx answers and its proxied application does too."""
    deadline, last = time.monotonic() + wait, None
    while time.monotonic() < deadline:
        for i in range(len(GUESTS)):
            try:
                if request(base + i, 'GET', '/requests', timeout=3)[0].status == 200: return base + i
            except (OSError, http.client.HTTPException) as e:
                last = e
        time.sleep(1)
    raise AssertionError(f'the site never answered on the forwarded ports: {last}')


def site_cases(port, seconds, report):
    r, data = request(port, 'GET', '/')
    assert r.status == 200 and b'Served by nginx on PrismOS' in data and r.getheader('Server', '').startswith('nginx'), (r.status, data[:200])
    r, data = request(port, 'GET', '/latest.json', headers={'Accept-Encoding': 'gzip'})
    assert r.status == 200 and r.getheader('Content-Encoding') == 'gzip' and json.loads(gzip.decompress(data))['version'] == '1.0.0'
    assert request(port, 'GET', '/missing')[0].status == 404
    # The application behind the proxy, its rows in SQLite on the store mount.
    r, data = request(port, 'POST', '/requests', json.dumps({'title': 'first', 'body': 'b' * 5000}), {'Content-Type': 'application/json'})
    assert r.status == 201, (r.status, data)
    first = json.loads(data)['id']
    assert request(port, 'POST', f'/requests/{first}/vote')[0].status == 200
    listed = json.loads(request(port, 'GET', '/requests')[1])
    assert listed['requests'][0]['votes'] == 1 and listed['requests'][0]['source'], listed['requests'][0]
    assert request(port, 'POST', '/requests', 'not json')[0].status == 400
    report('static files, gzip and the proxied application OK')
    # A large download, whole and by range, checked against the digest the site wrote.
    want = request(port, 'GET', '/builds/big.sha256')[1].decode().strip()
    start = time.monotonic()
    r, data = request(port, 'GET', '/builds/big.bin', timeout=300)
    took = time.monotonic() - start
    assert r.status == 200 and hashlib.sha256(data).hexdigest() == want, (r.status, len(data))
    r, part = request(port, 'GET', '/builds/big.bin', headers={'Range': 'bytes=1048570-2097161'})
    assert r.status == 206 and part == data[1048570:2097162]
    report(f'download: {len(data) >> 20} MiB in {took:.1f} s, {(len(data) >> 20) / took:.1f} MiB/s, digest and range OK')
    # Many clients at once on keep-alive connections, connected one after the other (QEMU's
    # forwarded port resets connections that arrive faster than it accepts them, on the
    # host, before the guest sees anything). Each kind of request alone, then all together.
    connections = []
    for _ in range(48):
        c = http.client.HTTPConnection('127.0.0.1', port, timeout=60)
        c.connect()
        connections.append(c)
    written = 0
    for name, kinds in (('static', (0,)), ('proxied reads', (1,)), ('proxied writes', (2,)), ('mixed', (0, 1, 2))):
        counts, errors, stop = [0, 0, 0], [], time.monotonic() + seconds

        def client(k):
            try:
                c, kind = connections[k], kinds[k % len(kinds)]
                while time.monotonic() < stop:
                    if kind == 0: c.request('GET', '/latest.json')
                    elif kind == 1: c.request('GET', '/requests')
                    else: c.request('POST', '/requests', json.dumps({'title': f'load {k}', 'body': 'x' * 200}), {'Content-Type': 'application/json'})
                    r = c.getresponse()
                    r.read()
                    assert r.status in (200, 201), r.status
                    counts[kind] += 1
            except Exception as e:
                errors.append(f'client {k} (kind {kind}) after {sum(counts)} requests: {e!r}')
        threads = [threading.Thread(target=client, args=(k,)) for k in range(48)]
        for t in threads: t.start()
        for t in threads: t.join()
        assert not errors, errors[:3]
        written += counts[2]
        report(f'48 connections, {name}, {seconds} s: ' + ', '.join(f'{n} {counts[k] / seconds:.0f}/s' for k, n in enumerate(('static', 'proxied reads', 'proxied writes')) if k in kinds))
    for c in connections: c.close()
    total = json.loads(request(port, 'GET', '/requests')[1])['count']
    assert total == written + 1, (total, written)
    return total


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--service', default='redis', choices=['redis', 'site'], help='site: nginx in front of a Python service with SQLite (tools/build_alpine_service.py site)')
    parser.add_argument('--smp', default='2')
    parser.add_argument('--memory', default='2048')
    parser.add_argument('--bench', type=int, default=0, help='also run redis-benchmark in the guest with this many requests (needs --service redis-bench on the probe volume)')
    parser.add_argument('--seconds', type=int, default=10, help='length of each load phase')
    options = parser.parse_args()
    varsfile = OUT / 'ovmf-vars-services.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    base = 16379 + PORTS
    forwards = ''.join(f',hostfwd=tcp:127.0.0.1:{base + i}-{guest}:{6379 if options.service == 'redis' else 80}' for i, guest in enumerate(GUESTS))
    args = [str(QEMU), '-machine', 'q35', '-m', options.memory, '-smp', options.smp, *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', DISK, '-netdev', 'user,id=net0' + forwards,
            '-device', os.environ.get('PRISM_TEST_NIC', 'virtio-net-pci') + ',netdev=net0', '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot']
    # Every Linux program runs in a linuxd instance of its own (the default since the
    # 2026-11-21 design note); PRISM_LINUX_INSTANCE=0: the host's fallback, the node-wide
    # linuxd (fw_cfg opt/prism/linux-instance=0).
    if os.environ.get('PRISM_LINUX_INSTANCE') == '0':
        args += ['-fw_cfg', 'name=opt/prism/linux-instance,string=0']
    # N12: PRISM_LINUX_DECLARED=1 or 0 sets the host's opt/prism/linux-declared (unset: the
    # build's default): Linux programs reach the network and the store only as declared.
    if os.environ.get('PRISM_LINUX_DECLARED') in ('0', '1'):
        args += ['-fw_cfg', f"name=opt/prism/linux-declared,string={os.environ['PRISM_LINUX_DECLARED']}"]
    if 'xhci.0' in DISK:
        # The controller the USB disk is on (before the disk's own -device).
        args[args.index(DISK) - 1:args.index(DISK) - 1] = ['-device', 'qemu-xhci,id=xhci'] + (['-device', 'usb-hub,bus=xhci.0,port=2'] if 'port=2.3' in DISK else []) + (['-device', 'usb-hub,bus=xhci.0,port=2.3'] if 'port=2.3.5' in DISK else [])
    args += os.environ.get('PRISM_TEST_QEMU_ARGS', '').split()
    args += ['-drive', f'if=none,id=probe-boot,format=raw,snapshot=on,file={OUT / "service-probe/boot.fat"}',
             '-device', 'ide-hd,drive=probe-boot,bootindex=0']
    with open(OUT / 'services-serial.log', 'wb') as log, open(OUT / 'services-qemu.log', 'wb') as errors:
        process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors,
                                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        try:
            deadline = time.monotonic() + 30
            serial = None
            while serial is None:
                try:
                    serial = socket.create_connection(('127.0.0.1', SERIAL), 1)
                    serial.settimeout(.2)
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline: raise
                    time.sleep(.1)

            def until(marker, timeout=30, need=True):
                data, deadline = b'', time.monotonic() + timeout
                while marker not in data and time.monotonic() < deadline:
                    try:
                        chunk = serial.recv(65536)
                        if not chunk: raise RuntimeError('QEMU serial closed')
                        data += chunk
                        log.write(chunk); log.flush()
                    except socket.timeout:
                        pass
                assert marker in data or not need, data.decode(errors='replace')[-4000:]
                return data

            def shell(line, marker=b'prism> ', timeout=30, need=True):
                serial.sendall(line.encode() + bytes([13]))
                return until(marker, timeout, need)

            def report(text):
                print(options.service + ':', text, flush=True)

            until(b'prism> ', 120)
            if options.service == 'site':
                shell('run site', b'site: nginx and the application started', 240)
                try:
                    port = site_connect(base, 90)
                except AssertionError:
                    # What runs, and what linuxd says of it, before QEMU goes.
                    shell('ps', timeout=10, need=False)
                    until(b'no such marker', 35, need=False)
                    raise
                rows = site_cases(port, options.seconds, report)
                # A restart keeps the database and does not make the download again.
                shell('stop site', timeout=30, need=False)
                time.sleep(2)
                shell('run site', b'site: nginx and the application started', 120)
                port = site_connect(base, 90)
                assert json.loads(request(port, 'GET', '/requests')[1])['count'] == rows, 'the database did not survive a restart'
                report('restart keeps the database (SQLite in the store)')
                print(shell('ps', timeout=10, need=False).decode(errors='replace'))
                print('site: OK')
                return
            shell('run redis', b'Ready to accept connections', 120)
            port = connect(base, 60)
            keys = redis_cases(port, options.seconds, report)
            # A restart reads the snapshot back from the store mount.
            # Stopped, Redis is asked first (SIGTERM): it writes its snapshot and exits by
            # itself, instead of being ended in the middle of whatever it was doing.
            serial_text = shell('stop redis', b'Linux program(s) stopped when asked', 40).decode(errors='replace')
            assert 'Redis is now ready to exit' in serial_text and 'redis killed' not in serial_text, serial_text[-2000:]
            report('stopped, Redis saves and exits by itself when asked (SIGTERM)')
            time.sleep(2)
            shell('run redis', b'Ready to accept connections', 120)
            r = Resp(connect(base, 60))
            assert r.call('GET', 'greeting') == b'hello from PrismOS' and r.call('DBSIZE') >= keys, 'the snapshot was not read back'
            report('restart keeps the data set (dump.rdb in the store)')
            if options.bench:
                # redis-benchmark inside the guest, from a workload of its own to redis's address.
                address = next(g for i, g in enumerate(GUESTS) if base + i == port)
                # PRISM_TEST_PROF=1 (a kernel built with PRISM_KERNEL_PROF=1): where the CPUs were.
                if os.environ.get('PRISM_TEST_PROF'): shell('top prof start', timeout=10, need=False)
                out = shell(f'run redis-bench -h {address} -q -n {options.bench} -c 50 -t set,get', b'GET: ', 300)
                out += until(bytes([10]), 10, need=False)
                for line in out.decode(errors='replace').replace(chr(13), chr(10)).splitlines():
                    if 'requests per second' in line: report('in-guest redis-benchmark, 50 clients, ' + line.strip())
                if os.environ.get('PRISM_TEST_PROF'):
                    shell('top prof stop', timeout=10, need=False)
                    until(b'no such marker', 8, need=False)
            print(shell('ps', timeout=10, need=False).decode(errors='replace'))
            # Turned off, the machine asks Redis the same way before the store commits.
            down = shell('svc poweroff', b'init: the store is committed and the disk flushed', 60).decode(errors='replace')
            asked, done = down.find('are asked to stop'), down.find('Linux program(s) stopped when asked')
            assert 0 <= asked < done and 'Redis is now ready to exit' in down, down[-2500:]
            for _ in range(100):
                if process.poll() is not None: break
                time.sleep(.2)
            assert process.poll() is not None, 'the machine is still on'
            report('turned off, the machine asks Redis to stop, waits for it, then commits the store')
            print('redis: OK')
        except BaseException:
            # What the guest said meanwhile (the serial port is read only while a marker is awaited).
            try: until(b'no such marker', 4, need=False)
            except Exception: pass
            raise
        finally:
            process.kill()
            process.wait()


if __name__ == '__main__':
    qemu_tmp.run('services', main, [OUT / 'services-serial.log', OUT / 'services-qemu.log'])
