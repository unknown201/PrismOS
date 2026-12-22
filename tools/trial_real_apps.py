"""The five real apps, a longer trial in QEMU: a client session for each, then all five under
a modest load for some minutes, with memory and CPU written down each minute.

    python tools/build_real_apps.py real-redis real-ose real-cloudreve real-bricktag real-lostintime
    cargo xtask build
    cargo xtask probe-boot --service real-redis --service real-ose --service real-cloudreve --service real-bricktag --service real-lostintime
    PRISM_TEST_PORTS=5900 PRISM_TEST_ACCEL=whpx python tools/trial_real_apps.py --minutes 30

With --native-nginx (lostintime and bricktag behind the native nginx), before the probe-boot:
`python tools/build_nginx.py sites`, and after the trial `python tools/build_nginx.py sites clean`.

The clients run on this PC, through QEMU's forwarded ports. Nothing of an app's data is
printed: counts, sizes, kinds and times only. No credentials are used and nobody signs in.

    real-redis       100,000 mixed commands: writes and reads of this trial's own keys, each
                     answer checked against a model kept here, and reads of the real keys
                     (their kind, that they exist, their size); then SAVE. After the load:
                     SAVE, the workload stopped and started, every trial key read again.
    real-cloudreve   the page with every script and style it names, and the API calls its
                     script makes before anybody signs in (taken from the script's text).
    real-ose,        a WebSocket handshake at /ws, what the server says first, a ping and its
    real-bricktag    pong, a close. (The message formats need the client; no account is used.)
    real-lostintime  every file of the copied site, fetched and compared with the copy by
                     size and SHA-256.

The load: all five at once (as a node would run them). Each minute the console's `ps` and
`top` are kept, and each workload prints its processes' resident memory (common.sh).
Output: out/trial/ (serial.log, samples.txt, report.txt).
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import tarfile
import sys
import threading
import urllib.parse
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qemu_tmp  # noqa: E402
import test_app_compat as h  # noqa: E402

APPS = [('real-redis', 6379), ('real-ose', 7777), ('real-cloudreve', 5212), ('real-bricktag', 80), ('real-lostintime', 80)]
ADDRESSES = 8          # 10.0.2.17 and up: a workload's address is one of these
TRIAL = h.OUT / 'trial'
REAL = Path(os.environ.get('APP_COMPAT_INPUTS', h.ROOT.parent / 'app-compat-inputs')) / 'real'
PREFIX = b'prismos:trial:'
ANSI = re.compile(rb'\x1b\[[0-9;]*m')


def forwarded(k, i):
    return h.BASE + 100 + k * 10 + i


# ---------------------------------------------------------------- redis

class Refused(Exception):
    """An error reply."""


class Redis:
    def __init__(self, port):
        self.s = socket.create_connection(('127.0.0.1', port), 30)
        self.s.settimeout(120)
        self.f = self.s.makefile('rb')

    def close(self):
        self.s.close()

    def read(self):
        line = self.f.readline()
        if not line: raise OSError('redis closed the connection')
        kind, rest = line[:1], line[1:-2]
        if kind == b'+': return rest
        if kind == b'-': return Refused(rest.decode(errors='replace')[:80])
        if kind == b':': return int(rest)
        if kind == b'$':
            n = int(rest)
            if n < 0: return None
            data = self.f.read(n + 2)
            return data[:-2]
        if kind == b'*':
            n = int(rest)
            return None if n < 0 else [self.read() for _ in range(n)]
        raise OSError(f'redis: a reply of kind {kind!r}')

    def many(self, commands):
        out = b''
        for c in commands:
            out += b'*%d\r\n' % len(c)
            for a in c:
                a = a if isinstance(a, bytes) else str(a).encode()
                out += b'$%d\r\n%s\r\n' % (len(a), a)
        self.s.sendall(out)
        return [self.read() for _ in commands]

    def one(self, *command):
        r = self.many([command])[0]
        if isinstance(r, Refused): raise r
        return r


SIZE_OF = {b'string': 'STRLEN', b'hash': 'HLEN', b'list': 'LLEN', b'set': 'SCARD', b'zset': 'ZCARD'}


class Mix:
    """Mixed commands with the answer each must give. The trial's own keys are modelled
    here; the real keys are only read, and must answer the same way each time."""

    def __init__(self, seed, real):
        self.r = random.Random(seed)
        self.strings, self.counters, self.hashes, self.lists, self.sets, self.zsets = {}, {}, {}, {}, {}, {}
        self.real, self.sizes = real, {}
        self.kinds = {}

    def key(self, kind, space=400):
        return PREFIX + kind + b':%d' % self.r.randrange(space)

    def next(self):
        """(kind, command, wanted) where wanted is a value, or a function of the reply."""
        r = self.r
        roll = r.random()
        if self.real and roll < 0.30:
            key, kind = r.choice(self.real)
            what = r.randrange(3)
            if what == 0: return 'real TYPE', (b'TYPE', key), kind
            if what == 1: return 'real EXISTS', (b'EXISTS', key), 1
            size = SIZE_OF.get(kind)
            command = (size.encode(), key) if size else (b'MEMORY', b'USAGE', key)

            def same(reply, key=key, command=command):
                if not isinstance(reply, int): return False
                return self.sizes.setdefault((key, command[0]), reply) == reply
            return 'real size', command, same
        roll = r.random()
        if roll < 0.16:
            k, v = self.key(b's'), b'v%d' % r.getrandbits(40) + b'x' * r.randrange(0, 200)
            self.strings[k] = v
            return 'SET', (b'SET', k, v), b'OK'
        if roll < 0.34:
            k = self.key(b's')
            return 'GET', (b'GET', k), self.strings.get(k)
        if roll < 0.44:
            k = self.key(b'c', 100)
            self.counters[k] = self.counters.get(k, 0) + 1
            return 'INCR', (b'INCR', k), self.counters[k]
        if roll < 0.52:
            k, f, v = self.key(b'h', 100), b'f%d' % r.randrange(20), b'%d' % r.getrandbits(32)
            new = f not in self.hashes.setdefault(k, {})
            self.hashes[k][f] = v
            return 'HSET', (b'HSET', k, f, v), int(new)
        if roll < 0.60:
            k, f = self.key(b'h', 100), b'f%d' % r.randrange(20)
            return 'HGET', (b'HGET', k, f), self.hashes.get(k, {}).get(f)
        if roll < 0.68:
            k, v = self.key(b'l', 100), b'%d' % r.getrandbits(32)
            self.lists.setdefault(k, []).append(v)
            return 'RPUSH', (b'RPUSH', k, v), len(self.lists[k])
        if roll < 0.73:
            k = self.key(b'l', 100)
            return 'LRANGE', (b'LRANGE', k, -3, -1), self.lists.get(k, [])[-3:]
        if roll < 0.78:
            k = self.key(b'l', 100)
            items = self.lists.get(k, [])
            first = items.pop(0) if items else None
            if k in self.lists and not items: del self.lists[k]
            return 'LPOP', (b'LPOP', k), first
        if roll < 0.84:
            k, m = self.key(b'st', 100), b'm%d' % r.randrange(50)
            new = m not in self.sets.setdefault(k, set())
            self.sets[k].add(m)
            return 'SADD', (b'SADD', k, m), int(new)
        if roll < 0.88:
            k, m = self.key(b'st', 100), b'm%d' % r.randrange(50)
            return 'SISMEMBER', (b'SISMEMBER', k, m), int(m in self.sets.get(k, ()))
        if roll < 0.93:
            k, m, score = self.key(b'z', 100), b'm%d' % r.randrange(50), r.randrange(100000)
            new = m not in self.zsets.setdefault(k, {})
            self.zsets[k][m] = score
            return 'ZADD', (b'ZADD', k, score, m), int(new)
        if roll < 0.97:
            k, m = self.key(b'z', 100), b'm%d' % r.randrange(50)
            score = self.zsets.get(k, {}).get(m)
            return 'ZSCORE', (b'ZSCORE', k, m), None if score is None else b'%d' % score
        k = self.key(b's')
        return 'DEL', (b'DEL', k), int(self.strings.pop(k, None) is not None)

    def run(self, redis, count, batch=50):
        """`count` commands; the kinds whose answers were not the wanted ones."""
        wrong = {}
        for start in range(0, count, batch):
            steps = [self.next() for _ in range(min(batch, count - start))]
            for (kind, _, wanted), reply in zip(steps, redis.many([s[1] for s in steps])):
                self.kinds[kind] = self.kinds.get(kind, 0) + 1
                good = wanted(reply) if callable(wanted) else (not isinstance(reply, Refused) and reply == wanted)
                if not good:
                    wrong[kind] = wrong.get(kind, 0) + 1
                    if isinstance(reply, Refused): wrong['refused: ' + str(reply)[:40]] = wrong.get('refused: ' + str(reply)[:40], 0) + 1
        return wrong

    def own_keys(self):
        return len(self.strings) + len(self.counters) + len(self.hashes) + len(self.lists) + len(self.sets) + len(self.zsets)

    def verify(self, redis):
        """Every key of the model read back; how many differ."""
        checks = [((b'GET', k), v) for k, v in self.strings.items()]
        checks += [((b'GET', k), b'%d' % v) for k, v in self.counters.items()]
        checks += [((b'HLEN', k), len(v)) for k, v in self.hashes.items()]
        checks += [((b'LRANGE', k, 0, -1), v) for k, v in self.lists.items()]
        checks += [((b'SCARD', k), len(v)) for k, v in self.sets.items()]
        checks += [((b'ZCARD', k), len(v)) for k, v in self.zsets.items()]
        differ = 0
        for start in range(0, len(checks), 200):
            part = checks[start:start + 200]
            differ += sum(1 for (_, wanted), reply in zip(part, redis.many([c for c, _ in part])) if reply != wanted)
        return len(checks), differ


def real_keys(redis, limit=2000):
    """Up to `limit` of the data set's own keys with their kinds (never printed)."""
    cursor, keys = b'0', []
    while True:
        cursor, part = redis.one(b'SCAN', cursor, b'COUNT', 500)
        keys += [k for k in part if not k.startswith(PREFIX) and k != b'prismos:probe']
        if cursor == b'0' or len(keys) >= limit: break
    keys = keys[:limit]
    kinds = redis.many([(b'TYPE', k) for k in keys])
    return list(zip(keys, kinds))


def session_redis(port):
    redis = Redis(port)
    assert redis.one(b'PING') == b'PONG'
    before = redis.one(b'DBSIZE')
    real = real_keys(redis)
    kinds = {}
    for _, kind in real: kinds[kind.decode()] = kinds.get(kind.decode(), 0) + 1
    mix = Mix(20261221, real)
    saved = redis.one(b'LASTSAVE')
    start = time.monotonic()
    wrong = mix.run(redis, 100000)
    took = time.monotonic() - start
    assert not wrong, f'answers that were not the wanted ones, by kind: {wrong}'
    time.sleep(1.1)
    start = time.monotonic()
    assert redis.one(b'SAVE') == b'OK'
    save = time.monotonic() - start
    after = redis.one(b'DBSIZE')
    assert redis.one(b'LASTSAVE') > saved, 'LASTSAVE did not move'
    assert after == before + mix.own_keys(), f'DBSIZE {after}, wanted {before} + {mix.own_keys()}'
    checked, differ = mix.verify(redis)
    assert differ == 0, f'{differ} of {checked} trial keys differ from the model'
    redis.close()
    said = (f'100,000 commands in {took:.1f} s ({100000 / took:,.0f} a second), every answer as wanted: '
            + ', '.join(f'{k} {v:,}' for k, v in sorted(mix.kinds.items()))
            + f'; real keys read: {len(real):,} of {before:,} (kinds: {", ".join(f"{k} {v}" for k, v in sorted(kinds.items()))}); '
            f'SAVE in {save:.2f} s, DBSIZE {before:,} + {mix.own_keys():,} trial keys = {after:,}; {checked:,} trial keys read back, none differ')
    return said, mix


# ---------------------------------------------------------------- HTTP and WebSocket

def get(port, path, timeout=120):
    r, data = h.request(port, 'GET', path, timeout=timeout)
    return r.status, data, r


def session_cloudreve(port):
    status, index, _ = get(port, '/')
    assert status == 200 and b'<html' in index.lower(), f'/ said {status}'
    names = sorted(set(re.findall(rb'(?:src|href)="(/[^"#?]+)"', index)))
    scripts, total = b'', len(index)
    for name in names:
        status, data, _ = get(port, name.decode())
        assert status == 200 and data, f'a file the page names said {status}'
        total += len(data)
        if name.endswith(b'.js'): scripts += data
    # The API paths in the page's script that need nobody signed in: the site's own.
    found = sorted(set(m.decode() for m in re.findall(rb'["\'`](/site/[a-z/_]+)["\'`]', scripts)))
    paths = found or ['/site/ping', '/site/config/basic', '/site/config/login', '/site/config/explorer']
    for must in ('/site/ping', '/site/config/basic'):
        if must not in paths: paths.append(must)
    calls = []
    for path in paths:
        status, data, _ = get(port, '/api/v4' + path)
        try: code = json.loads(data).get('code')
        except ValueError: code = 'not JSON'
        calls.append((path, status, code, len(data)))
    for path, status, code, _ in calls:
        if path in ('/site/ping', '/site/config/basic'): assert status == 200 and code == 0, f'{path}: status {status}, code {code}'
        assert status in (200, 404) and code != 'not JSON' or status == 404, f'{path}: status {status}, {code}'
    # What needs a session must say so, not answer.
    status, data, _ = get(port, '/api/v4/user/setting')
    try: refused = json.loads(data).get('code')
    except ValueError: refused = 'not JSON'
    assert refused not in (0, 'not JSON'), f'a call that needs a session answered code {refused} (status {status})'
    said = (f'the page and the {len(names)} files it names ({total:,} bytes); {len(calls)} API calls of its script without a session '
            f'({"from the script" if found else "the script names none plainly: the known four"}): '
            + ', '.join(f'{p} {s}/{c}' for p, s, c, _ in calls) + f'; a call that needs a session is refused with code {refused}')
    return said, [p for p, s, c, _ in calls if s == 200 and c == 0], [n.decode() for n in names]


class WebSocket:
    GUID = b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

    def __init__(self, port, path='/ws'):
        self.s = socket.create_connection(('127.0.0.1', port), 20)
        self.s.settimeout(20)
        key = base64.b64encode(os.urandom(16))
        self.s.sendall(b'GET ' + path.encode() + b' HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ' + key
                       + b'\r\nSec-WebSocket-Version: 13\r\nOrigin: http://localhost\r\n\r\n')
        self.buffer = b''
        while b'\r\n\r\n' not in self.buffer:
            chunk = self.s.recv(65536)
            if not chunk: break
            self.buffer += chunk
        head, _, self.buffer = self.buffer.partition(b'\r\n\r\n')
        self.status = head.split(b'\r\n')[0].decode(errors='replace')
        accept = re.search(rb'(?im)^sec-websocket-accept:\s*(\S+)', head)
        wanted = base64.b64encode(hashlib.sha1(key + self.GUID).digest())
        assert b' 101 ' in head.split(b'\r\n')[0] + b' ' and accept and accept[1] == wanted, f'handshake: {self.status}'

    def send(self, opcode, payload=b''):
        mask = os.urandom(4)
        n = len(payload)
        head = bytes([0x80 | opcode]) + (bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack('>H', n))
        self.s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def need(self, n, deadline):
        while len(self.buffer) < n:
            left = deadline - time.monotonic()
            if left <= 0: return False
            self.s.settimeout(left)
            try: chunk = self.s.recv(65536)
            except socket.timeout: return False
            if not chunk: raise OSError('the server closed the connection')
            self.buffer += chunk
        return True

    def frame(self, timeout):
        """(opcode, payload), or None when nothing came in time."""
        deadline = time.monotonic() + timeout
        if not self.need(2, deadline): return None
        opcode, n, at = self.buffer[0] & 15, self.buffer[1] & 127, 2
        if n == 126:
            if not self.need(4, deadline): return None
            n, at = struct.unpack('>H', self.buffer[2:4])[0], 4
        elif n == 127:
            if not self.need(10, deadline): return None
            n, at = struct.unpack('>Q', self.buffer[2:10])[0], 10
        if not self.need(at + n, deadline + 20): return None
        payload, self.buffer = self.buffer[at:at + n], self.buffer[at + n:]
        return opcode, payload

    def ping(self, timeout=10):
        """A ping and its pong; the other frames that came first, as (opcode, size)."""
        token, others = os.urandom(8), []
        self.send(9, token)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            f = self.frame(deadline - time.monotonic())
            if f is None: break
            if f[0] == 10 and f[1] == token: return others
            if f[0] == 8: raise OSError('the server closed the session')
            others.append((f[0], len(f[1])))
        raise OSError('no pong')

    def close(self):
        try:
            self.send(8, struct.pack('>H', 1000))
            f = self.frame(5)
            return f is not None and f[0] == 8
        except OSError:
            return False
        finally:
            self.s.close()


OPCODES = {1: 'text', 2: 'binary', 8: 'close', 9: 'ping', 10: 'pong'}


def session_websocket(port):
    start = time.monotonic()
    ws = WebSocket(port)
    first = []
    while len(first) < 20:
        f = ws.frame(2)
        if f is None: break
        first.append(f)
        if f[0] == 8: break
    spoke = ', '.join(f'{OPCODES.get(o, o)} of {len(p)} bytes' for o, p in first) or 'nothing (it waits for the client)'
    if first and first[-1][0] == 8:
        ws.s.close()
        return f'handshake 101 with the right accept key; the server said first: {spoke}'
    others = ws.ping()
    closed = ws.close()
    return (f'handshake 101 with the right accept key; the server said first: {spoke}; ping answered by its pong'
            + (f' after {len(others)} other frames' if others else '') + f'; close {"answered" if closed else "not answered"}; {time.monotonic() - start:.1f} s')


def site_files():
    site = REAL / 'lostintime/var/www/lostintime'
    return site, sorted(p for p in site.rglob('*') if p.is_file())


def session_lostintime(port):
    site, files = site_files()
    start, total, served, kept_back, wrong = time.monotonic(), 0, 0, 0, []
    for p in files:
        rel = p.relative_to(site).as_posix()
        # The guest's site file serves latest.json, /builds/ and /docs/, and nothing else.
        public = rel == 'latest.json' or rel.startswith(('builds/', 'docs/'))
        c = http.client.HTTPConnection('127.0.0.1', port, timeout=600)
        c.request('GET', '/' + '/'.join(urllib.parse.quote(part) for part in rel.split('/')))
        r = c.getresponse()
        digest, n = hashlib.sha256(), 0
        while True:
            chunk = r.read(1 << 20)
            if not chunk: break
            digest.update(chunk); n += len(chunk)
        c.close()
        if not public:
            kept_back += 1
            if r.status != 404: wrong.append(f'a file outside the served folders said {r.status}')
            continue
        mine = hashlib.sha256()
        with open(p, 'rb') as f:
            for chunk in iter(lambda: f.read(1 << 20), b''): mine.update(chunk)
        if r.status != 200 or n != p.stat().st_size or digest.digest() != mine.digest():
            wrong.append(f'{"builds" if rel.startswith("builds/") else "docs"} file: status {r.status}, {n} bytes of {p.stat().st_size}')
        served += 1
        total += n
    took = time.monotonic() - start
    assert not wrong, f'{len(wrong)} files differ: {wrong[:5]}'
    return (f'{served} files of the site fetched ({total:,} bytes in {took:.0f} s, {total / took / 1e6:.1f} MB a second): each the copy\'s size and SHA-256'
            + (f'; {kept_back} files outside the served folders: 404' if kept_back else ''))


# ---------------------------------------------------------------- the load

class Load(threading.Thread):
    """`step` every `period` seconds until told to stop; what it did, counted."""

    def __init__(self, name, period, step, stop):
        super().__init__(daemon=True)
        self.name_, self.period, self.step, self.stop = name, period, step, stop
        self.done, self.failed, self.slowest, self.busy, self.errors, self.notes = 0, 0, 0.0, 0.0, [], {}

    def run(self):
        at = time.monotonic()
        while not self.stop.is_set():
            start = time.monotonic()
            try:
                note = self.step()
                self.done += 1
                if note: self.notes[note] = self.notes.get(note, 0) + 1
            except Exception as e:  # noqa: BLE001 (every failure is counted and shown)
                self.failed += 1
                if len(self.errors) < 8: self.errors.append(f'{type(e).__name__}: {str(e)[:120]}')
            took = time.monotonic() - start
            self.slowest, self.busy = max(self.slowest, took), self.busy + took
            at = max(at + self.period, time.monotonic() - 5 * self.period)
            self.stop.wait(max(0.0, at - time.monotonic()))

    def said(self):
        text = f'{self.name_}: {self.done:,} done, {self.failed} failed, slowest {self.slowest * 1000:.0f} ms, average {self.busy / max(1, self.done + self.failed) * 1000:.1f} ms'
        if self.notes: text += '; ' + ', '.join(f'{k} {v:,}' for k, v in sorted(self.notes.items()))
        if self.errors: text += '; failures: ' + ' | '.join(self.errors)
        return text


def fetch_same(port, path, size, digest):
    status, data, _ = get(port, path, timeout=300)
    if status != 200 or len(data) != size or hashlib.sha256(data).digest() != digest:
        raise AssertionError(f'status {status}, {len(data)} bytes of {size}')


def loads(ports, mix, cloudreve_calls, cloudreve_files, stop):
    out = []
    # redis: 10 mixed commands five times a second; a background save every 10 minutes.
    state = {'redis': None, 'saves': 0, 'next_save': time.monotonic() + 600}

    def redis_step():
        if state['redis'] is None: state['redis'] = Redis(ports['real-redis'])
        try:
            wrong = mix.run(state['redis'], 10, 10)
            if wrong: raise AssertionError(f'answers not as wanted: {wrong}')
            if time.monotonic() >= state['next_save']:
                state['next_save'] += 600
                try:
                    state['redis'].one(b'BGSAVE')
                except Refused as e:
                    # redis saves by its own rules too: one of those was running. (That
                    # saves end is checked after the load: the last one's status.)
                    if 'already in progress' not in str(e): raise
                    return 'background saves refused, one was running'
                return 'background saves asked'
        except OSError:
            state['redis'] = None
            raise
    out.append(Load('real-redis, 10 mixed commands 5 times a second', 0.2, redis_step, stop))

    # The two WebSocket servers: a session kept open, a ping every 5 s.
    def keep_open(name):
        box = {'ws': None}

        def step():
            if box['ws'] is None:
                box['ws'] = WebSocket(ports[name])
                return 'sessions opened'
            try:
                others = box['ws'].ping()
                return 'pongs after other frames' if others else None
            except OSError:
                box['ws'] = None
                return 'sessions the server ended'
        return step
    for name in ('real-ose', 'real-bricktag'):
        out.append(Load(f'{name}, a WebSocket session with a ping every 5 s', 5, keep_open(name), stop))

    # Files, each compared with the copy.
    def files_of(folder, keep):
        found = []
        for p in sorted(folder.rglob('*')):
            if p.is_file() and keep(p):
                data = p.read_bytes()
                found.append((p.relative_to(folder).as_posix(), len(data), hashlib.sha256(data).digest()))
        return found
    site, _ = site_files()
    docs = files_of(site, lambda p: 'docs' in p.relative_to(site).parts[:1] or p.name == 'latest.json')
    builds = sorted((site / 'builds').glob('*.zip'), key=lambda p: p.stat().st_size)
    small_build = (builds[0].name, builds[0].stat().st_size, hashlib.sha256(builds[0].read_bytes()).digest())
    rng = random.Random(7)
    count = {'n': 0}

    def lostintime_step():
        count['n'] += 1
        if count['n'] % 480 == 0:      # every 2 minutes at 4 a second: a whole build archive
            fetch_same(ports['real-lostintime'], '/builds/' + small_build[0], small_build[1], small_build[2])
            return 'build archives fetched'
        rel, size, digest = rng.choice(docs)
        fetch_same(ports['real-lostintime'], '/' + '/'.join(urllib.parse.quote(x) for x in rel.split('/')), size, digest)
    out.append(Load('real-lostintime, a file of the site 4 times a second (compared with the copy)', 0.25, lostintime_step, stop))

    web = next((REAL / 'bricktag/opt/bricktag/releases').iterdir()) / 'web'
    brick = files_of(web, lambda p: p.name != '.trunk-lock')
    brick_rng = random.Random(8)

    def bricktag_step():
        if brick_rng.random() < 0.3:
            status, data, _ = get(ports['real-bricktag'], '/api/status')
            if status != 200 or not data: raise AssertionError(f'/api/status said {status}')
            return 'status calls'
        rel, size, digest = brick_rng.choice(brick)
        fetch_same(ports['real-bricktag'], '/' + rel, size, digest)
    out.append(Load('real-bricktag, a client file or /api/status through nginx twice a second', 0.5, bricktag_step, stop))

    release = next((REAL / 'ose/opt/ose/releases').iterdir()) / 'web'
    ose = files_of(release, lambda p: p.stat().st_size < 64 << 20)
    ose_rng = random.Random(9)

    def ose_step():
        rel, size, digest = ose_rng.choice(ose)
        fetch_same(ports['real-ose'], '/' + rel, size, digest)
    out.append(Load('real-ose, a client file twice a second (compared with the copy)', 0.5, ose_step, stop))

    cloud_rng = random.Random(10)

    def cloudreve_step():
        if cloud_rng.random() < 0.6 and cloudreve_calls:
            path = cloud_rng.choice(cloudreve_calls)
            status, data, _ = get(ports['real-cloudreve'], '/api/v4' + path)
            if status != 200 or json.loads(data).get('code') != 0: raise AssertionError(f'{path}: status {status}')
            return 'API calls'
        status, data, _ = get(ports['real-cloudreve'], cloud_rng.choice(['/'] + cloudreve_files))
        if status != 200 or not data: raise AssertionError(f'a page file said {status}')
    out.append(Load('real-cloudreve, an API call or a page file twice a second', 0.5, cloudreve_step, stop))
    return out


# ---------------------------------------------------------------- the machine

def clean(data):
    return ANSI.sub(b'', data).replace(b'\r', b'').decode(errors='replace')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--minutes', type=float, default=30, help='length of the load')
    parser.add_argument('--memory', default='8192')
    parser.add_argument('--smp', default='4')
    parser.add_argument('--only', help='only these sessions, comma separated (the load is left out)')
    parser.add_argument('--native-nginx', action='store_true', help='lostintime and bricktag behind the native nginx (python tools/build_nginx.py sites): workloads site-lostintime and site-bricktag; bricktag\'s server stays the Linux binary in real-bricktag')
    options = parser.parse_args()
    TRIAL.mkdir(parents=True, exist_ok=True)
    varsfile = TRIAL / 'ovmf-vars.fd'
    shutil.copyfile(h.QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    forwards = ''.join(f',hostfwd=tcp:127.0.0.1:{forwarded(k, i)}-10.0.2.{17 + i}:{port}' for k, (_, port) in enumerate(APPS) for i in range(ADDRESSES))
    args = [str(h.QEMU), '-machine', 'q35', '-m', options.memory, '-smp', options.smp, *(['-accel', 'whpx'] if h.ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={h.QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={h.OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0' + forwards,
            '-device', 'virtio-net-pci,netdev=net0', '-fw_cfg', f'name=opt/prism/pool-key,file={h.OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{h.SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot',
            '-drive', f'if=none,id=probe-boot,format=raw,snapshot=on,file={h.OUT / "service-probe/boot.fat"}',
            '-device', 'ide-hd,drive=probe-boot,bootindex=0']
    report, failed = [], []

    def say(line):
        print(line, flush=True)
        report.append(line)

    with open(TRIAL / 'serial.log', 'wb') as log, open(TRIAL / 'qemu.log', 'wb') as errors, open(TRIAL / 'samples.txt', 'w', encoding='utf-8', newline='\n') as samples:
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

            def start(name, n, timeout=300):
                at = len(t.all)
                t.shell(f'run {name}', timeout=30, need=False)
                ok, bad = f'{name}: start {n} OK'.encode(), f'{name}: FAIL'.encode()
                deadline = time.monotonic() + timeout
                while ok not in t.all[at:] and bad not in t.all[at:] and time.monotonic() < deadline:
                    t.until(b'no such marker', 1, need=False)
                assert ok in t.all[at:], f'{name} did not say "start {n} OK": ' + clean(t.all[at:])[-600:]
                lease = re.findall(rb'netd: ' + name.encode() + rb': dhcp lease 10\.0\.2\.(\d+)/', t.all)
                assert lease and 17 <= int(lease[-1]) < 17 + ADDRESSES, f'{name}: no address seen'
                return forwarded([a for a, _ in APPS].index(name), int(lease[-1]) - 17)

            ports = {}
            for name, _ in APPS:
                if options.native_nginx and name == 'real-lostintime': continue
                begin = time.monotonic()
                ports[name] = start(name, 1)
                say(f'{name}: started in {time.monotonic() - begin:.0f} s')
            if options.native_nginx:
                # The two sites behind the native nginx. bricktag's game server is the
                # Linux binary in real-bricktag, whose address the site's archive names.
                backend = re.findall(rb'netd: real-bricktag: dhcp lease (10\.0\.2\.\d+)/', t.all)[-1].decode()
                for site, behind in (('site-bricktag', 'real-bricktag'), ('site-lostintime', 'real-lostintime')):
                    begin, at = time.monotonic(), len(t.all)
                    t.shell(f'run {site}', timeout=30, need=False)
                    while b'start worker process' not in t.all[at:] and time.monotonic() - begin < 120:
                        t.until(b'no such marker', 1, need=False)
                    lease = re.findall(rb'netd: ' + site.encode() + rb': dhcp lease 10\.0\.2\.(\d+)/', t.all)
                    assert lease and b'start worker process' in t.all[at:], f'{site} did not start: ' + clean(t.all[at:])[-600:]
                    ports[behind] = forwarded([a for a, _ in APPS].index(behind), int(lease[-1]) - 17)
                    say(f'{site}: the native nginx in front of {behind}, started in {time.monotonic() - begin:.0f} s (the game server through {backend}:80, the Linux-layer nginx beside it: the server listens on its own loopback only)' if behind == 'real-bricktag'
                        else f'{site}: the native nginx with the whole site in its archive, started in {time.monotonic() - begin:.0f} s')
                conf = tarfile.open(h.OUT / 'sdk-programs/site-bricktag-app.tar').extractfile('conf/site').read().decode()
                assert f'http://{backend}:80' in conf, f'site-bricktag was built for another address than {backend}: python tools/build_nginx.py sites {backend}'

            def sample(label):
                """The console's `ps` and `top`, kept whole."""
                text = clean(t.shell('ps', timeout=20, need=False)) + clean(t.shell('top', timeout=20, need=False))
                samples.write(f'=== {label} at {time.strftime("%H:%M:%S")}\n{text}\n')
                samples.flush()

            sample('after the starts')
            wanted = options.only.split(',') if options.only else None
            results = {}
            sessions = [('real-redis', lambda: session_redis(ports['real-redis'])), ('real-cloudreve', lambda: session_cloudreve(ports['real-cloudreve'])),
                        ('real-ose', lambda: session_websocket(ports['real-ose'])), ('real-bricktag', lambda: session_websocket(ports['real-bricktag'])),
                        ('real-lostintime', lambda: session_lostintime(ports['real-lostintime']))]
            for name, run in sessions:
                if wanted and name not in wanted: continue
                try:
                    results[name] = run()
                    said = results[name][0] if isinstance(results[name], tuple) else results[name]
                    say(f'{name}: session OK: {said}')
                except Exception as e:  # noqa: BLE001
                    failed.append(name)
                    say(f'{name}: session FAILED: {type(e).__name__}: {str(e)[:900]}')
                t.until(b'no such marker', 1, need=False)
            sample('after the sessions')

            if not wanted and options.minutes > 0:
                mix = results['real-redis'][1] if 'real-redis' in results else Mix(1, [])
                calls, files = (results['real-cloudreve'][1], results['real-cloudreve'][2]) if 'real-cloudreve' in results else ([], [])
                stop = threading.Event()
                workers = loads(ports, mix, calls, files, stop)
                at = len(t.all)
                begin = time.monotonic()
                for w in workers: w.start()
                minute = 0
                while time.monotonic() - begin < options.minutes * 60:
                    t.until(b'no such marker', 2, need=False)
                    if time.monotonic() - begin >= (minute + 1) * 60:
                        minute += 1
                        sample(f'minute {minute} of the load')
                        if minute % 5 == 0:
                            print(f'minute {minute}: ' + '; '.join(f'{w.name_.split(",")[0]} {w.done:,}/{w.failed}' for w in workers), flush=True)
                stop.set()
                for w in workers: w.join(60)
                say(f'the load: {options.minutes:g} minutes, all five at once')
                for w in workers:
                    say('  ' + w.said())
                    if w.failed: failed.append(w.name_.split(',')[0] + ' (load)')
                during = clean(t.all[at:])
                ended = [line for line in during.split('\n') if '(its instance ended)' in line or 'delivered as signal' in line or 'SIGSEGV' in line]
                refused = sorted(set(m.group(0) for m in re.finditer(r'linuxd: \S+: unsupported syscall \d+ \([^)]*\)', during)))
                say(f'  workloads that ended during the load: {len(ended)}' + (': ' + ' | '.join(ended[:5]) if ended else ''))
                say(f'  system calls refused during the load: {", ".join(refused) if refused else "none"}')
                if ended: failed.append('a workload ended during the load')
                use = {}
                for name, n, kb in re.findall(r'(real-\w+): use: (\d+) processes, (\d+) kB resident', during):
                    use.setdefault(name, []).append((int(n), int(kb)))
                for name, rows in sorted(use.items()):
                    say(f'  {name}: resident memory each minute ({len(rows)} readings): first {rows[0][1] / 1024:.0f} MiB, least {min(r[1] for r in rows) / 1024:.0f}, '
                        f'most {max(r[1] for r in rows) / 1024:.0f}, last {rows[-1][1] / 1024:.0f} MiB; processes {min(r[0] for r in rows)} to {max(r[0] for r in rows)}')

                # redis: a save, the workload stopped and started, every trial key read again.
                try:
                    redis = Redis(ports['real-redis'])
                    info = redis.one(b'INFO', b'persistence').decode(errors='replace')
                    status = re.search(r'rdb_last_bgsave_status:(\w+)', info)
                    assert redis.one(b'SAVE') == b'OK'
                    own, size = mix.own_keys(), redis.one(b'DBSIZE')
                    redis.close()
                    t.shell('stop real-redis', timeout=60, need=False)
                    t.until(b'no such marker', 5, need=False)
                    ports['real-redis'] = start('real-redis', 2)
                    redis = Redis(ports['real-redis'])
                    checked, differ = mix.verify(redis)
                    again = redis.one(b'DBSIZE')
                    redis.close()
                    assert differ == 0 and again == size, f'{differ} of {checked} trial keys differ after the restart; DBSIZE {again}, was {size}'
                    say(f'real-redis: after the load, SAVE, stop and start: DBSIZE {again:,} as before, {checked:,} trial keys read back ({own:,} keys), none differ; '
                        f'the last background save said {status[1] if status else "?"}')
                except Exception as e:  # noqa: BLE001
                    failed.append('real-redis (restart)')
                    say(f'real-redis: after the load FAILED: {type(e).__name__}: {str(e)[:600]}')
                sample('at the end')
        finally:
            process.kill()
            process.wait()
    say('trial_real_apps: ' + ('FAILED: ' + ', '.join(failed) if failed else 'OK'))
    (TRIAL / 'report.txt').write_text('\n'.join(report) + '\n', encoding='utf-8', newline='\n')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
