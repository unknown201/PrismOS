# The first check of the native CPython (tools/build_python.py python; `run python-check`).
import sys, os, json, math, hashlib, struct, threading, time, decimal, re, random, datetime

print('python-check:', sys.version.split()[0], sys.platform, sys.implementation.name, 'executable', repr(sys.executable), 'prefix', sys.prefix, flush=True)
ok = []


def step(name, got, want):
    good = got == want
    ok.append(good)
    print(f'python-check: {name}:', 'ok' if good else f'FAILED: {got!r}, wanted {want!r}', flush=True)


step('arithmetic', sum(range(101)) + 2 ** 100 % 97, 5050 + 2 ** 100 % 97)
step('json', json.loads(json.dumps({'a': [1, 2.5, None, 'x']})), {'a': [1, 2.5, None, 'x']})
step('math', round(math.sqrt(2) * math.pi, 6), 4.442883)
step('sha256', hashlib.sha256(b'abc').hexdigest(), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
step('md5', hashlib.md5(b'abc').hexdigest(), '900150983cd24fb0d6963f7d28e17f72')
step('struct', struct.pack('<IH', 1, 2), b'\x01\x00\x00\x00\x02\x00')
step('decimal', str(decimal.Decimal(1) / decimal.Decimal(7))[:12], '0.1428571428')
step('re', re.findall(r'\d+', 'a1b22c333'), ['1', '22', '333'])
home = os.getcwd()
path = os.path.join(home, 'python-check.txt')
with open(path, 'w') as f:
    f.write('line one\nline two\n')
step('file', open(path).read().splitlines(), ['line one', 'line two'])
os.remove(path)
step('listdir', 'python-check.txt' in os.listdir(home), False)
got = []
threads = [threading.Thread(target=lambda n=n: got.append(n * n)) for n in range(8)]
[t.start() for t in threads]
[t.join() for t in threads]
step('threads', sorted(got), [n * n for n in range(8)])
t = time.monotonic()
time.sleep(0.05)
step('sleep', 0.04 < time.monotonic() - t < 0.5, True)
step('recursion', (lambda f: f(f, 500))(lambda f, n: 0 if n == 0 else 1 + f(f, n - 1)), 500)
step('date', datetime.date(2026, 12, 19).isoformat(), '2026-12-19')
step('argv', sys.argv[0].endswith('hello.py'), True)
# Time zones by name, when the system's data is installed (the `tzdata` package).
if os.path.exists('/usr/share/zoneinfo/UTC'):
    import zoneinfo
    noon = datetime.datetime(2026, 7, 1, 12, tzinfo=datetime.timezone.utc)
    step('zoneinfo', [noon.astimezone(zoneinfo.ZoneInfo(z)).strftime('%H:%M %Z') for z in ('Australia/Sydney', 'Europe/Berlin', 'America/Los_Angeles')],
         ['22:00 AEST', '14:00 CEST', '05:00 PDT'])
    step('zone names', len(zoneinfo.available_timezones()) > 400, True)
    os.environ['TZ'] = 'Asia/Tokyo'
    time.tzset()
    # (Not time.strftime('%Z'): musl prints a zone name only from its own table, and CPython hands it a copy.)
    local = time.localtime(1782907200)
    step('TZ', (local.tm_hour, local.tm_zone, local.tm_gmtoff), (21, 'JST', 32400))
else:
    print('python-check: note: no time zone data installed, zones not checked', flush=True)
print('python-check:', 'OK' if all(ok) else 'FAILED', flush=True)
