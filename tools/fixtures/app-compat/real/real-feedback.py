"""`run real-feedback`: lostintime's feedback server (the guest's own Python file) on the
native CPython, with the SQLite file copied from the guest (its -wal and -shm beside it).

First start: the copied files go into the service's home in the store, the server
starts, the requests are counted and one is added. Later starts find the files, and the
count is one more than the first start's. Titles and authors are not printed: counts only.
"""
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

NAME = 'real-feedback'
home = os.environ.get('HOME', '/')
starts = os.path.join(home, 'starts')
n = (int(open(starts).read()) if os.path.exists(starts) else 0) + 1
open(starts, 'w').write(str(n))


def fail(why):
    print(f'{NAME}: FAIL start {n}: {why}', flush=True)
    sys.exit(1)


db = os.path.join(home, 'requests.db')
if not os.path.exists(db):
    for suffix in ('', '-wal', '-shm'):
        if os.path.exists('/app/seed/requests.db' + suffix):
            shutil.copyfile('/app/seed/requests.db' + suffix, db + suffix)
    print(f'{NAME}: the copied database is in the store ({os.path.getsize(db)} bytes, with -wal: {os.path.exists(db + "-wal")})', flush=True)

server = subprocess.Popen([sys.executable, '/app/feedback/feedback_server.py', '--host', '127.0.0.1', '--port', '8796', '--db', db, '--token-file', '/app/feedback/token'])
base = 'http://127.0.0.1:8796/requests'


def ask(path='', body=None):
    request = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None, headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(request, timeout=10) as r:
        return json.loads(r.read())


for _ in range(60):
    try:
        if ask('/health').get('ok'):
            break
    except OSError:
        time.sleep(1)
else:
    fail('no answer on port 8796 in 60 s')
count = len(ask('?status=all')['requests'])
kept = os.path.join(home, 'count')
if n == 1:
    if count == 0:
        fail('the copied database has no requests')
    ask('', {'kind': 'feature', 'title': 'PrismOS trial request', 'author': 'prismos-trial', 'client_id': 'prismos-trial-1'})
    after = len(ask('?status=all')['requests'])
    if after != count + 1:
        fail(f'{count} requests before one was added, {after} after')
    open(kept, 'w').write(str(after))
    print(f'{NAME}: start {n} OK: {count} requests read from the copied database, one added', flush=True)
else:
    want = int(open(kept).read())
    if count != want:
        fail(f'{count} requests, {want} when the first start ended')
    print(f'{NAME}: start {n} OK: {count} requests, as the first start left them', flush=True)
server.wait()
