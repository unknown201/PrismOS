"""The `site` workload's first process: makes a large download once, then runs the
application and nginx, and ends (so procd restarts the workload) when either ends."""
import hashlib
import os
import subprocess
import sys
import time

os.makedirs('/data/builds', exist_ok=True)
os.makedirs('/tmp/nginx-body', exist_ok=True)
os.makedirs('/run', exist_ok=True)
# Alpine's package makes these at install time (the archive holds files only).
for d in ('logs', 'tmp'):
    os.makedirs('/var/lib/nginx/' + d, exist_ok=True)
big = '/data/builds/big.bin'
if not os.path.exists(big):
    # 32 MiB that do not compress or deduplicate: a build archive.
    block, digest = hashlib.sha256(b'site').digest(), hashlib.sha256()
    with open(big + '.part', 'wb') as f:
        for _ in range(32):
            chunk = bytearray()
            while len(chunk) < 1 << 20:
                block = hashlib.sha256(block).digest()
                chunk += block
            f.write(chunk)
            digest.update(chunk)
    os.rename(big + '.part', big)
    with open('/data/builds/big.sha256', 'w') as f:
        f.write(digest.hexdigest())
print('site: download ready', flush=True)
app = subprocess.Popen([sys.executable, '-S', '-B', '/srv/app.py', '/data/requests.db'])
web = subprocess.Popen(['/usr/sbin/nginx', '-c', '/etc/nginx/nginx.conf'])
print('site: nginx and the application started', flush=True)
while app.poll() is None and web.poll() is None:
    time.sleep(1)
print(f'site: ending (application {app.poll()}, nginx {web.poll()})', flush=True)
for p in (app, web):
    if p.poll() is None: p.kill()
sys.exit(1)
