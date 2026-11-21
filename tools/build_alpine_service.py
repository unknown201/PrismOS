"""Assemble an unmodified Linux service from Alpine packages, locally, without Linux or Docker.

A profile names the packages; their dependencies are resolved from Alpine's index
(`so:`, `cmd:` and package names) and pinned with a SHA-256 each in
tools/fixtures/alpine-<profile>.lock.json. A build downloads exactly the locked files,
checks them, reads their tar payloads in memory and writes only under out/:
out/linux/<profile> (the program's binary) and out/linux/<profile>-rootfs.tar, which
`cargo xtask probe-boot --service <profile>` packs for tools/test_services.py.

    python tools/build_alpine_service.py site            # build from the lock
    python tools/build_alpine_service.py site --relock   # resolve again and rewrite the lock

The profile-per-service assembler of docs/proposals/2026-11-20-single-guest-roadmap.md
(Stage 0); tools/build_redis_probe.py is the hand-written first one.
"""
import argparse
import hashlib
import io
import json
import posixpath
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
FIXTURES = ROOT / 'tools/fixtures'
BASE = 'https://dl-cdn.alpinelinux.org/alpine/v3.20/'
REPOS = ('main', 'community')

NGINX_CONF = b"""# The update site as its guest runs it: static files, large downloads, an API behind a proxy.
daemon off;
user root;
worker_processes 2;
error_log /dev/stderr warn;
pid /run/nginx.pid;
events { worker_connections 512; }
http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    access_log off;
    sendfile on;
    keepalive_timeout 65;
    gzip on;
    gzip_types text/plain application/json text/css application/javascript;
    gzip_min_length 256;
    client_body_temp_path /tmp/nginx-body;
    proxy_temp_path /tmp/nginx-proxy;
    upstream app { server 127.0.0.1:8000; keepalive 16; }
    server {
        listen 80;
        root /var/www;
        location /builds/ { alias /data/builds/; }
        location /requests {
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header X-Forwarded-For $remote_addr;
        }
    }
}
"""

PROFILES = {
    # The shape of guest 119 (lostintime): nginx in front of a Python standard-library HTTP
    # service with SQLite. The application is a stand-in of the same shape
    # (tools/fixtures/site-app.py), started with nginx by tools/fixtures/site-init.py.
    'site': {
        'packages': ['nginx', 'python3'],
        'skip': ['busybox', 'busybox-binsh', 'alpine-baselayout', 'alpine-baselayout-data', 'ca-certificates-bundle'],
        'binary': 'usr/bin/python3.12',
        'drop': ('usr/lib/python3.12/test/', 'usr/lib/python3.12/idlelib/', 'usr/lib/python3.12/tkinter/', 'usr/lib/python3.12/ensurepip/',
                 'usr/lib/python3.12/turtledemo/', 'usr/lib/python3.12/lib2to3/', 'usr/lib/python3.12/config-', 'usr/share/', 'usr/include/', 'etc/nginx/http.d/', 'var/'),
        'files': {
            'etc/nginx/nginx.conf': NGINX_CONF,
            'init.py': FIXTURES / 'site-init.py',
            'srv/app.py': FIXTURES / 'site-app.py',
            'var/www/index.html': b'<!doctype html><title>site</title><h1>Served by nginx on PrismOS</h1>\n',
            'var/www/latest.json': json.dumps({'version': '1.0.0', 'build': 'builds/big.bin', 'notes': 'x' * 2000}).encode(),
        },
    },
    # rsync, to copy a tree from an SMB share into the store (linux/skycopy): the move of
    # the host's data onto PrismOS's own disk (roadmap Section 6).
    'skycopy': {
        'packages': ['rsync'],
        'skip': ['busybox', 'busybox-binsh', 'alpine-baselayout', 'alpine-baselayout-data'],
        'binary': 'usr/bin/rsync',
        'drop': ('usr/share/', 'etc/'),
        'files': {},
    },
}


def get(url):
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read()


def index():
    """Every package of the pinned Alpine release: name -> record, and what provides what."""
    packages, provides = {}, {}
    for repo in REPOS:
        with tarfile.open(fileobj=io.BytesIO(get(f'{BASE}{repo}/x86_64/APKINDEX.tar.gz')), mode='r:gz') as archive:
            text = archive.extractfile('APKINDEX').read().decode()
        for block in text.split('\n\n'):
            fields = dict(line.split(':', 1) for line in block.splitlines() if ':' in line)
            if 'P' not in fields: continue
            name = fields['P']
            packages.setdefault(name, {'repo': repo, 'version': fields['V'], 'deps': fields.get('D', '').split()})
            for p in fields.get('p', '').split():
                provides.setdefault(p.split('=')[0], name)
    return packages, provides


def resolve(profile):
    packages, provides = index()
    want, todo = [], list(profile['packages'])
    while todo:
        dep = todo.pop()
        if dep.startswith('!'): continue
        key = dep.split('>')[0].split('<')[0].split('=')[0].split('~')[0]
        name = key if key in packages else provides.get(key)
        if name is None: raise ValueError(f'nothing provides {dep}')
        if name in want or name in profile['skip']: continue
        want.append(name)
        todo += packages[name]['deps']
    lock = []
    for name in sorted(want):
        p = packages[name]
        path = f'{p["repo"]}/x86_64/{name}-{p["version"]}.apk'
        print('Locking', path, flush=True)
        lock.append({'path': path, 'sha256': hashlib.sha256(get(BASE + path)).hexdigest()})
    return lock


def fetch(cache, entry):
    local = cache / entry['path'].rsplit('/', 1)[1]
    if not local.exists():
        print('Downloading', local.name, flush=True)
        local.write_bytes(get(BASE + entry['path']))
    data = local.read_bytes()
    if hashlib.sha256(data).hexdigest() != entry['sha256']: raise ValueError(f'hash mismatch: {local}')
    return data


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('profile', choices=sorted(PROFILES))
    parser.add_argument('--relock', action='store_true', help="resolve the profile's packages from Alpine's index again and rewrite its lock file")
    options = parser.parse_args()
    profile = PROFILES[options.profile]
    lockfile = FIXTURES / f'alpine-{options.profile}.lock.json'
    if options.relock or not lockfile.exists():
        lockfile.write_text(json.dumps(resolve(profile), indent=1) + '\n', newline='\n')
    lock = json.loads(lockfile.read_text())
    cache = OUT / 'alpine-apks'
    cache.mkdir(parents=True, exist_ok=True)
    files, links = {}, {}
    for entry in lock:
        # An apk is three gzip streams (signature, control, data) that read as one tar.
        with tarfile.open(fileobj=io.BytesIO(fetch(cache, entry)), mode='r:gz') as archive:
            for member in archive:
                name = member.name.removeprefix('./').lstrip('/')
                if not name or name.startswith('.') or '..' in name.split('/') or name.startswith(profile['drop']): continue
                if member.isfile():
                    files[name] = archive.extractfile(member).read()
                elif member.issym() or member.islnk():
                    target = member.linkname
                    links[name] = posixpath.normpath(posixpath.join(posixpath.dirname(name), target) if member.issym() and not target.startswith('/') else target.lstrip('/'))
    # linuxd's tar reader consumes files only: symlinks to files become copies.
    for name, target in links.items():
        seen = set()
        while target in links and target not in seen:
            seen.add(target); target = links[target]
        if target in files: files[name] = files[target]
    for name, source in profile['files'].items():
        files[name] = source.read_bytes() if isinstance(source, Path) else source
    binary = files[profile['binary']]
    files['bin/' + options.profile] = binary
    linux = OUT / 'linux'
    linux.mkdir(exist_ok=True)
    (linux / options.profile).write_bytes(binary)
    with tarfile.open(linux / f'{options.profile}-rootfs.tar', 'w', format=tarfile.USTAR_FORMAT) as archive:
        for name, data in sorted(files.items()):
            if len(name) > 255: continue
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o755 if name.startswith(('bin/', 'sbin/', 'usr/bin/', 'usr/sbin/', 'lib/', 'usr/lib/')) else 0o644
            archive.addfile(member, io.BytesIO(data))
    print(f'Built {options.profile} from {len(lock)} Alpine packages: {len(files)} files, {sum(map(len, files.values())) >> 20} MiB.')


if __name__ == '__main__':
    main()
