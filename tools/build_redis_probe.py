"""Assemble unmodified Redis 7.2 (Alpine 3.20, dynamic musl) locally, without Linux or Docker.

Downloads hash-pinned Alpine packages, reads their tar payloads in memory, and writes only
under out/. Outputs out/linux/redis, redis-bench (redis-benchmark) and redis-rootfs.tar, which
`cargo xtask probe-boot --service redis --service redis-bench` packs for local tests. First of the small services tried from the
Proxmox inventory (docs/proposals/2026-11-20-single-guest-roadmap.md).
"""
import hashlib
import io
import posixpath
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
BASE = 'https://dl-cdn.alpinelinux.org/alpine/v3.20/'
PACKAGES = [
    ('community/x86_64/redis-7.2.9-r0.apk', '9c8d51b1fba7cebc1c7864b88971e3ba3ea2d9a8082d46eebcbe4b446918f779'),
    ('main/x86_64/musl-1.2.5-r4.apk', 'b255cdcf4f64eb301f4dbd40d1fbdc0fcb021613b3f0d124a41eeff62e2bc7d8'),
    ('main/x86_64/libcrypto3-3.3.7-r0.apk', '048d1e5faec26a7dfce40ad7ee8bd05f7cbc1dfead731bf7396038293776f431'),
    ('main/x86_64/libssl3-3.3.7-r0.apk', 'ae7bcfa067a0cbe43ece334c0af7c12ac4ca93db8f510f5bb94469110dc67647'),
]
KEEP = ('usr/bin/redis-server', 'usr/bin/redis-cli', 'usr/bin/redis-benchmark', 'lib/', 'usr/lib/libssl', 'usr/lib/libcrypto', 'etc/ssl/openssl.cnf')
# No daemonizing (procd supervises), no protected mode (the workload's network decides who
# reaches it), data in the store mount. Snapshots as upstream's defaults.
CONF = b"""bind 0.0.0.0
port 6379
protected-mode no
daemonize no
dir /data
dbfilename dump.rdb
appendonly no
save 3600 1 300 100 60 10000
logfile ""
"""


def fetch(cache, path, digest):
    local = cache / path.rsplit('/', 1)[1]
    if not local.exists():
        print('Downloading', local.name, flush=True)
        with urllib.request.urlopen(BASE + path, timeout=60) as response:
            local.write_bytes(response.read())
    data = local.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest: raise ValueError(f'hash mismatch: {local}')
    return data


def main():
    cache = OUT / 'redis-apks'
    cache.mkdir(parents=True, exist_ok=True)
    files, links = {}, {}
    for path, digest in PACKAGES:
        # An apk is three gzip streams (signature, control, data) that read as one tar.
        with tarfile.open(fileobj=io.BytesIO(fetch(cache, path, digest)), mode='r:gz') as archive:
            for member in archive:
                name = member.name.removeprefix('./').lstrip('/')
                if name.startswith('.') or '..' in name.split('/') or not name.startswith(KEEP): continue
                if member.isfile():
                    files[name] = archive.extractfile(member).read()
                elif member.issym() or member.islnk():
                    target = member.linkname
                    links[name] = posixpath.normpath(posixpath.join(posixpath.dirname(name), target) if member.issym() and not target.startswith('/') else target.lstrip('/'))
    # linuxd's tar reader consumes files only: symlinks become copies.
    for name, target in links.items():
        seen = set()
        while target in links and target not in seen:
            seen.add(target); target = links[target]
        files[name] = files[target]
    files['etc/redis.conf'] = CONF
    files['bin/redis'] = files['usr/bin/redis-server']
    linux = OUT / 'linux'
    linux.mkdir(exist_ok=True)
    (linux / 'redis').write_bytes(files['usr/bin/redis-server'])
    (linux / 'redis-bench').write_bytes(files['usr/bin/redis-benchmark'])
    with tarfile.open(linux / 'redis-rootfs.tar', 'w', format=tarfile.USTAR_FORMAT) as archive:
        for name, data in sorted(files.items()):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o755 if name.startswith(('bin/', 'usr/bin/', 'lib/', 'usr/lib/')) else 0o644
            archive.addfile(member, io.BytesIO(data))
    print(f'Built Redis 7.2.9 (Alpine musl): {len(files)} files, {sum(map(len, files.values())) >> 20} MiB.')


if __name__ == '__main__':
    main()
