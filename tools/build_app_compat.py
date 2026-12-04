"""Assemble the app-compatibility trial workloads locally, without Linux or Docker.

    python tools/build_app_compat.py ose bricktag cloudreve     # binaries copied from the Proxmox guests
    python tools/build_app_compat.py node-probe bun-probe

Writes only under out/: out/linux/<name> (the program's binary) and
out/linux/<name>-rootfs.tar, which `cargo xtask probe-boot --service <name>` packs for
tools/test_app_compat.py (docs/app-compat-status.md).

The three server binaries are not in the repository. They are read from
../app-compat-inputs (APP_COMPAT_INPUTS), copied read-only from their guests:
    ose/ose-server, ose/web.tar              CT 120 /opt/ose/current/{ose-server,web}
    bricktag/bricktag-server, bricktag/web.tar   CT 131 /opt/bricktag/{server,current}
    cloudreve/cloudreve                      CT 130 /opt/cloudreve/cloudreve
No database, key or configuration of a guest is used: each workload gets a fresh test
configuration written here.

The runtimes are official builds, hash-pinned: Node.js LTS and bun (glibc builds, bun's
baseline one: no AVX2 under QEMU's Nehalem), with Debian 12's glibc and libstdc++ (the
packages tools/build_python_probe.py uses).
"""
import argparse
import hashlib
import io
import os
import posixpath
import struct
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
FIXTURES = ROOT / 'tools/fixtures/app-compat'
INPUTS = Path(os.environ.get('APP_COMPAT_INPUTS', ROOT.parent / 'app-compat-inputs'))
CACHE = OUT / 'app-compat-cache'

GLIBC = [
    ('https://deb.debian.org/debian/pool/main/g/glibc/libc6_2.36-9+deb12u14_amd64.deb', 'ba4f88f73dbc3ae9055f3c20f4523bfdbaf1ad13ff95e258924f77d20b4fbedf'),
    ('https://deb.debian.org/debian/pool/main/g/gcc-12/libstdc++6_12.2.0-14+deb12u1_amd64.deb', '5cd3171216d4ab0fc911cfe9c35509bf2dd8f47761c43b7f6a4296701551a24d'),
    ('https://deb.debian.org/debian/pool/main/g/gcc-12/libgcc-s1_12.2.0-14+deb12u1_amd64.deb', '3016e62cb4b7cd8038822870601f5ed131befe942774d0f745622cc77d8a88f7'),
    ('https://deb.debian.org/debian/pool/main/g/gcc-12/libatomic1_12.2.0-14+deb12u1_amd64.deb', 'fbd4e154a6b444229ea002cc209df099209c0adc09102e5fd21239a3d2b55e2d'),
]
NODE = ('https://nodejs.org/dist/v26.13.1/node-v26.13.1-linux-x64.tar.xz', '5c063e46bab0fbc1c17cc445d7ff129cbdcd0471be6ed83b6ab864f8143bc864')
BUN = ('https://github.com/oven-sh/bun/releases/download/bun-v1.4.5/bun-linux-x64-baseline.zip', 'dcb23a18a1c2fff12d57bcef696dbbb42eb67fde29f43816ecb595459a24c463')

def fetch(url, digest):
    CACHE.mkdir(parents=True, exist_ok=True)
    local = CACHE / url.rsplit('/', 1)[1]
    if not local.exists():
        print('Downloading', local.name, flush=True)
        request = urllib.request.Request(url, headers={'User-Agent': 'build-tool'})
        with urllib.request.urlopen(request, timeout=300) as response:
            local.write_bytes(response.read())
    data = local.read_bytes()
    got = (hashlib.sha512 if len(digest) == 128 else hashlib.sha256)(data).hexdigest()
    if got != digest:
        local.unlink()
        raise ValueError(f'hash mismatch: {url}')
    return data


def deb_payload(data):
    assert data.startswith(b'!<arch>\n'), 'not a Debian ar archive'
    at = 8
    while at + 60 <= len(data):
        header = data[at:at + 60]
        size = int(header[48:58])
        start = at + 60
        if header[:16].strip().rstrip(b'/').startswith(b'data.tar'):
            return data[start:start + size]
        at = start + size + size % 2
    raise ValueError('Debian package has no data.tar payload')


def add_tar(files, archive, prefix='', strip=0, keep=lambda name: True):
    """A tar's regular files into `files`, its links made copies (linuxd's archive reader
    takes files only)."""
    links = {}
    for member in archive:
        parts = member.name.removeprefix('./').lstrip('/').split('/')[strip:]
        name = '/'.join(parts)
        if not name or '..' in parts or not keep(name): continue
        name = prefix + name
        if member.isfile():
            files[name] = archive.extractfile(member).read()
        elif member.issym() or member.islnk():
            target = member.linkname
            links[name] = posixpath.normpath(posixpath.join(posixpath.dirname(name), target)) if member.issym() and not target.startswith('/') else prefix + '/'.join(target.lstrip('/').split('/')[strip if member.islnk() else 0:])

    def resolve(name, seen):
        if name in files: return files[name]
        if name in seen or name not in links: return None
        return resolve(links[name], seen | {name})
    for name in links:
        data = resolve(name, set())
        if data is not None: files[name] = data


def glibc(files):
    for url, digest in GLIBC:
        with tarfile.open(fileobj=io.BytesIO(deb_payload(fetch(url, digest)))) as archive:
            add_tar(files, archive, keep=lambda n: not n.startswith('usr/share/') and '/gconv/' not in n and '/audit/' not in n)
    # No name service configuration in the rootfs: files and DNS, as glibc's default.
    files['etc/hosts'] = b'127.0.0.1 localhost\n'
    files['etc/passwd'] = b'root:x:0:0:root:/root:/bin/sh\n'
    files['etc/group'] = b'root:x:0:\n'


def needed(data):
    """DT_NEEDED of an x86_64 ELF (empty for a static one)."""
    if data[:4] != b'\x7fELF': return []
    phoff, = struct.unpack_from('<Q', data, 32)
    phentsize, phnum = struct.unpack_from('<HH', data, 54)
    loads, dynamic = [], None
    for i in range(phnum):
        kind, _, offset, vaddr, _, filesz = struct.unpack_from('<IIQQQQ', data, phoff + i * phentsize)
        if kind == 1: loads.append((vaddr, offset, filesz))
        if kind == 2: dynamic = (offset, filesz)
    if not dynamic: return []

    def at(vaddr):
        return next(o + vaddr - v for v, o, s in loads if v <= vaddr < v + s)
    tags = [struct.unpack_from('<qQ', data, dynamic[0] + i) for i in range(0, dynamic[1], 16)]
    strtab = next((value for tag, value in tags if tag == 5), None)
    if strtab is None: return []
    strtab = at(strtab)
    return [data[strtab + value:data.index(b'\0', strtab + value)].decode() for tag, value in tags if tag == 1]


def check_needed(files, program, extra=()):
    """Every library the program and its libraries name is in the archive."""
    have = {posixpath.basename(n) for n in files}
    todo, seen = [program], set()
    while todo:
        name = todo.pop()
        for lib in needed(files[name]):
            if lib in seen: continue
            seen.add(lib)
            if lib not in have: raise ValueError(f'{name} needs {lib}, which the rootfs lacks')
            todo.append(next(n for n in files if posixpath.basename(n) == lib and (n.startswith(('lib/', 'usr/lib/')) or n.startswith(tuple(extra)))))
    return sorted(seen)


def write(name, binary, files):
    linux = OUT / 'linux'
    linux.mkdir(parents=True, exist_ok=True)
    # None: its manifest runs another program's binary (bricktag: busybox, from the base image).
    if binary is None: (linux / name).unlink(missing_ok=True)
    else: (linux / name).write_bytes(binary)
    # GNU format: paths past 100 bytes (.NET's) as long-name entries, which prism-tar reads.
    with tarfile.open(linux / f'{name}-rootfs.tar', 'w', format=tarfile.GNU_FORMAT) as archive:
        for path, data in sorted(files.items()):
            member = tarfile.TarInfo(path)
            member.size = len(data)
            member.mode = 0o755 if data.startswith((b'\x7fELF', b'#!')) else 0o644
            archive.addfile(member, io.BytesIO(data))
    size = (linux / f'{name}-rootfs.tar').stat().st_size
    print(f'{name}: binary {len(binary or b"") >> 20} MiB ({hashlib.sha256(binary or b"").hexdigest()[:16]}), rootfs {size >> 20} MiB, {len(files)} files', flush=True)


def source(path):
    local = INPUTS / path
    if not local.exists(): raise SystemExit(f'{local}: missing (copy it from its guest, see this file\'s header)')
    return local


def web(files, path, prefix):
    with tarfile.open(source(path)) as archive:
        add_tar(files, archive, prefix=prefix)


def ose():
    files = {'assets/.keep': b'', 'etc/hosts': b'127.0.0.1 localhost\n'}
    web(files, 'ose/web.tar', 'web/')
    write('ose', source('ose/ose-server').read_bytes(), files)


def bricktag():
    """As its guest: nginx (PrismOS's static build) in front of the server on 127.0.0.1:9090,
    started by a busybox script (the guest's systemd units)."""
    # No /etc/passwd of its own: nginx finds its default user in the one linuxd provides.
    files = {'etc/hosts': b'127.0.0.1 localhost\n'}
    web(files, 'bricktag/web.tar', 'www/')
    files['bin/bricktag-server'] = source('bricktag/bricktag-server').read_bytes()
    files['bin/nginx'] = (OUT / 'linux/nginx').read_bytes()
    files['bin/busybox'] = (OUT / 'linux/busybox').read_bytes()
    files['etc/nginx/nginx.conf'] = (FIXTURES / 'bricktag-nginx.conf').read_bytes()
    files['etc/nginx/mime.types'] = (ROOT / 'linux/nginx/rootfs/etc/nginx/mime.types').read_bytes()
    files['init.sh'] = (FIXTURES / 'bricktag-init.sh').read_bytes()
    write('bricktag', None, files)


def cloudreve():
    # linuxd runs a program as /bin/<name>; Cloudreve keeps data/ beside its executable
    # (/bin/data: the manifest mounts its store folder there).
    files = {'etc/hosts': b'127.0.0.1 localhost\n', 'etc/passwd': b'root:x:0:0:root:/root:/bin/sh\n', 'etc/group': b'root:x:0:\n',
             'etc/resolv.conf': b'nameserver 10.0.2.3\n'}
    write('cloudreve', source('cloudreve/cloudreve').read_bytes(), files)


def cloudreve_loop():
    """Cloudreve started again and again by a busybox script (the Go heap corruption's reproducer)."""
    files = {'etc/hosts': b'127.0.0.1 localhost\n', 'app/cloudreve': source('cloudreve/cloudreve').read_bytes(),
             'bin/busybox': (OUT / 'linux/busybox').read_bytes(), 'loop.sh': (FIXTURES / 'cloudreve-loop.sh').read_bytes()}
    write('cloudreve-loop', None, files)


def node_probe():
    files = {}
    glibc(files)
    with tarfile.open(fileobj=io.BytesIO(fetch(*NODE))) as archive:
        add_tar(files, archive, prefix='usr/', strip=1, keep=lambda n: n == 'bin/node' or n == 'LICENSE')
    for script in ('hello.js', 'features.js', 'server.js'):
        files['probe/' + script] = (FIXTURES / 'node' / script).read_bytes()
    files['probe/empty.js'] = (FIXTURES / 'empty.js').read_bytes()
    print('node needs', check_needed(files, 'usr/bin/node'))
    # linuxd runs the binary as /bin/node-probe: no second copy in the rootfs.
    write('node-probe', files.pop('usr/bin/node'), files)


def bun_probe():
    files = {}
    glibc(files)
    with zipfile.ZipFile(io.BytesIO(fetch(*BUN))) as archive:
        files['usr/bin/bun'] = archive.read('bun-linux-x64-baseline/bun')
    for script in ('hello.js', 'server.js'):
        files['probe/' + script] = (FIXTURES / 'bun' / script).read_bytes()
    files['probe/empty.js'] = (FIXTURES / 'empty.js').read_bytes()
    print('bun needs', check_needed(files, 'usr/bin/bun'))
    write('bun-probe', files.pop('usr/bin/bun'), files)


PROFILES = {'ose': ose, 'bricktag': bricktag, 'cloudreve': cloudreve, 'cloudreve-loop': cloudreve_loop, 'node-probe': node_probe, 'bun-probe': bun_probe}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('profile', nargs='+', choices=sorted(PROFILES))
    for profile in parser.parse_args().profile:
        PROFILES[profile]()


if __name__ == '__main__':
    sys.exit(main())
