"""Assemble an unmodified Linux CPython 3.11 probe locally, without Linux or Docker.

Downloads hash-pinned Debian runtime packages, reads their ar/tar payloads in memory,
and writes only under out/. Does not install host packages or run package scripts.
"""
import argparse
import hashlib
import io
import json
import subprocess
import sys
from pathlib import Path
import posixpath
import tarfile
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
PACKAGES = [
    ('https://deb.debian.org/debian/pool/main/libf/libffi/libffi8_3.4.4-1_amd64.deb', '6d9f6c25c30efccce6d4bceaa48ea86c329a3432abb360a141f76ac223a4c34a'),
    ('https://deb.debian.org/debian/pool/main/g/gcc-12/libstdc++6_12.2.0-14+deb12u1_amd64.deb', '5cd3171216d4ab0fc911cfe9c35509bf2dd8f47761c43b7f6a4296701551a24d'),
    ('https://deb.debian.org/debian/pool/main/g/gcc-12/libgcc-s1_12.2.0-14+deb12u1_amd64.deb', '3016e62cb4b7cd8038822870601f5ed131befe942774d0f745622cc77d8a88f7'),
    ('https://security.debian.org/debian-security/pool/updates/main/p/python3.11/libpython3.11-stdlib_3.11.2-6+deb12u9_amd64.deb', '10f13e000ee757f5f2d2d3569f9e30546214a0c850acd78695feae373bfa3e53'),
    ('https://security.debian.org/debian-security/pool/updates/main/p/python3.11/python3.11-minimal_3.11.2-6+deb12u9_amd64.deb', 'b5f855ab922dfcd5d1a3223b2118c3dae13ffc7751b0cd5dc24740386323a33a'),
    ('https://security.debian.org/debian-security/pool/updates/main/p/python3.11/libpython3.11-minimal_3.11.2-6+deb12u9_amd64.deb', '69f41cfa3f4ba17284e538f843069d7529c53c207d2ae17a5b02785944870e33'),
    ('https://deb.debian.org/debian/pool/main/g/glibc/libc6_2.36-9+deb12u14_amd64.deb', 'ba4f88f73dbc3ae9055f3c20f4523bfdbaf1ad13ff95e258924f77d20b4fbedf'),
    ('https://security.debian.org/debian-security/pool/updates/main/e/expat/libexpat1_2.5.0-1+deb12u5_amd64.deb', 'cae5ded666d8573dd33060bc66fbac21eea8b101a6b56e2af8bd590fcfa65d79'),
    ('https://deb.debian.org/debian/pool/main/z/zlib/zlib1g_1.2.13.dfsg-1_amd64.deb', 'd7dd1d1411fedf27f5e27650a6eff20ef294077b568f4c8c5e51466dc7c08ce4'),
    ('https://security.debian.org/debian-security/pool/updates/main/o/openssl/libssl3_3.0.22-1~deb12u2_amd64.deb', 'cb4784740daa9b3b0eaea2b444bbefa686794afbbf3d678d238c1fd9875f2efd'),
]
WHEELS = [
    ('https://files.pythonhosted.org/packages/de/b9/3e0fbddf8b87454e914501d368171466a12550c70355b3844115947d68ea/pyzmq-26.2.1-cp311-cp311-manylinux_2_28_x86_64.whl', 'f19dae58b616ac56b96f2e2290f2d18730a898a171f447f491cc059b073ca1fa'),
]
FRIGATE_SOURCES = [
    ('frigate/__init__.py', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
    ('frigate/comms/base_communicator.py', '37d66aa7904ee23ebbdbde249f5409a659c7064e994abd36080f754d6c580861'),
    ('frigate/comms/inter_process.py', '9733a706cc9efed440e41ee04e5744eeaca5b36c45187c918494b24a65e214b0'),
    ('LICENSE', 'de0f0999a0f18c666f4d465e7deb5c23840acad823468fbc3c92160054617b1d'),
]


def fetch(cache, url, digest):
    name = url.rsplit('/', 1)[1]
    local = cache / (digest[:16] + '-' + name)
    # Reuse already verified downloads, but never confuse equally named licenses.
    legacy = cache / name
    if not local.exists() and legacy.exists():
        data = legacy.read_bytes()
        if hashlib.sha256(data).hexdigest() == digest: return data
    if not local.exists():
        print('Downloading', local.name, flush=True)
        with urllib.request.urlopen(url, timeout=60) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != digest: raise ValueError(f'hash mismatch: {url}')
        local.write_bytes(data)
    data = local.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest: raise ValueError(f'hash mismatch: {local}')
    return data


def payload(data):
    assert data.startswith(b'!<arch>\n'), 'not a Debian ar archive'
    at = 8
    while at + 60 <= len(data):
        header = data[at:at+60]
        size = int(header[48:58])
        start = at + 60
        assert header[58:60] == b'`\n' and start + size <= len(data)
        if header[:16].strip().rstrip(b'/').startswith(b'data.tar'):
            return data[start:start+size]
        at = start + size + size % 2
    raise ValueError('Debian package has no data.tar payload')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--native', action='store_true', help='include Frigate image/config native libraries and upstream source')
    parser.add_argument('--sqlite', action='store_true', help='include the verified SQLite library from the cached upstream runtime')
    parser.add_argument('--sqlite-bench', action='store_true', help='include out/sqlite/sqlite-bench (tools/build_sqlite.py), the POSIX twin of the native SQLite benchmark')
    options = parser.parse_args()
    cache = OUT / 'python-probe-debs'
    cache.mkdir(parents=True, exist_ok=True)
    files, links = {}, {}
    if options.sqlite:
        digest = '2e6eef9a727f081f0d453b4e5e6cbd8b9ef8b6f86cbf7681cbad444d3b0b55c8'
        data = (OUT / 'frigate-runtime/content' / digest).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest: raise ValueError('corrupt cached SQLite runtime')
        files['usr/lib/x86_64-linux-gnu/libsqlite3.so.0'] = data
    for url, digest in PACKAGES:
        data = fetch(cache, url, digest)
        with tarfile.open(fileobj=io.BytesIO(payload(data))) as archive:
            for member in archive:
                name = member.name.removeprefix('./').lstrip('/')
                if not name or '..' in name.split('/'): continue
                if member.isfile():
                    files[name] = archive.extractfile(member).read()
                elif member.issym() or member.islnk():
                    target = member.linkname
                    links[name] = posixpath.normpath(posixpath.join(posixpath.dirname(name), target) if member.issym() and not target.startswith('/') else target.lstrip('/'))
    # Materialize symlink aliases in the archive: linuxd's tar reader consumes files only.
    def resolve(name, seen):
        if name in files: return files[name]
        if name in seen or name not in links: raise ValueError(f'unresolved runtime symlink: {name}')
        return resolve(links[name], seen | {name})
    for name in links:
        try: files[name] = resolve(name, set())
        except ValueError:
            # Documentation links may point to packages deliberately not included.
            if not name.startswith('usr/share/'): raise
    wheels = list(WHEELS)
    if options.native:
        lock = json.loads((ROOT / 'tools/fixtures/frigate-native-wheels.json').read_text())
        wheels += [(p['url'], p['sha256']) for p in lock]
    for url, digest in wheels:
        with zipfile.ZipFile(io.BytesIO(fetch(cache, url, digest))) as wheel:
            for name in wheel.namelist():
                if name.endswith('/'): continue
                if name.startswith('/') or '..' in name.split('/'): raise ValueError(f'invalid wheel path: {name}')
                if options.native and any(p in ('tests', '__pycache__') for p in name.split('/')): continue
                files['opt/probe/' + name] = wheel.read(name)
    # Unmodified application IPC classes, with their license, for the native probe.
    for name, digest in FRIGATE_SOURCES:
        url = 'https://raw.githubusercontent.com/blakeblackshear/frigate/v0.16.2/' + name
        dest = name if name != 'LICENSE' else 'frigate-LICENSE'
        files['opt/probe/' + dest] = fetch(cache, url, digest)
    if options.native:
        source = fetch(cache, 'https://codeload.github.com/blakeblackshear/frigate/zip/refs/tags/v0.16.2',
                       '8681d05ab05a7634429573c24aba63de01896e87b18b4cda8ca748143d612212')
        with zipfile.ZipFile(io.BytesIO(source)) as archive:
            for path in archive.namelist():
                name = path.removeprefix('frigate-0.16.2/')
                if name.startswith('frigate/') and name.endswith('.py'):
                    if '..' in name.split('/'): raise ValueError(f'invalid source path: {name}')
                    files['opt/probe/' + name] = archive.read(path)
            for name in ('labelmap.txt', 'audio-labelmap.txt'):
                files[name] = archive.read('frigate-0.16.2/' + name)
        # Upstream's Makefile generates this module; the source archive omits it.
        files['opt/probe/frigate/version.py'] = b'VERSION = "0.16.2-prismos-probe"\n'
        files['cpu_model.tflite'] = fetch(cache, 'https://raw.githubusercontent.com/google-coral/test_data/release-frogfish/ssdlite_mobiledet_coco_qat_postprocess.tflite',
                                        '90bb33a634e041914cc1819aa5df99818e6c396c4d2db952c0fd7a9cffc4724f')
        files['opt/probe/tflite-LICENSE'] = fetch(cache, 'https://raw.githubusercontent.com/tensorflow/tensorflow/v2.17.1/LICENSE',
                                                '71c6915d04265772a0339bed47276942c678b45cc01534210ebe6984fd1aec65')
        files['native.py'] = (ROOT / 'tools/fixtures/python-frigate-native.py').read_bytes()
        files['inference.py'] = (ROOT / 'tools/fixtures/python-frigate-inference.py').read_bytes()
        files['opt/probe/frigate/prism_gpu.py'] = (ROOT / 'linux/frigate/runtime/prism_gpu.py').read_bytes()
        files['opt/probe/frigate/detectors/plugins/prism_nvidia.py'] = (ROOT / 'linux/frigate/runtime/prism_nvidia.py').read_bytes()
        files['opt/probe/frigate/prism_detect.py'] = (ROOT / 'linux/frigate/runtime/prism_detect.py').read_bytes()
        files['opt/probe/frigate/detectors/plugins/prism_native.py'] = (ROOT / 'linux/frigate/runtime/prism_native.py').read_bytes()
        files['opt/probe/qualify_gpu.py'] = (ROOT / 'linux/frigate/qualify_gpu.py').read_bytes()
    files['probe.py'] = b"""import os, sys, _hashlib
assert sum(range(100)) == 4950
assert _hashlib.openssl_sha256(b'abc').hexdigest() == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
print('python-probe: CPython 3.11 interpreter and native extension OK', flush=True)
pid = os.fork()
if pid == 0:
    os._exit(23)
assert os.waitpid(pid, 0)[1] == 23 << 8
print('python-probe: glibc fork/wait OK', flush=True)
os.execve('/usr/bin/python3.11', ['python3.11', '-S', '-B', '/child.py'], {})
"""
    files['child.py'] = b"import sys\nassert sys.version_info[:2] == (3, 11)\nprint('python-probe: glibc execve OK', flush=True)\n"
    files['shm.py'] = (ROOT / 'tools/fixtures/python-shm.py').read_bytes()
    files['forkchurn.py'] = (ROOT / 'tools/fixtures/python-forkchurn.py').read_bytes()
    files['wakeups.py'] = (ROOT / 'tools/fixtures/python-wakeups.py').read_bytes()
    files['stream.py'] = (ROOT / 'tools/fixtures/python-stream.py').read_bytes()
    files['stress.py'] = (ROOT / 'tools/fixtures/python-stress.py').read_bytes()
    files['bench-io.py'] = (ROOT / 'tools/fixtures/bench-io.py').read_bytes()
    files['file-locks.py'] = (ROOT / 'tools/fixtures/python-file-locks.py').read_bytes()
    files['procfs.py'] = (ROOT / 'tools/fixtures/python-procfs.py').read_bytes()
    files['pid1.py'] = (ROOT / 'tools/fixtures/python-pid1.py').read_bytes()
    files['picture-get.py'] = (ROOT / 'tools/fixtures/python-picture-get.py').read_bytes()
    files['picture-steal.py'] = (ROOT / 'tools/fixtures/python-picture-steal.py').read_bytes()
    files['net-addrs.py'] = (ROOT / 'tools/fixtures/python-net-addrs.py').read_bytes()
    files['prism_decode.py'] = (ROOT / 'linux/frigate/runtime/prism_decode.py').read_bytes()
    files['loopback.py'] = (ROOT / 'tools/fixtures/python-loopback.py').read_bytes()
    files['smpbench.py'] = (ROOT / 'tools/fixtures/python-smp-bench.py').read_bytes()
    files['share.py'] = (ROOT / 'tools/fixtures/python-share.py').read_bytes()
    files['share-bench.py'] = (ROOT / 'tools/fixtures/python-share-bench.py').read_bytes()
    files['share-media.py'] = (ROOT / 'tools/fixtures/python-share-media.py').read_bytes()
    files['sqlite.py'] = (ROOT / 'tools/fixtures/python-sqlite.py').read_bytes()
    if options.sqlite_bench:
        # Static: the same bench.c and SQLite 3.46 as user/sqlite-bench, on the unix VFS.
        files['bin/sqlite-bench'] = (OUT / 'sqlite/sqlite-bench').read_bytes()
        files['sqlite-bench.py'] = b"import os, sys\nos.execv('/bin/sqlite-bench', ['sqlite-bench'] + sys.argv[1:])\n"
    files['filemap.py'] = (ROOT / 'tools/fixtures/python-filemap.py').read_bytes()
    files['clock.py'] = (ROOT / 'tools/fixtures/python-clock.py').read_bytes()
    files['gpu-linux.py'] = (ROOT / 'tools/fixtures/python-gpu-linux.py').read_bytes()
    subprocess.run([sys.executable, str(ROOT / 'tools/build_gpu_buffer_lib.py')], check=True)
    files['lib/libprism-gpu.so.1'] = (OUT / 'gpu-buffer/libprism-gpu.so.1').read_bytes()
    files['usr/include/prism_gpu.h'] = (ROOT / 'linux/gpu-buffer/prism_gpu.h').read_bytes()
    files['unix.py'] = (ROOT / 'tools/fixtures/python-unix.py').read_bytes()
    files['zmq.py'] = (ROOT / 'tools/fixtures/python-zmq.py').read_bytes()
    files['frigate-ipc.py'] = (ROOT / 'tools/fixtures/python-frigate-ipc.py').read_bytes()
    files['shm-isolation.py'] = (ROOT / 'tools/fixtures/python-shm-isolation.py').read_bytes()
    files['isolation.py'] = (ROOT / 'tools/fixtures/python-isolation.py').read_bytes()
    files['reply-race.py'] = (ROOT / 'tools/fixtures/python-reply-race.py').read_bytes()
    files['sendfile.py'] = (ROOT / 'tools/fixtures/python-sendfile.py').read_bytes()
    files['declared.py'] = (ROOT / 'tools/fixtures/python-declared.py').read_bytes()
    files['cow-template'] = b'seed'
    files['bin/python-probe'] = files['usr/bin/python3.11']
    # Large development runtimes never enter the production initrd/installer slot.
    linux = OUT / ('native-python' if options.native else 'linux')
    linux.mkdir(exist_ok=True)
    (linux / 'python-probe').write_bytes(files['usr/bin/python3.11'])
    with tarfile.open(linux / 'python-probe-rootfs.tar', 'w', format=tarfile.USTAR_FORMAT) as archive:
        for name, data in sorted(files.items()):
            if name.startswith('usr/share/') and not name.endswith('/copyright'): continue
            # The current PrismOS archive reader has a 100-byte name field.
            if len(name.encode()) >= 100: raise ValueError(f'rootfs path too long: {name}')
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o755 if data.startswith(b'\x7fELF') else 0o644
            archive.addfile(member, io.BytesIO(data))
    print(f'Built local Python probe ({(linux / "python-probe-rootfs.tar").stat().st_size >> 20} MiB rootfs); no host packages installed.', flush=True)


if __name__ == '__main__':
    main()
