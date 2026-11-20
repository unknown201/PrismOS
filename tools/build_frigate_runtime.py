"""Read the pinned public upstream OCI payload locally; never run Docker or s6.

The image is a source of Linux runtime artifacts, not PrismOS's process/container
model. Downloads and generated files stay under out/frigate-runtime/.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import posixpath
import re
import tarfile
import urllib.request
import io
import struct
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out/frigate-runtime'
IMAGE = 'blakeblackshear/frigate'
MANIFEST = 'sha256:15c228509693de209d54bc334c492d46bb8dc854c45988ce1966ed137aeb7124'


class Registry:
    def __init__(self):
        self.token = None

    def fetch(self, digest, kind='blobs'):
        if not re.fullmatch(r'sha256:[0-9a-f]{64}', digest):
            raise ValueError('invalid OCI digest')
        destination = OUT / 'blobs' / digest.split(':')[1]
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists():
            with destination.open('rb') as source:
                if hashlib.file_digest(source, 'sha256').hexdigest() == digest.split(':')[1]:
                    return destination
            raise ValueError(f'corrupt cached OCI blob: {destination}')
        if self.token is None:
            with urllib.request.urlopen(f'https://ghcr.io/token?service=ghcr.io&scope=repository:{IMAGE}:pull', timeout=30) as response:
                self.token = json.load(response)['token']
        request = urllib.request.Request(f'https://ghcr.io/v2/{IMAGE}/{kind}/{digest}', headers={
            'Authorization': 'Bearer ' + self.token,
            'Accept': 'application/vnd.oci.image.manifest.v1+json',
        })
        print('Downloading public OCI', digest, flush=True)
        temporary = destination.with_suffix('.part')
        checksum, total, reported = hashlib.sha256(), 0, 0
        with urllib.request.urlopen(request, timeout=60) as response, temporary.open('wb') as output:
            while chunk := response.read(4 << 20):
                output.write(chunk)
                checksum.update(chunk)
                total += len(chunk)
                if total - reported >= 64 << 20:
                    print(f'  {total >> 20} MiB', flush=True)
                    reported = total
        if checksum.hexdigest() != digest.split(':')[1]:
            raise ValueError(f'OCI checksum mismatch: {digest}')
        temporary.replace(destination)
        return destination


def canonical(name):
    parts = PurePosixPath(name).parts
    if '..' in parts or name.startswith('/'):
        raise ValueError(f'unsafe OCI member: {name}')
    return posixpath.normpath(name.removeprefix('./'))


def index_layers(registry, manifest):
    index = {}
    for layer in manifest['layers']:
        source = registry.fetch(layer['digest'])
        print('Indexing', layer['digest'], flush=True)
        entries = []
        with tarfile.open(source, mode='r|gz') as archive:
            for member in archive:
                name = canonical(member.name)
                if name == '.':
                    continue
                entries.append((name, member))
        # OCI whiteouts remove the previous layer, never this layer's new entries.
        for name, member in entries:
            parent, leaf = posixpath.split(name)
            if leaf == '.wh..wh..opq':
                for previous in list(index):
                    if previous.startswith(parent + '/'):
                        del index[previous]
            elif leaf.startswith('.wh.'):
                target = posixpath.join(parent, leaf[4:])
                for previous in list(index):
                    if previous == target or previous.startswith(target + '/'):
                        del index[previous]
        for name, member in entries:
            if posixpath.basename(name).startswith('.wh.'):
                continue
            index[name] = dict(layer=layer['digest'], size=member.size, mode=member.mode,
                type='file' if member.isfile() else 'symlink' if member.issym() else
                'hardlink' if member.islnk() else 'dir' if member.isdir() else 'special',
                target=member.linkname)
    return index


def extract_content(registry, manifest, index):
    """Use digest-named host files, avoiding Linux path/symlink semantics on Windows."""
    objects = OUT / 'content'
    objects.mkdir(exist_ok=True)
    for layer in manifest['layers']:
        print('Reading runtime layer', layer['digest'], flush=True)
        with tarfile.open(registry.fetch(layer['digest']), mode='r|gz') as archive:
            for member in archive:
                name = canonical(member.name)
                entry = index.get(name)
                if not member.isfile() or entry is None or entry['layer'] != layer['digest']:
                    continue
                data = archive.extractfile(member).read()
                digest = hashlib.sha256(data).hexdigest()
                target = objects / digest
                if not target.exists():
                    target.write_bytes(data)
                entry['content'] = digest


def resolve(index, name, seen=()):
    name = posixpath.normpath(name.lstrip('/'))
    if name == '..' or name.startswith('../') or name in seen or len(seen) >= 32:
        raise ValueError(f'unsafe or cyclic runtime link: {name}')
    entry = index.get(name)
    if entry and entry['type'] == 'file':
        return name
    # Resolve directory aliases as well as file aliases (Debian /lib -> /usr/lib).
    parts = name.split('/')
    for length in range(len(parts), 0, -1):
        parent = '/'.join(parts[:length])
        link = index.get(parent)
        if link is None or link['type'] not in ('symlink', 'hardlink'):
            continue
        target = link['target']
        if link['type'] == 'symlink' and not target.startswith('/'):
            target = posixpath.join(posixpath.dirname(parent), target)
        target = posixpath.join(target, *parts[length:])
        return resolve(index, target, (*seen, name))
    raise KeyError(name)


def elf_dependencies(data):
    if not data.startswith(b'\x7fELF\x02\x01'):
        return []
    phoff = struct.unpack_from('<Q', data, 32)[0]
    entsize, count = struct.unpack_from('<HH', data, 54)
    segments = [struct.unpack_from('<IIQQQQQQ', data, phoff + n * entsize) for n in range(count)]
    dynamic = next((p for p in segments if p[0] == 2), None)
    if dynamic is None:
        return []
    tags = []
    for offset in range(dynamic[2], dynamic[2] + dynamic[5], 16):
        tag, value = struct.unpack_from('<QQ', data, offset)
        if tag == 0: break
        tags.append((tag, value))
    strings = next((v for t, v in tags if t == 5), None)
    if strings is None: return []
    load = next(p for p in segments if p[0] == 1 and p[3] <= strings < p[3] + p[5])
    base = load[2] + strings - load[3]
    return [data[base + value:data.index(b'\0', base + value)].decode() for tag, value in tags if tag == 1]


def assemble(index):
    selected = {}
    def add(name):
        name = name.lstrip('/')
        actual = resolve(index, name)
        selected[name] = actual
        selected[actual] = actual
    prefixes = ('opt/frigate/', 'usr/lib/python3.11/', 'usr/local/lib/python3.11/',
        'usr/lib/ffmpeg/7.0/', 'usr/local/go2rtc/', 'usr/local/nginx/',
        'usr/local/ffmpeg/', 'usr/share/zoneinfo/', 'etc/nginx/', 'labelmap/')
    for name, entry in index.items():
        if entry['type'] not in ('file', 'symlink', 'hardlink'): continue
        parts = name.split('/')
        if '__pycache__' in parts or any(p in ('tests', 'test', 'testing') for p in parts): continue
        # Frigate is a web service; upstream does not install the X11 dependencies
        # of OpenCV's optional desktop-window plugin either.
        if '/cv2/qt/plugins/' in name or posixpath.basename(name).startswith('libQt5XcbQpa-'): continue
        if name.startswith(prefixes) or (name.startswith('usr/share/doc/') and name.endswith('/copyright')):
            try: add(name)
            except KeyError: pass  # Directory symlinks and documentation-only aliases.
    for name in ('usr/bin/python3.11', 'usr/bin/python3', 'bin/sh', 'usr/bin/env',
                 'lib64/ld-linux-x86-64.so.2', 'etc/nsswitch.conf', 'etc/passwd', 'etc/group',
                 'etc/os-release', 'etc/ssl/certs/ca-certificates.crt', 'etc/ssl/openssl.cnf',
                 # OpenSSL's compiled-in default CA file and directory (symlinks into /etc/ssl).
                 'usr/lib/ssl/cert.pem', 'usr/lib/ssl/certs/ca-certificates.crt', 'cpu_model.tflite',
                 'labelmap.txt', 'audio-labelmap.txt', 'cpu_audio_model.tflite'):
        add(name)
    # procd's package names also need valid executable paths for CPython helpers.
    for alias in ('bin/frigate', 'bin/frigate-check'):
        selected[alias] = resolve(index, 'usr/bin/python3.11')
    checked = set()
    while pending := set(selected.values()) - checked:
        for actual in sorted(pending):
            checked.add(actual)
            data = (OUT / 'content' / index[actual]['content']).read_bytes()
            for needed in elf_dependencies(data):
                if '/' in needed:
                    add(needed)
                    continue
                candidates = [posixpath.join(posixpath.dirname(actual), needed),
                    'lib/x86_64-linux-gnu/' + needed, 'usr/lib/x86_64-linux-gnu/' + needed,
                    'usr/local/lib/' + needed]
                candidate = next((c for c in candidates if c in index), None)
                if candidate is None:
                    candidate = next((n for n in index if n.endswith('/' + needed)), None)
                if candidate is None:
                    raise ValueError(f'missing ELF dependency {needed} for {actual}')
                add(candidate)
    # Materialize system-library directory aliases for the stock dynamic loader.
    for name in list(selected):
        if name.startswith('usr/lib/x86_64-linux-gnu/'):
            add(name.removeprefix('usr/'))
    return selected


# The native recorder's hand-over (docs/proposals/2026-11-14-native-recorder.md, 3.3):
# upstream files with a few lines changed, each change active only when the launcher set
# PRISM_RECORDER_SPOOL. Every (old, new) must match upstream exactly once: an upstream that
# moved fails the build here, not Frigate at run time.
RECORDER_PATCHES = {
    'opt/frigate/frigate/config/camera/camera.py': [
        # No record output from FFmpeg: an input whose only role is record starts no process.
        ('        if "record" in ffmpeg_input.roles and self.record.enabled:\n',
         '        if "record" in ffmpeg_input.roles and self.record.enabled and not os.environ.get("PRISM_RECORDER_SPOOL"):\n'),
        # GPU video decode (docs/frigate-gpu.md): a command that writes nothing but detect
        # frames is run by frigate/prism_decode.py, which has the card decode the stream.
        # Active only when the launcher found the decode service (PRISM_GPU_DECODE=1).
        ('        return [part for part in cmd if part != ""]\n',
         '        cmd = [part for part in cmd if part != ""]\n'
         '        if (\n'
         '            os.environ.get("PRISM_GPU_DECODE") == "1"\n'
         '            and "detect" in ffmpeg_input.roles\n'
         '            and ffmpeg_output_args[-1] == "pipe:"\n'
         '            and not any(arg.endswith(".mp4") for arg in ffmpeg_output_args)\n'
         '        ):\n'
         '            # The native recorder decodes the detect stream of this camera when the\n'
         '            # launcher handed it over (PRISM_RECORDER_DECODE_CAMERAS).\n'
         '            recorder = (\n'
         '                ["--recorder", self.name]\n'
         '                if self.name in os.environ.get("PRISM_RECORDER_DECODE_CAMERAS", "").split(",")\n'
         '                else []\n'
         '            )\n'
         '            cmd = [\n'
         '                __import__("sys").executable,\n'
         '                "/opt/frigate/frigate/prism_decode.py",\n'
         '                str(self.detect.width),\n'
         '                str(self.detect.height),\n'
         '                str(self.detect.fps),\n'
         '            ] + recorder + ["--"] + cmd\n'
         '        return cmd\n'),
    ],
    'opt/frigate/frigate/record/maintainer.py': [
        ('logger = logging.getLogger(__name__)\n',
         'logger = logging.getLogger(__name__)\n\n'
         '# PrismOS: finished segments come from the native recorder\'s spool (on the store; the\n'
         '# recordings may be on a share), each a complete MP4 with its index first.\n'
         'import errno\n'
         'PRISM_SPOOL = os.environ.get("PRISM_RECORDER_SPOOL")\n'
         'SEGMENT_DIR = PRISM_SPOOL or CACHE_DIR\n\n\n'
         'def prism_segment_properties(path: str) -> dict[str, Any]:\n'
         '    """A spool segment\'s duration from its own header (no ffprobe process)."""\n'
         '    try:\n'
         '        with open(path, "rb") as segment:\n'
         '            head = segment.read(8192)\n'
         '        at = head.index(b"mvhd")\n'
         '        if head[at + 4] == 0:\n'
         '            timescale = int.from_bytes(head[at + 16 : at + 20], "big")\n'
         '            ticks = int.from_bytes(head[at + 20 : at + 24], "big")\n'
         '        else:\n'
         '            timescale = int.from_bytes(head[at + 24 : at + 28], "big")\n'
         '            ticks = int.from_bytes(head[at + 28 : at + 36], "big")\n'
         '        return {"duration": ticks / timescale if timescale else 0}\n'
         '    except (OSError, ValueError):\n'
         '        return {"duration": 0}\n\n\n'
         'def prism_keep_segment(cache_path: str, file_path: str) -> None:\n'
         '    # Move a spool segment into the recordings. With the recordings on a share\n'
         '    # (another mount than the spool) a rename is EXDEV: copy under a temporary name\n'
         '    # in the target folder, rename it there, then drop the spool file, so a reader\n'
         '    # never sees half a segment.\n'
         '    try:\n'
         '        os.replace(cache_path, file_path)\n'
         '        return\n'
         '    except OSError as e:\n'
         '        if e.errno != errno.EXDEV:\n'
         '            raise\n'
         '    partial = file_path + ".prism-partial"\n'
         '    try:\n'
         '        with open(cache_path, "rb") as src, open(partial, "wb") as dst:\n'
         '            while chunk := src.read(1 << 20):\n'
         '                dst.write(chunk)\n'
         '        os.replace(partial, file_path)\n'
         '    except BaseException:\n'
         '        try:\n'
         '            os.unlink(partial)\n'
         '        except OSError:\n'
         '            pass\n'
         '        raise\n'
         '    os.unlink(cache_path)\n'),
        ('            for d in os.listdir(CACHE_DIR)\n            if os.path.isfile(os.path.join(CACHE_DIR, d))\n',
         '            for d in os.listdir(SEGMENT_DIR)\n            if os.path.isfile(os.path.join(SEGMENT_DIR, d))\n'),
        # A file named .mp4 in the spool is complete: no process holds it open.
        ('        for process in psutil.process_iter():\n',
         '        for process in [] if PRISM_SPOOL else psutil.process_iter():\n'),
        ('            cache_path = os.path.join(CACHE_DIR, cache)\n',
         '            cache_path = os.path.join(SEGMENT_DIR, cache)\n'),
        ('            segment_info = await get_video_properties(\n                self.config.ffmpeg, cache_path, get_duration=True\n            )\n',
         '            segment_info = (\n'
         '                prism_segment_properties(cache_path)\n'
         '                if PRISM_SPOOL\n'
         '                else await get_video_properties(\n'
         '                    self.config.ffmpeg, cache_path, get_duration=True\n'
         '                )\n'
         '            )\n'),
        # Keeping a spool segment is a rename (a copy when the recordings are on a share),
        # not a remux.
        ('            if not os.path.exists(file_path):\n                start_frame = datetime.datetime.now().timestamp()\n',
         '            if PRISM_SPOOL and not os.path.exists(file_path):\n'
         '                segment_size = round(float(os.path.getsize(cache_path)) / pow(2, 20), 2)\n'
         '                prism_keep_segment(cache_path, file_path)\n'
         '                rand_id = "".join(\n'
         '                    random.choices(string.ascii_lowercase + string.digits, k=6)\n'
         '                )\n'
         '                return {\n'
         '                    Recordings.id.name: f"{start_time.timestamp()}-{rand_id}",\n'
         '                    Recordings.camera.name: camera,\n'
         '                    Recordings.path.name: file_path,\n'
         '                    Recordings.start_time.name: start_time.timestamp(),\n'
         '                    Recordings.end_time.name: end_time.timestamp(),\n'
         '                    Recordings.duration.name: duration,\n'
         '                    Recordings.motion.name: segment_info.motion_count,\n'
         '                    Recordings.objects.name: segment_info.active_object_count,\n'
         '                    Recordings.regions.name: segment_info.region_count,\n'
         '                    Recordings.dBFS.name: segment_info.average_dBFS,\n'
         '                    Recordings.segment_size.name: segment_size,\n'
         '                }\n'
         '            if not os.path.exists(file_path):\n                start_frame = datetime.datetime.now().timestamp()\n'),
    ],
}


def patched(name, data):
    """An upstream file with the recorder's changes."""
    text = data.decode('utf-8')
    for old, new in RECORDER_PATCHES[name]:
        if text.count(old) != 1:
            raise ValueError(f'{name}: upstream changed where the recorder patches it ({old.strip()[:60]!r} found {text.count(old)} times)')
        text = text.replace(old, new)
    compile(text, name, 'exec')
    return text.encode('utf-8')


# What the production root file system adds to upstream Frigate: the PrismOS launcher and the
# runtime's own plugins. Nothing that tests or probes (audit F5).
RUNTIME_EXTRA = [
    ('prism-frigate.py', 'linux/frigate/runtime/launch.py'),
    # The PrismOS GPU detector plugin (docs/frigate-gpu.md).
    ('opt/frigate/frigate/prism_gpu.py', 'linux/frigate/runtime/prism_gpu.py'),
    ('opt/frigate/frigate/detectors/plugins/prism_nvidia.py', 'linux/frigate/runtime/prism_nvidia.py'),
    # The native detector: the node's GPU through detectd, ONNX on the CPU as the fallback.
    ('opt/frigate/frigate/prism_detect.py', 'linux/frigate/runtime/prism_detect.py'),
    # GPU video decode for the detect streams.
    ('opt/frigate/frigate/prism_decode.py', 'linux/frigate/runtime/prism_decode.py'),
    ('opt/frigate/frigate/detectors/plugins/prism_native.py', 'linux/frigate/runtime/prism_native.py'),
]
# The check root file system adds the fixtures and probes the check workloads run
# (frigate-check, frigate-live-check, frigate-gpu-check, net-check, rtsp-check, ...).
CHECK_EXTRA = [
    ('file-locks.py', 'tools/fixtures/python-file-locks.py'),
    ('filemap.py', 'tools/fixtures/python-filemap.py'),
    ('app-probe.py', 'tools/fixtures/frigate-app.py'),
    ('net-check.py', 'tools/fixtures/net-check.py'),
    ('rtsp-check.py', 'tools/fixtures/rtsp-check.py'),
    # A read-only integrity check of Frigate's database (`run frigate-live-check -B /db-check.py`).
    ('db-check.py', 'tools/fixtures/db-check.py'),
    # The GPU detector plugin on a still frame (`run frigate-gpu-check -B /gpu-detect.py`).
    ('gpu-detect.py', 'tools/fixtures/frigate-gpu-detect.py'),
    # GPU decode on a recorded stream (`run frigate-gpu-check -B /gpu-decode.py`).
    ('gpu-decode.py', 'tools/fixtures/frigate-gpu-decode.py'),
    # The GPU qualification check (docs/frigate-gpu.md).
    ('opt/probe/qualify_gpu.py', 'linux/frigate/qualify_gpu.py'),
]
# Never in the production archive (checked after it is written).
FORBIDDEN_IN_PRODUCTION = [name for name, _ in CHECK_EXTRA] + ['opt/prism/seed/']


def add_files(archive, files):
    for name, source in files:
        data = source.read_bytes()
        member = tarfile.TarInfo(name)
        member.mode, member.size = 0o644, len(data)
        archive.addfile(member, io.BytesIO(data))


def check_production(target):
    """Fail the build if the production archive holds a fixture, a probe or a seed."""
    with tarfile.open(target) as archive:
        bad = [n for n in archive.getnames() if any(n == f or (f.endswith('/') and n.startswith(f)) for f in FORBIDDEN_IN_PRODUCTION)]
    if bad:
        target.unlink()
        raise SystemExit(f'{target.name}: refused, the production root file system holds {len(bad)} test or seed file(s), e.g. {bad[0]}')


def write_rootfs(index, selected, seed=None):
    """runtime-rootfs.tar (production: upstream, the recorder patches, the launcher and the
    runtime plugins) and check-rootfs.tar (the same with the fixtures and probes, for the
    check workloads). A development seed goes into the check archive only."""
    target = OUT / 'runtime-rootfs.tar'
    with tarfile.open(target, 'w', format=tarfile.GNU_FORMAT) as archive:
        for name, actual in sorted(selected.items()):
            source = OUT / 'content' / index[actual]['content']
            member = tarfile.TarInfo(name)
            member.mode = index[actual]['mode']
            if name in RECORDER_PATCHES:
                data = patched(name, source.read_bytes())
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
                continue
            member.size = source.stat().st_size
            with source.open('rb') as data:
                archive.addfile(member, data)
        add_files(archive, [(name, ROOT / source) for name, source in RUNTIME_EXTRA])
    check_production(target)
    check = OUT / 'check-rootfs.tar'
    shutil.copyfile(target, check)
    with tarfile.open(check, 'a', format=tarfile.GNU_FORMAT) as archive:
        extra = [(name, ROOT / source) for name, source in CHECK_EXTRA]
        if seed is not None:
            # A development seed: the launcher copies opt/prism/seed/config into an empty /config.
            extra += [('opt/prism/seed/' + path.relative_to(seed).as_posix(), path) for path in sorted(p for p in seed.rglob('*') if p.is_file())]
        add_files(archive, extra)
    (OUT / 'python').write_bytes((OUT / 'content' / index[resolve(index, 'usr/bin/python3.11')]['content']).read_bytes())
    (OUT / 'selected.json').write_text(json.dumps(selected, indent=2) + '\n')
    print(f'Assembled full native runtime: {target.stat().st_size >> 20} MiB, {len(selected)} files.', flush=True)
    write_digest(target)
    write_digest(check)


def write_digest(target):
    """The archive's BLAKE3 (`cargo xtask digest`), printed and written to `<target>.blake3`:
    what `store fetch ... --blake3` and a manifest's `rootfs_digest` take (cargo xtask
    probe-boot pins the manifests it packs with it)."""
    line = subprocess.run(['cargo', 'xtask', 'digest', str(target)], cwd=ROOT, check=True, capture_output=True, text=True).stdout.split()
    digest = line[0]
    (target.parent / (target.name + '.blake3')).write_text(f'{digest}  {target.name}\n')
    print(f'{target.name}: BLAKE3 {digest}', flush=True)
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assemble', action='store_true')
    parser.add_argument('--seed', help='directory whose files are added under /opt/prism/seed of the CHECK archive (development only; needs --dev-seed-in-image)')
    parser.add_argument('--dev-seed-in-image', action='store_true',
                        help='allow --seed: its files (Frigate\'s config, with the camera credentials) end up in a boot volume, which the pool key does not encrypt')
    options = parser.parse_args()
    if options.seed and not options.dev_seed_in_image:
        parser.error('--seed puts the seed (camera credentials) into a boot image, which is not encrypted: '
                     'seed /config once with tools/seed_config.py instead (docs/vm135-setup.md), '
                     'or add --dev-seed-in-image for a development image')
    if options.seed:
        bar = '!' * 78
        print(f'{bar}\nWARNING: --dev-seed-in-image: {options.seed} goes into check-rootfs.tar under opt/prism/seed.\n'
              f'Its credentials will be readable by anyone with the boot volume. Development images only;\n'
              f'never deploy a check volume built this way. (The production archive never holds a seed.)\n{bar}', flush=True)
    OUT.mkdir(parents=True, exist_ok=True)
    registry = Registry()
    manifest = json.loads(registry.fetch(MANIFEST, 'manifests').read_bytes())
    config = json.loads(registry.fetch(manifest['config']['digest']).read_bytes())
    index_path = OUT / 'index.json'
    index = json.loads(index_path.read_text()) if index_path.exists() else index_layers(registry, manifest)
    if options.assemble:
        if any(e['type'] == 'file' and 'content' not in e for e in index.values()):
            extract_content(registry, manifest, index)
        index_path.write_text(json.dumps(index, indent=2) + '\n')
        write_rootfs(index, assemble(index), Path(options.seed) if options.seed else None)
    (OUT / 'image.json').write_text(json.dumps(dict(image=IMAGE, manifest=MANIFEST,
        config=config, layers=manifest['layers']), indent=2) + '\n')
    (OUT / 'index.json').write_text(json.dumps(index, indent=2) + '\n')
    totals = {}
    for name, entry in index.items():
        if entry['type'] == 'file':
            group = '/'.join(name.split('/')[:3])
            totals[group] = totals.get(group, 0) + entry['size']
    for group, size in sorted(totals.items(), key=lambda item: -item[1])[:25]:
        print(f'{size >> 20:5} MiB {group}')
    print('Indexed complete upstream runtime locally.', flush=True)


if __name__ == '__main__':
    main()
