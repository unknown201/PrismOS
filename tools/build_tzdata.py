"""The time zone data for native programs, as the `tzdata` package's one file. QEMU only.

    python tools/build_postgres.py        # also builds zic and `tz-build`
    cargo xtask build && cargo xtask probe-boot --service redis
    python tools/build_tzdata.py          # one start in QEMU; writes out/tzdata/zoneinfo.tar
    cargo xtask build && cargo xtask probe-boot ...   # the volumes now carry zoneinfo.tar

The data is the IANA time zone database as PostgreSQL's source carries it
(src/timezone/data/tzdata.zi; the tarball is verified by tools/build_postgres.py), and
the compiler is PostgreSQL's zic. This PC has no C compiler of its own, so zic is built
with the SDK and run on PrismOS (`run tz-build`, ports/tzdata/tz-build.c), which prints
the compiled files on the console as hex, each line with a sum and the whole with a count
and a sum, three times over (other programs write on the console too). This tool reads them
back, checks the count, the sum and that every file is a TZif file, and writes

    out/tzdata/zoneinfo.tar           the zones, by name (Europe/Berlin, UTC, ...)
    out/sdk-programs/zoneinfo.tar     the same, where `cargo xtask probe-boot` takes it

A native program sees the archive's contents under /usr/share/zoneinfo (procd hands the
one installed file to whoever asks, read-only: `link::ZONES_OPEN`), where musl's
`localtime` (TZ=Europe/Berlin), CPython's `zoneinfo` and PostgreSQL look.

The archive is the same for the same input: names sorted, no times, no owners.
"""
import hashlib
import io
import re
import sys
import tarfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_power_cut as machine  # noqa: E402  (boot)
import test_service_caps as vm  # noqa: E402

OUT = vm.OUT
WORK = OUT / 'tzdata'


def fnv(data):
    h = 0xcbf29ce484222325
    for b in data:
        h = ((h ^ b) * 0x100000001b3) & 0xffffffffffffffff
    return h


def fnv32(data):
    h = 0x811c9dc5
    for b in data:
        h = ((h ^ b) * 0x01000193) & 0xffffffff
    return h


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    machine.WORK.mkdir(parents=True, exist_ok=True)
    with open(WORK / 'serial.log', 'wb') as log:
        p, s = machine.boot(OUT / 'prismos.img')
        try:
            sl = vm.Serial(s, log)
            sl.until(rb'prism> ', 240)
            sl.read_for(3)
            at = len(sl.data)
            s.sendall(b'run tz-build\r')
            end = time.monotonic() + 600
            while not re.search(rb'tz-build: (OK|FAIL)[^\r\n]*\r?\n', sl.data[at:]):
                if time.monotonic() > end:
                    sys.exit('build_tzdata: no answer in 600 s (out/tzdata/serial.log)')
                sl.read_for(0.5)
            text = sl.data[at:].decode(errors='replace')
        finally:
            p.kill()
            p.wait()
            s.close()
    failed = re.search(r'tz-build: FAIL[^\r\n]*', text)
    if failed:
        sys.exit(f'build_tzdata: {failed[0]}')
    # The stream comes three times: a line that another program's console text cut in two
    # in one pass is whole in another (each line carries its own sum).
    last = re.search(r'^TZ end (\d+) (\d+) ([0-9a-f]{16})\r?$', text, re.M)
    lines = {}
    for n, h, s in re.findall(r'^TZ (\d+) ([0-9a-f]+) ([0-9a-f]{8})\r?$', text, re.M):
        if fnv32(bytes.fromhex(h)) == int(s, 16):
            lines[int(n)] = h
    if not last or sorted(lines) != list(range(int(last[1]))):
        sys.exit(f'build_tzdata: the console text is not whole: {len(lines)} lines, end line {last and last[0]!r} (out/tzdata/serial.log)')
    data = bytes.fromhex(''.join(lines[n] for n in sorted(lines)))
    if len(data) != int(last[2]) or fnv(data) != int(last[3], 16):
        sys.exit(f'build_tzdata: {len(data)} bytes with sum {fnv(data):016x}, the program said {last[2]} and {last[3]}')
    files, at = {}, 0
    while at < len(data):
        end = data.index(b'\0', at)
        name, size = data[at:end].decode(), int.from_bytes(data[end + 1:end + 5], 'little')
        files[name] = data[end + 5:end + 5 + size]
        at = end + 5 + size
    bad = [n for n, b in files.items() if not b.startswith(b'TZif')]
    need = ['UTC', 'Europe/Berlin', 'America/New_York', 'Asia/Tokyo', 'Australia/Sydney', 'Etc/GMT+5']
    if bad or len(files) < 300 or any(n not in files for n in need):
        sys.exit(f'build_tzdata: {len(files)} files, not TZif: {bad[:5]}, missing: {[n for n in need if n not in files]}')
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        folders = sorted({'/'.join(n.split('/')[:i]) for n in files for i in range(1, n.count('/') + 1)})
        for name in sorted([*files, *folders]):
            info = tarfile.TarInfo(name)
            info.mtime, info.uid, info.gid, info.uname, info.gname = 0, 0, 0, '', ''
            if name in files:
                info.size, info.mode = len(files[name]), 0o444
                tar.addfile(info, io.BytesIO(files[name]))
            else:
                info.type, info.mode = tarfile.DIRTYPE, 0o555
                tar.addfile(info)
    archive = buf.getvalue()
    version = re.search(rb'# version (\S+)', (vm.OUT / 'src/postgresql-19.0/src/timezone/data/tzdata.zi').read_bytes()[:200])
    (WORK / 'zoneinfo.tar').write_bytes(archive)
    (OUT / 'sdk-programs').mkdir(exist_ok=True)
    (OUT / 'sdk-programs/zoneinfo.tar').write_bytes(archive)
    sys.path.insert(0, str(ROOT / 'tools'))
    import native_pkg
    native_pkg.stage('tzdata', [OUT / 'sdk-programs/zoneinfo.tar'])
    print(f'build_tzdata: {len(files)} zones of tzdata {version[1].decode() if version else "?"}, {sum(map(len, files.values())):,} bytes; '
          f'zoneinfo.tar {len(archive):,} bytes, sha256 {hashlib.sha256(archive).hexdigest()}')


if __name__ == '__main__':
    main()
