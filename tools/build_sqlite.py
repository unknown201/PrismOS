"""Build SQLite for the native-vs-POSIX benchmark (user/sqlite-bench) in the build container.

    python tools/build_sqlite.py

The build PC has no C compiler, so this copies the SQLite 3.46.0 amalgamation (from the
cargo registry's libsqlite3-sys 0.30.1, hash-pinned) and user/sqlite-bench/c/*.c to the
package build container (piper, container 127; the same one `cargo xtask cuda` uses) and
builds there with Debian's gcc:

  out/sqlite/libsqlite-native.a   freestanding objects (SQLITE_OS_OTHER + the store VFS in
                                  prism_vfs.c + bench.c) that user/sqlite-bench links
  out/sqlite/sqlite-bench         the same bench.c and SQLite, static for Linux (unix VFS),
                                  which build_python_probe.py --sqlite-bench puts in the probe

Both use one set of SQLite options, so the only difference is the layer under SQLite.
"""
import hashlib
import io
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out' / 'sqlite'
NODE = 'root@10.20.25.4'
CT = '127'
KEY = '/d/ssh/id-ai_house' if Path('/d/ssh/id-ai_house').exists() else 'D:/ssh/id-ai_house'
REGISTRY = Path.home() / '.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libsqlite3-sys-0.30.1/sqlite3'
SOURCES = {
    'sqlite3.c': 'c01235302fe80da901fb70c7622c39147e29d9f29b7f6eb746b23517f320c90d',
    'sqlite3.h': 'd088aa96aa70db50f02acc5c86eca61a5d17556e4c363b9c06079239bf7f87b1',
}
OPTIONS = ('-DSQLITE_THREADSAFE=0 -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_OMIT_DEPRECATED '
           '-DSQLITE_DQS=0 -DSQLITE_TEMP_STORE=3 -DSQLITE_OMIT_SHARED_CACHE')
# Native objects: no libc, position independent like the Rust program, no red zone (the
# kernel's trap frames), SSE but no AVX (the scheduler saves state with fxsave64).
NATIVE = ('-O2 -ffreestanding -fno-stack-protector -fPIE -mno-red-zone -mno-avx -fno-asynchronous-unwind-tables '
          '-fno-unwind-tables -ffunction-sections -fdata-sections -DSQLITE_OS_OTHER=1 -DSQLITE_OMIT_LOCALTIME')
SCRIPT = f'''set -e
cd /root/sqlite-bench
gcc {NATIVE} {OPTIONS} -I. -c sqlite3.c -o sqlite3.o
gcc {NATIVE} {OPTIONS} -I. -c prism_vfs.c -o prism_vfs.o
gcc {NATIVE} {OPTIONS} -I. -c bench.c -o bench.o
rm -f libsqlite-native.a && ar rcs libsqlite-native.a sqlite3.o prism_vfs.o bench.o
echo "undefined in the native archive:"
nm -u libsqlite-native.a | grep -v ':$' | sort -u | tr '\\n' ' '; echo
gcc -O2 -static {OPTIONS} -I. bench.c bench_linux.c sqlite3.c -o sqlite-bench -lm
strip sqlite-bench
ls -l libsqlite-native.a sqlite-bench
'''


def run(cmd, **kw):
    print('+', cmd if isinstance(cmd, str) else ' '.join(cmd), flush=True)
    return subprocess.run(cmd, check=True, **kw)


def main():
    files = {}
    for name, digest in SOURCES.items():
        data = (REGISTRY / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            sys.exit(f'{name}: unexpected content (want SQLite 3.46.0 from libsqlite3-sys 0.30.1)')
        files[name] = data
    for c in (ROOT / 'user/sqlite-bench/c').glob('*.c'):
        files[c.name] = c.read_bytes()
    files['build.sh'] = SCRIPT.encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as tar:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo('sqlite-bench/' + name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'src.tar').write_bytes(buf.getvalue())
    ssh = ['ssh', '-o', 'BatchMode=yes', '-i', KEY, NODE]
    run(['scp', '-q', '-o', 'BatchMode=yes', '-i', KEY, str(OUT / 'src.tar'), f'{NODE}:/root/sqlite-src.tar'])
    run(ssh + [f"set -e; pct push {CT} /root/sqlite-src.tar /root/sqlite-src.tar; "
               f"pct exec {CT} -- sh -c 'cd /root && rm -rf sqlite-bench && tar --no-same-owner -xf sqlite-src.tar && sh sqlite-bench/build.sh'; "
               f"mkdir -p /root/sqlite-out; for f in libsqlite-native.a sqlite-bench; do pct pull {CT} /root/sqlite-bench/$f /root/sqlite-out/$f; done"])
    for f in ('libsqlite-native.a', 'sqlite-bench'):
        run(['scp', '-q', '-o', 'BatchMode=yes', '-i', KEY, f'{NODE}:/root/sqlite-out/{f}', str(OUT / f)])
    print(f'Built {OUT / "libsqlite-native.a"} and {OUT / "sqlite-bench"}')


if __name__ == '__main__':
    main()
