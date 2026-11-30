"""Build tools/fsbench/fsbench.c twice (docs/proposals/2026-11-29-native-node.md, "Files:
native against linuxd"):

    python tools/build_musl.py && cargo xtask sdk && python tools/build_fsbench.py
    cargo xtask build && cargo xtask probe-boot --service fsbench-linux
    python tools/test_app_compat.py --run "run fsbench /var/fsbench 2000" --run "run fsbench-linux /data 2000" --expect "fsbench: done" --timeout 300

  fsbench         native: the SDK's compiler, staged in out/sdk-programs
  fsbench-linux   a static Linux program for linuxd, in out/linux (its manifest and store
                  mount: linux/fsbench-linux)

The Linux build needs a Linux C library. None is on the build PC, but musl's source is
(out/musl/musl-1.2.5, the one build_musl.py uses): it is compiled here a third time, as
upstream means it for x86_64 Linux, with no overlay and with its own system call assembly,
into out/musl-linux. Nothing is downloaded. The compiler is the same clang for both.
"""
import concurrent.futures
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_musl as bm  # noqa: E402

ROOT = bm.ROOT
OUT = bm.OUT
LINUX = OUT / 'musl-linux'
SRC = ROOT / 'tools/fsbench/fsbench.c'
EXE = '.exe' if os.name == 'nt' else ''
# What musl's configure gives a static x86_64 Linux build with clang.
CFLAGS = ['--target=x86_64-linux-musl', '-std=c99', '-nostdinc', '-ffreestanding', '-fexcess-precision=standard', '-frounding-math',
          '-fno-strict-aliasing', '-D_XOPEN_SOURCE=700', '-O2', '-fno-pie', '-fno-stack-protector', '-fomit-frame-pointer',
          '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-ffunction-sections', '-fdata-sections', '-w', '-Wa,--noexecstack']


def linux_sources():
    """Every src/*/*.c and src/malloc/mallocng/*.c, an x86_64 file replacing the portable
    one of its name: musl's own choice, nothing dropped and nothing added."""
    picked = {}
    dirs = [d for d in sorted((bm.MUSL / 'src').iterdir()) if d.is_dir()] + [bm.MUSL / 'src/malloc/mallocng']
    for d in dirs:
        rel = d.relative_to(bm.MUSL).as_posix()
        for f in sorted(d.glob('*.c')):
            picked[f'{rel}/{f.stem}'] = f
        for f in sorted((d / bm.ARCH).glob('*.[csS]')) if (d / bm.ARCH).is_dir() else []:
            picked[f'{rel}/{f.stem}'] = f
    return picked


def linux_libc(clang, ar):
    """out/musl-linux: libc.a, crt1.o, crti.o, crtn.o for static Linux programs."""
    bm.generated_headers()
    includes = [bm.MUSL / f'arch/{bm.ARCH}', bm.MUSL / 'arch/generic', bm.BUILD / 'src/internal', bm.MUSL / 'src/include', bm.MUSL / 'src/internal', bm.BUILD / 'include', bm.MUSL / 'include']
    flags = CFLAGS + [f'-I{p}' for p in includes]

    def compile_one(item):
        name, src = item
        obj = LINUX / 'obj' / (name + '.o')
        if obj.exists() and obj.stat().st_mtime >= src.stat().st_mtime:
            return obj, None
        obj.parent.mkdir(parents=True, exist_ok=True)
        extra = ['-fno-builtin'] if name.startswith('src/string/mem') else []
        r = subprocess.run([clang, *flags, *extra, '-c', str(src), '-o', str(obj)], capture_output=True, text=True)
        return obj, (None if r.returncode == 0 else f'{src}:\n{r.stderr[-2000:]}')

    items = sorted(linux_sources().items())
    objects, errors = [], []
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 4) as pool:
        for obj, error in pool.map(compile_one, items):
            objects.append(obj)
            if error:
                errors.append(error)
    if errors:
        sys.exit('build_fsbench: musl for Linux: ' + '\n'.join(errors[:3]))
    listing = LINUX / 'objects.txt'
    listing.write_text('\n'.join(str(o).replace('\\', '/') for o in objects) + '\n')
    (LINUX / 'libc.a').unlink(missing_ok=True)
    subprocess.run([ar, 'rcs', str(LINUX / 'libc.a'), f'@{listing}'], check=True)
    for name, src in (('crt1', bm.MUSL / 'crt/crt1.c'), ('crti', bm.MUSL / f'crt/{bm.ARCH}/crti.s'), ('crtn', bm.MUSL / f'crt/{bm.ARCH}/crtn.s')):
        subprocess.run([clang, *flags, '-c', str(src), '-o', str(LINUX / f'{name}.o')], check=True)


def main():
    clang, ar = bm.llvm('clang'), bm.llvm('llvm-ar')
    lld = str(Path(clang).with_name(f'ld.lld{EXE}'))
    linux_libc(clang, ar)
    # The program: against musl's public headers only, as any Linux program.
    obj = LINUX / 'fsbench.o'
    public = ['-I' + str(p) for p in (bm.MUSL / f'arch/{bm.ARCH}', bm.MUSL / 'arch/generic', bm.BUILD / 'include', bm.MUSL / 'include')]
    subprocess.run([clang, '--target=x86_64-linux-musl', '-nostdinc', '-O2', '-fno-pie', '-fno-stack-protector', '-Wall', '-Werror', *public, '-c', str(SRC), '-o', str(obj)], check=True)
    out = OUT / 'linux/fsbench-linux'
    builtins = OUT / 'sysroot/lib/libclang_rt.builtins.a'
    subprocess.run([lld, '-static', '--image-base=0x400000', '-z', 'max-page-size=0x1000', '--gc-sections', '--build-id=none', '-o', str(out),
                    str(LINUX / 'crt1.o'), str(LINUX / 'crti.o'), str(obj), str(LINUX / 'libc.a'), *([str(builtins)] if builtins.is_file() else []), str(LINUX / 'crtn.o')], check=True)
    subprocess.run([str(Path(clang).with_name(f'llvm-strip{EXE}')), str(out)], check=True)
    # The native build, with the SDK.
    native = OUT / 'fsbench-build' / 'fsbench'
    native.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([str(OUT / f'sdk/bin/x86_64-prismos-cc{EXE}'), '-O2', '-Wall', '-Werror', '-o', str(native), str(SRC)], check=True)
    subprocess.run(['cargo', 'xtask', 'sdk-add', str(native)], check=True, cwd=ROOT, capture_output=True)
    print(f'build_fsbench: {out} ({out.stat().st_size >> 10} KiB, Linux, static) and fsbench (native) staged in out/sdk-programs')


if __name__ == '__main__':
    main()
