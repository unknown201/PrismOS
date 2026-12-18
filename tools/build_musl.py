"""Build musl for native PrismOS programs (docs/proposals/2026-11-29-native-node.md, M1).

    python tools/build_musl.py [--jobs N] [--clean]

Input: musl 1.2.5 unpacked in out/musl/musl-1.2.5 (https://musl.libc.org/releases/
musl-1.2.5.tar.gz, SHA-256 a9a118bb...c75e4, signature checked with musl.pub; not in the
repository) and the PrismOS overlay in libc/musl:

  arch/syscall_arch.h           found before arch/x86_64's: a call is __prism_call
  malloc_commit.h               put in front of src/malloc/mallocng/*.c: malloc's memory is
                                backed when it is mapped
  src/<dir>/<name>.c            replaces musl's file of that name in that directory, or
                                is added to it

musl's own sources are compiled unchanged, as its Makefile would for x86_64, except the
assembly that makes Linux system calls itself (DROPPED below): the overlay or musl's
portable C takes its place. The entry point is user/prism-crt.

The same sources are compiled a second time, position-independent and with -DSHARED,
together with musl's dynamic linker (ldso/*.c) and the overlay's ldso/*.c, for the shared C
library: `cargo xtask sdk` (or build) links them with the Rust half into
out/sysroot/lib/libc.so (docs/proposals/2026-11-29-native-node.md, "Dynamic linking").

Output:
  out/sysroot/include           musl's headers (with the generated bits/alltypes.h and
                                bits/syscall.h) beside libc/include
  out/sysroot/lib/libc.a        and empty libm.a, libpthread.a, librt.a, libdl.a, ...
  out/sysroot/lib/Scrt1.o       the start of a dynamically linked program (overlay crt/Scrt1.c)
  out/musl-build/               objects and generated headers; shared-objects.txt lists
                                the shared library's objects

The compiler is the LLVM of tools/xtask/src/native_c.rs: PRISM_LLVM, else out/llvm/bin.
"""
import argparse
import concurrent.futures
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
MUSL = OUT / 'musl/musl-1.2.5'
OVERLAY = ROOT / 'libc/musl'
BUILD = OUT / 'musl-build'
SYSROOT = OUT / 'sysroot'
ARCH = 'x86_64'
# x86_64 assembly that traps to Linux: replaced by the overlay (thread) or by musl's
# portable C of the same name (signal/restore.c, process/vfork.c).
DROPPED = {'src/thread/x86_64/clone.s', 'src/thread/x86_64/__set_thread_area.s', 'src/thread/x86_64/__unmapself.s',
           'src/thread/x86_64/syscall_cp.s', 'src/signal/x86_64/restore.s', 'src/process/x86_64/vfork.s'}
# What musl's configure and Makefile give a static, position-independent x86_64 build.
CFLAGS = ['--target=x86_64-unknown-none-elf', '-std=c99', '-nostdinc', '-ffreestanding', '-fexcess-precision=standard', '-frounding-math',
          '-fno-strict-aliasing', '-D_XOPEN_SOURCE=700', '-O2', '-fPIE', '-fno-stack-protector', '-fomit-frame-pointer',
          '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-ffunction-sections', '-fdata-sections', '-w', '-Wa,--noexecstack']
EMPTY_LIBS = ['m', 'rt', 'pthread', 'crypt', 'util', 'xnet', 'resolv', 'dl']


def llvm(tool):
    exe = tool + ('.exe' if os.name == 'nt' else '')
    for d in filter(None, [os.environ.get('PRISM_LLVM'), str(OUT / 'llvm/bin')]):
        if (Path(d) / exe).is_file():
            return str(Path(d) / exe)
    found = shutil.which(tool)
    if not found:
        sys.exit(f'build_musl: no {tool} (PRISM_LLVM, out/llvm/bin or the path)')
    return found


def generated_headers():
    """bits/alltypes.h and bits/syscall.h, as musl's Makefile makes them with sed."""
    inc = BUILD / 'include/bits'
    inc.mkdir(parents=True, exist_ok=True)
    text = (MUSL / f'arch/{ARCH}/bits/alltypes.h.in').read_text() + (MUSL / 'include/alltypes.h.in').read_text()
    out = []
    for line in text.splitlines():
        if m := re.fullmatch(r'TYPEDEF (.*) ([^ ]*);', line):
            out.append(f'#if defined(__NEED_{m[2]}) && !defined(__DEFINED_{m[2]})\ntypedef {m[1]} {m[2]};\n#define __DEFINED_{m[2]}\n#endif\n')
        elif m := re.fullmatch(r'(STRUCT|UNION) * ([^ ]*) (.*);', line):
            kind = m[1].lower()
            out.append(f'#if defined(__NEED_{kind}_{m[2]}) && !defined(__DEFINED_{kind}_{m[2]})\n{kind} {m[2]} {m[3]};\n#define __DEFINED_{kind}_{m[2]}\n#endif\n')
        else:
            out.append(line)
    write_if_changed(inc / 'alltypes.h', '\n'.join(out) + '\n')
    numbers = (MUSL / f'arch/{ARCH}/bits/syscall.h.in').read_text()
    write_if_changed(inc / 'syscall.h', numbers + ''.join(l.replace('__NR_', 'SYS_') + '\n' for l in numbers.splitlines() if '__NR_' in l))
    (BUILD / 'src/internal').mkdir(parents=True, exist_ok=True)
    write_if_changed(BUILD / 'src/internal/version.h', f'#define VERSION "{(MUSL / "VERSION").read_text().strip()}-prismos"\n')


def write_if_changed(path, text):
    if not path.exists() or path.read_text() != text:
        path.write_text(text, newline='\n')


def sources():
    """(object name, source path) as the Makefile picks them: every src/*/*.c and
    src/malloc/mallocng/*.c, an x86_64 file replacing the portable one of its name; then
    the overlay's files replacing or joining those."""
    picked = {}
    dirs = [d for d in sorted((MUSL / 'src').iterdir()) if d.is_dir()] + [MUSL / 'src/malloc/mallocng']
    for d in dirs:
        rel = d.relative_to(MUSL).as_posix()
        for f in sorted(d.glob('*.c')):
            picked[f'{rel}/{f.stem}'] = f
        for f in sorted((d / ARCH).glob('*.[csS]')) if (d / ARCH).is_dir() else []:
            if f.relative_to(MUSL).as_posix() not in DROPPED:
                picked[f'{rel}/{f.stem}'] = f
    for f in sorted((OVERLAY / 'src').rglob('*.c')):
        picked[f.relative_to(OVERLAY).with_suffix('').as_posix()] = f
    return picked


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--jobs', type=int, default=os.cpu_count() or 4)
    parser.add_argument('--clean', action='store_true')
    options = parser.parse_args()
    if not (MUSL / 'VERSION').is_file() or (MUSL / 'VERSION').read_text().strip() != '1.2.5':
        sys.exit(f'build_musl: {MUSL} is not musl 1.2.5 (unpack musl-1.2.5.tar.gz there)')
    if options.clean and BUILD.exists():
        shutil.rmtree(BUILD)
    clang, ar = llvm('clang'), llvm('llvm-ar')
    generated_headers()
    includes = [OVERLAY / 'arch', MUSL / f'arch/{ARCH}', MUSL / 'arch/generic', BUILD / 'src/internal', MUSL / 'src/include', MUSL / 'src/internal', BUILD / 'include', MUSL / 'include']
    flags = CFLAGS + [f'-I{p}' for p in includes]
    # Everything is compiled again when the flags, the overlay's header or the compiler change.
    stamp = hashlib.sha256((' '.join(flags) + (OVERLAY / 'arch/syscall_arch.h').read_text() + (OVERLAY / 'malloc_commit.h').read_text() + clang).encode()).hexdigest()
    stamp_file = BUILD / 'flags.sha256'
    fresh = stamp_file.exists() and stamp_file.read_text() == stamp

    def compile_one(item):
        name, src, shared = item
        obj = BUILD / ('obj-shared' if shared else 'obj') / (name + '.o')
        if fresh and obj.exists() and obj.stat().st_mtime >= src.stat().st_mtime:
            return obj, None
        obj.parent.mkdir(parents=True, exist_ok=True)
        # memcpy and friends must not be compiled into calls of themselves.
        extra = ['-fno-builtin'] if name.startswith('src/string/mem') else []
        # malloc's own mappings are backed when they are made (the header says why).
        if name.startswith('src/malloc/mallocng/'):
            extra += ['-include', str(OVERLAY / 'malloc_commit.h')]
        how = [f for f in flags if f != '-fPIE'] + ['-fPIC', '-DSHARED'] if shared else flags
        r = subprocess.run([clang, *how, *extra, '-c', str(src), '-o', str(obj)], capture_output=True, text=True)
        return obj, (None if r.returncode == 0 else f'{src}:\n{r.stderr[-3000:]}')

    static = sorted(sources().items())
    # The shared library: the same, and the dynamic linker.
    linker = {f'ldso/{f.stem}': f for d in (MUSL / 'ldso', OVERLAY / 'ldso') for f in sorted(d.glob('*.c'))}
    items = [(n, f, False) for n, f in static] + [(n, f, True) for n, f in sorted({**dict(static), **linker}.items())]
    objects, shared_objects, errors = [], [], []
    with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
        for (_, _, shared), (obj, error) in zip(items, pool.map(compile_one, items)):
            (shared_objects if shared else objects).append(obj)
            if error:
                errors.append(error)
    if errors:
        print('\n'.join(errors[:5]))
        sys.exit(f'build_musl: {len(errors)} of {len(items)} files did not compile')
    stamp_file.write_text(stamp)

    lib = SYSROOT / 'lib'
    lib.mkdir(parents=True, exist_ok=True)
    (lib / 'libc.a').unlink(missing_ok=True)
    listing = BUILD / 'objects.txt'
    listing.write_text('\n'.join(str(o).replace('\\', '/') for o in objects) + '\n')
    subprocess.run([ar, 'rcs', str(lib / 'libc.a'), f'@{listing}'], check=True)
    (BUILD / 'shared-objects.txt').write_text('\n'.join(str(o).replace('\\', '/') for o in shared_objects) + '\n')
    r = subprocess.run([clang, *[f for f in flags if f != '-fPIE'], '-fPIC', '-c', str(OVERLAY / 'crt/Scrt1.c'), '-o', str(lib / 'Scrt1.o')], capture_output=True, text=True)
    if r.returncode:
        sys.exit(f'build_musl: Scrt1.o:\n{r.stderr[-3000:]}')
    shutil.copyfile(MUSL / 'dynamic.list', BUILD / 'dynamic.list')
    for name in EMPTY_LIBS:
        (lib / f'lib{name}.a').unlink(missing_ok=True)
        subprocess.run([ar, 'rcs', str(lib / f'lib{name}.a')], check=True)

    # The headers a program is compiled against.
    inc = SYSROOT / 'include'
    for base in (MUSL / 'arch/generic/bits', MUSL / f'arch/{ARCH}/bits', BUILD / 'include/bits'):
        (inc / 'bits').mkdir(parents=True, exist_ok=True)
        for f in base.glob('*.h'):
            shutil.copyfile(f, inc / 'bits' / f.name)
    for f in (MUSL / 'include').rglob('*.h'):
        dest = inc / f.relative_to(MUSL / 'include')
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(f, dest)
    shutil.copyfile(MUSL / 'COPYRIGHT', SYSROOT / 'COPYRIGHT.musl')
    print(f'build_musl: {len(items)} files, {lib / "libc.a"} ({(lib / "libc.a").stat().st_size // 1024} KiB), headers in {inc}')


if __name__ == '__main__':
    main()
