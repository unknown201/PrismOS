"""Build compiler-rt's builtins for native PrismOS programs (the native-node proposal, C++
runtime): the compiler's helper functions for C and C++ (128-bit integers, `long double`,
complex arithmetic, conversions), with the calling convention compiled C uses.

    python -I tools/unpack_llvm_src.py      (once: the verified LLVM source, in part)
    python tools/build_compiler_rt.py [--jobs N] [--clean]

Input: out/llvm-src/compiler-rt/lib/builtins. What is compiled is what the upstream
CMakeLists gives x86_64 on an ELF system: every generic C file, with an x86_64 file
replacing the generic one of its name, less the files SKIPPED below. Output:
out/sysroot/lib/libclang_rt.builtins.a, which `cargo xtask sdk` copies and the compiler
wrapper links. The Rust half (libprism_crt.a) has helpers of the same names for its own,
soft-float, code; `cargo xtask` keeps those to itself (tools/xtask/src/native_c.rs).
"""
import argparse
import concurrent.futures
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
SRC = OUT / 'llvm-src/compiler-rt/lib/builtins'
BUILD = OUT / 'compiler-rt-build'
SYSROOT = OUT / 'sysroot'
# Not for this target: other systems' files, the GCC unwinder's personality (C++ here uses
# libc++abi's), start files (the entry point is user/prism-crt), executable stacks and
# trampolines (W^X), and emulated thread-local storage (the target has the real thing).
SKIPPED = {'apple_versioning', 'os_version_check', 'gcc_personality_v0', 'crtbegin', 'crtend', 'clear_cache', 'enable_execute_stack',
           'eprintf', 'trampoline_setup', 'emutls'}
CFLAGS = ['--target=x86_64-unknown-none-elf', '-std=c11', '-nostdlibinc', '-fPIE', '-O2', '-fno-builtin', '-fvisibility=hidden',
          '-fomit-frame-pointer', '-fno-stack-protector', '-ffunction-sections', '-fdata-sections', '-w', '-DVISIBILITY_HIDDEN',
          '-DCOMPILER_RT_HAS_FLOAT16', '-Wa,--noexecstack']


def llvm(tool):
    exe = tool + ('.exe' if os.name == 'nt' else '')
    for d in filter(None, [os.environ.get('PRISM_LLVM'), str(OUT / 'llvm/bin')]):
        if (Path(d) / exe).is_file():
            return str(Path(d) / exe)
    found = shutil.which(tool)
    if not found:
        sys.exit(f'build_compiler_rt: no {tool} (PRISM_LLVM, out/llvm/bin or the path)')
    return found


def sources():
    picked = {f.stem: f for f in sorted(SRC.glob('*.c')) if f.stem not in SKIPPED}
    # cpu_model/x86.c: __cpu_model and __builtin_cpu_supports.
    if (SRC / 'cpu_model/x86.c').is_file():
        picked['cpu_model_x86'] = SRC / 'cpu_model/x86.c'
    for f in sorted((SRC / 'x86_64').glob('*.[cS]')):
        if f.stem != 'chkstk':
            picked[f.stem] = f
    return picked


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--jobs', type=int, default=os.cpu_count() or 4)
    parser.add_argument('--clean', action='store_true')
    options = parser.parse_args()
    if not (SRC / 'int_lib.h').is_file():
        sys.exit(f'build_compiler_rt: no {SRC} (python -I tools/unpack_llvm_src.py)')
    if not (SYSROOT / 'include/stdint.h').is_file():
        sys.exit('build_compiler_rt: no musl headers in out/sysroot (python tools/build_musl.py)')
    if options.clean and BUILD.exists():
        shutil.rmtree(BUILD)
    clang, ar = llvm('clang'), llvm('llvm-ar')
    flags = CFLAGS + ['-isystem', str(SYSROOT / 'include'), f'-I{SRC}']
    stamp = hashlib.sha256((' '.join(flags) + clang).encode()).hexdigest()
    stamp_file = BUILD / 'flags.sha256'
    fresh = stamp_file.exists() and stamp_file.read_text() == stamp

    def compile_one(item):
        name, src = item
        obj = BUILD / 'obj' / (name + '.o')
        if fresh and obj.exists() and obj.stat().st_mtime >= src.stat().st_mtime:
            return obj, None
        obj.parent.mkdir(parents=True, exist_ok=True)
        r = subprocess.run([clang, *flags, '-c', str(src), '-o', str(obj)], capture_output=True, text=True)
        return obj, (None if r.returncode == 0 else f'{src}:\n{r.stderr[-2000:]}')

    items = sorted(sources().items())
    objects, errors = [], []
    with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
        for obj, error in pool.map(compile_one, items):
            objects.append(obj)
            if error:
                errors.append(error)
    if errors:
        print('\n'.join(errors[:5]))
        sys.exit(f'build_compiler_rt: {len(errors)} of {len(items)} files did not compile')
    stamp_file.write_text(stamp)
    lib = SYSROOT / 'lib/libclang_rt.builtins.a'
    lib.parent.mkdir(parents=True, exist_ok=True)
    lib.unlink(missing_ok=True)
    listing = BUILD / 'objects.txt'
    listing.write_text('\n'.join(str(o).replace('\\', '/') for o in objects) + '\n')
    subprocess.run([ar, 'rcs', str(lib), f'@{listing}'], check=True)
    print(f'build_compiler_rt: {len(items)} files, {lib} ({lib.stat().st_size // 1024} KiB)')


if __name__ == '__main__':
    main()
