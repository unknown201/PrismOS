"""Build the dynamic-linking checks with the SDK (docs/proposals/2026-11-29-native-node.md,
"Dynamic linking") and stage them for `cargo xtask probe-boot`:

    python tools/build_musl.py && cargo xtask sdk && python tools/build_dyn_check.py
    cargo xtask probe-boot --service redis
    python tools/test_app_compat.py --run "run dyn-check" --run "run dyn-cxx-check" --run "run sdk-dyn-cmake-check" --run "run dyn-fork-check" --expect " OK"

dyn-check (C): libdynpart.so linked in, dyn-plugin.so loaded with dlopen, dyn-textrel.so
(a library with text relocations, which must not load). dyn-cxx-check (C++): libdyncxx.so,
exceptions across the boundary. sdk-dyn-cmake-check: tools/sdk/dyncmake, a CMake project
with a shared library. Shared objects are staged beside the programs (`cargo xtask
sdk-add <name>.so`): on a volume they are installed objects, which procd maps.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT / 'out/sdk'
BUILD = ROOT / 'out/dyn-check'
SRC = ROOT / 'tools/sdk/dyn'
EXE = '.exe' if os.name == 'nt' else ''
sys.path.insert(0, str(ROOT / 'tools'))
from build_sdk_check import tool  # noqa: E402  (cmake and ninja of the build PC)


def run(*args):
    return subprocess.run([str(a) for a in args], check=True, cwd=ROOT, capture_output=True, text=True).stdout


def main():
    if not (SDK / 'sysroot/lib/libc.so').is_file():
        sys.exit('build_dyn_check: no shared C library in the SDK (python tools/build_musl.py, then cargo xtask sdk)')
    shutil.rmtree(BUILD, ignore_errors=True)
    BUILD.mkdir(parents=True)
    cc, cxx = SDK / f'bin/x86_64-prismos-cc{EXE}', SDK / f'bin/x86_64-prismos-c++{EXE}'
    flags = ['-O2', '-Wall', '-Wextra', '-Werror']
    run(cc, *flags, '-fPIC', '-shared', '-o', BUILD / 'libdynpart.so', SRC / 'part.c')
    run(cc, *flags, '-fPIC', '-shared', '-o', BUILD / 'dyn-plugin.so', SRC / 'plugin.c', f'-L{BUILD}', '-ldynpart')
    run(cc, *flags, '-o', BUILD / 'dyn-check', SRC / 'main.c', f'-L{BUILD}', '-ldynpart')
    staged = ['libdynpart.so', 'dyn-plugin.so', 'dyn-check']
    run(cc, *flags, '-o', BUILD / 'dyn-fork-check', SRC / 'forkmain.c', f'-L{BUILD}', '-ldynpart')
    # A library whose text needs relocating: compiled by clang itself, without the
    # wrapper's position-independent code, and linked with the text left writable.
    llvm = Path((SDK / 'llvm.txt').read_text().strip())
    obj = BUILD / 'textrel.o'
    run(llvm / f'clang{EXE}', '--target=x86_64-unknown-none-elf', '-O1', '-fno-pic', '-mcmodel=large', '-c', SRC / 'textrel.c', '-o', obj)
    run(llvm / f'ld.lld{EXE}', '-shared', '-z', 'notext', '-z', 'max-page-size=0x1000', '--build-id=none', '-o', BUILD / 'dyn-textrel.so', obj)
    assert 'TEXTREL' in run(llvm / f'llvm-readelf{EXE}', '-d', BUILD / 'dyn-textrel.so'), 'dyn-textrel.so has no text relocations'
    staged.append('dyn-textrel.so')
    if (SDK / 'sysroot/lib/libc++.a').is_file():
        run(cxx, '-std=c++20', *flags, '-fPIC', '-shared', '-o', BUILD / 'libdyncxx.so', SRC / 'cxxpart.cpp')
        run(cxx, '-std=c++20', *flags, '-o', BUILD / 'dyn-cxx-check', SRC / 'cxxmain.cpp', f'-L{BUILD}', '-ldyncxx')
        staged += ['libdyncxx.so', 'dyn-cxx-check']
        # With a shared C++ runtime: a C++ library a C program loads, and the runtime.
        if (SDK / 'sysroot/lib/libc++.so').is_file():
            run(cxx, '-std=c++20', *flags, '-fPIC', '-shared', '-o', BUILD / 'dyn-cxxplug.so', SRC / 'cxxplug.cpp')
            shutil.copyfile(SDK / 'sysroot/lib/libc++.so', BUILD / 'libc++.so')
            staged += ['dyn-cxxplug.so', 'libc++.so']
    cmake, ninja = tool('cmake'), tool('ninja')
    cm = BUILD / 'cmake'
    run(cmake, '-G', 'Ninja', f'-DCMAKE_MAKE_PROGRAM={ninja}', f'-DCMAKE_TOOLCHAIN_FILE={SDK / "share/cmake/prismos.cmake"}', '-DCMAKE_BUILD_TYPE=Release', '-S', ROOT / 'tools/sdk/dyncmake', '-B', cm)
    run(cmake, '--build', cm)
    for name in ('libdyncm.so', 'sdk-dyn-cmake-check'):
        shutil.copyfile(cm / name, BUILD / name)
        staged.append(name)
    for name in staged:
        run('cargo', 'xtask', 'sdk-add', BUILD / name)
    # (With a manifest of its own: it needs `spawn` to fork.)
    run('cargo', 'xtask', 'sdk-add', BUILD / 'dyn-fork-check', SRC / 'dyn-fork-check.manifest.toml')
    print(f'build_dyn_check: {", ".join(staged)} staged in out/sdk-programs')


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as e:
        sys.exit(f'build_dyn_check: failed: {" ".join(map(str, e.cmd))}\n{e.stdout}\n{e.stderr}')
