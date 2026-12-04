"""Build the C++ runtime for native PrismOS programs (the native-node proposal, C++
runtime): libunwind, libc++abi and libc++ from the verified LLVM source, static, with
exceptions, RTTI and threads, against musl.

    python -I tools/unpack_llvm_src.py
    python tools/build_musl.py && python tools/build_compiler_rt.py && cargo xtask sdk
    python tools/build_cxx.py [--clean] [--jobs N]
    cargo xtask sdk                      (again: the sysroot's new files into out/sdk)

LLVM's own "runtimes" build, driven by CMake and Ninja with the SDK's toolchain file and
compiler wrappers (out/sdk). Output, installed into out/sysroot: include/c++/v1,
lib/libc++.a, lib/libc++abi.a, lib/libunwind.a. CMake and Ninja: on the path, else the
ones Visual Studio 2022 brings.

LLVM's own shared-library builds are off; the script links `lib/libc++.so` itself from
the three archives (position-independent code), when the sysroot has `libc.so`.

What is off, and why: LLVM's shared-library targets, the tests and benchmarks, the
time-zone database (no tzdata on the system), and the experimental library.
"""
import argparse
import glob
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
SRC = OUT / 'llvm-src'
BUILD = OUT / 'cxx-build'
SDK = OUT / 'sdk'
SYSROOT = OUT / 'sysroot'
EXE = '.exe' if os.name == 'nt' else ''

OPTIONS = {
    'CMAKE_BUILD_TYPE': 'Release',
    'LLVM_ENABLE_RUNTIMES': 'libunwind;libcxxabi;libcxx',
    'LLVM_INCLUDE_TESTS': 'OFF',
    'LLVM_INCLUDE_DOCS': 'OFF',
    # CMake's checks link real programs against the sysroot's C library (a check that only
    # compiled would find every function it asks about). A C++ program cannot be linked
    # before this library exists: that one test is skipped.
    'CMAKE_CXX_COMPILER_WORKS': 'ON',
    # musl has no __cxa_thread_atexit_impl: libc++abi keeps the list of thread_local
    # destructors itself.
    'LIBCXXABI_HAS_CXA_THREAD_ATEXIT_IMPL': 'OFF',
    'CMAKE_POSITION_INDEPENDENT_CODE': 'ON',
    'LIBUNWIND_ENABLE_SHARED': 'OFF',
    'LIBUNWIND_USE_COMPILER_RT': 'ON',
    'LIBUNWIND_IS_BAREMETAL': 'OFF',
    'LIBUNWIND_INCLUDE_TESTS': 'OFF',
    'LIBCXXABI_ENABLE_SHARED': 'OFF',
    'LIBCXXABI_USE_COMPILER_RT': 'ON',
    'LIBCXXABI_USE_LLVM_UNWINDER': 'ON',
    'LIBCXXABI_ENABLE_STATIC_UNWINDER': 'OFF',
    'LIBCXXABI_INCLUDE_TESTS': 'OFF',
    'LIBCXXABI_HAS_PTHREAD_API': 'ON',
    'LIBCXX_ENABLE_SHARED': 'OFF',
    'LIBCXX_USE_COMPILER_RT': 'ON',
    'LIBCXX_HAS_MUSL_LIBC': 'ON',
    'LIBCXX_HAS_PTHREAD_API': 'ON',
    'LIBCXX_CXX_ABI': 'libcxxabi',
    'LIBCXX_ENABLE_STATIC_ABI_LIBRARY': 'OFF',
    'LIBCXX_INCLUDE_TESTS': 'OFF',
    'LIBCXX_INCLUDE_BENCHMARKS': 'OFF',
    'LIBCXX_ENABLE_TIME_ZONE_DATABASE': 'OFF',
    'LIBCXX_ENABLE_EXPERIMENTAL_LIBRARY': 'OFF',
    'LIBCXX_INSTALL_MODULES': 'OFF',
}


# Changes to the unpacked source, applied before the build, each once: (file under
# out/llvm-src, a whole line there, the line it becomes).
PATCHES = [
    # The POSIX locale interface as glibc and musl have it is filed under Linux; PrismOS
    # has musl and is not Linux (`__linux__` is not defined: no Linux system calls).
    ('libcxx/include/__locale_dir/locale_base_api.h', '#  elif defined(__linux__)', '#  elif defined(__linux__) || defined(__prismos__)'),
    # thread_local destructors: libc++abi's own list of them (musl has no
    # __cxa_thread_atexit_impl), which upstream builds for Linux and Fuchsia only.
    ('libcxxabi/src/cxa_thread_atexit.cpp', '#if defined(__linux__) || defined(__Fuchsia__)', '#if defined(__linux__) || defined(__Fuchsia__) || defined(__prismos__)'),
]


def patch():
    for name, old, new in PATCHES:
        path = SRC / name
        lines = path.read_text(encoding='utf-8').split('\n')
        if new in lines:
            continue
        if lines.count(old) != 1:
            sys.exit(f'build_cxx: {name} is not as the patch expects ({old!r})')
        lines[lines.index(old)] = new
        path.write_text('\n'.join(lines), encoding='utf-8', newline='\n')
        print(f'build_cxx: patched {name}')


def tool(name):
    found = shutil.which(name)
    if not found:
        sub = 'CMake\\bin' if name == 'cmake' else 'Ninja'
        pattern = 'C:\\Program Files\\Microsoft Visual Studio\\2022\\*\\Common7\\IDE\\CommonExtensions\\Microsoft\\CMake\\' + sub + '\\' + name + '.exe'
        found = next(iter(glob.glob(pattern)), None)
    if not found:
        sys.exit(f'build_cxx: no {name}')
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--jobs', type=int, default=os.cpu_count() or 4)
    parser.add_argument('--clean', action='store_true')
    options = parser.parse_args()
    for needed, how in ((SRC / 'runtimes/CMakeLists.txt', 'python -I tools/unpack_llvm_src.py'), (SDK / f'bin/x86_64-prismos-c++{EXE}', 'cargo xtask sdk'),
                        (SYSROOT / 'lib/libclang_rt.builtins.a', 'python tools/build_compiler_rt.py')):
        if not needed.is_file():
            sys.exit(f'build_cxx: no {needed} ({how})')
    if options.clean and BUILD.exists():
        shutil.rmtree(BUILD)
    patch()
    cmake, ninja = tool('cmake'), tool('ninja')
    env = dict(os.environ, PRISM_CC_BOOTSTRAP='1')
    defines = [f'-D{k}={v}' for k, v in OPTIONS.items()]
    defines += [f'-DCMAKE_MAKE_PROGRAM={ninja}', f'-DCMAKE_TOOLCHAIN_FILE={SDK / "share/cmake/prismos.cmake"}', f'-DCMAKE_INSTALL_PREFIX={SYSROOT.as_posix()}']
    steps = [[cmake, '-G', 'Ninja', '-S', str(SRC / 'runtimes'), '-B', str(BUILD), *defines],
             [cmake, '--build', str(BUILD), '-j', str(options.jobs)],
             [cmake, '--install', str(BUILD)]]
    for step in steps:
        print('build_cxx:', ' '.join(step[:6]), '...', flush=True)
        r = subprocess.run(step, env=env, cwd=ROOT)
        if r.returncode:
            sys.exit(f'build_cxx: failed ({r.returncode})')
    # The same three libraries as one shared object, for dynamically linked C++ programs
    # and C++ shared libraries (the proposal's "Dynamic linking"): the archives hold
    # position-independent code (CMAKE_POSITION_INDEPENDENT_CODE), so they are linked whole.
    if (SYSROOT / 'lib/libc.so').is_file() and (SDK / 'sysroot/lib/libc.so').is_file():
        lib = SYSROOT / 'lib'
        step = [SDK / f'bin/x86_64-prismos-c++{EXE}', '-shared', '-o', lib / 'libc++.so', '-Wl,-soname,libc++.so', '-Wl,--whole-archive',
                lib / 'libc++.a', lib / 'libc++abi.a', lib / 'libunwind.a', '-Wl,--no-whole-archive']
        print('build_cxx: linking libc++.so', flush=True)
        r = subprocess.run([str(a) for a in step], env=env, cwd=ROOT)
        if r.returncode:
            sys.exit(f'build_cxx: libc++.so did not link ({r.returncode})')
    print(f'build_cxx: installed into {SYSROOT} (cargo xtask sdk copies it to out/sdk)')


if __name__ == '__main__':
    main()
