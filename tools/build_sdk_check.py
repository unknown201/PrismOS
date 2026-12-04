"""Build the SDK's own check programs (docs/native-sdk.md) and stage them for a test volume.

    python tools/build_musl.py && cargo xtask sdk
    python tools/build_sdk_check.py
    cargo xtask build && cargo xtask probe-boot --service redis
    python tools/test_app_compat.py --run "run sdk-cmake-check a b" --run "run sdk-pkg-check" --expect " OK"

sdk-rt-check (with compiler-rt's builtins in the sysroot): 128-bit division, long double,
complex division, compiled by x86_64-prismos-cc. sdk-cmake-check: tools/sdk/check built by CMake and Ninja with the SDK's toolchain file,
its library installed into the SDK's sysroot. sdk-pkg-check: a program compiled by
x86_64-prismos-cc with the flags x86_64-prismos-pkg-config gives for that library.
CMake and Ninja: on the path, else the ones Visual Studio 2022 brings.
"""
import glob
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT / 'out/sdk'
BUILD = ROOT / 'out/sdk-check'
EXE = '.exe' if os.name == 'nt' else ''


def tool(name):
    found = shutil.which(name)
    if not found:
        pattern = rf'C:\Program Files\Microsoft Visual Studio\2022\*\Common7\IDE\CommonExtensions\Microsoft\CMake\{"CMake" + os.sep + "bin" if name == "cmake" else "Ninja"}\{name}.exe'
        found = next(iter(glob.glob(pattern)), None)
    if not found:
        sys.exit(f'build_sdk_check: no {name}')
    return found


def run(*args):
    print('build_sdk_check:', ' '.join(str(a) for a in args), flush=True)
    return subprocess.run([str(a) for a in args], check=True, cwd=ROOT, capture_output=True, text=True).stdout


def main():
    if not (SDK / f'bin/x86_64-prismos-cc{EXE}').is_file():
        sys.exit('build_sdk_check: no out/sdk (cargo xtask sdk)')
    cmake, ninja = tool('cmake'), tool('ninja')
    shutil.rmtree(BUILD, ignore_errors=True)
    run(cmake, '-G', 'Ninja', f'-DCMAKE_MAKE_PROGRAM={ninja}', f'-DCMAKE_TOOLCHAIN_FILE={SDK / "share/cmake/prismos.cmake"}', '-DCMAKE_BUILD_TYPE=Release', '-S', ROOT / 'tools/sdk/check', '-B', BUILD)
    run(cmake, '--build', BUILD)
    run(cmake, '--install', BUILD)
    pkg = SDK / f'bin/x86_64-prismos-pkg-config{EXE}'
    assert run(pkg, '--modversion', 'sdkpart').strip() == '1.2.3'
    assert subprocess.run([str(pkg), '--exists', 'no-such-package']).returncode == 1
    flags = run(pkg, '--cflags', '--libs', 'sdkpart').split()
    assert '-DSDKPART=1' in flags and '-lsdkpart' in flags and '-lm' in flags and all((SDK / 'sysroot').as_posix() in f for f in flags if f[:2] in ('-I', '-L')), flags
    run(SDK / f'bin/x86_64-prismos-cc{EXE}', '-O2', '-Wall', '-Werror', '-o', BUILD / 'sdk-pkg-check', ROOT / 'tools/sdk/check/use.c', *flags)
    names = ['sdk-cmake-check', 'sdk-pkg-check']
    # The compiler's helper functions, when compiler-rt's builtins are in the sysroot
    # (python tools/build_compiler_rt.py, then cargo xtask sdk).
    if (SDK / 'sysroot/lib/libclang_rt.builtins.a').is_file():
        run(SDK / f'bin/x86_64-prismos-cc{EXE}', '-O1', '-Wall', '-Werror', '-DQHI=0x10c6fULL', '-DQLO=0x45449cb59c68de59ULL', '-DREM=265454ULL',
            '-o', BUILD / 'sdk-rt-check', ROOT / 'tools/sdk/check/rt.c', '-lm')
        names.append('sdk-rt-check')
    # The C++ runtime, when it is in the sysroot (python tools/build_cxx.py, cargo xtask sdk).
    if (SDK / 'sysroot/lib/libc++.a').is_file():
        run(SDK / f'bin/x86_64-prismos-c++{EXE}', '-std=c++20', '-O2', '-Wall', '-Werror', '-o', BUILD / 'sdk-cxx-check', ROOT / 'tools/sdk/check/cxx.cpp')
        names.append('sdk-cxx-check')
    for name in names:
        run('cargo', 'xtask', 'sdk-add', BUILD / name)
    print(f'build_sdk_check: {", ".join(names)} staged in out/sdk-programs')


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as e:
        sys.exit(f'build_sdk_check: failed:\n{e.stdout}\n{e.stderr}')
