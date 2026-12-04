"""The SDK's proof with other people's programs: zlib and Lua built by their own build
systems, unchanged, and run in QEMU (docs/native-sdk.md, "Proof").

    cargo xtask sdk
    python tools/build_sdk_proof.py            # build and stage
    cargo xtask build && cargo xtask probe-boot --service redis
    python tools/build_sdk_proof.py --test     # run the staged programs in QEMU

Inputs, none fetched here (docs/proposals/2026-11-29-native-node.md lists where each came
from and its digest): out/src/zlib-1.3.1, out/src/lua-5.4.7, GNU make as out/tools/make.exe
(or `make` on the path), a POSIX shell (Git's), CMake and Ninja (on the path or Visual
Studio's).

Built in out/sdk-proof, each from a fresh copy of its source:
  zlib-configure   ./configure --static, make, make install into a staging folder
  zlib-cmake       CMake and Ninja with the SDK's toolchain file, install into another
  lua              make posix
Staged for the test volumes: zlib-example and zlib-minigzip (configure), zlib-cm-example
(CMake, linked with its static library), lua and luac.
"""
import glob
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
SDK = OUT / 'sdk'
SRC = OUT / 'src'
BUILD = OUT / 'sdk-proof'
EXE = '.exe' if os.name == 'nt' else ''
TOOLS = {n: f'x86_64-prismos-{n}' for n in ('cc', 'ar', 'ranlib', 'strip')}


def tool(name):
    found = shutil.which(name)
    if not found:
        pattern = rf'C:\Program Files\Microsoft Visual Studio\2022\*\Common7\IDE\CommonExtensions\Microsoft\CMake\{"CMake" + os.sep + "bin" if name == "cmake" else "Ninja"}\{name}.exe'
        found = next(iter(glob.glob(pattern)), None)
    if not found:
        sys.exit(f'build_sdk_proof: no {name}')
    return found


def find_make():
    own = OUT / f'tools/make{EXE}'
    found = str(own) if own.is_file() else shutil.which('make') or shutil.which('gmake')
    if not found:
        sys.exit('build_sdk_proof: no GNU make (out/tools/make.exe or on the path)')
    return found


def find_sh():
    found = shutil.which('sh') or next((p for p in (r'C:\Program Files\Git\usr\bin\sh.exe', r'C:\Program Files\Git\bin\sh.exe') if os.path.isfile(p)), None)
    if not found:
        sys.exit('build_sdk_proof: no POSIX shell (Git for Windows has one)')
    return found


def run(args, cwd, env=None, log=None):
    print('build_sdk_proof:', ' '.join(str(a) for a in args), f'(in {Path(cwd).relative_to(ROOT).as_posix()})', flush=True)
    r = subprocess.run([str(a) for a in args], cwd=cwd, env=env, capture_output=True, text=True, errors='replace')
    if log:
        with open(log, 'a', encoding='utf-8') as f:
            f.write(f'$ {" ".join(str(a) for a in args)}\n{r.stdout}{r.stderr}\n')
    if r.returncode:
        sys.exit(f'build_sdk_proof: failed ({r.returncode}):\n{r.stdout[-4000:]}\n{r.stderr[-4000:]}')
    return r.stdout


def fresh(name, source):
    if not (SRC / source).is_dir():
        sys.exit(f'build_sdk_proof: no out/src/{source}')
    dest = BUILD / name
    shutil.rmtree(dest, ignore_errors=True)
    shutil.copytree(SRC / source, dest)
    return dest


def build():
    if not (SDK / f'bin/x86_64-prismos-cc{EXE}').is_file():
        sys.exit('build_sdk_proof: no out/sdk (cargo xtask sdk)')
    make, sh, cmake, ninja = find_make(), find_sh(), tool('cmake'), tool('ninja')
    BUILD.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    # The SDK's tools by name, make, and the shell's own tools (sed, cp, rm) for the recipes.
    env['PATH'] = os.pathsep.join([str(SDK / 'bin'), str(Path(make).parent), str(Path(sh).parent), env['PATH']])
    env.pop('MAKEFLAGS', None)
    staged = BUILD / 'bin'
    shutil.rmtree(staged, ignore_errors=True)
    staged.mkdir()

    # zlib, its configure script and Makefile.
    z = fresh('zlib-configure', 'zlib-1.3.1')
    log = BUILD / 'zlib-configure.log'
    log.unlink(missing_ok=True)
    zenv = dict(env, CC=TOOLS['cc'], AR=TOOLS['ar'], RANLIB=TOOLS['ranlib'], CHOST='x86_64-elf', CFLAGS='-O2')
    run([sh, './configure', '--static', '--prefix=/usr'], z, zenv, log)
    run([make, 'static'], z, zenv, log)
    stage = BUILD / 'zlib-configure-stage'
    shutil.rmtree(stage, ignore_errors=True)
    run([make, 'install', f'DESTDIR={stage.as_posix()}'], z, zenv, log)
    for f in ('usr/lib/libz.a', 'usr/include/zlib.h', 'usr/include/zconf.h', 'usr/lib/pkgconfig/zlib.pc'):
        assert (stage / f).is_file(), f'zlib (configure) did not install {f}'
    shutil.copy(z / 'example', staged / 'zlib-example')
    shutil.copy(z / 'minigzip', staged / 'zlib-minigzip')

    # zlib, its CMake project.
    zc = fresh('zlib-cmake', 'zlib-1.3.1')
    log = BUILD / 'zlib-cmake.log'
    log.unlink(missing_ok=True)
    stage = BUILD / 'zlib-cmake-stage'
    shutil.rmtree(stage, ignore_errors=True)
    run([cmake, '-G', 'Ninja', f'-DCMAKE_MAKE_PROGRAM={ninja}', f'-DCMAKE_TOOLCHAIN_FILE={SDK / "share/cmake/prismos.cmake"}', '-DCMAKE_BUILD_TYPE=Release',
         f'-DCMAKE_INSTALL_PREFIX={stage.as_posix()}', '-S', zc, '-B', zc / 'build'], zc, env, log)
    run([cmake, '--build', zc / 'build'], zc, env, log)
    run([cmake, '--install', zc / 'build'], zc, env, log)
    for f in ('lib/libz.a', 'include/zlib.h', 'include/zconf.h', 'share/pkgconfig/zlib.pc'):
        assert (stage / f).is_file(), f'zlib (CMake) did not install {f}'
    # Its own example program is linked with its shared library; the same source against
    # the static library it installed is the program for the test volume.
    run([SDK / f'bin/x86_64-prismos-cc{EXE}', '-O2', '-o', staged / 'zlib-cm-example', zc / 'test/example.c', f'-I{stage / "include"}', f'-L{stage / "lib"}', '-l:libz.a'], zc, env, log)

    # Lua, its Makefile.
    lua = fresh('lua', 'lua-5.4.7')
    log = BUILD / 'lua.log'
    log.unlink(missing_ok=True)
    run([make, 'posix', f'CC={TOOLS["cc"]} -std=gnu99', f'AR={TOOLS["ar"]} rcu', f'RANLIB={TOOLS["ranlib"]}'], lua, env, log)
    shutil.copy(lua / 'src/lua', staged / 'lua')
    shutil.copy(lua / 'src/luac', staged / 'luac')

    for name in sorted(p.name for p in staged.iterdir()):
        run(['cargo', 'xtask', 'sdk-add', staged / name], ROOT)
    print('build_sdk_proof: zlib-example, zlib-minigzip, zlib-cm-example, lua, luac staged in out/sdk-programs')


def lua_commands():
    """Console commands that write tools/sdk/proof/check.lua into the store with Lua itself
    and run it. A console word has no spaces and a command line is short, so the script
    goes over in pieces, spaces as dollar signs, inside long strings (the script's own
    escapes reach the file untouched). Each command prints the text the test waits for,
    which no command contains as typed."""
    lines = [l.strip() for l in (ROOT / 'tools/sdk/proof/check.lua').read_text(encoding='utf-8').splitlines()]
    code = '\n'.join(l for l in lines if l and not l.startswith('--')) + '\n'
    assert '$' not in code and '@' not in code and ']==]' not in code
    code = code.replace(' ', '$').replace('\n', '@')
    said = "print((([[lua#proof#ok#piece]]):upper():gsub([[#]],'\\32')))"
    commands = []
    for at in range(0, len(code), 100):
        mode = 'w' if at == 0 else 'a'
        commands.append(f"run lua -e f=io.open([[check.lua]],[[{mode}]])f:write((([==[{code[at:at + 100]}]==]):gsub([[%$]],'\\32'):gsub([[@]],'\\n')))f:close(){said}")
    return commands + ['run lua check.lua one two']


def test():
    same = 'inflate with dictionary: hello, hello!'
    sets = [('zlib built by configure and by CMake', ['run zlib-example', 'run zlib-cm-example'], same),
            ('Lua runs tools/sdk/proof/check.lua', lua_commands(), 'LUA PROOF OK')]
    failed = 0
    for what, commands, expect in sets:
        args = [sys.executable, str(ROOT / 'tools/test_app_compat.py'), '--expect', expect, '--timeout', '120']
        for c in commands:
            args += ['--run', c]
        r = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, errors='replace')
        print(f'build_sdk_proof: {"PASS" if r.returncode == 0 else "FAIL"}  {what} ({len(commands)} commands)', flush=True)
        if r.returncode:
            failed += 1
            print(r.stdout[-3000:], r.stderr[-1000:])
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    test() if '--test' in sys.argv[1:] else build()
