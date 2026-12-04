"""Build libuv for PrismOS with the SDK, and its own test suite as one native program.

    cargo xtask sdk
    python tools/build_libuv.py                  # out/libuv: libuv.a, headers, the test runner
    cargo xtask build && cargo xtask probe-boot --service redis
    python tools/test_app_compat.py --run "run uv_run_tests_a timer" --expect "ok 1" --timeout 60
    python tools/build_libuv.py --test           # the whole suite in QEMU, a report in out/libuv

Input: libuv 1.52.1 unpacked in out/src/libuv-v1.52.1 (not in the repository; the proposal
lists where it came from and its digest). The port is ports/libuv: prismos.c, the
platform file, and prismos.patch, the changes to libuv's own files. A fresh copy of the
source is patched in out/libuv/src and built with CMake and Ninja through the SDK's
toolchain file; the library and headers are installed into out/libuv/stage.

    python tools/build_libuv.py --diff           # rewrite ports/libuv/prismos.patch from out/uv-work

(--diff is for working on the port: out/uv-work is an edited copy of the source.)
"""
import glob
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
SDK = OUT / 'sdk'
PRISTINE = OUT / 'src/libuv-v1.52.1'
PORT = ROOT / 'ports/libuv'
BUILD = OUT / 'libuv'
WORK = OUT / 'uv-work'
RUNNER = 'uv_run_tests_a'
MANIFEST = ('# libuv test runner (tools/build_libuv.py): it starts each test as a child; tests\n# write files, open sockets and start helpers.\n'
            f'[program]\nname = "{RUNNER}"\nservices = ["store", "spawn", "net"]\n')


SERVICE = 'uv-tests'
SERVICE_MANIFEST = f'''# libuv test runner as a service (tools/build_libuv.py): the whole suite, on a network.
[program]
name = "{SERVICE}"
kind = "service"
singleton = true
network = "dhcp"

[[component]]
name = "{SERVICE}"
binary = "{RUNNER}"
services = ["store", "spawn", "net"]
'''


def tool(name):
    found = shutil.which(name)
    if not found:
        pattern = rf'C:\Program Files\Microsoft Visual Studio\2022\*\Common7\IDE\CommonExtensions\Microsoft\CMake\{"CMake" + os.sep + "bin" if name == "cmake" else "Ninja"}\{name}.exe'
        found = next(iter(glob.glob(pattern)), None)
    if not found:
        sys.exit(f'build_libuv: no {name}')
    return found


def run(args, cwd=ROOT, env=None):
    print('build_libuv:', ' '.join(str(a) for a in args)[:300], flush=True)
    r = subprocess.run([str(a) for a in args], cwd=cwd, env=env, capture_output=True, text=True, errors='replace')
    if r.returncode:
        sys.exit(f'build_libuv: failed ({r.returncode}):\n{r.stdout[-6000:]}\n{r.stderr[-6000:]}')
    return r.stdout


def diff():
    """ports/libuv/prismos.patch: out/uv-work against the pristine source, libuv's own files only."""
    if not WORK.is_dir():
        sys.exit('build_libuv: no out/uv-work')
    parts = []
    for path in sorted(p for p in WORK.rglob('*') if p.is_file()):
        rel = path.relative_to(WORK).as_posix()
        if rel.startswith('build/') or rel == 'src/unix/prismos.c':
            continue
        old = PRISTINE / rel
        if old.is_file() and old.read_bytes() == path.read_bytes():
            continue
        r = subprocess.run(['git', 'diff', '--no-index', '--no-color', '--', str(old) if old.is_file() else os.devnull, str(path)], capture_output=True, text=True, cwd=ROOT)
        text = r.stdout
        # Paths as `git apply -p1` wants them, whatever the two folders are called.
        text = re.sub(r'^diff --git .*$', f'diff --git a/{rel} b/{rel}', text, count=1, flags=re.M)
        text = re.sub(r'^--- .*$', f'--- a/{rel}' if old.is_file() else '--- /dev/null', text, count=1, flags=re.M)
        text = re.sub(r'^\+\+\+ .*$', f'+++ b/{rel}', text, count=1, flags=re.M)
        parts.append(text)
    (PORT / 'prismos.patch').write_text(''.join(parts), encoding='utf-8', newline='\n')
    print(f'build_libuv: ports/libuv/prismos.patch: {len(parts)} files')


def build():
    if not PRISTINE.is_dir():
        sys.exit('build_libuv: no out/src/libuv-v1.52.1')
    cmake, ninja = tool('cmake'), tool('ninja')
    src = BUILD / 'src'
    shutil.rmtree(BUILD, ignore_errors=True)
    shutil.copytree(PRISTINE, src)
    # git must not find this repository above the copy: inside one it skips, without a
    # word, every file the repository ignores, and out/ is ignored.
    run(['git', 'apply', '-p1', '--whitespace=nowarn', PORT / 'prismos.patch'], cwd=src, env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(BUILD)))
    assert 'PrismOS' in (src / 'CMakeLists.txt').read_text(encoding='utf-8'), 'the patch was not applied'
    shutil.copy(PORT / 'prismos.c', src / 'src/unix/prismos.c')
    stage = BUILD / 'stage'
    run([cmake, '-G', 'Ninja', f'-DCMAKE_MAKE_PROGRAM={ninja}', f'-DCMAKE_TOOLCHAIN_FILE={SDK / "share/cmake/prismos.cmake"}', '-DCMAKE_BUILD_TYPE=Release',
         f'-DCMAKE_INSTALL_PREFIX={stage.as_posix()}', '-S', src, '-B', BUILD / 'build'])
    run([cmake, '--build', BUILD / 'build'])
    run([cmake, '--install', BUILD / 'build'])
    assert (stage / 'lib/libuv.a').is_file() and (stage / 'include/uv.h').is_file()
    manifest = BUILD / 'runner.manifest.toml'
    manifest.write_text(MANIFEST, newline='\n')
    run(['cargo', 'xtask', 'sdk-add', BUILD / 'build' / RUNNER, manifest])
    # The same program as a service with an address of its own: the tests that listen and
    # connect need a network, which a program started at the console has not.
    (OUT / 'sdk-programs' / f'{SERVICE}.manifest.toml').write_text(SERVICE_MANIFEST, newline=chr(10))
    print(f'build_libuv: libuv.a and headers in out/libuv/stage; {RUNNER} staged in out/sdk-programs')


def test():
    """The whole suite in one boot; out/libuv/report.txt lists what did not pass."""
    log = OUT / 'app-compat-serial.log'
    r = subprocess.run([sys.executable, str(ROOT / 'tools/test_app_compat.py'), '--run', f'run {RUNNER}', '--expect', ' 450 - ', '--timeout', '3000'],
                       cwd=ROOT, capture_output=True, text=True, errors='replace')
    text = log.read_text(encoding='utf-8', errors='replace') if log.is_file() else ''
    lines = re.findall(r'^(?:prism> )?((?:not )?ok) (\d+) - (\S+)(.*)$', text, flags=re.M)
    passed = [n for res, _, n, rest in lines if res == 'ok' and '# SKIP' not in rest]
    skipped = [(n, rest.strip()) for res, _, n, rest in lines if res == 'ok' and '# SKIP' in rest]
    failed = [n for res, _, n, _ in lines if res == 'not ok']
    BUILD.mkdir(parents=True, exist_ok=True)
    report = [f'{len(lines)} tests ran: {len(passed)} passed, {len(skipped)} skipped by the test itself, {len(failed)} failed', '', 'failed:'] + failed + ['', 'skipped:'] + [f'{n} {why}' for n, why in skipped]
    (BUILD / 'report.txt').write_text('\n'.join(report) + '\n', encoding='utf-8', newline='\n')
    shutil.copy(log, BUILD / 'suite-serial.log')
    print(f'build_libuv: {report[0]} (out/libuv/report.txt; the run {"ended" if r.returncode == 0 else "did not reach its end"})')
    sys.exit(0 if r.returncode == 0 and not failed else 1)


if __name__ == '__main__':
    arg = sys.argv[1:]
    diff() if '--diff' in arg else test() if '--test' in arg else build()
