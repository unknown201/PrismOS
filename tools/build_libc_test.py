"""Build libc-test's functional and regression tests as one native PrismOS program.

    python tools/build_libc_test.py
    cargo xtask probe-boot --service redis
    python tools/test_app_compat.py --run "run libc-test" --expect "libc-test: done" --timeout 900

Input: libc-test in out/libc-test (git://nsz.repo.hu:49100/repo/libc-test, commit 63e36e9;
not in the repository) and the SDK (cargo xtask sdk). Each test is compiled with the
SDK's compiler as upstream's Makefile would (config.mak.def), its `main` renamed and
every other symbol of its made local, and linked with libc/libc-test/runner.c, which
starts each test in a child process (docs/native-sdk.md has the runner's commands).

Left out, by name, with the reason (SKIP below): tests that need message queues or
shared libraries, and tests that exhaust memory or descriptors on purpose. A test that
does not compile or link is left out and listed in out/libc-test-build/report.txt.
"""
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
SRC = OUT / 'libc-test/src'
BUILD = OUT / 'libc-test-build'
SDK = OUT / 'sdk'
EXE = '.exe' if os.name == 'nt' else ''
CC = SDK / f'bin/x86_64-prismos-cc{EXE}'
OBJCOPY = SDK / f'bin/x86_64-prismos-objcopy{EXE}'
LD = SDK / f'bin/x86_64-prismos-ld{EXE}'
# config.mak.def's flags.
CFLAGS = ['-std=c99', '-D_POSIX_C_SOURCE=200809L', '-D_FILE_OFFSET_BITS=64', '-Wall', '-Wno-unused-function', '-Wno-missing-braces', '-Wno-unused',
          '-Wno-overflow', '-Wno-unknown-pragmas', '-fno-builtin', '-frounding-math', '-Werror=implicit-function-declaration', '-Werror=implicit-int',
          '-Werror=pointer-sign', '-Werror=pointer-arith', '-O1', f'-I{SRC / "common"}']
MSG = 'needs System V message queues'
DSO = 'needs shared libraries (dlopen)'
FILL = 'exhausts memory, address space or descriptors on purpose, or sets resource limits'
SKIP = {
    'functional/dlopen': DSO, 'functional/tls_align_dlopen': DSO, 'functional/tls_init_dlopen': DSO, 'regression/tls_get_new-dtv': DSO,
    'functional/ipc_msg': MSG,
    'regression/pthread_exit-dtor': DSO, 'regression/pthread_atfork-errno-clobber': FILL,
    # (With a shell there: many of its cases fail in musl's own wordexp, which hands the words to `sh -c 'eval ...' sh WORDS
    # REDIRECT`, so `$1`, `$2`, `$#` in the words are that shell's arguments and a syntax error is printed by the outer
    # shell. Not checked against musl on Linux. `run c-sh-check` has wordexp's ordinary cases.)
    'functional/wordexp': 'musl\'s wordexp shows the helper shell\'s own arguments as $1, $2 and $#',
    'regression/syscall-sign-extend': 'makes Linux system calls by number',
    'functional/sscanf_long': FILL, 'regression/malloc-brk-fail': FILL, 'regression/malloc-oom': FILL, 'regression/pthread_create-oom': FILL,
    'regression/setenv-oom': FILL, 'regression/rlimit-open-files': FILL,
}


def run(*args):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, cwd=ROOT)


def main():
    if not CC.is_file():
        sys.exit('build_libc_test: no out/sdk (cargo xtask sdk)')
    if not (SRC / 'common/test.h').is_file():
        sys.exit(f'build_libc_test: no libc-test in {SRC.parent}')
    shutil.rmtree(BUILD, ignore_errors=True)
    (BUILD / 'obj').mkdir(parents=True)
    report = []
    # (`<name>_dso.c` is the part of `<name>` that upstream also builds as a shared library:
    # here it is linked into the test, as upstream's static variant of the test does.)
    tests = [(d, f) for d in ('functional', 'regression') for f in sorted((SRC / d).glob('*.c')) if not f.stem.endswith('_dso')]

    def build(item):
        d, f = item
        name = f'{d}/{f.stem}'
        if name in SKIP:
            return name, None, f'left out: {SKIP[name]}'
        symbol = 'libc_test_' + re.sub(r'\W', '_', name)
        obj = BUILD / 'obj' / (symbol + '.o')
        # Compiled as `main` (a main that ends without a return gives 0: only `main` may),
        # renamed in the object.
        r = run(CC, *CFLAGS, '-c', f, '-o', obj)
        if r.returncode:
            return name, None, 'does not compile: ' + (re.findall(r'error: (.*)', r.stderr) or ['?'])[0]
        r = run(OBJCOPY, f'--redefine-sym=main={symbol}', obj)
        if r.returncode:
            return name, None, 'objcopy: ' + r.stderr.strip()[:200]
        part = f.with_name(f.stem + '_dso.c')
        if part.is_file():
            both = [obj.with_suffix('.main.o'), obj.with_suffix('.part.o')]
            obj.replace(both[0])
            r = run(CC, *CFLAGS, '-c', part, '-o', both[1])
            r = r if r.returncode else run(LD, '-r', *both, '-o', obj)
            if r.returncode:
                return name, None, 'its second part does not build: ' + r.stderr.strip()[:200]
        r = run(OBJCOPY, f'--keep-global-symbol={symbol}', obj)
        if r.returncode:
            return name, None, 'objcopy: ' + r.stderr.strip()[:200]
        return name, (symbol, obj), None

    built = []
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 4) as pool:
        for name, ok, why in pool.map(build, tests):
            if ok:
                built.append((name, *ok))
            else:
                report.append(f'{name}: {why}')
    common = []
    for f in sorted((SRC / 'common').glob('*.c')):
        # runtest.c is upstream's own runner (fork and exec); mtest.c is for the math tests.
        if f.stem in ('runtest', 'mtest'):
            continue
        obj = BUILD / 'obj' / f'common_{f.stem}.o'
        r = run(CC, *CFLAGS, '-c', f, '-o', obj)
        if r.returncode:
            sys.exit(f'build_libc_test: {f}:\n{r.stderr[-2000:]}')
        common.append(obj)

    def link(chosen):
        table = BUILD / 'table.c'
        lines = ['struct test { const char *name; int (*main)(int, char **); };']
        lines += [f'int {symbol}(int, char **);' for _, symbol, _ in chosen]
        lines.append('const struct test libc_tests[] = {')
        lines += [f'\t{{ "{name}", {symbol} }},' for name, symbol, _ in chosen]
        lines += ['};', f'const int libc_test_count = {len(chosen)};', '']
        table.write_text('\n'.join(lines), newline='\n')
        listing = BUILD / 'objects.txt'
        listing.write_text('\n'.join(str(o).replace('\\', '/') for _, _, o in chosen) + '\n', newline='\n')
        return run(CC, '-O1', '-std=gnu11', '-Wall', '-o', BUILD / 'libc-test', ROOT / 'libc/libc-test/runner.c', table, f'@{listing}', *common, '-lm', '-lpthread', '-lrt', '-lcrypt', '-lresolv', '-lutil')

    # A test that asks the linker for something the C library does not have is left out.
    for _ in range(40):
        r = link(built)
        if r.returncode == 0:
            break
        missing = {}
        for symbol, obj in re.findall(r'undefined symbol: (\S+)\n>>> referenced by \S+\n>>>\s+(\S+\.o)', r.stderr):
            missing.setdefault(Path(obj).stem, symbol)
        drop = [t for t in built if t[1] in missing]
        if not drop:
            sys.exit(f'build_libc_test: link failed:\n{r.stderr[-3000:]}')
        for name, symbol, _ in drop:
            report.append(f'{name}: does not link: no {missing[symbol]}')
        built = [t for t in built if t[1] not in missing]
    else:
        sys.exit('build_libc_test: link still failing')
    manifest = BUILD / 'libc-test.manifest.toml'
    manifest.write_text('# libc-test\'s runner (tools/build_libc_test.py): it starts each test as a child; some\n# tests write files and open sockets.\n[program]\nname = "libc-test"\nservices = ["store", "spawn", "net"]\n', newline='\n')
    r = run('cargo', 'xtask', 'sdk-add', BUILD / 'libc-test', manifest)
    if r.returncode:
        sys.exit(f'build_libc_test: sdk-add:\n{r.stdout}{r.stderr}')
    (BUILD / 'report.txt').write_text(f'{len(built)} tests built, {len(report)} left out\n' + '\n'.join(sorted(report)) + '\n', newline='\n')
    print(f'build_libc_test: {len(built)} tests in out/sdk-programs/libc-test, {len(report)} left out (out/libc-test-build/report.txt)')


if __name__ == '__main__':
    main()
