"""CPython for PrismOS, built with the SDK (out/sdk) from its source alone.

    python tools/build_python.py config     # out/python-work/build/pyconfig.h, by probing the SDK
    python tools/build_python.py freeze     # the helper that makes the frozen modules (run in QEMU
                                            # by tools/python_freeze.py, which fetches its output)
    python tools/build_python.py python     # the interpreter, staged with its manifest and library

The source is CPython 3.15.3 (out/src/Python-3.15.3, copied to out/python-work/src; the
download is recorded in docs/proposals/2026-11-29-native-node.md). CPython's own build is
`configure` and `make`; neither runs on the build PC here (there is no make, and the PC's
permission check refuses the configure script), so this script does their work:

- `pyconfig.h` is filled in by compile and link probes with the SDK's compiler. Which
  headers, functions, members and sizes to ask about is read out of `configure.ac` and
  `pyconfig.h.in` as lists; nothing of either file is executed. Answers that are not a
  plain "does it compile" are in FIXED below, each with its reason.
- The object lists are read out of `Makefile.pre.in`, the modules out of
  `Modules/Setup.bootstrap.in` and `Modules/Setup.stdlib.in`; every module is built in
  (a static program: PrismOS programs do not load shared modules).
- The frozen modules (Python's start-up code as C tables) are made by CPython's own
  `Programs/_freeze_module.c`, which must run the interpreter core. It is built as a
  PrismOS program and run in QEMU.
"""
import concurrent.futures
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
WORK = OUT / 'python-work'
SRC = WORK / 'src'
BUILD = WORK / 'build'
PROBE = WORK / 'probe'
BIN = BUILD / 'bin'
CC = OUT / 'sdk/bin/x86_64-prismos-cc.exe'
AR = OUT / 'sdk/bin/x86_64-prismos-ar.exe'
VERSION = '3.15'
JOBS = int(os.environ.get('PRISM_BUILD_JOBS', '8'))

# What the headers are asked to show (configure's AC_USE_SYSTEM_EXTENSIONS and its own).
SOURCE = {'_GNU_SOURCE': '1', '_ALL_SOURCE': '1', '_DARWIN_C_SOURCE': '1', '_NETBSD_SOURCE': '1', '_OPENBSD_SOURCE': '1',
          '_POSIX_PTHREAD_SEMANTICS': '1', '_TANDEM_SOURCE': '1', '__EXTENSIONS__': '1', '__BSD_VISIBLE': '1',
          '_HPUX_ALT_XOPEN_SOCKET_API': '1', '__STDC_WANT_IEC_60559_ATTRIBS_EXT__': '1', '__STDC_WANT_IEC_60559_BFP_EXT__': '1',
          '__STDC_WANT_IEC_60559_DFP_EXT__': '1', '__STDC_WANT_IEC_60559_EXT__': '1', '__STDC_WANT_IEC_60559_FUNCS_EXT__': '1',
          '__STDC_WANT_IEC_60559_TYPES_EXT__': '1', '__STDC_WANT_LIB_EXT2__': '1', '__STDC_WANT_MATH_SPEC_FUNCS__': '1',
          '_XOPEN_SOURCE': '800', '_XOPEN_SOURCE_EXTENDED': '1', '_POSIX_C_SOURCE': '200809L', '_LARGEFILE_SOURCE': '1',
          '_REENTRANT': '1', '_POSIX_THREADS': '1'}

# Settings that are not a plain probe. None = left undefined on purpose.
FIXED = {
    # What this build is.
    'WITH_PYMALLOC': '1', 'WITH_DOC_STRINGS': '1', 'WITH_DECIMAL_CONTEXTVAR': '1', 'PY_COERCE_C_LOCALE': '1',
    'PYLONG_BITS_IN_DIGIT': '30', 'PY_SUPPORT_TIER': '0', 'PY_BUILTIN_HASHLIB_HASHES': '"md5,sha1,sha2,sha3,blake2"',
    'PY_SSL_DEFAULT_CIPHERS': '1', 'ENABLE_IPV6': '1', 'RETSIGTYPE': 'void', 'STDC_HEADERS': '1',
    'PACKAGE_NAME': '"python"', 'PACKAGE_TARNAME': '"python"', 'PACKAGE_VERSION': f'"{VERSION}"',
    'PACKAGE_STRING': f'"python {VERSION}"', 'PACKAGE_BUGREPORT': '"https://github.com/python/cpython/issues/"', 'PACKAGE_URL': '""',
    # x86-64, little endian, IEEE doubles, the compiler is clang.
    'DOUBLE_IS_LITTLE_ENDIAN_IEEE754': '1', 'HAVE_GCC_ASM_FOR_X64': '1', 'HAVE_GCC_ASM_FOR_X87': '1', 'HAVE_GCC_UINT128_T': '1',
    'HAVE_BUILTIN_ATOMIC': '1', 'HAVE_STD_ATOMIC': '1', 'HAVE_COMPUTED_GOTOS': '1', 'USE_COMPUTED_GOTOS': '1',
    'HAVE_LONG_DOUBLE': '1', 'HAVE_PROTOTYPES': '1', '_Py_STACK_GROWS_DOWN': '1', '_Py_HAVE_EFFICIENT_BUILTIN_SHUFFLEVECTOR': None,
    # musl's shapes (configure finds these by running or by longer programs).
    'HAVE_GETHOSTBYNAME_R_6_ARG': '1', 'HAVE_GETHOSTBYNAME_R': '1', 'HAVE_DIRENT_D_TYPE': '1', 'HAVE_DEVICE_MACROS': '1',
    'MAJOR_IN_SYSMACROS': '1', 'HAVE_HTOLE64': '1', 'HAVE_STAT_TV_NSEC': '1', 'HAVE_WORKING_TZSET': '1', 'HAVE_TM_ZONE': '1',
    'HAVE_STRUCT_TM_TM_ZONE': '1', 'HAVE_TZNAME': '1', 'HAVE_ADDRINFO': '1', 'HAVE_SOCKADDR_STORAGE': '1', 'HAVE_SSIZE_T': '1',
    'HAVE_PTHREAD_DESTRUCTOR': '1', 'PTHREAD_KEY_T_IS_COMPATIBLE_WITH_INT': '1', 'PTHREAD_SYSTEM_SCHED_SUPPORTED': '1',
    'HAVE_ALTZONE': None, 'HAVE_USABLE_WCHAR_T': None, 'HAVE_LARGEFILE_SUPPORT': None, '_PYTHREAD_NAME_MAXLEN': '15',
    '_Py_HAVE_STRERROR_R': '1',
    '_PYTHONFRAMEWORK': '""',
    # Asked by autoconf itself or by a longer program in configure.ac, so not in its lists.
    'HAVE_DIRENT_H': '1', 'HAVE_INTTYPES_H': '1', 'HAVE_STDINT_H': '1', 'HAVE_STDIO_H': '1', 'HAVE_STDLIB_H': '1',
    'HAVE_STRING_H': '1', 'HAVE_STRINGS_H': '1', 'HAVE_EPOLL': '1', 'HAVE_MAKEDEV': '1', 'HAVE_SOCKLEN_T': '1',
    'HAVE_CLOCK_T': '1', 'HAVE___UINT128_T': '1', 'SYS_SELECT_WITH_SYS_TIME': '1',
    # musl's default thread stack is small; configure sets this for musl.
    'THREAD_STACK_SIZE': '0x100000',
    # No shared modules in a static program.
    'HAVE_DYNAMIC_LOADING': None, 'HAVE_LIBDL': None, 'HAVE_DLOPEN': None, 'Py_ENABLE_SHARED': None,
    # musl finds the first thread's stack by growing a mapping (mremap), which PrismOS's C
    # library does not have: the answer would be a stack of a few pages, and Python would
    # refuse to recurse. Without these Python assumes the usual stack size instead.
    'HAVE_PTHREAD_GETATTR_NP': None, '_Py_HAVE_PTHREAD_ATTR_GET_NP': None,
    # Linux calls by number, perf maps, reading another process's memory: not PrismOS's.
    'HAVE_GETRANDOM_SYSCALL': None, 'PY_HAVE_PERF_TRAMPOLINE': None, 'Py_REMOTE_DEBUG': None, 'HAVE_PROCESS_VM_READV': None,
    '_Py_HAVE_PR_SET_VMA_ANON_NAME': None, 'HAVE_DECL_PR_SET_VMA_ANON_NAME': '0', 'HAVE_LINUX_PERF_EVENT_H': None,
    # Libraries that are not part of this build.
    'HAVE_LIBSQLITE3': None, 'HAVE_LIBREADLINE': None, 'HAVE_LIBINTL_H': None, 'WITH_LIBINTL': None, 'HAVE_CURSES_H': None,
    'HAVE_NCURSES_H': None, 'HAVE_LIBUUID': None, 'HAVE_UUID_H': None, 'HAVE_UUID_UUID_H': None, 'HAVE_BLUETOOTH_BLUETOOTH_H': None,
    'HAVE_FFI_PREP_CIF_VAR': None, 'HAVE_FFI_PREP_CLOSURE_LOC': None, 'HAVE_FFI_CLOSURE_ALLOC': None, 'HAVE_ZLIB_COPY': '1',
    'WITH_MIMALLOC': None,
    # SQLite, zlib and OpenSSL come from Node's tree (BORROWED below).
    'PY_SQLITE_HAVE_SERIALIZE': '1', 'HAVE_ZLIB_H': '1',
}

PRELUDE = '''#include <sys/types.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <time.h>
#include <pwd.h>
#include <signal.h>
#include <dlfcn.h>
#include <netdb.h>
#include <utmp.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <wchar.h>
'''
SIZES = {'INT': 'int', 'LONG': 'long', 'LONG_LONG': 'long long', 'VOID_P': 'void *', 'SHORT': 'short', 'FLOAT': 'float',
         'DOUBLE': 'double', 'FPOS_T': 'fpos_t', 'SIZE_T': 'size_t', 'PID_T': 'pid_t', 'UINTPTR_T': 'uintptr_t',
         'LONG_DOUBLE': 'long double', '_BOOL': '_Bool', 'OFF_T': 'off_t', 'TIME_T': 'time_t', 'PTHREAD_T': 'pthread_t',
         'PTHREAD_KEY_T': 'pthread_key_t', 'WCHAR_T': 'wchar_t'}
ALIGNS = {'LONG': 'long', 'SIZE_T': 'size_t', 'MAX_ALIGN_T': 'max_align_t'}


def run(*args, cwd=ROOT):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, cwd=cwd)


def macro(text):
    return re.sub(r'[^A-Z0-9]', '_', text.upper())


def cflags_source():
    return [f'-D{k}={v}' for k, v in SOURCE.items()]


def compiles(name, code, link=False):
    c = PROBE / f'{name}.c'
    c.write_text(code, newline='\n')
    out = PROBE / (f'{name}.exe' if link else f'{name}.o')
    r = run(CC, *cflags_source(), '-w', '-Werror=implicit-function-declaration' if not link else '-Wno-error', *(['-static'] if link else ['-c']),
            c, '-o', out, *(['-lm', '-lpthread', '-lrt', '-lutil', '-lcrypt'] if link else []))
    return r.returncode == 0


def config():
    PROBE.mkdir(parents=True, exist_ok=True)
    BUILD.mkdir(parents=True, exist_ok=True)
    template = (SRC / 'pyconfig.h.in').read_text(encoding='utf-8')
    ac = (SRC / 'configure.ac').read_text(encoding='utf-8')
    names = re.findall(r'^# *undef (\w+)$', template, re.M)
    headers = {'HAVE_' + macro(h): h for h in set(re.findall(r'(?<![\w/.<-])([a-z0-9_]+(?:/[a-z0-9_+-]+)*\.h)\b', ac))}
    members = {}
    for group in re.findall(r'AC_CHECK_MEMBERS\(\[([^\]]+)\]', ac):
        for m in group.split(','):
            m = m.strip()
            members['HAVE_' + macro(m)] = m
    answers, jobs = {}, {}
    for n in names:
        if n in FIXED or n in SOURCE:
            continue
        if n.startswith('SIZEOF_') or n.startswith('ALIGNOF_'):
            continue
        if n.startswith('HAVE_') and n.endswith('_H'):
            if n in headers:
                jobs[n] = (f'#include <{headers[n]}>\nint main(void) {{ return 0; }}\n', False)
        elif n in members:
            base, member = members[n].rsplit('.', 1)
            jobs[n] = (PRELUDE + f'int main(void) {{ static {base} v; return sizeof v.{member} != 0 ? 0 : 1; }}\n', False)
        elif n.startswith('HAVE_DECL_'):
            jobs[n] = (PRELUDE + f'int main(void) {{ (void){n[10:]}; return 0; }}\n', False)
        elif n.startswith('HAVE_') and not re.match(r'HAVE_(BROKEN|CURSES|RL)_', n):
            f = n[5:].lower()
            # As autoconf asks: does a program that calls it link.
            jobs[n] = (f'char {f}(void);\nint main(void) {{ return {f}(); }}\n', True)
    with concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
        got = {n: pool.submit(compiles, n, code, link) for n, (code, link) in jobs.items()}
    for n, f in got.items():
        yes = f.result()
        if n.startswith('HAVE_DECL_'):
            answers[n] = '1' if yes else '0'
        elif yes:
            answers[n] = '1'
    # Sizes and alignments: constants the compiler writes into an assembly file.
    lines = [PRELUDE]
    for k, t in SIZES.items():
        lines.append(f'const unsigned long prism_size_{k} = sizeof({t});')
    for k, t in ALIGNS.items():
        lines.append(f'const unsigned long prism_align_{k} = _Alignof({t});')
    (PROBE / 'sizes.c').write_text('\n'.join(lines) + '\n', newline='\n')
    r = run(CC, *cflags_source(), '-S', PROBE / 'sizes.c', '-o', PROBE / 'sizes.s')
    if r.returncode:
        sys.exit(f'build_python: sizes:\n{r.stderr}')
    asm = (PROBE / 'sizes.s').read_text()
    for kind, k, v in re.findall(r'prism_(size|align)_(\w+):\s*\n\s*\.quad\s+(\d+)', asm):
        answers[('SIZEOF_' if kind == 'size' else 'ALIGNOF_') + k] = v
    missing = [k for k in SIZES if 'SIZEOF_' + k not in answers]
    if missing:
        sys.exit(f'build_python: no size read for {missing}')
    for n, v in FIXED.items():
        answers.pop(n, None)
        if v is not None:
            answers[n] = v
    answers.update(SOURCE)

    def line(m):
        n = m.group(1)
        return f'#define {n} {answers[n]}' if n in answers else f'/* #undef {n} */'
    text = re.sub(r'^# *undef (\w+)$', line, template, flags=re.M)
    # (Unchanged settings leave the file's time alone: every object is older than it otherwise.)
    write_if_changed(BUILD / 'pyconfig.h', text)
    defined = sorted(n for n in names if n in answers)
    (BUILD / 'pyconfig.report.txt').write_text(
        f'{len(names)} settings, {len(defined)} defined, {len(jobs)} probed\n'
        + '\n'.join(f'{n} {answers[n]}' for n in defined) + '\n\nundefined:\n' + '\n'.join(n for n in names if n not in answers) + '\n', newline='\n')
    print(f'build_python: pyconfig.h: {len(names)} settings, {len(defined)} defined ({len(jobs)} by probe); out/python-work/build/pyconfig.report.txt')


# Where the installed interpreter finds its library: the app folder of its package.
PREFIX = '/app'
BASE = ['-std=c11', '-O2', '-DNDEBUG', '-fwrapv', '-w', '-fvisibility=hidden']
CORE = ['-DPy_BUILD_CORE']
BUILTIN = ['-DPy_BUILD_CORE_BUILTIN']
# Flags single files get in CPython's Makefile.
SPECIAL = {
    'Modules/getpath.c': [f'-DPREFIX="{PREFIX}"', f'-DEXEC_PREFIX="{PREFIX}"', f'-DVERSION="{VERSION}"', '-DVPATH=""', '-DPYTHONPATH=""',
                          '-DPLATLIBDIR="lib"', '-DPYTHONFRAMEWORK=""'],
    'Python/getplatform.c': ['-DPLATFORM="linux"'],
    'Python/sysmodule.c': ['-DABIFLAGS=""', '-DMULTIARCH="x86_64-linux-musl"'],
}
HACL = ['-D_BSD_SOURCE', '-D_DEFAULT_SOURCE']
# The modules of Modules/Setup.stdlib.in that are built in, and what each needs beside
# its own files. Left out: the ones that need a library this build does not have
# (_ctypes, _bz2, _lzma, _zstd, _dbm, _gdbm, readline, _curses, _uuid, _tkinter), the
# macOS one, the test modules, and _remote_debugging (reads another process's memory).
STDLIB = ['array', '_bisect', '_csv', '_heapq', '_json', '_lsprof', '_math_integer', '_pickle', '_queue', '_random', '_struct',
          '_interpreters', '_interpchannels', '_interpqueues', '_zoneinfo', 'math', 'cmath', '_statistics', '_decimal', 'binascii',
          '_md5', '_sha1', '_sha2', '_sha3', '_blake2', '_hmac', 'pyexpat', '_elementtree', '_codecs_cn', '_codecs_hk',
          '_codecs_iso2022', '_codecs_jp', '_codecs_kr', '_codecs_tw', '_multibytecodec', 'unicodedata', 'fcntl', 'grp', 'mmap',
          '_posixsubprocess', 'resource', 'select', '_socket', 'syslog', 'termios', '_posixshmem', '_multiprocessing', '_asyncio',
          'zlib', '_sqlite3', '_ssl', '_hashlib']
# zlib, SQLite and OpenSSL are the ones in Node's source tree, as Node's build for PrismOS
# compiled them (tools/build_node.py; nothing more is downloaded): their headers from the
# source, their libraries from Node's build folder.
NODE = OUT / 'node-work'
OPENSSL = [f'-I{NODE / "deps/openssl/config"}', f'-I{NODE / "deps/openssl/openssl/include"}', '-DOPENSSL_NO_ASM']
BORROWED = {'zlib': [f'-I{NODE / "deps/zlib"}'], '_sqlite3': [f'-I{NODE / "deps/sqlite"}'], '_ssl': OPENSSL, '_hashlib': OPENSSL}
LIBS = [NODE / 'out/Release/obj/deps' / l for l in ('openssl/libopenssl.a', 'zstd/libzstd.a', 'brotli/libbrotli.a', 'sqlite/libsqlite.a', 'zlib/libzlib.a',
                                                      'zlib/libzlib_adler32_simd.a', 'zlib/libzlib_data_chunk_simd.a')]


def makefile():
    text = (SRC / 'Makefile.pre.in').read_text(encoding='utf-8').replace('\\\n', ' ')
    known = {'DYNLOADFILE': 'dynload_stub.o'}

    def var(name, seen=()):
        if name in known:
            return known[name]
        m = re.search(r'^' + re.escape(name) + r'\s*=[ \t]*(.*)$', text, re.M)
        value = m.group(1) if m and name not in seen else ''
        value = re.sub(r'\$\((\w+)\)', lambda r: var(r.group(1), (*seen, name)), value)
        return re.sub(r'@\w+@', '', value)
    return text, var


def modules():
    """name -> source files (relative to the source tree), for every module built in."""
    found = {}
    for f in ('Setup.bootstrap.in', 'Setup.stdlib.in'):
        for line in (SRC / 'Modules' / f).read_text(encoding='utf-8').splitlines():
            line = re.sub(r'^@\w+@', '', line.strip())
            if not line or line[0] in '#*':
                continue
            name, *rest = line.split()
            found[name] = ['Modules/' + s for s in rest if s.endswith('.c')]
    bootstrap = [re.sub(r'^@\w+@', '', l.strip()).split()[0] for l in (SRC / 'Modules/Setup.bootstrap.in').read_text(encoding='utf-8').splitlines()
                 if l.strip() and l.strip()[0] not in '#*']
    return {n: found[n] for n in [*bootstrap, *STDLIB]}


def sources():
    """Every C file of the interpreter without its frozen modules, with its flags."""
    _, var = makefile()
    inc = [f'-I{BUILD}', f'-I{SRC / "Include"}', f'-I{SRC / "Include/internal"}', f'-I{SRC / "Include/internal/mimalloc"}', f'-I{SRC}']
    out = {}
    for o in var('LIBRARY_OBJS_OMIT_FROZEN').split():
        if o in ('Modules/config.o', '_MODOBJS_') or not o.endswith('.o'):
            continue
        out[o[:-2] + '.c'] = [*BASE, *inc, *CORE]
    mods = modules()
    for name, files in mods.items():
        for f in files:
            out[f] = [*BASE, *inc, *BUILTIN]
    extra = {
        '_decimal': (var('LIBMPDEC_OBJS'), ['-DCONFIG_64=1', '-DANSI=1', '-DHAVE_UINT128_T=1', f'-I{SRC / "Modules/_decimal/libmpdec"}']),
        'pyexpat': (var('LIBEXPAT_OBJS'), [f'-I{SRC / "Modules/expat"}']),
        '_hmac': (var('LIBHACL_HMAC_OBJS'), [f'-I{SRC / "Modules/_hacl"}', f'-I{SRC / "Modules/_hacl/include"}', *HACL]),
    }
    for name, (objs, flags) in extra.items():
        for o in objs.split():
            out[o[:-2] + '.c'] = [*BASE, *inc, *flags]
        for f in mods[name]:
            out[f] += flags
    for name, flags in BORROWED.items():
        for f in mods[name]:
            out[f] += flags
    for f in mods['_elementtree']:
        out[f] += extra['pyexpat'][1]
    for name in ('_md5', '_sha1', '_sha2', '_sha3', '_blake2'):
        for f in mods[name]:
            out[f] += extra['_hmac'][1]
    for f, flags in SPECIAL.items():
        if f in out:
            out[f] += flags
    # config.c: the table of built-in modules, as Modules/makesetup writes it.
    template = (SRC / 'Modules/config.c.in').read_text(encoding='utf-8')
    template = template.replace('/* -- ADDMODULE MARKER 1 -- */', '\n'.join(f'extern PyObject* PyInit_{n}(void);' for n in mods))
    template = template.replace('/* -- ADDMODULE MARKER 2 -- */', '\n'.join(f'    {{"{n}", PyInit_{n}}},' for n in mods))
    (BUILD / 'Modules').mkdir(parents=True, exist_ok=True)
    write_if_changed(BUILD / 'Modules/config.c', template)
    out[str(BUILD / 'Modules/config.c')] = [*BASE, *inc, *CORE]
    return out


def write_if_changed(path, text):
    if not path.is_file() or path.read_text(encoding='utf-8') != text:
        path.write_text(text, encoding='utf-8', newline='\n')


def compile_all(files):
    """Compile what is older than its source or than pyconfig.h; the objects, in order."""
    stamp = (BUILD / 'pyconfig.h').stat().st_mtime
    todo, objs = [], []
    for f, flags in files.items():
        src = Path(f) if Path(f).is_absolute() else SRC / f
        rel = src.relative_to(BUILD) if src.is_relative_to(BUILD) else src.relative_to(SRC)
        obj = BUILD / 'obj' / rel.with_suffix('.o')
        objs.append(obj)
        if not obj.is_file() or obj.stat().st_mtime < max(src.stat().st_mtime, stamp):
            obj.parent.mkdir(parents=True, exist_ok=True)
            todo.append((src, obj, flags))

    def one(job):
        src, obj, flags = job
        r = run(CC, *cflags_source(), *flags, '-c', src, '-o', obj)
        return src, r
    failed = []
    with concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
        for src, r in pool.map(one, todo):
            if r.returncode:
                failed.append(f'{src}:\n' + '\n'.join(l for l in r.stderr.splitlines() if 'error' in l)[:1500])
    if failed:
        (BUILD / 'compile-errors.txt').write_text('\n\n'.join(failed), encoding='utf-8')
        sys.exit(f'build_python: {len(failed)} of {len(todo)} files did not compile (out/python-work/build/compile-errors.txt):\n' + '\n'.join(failed[:6]))
    print(f'build_python: compiled {len(todo)} of {len(files)} files', flush=True)
    return objs


def link(name, objs):
    BIN.mkdir(exist_ok=True)  # (not BUILD itself: `python` beside `Python/` is one name on Windows)
    rsp = BUILD / f'{name}.rsp'
    rsp.write_text('\n'.join('"' + str(o).replace('\\', '/') + '"' for o in objs) + '\n')
    missing = [l for l in LIBS if not l.is_file()]
    if missing:
        sys.exit(f'build_python: {missing[0]} is missing: build Node first (tools/build_node.py)')
    r = run(CC, '-static', f'@{rsp}', *LIBS, '-o', BIN / name, '-lm', '-lpthread', '-lutil', '-lrt', '-lcrypt')
    if r.returncode:
        sys.exit(f'build_python: link of {name}:\n' + r.stderr[-4000:])
    print(f'build_python: out/python-work/build/bin/{name}: {(BIN / name).stat().st_size >> 10} KiB', flush=True)


def frozen_rules():
    """(module name, source path, header path) for every frozen module, from the Makefile."""
    text, _ = makefile()
    rules = re.findall(r'^\t\$\(FREEZE_MODULE\w*\) (\S+) (?:\$\(srcdir\)/)?(\S+) (Python/frozen_modules/\S+\.h)$', text, re.M)
    if len(rules) < 20:
        sys.exit(f'build_python: only {len(rules)} freeze rules read from Makefile.pre.in')
    return rules


def freeze():
    """The helper that makes the frozen modules: a PrismOS program, run by tools/python_freeze.py."""
    rules = frozen_rules()
    lines = ['/* Generated by tools/build_python.py from the sources named in Makefile.pre.in. */',
             'struct prism_freeze_input { const char *name; const char *header; const char *text; };']
    for i, (name, src, header) in enumerate(rules):
        data = (SRC / src).read_bytes()
        lines.append(f'static const char prism_freeze_text_{i}[] = {{' + ','.join(str(b) for b in (*data, 0)) + '};')
    lines.append('static const struct prism_freeze_input prism_freeze_inputs[] = {')
    lines += [f'    {{"{name}", "{header}", prism_freeze_text_{i}}},' for i, (name, src, header) in enumerate(rules)]
    lines.append('    {0, 0, 0}\n};')
    write_if_changed(BUILD / 'freeze_inputs.h', '\n'.join(lines) + '\n')
    files = sources()
    core = files[str(BUILD / 'Modules/config.c')]
    write_if_changed(BUILD / 'freeze_all.c', (ROOT / 'ports/python/freeze_all.c').read_text(encoding='utf-8'))
    files[str(BUILD / 'freeze_all.c')] = core
    files['Modules/getpath_noop.c'] = core
    link('python-freeze', compile_all(files))
    manifest = BUILD / 'python-freeze.manifest.toml'
    manifest.write_text('# Makes CPython\'s frozen modules (tools/build_python.py freeze, tools/python_freeze.py).\n'
                        '[program]\nname = "python-freeze"\nservices = ["store"]\n', newline='\n')
    r = run('cargo', 'xtask', 'sdk-add', BIN / 'python-freeze', manifest)
    if r.returncode:
        sys.exit(f'build_python: sdk-add:\n{r.stdout}{r.stderr}')
    print(f'build_python: python-freeze staged ({len(rules)} modules to freeze); next: cargo xtask build, probe-boot, python tools/python_freeze.py')


def wheel():
    """ports/python/wheel as a wheel file (a zip with its metadata), for the pip check."""
    import base64
    import hashlib
    import io
    import zipfile
    files = {'prism_hello/__init__.py': (ROOT / 'ports/python/wheel/prism_hello/__init__.py').read_bytes(),
             'prism_hello-1.0.dist-info/METADATA': b'Metadata-Version: 2.1\nName: prism-hello\nVersion: 1.0\nSummary: A pure-Python package for the pip check\n',
             'prism_hello-1.0.dist-info/WHEEL': b'Wheel-Version: 1.0\nGenerator: build_python\nRoot-Is-Purelib: true\nTag: py3-none-any\n'}
    record = ''.join(f'{n},sha256={base64.urlsafe_b64encode(hashlib.sha256(d).digest()).rstrip(b"=").decode()},{len(d)}\n' for n, d in files.items())
    files['prism_hello-1.0.dist-info/RECORD'] = (record + 'prism_hello-1.0.dist-info/RECORD,,\n').encode()
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w', zipfile.ZIP_DEFLATED) as z:
        for n, d in files.items():
            z.writestr(zipfile.ZipInfo(n, (2026, 1, 1, 0, 0, 0)), d)
    return data.getvalue()


def python():
    """The interpreter, its manifest, and its library as the app folder of the program."""
    rules = frozen_rules()
    missing = [h for _, _, h in rules if not (BUILD / h).is_file()]
    if missing:
        sys.exit(f'build_python: {len(missing)} frozen modules are missing ({missing[0]}): run tools/python_freeze.py first')
    files = sources()
    core = files[str(BUILD / 'Modules/config.c')]
    files['Modules/getpath.c'] = core + SPECIAL['Modules/getpath.c']
    files['Python/frozen.c'] = core + [f'-I{BUILD / "Python"}']
    write_if_changed(BUILD / 'main.c', (ROOT / 'ports/python/main.c').read_text(encoding='utf-8'))
    files[str(BUILD / 'main.c')] = core
    link('python', compile_all(files))
    sys.path.insert(0, str(ROOT / 'tools'))
    import build_node_app
    skip = {'test', 'idlelib', 'tkinter', 'turtledemo', '__pycache__'}
    lib = SRC / 'Lib'
    app = {f'lib/python{VERSION}/' + p.relative_to(lib).as_posix(): p.read_bytes() for p in sorted(lib.rglob('*'))
           if p.is_file() and not skip & set(p.relative_to(lib).parts)}
    # What `sysconfig` reads on a POSIX system; CPython's make writes it by running the
    # new interpreter. Only what the library itself asks for is here.
    app[f'lib/python{VERSION}/_sysconfigdata__linux_x86_64-linux-musl.py'] = (
        '# Written by tools/build_python.py (PrismOS: no compiler on the system, no shared modules).\n'
        f'build_time_vars = {{"prefix": "{PREFIX}", "exec_prefix": "{PREFIX}", "VERSION": "{VERSION}", "py_version_nodot": "{VERSION.replace(".", "")}",\n'
        f'    "BINDIR": "{PREFIX}/bin", "LIBDIR": "{PREFIX}/lib", "INCLUDEPY": "{PREFIX}/include/python{VERSION}", "ABIFLAGS": "", "SOABI": "",\n'
        '    "EXT_SUFFIX": ".so", "MULTIARCH": "x86_64-linux-musl", "HOST_GNU_TYPE": "x86_64-pc-linux-musl", "Py_ENABLE_SHARED": 0, "Py_DEBUG": 0,\n'
        '    "Py_GIL_DISABLED": 0, "SIZEOF_VOID_P": 8, "WITH_DOC_STRINGS": 1, "CC": "", "CFLAGS": "", "LDFLAGS": "", "CCSHARED": "", "LDSHARED": "",\n'
        '    "AR": "", "ARFLAGS": "", "CONFIG_ARGS": "", "TZPATH": "/usr/share/zoneinfo", "userbase": "", "platlibdir": "lib"}\n').encode()
    # (The folder CPython looks for to settle where its library is; built-in modules need nothing in it.)
    app[f'lib/python{VERSION}/lib-dynload/.keep'] = b''
    for p in sorted((ROOT / 'ports/python/check').glob('*.py')):
        app['check/' + p.name] = p.read_bytes()
    # For the TLS check: a test certificate, its key and its authority, from Node's test fixtures.
    for name in ('agent1-cert.pem', 'agent1-key.pem', 'ca1-cert.pem'):
        app['check/keys/' + name] = (NODE / 'test/fixtures/keys' / name).read_bytes()
    app['wheels/prism_hello-1.0-py3-none-any.whl'] = wheel()
    build_node_app.pack(app, 'python')
    programs = OUT / 'sdk-programs'
    manifest = BUILD / 'python.manifest.toml'
    manifest.write_text(f'# CPython {VERSION} for PrismOS (tools/build_python.py python): its library is its app folder.\n'
                        '[program]\nname = "python"\nmemory = "512M"\n\n[[component]]\nname = "python"\nbinary = "python"\n'
                        'app = "python-app.tar"\nservices = ["net", "store", "spawn"]\n', newline='\n')
    r = run('cargo', 'xtask', 'sdk-add', BIN / 'python', manifest)
    if r.returncode:
        sys.exit(f'build_python: sdk-add:\n{r.stdout}{r.stderr}')
    # What a Python program starts when it starts `sys.executable`: the same binary with no
    # library of its own, so it gets its caller's app folder, and with every inheritable
    # right listed, so it holds what its caller holds (as the shell tools do).
    (programs / 'bin-python.manifest.toml').write_text(
        '# `python` started by a program (sys.executable is /bin/python): its caller\'s app folder and rights.\n'
        '[program]\nname = "bin-python"\njit = "write-execute"\n\n[[component]]\nname = "bin-python"\nbinary = "python"\n'
        'services = ["net", "store", "spawn"]\n', newline='\n')
    (programs / 'python-check.manifest.toml').write_text(
        '# `run python-check`: the native CPython runs ports/python/check/hello.py.\n'
        '[program]\nname = "python-check"\nkind = "service"\nsingleton = true\nautostart = false\nmemory = "512M"\n\n'
        '[[component]]\nname = "python-check"\nbinary = "python"\nargs = "/app/check/hello.py"\napp = "python-app.tar"\n'
        'services = ["net", "store", "spawn"]\n', newline='\n')
    # The package `cargo xtask publish` carries: the program, also as /bin/python, and its
    # library without the checks, their test keys and the test wheel.
    import native_pkg
    native_pkg.stage('python', [programs / 'python', programs / 'python.manifest.toml', programs / 'bin-python.manifest.toml',
                                ('python-app.tar', native_pkg.archive({k: v for k, v in app.items() if not k.startswith(('check/', 'wheels/'))}))])
    for name in ('sqlite', 'tls', 'web', 'install', 'handles', 'signals'):
        # (A program that listens has an interface of its own.)
        network = 'network = "dhcp"\n' if name in ('tls', 'web') else ''
        (programs / f'python-check-{name}.manifest.toml').write_text(
            f'# `run python-check-{name}`: the native CPython runs ports/python/check/{name}.py.\n'
            f'[program]\nname = "python-check-{name}"\nkind = "service"\nsingleton = true\nautostart = false\nmemory = "512M"\n{network}\n'
            f'[[component]]\nname = "python-check-{name}"\nbinary = "python"\nargs = "/app/check/{name}.py"\napp = "python-app.tar"\n'
            'services = ["net", "store", "spawn"]\n', newline='\n')
    # CPython's own test suite: the same app folder with Lib/test in it, run by regrtest
    # with a worker process for each test file (a test that dies takes only itself).
    tests = dict(app)
    tests.update({f'lib/python{VERSION}/' + p.relative_to(lib).as_posix(): p.read_bytes() for p in sorted((lib / 'test').rglob('*'))
                  if p.is_file() and '__pycache__' not in p.parts})
    build_node_app.pack(tests, 'python-tests')
    (programs / 'python-tests.manifest.toml').write_text(
        '# `run python-tests`: CPython\'s own test suite (python -m test), natively.\n'
        '[program]\nname = "python-tests"\nkind = "service"\nsingleton = true\nautostart = false\nmemory = "2560M"\nnetwork = "dhcp"\n\n'
        '[[component]]\nname = "python-tests"\nbinary = "python"\n'
        'args = "-m test -j4 --timeout 120 -W"\napp = "python-tests-app.tar"\nservices = ["net", "store", "spawn"]\n', newline='\n')
    print('build_python: python staged with python-app.tar; `run python-check` expects "python-check: OK" '
          '(and python-check-sqlite, -tls, -web, -install, -handles, -signals: "python-check: NAME OK")')


def main():
    arg = sys.argv[1:] or ['help']
    if not (SRC / 'pyconfig.h.in').is_file():
        sys.exit('build_python: out/python-work/src is missing (a copy of the verified CPython source)')
    if arg[0] == 'config':
        config()
    elif arg[0] == 'freeze':
        freeze()
    elif arg[0] == 'python':
        python()
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()
