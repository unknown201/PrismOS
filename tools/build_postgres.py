"""PostgreSQL for PrismOS, built with the SDK (out/sdk) from its source alone.

    python tools/build_postgres.py            # everything: config, generated sources, programs, staging
    python tools/build_postgres.py config     # only out/postgres-work/gen/include/pg_config.h

The source is PostgreSQL 19.0 (out/src/postgresql-19.0; the download is recorded in
docs/proposals/2026-11-29-native-node.md). PostgreSQL's own build is `configure` and
`make` (or meson); none of them runs on the build PC, so this script does their work, as
tools/build_python.py does for CPython:

- `pg_config.h` is written from the answers below: compile and link probes with the
  SDK's compiler for headers, functions and declarations, and fixed answers (each group
  with its reason) for the rest.
- The object lists are read out of the Makefiles (`OBJS`, `SUBDIRS`, with their `ifeq`
  blocks); nothing of a Makefile is executed.
- The generated sources are made as the Makefiles make them: PostgreSQL's own Perl
  scripts (the perl of Git for Windows), bison and flex (WinFlexBison, out/tools).
- PrismOS programs are static, so the modules a default installation loads (`plpgsql`,
  `dict_snowball`, the encoding conversions) are linked into `postgres`. The loader
  (`dfmgr.c`) is compiled with `dlopen`, `dlsym`, `dlclose` and `dlerror` named to four
  functions of a generated table (`prism_modules.c`) that answers for those modules and
  refuses any other. The `.so` files in the library folder are empty place holders: the
  loader looks at them before it opens them.

Programs staged: postgres, initdb, pg_ctl, psql, pgbench, each also as `bin-NAME` (what
a shell or another of them starts), and `postgres-app.tar` (share/ and lib/, at /app).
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
SRC = OUT / 'src/postgresql-19.0'
WORK = OUT / 'postgres-work'
GEN = WORK / 'gen'
OBJ = WORK / 'obj'
BIN = WORK / 'bin'
PROBE = WORK / 'probe'
INC = GEN / 'include'
CC = OUT / 'sdk/bin/x86_64-prismos-cc.exe'
AR = OUT / 'sdk/bin/x86_64-prismos-ar.exe'
NM = OUT / 'sdk/bin/x86_64-prismos-nm.exe'
BISON = OUT / 'tools/winflexbison/win_bison.exe'
FLEX = OUT / 'tools/winflexbison/win_flex.exe'
PERL = shutil.which('perl') or 'C:/Program Files/Git/usr/bin/perl.exe'
JOBS = int(os.environ.get('PRISM_BUILD_JOBS', '8'))
VERSION, MAJOR = '19.0', '19'

# Where the installed files are: the programs are /bin/NAME, the rest is the app folder.
PATHS = {'PGBINDIR': '/bin', 'PGSHAREDIR': '/app/share/postgresql', 'SYSCONFDIR': '/app/etc/postgresql',
         'INCLUDEDIR': '/app/include', 'PKGINCLUDEDIR': '/app/include/postgresql',
         'INCLUDEDIRSERVER': '/app/include/postgresql/server', 'LIBDIR': '/app/lib', 'PKGLIBDIR': '/app/lib/postgresql',
         'LOCALEDIR': '/app/share/locale', 'DOCDIR': '/app/share/doc/postgresql', 'HTMLDIR': '/app/share/doc/postgresql',
         'MANDIR': '/app/share/man'}

CFLAGS = ['-O2', '-fno-strict-aliasing', '-fwrapv', '-w', '-D_GNU_SOURCE']

# ---- pg_config.h ---------------------------------------------------------------------

HEADERS = ['copyfile.h', 'crtdefs.h', 'execinfo.h', 'getopt.h', 'ifaddrs.h', 'inttypes.h', 'memory.h', 'stdint.h', 'stdlib.h',
           'strings.h', 'string.h', 'sys/epoll.h', 'sys/event.h', 'sys/procctl.h', 'sys/stat.h', 'sys/types.h', 'sys/ucred.h',
           'termios.h', 'uchar.h', 'ucred.h', 'unistd.h', 'xlocale.h']
FUNCS = ['backtrace_symbols', 'copyfile', 'copy_file_range', 'elf_aux_info', 'explicit_bzero', 'explicit_memset', 'fseeko',
         'getauxval', 'getifaddrs', 'getopt', 'getopt_long', 'getpeereid', 'getpeerucred', 'inet_aton', 'inet_pton', 'kqueue',
         'localeconv_l', 'mbstowcs_l', 'memset_explicit', 'mkdtemp', 'posix_fallocate', 'pthread_barrier_wait',
         'pthread_is_threaded_np', 'setproctitle', 'setproctitle_fast', 'strerror_r', 'strlcat', 'strlcpy', 'strsep',
         'strsignal', 'syslog', 'timingsafe_bcmp', 'uselocale', 'wcstombs_l']
DECLS = {'fdatasync': 'unistd.h', 'F_FULLFSYNC': 'fcntl.h', 'memset_s': 'string.h', 'strchrnul': 'string.h',
         'strlcat': 'string.h', 'strlcpy': 'string.h', 'strsep': 'string.h', 'timingsafe_bcmp': 'string.h'}
SIZES = {'INTMAX_T': 'intmax_t', 'LONG': 'long', 'LONG_LONG': 'long long', 'OFF_T': 'off_t', 'SIZE_T': 'size_t', 'VOID_P': 'void *'}
ALIGNS = {'DOUBLE': 'double', 'INT': 'int', 'INT64_T': 'int64_t', 'PG_INT128_TYPE': '__int128', 'SHORT': 'short'}
FIXED = {
    # What this build is.
    'BLCKSZ': '8192', 'XLOG_BLCKSZ': '8192', 'RELSEG_SIZE': '131072', 'DEF_PGPORT': '5432', 'DEF_PGPORT_STR': '"5432"',
    'DLSUFFIX': '".so"', 'CONFIGURE_ARGS': '" \'--host=x86_64-prismos\' (tools/build_postgres.py)"', 'MEMSET_LOOP_LIMIT': '1024',
    'PG_KRB_SRVNAM': '"postgres"', 'PG_MAJORVERSION': f'"{MAJOR}"', 'PG_MAJORVERSION_NUM': MAJOR, 'PG_MINORVERSION_NUM': '0',
    'PG_VERSION': f'"{VERSION}"', 'PG_VERSION_NUM': '190000',
    'PG_VERSION_STR': f'"PostgreSQL {VERSION} on x86_64-prismos, compiled by clang " __clang_version__ ", 64-bit"',
    'PACKAGE_NAME': '"PostgreSQL"', 'PACKAGE_TARNAME': '"postgresql"', 'PACKAGE_VERSION': f'"{VERSION}"',
    'PACKAGE_STRING': f'"PostgreSQL {VERSION}"', 'PACKAGE_BUGREPORT': '"pgsql-bugs@lists.postgresql.org"',
    'PACKAGE_URL': '"https://www.postgresql.org/"', 'STDC_HEADERS': '1', 'HAVE_LIBM': '1',
    # x86-64 and clang.
    'MAXIMUM_ALIGNOF': '8', 'PG_INT128_TYPE': '__int128', 'PG_C_PRINTF_ATTRIBUTE': 'printf', 'PG_CXX_PRINTF_ATTRIBUTE': 'printf',
    'pg_restrict': '__restrict', 'HAVE_COMPUTED_GOTO': '1', 'HAVE_TYPEOF': '1', 'HAVE_VISIBILITY_ATTRIBUTE': '1',
    'HAVE_GCC__ATOMIC_INT32_CAS': '1', 'HAVE_GCC__ATOMIC_INT64_CAS': '1', 'HAVE_GCC__SYNC_CHAR_TAS': '1',
    'HAVE_GCC__SYNC_INT32_CAS': '1', 'HAVE_GCC__SYNC_INT32_TAS': '1', 'HAVE_GCC__SYNC_INT64_CAS': '1',
    'HAVE__BUILTIN_BSWAP16': '1', 'HAVE__BUILTIN_BSWAP32': '1', 'HAVE__BUILTIN_BSWAP64': '1', 'HAVE__BUILTIN_CLZ': '1',
    'HAVE__BUILTIN_CONSTANT_P': '1', 'HAVE__BUILTIN_CTZ': '1', 'HAVE__BUILTIN_FRAME_ADDRESS': '1',
    'HAVE__BUILTIN_OP_OVERFLOW': '1', 'HAVE__BUILTIN_TYPES_COMPATIBLE_P': '1', 'HAVE__BUILTIN_UNREACHABLE': '1',
    'HAVE_I_CONSTRAINT__BUILTIN_CONSTANT_P': '1', 'HAVE__GET_CPUID': '1', 'HAVE__GET_CPUID_COUNT': '1',
    'HAVE_X86_64_POPCNTQ': '1',
    # CRC-32C: the table code, and the SSE 4.2 code where the processor says it has it.
    'USE_SSE42_CRC32C_WITH_RUNTIME_CHECK': '1',
    # The C library is musl.
    'HAVE_INT_TIMEZONE': '1', 'HAVE_INT_OPTERR': '1', 'HAVE_STRUCT_OPTION': '1', 'HAVE_STRUCT_TM_TM_ZONE': '1',
    'HAVE_SOCKLEN_T': '1', 'HAVE_SA_SIGINFO': '1', 'STRERROR_R_INT': '1', 'HAVE_PTHREAD': '1', 'HAVE_PTHREAD_PRIO_INHERIT': '1',
    # Shared memory and semaphores as on Linux: one anonymous shared mapping, a small
    # System V segment as the data folder's lock, unnamed POSIX semaphores in the mapping.
    'USE_SYSV_SHARED_MEMORY': '1', 'USE_UNNAMED_POSIX_SEMAPHORES': '1',
    # Present in musl's headers but not answered by PrismOS (ENOSYS): left out, so
    # PostgreSQL takes its other way and nothing pretends.
    #   prctl(PR_SET_PDEATHSIG): children notice the postmaster's death by its pipe.
    #   signalfd: latches wake by the self-pipe.
    #   posix_fadvise, sync_file_range, syncfs, ppoll, preadv/pwritev: plain calls instead.
    'HAVE_SYS_PRCTL_H': None, 'HAVE_SYS_PERSONALITY_H': None, 'HAVE_SYS_SIGNALFD_H': None, 'HAVE_POSIX_FADVISE': None,
    'HAVE_SYNC_FILE_RANGE': None, 'HAVE_SYNCFS': None, 'HAVE_PPOLL': None, 'HAVE_DECL_POSIX_FADVISE': '0',
    'HAVE_DECL_PREADV': '0', 'HAVE_DECL_PWRITEV': '0',
}


def run(*args, cwd=ROOT, **kw):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, cwd=cwd, **kw)


def must(*args, what=None, **kw):
    r = run(*args, **kw)
    if r.returncode:
        sys.exit(f'build_postgres: {what or Path(str(args[0])).name}: {" ".join(str(a) for a in args)[:600]}\n{r.stdout[-3000:]}{r.stderr[-6000:]}')
    return r.stdout


def write_if_changed(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.is_file() or path.read_text(encoding='utf-8') != text:
        path.write_text(text, encoding='utf-8', newline='\n')


def compiles(name, code, link=False):
    c = PROBE / f'{name}.c'
    c.write_text(code, newline='\n')
    out = PROBE / (f'{name}.exe' if link else f'{name}.o')
    r = run(CC, '-D_GNU_SOURCE', '-w', '-Werror=implicit-function-declaration', *(['-static'] if link else ['-c']), c, '-o', out,
            *(['-lm', '-lpthread'] if link else []))
    return r.returncode == 0


def config():
    PROBE.mkdir(parents=True, exist_ok=True)
    template = (SRC / 'src/include/pg_config.h.in').read_text(encoding='utf-8')
    names = re.findall(r'^#undef (\w+)$', template, re.M)
    jobs = {}
    for h in HEADERS:
        jobs['HAVE_' + re.sub(r'[^A-Z0-9]', '_', h.upper())] = (f'#include <{h}>\nint main(void) {{ return 0; }}\n', False)
    for f in FUNCS:
        jobs['HAVE_' + f.upper()] = (f'char {f}(void);\nint main(void) {{ return {f}(); }}\n', True)
    for d, h in DECLS.items():
        jobs['HAVE_DECL_' + d.upper()] = (f'#include <{h}>\nint main(void) {{ (void){d}; return 0; }}\n', False)
    with concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
        got = {n: pool.submit(compiles, n, code, link) for n, (code, link) in jobs.items()}
    answers = {}
    for n, f in got.items():
        if n.startswith('HAVE_DECL_'):
            answers[n] = '1' if f.result() else '0'
        elif f.result():
            answers[n] = '1'
    lines = ['#include <stdint.h>\n#include <stddef.h>\n#include <sys/types.h>']
    lines += [f'const unsigned long prism_size_{k} = sizeof({t});' for k, t in SIZES.items()]
    lines += [f'const unsigned long prism_align_{k} = _Alignof({t});' for k, t in ALIGNS.items()]
    (PROBE / 'sizes.c').write_text('\n'.join(lines) + '\n', newline='\n')
    must(CC, '-S', PROBE / 'sizes.c', '-o', PROBE / 'sizes.s', what='sizes')
    for kind, k, v in re.findall(r'prism_(size|align)_(\w+):\s*\n\s*\.quad\s+(\d+)', (PROBE / 'sizes.s').read_text()):
        answers[('SIZEOF_' if kind == 'size' else 'ALIGNOF_') + k] = v
    for n, v in FIXED.items():
        answers.pop(n, None)
        if v is not None:
            answers[n] = v
    unknown = [n for n in list(answers) if n not in names]
    if unknown:
        sys.exit(f'build_postgres: settings pg_config.h.in does not have: {unknown}')
    text = re.sub(r'^#undef (\w+)$', lambda m: f'#define {m.group(1)} {answers[m.group(1)]}' if m.group(1) in answers
                  else f'/* #undef {m.group(1)} */', template, flags=re.M)
    write_if_changed(INC / 'pg_config.h', text)
    write_if_changed(INC / 'pg_config_os.h', (SRC / 'src/include/port/linux.h').read_text(encoding='utf-8'))
    write_if_changed(INC / 'pg_config_paths.h', ''.join(f'#define {k} "{v}"\n' for k, v in PATHS.items()))
    defined = sorted(n for n in names if n in answers)
    (WORK / 'pg_config.report.txt').write_text(f'{len(names)} settings, {len(defined)} defined, {len(jobs)} probed\n'
                                               + '\n'.join(f'{n} {answers[n]}' for n in defined) + '\n\nundefined:\n'
                                               + '\n'.join(n for n in names if n not in answers) + '\n', newline='\n')
    print(f'build_postgres: pg_config.h: {len(names)} settings, {len(defined)} defined ({len(jobs)} by probe)')
    return answers


# ---- the Makefiles as lists ----------------------------------------------------------

MAKE = {'PORTNAME': 'linux', 'with_ssl': 'no', 'with_gssapi': 'no', 'with_llvm': 'no', 'with_systemd': 'no', 'enable_dtrace': 'no',
        'with_icu': 'no', 'with_ldap': 'no', 'with_pam': 'no', 'with_libcurl': 'no', 'enable_nls': 'no', 'TAS': '', 'WIN32RES': '',
        'PG_CRC32C_OBJS': 'pg_crc32c_sse42.o pg_crc32c_sb8.o', 'PTHREAD_LIBS': '', 'LIBS': '', 'CPPFLAGS': '', 'MAKE_EXPORTS': 'false',
        'with_readline': 'no', 'with_zlib': 'no', 'with_lz4': 'no', 'with_zstd': 'no', 'with_uuid': 'no', 'with_libxml': 'no'}


def makevars(path, extra=None):
    """The variables a Makefile sets, with its ifeq/ifneq/ifdef blocks decided by MAKE."""
    v = dict(MAKE)
    v.update(extra or {})

    def expand(s):
        for _ in range(8):
            s2 = re.sub(r'\$\((\w+):%\.o=%(\w*)\.o\)', lambda m: ' '.join(o[:-2] + m.group(2) + '.o' for o in v.get(m.group(1), '').split()), s)
            s2 = re.sub(r'\$[({](\w+)[)}]', lambda m: v.get(m.group(1), ''), s2)
            if s2 == s:
                break
            s = s2
        return s
    text = re.sub(r'\\\n', ' ', path.read_text(encoding='utf-8'))
    live = [True]
    for line in text.split('\n'):
        s = line.strip()
        m = re.match(r'(ifeq|ifneq)\s*\(\s*(.*?)\s*,\s*(.*?)\s*\)\s*(#.*)?$', s)
        if m:
            same = expand(m.group(2)).strip() == expand(m.group(3)).strip()
            live.append(live[-1] and (same if m.group(1) == 'ifeq' else not same))
            continue
        m = re.match(r'(ifdef|ifndef)\s+(\w+)', s)
        if m:
            has = bool(v.get(m.group(2), '').strip())
            live.append(live[-1] and (has if m.group(1) == 'ifdef' else not has))
            continue
        if re.match(r'else\b', s):
            live[-1] = len(live) > 1 and live[-2] and not live[-1]
            continue
        if re.match(r'endif\b', s):
            live.pop()
            continue
        if not live[-1] or line.startswith('\t'):
            continue
        m = re.match(r'(?:override\s+)?(\w+)\s*(\+=|:=|=|\?=)\s*(.*)$', s)
        if m:
            name, op, value = m.group(1), m.group(2), re.sub(r'\s+#.*$', '', m.group(3))
            if op == '+=':
                v[name] = (v.get(name, '') + ' ' + expand(value)).strip()
            elif op != '?=' or name not in v:
                v[name] = expand(value)
    return v


def backend_dirs(d):
    """`d` and the folders its SUBDIRS name, with each one's objects."""
    v = makevars(SRC / d / 'Makefile')
    out = [(d, [o for o in v.get('OBJS', '').split() if o.endswith('.o') and '/' not in o and '$' not in o])]
    for sub in v.get('SUBDIRS', '').split():
        if '$' in sub or '/' in sub:  # (src/timezone, named by a path: added by build())
            continue
        out += backend_dirs(f'{d}/{sub}')
    return out


# ---- generated sources ---------------------------------------------------------------

FLEXFLAGS = {'scan': ['-CF', '-p', '-p'], 'jsonpath_scan': ['-CF', '-p', '-p'], 'psqlscan': ['-Cfe', '-p', '-p'],
             'psqlscanslash': ['-Cfe', '-p', '-p']}


def perl(*args, cwd=None, stdout=None):
    # (Forward slashes: the scripts find their modules beside themselves by their own path.)
    r = subprocess.run([PERL, *[a.as_posix() if isinstance(a, Path) else str(a) for a in args]], capture_output=True, text=True, cwd=cwd or SRC)
    if r.returncode:
        sys.exit(f'build_postgres: perl {" ".join(str(a) for a in args)[:400]}\n{r.stdout[-2000:]}{r.stderr[-4000:]}')
    if stdout:
        stdout.parent.mkdir(parents=True, exist_ok=True)
        stdout.write_text(r.stdout, encoding='utf-8', newline='\n')


def newer(out, *ins):
    return out.is_file() and all(out.stat().st_mtime >= Path(i).stat().st_mtime for i in ins)


def generate():
    s, inc = SRC / 'src', SRC / 'src/include'
    for d in ('catalog', 'utils', 'nodes', 'storage'):
        (INC / d).mkdir(parents=True, exist_ok=True)
    stamp = GEN / 'perl-stamp'
    if not stamp.is_file():
        cat = makevars(inc / 'catalog/Makefile', {'top_srcdir': str(SRC).replace('\\', '/')})
        headers = [inc / 'catalog' / h for h in cat['CATALOG_HEADERS'].split()]
        perl(s / 'backend/catalog/genbki.pl', f'--include-path={inc.as_posix()}/', f'--set-version={MAJOR}',
             f'--output={(INC / "catalog").as_posix()}/', *[h.as_posix() for h in headers])
        perl('-I', s / 'backend/catalog', s / 'backend/utils/Gen_fmgrtab.pl', f'--include-path={inc.as_posix()}/',
             f'--output={(INC / "utils").as_posix()}/', (inc / 'catalog/pg_proc.dat').as_posix())
        perl(s / 'backend/utils/generate-errcodes.pl', '--outfile', (INC / 'utils/errcodes.h').as_posix(), (s / 'backend/utils/errcodes.txt').as_posix())
        perl(s / 'backend/utils/misc/gen_guc_tables.pl', (s / 'backend/utils/misc/guc_parameters.dat').as_posix(),
             (INC / 'utils/guc_tables.inc.c').as_posix())
        perl(s / 'backend/utils/activity/generate-wait_event_types.pl', '--outdir', (INC / 'utils').as_posix(), '--code',
             (s / 'backend/utils/activity/wait_event_names.txt').as_posix())
        perl('-n', s / 'backend/utils/Gen_dummy_probes.pl', s / 'backend/utils/probes.d', stdout=INC / 'utils/probes.h')
        nodes = makevars(s / 'backend/nodes/Makefile')
        perl(s / 'backend/nodes/gen_node_support.pl', '--outdir', (INC / 'nodes').as_posix(),
             *[(inc / h).as_posix() for h in nodes['node_headers'].split()])
        perl(s / 'backend/storage/lmgr/generate-lwlocknames.pl', '--outdir', (INC / 'storage').as_posix(),
             (inc / 'storage/lwlocklist.h').as_posix(), (s / 'backend/utils/activity/wait_event_names.txt').as_posix())
        (GEN / 'src/common').mkdir(parents=True, exist_ok=True)
        perl(s / 'tools/gen_keywordlist.pl', '--extern', '-o', (GEN / 'src/common').as_posix(), (inc / 'parser/kwlist.h').as_posix())
        pl = GEN / 'src/pl/plpgsql/src'
        pl.mkdir(parents=True, exist_ok=True)
        for kind, var in (('reserved', 'ReservedPLKeywords'), ('unreserved', 'UnreservedPLKeywords')):
            perl(s / 'tools/gen_keywordlist.pl', '--varname', var, '-o', pl.as_posix(), (s / f'pl/plpgsql/src/pl_{kind}_kwlist.h').as_posix())
        perl(s / 'pl/plpgsql/src/generate-plerrcodes.pl', (s / 'backend/utils/errcodes.txt').as_posix(), stdout=pl / 'plerrcodes.h')
        psql = GEN / 'src/bin/psql'
        psql.mkdir(parents=True, exist_ok=True)
        perl(s / 'bin/psql/create_help.pl', '--docdir', (SRC / 'doc/src/sgml/ref').as_posix(), '--basename', 'sql_help', '--outdir', psql.as_posix())
        perl(s / 'bin/psql/gen_tabcomplete.pl', (s / 'bin/psql/tab-complete.in.c').as_posix(), '--outfile', (psql / 'tab-complete.c').as_posix())
        snow = GEN / 'src/backend/snowball'
        snow.mkdir(parents=True, exist_ok=True)
        perl(s / 'backend/snowball/snowball_create.pl', '--input', (s / 'backend/snowball').as_posix(), '--outdir', snow.as_posix())
        stamp.write_text('done\n')
        print('build_postgres: generated the catalog, node, keyword and help sources')


def grammar(d, base):
    """`base`.c in GEN for a .y or .l of the folder `d`; None if there is neither."""
    out = GEN / d / f'{base}.c'
    y, lex = SRC / d / f'{base}.y', SRC / d / f'{base}.l'
    if not y.is_file() and not lex.is_file():
        return None
    out.parent.mkdir(parents=True, exist_ok=True)
    if y.is_file():
        if not newer(out, y):
            must(BISON, '-Wno-deprecated', '-d', '-o', out, y, what=f'bison {base}')
            # The header is included by other folders as "FOLDER/NAME.h".
            top = Path(d).parts[2] if len(Path(d).parts) > 2 and Path(d).parts[1] == 'backend' else None
            if top:
                (INC / top).mkdir(parents=True, exist_ok=True)
                shutil.copyfile(out.with_suffix('.h'), INC / top / f'{base}.h')
    elif not newer(out, lex):
        must(FLEX, *FLEXFLAGS.get(base, []), '-o', out, lex, what=f'flex {base}')
    return out


# ---- compiling -----------------------------------------------------------------------

def includes(d):
    return [f'-I{GEN / d}', f'-I{SRC / d}', f'-I{INC}', f'-I{INC / "catalog"}', f'-I{INC / "utils"}', f'-I{INC / "nodes"}',
            f'-I{INC / "storage"}', f'-I{SRC / "src/include"}']


# Changes to PostgreSQL's source for PrismOS: {file: [(text, its replacement)]}. A changed
# file is written to the same place under GEN, where it is found before the original.
PATCHES = {
    # The store keeps no mode for a folder (every folder reads as 0755): who may open a
    # folder is decided by the principal it belongs to, not by mode bits, and no other
    # principal can reach a service's home. So the data folder's mode says nothing here
    # and is not asked for, as on Windows.
    'src/backend/utils/init/miscinit.c': [
        ('#if !defined(WIN32) && !defined(__CYGWIN__)\n\tif (stat_buf.st_mode & PG_MODE_MASK_GROUP)',
         '#if 0\t\t\t\t\t\t\t/* PrismOS: tools/build_postgres.py */\n\tif (stat_buf.st_mode & PG_MODE_MASK_GROUP)'),
    ],
    # A Unix socket's name is not a file on PrismOS (nothing is at the path in the store;
    # the name is known among the linked processes of one principal, and to no one else,
    # whatever mode is asked). So there is no file whose mode could be set.
    'src/backend/libpq/pqcomm.c': [
        ('\tif (chmod(sock_path, Unix_socket_permissions) == -1)\n',
         '\tif (0 && chmod(sock_path, Unix_socket_permissions) == -1)\t/* PrismOS: tools/build_postgres.py */\n'),
    ],
}


def patch():
    for rel, edits in PATCHES.items():
        text = (SRC / rel).read_text(encoding='utf-8')
        for old, new in edits:
            if text.count(old) != 1:
                sys.exit(f'build_postgres: {rel}: the text to change is there {text.count(old)} times: {old[:60]!r}')
            text = text.replace(old, new)
        write_if_changed(GEN / rel, text)


def source(d, base, also=()):
    for folder in (GEN / d, SRC / d, *[SRC / a for a in also], INC / 'utils'):
        if (folder / f'{base}.c').is_file():
            return folder / f'{base}.c'
    return grammar(d, base)


class Build:
    def __init__(self):
        self.jobs = []

    def add(self, d, objs, flags=(), suffix='', also=(), rename=None):
        """Objects of folder `d`; returns their paths."""
        out = []
        for o in objs:
            base = o[:-2]
            src = source(d, (rename or {}).get(base, base), also)
            if src is None:
                sys.exit(f'build_postgres: no source for {d}/{o}')
            obj = OBJ / d / f'{base}{suffix}.o'
            self.jobs.append((src, obj, [*includes(d), *flags]))
            out.append(obj)
        return out

    def run(self):
        headers = max((p.stat().st_mtime for p in INC.rglob('*') if p.is_file()), default=0)

        def one(job):
            src, obj, flags = job
            if obj.is_file() and obj.stat().st_mtime >= max(src.stat().st_mtime, headers):
                return None
            obj.parent.mkdir(parents=True, exist_ok=True)
            r = run(CC, *CFLAGS, *flags, '-c', src, '-o', obj)
            return (src, r.stderr) if r.returncode else ('', '')
        with concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
            results = list(pool.map(one, self.jobs))
        failed = [(s, e) for r in results if r for s, e in [r] if s]
        built = sum(1 for r in results if r)
        if failed:
            for s, e in failed[:6]:
                print(f'--- {s}\n{e[:3000]}')
            sys.exit(f'build_postgres: {len(failed)} of {len(self.jobs)} files did not compile')
        print(f'build_postgres: {len(self.jobs)} objects ({built} compiled now)')
        self.jobs = []


def archive(name, objs):
    lib = WORK / 'lib' / name
    lib.parent.mkdir(parents=True, exist_ok=True)
    lib.unlink(missing_ok=True)
    rsp = lib.with_suffix('.rsp')
    rsp.write_text('\n'.join(str(o).replace('\\', '/') for o in objs) + '\n')
    must(AR, 'rcs', lib, f'@{rsp}', what=f'ar {name}')
    return lib


def link(name, objs, libs):
    BIN.mkdir(parents=True, exist_ok=True)
    rsp = WORK / f'{name}.rsp'
    rsp.write_text('\n'.join(str(o).replace('\\', '/') for o in [*objs, *libs]) + '\n')
    must(CC, '-static', '-o', BIN / name, f'@{rsp}', '-lm', '-lpthread', what=f'link {name}')
    print(f'build_postgres: {name}: {(BIN / name).stat().st_size:,} bytes')


# ---- the modules that are linked in --------------------------------------------------

MODULES_C = r'''/* Generated by tools/build_postgres.py: the modules linked into this program, for dfmgr.c. */
#include <string.h>
#include <stddef.h>
struct sym { const char *name; void *at; };
struct mod { const char *name; const struct sym *syms; int count; };
%(externs)s
%(tables)s
static const struct mod mods[] = {
%(mods)s
};
static char refusal[256];
void *prism_pg_dlopen(const char *path, int flags)
{
	const char *base = strrchr(path, '/');
	base = base ? base + 1 : path;
	size_t n = strlen(base);
	if (n > 3 && !strcmp(base + n - 3, ".so"))
		n -= 3;
	(void) flags;
	for (size_t i = 0; i < sizeof mods / sizeof mods[0]; i++)
		if (strlen(mods[i].name) == n && !memcmp(mods[i].name, base, n))
			return (void *) &mods[i];
	strcpy(refusal, "this PostgreSQL has its modules linked in; no other can be loaded");
	return NULL;
}
void *prism_pg_dlsym(void *handle, const char *name)
{
	const struct mod *m = handle;
	for (int i = 0; i < m->count; i++)
		if (!strcmp(m->syms[i].name, name))
			return m->syms[i].at;
	strcpy(refusal, "no such symbol in the module");
	return NULL;
}
int prism_pg_dlclose(void *handle) { (void) handle; return 0; }
char *prism_pg_dlerror(void) { return refusal; }
'''
DL = ['-Ddlopen=prism_pg_dlopen', '-Ddlsym=prism_pg_dlsym', '-Ddlclose=prism_pg_dlclose', '-Ddlerror=prism_pg_dlerror']


def ident(name):
    return re.sub(r'\W', '_', name)


def module_table(modules):
    """prism_modules.c for {module name: its objects} (already compiled)."""
    externs, tables, mods, seen = [], [], [], {}
    for name, objs in modules.items():
        rsp = WORK / 'nm.rsp'
        rsp.write_text('\n'.join(str(o).replace('\\', '/') for o in objs) + '\n')
        syms = sorted({line.split()[-1] for line in must(NM, '--defined-only', '-g', f'@{rsp}', what='nm').splitlines()
                       if re.match(r'^[0-9a-f]+ [TDRB] ', line)})
        rows = []
        for sym in syms:
            if sym in seen and seen[sym] != name:
                sys.exit(f'build_postgres: {sym} is defined by the modules {seen[sym]} and {name}')
            seen[sym] = name
            externs.append(f'extern char {sym}[];')
            public = {f'Pg_magic_func_{ident(name)}': 'Pg_magic_func', f'_PG_init_{ident(name)}': '_PG_init'}.get(sym, sym)
            rows.append(f'\t{{"{public}", {sym}}},')
        tables.append(f'static const struct sym syms_{ident(name)}[] = {{\n' + '\n'.join(rows) + '\n};')
        mods.append(f'\t{{"{name}", syms_{ident(name)}, {len(rows)}}},')
    path = GEN / 'prism_modules.c'
    write_if_changed(path, MODULES_C % {'externs': '\n'.join(externs), 'tables': '\n'.join(tables), 'mods': '\n'.join(mods)})
    return path


def module_flags(name):
    return [f'-DPg_magic_func=Pg_magic_func_{ident(name)}', f'-D_PG_init=_PG_init_{ident(name)}']


# ---- everything ----------------------------------------------------------------------

def build():
    generate()
    patch()
    b = Build()
    fe = ['-DFRONTEND']
    val = [f'-DVAL_{k}="\\"{v}\\""' for k, v in (('CC', 'x86_64-prismos-cc'), ('CPPFLAGS', '-D_GNU_SOURCE'), ('CFLAGS', ' '.join(CFLAGS[:3])),
                                                 ('CFLAGS_SL', ''), ('LDFLAGS', '-static'), ('LDFLAGS_EX', ''), ('LDFLAGS_SL', ''), ('LIBS', '-lm'))]
    # src/port and src/common, each for programs (FRONTEND) and for the server.
    port = makevars(SRC / 'src/port/Makefile', {'LIBOBJS': ' '.join(LIBOBJS)})['OBJS'].split()
    common = makevars(SRC / 'src/common/Makefile')
    port_fe = b.add('src/port', port, fe)
    port_srv = b.add('src/port', port, suffix='_srv')
    # (Without USE_PRIVATE_ENCODING_FUNCS: that keeps a program's copy of the encoding names
    # apart from a shared libpq's. Here libpq is linked in, and there is one copy.)
    common_fe = b.add('src/common', common['OBJS_FRONTEND'].split(), [*fe, *val])
    common_srv = b.add('src/common', common['OBJS_COMMON'].split(), val, suffix='_srv')
    # The server.
    backend = []
    for d, objs in backend_dirs('src/backend'):
        rename = {'pg_sema': 'posix_sema', 'pg_shmem': 'sysv_shmem'} if d.endswith('backend/port') else None
        for o in objs:
            backend += b.add(d, [o], DL if o == 'dfmgr.o' else (), rename=rename)
    tz = makevars(SRC / 'src/timezone/Makefile')
    # Zones are read from the system's time zone data (the `tzdata` package: tools/build_tzdata.py),
    # as --with-system-tzdata does: this build installs no zone files of its own.
    (GEN / 'prism_tz.h').write_text('#define SYSTEMTZDIR "/usr/share/zoneinfo"\n')
    systz = ['-include', GEN / 'prism_tz.h']
    backend += b.add('src/timezone', [o for o in tz['OBJS'].split() if o in ('localtime.o', 'pgtz.o', 'strftime.o')], systz)
    # The modules.
    modules = {}
    v = makevars(SRC / 'src/pl/plpgsql/src/Makefile')
    modules['plpgsql'] = b.add('src/pl/plpgsql/src', v['OBJS'].split(), module_flags('plpgsql'))
    v = makevars(SRC / 'src/backend/snowball/Makefile')
    snow = [f'-I{SRC / "src/include/snowball"}', f'-I{SRC / "src/include/snowball/libstemmer"}']
    modules['dict_snowball'] = b.add('src/backend/snowball', v['OBJS'].split(), [*snow, *module_flags('dict_snowball')],
                                     also=('src/backend/snowball/libstemmer',))
    for d in sorted((SRC / 'src/backend/utils/mb/conversion_procs').iterdir()):
        if d.is_dir():
            more = makevars(d / 'Makefile').get('OBJS', '').split()  # (proc.mk adds NAME.o)
            modules[d.name] = b.add(f'src/backend/utils/mb/conversion_procs/{d.name}', [f'{d.name}.o', *more], module_flags(d.name))
    # The programs' libraries and the programs.
    libpq_dir = f'-I{SRC / "src/interfaces/libpq"}'
    v = makevars(SRC / 'src/interfaces/libpq/Makefile')
    libpq = b.add('src/interfaces/libpq', [*v['OBJS'].split(), *v.get('OBJS_STATIC', '').split()],
                  [*fe, f'-I{SRC / "src/port"}', '-DSO_MAJOR_VERSION=5'])
    v = makevars(SRC / 'src/fe_utils/Makefile')
    feutils = b.add('src/fe_utils', v['OBJS'].split(), [*fe, libpq_dir, '-DFD_SETSIZE=1024'])
    programs = {}
    for name, d, extra, also in (('initdb', 'src/bin/initdb', [f'-I{SRC / "src/timezone"}', *systz], ('src/timezone',)),
                                 ('pg_ctl', 'src/bin/pg_ctl', [], ()), ('psql', 'src/bin/psql', [], ()),
                                 ('pgbench', 'src/bin/pgbench', ['-DFD_SETSIZE=1024'], ())):
        v = makevars(SRC / d / 'Makefile')
        programs[name] = b.add(d, v['OBJS'].split(), [*fe, libpq_dir, *extra], also=also)
    # The time zone compiler, for tools/build_tzdata.py (run on PrismOS: `run tz-build`).
    programs['zic'] = b.add('src/timezone', ['zic.o'], fe)
    b.run()
    table = module_table(modules)
    extra = b.add('.', ['prism_modules.o'], also=())  # found in GEN
    b.run()
    lib_port, lib_common = archive('libpgport.a', port_fe), archive('libpgcommon.a', common_fe)
    lib_port_srv, lib_common_srv = archive('libpgport_srv.a', port_srv), archive('libpgcommon_srv.a', common_srv)
    lib_pq, lib_fe = archive('libpq.a', libpq), archive('libpgfeutils.a', feutils)
    link('postgres', [*backend, *[o for objs in modules.values() for o in objs], *extra], [lib_common_srv, lib_port_srv])
    for name, objs in programs.items():
        link(name, objs, [lib_fe, lib_pq, lib_common, lib_port])
    return modules


# Functions the C library lacks that src/port carries (configure's LIBOBJS); set by main().
LIBOBJS = []


def share(modules):
    """The files of the app folder: {path under /app: bytes}."""
    s, files = SRC / 'src', {}

    def put(rel, path):
        files[rel] = path.read_bytes().replace(b'\r\n', b'\n')
    sh = 'share/postgresql'
    put(f'{sh}/postgres.bki', INC / 'catalog/postgres.bki')
    put(f'{sh}/system_constraints.sql', INC / 'catalog/system_constraints.sql')
    for name in ('system_functions.sql', 'system_views.sql', 'information_schema.sql', 'sql_features.txt'):
        put(f'{sh}/{name}', s / 'backend/catalog' / name)
    put(f'{sh}/postgresql.conf.sample', s / 'backend/utils/misc/postgresql.conf.sample')
    put(f'{sh}/pg_hba.conf.sample', s / 'backend/libpq/pg_hba.conf.sample')
    put(f'{sh}/pg_ident.conf.sample', s / 'backend/libpq/pg_ident.conf.sample')
    put(f'{sh}/pg_hosts.conf.sample', s / 'backend/libpq/pg_hosts.conf.sample')
    put(f'{sh}/pg_service.conf.sample', s / 'interfaces/libpq/pg_service.conf.sample')
    put(f'{sh}/psqlrc.sample', s / 'bin/psql/psqlrc.sample')
    put(f'{sh}/errcodes.txt', s / 'backend/utils/errcodes.txt')
    put(f'{sh}/snowball_create.sql', GEN / 'src/backend/snowball/snowball_create.sql')
    for p in sorted((s / 'pl/plpgsql/src').glob('plpgsql*.sql')) + [s / 'pl/plpgsql/src/plpgsql.control']:
        put(f'{sh}/extension/{p.name}', p)
    for p in sorted((s / 'timezone/tznames').iterdir()):
        if p.is_file() and p.suffix in ('', '.txt') and p.name not in ('Makefile', 'README'):
            put(f'{sh}/timezonesets/{p.name}', p)
    # The time zone data as text, for zic (`run tz-build`).
    put('tz/tzdata.zi', s / 'timezone/data/tzdata.zi')
    for p in sorted((s / 'backend/tsearch/dicts').iterdir()):
        if p.is_file() and p.suffix != '.build' and p.name != 'Makefile':
            put(f'{sh}/tsearch_data/{p.name}', p)
    for p in sorted((s / 'backend/snowball/stopwords').glob('*.stop')):
        put(f'{sh}/tsearch_data/{p.name}', p)
    for name in modules:
        files[f'lib/postgresql/{name}.so'] = f'{name}: linked into postgres (tools/build_postgres.py)\n'.encode()
    check = ROOT / 'ports/postgres/check'
    if check.is_dir():
        for p in sorted(check.iterdir()):
            if p.suffix != '.c':
                put(f'check/{p.name}', p)
    return files


RIGHTS = 'services = ["net", "store", "spawn"]\n'


def stage(modules):
    sys.path.insert(0, str(ROOT / 'tools'))
    import build_node_app
    files = share(modules)
    build_node_app.pack(files, 'postgres')
    programs = OUT / 'sdk-programs'
    for name in ('postgres', 'initdb', 'pg_ctl', 'psql', 'pgbench'):
        manifest = WORK / f'{name}.manifest.toml'
        manifest.write_text(f'# PostgreSQL {VERSION} for PrismOS (tools/build_postgres.py): `{name}`; share/ and lib/ are its app folder.\n'
                            f'[program]\nname = "{name}"\nmemory = "1024M"\nnetwork = "dhcp"\n\n[[component]]\nname = "{name}"\nbinary = "{name}"\n'
                            f'app = "postgres-app.tar"\n{RIGHTS}', newline='\n')
        must('cargo', 'xtask', 'sdk-add', BIN / name, manifest, what='sdk-add')
        # What a shell, or another of these programs, starts as /bin/NAME: the same binary
        # with its caller's app folder and rights (as the shell tools and bin-python).
        (programs / f'bin-{name}.manifest.toml').write_text(
            f'# `{name}` started by a program (/bin/{name}): its caller\'s app folder and rights.\n'
            f'[program]\nname = "bin-{name}"\n\n[[component]]\nname = "bin-{name}"\nbinary = "{name}"\n{RIGHTS}', newline='\n')
    # zic as /bin/zic, and the program that runs it and hands the zones to the build PC.
    manifest = WORK / 'zic.manifest.toml'
    manifest.write_text('# PostgreSQL\'s time zone compiler (tools/build_postgres.py), for `run tz-build`.\n'
                        f'[program]\nname = "zic"\nmemory = "256M"\n\n[[component]]\nname = "zic"\nbinary = "zic"\napp = "postgres-app.tar"\n{RIGHTS}', newline='\n')
    must('cargo', 'xtask', 'sdk-add', BIN / 'zic', manifest, what='sdk-add')
    (programs / 'bin-zic.manifest.toml').write_text(
        '# `zic` started by a program (/bin/zic): its caller\'s app folder and rights.\n'
        f'[program]\nname = "bin-zic"\n\n[[component]]\nname = "bin-zic"\nbinary = "zic"\n{RIGHTS}', newline='\n')
    must(CC, '-static', '-O2', '-Wall', '-o', BIN / 'tz-build', ROOT / 'ports/tzdata/tz-build.c', what='tz-build')
    manifest = WORK / 'tz-build.manifest.toml'
    manifest.write_text('# `run tz-build`: the time zone data compiled by zic and printed for tools/build_tzdata.py.\n'
                        '[program]\nname = "tz-build"\nkind = "service"\nsingleton = true\nautostart = false\nmemory = "256M"\n\n'
                        '[[component]]\nname = "tz-build"\nbinary = "tz-build"\napp = "postgres-app.tar"\n'
                        'services = ["store", "spawn"]\n', newline='\n')
    must('cargo', 'xtask', 'sdk-add', BIN / 'tz-build', manifest, what='sdk-add')
    # The check: a program that hands over to the shell with ports/postgres/check/pg-check.sh.
    must(CC, '-static', '-O2', '-o', BIN / 'pg-check', ROOT / 'ports/postgres/check/pg-check.c', what='pg-check')
    manifest = WORK / 'pg-check.manifest.toml'
    manifest.write_text('# `run pg-check`: PostgreSQL checked from a shell (ports/postgres/check/pg-check.sh).\n'
                        '[program]\nname = "pg-check"\nkind = "service"\nsingleton = true\nautostart = false\nmemory = "2048M"\n'
                        'network = "dhcp"\n\n[[component]]\nname = "pg-check"\nbinary = "pg-check"\napp = "postgres-app.tar"\n'
                        f'{RIGHTS}', newline='\n')
    must('cargo', 'xtask', 'sdk-add', BIN / 'pg-check', manifest, what='sdk-add')
    # The same program for the power-cut test (tools/test_power_cut.py): the script's `cut` stage.
    (OUT / 'sdk-programs/pg-cut.manifest.toml').write_text(
        '# `run pg-cut`: rows committed one by one until QEMU is killed; then what recovery finds (pg-check.sh, stage cut).\n'
        '[program]\nname = "pg-cut"\nkind = "service"\nsingleton = true\nautostart = false\nmemory = "2048M"\n'
        'network = "dhcp"\n\n[[component]]\nname = "pg-cut"\nbinary = "pg-check"\nargs = "cut"\napp = "postgres-app.tar"\n'
        f'{RIGHTS}', newline='\n')
    # The package `cargo xtask publish` carries: the five programs, each also as /bin/NAME, and their archive.
    import native_pkg
    names = ('postgres', 'initdb', 'pg_ctl', 'psql', 'pgbench')
    native_pkg.stage('postgres', [programs / n for n in names] + [programs / f'{n}.manifest.toml' for n in names] + [programs / f'bin-{n}.manifest.toml' for n in names]
                     + [('postgres-app.tar', native_pkg.archive({k: v for k, v in files.items() if not k.startswith('check/')}))])
    print(f'build_postgres: staged postgres, initdb, pg_ctl, psql, pgbench and postgres-app.tar ({len(files)} files)')


def main():
    what = sys.argv[1] if len(sys.argv) > 1 else 'all'
    for tool in (CC, BISON, FLEX):
        if not Path(tool).is_file():
            sys.exit(f'build_postgres: {tool} is missing')
    if not SRC.is_dir():
        sys.exit(f'build_postgres: {SRC} is missing')
    answers = config()
    if what == 'config':
        return
    # src/port's replacements for what the C library lacks (configure's AC_REPLACE_FUNCS).
    for f in ('explicit_bzero', 'getopt', 'getpeereid', 'inet_aton', 'mkdtemp', 'strlcat', 'strlcpy', 'strsep', 'timingsafe_bcmp'):
        if f'HAVE_{f.upper()}' not in answers:
            LIBOBJS.append(f'{f}.o')
    if 'HAVE_GETOPT_LONG' not in answers:
        LIBOBJS.append('getopt_long.o')
    modules = build()
    stage(modules)


if __name__ == '__main__':
    main()
