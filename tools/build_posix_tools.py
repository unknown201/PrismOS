"""Build the POSIX shell and tools for native programs: busybox, with the SDK.

    cargo xtask sdk
    python tools/build_posix_tools.py          # build and stage
    cargo xtask build && cargo xtask probe-boot --service redis

Input, not fetched here (docs/proposals/2026-11-29-native-node.md lists where it came
from and its digest): out/src/busybox-1.38.0.

busybox's own build (Kbuild, a `conf` program, host programs and shell scripts) wants a
Linux host. This script does what that build does, for one fixed configuration:

  - the configuration: every option of the tree with its type and default is read from
    the `//config:` lines and the Config files; the options in ENABLED are on, VALUES
    sets numbers and strings, every other switch is off (include/autoconf.h);
  - include/applets.h and include/usage.h, from the `//applet:` and `//usage:` lines;
  - include/applet_tables.h and NUM_APPLETS.h, which busybox makes with a host program
    (applets/applet_tables.c): here the SDK's preprocessor expands the table and this
    script writes the same file;
  - the list of sources, from the `//kbuild:` lines and the Kbuild files.

The source is copied to out/posix-tools/src first and patched there (ports/busybox/*.patch,
none needed so far); the copy under out/src stays as it was unpacked.

One program comes out, `posix-tools` (busybox answers to the name it is started under),
and one manifest a tool, `bin-NAME`: procd gives a C-library program that starts `NAME`
(`/bin/NAME`, or by the search path) the program `bin-NAME` when there is one.
"""

import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
SDK = OUT / 'sdk'
VERSION = '1.38.0'
SOURCE = OUT / f'src/busybox-{VERSION}'
BUILD = OUT / 'posix-tools'
EXE = '.exe' if os.name == 'nt' else ''
CC = SDK / f'bin/x86_64-prismos-cc{EXE}'
STRIP = SDK / f'bin/x86_64-prismos-strip{EXE}'

# The tools: the applets' option names. Each is a program `bin-<name>` (TOOLS below
# names them as programs start them).
ENABLED = '''
BUSYBOX LFS LONG_OPTS STATIC FEATURE_PREFER_APPLETS FEATURE_SH_STANDALONE FEATURE_SH_NOFORK
FEATURE_BUFFERS_USE_MALLOC FEATURE_NON_POSIX_CP FLOAT_DURATION FEATURE_HUMAN_READABLE
INCLUDE_SUSv2 NO_DEBUG_LIB

ASH SH_IS_ASH BASH_IS_NONE SHELL_ASH ASH_INTERNAL_GLOB ASH_BASH_COMPAT ASH_JOB_CONTROL ASH_ALIAS
ASH_RANDOM_SUPPORT ASH_ECHO ASH_PRINTF ASH_TEST ASH_GETOPTS ASH_CMDCMD
FEATURE_SH_MATH FEATURE_SH_MATH_64 FEATURE_SH_MATH_BASE FEATURE_SH_EXTRA_QUIET FEATURE_SH_READ_FRAC

PWD ENV SED CAT FEATURE_CATN FEATURE_CATV ECHO FEATURE_FANCY_ECHO
LS FEATURE_LS_FILETYPES FEATURE_LS_FOLLOWLINKS FEATURE_LS_RECURSIVE FEATURE_LS_SORTFILES FEATURE_LS_TIMESTAMPS FEATURE_LS_USERNAME
SLEEP FEATURE_FANCY_SLEEP TRUE FALSE TEST TEST1 TEST2 FEATURE_TEST_64
MKDIR RM CP MV HEAD FEATURE_FANCY_HEAD TAIL FEATURE_FANCY_TAIL
GREP EGREP FGREP FEATURE_GREP_CONTEXT SORT FEATURE_SORT_BIG WC FEATURE_WC_LARGE

PRINTF EXPR EXPR_MATH_SUPPORT_64 BASENAME DIRNAME TR FEATURE_TR_CLASSES FEATURE_TR_EQUIV CUT UNIQ TOUCH FEATURE_TOUCH_SUSV3 RMDIR LN CHMOD
TEE SEQ YES XARGS FEATURE_XARGS_SUPPORT_QUOTES FEATURE_XARGS_SUPPORT_ZERO_TERM FEATURE_XARGS_SUPPORT_REPL_STR
FIND FEATURE_FIND_PRINT0 FEATURE_FIND_MTIME FEATURE_FIND_PERM FEATURE_FIND_TYPE FEATURE_FIND_NEWER FEATURE_FIND_SIZE FEATURE_FIND_PRUNE
FEATURE_FIND_NOT FEATURE_FIND_PAREN FEATURE_FIND_PATH FEATURE_FIND_REGEX FEATURE_FIND_MAXDEPTH FEATURE_FIND_EXEC FEATURE_FIND_DEPTH FEATURE_FIND_DELETE FEATURE_FIND_EMPTY
WHICH UNAME MKTEMP READLINK FEATURE_READLINK_FOLLOW REALPATH DATE FEATURE_DATE_ISOFMT FEATURE_DATE_COMPAT AWK FEATURE_AWK_LIBM STAT FEATURE_STAT_FORMAT
'''.split()

# Numbers and strings that differ from the tree's defaults.
VALUES = {
    # busybox starts another of its tools by running itself again under the tool's name:
    # `/bin/sh` is this program (`bin-sh`).
    'BUSYBOX_EXEC_PATH': '"/bin/sh"',
    'FEATURE_COPYBUF_KB': '64',
    'UNAME_OSNAME': '"PrismOS"',
}

# What a program asks for (`/bin/NAME`) for each tool: one manifest each.
TOOLS = '''sh pwd env sed cat echo ls sleep true false test [ mkdir rm cp mv head tail grep egrep fgrep sort wc
printf expr basename dirname tr cut uniq touch rmdir ln chmod tee seq yes xargs find which uname mktemp readlink realpath date awk stat'''.split()

CFLAGS = ['-std=gnu99', '-Os', '-D_GNU_SOURCE', '-DNDEBUG', '-D_LARGEFILE_SOURCE', '-D_LARGEFILE64_SOURCE', '-D_FILE_OFFSET_BITS=64',
          f'-DBB_VER="{VERSION}"', '-funsigned-char', '-fno-strict-aliasing', '-ffunction-sections', '-fdata-sections',
          '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-w']

DIRS = '''applets archival archival/libarchive console-tools coreutils coreutils/libcoreutils debianutils klibc-utils e2fsprogs
editors findutils init libbb libbb/yescrypt libpwdgrp loginutils mailutils miscutils modutils networking networking/libiproute
networking/udhcp printutils procps runit selinux shell sysklogd util-linux util-linux/volume_id'''.split()


def die(text):
    sys.exit(f'build_posix_tools: {text}')


def marked(src, mark):
    """The `//<mark>:` lines of the tree's C files, in the order busybox's script takes
    them (`*/*.c` then `*/*/*.c`, each sorted by bytes), with the mark taken off."""
    out = []
    for depth in ('*/*.c', '*/*/*.c'):
        for f in sorted(src.glob(depth), key=lambda p: p.relative_to(src).as_posix().encode()):
            for line in f.read_text(encoding='utf-8', errors='replace').splitlines():
                if line.startswith(f'//{mark}:'):
                    out.append((f, line[len(mark) + 3:]))
    return out


def options(src):
    """Every option of the tree: name -> (type, first default or None)."""
    texts = ['\n'.join(line for _, line in marked(src, 'config'))]
    texts += [f.read_text(encoding='utf-8', errors='replace') for f in sorted(src.rglob('Config.src'))]
    texts.append((src / 'Config.in').read_text(encoding='utf-8', errors='replace'))
    found = {}
    for text in texts:
        name = None
        for line in text.splitlines():
            m = re.match(r'\s*(?:menu)?config\s+(\w+)\s*$', line)
            if m:
                name = m.group(1)
                found.setdefault(name, [None, None])
                continue
            if name is None:
                continue
            m = re.match(r'\s+(bool|int|hex|string|tristate)\b', line)
            if m and found[name][0] is None:
                found[name][0] = m.group(1)
                continue
            m = re.match(r'\s+default\s+("(?:[^"\\]|\\.)*"|\S+)', line)
            if m and found[name][1] is None:
                found[name][1] = m.group(1)
    return {n: (t or 'bool', d) for n, (t, d) in found.items()}


def autoconf(opts):
    wrong = [n for n in ENABLED if opts.get(n, ('',))[0] != 'bool']
    if wrong:
        die(f'not switches of busybox {VERSION}: {" ".join(wrong)}')
    for n in VALUES:
        if n not in opts or opts[n][0] == 'bool':
            die(f'{n} is not a number or a string of busybox {VERSION}')
    out = ['/* Made by tools/build_posix_tools.py: the configuration of the PrismOS tools. */', '#define AUTOCONF_TIMESTAMP "PrismOS"']
    for n in sorted(opts):
        kind, default = opts[n]
        if kind == 'bool':
            value = '1' if n in ENABLED else None
        else:
            value = VALUES.get(n, default if default is not None else ('""' if kind == 'string' else '0'))
        if value is None:
            out += [f'#undef CONFIG_{n}', f'#define ENABLE_{n} 0', f'#define IF_{n}(...)', f'#define IF_NOT_{n}(...) __VA_ARGS__']
        else:
            out += [f'#define CONFIG_{n} {value}', f'#define ENABLE_{n} 1', f'#define IF_{n}(...) __VA_ARGS__', f'#define IF_NOT_{n}(...)']
    return '\n'.join(out) + '\n'


def inserted(template, lines, header):
    """busybox's `generate`: the template with the lines in place of its INSERT line."""
    before, _, after = template.read_text(encoding='utf-8').partition('\nINSERT\n')
    return f'{header}\n{before}\n' + ''.join(l + '\n' for l in lines) + after


def usage_lines(src):
    out = []
    for _, line in marked(src, 'usage'):
        out.append(f'{line} \\' if line[:1] in (' ', '\t') else f'\n{line} \\')
    return out


def sources(src, on):
    """The C files of the configuration, as the Kbuild files and `//kbuild:` lines say."""
    files = []
    for d in DIRS:
        folder = src / d
        rules = []
        if (folder / 'Kbuild.src').is_file():
            rules += (folder / 'Kbuild.src').read_text(encoding='utf-8').splitlines()
        for f in sorted(folder.glob('*.c')):
            rules += [l[len('//kbuild:'):] for l in f.read_text(encoding='utf-8', errors='replace').splitlines() if l.startswith('//kbuild:')]
        for rule in rules:
            m = re.match(r'\s*(?:lib|obj)-(y|\$\(CONFIG_(\w+)\))\s*\+?=\s*(.*)$', rule)
            if not m or not (m.group(1) == 'y' or m.group(2) in on):
                continue
            for obj in m.group(3).split():
                if obj.endswith('.o') and (folder / (obj[:-2] + '.c')).is_file() and folder / (obj[:-2] + '.c') not in files:
                    files.append(folder / (obj[:-2] + '.c'))
    return files


def applet_tables(src):
    """What applets/applet_tables.c prints, from the table as the preprocessor expands it."""
    probe = src / 'applets/prism_table.c'
    probe.write_text('#include "../include/autoconf.h"\n#include "../include/applet_metadata.h"\n#include "../include/applets.h"\n', encoding='utf-8')
    r = subprocess.run([str(CC), '-E', '-P', str(probe)], capture_output=True, text=True)
    probe.unlink()
    if r.returncode:
        die(f'the applet table did not expand:\n{r.stderr[-3000:]}')
    rows = re.findall(r'\{\s*"([^"]+)",\s*"([^"]+)",\s*\w+,\s*\w+(?:,\s*(\d))?(?:,\s*(\d))?\s*,?\s*\}', r.stdout)
    rows = sorted(((n, m, int(x or 0), int(f or 0)) for n, m, x, f in rows), key=lambda row: row[0].encode())
    names = [row[0] for row in rows]
    if len(set(names)) != len(names) or not rows:
        die('the applet table is empty or names a tool twice')
    n = len(rows)
    known = 8 if n >= 128 else 4 if n >= 32 else 0
    out = ["/* This is a generated file, don't edit */", '', f'#define NUM_APPLETS {n}']
    if n == 1:
        out += [f'#define SINGLE_APPLET_STR "{rows[0][0]}"', f'#define SINGLE_APPLET_MAIN {rows[0][1]}_main']
    out += [f'#define KNOWN_APPNAME_OFFSETS {known}', '']
    if known:
        offsets, at = [], 0
        index = [i * n // known for i in range(known)]
        for i, name in enumerate(names):
            if i in index[1:]:
                offsets.append(at)
            at += len(name) + 1
        out += ['const uint16_t applet_nameofs[] ALIGN2 = {'] + [f'{o},' for o in offsets] + ['};', '']
    out += ['const char applet_names[] ALIGN1 = ""'] + [f'"{name}" "\\0"' for name in names] + [';', '']
    out += [f'#define APPLET_NO_{name} {i}' for i, name in enumerate(names) if re.fullmatch(r'\w+', name)] + ['']
    out += ['#ifndef SKIP_applet_main', 'int (*const applet_main[])(int argc, char **argv) = {'] + [f'{row[1]}_main,' for row in rows] + ['};', '#endif', '']
    flags = [row[3] + (row[2] << 1) for row in rows]
    packed = [sum(v << (2 * k) for k, v in enumerate(flags[i:i + 4])) for i in range(0, n, 4)]
    out += ['const uint8_t applet_flags[] ALIGN1 = {'] + [f'0x{v:02x},' for v in packed] + ['};', '']
    return '\n'.join(out) + '\n', n, names


def build():
    if not CC.is_file():
        die('no out/sdk (cargo xtask sdk)')
    if not SOURCE.is_dir():
        die(f'no out/src/busybox-{VERSION}')
    src = BUILD / 'src'
    shutil.rmtree(BUILD, ignore_errors=True)
    BUILD.mkdir(parents=True)
    shutil.copytree(SOURCE, src)
    for patch in sorted((ROOT / 'ports/busybox').glob('*.patch')):
        r = subprocess.run(['git', 'apply', '--directory', src.relative_to(ROOT).as_posix(), str(patch)], cwd=ROOT, capture_output=True, text=True)
        if r.returncode:
            die(f'{patch.name} does not apply:\n{r.stderr}')
    opts = options(src)
    inc = src / 'include'
    (inc / 'autoconf.h').write_text(autoconf(opts), encoding='utf-8', newline='\n')
    (inc / 'applets.h').write_text(inserted(inc / 'applets.src.h', [l for _, l in marked(src, 'applet')], '/* DO NOT EDIT. This file is generated from applets.src.h */'), encoding='utf-8', newline='\n')
    (inc / 'usage.h').write_text(inserted(inc / 'usage.src.h', usage_lines(src), '/* DO NOT EDIT. This file is generated from usage.src.h */'), encoding='utf-8', newline='\n')
    # No usage texts (they need a host program to pack), no scripts inside, the plain buffer.
    (inc / 'usage_compressed.h').write_text('#define UNPACKED_USAGE ""\n#define UNPACKED_USAGE_LENGTH 1\n', newline='\n')
    (inc / 'embedded_scripts.h').write_text('#define NUM_SCRIPTS 0\n', newline='\n')
    (inc / 'common_bufsiz.h').write_text('enum { COMMON_BUFSIZE = 1024 };\nextern char bb_common_bufsiz1[];\n#define setup_common_bufsiz() ((void)0)\n', newline='\n')
    tables, count, names = applet_tables(src)
    (inc / 'applet_tables.h').write_text(tables, encoding='utf-8', newline='\n')
    (inc / 'NUM_APPLETS.h').write_text(f'#define NUM_APPLETS {count}\n', newline='\n')
    missing = [t for t in TOOLS if t not in names]
    if missing:
        die(f'the configuration has no tool named {", ".join(missing)}')

    files = sources(src, set(ENABLED))
    objs = BUILD / 'obj'
    objs.mkdir()
    log = BUILD / 'build.log'

    def compile_one(f):
        rel = f.relative_to(src)
        obj = objs / (rel.as_posix().replace('/', '__')[:-2] + '.o')
        r = subprocess.run([str(CC), *CFLAGS, '-include', str(inc / 'autoconf.h'), '-I', str(inc), '-I', str(src / 'libbb'),
                            f'-DKBUILD_BASENAME="{f.stem}"', f'-DKBUILD_MODNAME="{f.stem}"', '-c', str(f), '-o', str(obj)], capture_output=True, text=True, errors='replace')
        return rel.as_posix(), obj, r.returncode, r.stderr

    failed = []
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool, open(log, 'w', encoding='utf-8') as out:
        results = list(pool.map(compile_one, files))
        for rel, _, rc, err in results:
            if rc:
                failed.append(rel)
                out.write(f'== {rel}\n{err}\n')
    if failed:
        die(f'{len(failed)} of {len(files)} files did not compile (out/posix-tools/build.log): {" ".join(failed[:12])}')
    exe = BUILD / 'posix-tools'
    r = subprocess.run([str(CC), '-static', '-Wl,--gc-sections', '-o', str(exe), *[str(o) for _, o, _, _ in results], '-lm'], capture_output=True, text=True, errors='replace')
    if r.returncode:
        log.write_text(r.stderr, encoding='utf-8')
        undefined = sorted(set(re.findall(r'undefined symbol: (\S+)', r.stderr)))
        die(f'link failed (out/posix-tools/build.log); undefined: {" ".join(undefined) or r.stderr[-2000:]}')
    subprocess.run([str(STRIP), str(exe)], check=True)
    print(f'build_posix_tools: {len(files)} files, {count} tools, {exe.stat().st_size >> 10} KiB')
    stage(exe)


def manifest(tool):
    name = f'bin-{tool}'
    # A child has the rights its manifest lists that its parent holds, never more. A tool
    # stands between a program and what the tool starts for it (`sh -c "node x.js"`, `env
    # node`, `xargs`), so it lists every right a child may have: it then holds exactly
    # what its caller holds and can pass that on. Under a caller without the network or
    # the write-execute grant it has neither.
    return name, (f'# `{tool}` for programs on the C library: busybox {VERSION} (tools/build_posix_tools.py).\n'
                  '# It lists every right a child may have, so that it holds what its caller holds (never\n'
                  '# more) and what it starts for its caller can have the same.\n'
                  f'[program]\nname = "{name}"\njit = "write-execute"\n\n[[component]]\nname = "{name}"\nbinary = "posix-tools"\nservices = ["net", "store", "spawn"]\n')


def stage(exe):
    """The program and a manifest a tool on the test volumes (out/sdk-programs)."""
    made = BUILD / 'manifests'
    made.mkdir(exist_ok=True)
    for tool in TOOLS:
        if tool == '[':
            continue
        name, text = manifest(tool)
        (made / f'{name}.manifest.toml').write_text(text, encoding='utf-8', newline='\n')
    # The program under its own name: what says the package is installed (pkgd looks for
    # this file), and the one manifest sdk-add takes; the tools' are files beside it.
    own = made / 'posix-tools.manifest.toml'
    own.write_text(f'# The POSIX shell and tools for programs on the C library: busybox {VERSION} as one program\n'
                   '# (tools/build_posix_tools.py). A tool is the program `bin-NAME`, which this file is behind.\n'
                   '[program]\nname = "posix-tools"\n\n[[component]]\nname = "posix-tools"\nbinary = "posix-tools"\nservices = ["store", "spawn"]\n', encoding='utf-8', newline='\n')
    r = subprocess.run(['cargo', 'xtask', 'sdk-add', str(exe), str(own)], cwd=ROOT)
    if r.returncode:
        die('sdk-add failed')
    for f in made.glob('*.manifest.toml'):
        shutil.copyfile(f, OUT / 'sdk-programs' / f.name)
    # The package `cargo xtask publish` carries: the program and a manifest a tool.
    sys.path.insert(0, str(ROOT / 'tools'))
    import native_pkg
    native_pkg.stage('posix-tools', [OUT / 'sdk-programs/posix-tools'] + sorted(made.glob('*.manifest.toml')))


if __name__ == '__main__':
    build()
