"""Build Node.js for PrismOS with the SDK (work in progress: see the stages below).

    cargo xtask sdk
    python tools/build_node.py configure         # out/node-work/out/Release: ninja files
    python tools/build_node.py host              # torque, bytecode list, js2c: their outputs
    python tools/build_node.py ninja <target>... # build targets of them (v8_libbase, libuv, d8, node)
    python tools/build_node.py diff              # rewrite ports/node/node.patch from out/node-work
    python tools/build_node.py stage <program>.. # put built programs (mksnapshot, d8, node) on the test volume
    python tools/build_node.py snapshot on|off   # link node with Node's own start-up snapshot (see `snapshot` below), or without

Input: Node 26.13.1 unpacked in out/src/node-v26.13.1 (not in the repository; the proposal
lists where it came from and its digest). out/node-work is the edited copy the build runs
in; ports/node holds the port: node.patch (the changes to Node's own files),
platform-prismos.cc (V8's platform file), and libuv's port is ports/libuv.

How it goes (docs/proposals/2026-11-29-native-node.md, "The Node build plan"): Node's
configure.py writes GCC-style ninja files for the target `prismos` (GYP, flavour by
--dest-os); the SDK's compilers build everything of the target toolset. The ninja files
are then changed where they assume a Unix shell on the build PC, and the steps that run
programs of the host toolset (torque, the bytecode list generator, js2c, mksnapshot) are
taken out: their outputs are made apart and must be there before ninja runs.
"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
SDK = OUT / 'sdk'
PRISTINE = OUT / 'src/node-v26.13.1'
PORT = ROOT / 'ports/node'
WORK = OUT / 'node-work'
HOST = OUT / 'node-host'
RELEASE = WORK / 'out/Release'

# The first configuration: as small as it goes; each part is switched back on as its own step.
CONFIGURE = ['--dest-os=prismos', '--dest-cpu=x64', '--cross-compiling', '--ninja', '--with-intl=small-icu', '--without-node-snapshot', '--without-node-code-cache',
             '--without-npm', '--without-amaro', '--without-lief', '--without-ffi', '--openssl-no-asm',
             '--v8-disable-temporal-support', '--fully-static', '--enable-d8']

# Rules of the top ninja file as GYP writes them for a Unix build machine, and what a
# Windows one can run (ninja starts programs directly there, without a shell; a response
# file keeps long lists of objects off the command line; its paths have `\`, which clang
# reads as written only when told the file is quoted the Windows way).
RULES = {
    'alink': 'command = $ar rcs $arflags $out @$out.rsp\n  description = AR $out\n  rspfile = $out.rsp\n  rspfile_content = $in',
    'alink_thin': 'command = $ar rcsT $arflags $out @$out.rsp\n  description = AR $out\n  rspfile = $out.rsp\n  rspfile_content = $in',
    'link': 'command = $ld $ldflags -o $out --rsp-quoting=windows @$out.rsp\n  description = LINK $out\n  rspfile = $out.rsp\n  rspfile_content = -Wl,--start-group $in $solibs $libs -Wl,--end-group',
    'stamp': 'command = cmd /c type nul > $out\n  description = STAMP $out',
    'copy': 'command = cmd /c copy /y $in $out > nul\n  description = COPY $in $out',
}
# Actions that run a program of the host toolset: taken out (see the module text).
# ICU's data tools (Intl): Windows programs of out/node-host, copied beside the target's
# outputs by `host`, where the data steps look for them.
# out/node-host with Intl (once; no download, ICU is in Node's source):
#   set GYP_MSVS_VERSION=2022 and GYP_MSVS_OVERRIDE_PATH=<the Visual Studio folder>, then in out/node-host
#   python configure.py --ninja --with-intl=small-icu <the other switches of its config.status>
#   ninja -C out/Release genccode icupkg genrb iculslocs gen-regexp-special-case
# gen-regexp-special-case links with one symbol twice (absl::Mutex::Dtor, in abseil and in
# v8_libbase): /FORCE:MULTIPLE in the ldflags of its ninja file.
HOST_COPIED = ('genccode', 'icupkg', 'genrb', 'iculslocs')
HOST_ACTIONS = ('torque', 'mksnapshot', 'node_js2c', 'bytecode_builtins_list_generator', 'gen-regexp-special-case')


def tool(name):
    found = shutil.which(name)
    if not found:
        pattern = rf'C:\Program Files\Microsoft Visual Studio\2022\*\Common7\IDE\CommonExtensions\Microsoft\CMake\{"CMake" + os.sep + "bin" if name == "cmake" else "Ninja"}\{name}.exe'
        found = next(iter(glob.glob(pattern)), None)
    if not found:
        sys.exit(f'build_node: no {name}')
    return found


def statements(text):
    """A ninja file as its statements: each a first line and its indented lines."""
    out, lines, i = [], text.split('\n'), 0
    while i < len(lines):
        j = i + 1
        while lines[j - 1].endswith('$') or (j < len(lines) and lines[j].startswith(' ') and lines[j].strip()):
            j += 1
        out.append('\n'.join(lines[i:j]))
        i = j
    return out


def fix_ninja():
    """Make the generated ninja files runnable by ninja on Windows; take the host actions out."""
    top = RELEASE / 'build.ninja'
    out = []
    for st in statements(top.read_text(encoding='utf-8')):
        m = re.match(r'rule (\w+)\n', st)
        if m and m.group(1) in RULES:
            st = f'rule {m.group(1)}\n  {RULES[m.group(1)]}'
        # Nothing of the host toolset is built from these files.
        if st.startswith('subninja obj.host') or re.match(r'build (?:.|\$\n)*?: \w+_host\b', st):
            continue
        out.append(st)
    top.write_text('\n'.join(out), encoding='utf-8', newline='\n')
    removed, actions = [], {}
    def windows_quoting(m):
        # '-DNAME="text"' as a Unix shell reads it, for a program started without one.
        inner = m.group(1).replace('"', '\\"')
        return f'"{inner}"' if ' ' in inner else inner

    for path in sorted((RELEASE / 'obj').rglob('*.ninja')):
        out, gone, changed = [], set(), False
        text = path.read_text(encoding='utf-8')
        quoted = re.sub(r"'([^'\n]*)'", windows_quoting, text)
        text, changed = quoted, quoted != text
        for st in statements(text):
            m = re.match(r'rule \$?\s*(\S+)\n', st)
            if m and '\n  command = cd ' in st:
                flat = st.replace('$\n', '')
                command = re.search(r'\n\s*command = (.*)', flat).group(1)
                # (The program run, or the one deps/v8/tools/run.py is given to run.)
                words = [w.replace('\\', '/').rsplit('/', 1)[-1] for w in command.split(';', 1)[1].split()[:3]]
                if any(w in HOST_ACTIONS for w in words):
                    gone.add(m.group(1))
                    actions[next(w for w in words if w in HOST_ACTIONS)] = slashes(command)
                    changed = True
                    continue
                # `cd dir; program args` with a Unix shell's quoting: through sh, paths with `/`.
                command = slashes(command).replace('"', '\\"')
                rest = '\n'.join(l for l in flat.split('\n')[1:] if not l.strip().startswith('command ='))
                st = f'rule {m.group(1)}\n  command = sh -c "{command}"\n{rest}'
                changed = True
            m = re.match(r'build (?:.|\$\n)*?: \$?\s*(\S+)', st)
            if m and m.group(1) in gone:
                removed.append(f'{path.name}: {m.group(1)[:60]}')
                continue
            if st.startswith('build ') and 'obj.host' in st:
                st, changed = re.sub(r'(?:\$\n)?\s+obj\.host\S+', '', st), True
            # A stamp that waits for a host program by its name (node_base waits for
            # node_js2c once the inspector's generated sources hang on it).
            if st.startswith('build ') and ': stamp ' in st and any(re.search(rf'(?<=\s){a}(?=\s|$)', st) for a in HOST_ACTIONS + HOST_COPIED):
                for a in HOST_ACTIONS + HOST_COPIED:
                    st = re.sub(rf'(?<=\s){a}(?=\s|$)', '', st)
                st = re.sub(r'\$\n\s*$', '', st)
                changed = True
            # ICU's icutrim.py starts its tools through cmd.exe, which wants a full path.
            if 'icutrim.py -P ../../out/Release ' in st:
                st, changed = st.replace('icutrim.py -P ../../out/Release ', f'icutrim.py -P {RELEASE.as_posix()} '), True
            out.append(st)
        if changed:
            path.write_text('\n'.join(out), encoding='utf-8', newline='\n')
    (RELEASE / 'host-actions.json').write_text(json.dumps(actions, indent=1), encoding='utf-8')
    print(f'build_node: ninja files fixed; host actions taken out: {len(removed)}')
    for r in removed:
        print('   ', r)


def slashes(command):
    return re.sub(r'\\+', '/', re.sub(r' {2,}', ' ', command))


def host():
    """Run the host tools' steps for the target tree: V8's torque and bytecode list
    generator and Node's js2c, built as Windows programs in out/node-host (a plain
    Windows configuration of the same source; their outputs depend on the flags they
    are given here, not on the system they run on)."""
    actions = json.loads((RELEASE / 'host-actions.json').read_text(encoding='utf-8'))
    for name in HOST_COPIED:
        if (HOST / 'out/Release' / f'{name}.exe').is_file():
            shutil.copy(HOST / 'out/Release' / f'{name}.exe', RELEASE / f'{name}.exe')
    for name in ('torque', 'bytecode_builtins_list_generator', 'gen-regexp-special-case', 'node_js2c'):
        if name not in actions:   # (the regexp tables are made only with Intl)
            continue
        exe = HOST / 'out/Release' / f'{name}.exe'
        if not exe.is_file():
            sys.exit(f'build_node: no {exe} (see the module text)')
        command = re.sub(rf'(?<=[ ;])(\S*out/Release/{name})(?= )', exe.as_posix(), actions[name], count=1)
        assert exe.as_posix() in command, command[:300]
        # (ninja makes the folders of a step's outputs; so must this.)
        for word in command.split():
            if 'out/Release/gen/' in word:
                made = RELEASE / 'gen' / word.split('out/Release/gen/', 1)[1]
                (made if name == 'torque' else made.parent).mkdir(parents=True, exist_ok=True)
            # torque writes one set of files a source, in the source's folder under its
            # output folder, and does not say when it cannot (the folder must be there).
            if name == 'torque' and word.endswith('.tq'):
                (RELEASE / 'gen/torque-generated' / word).parent.mkdir(parents=True, exist_ok=True)
        print(f'build_node: {name}: {command[:150]}...', flush=True)
        r = subprocess.run(['sh', '-c', command], cwd=RELEASE, capture_output=True, text=True, errors='replace')
        if r.returncode:
            sys.exit(f'build_node: {name} failed ({r.returncode}):\n{(r.stdout + r.stderr)[-3000:]}')


def configure():
    if not WORK.is_dir():
        sys.exit('build_node: no out/node-work')
    shutil.copy(PORT / 'platform-prismos.cc', WORK / 'deps/v8/src/base/platform/platform-prismos.cc')
    shutil.copy(ROOT / 'ports/libuv/prismos.c', WORK / 'deps/uv/src/unix/prismos.c')
    b = SDK / 'bin'
    env = dict(os.environ, CC=str(b / 'x86_64-prismos-cc.exe'), CXX=str(b / 'x86_64-prismos-c++.exe'), AR=str(b / 'x86_64-prismos-ar.exe'))
    r = subprocess.run([sys.executable, 'configure.py'] + CONFIGURE, cwd=WORK, env=env, capture_output=True, text=True, errors='replace')
    if r.returncode or 'configure completed successfully' not in r.stdout + r.stderr:
        sys.exit(f'build_node: configure failed:\n{(r.stdout + r.stderr)[-4000:]}')
    fix_ninja()


# Files of out/node-work that are not the port's changes to Node: what configure and the
# build write, and the port's own files (copied in by `configure`).
NOT_PATCH = ('out/', 'config.gypi', 'config.mk', 'config.status', 'icu_config.gypi', '.ninja_log', 'deps/v8/src/base/platform/platform-prismos.cc',
             'deps/uv/src/unix/prismos.c', 'deps/uv/include/uv/prismos.h')


def diff():
    """ports/node/node.patch: out/node-work against the unpacked source, Node's own files only."""
    if not WORK.is_dir() or not PRISTINE.is_dir():
        sys.exit('build_node: no out/node-work or no out/src/node-v26.13.1')
    parts = []
    for folder, folders, files in os.walk(WORK):
        base = Path(folder).relative_to(WORK).as_posix()
        folders[:] = sorted(d for d in folders if d != '__pycache__' and not (base == '.' and d == 'out'))
        for name in sorted(files):
            rel = name if base == '.' else f'{base}/{name}'
            if rel.startswith(NOT_PATCH) or name.endswith(('.pyc', '.orig', '.rej')):
                continue
            new, old = WORK / rel, PRISTINE / rel
            if old.is_file() and old.stat().st_size == new.stat().st_size and old.read_bytes() == new.read_bytes():
                continue
            r = subprocess.run(['git', 'diff', '--no-index', '--no-color', '--', str(old) if old.is_file() else os.devnull, str(new)], capture_output=True, text=True, errors='replace', cwd=ROOT)
            text = r.stdout
            # Paths as `git apply -p1` wants them, whatever the two folders are called.
            text = re.sub(r'^diff --git .*$', f'diff --git a/{rel} b/{rel}', text, count=1, flags=re.M)
            text = re.sub(r'^--- .*$', f'--- a/{rel}' if old.is_file() else '--- /dev/null', text, count=1, flags=re.M)
            text = re.sub(r'^\+\+\+ .*$', f'+++ b/{rel}', text, count=1, flags=re.M)
            parts.append(text)
            print('   ', rel)
    (PORT / 'node.patch').write_text(''.join(parts), encoding='utf-8', newline=chr(10))
    print(f'build_node: ports/node/node.patch: {len(parts)} files')


def stage(names):
    """Put built programs (mksnapshot, d8, node) on the test volume: `run <name> ...` in QEMU
    after `cargo xtask build` and `cargo xtask probe-boot --service redis`."""
    for name in names:
        exe = RELEASE / name
        if not exe.is_file():
            sys.exit(f'build_node: no {exe}')
        manifest = OUT / 'node-logs' / f'{name}.manifest.toml'
        manifest.parent.mkdir(parents=True, exist_ok=True)
        # V8 makes code at run time in pages it keeps writable (the write-execute grant, K9),
        # reads and writes files, starts threads.
        manifest.write_text(f'# {name} of Node 26.13.1 for PrismOS (tools/build_node.py stage).' + chr(10) + '[program]' + chr(10) + f'name = "{name}"' + chr(10) + 'jit = "write-execute"' + chr(10)
                            + 'services = ["store", "spawn", "net"]' + chr(10), newline=chr(10))
        r = subprocess.run(['cargo', 'xtask', 'sdk-add', str(exe), str(manifest)], cwd=ROOT)
        if r.returncode:
            sys.exit(f'build_node: sdk-add {name} failed')
        if name == 'node':
            # Its service manifests (the HTTP server of the measurements, the TCP check).
            for extra in sorted((ROOT / 'ports/node/manifests').glob('*.manifest.toml')):
                shutil.copyfile(extra, OUT / 'sdk-programs' / extra.name)
            # The package `cargo xtask publish` carries: the program and its manifest.
            sys.path.insert(0, str(ROOT / 'tools'))
            import native_pkg
            native_pkg.stage('node', [OUT / 'sdk-programs/node', OUT / 'sdk-programs/node.manifest.toml'])


def snapshot(how):
    """Node's own start-up snapshot and code cache. configure cannot ask for them (the
    build PC cannot run the program that makes them), so the ninja files say so here:

        python tools/build_node.py snapshot on       # the ninja files; then:
        python tools/build_node.py ninja node_mksnapshot && python tools/build_node.py stage node_mksnapshot
        cargo xtask probe-boot --service redis
        python tools/node_snapshot.py --node         # node_mksnapshot in QEMU; gen/node_snapshot.cc
        python tools/build_node.py ninja node && python tools/build_node.py stage node

    `on`: node_mksnapshot is built with the code cache (NODE_USE_NODE_CODE_CACHE), and
    libnode takes gen/node_snapshot.cc in place of src/node_snapshot_stub.cc. `off` puts
    the stub back."""
    lib, maker = RELEASE / 'obj/libnode.ninja', RELEASE / 'obj/node_mksnapshot.ninja'
    stub = (r'obj\src\libnode.node_snapshot_stub.o', r'..\..\src\node_snapshot_stub.cc')
    made = (r'obj\gen\libnode.node_snapshot.o', r'gen\node_snapshot.cc')
    old, new = (stub, made) if how == 'on' else (made, stub)
    text = lib.read_text(encoding='utf-8')
    if old[0] in text:
        lib.write_text(text.replace(old[0], new[0]).replace(old[1], new[1]), encoding='utf-8', newline=chr(10))
    assert new[0] in lib.read_text(encoding='utf-8'), 'libnode.ninja has neither the stub nor the snapshot'
    text = maker.read_text(encoding='utf-8')
    flag = ' -DNODE_USE_NODE_CODE_CACHE=1'
    if how == 'on' and flag not in text:
        text = text.replace('defines =', 'defines =' + flag, 1)
    elif how != 'on':
        text = text.replace(flag, '')
    maker.write_text(text, encoding='utf-8', newline=chr(10))
    # The archive is made again (a thin archive keeps no stale member, but its list is ninja's).
    (RELEASE / 'obj/libnode.a').unlink(missing_ok=True)
    (RELEASE / 'node').unlink(missing_ok=True)
    print(f'build_node: snapshot {how}: {lib.name}, {maker.name}')


def ninja(targets):
    r = subprocess.run([tool('ninja'), '-C', str(RELEASE)] + targets)
    sys.exit(r.returncode)


if __name__ == '__main__':
    arg = sys.argv[1:]
    if arg[:1] == ['configure']:
        configure()
    elif arg[:1] == ['host']:
        host()
    elif arg[:1] == ['diff']:
        diff()
    elif arg[:1] == ['stage']:
        stage(arg[1:])
    elif arg[:1] == ['snapshot'] and arg[1:] in (['on'], ['off']):
        snapshot(arg[1])
    elif arg[:1] == ['ninja']:
        ninja(arg[1:])
    else:
        sys.exit(__doc__)
