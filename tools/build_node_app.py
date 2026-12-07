"""A Node app as a folder plus a manifest, natively and under linuxd, for the file-heavy
measurements (docs/proposals/2026-11-29-native-node.md, "An app folder beside a native
program").

    python tools/build_node_app.py                 # the bench app, both flavours
    python tools/build_node_app.py pack DIR NAME   # any folder: out/sdk-programs/NAME-app.tar
    cargo xtask probe-boot --service redis --service node-probe --service node-files-linux
    python tools/test_app_compat.py node-files node-files-linux --load

A native program's manifest names its archive (`app = "NAME-app.tar"` in its component);
procd hands it to the program read-only and the C library shows it at /app. `pack` makes
that archive from a folder (regular files only, sorted, times zeroed, so the same folder
gives the same bytes). Nothing is downloaded: the Linux flavour reuses node-probe's root
file system (tools/build_app_compat.py node-probe) and adds the same folder as /app.
"""
import io
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
MODULES, PUBLIC, PUBLIC_BYTES = 300, 20, 8192

MAIN = r"""// The file-heavy measurements: a tree of modules required at start-up, many small files
// written, listed, read and removed in a work folder, then a static file server on 8080
// that reads one of /app/public's files from the file system for every request.
const fs = require('fs'), path = require('path'), http = require('http');
const say = (what, ms, extra) => console.log(`node-files: ${what}: ${ms.toFixed(1)} ms${extra ? ' ' + extra : ''}`);
const timed = (what, f) => { const t = performance.now(); const extra = f(); say(what, performance.now() - t, extra); };

console.log(`node-files: start to script: ${performance.now().toFixed(1)} ms`);
timed('require a tree of %MODULES% modules', () => `(sum ${require('./tree')})`);

const work = process.argv[2], count = 500, body = Buffer.alloc(1024, 'x');
fs.rmSync(work, { recursive: true, force: true });
fs.mkdirSync(work, { recursive: true });
const name = i => path.join(work, `f${i}.txt`);
timed(`write ${count} files of 1 KiB`, () => { for (let i = 0; i < count; i++) fs.writeFileSync(name(i), body); });
timed('list the folder', () => `(${fs.readdirSync(work).length} entries)`);
timed(`stat ${count} files`, () => { let n = 0; for (let i = 0; i < count; i++) n += fs.statSync(name(i)).size; return `(${n} bytes)`; });
timed(`read ${count} files`, () => { let n = 0; for (let i = 0; i < count; i++) n += fs.readFileSync(name(i)).length; return `(${n} bytes)`; });
timed(`remove ${count} files`, () => { for (let i = 0; i < count; i++) fs.unlinkSync(name(i)); });
timed('read /app/public (%PUBLIC% files) ten times', () => {
  let n = 0;
  for (let k = 0; k < 10; k++) for (const f of fs.readdirSync('/app/public')) n += fs.readFileSync('/app/public/' + f).length;
  return `(${n} bytes)`;
});

// (A measuring build of the C library prints its call counts: user/prism-posix/src/stats.rs.)
if (process.argv[3] === 'stats') setInterval(() => { try { require('os').setPriority(1); } catch (e) {} }, 5000);
const files = fs.readdirSync('/app/public').map(f => '/app/public/' + f);
let next = 0;
http.createServer((req, res) => {
  fs.readFile(files[next++ % files.length], (err, data) => {
    res.writeHead(err ? 500 : 200, { 'Content-Type': 'text/plain' });
    res.end(err ? String(err) : data);
  });
}).listen(8080, '0.0.0.0', () => console.log('node-files: serving /app/public on 8080'));
"""

NATIVE_MANIFEST = """# The file-heavy Node measurements, natively (tools/build_node_app.py): Node with the bench
# app as its archive, shown read-only at /app; its work folder is in its home in the store.
[program]
name = "node-files"
kind = "service"
singleton = true
network = "dhcp"
jit = "write-execute"

[[component]]
name = "node-files"
binary = "node"
args = "/app/main.js work"
app = "node-files-app.tar"
services = ["net", "store", "spawn"]
"""


def bench_files():
    """The bench app: main.js, a tree of modules three folders deep, and public files."""
    files = {'main.js': MAIN.replace('%MODULES%', str(MODULES)).replace('%PUBLIC%', str(PUBLIC)).encode()}
    wanted = []
    for i in range(MODULES):
        rel = f'lib/pkg{i % 10}/part{i % 7}/m{i}.js'
        wanted.append(rel)
        # Each requires a neighbour, as real modules do, and carries a little code.
        neighbour = f"require('../../pkg{(i - 1) % 10}/part{(i - 1) % 7}/m{i - 1}.js')" if i else '0'
        files[rel] = (f'// module {i}\n' + f'const before = {neighbour};\n' + 'function f(x) { return x + 1; }\n' * 20 + f'module.exports = f(before) % 1000003;\n').encode()
    files['tree.js'] = ('let sum = 0;\n' + ''.join(f"sum += require('./{rel}');\n" for rel in wanted) + 'module.exports = sum;\n').encode()
    for i in range(PUBLIC):
        head = f'hello from file {i}\n'.encode()
        files[f'public/file{i:02}.txt'] = head + bytes((ord('a') + (i + k) % 26) for k in range(PUBLIC_BYTES - len(head)))
    return files


def package(name, version, files):
    """An npm package as `npm pack` writes it: a gzipped tar with everything under package/."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w:gz', format=tarfile.USTAR_FORMAT) as archive:
        add(archive, 'package/package.json', ('{"name": "%s", "version": "%s", "main": "index.js"%s}' % (name, version, files.pop('more', ''))).encode())
        for rel, text in sorted(files.items()):
            add(archive, 'package/' + rel, text.encode())
    return data.getvalue()


def areas_files():
    """What ports/node/apps/areas reads beside its script: Node's test keys, npm as it is in
    the Node source tree (the port builds Node without it; it is JavaScript only), and two
    packages for it to install, one needing the other."""
    node = OUT / 'node-work'
    files = {f'keys/{n}.pem': (node / 'test/fixtures/keys' / f'{n}.pem').read_bytes() for n in ('agent1-key', 'agent1-cert', 'ca1-cert')}
    npm = node / 'deps/npm'
    for p in sorted(npm.rglob('*')):
        rel = p.relative_to(npm).as_posix()
        if p.is_file() and not rel.startswith(('docs/', 'man/')):
            files['npm/' + rel] = p.read_bytes()
    files['pkgs/leaf-local-2.1.0.tgz'] = package('leaf-local', '2.1.0', {'index.js': "module.exports = '2.1.0';\n"})
    files['pkgs/hello-local-1.0.0.tgz'] = package('hello-local', '1.0.0', {
        'more': ', "dependencies": {"leaf-local": "file:/app/pkgs/leaf-local-2.1.0.tgz"}',
        'index.js': "module.exports = who => `hello, ${who} (leaf ${require('leaf-local')})`;\n"})
    return files


def add(archive, name, data, mode=0o644):
    member = tarfile.TarInfo(name)
    member.size, member.mode = len(data), mode
    archive.addfile(member, io.BytesIO(data))


def pack(files, name):
    """out/sdk-programs/<name>-app.tar: what `app = "<name>-app.tar"` names."""
    target = OUT / 'sdk-programs' / f'{name}-app.tar'
    target.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(target, 'w', format=tarfile.GNU_FORMAT) as archive:
        for rel, data in sorted(files.items()):
            add(archive, rel, data)
    print(f'build_node_app: {target} ({len(files)} files, {target.stat().st_size >> 10} KiB)')
    return target


def main():
    arg = sys.argv[1:]
    if arg[:1] == ['pack'] and len(arg) == 3:
        folder = Path(arg[1])
        pack({p.relative_to(folder).as_posix(): p.read_bytes() for p in sorted(folder.rglob('*')) if p.is_file()}, arg[2])
        return
    # The small apps of the port's own checks: ports/node/apps/<name> is /app of `node-<name>`.
    for folder in sorted((ROOT / 'ports/node/apps').iterdir()):
        files = {p.relative_to(folder).as_posix(): p.read_bytes() for p in sorted(folder.rglob('*')) if p.is_file()}
        if folder.name == 'areas':
            files.update(areas_files())
        pack(files, 'node-' + folder.name)
    files = bench_files()
    pack(files, 'node-files')
    (OUT / 'sdk-programs' / 'node-files.manifest.toml').write_text(NATIVE_MANIFEST, newline='\n')
    # The Linux flavour: node-probe's root file system with the same folder as /app.
    base = OUT / 'linux/node-probe-rootfs.tar'
    if not base.is_file():
        sys.exit(f'build_node_app: no {base} (tools/build_app_compat.py node-probe)')
    target = OUT / 'linux/node-files-linux-rootfs.tar'
    with tarfile.open(base) as old, tarfile.open(target, 'w', format=tarfile.USTAR_FORMAT) as archive:
        for member in old.getmembers():
            if member.isfile():
                add(archive, member.name, old.extractfile(member).read(), member.mode)
        for rel, data in sorted(files.items()):
            add(archive, 'app/' + rel, data)
    print(f'build_node_app: {target} ({target.stat().st_size >> 20} MiB)')


if __name__ == '__main__':
    main()
