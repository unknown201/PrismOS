"""A Node app installed as a package, from a repository. QEMU only.

    python tools/build_node.py stage node
    cargo xtask build && cargo xtask probe-boot --service redis
    python tools/test_app_install.py

The other checks of `/app` put the app's archive and manifest on the test volume, where
procd finds them as part of the boot media. Here the app is a package: this PC serves a
repository (index.txt and an archive, as `cargo xtask publish` lays them out) and the
node installs `hello-app` from it with `pkg install`: a service's manifest and its app
archive (`app = "hello-app-app.tar"`), which go into the store, and which procd then
hands to the program read-only as /app.

Node itself still comes from the test volume: pkgd takes a package of at most 16 MiB
(`MAX_BODY`) and holds an installed package's files in its own memory, and Node is 75
MiB. `pkg install node` is tried and must be refused in so many words (`--node` skips
nothing else; it is part of the test until pkgd can take it).

It passes when the app's install says it is stored, `run hello-app` prints what its
main.js computes from a module and a data file under /app, and a write under /app is
refused. The store of the run is a snapshot: nothing is kept, and a second boot from
the store is not part of this test.
"""
import http.server
import io
import re
import subprocess
import sys
import tarfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_service_caps as vm  # noqa: E402  (boot, Serial, the ports)

ROOT, OUT = vm.ROOT, vm.OUT
VERSION = '1.0.0'

MANIFEST = '''# A Node app as a package (tools/test_app_install.py).
[program]
name = "hello-app"
kind = "service"
singleton = true
jit = "write-execute"

[[component]]
name = "hello-app"
binary = "node"
args = "/app/main.js"
app = "hello-app-app.tar"
services = ["store", "spawn"]
'''
MAIN = '''const fs = require('fs');
const { greet } = require('./lib/greet');
let refused = 'written';
try { fs.writeFileSync('/app/new.txt', 'x'); } catch (e) { refused = e.code; }
console.log(`hello-app: ${greet(fs.readFileSync('/app/data/name.txt', 'utf8').trim())}; ${fs.readdirSync('/app').sort().join(',')}; a write under /app: ${refused}`);
setInterval(() => {}, 1000);
'''
GREET = "exports.greet = name => `hello, ${name}, from a package`;\n"


def tar(files):
    """A ustar archive of {name: bytes}, in name order."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, body in sorted(files.items()):
            member = tarfile.TarInfo(name)
            member.size, member.mode = len(body), 0o644
            archive.addfile(member, io.BytesIO(body))
    return data.getvalue()


def package(folder, name, kind, files):
    """`name`'s archive in `folder` and its index line (name version kind file size blake3)."""
    body = tar({'package.toml': f'[package]\nname = "{name}"\nversion = "{VERSION}"\nkind = "{kind}"\n'.encode(), **files})
    path = folder / f'{name}-{VERSION}.tar'
    path.write_bytes(body)
    said = subprocess.run(['cargo', 'xtask', 'digest', path], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    digest = re.search(r'\b[0-9a-f]{64}\b', said)[0]
    return f'{name} {VERSION} {kind} {path.name} {len(body)} {digest}\n'


def main():
    node, node_manifest = OUT / 'sdk-programs/node', OUT / 'sdk-programs/node.manifest.toml'
    assert node.is_file() and node_manifest.is_file(), 'no staged node: python tools/build_node.py stage node'
    folder = OUT / 'app-install-repo'
    folder.mkdir(exist_ok=True)
    app = tar({'main.js': MAIN.encode(), 'lib/greet.js': GREET.encode(), 'data/name.txt': b'PrismOS\n'})
    index = '# name version kind file size blake3\n'
    index += package(folder, 'node', 'program', {'node': node.read_bytes(), 'node.manifest.toml': node_manifest.read_bytes()})
    volume = OUT / 'service-probe/boot.fat'
    assert volume.is_file(), 'no test volume: cargo xtask probe-boot --service redis'
    index += package(folder, 'hello-app', 'program', {'hello-app.manifest.toml': MANIFEST.encode(), 'hello-app-app.tar': app})
    (folder / 'index.txt').write_text(index, newline='\n')
    asked = []

    class Repo(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            path = folder / self.path.lstrip('/')
            if '/' in self.path.lstrip('/') or not path.is_file():
                self.send_error(404)
                return
            body = path.read_bytes()
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    repo = http.server.ThreadingHTTPServer(('127.0.0.1', vm.REPO), Repo)
    threading.Thread(target=repo.serve_forever, daemon=True).start()
    ok = False
    with open(OUT / 'app-install-serial.log', 'wb') as log:
        p, s = vm.boot('app-install', ['-drive', f'if=none,id=probe-boot,format=raw,snapshot=on,file={volume}', '-device', 'ide-hd,drive=probe-boot,bootindex=0'])
        try:
            sl = vm.Serial(s, log)
            sl.until(rb'prism> ', 180)
            sl.read_for(3)
            # Not there before the install.
            m = sl.command('run hello-app', rb'run failed: hello-app: not installed[^\r\n]*', 30)
            print('app-install: before:', m[0].decode(), flush=True)
            sl.command(f'pkg repo 10.0.2.2:{vm.REPO}', rb'prism> ')
            # Node as a package is more than pkgd takes; it says so.
            m = sl.command('pkg install node', rb'pkg install: [^\r\n]*', 300)
            print('app-install: node (75 MiB):', m[0].decode(), flush=True)
            assert b'response too large' in m[0], 'pkgd took a package of the size of Node: make it part of the test'
            for name in ('hello-app',):
                m = sl.command(f'pkg install {name}', rb'pkgd: installed ' + name.encode() + rb' [^\r\n]*', 300)
                line = m[0].decode()
                print('app-install:', line, flush=True)
                assert line.rstrip().endswith('stored)'), 'the package is not in the store'
            m = sl.command('run hello-app', rb'hello-app: [^\r\n]*', 60)
            line = m[0].decode().strip()
            print('app-install:', line, flush=True)
            want = 'hello-app: hello, PrismOS, from a package; data,lib,main.js; a write under /app: EROFS'
            assert line == want, f'expected {want!r}'
            sl.command('pkg list', rb'prism> ', 30)
            listed = [l.strip() for l in sl.data.decode(errors='replace').replace('\r', '').splitlines() if re.match(r'\s*(node|hello-app)\s', l)]
            print('app-install: pkg list:', ' | '.join(listed[-2:]), flush=True)
            sl.command('stop hello-app', rb'prism> ', 30)
            ok = True
        finally:
            p.kill()
            repo.shutdown()
    print(f'app-install: asked of the repository: {" ".join(asked)}')
    print('app-install: PASS' if ok else 'app-install: FAIL')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
