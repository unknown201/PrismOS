"""Node and a Node app installed as packages, from a repository. QEMU only.

    python tools/build_node.py stage node
    cargo xtask build
    python tools/test_app_install.py

The other checks of `/app` put Node, the app's archive and the manifests on a test
volume, where procd finds them as part of the boot media. Here they are packages and
there is no test volume: this PC serves a repository (index.txt and archives, as `cargo
xtask publish` lays them out) and the node installs `node` (Node itself, 90 MiB),
`posix-tools` (the shell and tools of tools/build_posix_tools.py, which the app uses) and
`hello-app` (a service's manifest and its app archive, `app = "hello-app-app.tar"`) from
it with `pkg install`. pkgd streams a package into the store as it arrives
(user/pkgd/src/stream.rs); procd then starts Node from the store and hands it the app
read-only as /app.

It passes when
- before the installs `run hello-app` says it is not installed;
- a package whose content does not match the index's digest is refused, and nothing of
  it is installed (`run bad-app` says so) or left in the store (`store find incoming`);
- Node's install says it is stored, and pkgd's own memory grew by less than 4 MiB while
  it took the 90 MiB (pkgd prints its memory before, at most and after);
- `run hello-app` prints what its main.js computes from a module and a data file under
  /app, and a write under /app is refused;
- after `svc reboot` and a second start of the machine on the same disk both packages
  are read back and `run hello-app` prints the same, with no repository. (The disk is a
  qcow2 overlay on out/prismos.img made for the run with qemu-img and removed after it:
  the image itself is not written.)
"""
import os
import http.server
import io
import re
import shutil
import socket
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import sys
import tarfile
import threading
import time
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
// The shell and its tools are the package posix-tools.
let shell;
try { shell = require('child_process').execSync("printf 'b\\na\\n' | sort | tr '\\n' ,").toString(); } catch (e) { shell = e.code || `status ${e.status}`; }
console.log(`hello-app: ${greet(fs.readFileSync('/app/data/name.txt', 'utf8').trim())}; ${fs.readdirSync('/app').sort().join(',')}; a write under /app: ${refused}; a shell pipeline: ${shell}`);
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


def boot(disk):
    """As test_service_caps.boot, on `disk` (an overlay that a second start sees again)."""
    varsfile = OUT / 'ovmf-vars-app-install.fd'
    shutil.copyfile(vm.QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(vm.QEMU), *(['-accel', 'whpx'] if vm.ACCEL == 'whpx' else ['-cpu', 'Nehalem']), '-machine', 'q35', '-m', '2048', '-smp', '2',
            '-drive', f'if=pflash,format=raw,readonly=on,file={vm.QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=qcow2,file={disk},if=none,id=disk0', '-device', 'virtio-blk-pci,drive=disk0',
            '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{vm.SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot']
    # Rules that are logged only until named (opt/prism/strict; review 4, M9 and M10).
    if os.environ.get('PRISM_STRICT'):
        args += ['-fw_cfg', f"name=opt/prism/strict,string={os.environ['PRISM_STRICT'].replace(',', ',,')}"]
    # init says what a measured start's first stage hashes (tools/test_boot_measure.py).
    if os.environ.get('PRISM_BOOT_FILES'):
        args += ['-fw_cfg', 'name=opt/prism/boot-files,string=1']
    p = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    end = time.monotonic() + 30
    while True:
        try:
            s = socket.create_connection(('127.0.0.1', vm.SERIAL), 1)
            s.settimeout(.2)
            return p, s
        except OSError:
            if time.monotonic() > end or p.poll() is not None:
                raise
            time.sleep(.1)


# A line of the console is read only when it is whole: a pattern that ends in "the rest of
# the line" would otherwise match the part that has arrived so far, and what is then looked
# for in the line (a number, its last word) is not there yet.
EOL = rb'(?=[\r\n])'


def wait(sl, pattern, timeout, start):
    """`pattern` in what the console said from `start` on."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        m = re.search(pattern, sl.data[start:])
        if m:
            return m
        sl.read_for(0.3)
    raise AssertionError(f'no {pattern!r} in {timeout} s:\n' + sl.data[start:].decode(errors='replace')[-3000:])


def main():
    node, node_manifest = OUT / 'sdk-programs/node', OUT / 'sdk-programs/node.manifest.toml'
    assert node.is_file() and node_manifest.is_file(), 'no staged node: python tools/build_node.py stage node'
    folder = OUT / 'app-install-repo'
    folder.mkdir(exist_ok=True)
    app = tar({'main.js': MAIN.encode(), 'lib/greet.js': GREET.encode(), 'data/name.txt': b'PrismOS\n'})
    index = '# name version kind file size blake3\n'
    node_line = package(folder, 'node', 'program', {'node': node.read_bytes(), 'node.manifest.toml': node_manifest.read_bytes()})
    node_bytes = int(node_line.split()[4])
    index += node_line
    # The POSIX shell and tools (tools/build_posix_tools.py): one program, a manifest a tool.
    tools = OUT / 'posix-tools'
    assert (tools / 'posix-tools').is_file(), 'no built tools: python tools/build_posix_tools.py'
    index += package(folder, 'posix-tools', 'program', {'posix-tools': (tools / 'posix-tools').read_bytes(), **{f.name: f.read_bytes() for f in sorted((tools / 'manifests').glob('*.manifest.toml'))}})
    index += package(folder, 'hello-app', 'program', {'hello-app.manifest.toml': MANIFEST.encode(), 'hello-app-app.tar': app})
    # A package whose archive is not what the index says: the digest of other content.
    bad = package(folder, 'bad-app', 'program', {'bad-app.manifest.toml': MANIFEST.replace('hello-app', 'bad-app').encode(), 'bad-app-app.tar': app}).split()
    bad[5] = bad[5][::-1] if bad[5] != bad[5][::-1] else '0' * 64
    index += ' '.join(bad) + '\n'
    (folder / 'index.txt').write_text(index, newline='\n')
    asked = []

    class Repo(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            path = folder / self.path.lstrip('/')
            if '/' in self.path.lstrip('/') or not path.is_file():
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Length', str(path.stat().st_size))
            self.end_headers()
            with open(path, 'rb') as f:
                shutil.copyfileobj(f, self.wfile, 1 << 20)

        def log_message(self, *a):
            pass

    repo = http.server.ThreadingHTTPServer(('127.0.0.1', vm.REPO), Repo)
    threading.Thread(target=repo.serve_forever, daemon=True).start()
    ok = False
    want = 'hello-app: hello, PrismOS, from a package; data,lib,main.js; a write under /app: EROFS; a shell pipeline: a,b,'
    disk = OUT / 'app-install-disk.qcow2'
    disk.unlink(missing_ok=True)
    subprocess.run([vm.QEMU.parent / ('qemu-img' + vm.QEMU.suffix), 'create', '-q', '-f', 'qcow2', '-F', 'raw', '-b', OUT / 'prismos.img', disk], check=True)
    with open(OUT / 'app-install-serial.log', 'wb') as log:
        p, s = boot(disk)
        try:
            sl = vm.Serial(s, log)
            sl.until(rb'prism> ', 180)
            sl.read_for(3)
            # Not there before the install.
            m = sl.command('run hello-app', rb'run failed: hello-app: not installed[^\r\n]*' + EOL, 30)
            print('app-install: before:', m[0].decode(), flush=True)
            sl.command(f'pkg repo 10.0.2.2:{vm.REPO}', rb'prism> ')
            # Content that does not match the index is refused, and leaves nothing.
            m = sl.command('pkg install bad-app', rb'pkg install: [^\r\n]*' + EOL, 120)
            print('app-install: bad-app:', m[0].decode(), flush=True)
            assert b'BLAKE3 mismatch' in m[0], 'a package with the wrong digest was not refused for it'
            m = sl.command('run bad-app', rb'run failed: bad-app: not installed[^\r\n]*' + EOL, 30)
            sl.command('store find incoming', rb'prism> ', 30)
            left = sl.data.decode(errors='replace').replace('\r', '').rsplit('store find incoming', 1)[1]
            print('app-install: after the refusal: bad-app is not installed; `store find incoming`:', ' '.join(left.split()) or '(nothing)', flush=True)
            assert 'bad-app' not in left, 'the refused package left nodes in the store'
            for name in ('node', 'posix-tools', 'hello-app'):
                at = len(sl.data)
                m = sl.command(f'pkg install {name}', rb'pkgd: installed ' + name.encode() + rb' [^\r\n]*' + EOL, 600)
                line = m[0].decode()
                print('app-install:', line, flush=True)
                assert line.rstrip().endswith('stored)'), 'the package is not in the store'
                m = wait(sl, rb'pkgd: ' + name.encode() + rb': streamed in [^\r\n]*' + EOL, 30, at)
                line = m[0].decode()
                print('app-install:', line, flush=True)
                if name == 'node':
                    before, most = (int(x) for x in re.search(r'memory (\d+) KiB before, (\d+) KiB at most', line).groups())
                    assert most - before < 4096, f'pkgd grew by {most - before} KiB while it took {node_bytes >> 20} MiB'
                    print(f'app-install: pkgd grew by {most - before} KiB at most while it took {node_bytes >> 20} MiB', flush=True)
            sl.read_for(2)
            # Its manifest asks for write-execute memory (Node's JIT): a rule names who may run it.
            m = sl.command('run hello-app', rb'needs a rule for who runs it[^\r\n]*' + EOL, 30)
            print('app-install: before the rule: run hello-app is refused (the write-execute grant)', flush=True)
            sl.command('policy allow use service:jit-wx to svc:hello-app', rb'prism> ', 30)
            m = sl.command('run hello-app', rb'hello-app: [^\r\n]*' + EOL, 60)
            line = m[0].decode().strip()
            print('app-install:', line, flush=True)
            assert line == want, f'expected {want!r}'
            sl.command('stop hello-app', rb'prism> ', 30)
            # The same disk after a restart: the packages are there, with no repository.
            try:
                sl.command('svc reboot', rb'kernel: reboot requested', 60)
            except (OSError, RuntimeError):
                pass  # (QEMU leaves at the reset, -no-reboot, and the console with it.)
            p.wait(30) if p.poll() is None else None
            p.kill()
            s.close()
            p, s = boot(disk)
            sl = vm.Serial(s, log)
            sl.until(rb'prism> ', 240)
            sl.read_for(3)
            restored = sorted(set(re.findall(rb'pkgd: restored (?:node|posix-tools|hello-app) [^\r\n]*' + EOL, sl.data)))
            print('app-install: after the restart:', ' | '.join(r.decode() for r in restored), flush=True)
            assert len(restored) == 3, 'the three packages were not read back from the store'
            m = sl.command('run hello-app', rb'hello-app: [^\r\n]*' + EOL, 90)
            line = m[0].decode().strip()
            print('app-install: after the restart:', line, flush=True)
            assert line == want, f'expected {want!r}'
            sl.command('stop hello-app', rb'prism> ', 30)
            ok = True
        finally:
            p.kill()
            repo.shutdown()
            p.wait(10)
            disk.unlink(missing_ok=True)
    print(f'app-install: asked of the repository: {" ".join(asked)}')
    print('app-install: PASS' if ok else 'app-install: FAIL')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
