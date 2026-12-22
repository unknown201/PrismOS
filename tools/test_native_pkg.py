"""The natively built packages of `cargo xtask publish`, installed from a repository.

`cargo xtask publish --local` leaves the packages and index.txt in out/pkg and uploads
nothing. This serves that folder to a QEMU guest booted from the system image (which has
none of these programs), and for each native package the index offers (posix-tools,
tzdata, nginx-native, python, postgres, node):

- `pkg install NAME` stores it, at the version its build tool recorded;
- a program of it runs and prints what only the real program prints;
- after a restart the packages are read back from the store, and one runs again.

    cargo xtask build
    cargo xtask publish --local
    PRISM_TEST_PORTS=5900 PRISM_TEST_ACCEL=whpx python tools/test_native_pkg.py
"""
import http.server
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_app_install as install  # noqa: E402  (boot, wait, EOL)
import test_service_caps as vm  # noqa: E402

OUT = vm.OUT
EOL = install.EOL
# What to run from each package, and a line only the program itself prints.
RUNS = {
    'posix-tools': [('run posix-expr 40 + 2', rb'[\r\n]42' + EOL)],
    'tzdata': [],
    'nginx-native': [('run bin-nginx -v', rb'nginx version: nginx/[0-9.]+')],
    'python': [('run python -V', rb'Python 3\.[0-9]+\.[0-9]+')],
    'postgres': [('run postgres --version', rb'postgres \(PostgreSQL\) [0-9.]+'), ('run psql --version', rb'psql \(PostgreSQL\) [0-9.]+')],
    'node': [('run node -p process.version+process.platform+process.arch', rb'v[0-9.]+prismosx64')],
}


def main():
    folder = OUT / 'pkg'
    index = folder / 'index.txt'
    assert index.is_file(), 'no out/pkg/index.txt: cargo xtask publish --local'
    offered = {}
    for line in index.read_text().splitlines():
        part = line.split()
        if part and part[0] in RUNS:
            assert part[2] == 'program', line
            offered[part[0]] = part[1]
    missing = sorted(set(RUNS) - set(offered))
    print('native-pkg: the index offers:', ', '.join(f'{n} {v}' for n, v in sorted(offered.items())) or '(none)', flush=True)
    if missing:
        print('native-pkg: not offered (not staged by their build tools):', ', '.join(missing), flush=True)
    assert offered, 'no native package in out/pkg'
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
    disk = OUT / 'native-pkg-disk.qcow2'
    disk.unlink(missing_ok=True)
    subprocess.run([vm.QEMU.parent / ('qemu-img' + vm.QEMU.suffix), 'create', '-q', '-f', 'qcow2', '-F', 'raw', '-b', OUT / 'prismos.img', disk], check=True)
    with open(OUT / 'native-pkg-serial.log', 'wb') as log:
        p, s = install.boot(disk)
        try:
            sl = vm.Serial(s, log)
            sl.until(rb'prism> ', 180)
            sl.read_for(3)
            sl.command(f'pkg repo 10.0.2.2:{vm.REPO}', rb'prism> ')
            # posix-tools first: PostgreSQL's package needs it, and says so by itself below.
            order = [n for n in ('tzdata', 'node', 'python', 'nginx-native', 'postgres', 'posix-tools') if n in offered]
            for name in order:
                m = sl.command(f'pkg install {name}', rb'(?:pkgd: installed ' + name.encode() + rb' [^\r\n]*|pkg install: [^\r\n]*|installed ' + name.encode() + rb' bundled[^\r\n]*)' + EOL, 600)
                line = m[0].decode().strip()
                print('native-pkg:', line, flush=True)
                # ("bundled": it came with a package that needs it, as posix-tools with postgres.)
                if f'installed {name} bundled' not in line:
                    assert f'installed {name} {offered[name]} ' in line and line.endswith('stored)'), f'{name} is not in the store at {offered[name]}'
                sl.read_for(2)
                for command, expect in RUNS[name]:
                    m = sl.command(command, expect, 120)
                    print(f'native-pkg: {command}: {m[0].decode().strip()}', flush=True)
                    sl.read_for(2)
            # A restart: read back from the store, no repository.
            repo.shutdown()
            try:
                sl.command('svc reboot', rb'kernel: reboot requested', 60)
            except (OSError, RuntimeError):
                pass  # (QEMU leaves at the reset, -no-reboot, and the console with it.)
            p.wait(30) if p.poll() is None else None
            p.kill()
            s.close()
            p, s = install.boot(disk)
            sl = vm.Serial(s, log)
            sl.until(rb'prism> ', 240)
            sl.read_for(3)
            restored = sorted(set(m.decode() for m in re.findall(rb'pkgd: restored ([\w-]+) ', sl.data)) & set(offered))
            print('native-pkg: after the restart, read back from the store:', ', '.join(restored), flush=True)
            last = next((n for n in ('node', 'python', 'postgres', 'posix-tools', 'nginx-native') if n in offered), None)
            if last:
                command, expect = RUNS[last][0]
                m = sl.command(command, expect, 120)
                print(f'native-pkg: after the restart: {command}: {m[0].decode().strip()}', flush=True)
            ok = True
        finally:
            p.kill()
            repo.shutdown()
            p.wait(10)
            disk.unlink(missing_ok=True)
    print(f'native-pkg: asked of the repository: {" ".join(asked)}')
    print('native-pkg: PASS' if ok else 'native-pkg: FAIL')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
