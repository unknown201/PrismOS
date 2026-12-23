"""A streamed package install that goes wrong, an update and a rollback. QEMU only.

    cargo xtask build
    python tools/test_pkg_faults.py

pkgd streams a package into the store as it arrives (user/pkgd/src/stream.rs) and shows
nothing of it until the whole archive matched the index. Here that is tried where it can
break. This PC serves the repository; the package is `pkgtest`: a note that says its
version, 24 MiB of noise, and from version 2 on one more file. Three starts of the machine
on one disk (a qcow2 overlay on out/prismos.img, removed afterwards).

It passes when

first start
- version 1 installs, and its note reads as version 1;
- a package the index says is larger than the store is refused before anything is asked
  of the repository for it;
- an archive with a line end in a file's name is refused and leaves no node, and an index
  row whose digest is not one is left out (security review 4, M8);
- an update to version 2 whose connection ends half way fails, and then the note is
  still version 1, nothing is tagged `incoming`, and no more of the store is in use than
  before the try (within two segments, after `store clean`);
- an update to version 2 is under way, 12 MiB of it stored, when the machine is killed
  (QEMU's process: no shutdown of any kind);

second start, same disk
- nothing is tagged `incoming`, version 1 is installed and reads as before, and no more
  of the store is in use than before the interrupted update (within two segments, after
  `store clean`);
- the update to version 2 then works: the note and the noise are version 2's and its
  extra file is there;
- `pkg rollback pkgtest` gives version 1 back: its note and noise, and version 2's extra
  file is no longer installed;

third start, same disk (`svc reboot`)
- pkgd reads version 1 back and the note is version 1.

Not tried here: pkgd alone ending in the middle (nothing at the console ends a system
service), and a stop between the archive's verification and the last tag (`recover`
finishes such an install; the window is a few store requests long).
"""
import http.server
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_app_install as base  # noqa: E402  (tar, boot on a disk, wait)
import test_service_caps as vm  # noqa: E402

ROOT, OUT = vm.ROOT, vm.OUT
NOISE = 24 << 20


def package(folder, name, version, files):
    """`name`'s archive in `folder` and its index fields."""
    body = base.tar({'package.toml': f'[package]\nname = "{name}"\nversion = "{version}"\nkind = "program"\n'.encode(), **files})
    path = folder / f'{name}-{version}.tar'
    path.write_bytes(body)
    said = subprocess.run(['cargo', 'xtask', 'digest', path], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [name, version, 'program', path.name, str(len(body)), re.search(r'\b[0-9a-f]{64}\b', said)[0]]


def main():
    folder = OUT / 'pkg-faults-repo'
    folder.mkdir(exist_ok=True)
    v1 = package(folder, 'pkgtest', '1.0.0', {'pkgtest-note': b'pkgtest note version 1\n', 'pkgtest-noise': os.urandom(NOISE)})
    v2 = package(folder, 'pkgtest', '2.0.0', {'pkgtest-note': b'pkgtest note version 2\n', 'pkgtest-noise': os.urandom(NOISE + (1 << 20)), 'pkgtest-extra': b'only in version 2\n'})
    huge = package(folder, 'hugepkg', '1.0.0', {'hugepkg-note': b'never stored\n'})
    huge[4] = str(1 << 40)

    def index(*entries):
        (folder / 'index.txt').write_text('# name version kind file size blake3\n' + ''.join(' '.join(e) + '\n' for e in entries), newline='\n')

    asked = []
    # What the repository does with one file: ('cut', n) ends the connection after n
    # bytes; ('stall', n) sends n bytes, says so and holds the connection.
    rule = {}
    stalled, release = threading.Event(), threading.Event()

    class Repo(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            name = self.path.lstrip('/')
            path = folder / name
            if '/' in name or not path.is_file():
                self.send_error(404)
                return
            data = path.read_bytes()
            self.send_response(200)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            how, n = rule.get(name, ('all', len(data)))
            self.wfile.write(data[:n])
            self.wfile.flush()
            if how == 'stall':
                stalled.set()
                release.wait(300)
            if how != 'all':
                self.close_connection = True

        def log_message(self, *a):
            pass

    repo = http.server.ThreadingHTTPServer(('127.0.0.1', vm.REPO), Repo)
    repo.daemon_threads = True
    threading.Thread(target=repo.serve_forever, daemon=True).start()
    ok = False
    disk = OUT / 'pkg-faults-disk.qcow2'
    disk.unlink(missing_ok=True)
    subprocess.run([vm.QEMU.parent / ('qemu-img' + vm.QEMU.suffix), 'create', '-q', '-f', 'qcow2', '-F', 'raw', '-b', OUT / 'prismos.img', disk], check=True)
    with open(OUT / 'pkg-faults-serial.log', 'wb') as log:
        p, s = base.boot(disk)

        def start():
            sl = vm.Serial(s, log)
            sl.until(rb'prism> ', 240)
            sl.read_for(3)
            return sl

        def said(sl, line, timeout=30):
            """What the console printed for `line`, to the next prompt."""
            at = len(sl.data)
            sl.command(line, rb'prism> ', timeout)
            sl.read_for(0.5)
            return sl.data[at:].decode(errors='replace').replace('\r', '')

        def used(sl):
            """Segments of the store in use, after a cleaner pass."""
            said(sl, 'store clean', 120)
            m = re.search(r'chunks\s+(\d+) of (\d+) segments of (\S+ \S+|\S+) in use', said(sl, 'store info'))
            assert m, 'no chunk line in `store info`'
            return int(m[1]), m[3]

        def note(sl):
            m = re.search(r'pkgtest note version (\d)', said(sl, 'cat /bin/pkgtest-note'))
            return int(m[1]) if m else None

        def noise(sl):
            """The installed noise file's size, as `stat` says it."""
            m = re.search(r'\b(\d{8,})\b', said(sl, 'stat /bin/pkgtest-noise'))
            return int(m[1]) if m else None

        def incoming(sl):
            text = said(sl, 'store find incoming').split('store find incoming', 1)[-1]
            # Other services' periodic lines (blkd's, casd's: "name: ...") can land in the
            # reply; the store's answer is the count and the node lines, none of them so.
            text = ' '.join(l.strip() for l in text.splitlines() if l.strip() and 'prism>' not in l and not re.match(r'[a-z]+: ', l.strip()))
            assert re.search(r'\d+ node\(s\)', text), f'`store find incoming` said: {text}'
            return '' if text == '0 node(s)' else text

        try:
            sl = start()
            said(sl, f'pkg repo 10.0.2.2:{vm.REPO}')
            first, seg = used(sl)
            print(f'pkg-faults: a new store: {first} segments of {seg} in use', flush=True)

            # Version 1.
            index(v1, huge)
            m = sl.command('pkg install pkgtest', rb'pkgd: installed pkgtest [^\r\n]*', 300)
            print('pkg-faults:', m[0].decode(), flush=True)
            sl.read_for(2)
            assert note(sl) == 1, 'version 1 is installed and its note does not read so'
            assert noise(sl) == NOISE, f'the noise file is {noise(sl)} bytes, not {NOISE}'
            with1, _ = used(sl)
            print(f'pkg-faults: version 1 installed, its note reads; {with1} segments in use', flush=True)

            # Too large for the store: refused from the index's size alone.
            before = len(asked)
            text = said(sl, 'pkg install hugepkg', 60)
            line = next((l for l in text.splitlines() if 'do not fit' in l), None)
            print('pkg-faults: too large:', line, flush=True)
            assert line, 'a package larger than the store was not refused for its size:\n' + text
            assert not any('hugepkg' in a for a in asked[before:]), 'its archive was asked of the repository'

            # Review 4, M8: a file's name in an archive is one word. A line end in it gave
            # its node tags of the sender's choosing (`installed` among them); the archive
            # is refused whole and nothing of it stays. An index row whose digest is no
            # digest is left out.
            evil = package(folder, 'evilpkg', '1.0.0', {'evil-tool\ninstalled': b'never installed\n'})
            index(v1, huge, evil, ['badrow', '1.0.0', 'program', 'badrow-1.0.0.tar', '10', 'abc'])
            text = said(sl, 'pkg install evilpkg', 120)
            line = next((l for l in text.splitlines() if 'control character' in l), None)
            print('pkg-faults: a name with a line end in it:', line, flush=True)
            assert line, 'an archive with a line end in a file name was not refused for it:\n' + text
            sl.read_for(2)
            assert '0 node(s)' in said(sl, 'store find origin:evilpkg'), 'nodes of the refused archive are in the store'
            assert not incoming(sl), 'the refused archive left nodes tagged incoming'
            text = said(sl, 'pkg install badrow', 60)
            assert b'pkgd: index row' in sl.data and b'is left out' in sl.data, 'the row with a digest of 3 characters was not left out'
            assert 'installed badrow' not in text, text
            print('pkg-faults: an index row whose digest is no digest is left out:', next((l for l in text.splitlines() if 'badrow' in l and 'pkg install' not in l), '(no line)'), flush=True)
            # Review 4, M9: a package that is not the service's own carries a file named for
            # a boot-image service (init would run it as netd at the next start). Without
            # `strict = packages` pkgd installs it and says what it would refuse; with it
            # (PRISM_STRICT=packages) the archive is refused and nothing of it stays.
            sneak = package(folder, 'sneak', '1.0.0', {'netd': b'not netd at all\n'})
            index(v1, huge, sneak)
            text = said(sl, 'pkg install sneak', 120)
            sl.read_for(2)
            if 'packages' in os.environ.get('PRISM_STRICT', ''):
                line = next((l for l in text.splitlines() if 'would replace the boot image' in l), None)
                print('pkg-faults: strict = packages:', line, flush=True)
                assert line, 'a package carrying a boot-image service was not refused:\n' + text
                assert '0 node(s)' in said(sl, 'store find origin:sneak'), 'nodes of the refused package are in the store'
            else:
                assert b'it would be refused with strict = packages' in sl.data, 'pkgd did not say what it would refuse:\n' + text
                assert 'installed sneak' in text, text
                print('pkg-faults: no strict: installed, and pkgd says it would be refused with strict = packages', flush=True)
                said(sl, 'pkg remove sneak', 60)
                assert '0 node(s)' in said(sl, 'store find origin:sneak installed'), 'the removed package is still installed'
                assert '1 node(s)' in said(sl, 'store find program:netd installed'), "the boot image's netd is not the installed one again"

            # The connection ends half way through version 2.
            index(v2, huge)
            rule[v2[3]] = ('cut', int(v2[4]) // 2)
            text = said(sl, 'pkg update', 300)
            line = next((l for l in text.splitlines() if l.startswith('failed')), None)
            print('pkg-faults: a connection that ends half way:', line, flush=True)
            assert line and 'pkgtest' in line, 'the update did not fail:\n' + text
            sl.read_for(2)
            left = incoming(sl)
            assert not left, f'the failed update left nodes: {left}'
            assert note(sl) == 1 and noise(sl) == NOISE, 'version 1 is not what is installed after the failed update'
            after_cut, _ = used(sl)
            print(f'pkg-faults: after it: nothing tagged incoming, version 1 reads as before; {after_cut} segments in use ({with1} before)', flush=True)
            assert after_cut <= with1 + 2, f'the failed update keeps {after_cut - with1} segments'

            # The machine is killed with half of version 2 in the store.
            rule[v2[3]] = ('stall', int(v2[4]) // 2)
            stalled.clear()
            sl.s.sendall(b'pkg update\r')
            assert stalled.wait(240), 'the repository was not asked for version 2'
            sl.read_for(6)  # (pkgd writes what it has; the store commits on its own.)
            p.kill()
            p.wait(30)
            s.close()
            release.set()
            print('pkg-faults: the machine was killed with half of version 2 received', flush=True)

            p, s = base.boot(disk)
            sl = start()
            lines = sorted(set(x.decode() for x in re.findall(rb'pkgd: (?:interrupted installs|restored pkgtest)[^\r\n]*', sl.data)))
            print('pkg-faults: second start:', ' | '.join(lines) or '(pkgd found nothing interrupted)', flush=True)
            left = incoming(sl)
            assert not left, f'nodes tagged incoming after the restart: {left}'
            assert any('restored pkgtest 1.0.0' in x for x in lines), 'version 1 was not read back'
            assert note(sl) == 1 and noise(sl) == NOISE, 'version 1 is not what is installed after the restart'
            after_kill, _ = used(sl)
            print(f'pkg-faults: second start: nothing tagged incoming, version 1 reads as before; {after_kill} segments in use ({with1} before the update)', flush=True)
            assert after_kill <= with1 + 2, f'the interrupted update keeps {after_kill - with1} segments'

            # The update, whole.
            rule.clear()
            said(sl, f'pkg repo 10.0.2.2:{vm.REPO}')
            text = said(sl, 'pkg update', 300)
            line = next((l for l in text.splitlines() if l.startswith('updated:')), None)
            print('pkg-faults: update:', line, flush=True)
            assert line and 'pkgtest' in line, 'the update did not happen:\n' + text
            sl.read_for(2)
            assert note(sl) == 2, 'the note is not version 2 after the update'
            assert noise(sl) == NOISE + (1 << 20), 'the noise is not version 2 after the update'
            assert 'only in version 2' in said(sl, 'cat /bin/pkgtest-extra'), "version 2's extra file is not there"
            print('pkg-faults: version 2: its note, its noise and its extra file read', flush=True)

            # Back to version 1.
            text = said(sl, 'pkg rollback pkgtest', 120)
            line = next((l for l in text.splitlines() if 'installed again' in l), None)
            print('pkg-faults: rollback:', line, flush=True)
            assert line and '1.0.0' in line, 'the rollback did not give version 1:\n' + text
            assert note(sl) == 1 and noise(sl) == NOISE, 'version 1 is not what is installed after the rollback'
            assert '0 node(s)' in said(sl, 'store find program:pkgtest-extra installed'), "version 2's extra file is still installed after the rollback"
            assert 'only in version 2' not in said(sl, 'cat /bin/pkgtest-extra'), "version 2's extra file still has its path after the rollback"
            print("pkg-faults: version 1 again: its note and noise read, version 2's extra file is gone", flush=True)

            try:
                sl.command('svc reboot', rb'kernel: reboot requested', 60)
            except (OSError, RuntimeError):
                pass
            p.wait(30) if p.poll() is None else None
            p.kill()
            s.close()
            p, s = base.boot(disk)
            sl = start()
            lines = sorted(set(x.decode() for x in re.findall(rb'pkgd: restored pkgtest[^\r\n]*', sl.data)))
            print('pkg-faults: third start:', ' | '.join(lines), flush=True)
            assert any('restored pkgtest 1.0.0' in x for x in lines), 'version 1 was not read back after the rollback'
            assert note(sl) == 1, 'the note is not version 1 after the restart'
            assert '0 node(s)' in said(sl, 'store find program:pkgtest-extra installed'), "version 2's extra file is installed after the restart"
            ok = True
        finally:
            release.set()
            p.kill()
            repo.shutdown()
            p.wait(10)
            disk.unlink(missing_ok=True)
    print(f'pkg-faults: asked of the repository: {" ".join(asked)}')
    print('pkg-faults: PASS' if ok else 'pkg-faults: FAIL')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
