"""The five real apps with their real data, as trial workloads for QEMU.

    python tools/build_real_apps.py                 # all
    python tools/build_real_apps.py real-redis real-ose

Reads ../app-compat-inputs/real/<app>/ (APP_COMPAT_INPUTS): each app's own program files,
configuration and data, copied read-only from its guest as the guest's paths. None of it
is in the repository and none of it is printed. Writes only under out/: for the Linux
layer out/linux/<name>-rootfs.tar (`cargo xtask probe-boot --service <name>`), for the
native one out/sdk-programs/real-feedback* (`cargo xtask build`).

    real-redis       CT 114  redis-server with its modules and libraries (glibc), its dump
    real-ose         CT 120  ose-server (static), its save and accounts files, one asset folder
    real-cloudreve   CT 130  cloudreve (static Go), its data folder
    real-bricktag    CT 131  bricktag-server (static) behind PrismOS's nginx; no data
    real-lostintime  CT 119  the static site behind PrismOS's nginx
    real-feedback    CT 119  the feedback server (Python) on the native CPython, its SQLite file

Each prints "<name>: start N OK ..." when its own checks pass; started a second time it
must find what the first start left in the store.
"""
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_app_compat as base
import build_node_app

REAL = base.INPUTS / 'real'
FIX = base.FIXTURES / 'real'


def tree(files, folder, prefix, keep=lambda rel: True):
    """The files under REAL/folder into `files` under prefix."""
    root = REAL / folder
    if not root.exists(): raise SystemExit(f'{root}: missing (copy it from its guest)')
    for p in sorted(root.rglob('*')):
        rel = p.relative_to(root).as_posix()
        if p.is_file() and keep(rel): files[prefix + rel] = p.read_bytes()


def script(files, name):
    files['init.sh'] = (FIX / 'common.sh').read_bytes() + (FIX / f'{name}.sh').read_bytes()
    files['etc/hosts'] = b'127.0.0.1 localhost\n'
    files['data/.keep'] = b''


def nginx(files, conf):
    files['bin/nginx'] = (base.OUT / 'linux/nginx').read_bytes()
    files['etc/nginx/nginx.conf'] = conf.read_bytes()
    files['etc/nginx/mime.types'] = (base.ROOT / 'linux/nginx/rootfs/etc/nginx/mime.types').read_bytes()


def real_redis():
    files = {'etc/passwd': b'root:x:0:0:root:/root:/bin/sh\n', 'etc/group': b'root:x:0:\n'}
    script(files, 'real-redis')
    tree(files, 'redis/usr', 'usr/')
    tree(files, 'redis/etc', 'etc/')
    files['seed/dump.rdb'] = (REAL / 'redis/var/lib/redis/dump.rdb').read_bytes()
    files['lib64/ld-linux-x86-64.so.2'] = files['usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2']
    print('redis-server needs', base.check_needed(files, 'usr/bin/redis-server'))
    for name in [n for n in files if n.startswith('usr/lib/redis/modules/')]:
        base.check_needed(files, name)
    base.write('real-redis', None, files)


def real_ose():
    files = {}
    script(files, 'real-ose')
    release = next((REAL / 'ose/opt/ose/releases').iterdir())
    tree(files, release.relative_to(REAL).as_posix() + '/web', 'web/')
    files['bin/ose-server'] = (release / 'ose-server').read_bytes()
    for name in ('ose-save.json', 'ose-accounts.json'):
        files['seed/' + name] = (REAL / 'ose/var/lib/ose' / name).read_bytes()
    tree(files, 'ose/var/lib/ose/replays', 'seed/replays/')
    # One of the guest's eight asset folders (69 MiB of 5.5 GiB): enough to see assets served.
    tree(files, 'ose/var/lib/ose/assets/ksc', 'assets/ksc/')
    base.write('real-ose', None, files)


def real_cloudreve():
    files = {'etc/passwd': b'root:x:0:0:root:/root:/bin/sh\n', 'etc/group': b'root:x:0:\n', 'etc/resolv.conf': b'nameserver 10.0.2.3\n', 'app/data/.keep': b''}
    script(files, 'real-cloudreve')
    files['app/cloudreve'] = (REAL / 'cloudreve/opt/cloudreve/cloudreve').read_bytes()
    tree(files, 'cloudreve/opt/cloudreve/data', 'seed/')
    base.write('real-cloudreve', None, files)


def real_bricktag():
    files = {}
    script(files, 'real-bricktag')
    release = next((REAL / 'bricktag/opt/bricktag/releases').iterdir())
    tree(files, release.relative_to(REAL).as_posix() + '/web', 'www/', keep=lambda rel: rel != '.trunk-lock')
    files['bin/bricktag-server'] = (release / 'bricktag-server').read_bytes()
    nginx(files, base.FIXTURES / 'bricktag-nginx.conf')
    base.write('real-bricktag', None, files)


def real_lostintime():
    files = {}
    script(files, 'real-lostintime')
    site = REAL / 'lostintime/var/www/lostintime'
    # The docs, latest.json and the smallest of the five builds (23 MiB of 352).
    smallest = min((site / 'builds').glob('*.zip'), key=lambda p: p.stat().st_size)
    tree(files, 'lostintime/var/www/lostintime', 'www/', keep=lambda rel: not rel.startswith('builds/') or rel == 'builds/' + smallest.name)
    nginx(files, FIX / 'lostintime-nginx.conf')
    base.write('real-lostintime', None, files)


def real_feedback():
    """The native CPython's app folder (tools/build_python.py python) with the feedback
    server, its token file and its database beside the library."""
    python = base.OUT / 'sdk-programs/python-app.tar'
    if not python.exists(): raise SystemExit(f'{python}: missing (python tools/build_python.py python)')
    files = {}
    with tarfile.open(python) as archive:
        for member in archive:
            if member.isfile(): files[member.name] = archive.extractfile(member).read()
    feedback = REAL / 'lostintime/home/publish/feedback'
    for name in ('feedback_server.py', 'token'):
        files['feedback/' + name] = (feedback / name).read_bytes()
    for p in feedback.glob('requests.db*'):
        files['seed/' + p.name] = p.read_bytes()
    files['check/real-feedback.py'] = (FIX / 'real-feedback.py').read_bytes()
    build_node_app.pack(files, 'real-feedback')
    (base.OUT / 'sdk-programs/real-feedback.manifest.toml').write_text(
        '# `run real-feedback`: lostintime\'s feedback server on the native CPython (tools/build_real_apps.py).\n'
        '[program]\nname = "real-feedback"\nkind = "service"\nsingleton = true\nautostart = false\nmemory = "512M"\nnetwork = "dhcp"\n\n'
        '[[component]]\nname = "real-feedback"\nbinary = "python"\nargs = "/app/check/real-feedback.py"\napp = "real-feedback-app.tar"\n'
        'services = ["net", "store", "spawn"]\n', newline='\n')


PROFILES = {'real-redis': real_redis, 'real-ose': real_ose, 'real-cloudreve': real_cloudreve, 'real-bricktag': real_bricktag,
            'real-lostintime': real_lostintime, 'real-feedback': real_feedback}

if __name__ == '__main__':
    for name in sys.argv[1:] or PROFILES:
        if name not in PROFILES: raise SystemExit(f'build_real_apps: no profile {name} (have {", ".join(PROFILES)})')
        PROFILES[name]()
