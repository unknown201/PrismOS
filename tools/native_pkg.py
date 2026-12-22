"""What `cargo xtask publish` packs for a natively built program.

A native build tool (tools/build_posix_tools.py, build_python.py, build_postgres.py,
build_nginx.py, build_tzdata.py, build_node.py) calls `stage(name, files)` when it has
put its program on the test volumes: the files of the installable package, and nothing
of its checks, are copied to out/native-pkg/<name>/ with `built.txt`, the build they
were made at. `cargo xtask publish` packs each such folder whose name the package table
(crates/prism-install/src/packages.rs, `repo`) knows, as `<name> 0.1.0-<that build>`.

Copies, not names in out/sdk-programs: that folder is every test's, a later build of
another checkout's sources writes the same names there, and a package must be what its
build tool made.
"""
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'


def build_id():
    """As `cargo xtask` names a build: the commit, and `+` with tracked files changed."""
    sha = subprocess.run(['git', 'rev-parse', '--short=7', 'HEAD'], cwd=ROOT, capture_output=True, text=True)
    dirty = subprocess.run(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=ROOT, capture_output=True, text=True)
    return (sha.stdout.strip() if sha.returncode == 0 else 'nogit') + ('+' if dirty.stdout.strip() else '')


def archive(files):
    """An app archive (`app = "<name>-app.tar"`) of {path under /app: bytes}, as
    tools/build_node_app.py packs one: for a package's archive without its checks."""
    import io
    import tarfile
    import build_node_app
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w', format=tarfile.GNU_FORMAT) as out:
        for rel, content in sorted(files.items()):
            build_node_app.add(out, rel, content)
    return data.getvalue()


def stage(name, files):
    """`files`: paths, each packed under its own file name (a package is flat), or
    (file name, bytes) for a file made for the package alone."""
    given = [f if isinstance(f, tuple) else (Path(f).name, Path(f)) for f in files]
    names = [n for n, _ in given]
    assert len(set(names)) == len(names), f'{name}: two files of one name'
    missing = [str(f) for _, f in given if isinstance(f, Path) and not f.is_file()]
    assert not missing, f'{name}: not built: {missing}'
    assert f'{name}.manifest.toml' in names or name == 'tzdata', f'{name}: no {name}.manifest.toml (pkgd takes that file for "installed")'
    at = OUT / 'native-pkg' / name
    if at.exists():
        shutil.rmtree(at)
    at.mkdir(parents=True)
    for n, f in given:
        if isinstance(f, Path):
            shutil.copyfile(f, at / n)
        else:
            (at / n).write_bytes(f)
    build = build_id()
    (at / 'built.txt').write_text(build + '\n', newline='\n')
    size = sum((at / n).stat().st_size for n in names)
    print(f'native_pkg: {name}: {len(given)} file(s), {size >> 10} KiB, build {build}, in out/native-pkg/{name}', flush=True)
