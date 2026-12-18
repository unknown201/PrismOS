#!/usr/bin/env python3
"""Rust programs with std on PrismOS's C library (ports/rust).

    python tools/build_rust.py            build ports/rust/std-check and stage it
                                          (`cargo xtask probe-boot`, `run rust-std-check`)
    python tools/build_rust.py tokio      build ports/rust/tokio-check (`run rust-tokio-check`),
                                          with tokio from this machine's cargo cache
    python tools/build_rust.py DIR        build the cargo project in DIR the same way

std is built from the toolchain's own rust-src for the target ports/rust/
x86_64-unknown-prismos.json (the linux-musl configuration, linked by the SDK's compiler
driver against the SDK's C library), with the crates std depends on taken from rust-src's
vendor folder: nothing is downloaded. Building std and a JSON target are unstable cargo
features; RUSTC_BOOTSTRAP=1 lets the stable toolchain use them for this build only, as
the UEFI loader's build does (tools/xtask/src/image.rs).

Needs the SDK (`python tools/build_musl.py`, `cargo xtask sdk`) and the rust-src
component (rust-toolchain.toml asks for it).
"""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / 'out'
PORT = ROOT / 'ports' / 'rust'
SPEC = PORT / 'x86_64-unknown-prismos.json'
WORK = OUT / 'rust-work'


def with_cached(vendor: Path, project: Path) -> Path:
    """A project that needs crates beyond std's (a `Cargo.toml` with dependencies): a
    folder of crates made of rust-src's vendored ones and of what this machine's cargo
    cache already holds (~/.cargo/registry/cache), unpacked. Nothing is downloaded: a
    crate that is in neither place ends the build."""
    import hashlib
    import json
    import re
    import shutil
    import tarfile
    merged = OUT / 'rust-vendor'
    home = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo'))
    cached = [c for d in (home / 'registry/cache').glob('*') for c in d.glob('*.crate')]
    if not merged.is_dir():
        shutil.copytree(vendor, merged)
    lock = project / 'Cargo.lock'
    for _ in range(80):
        r = subprocess.run(['cargo', 'generate-lockfile', '--offline', '--config', 'source.crates-io.replace-with="v"', '--config', f'source.v.directory="{merged.as_posix()}"'],
                           cwd=project, capture_output=True, text=True, env=dict(os.environ, RUSTC_BOOTSTRAP='1'))
        if r.returncode == 0:
            return merged
        m = re.search(r'no matching package (?:named|found)[^`]*`([^`]+)`', r.stderr) or re.search(r'failed to select a version for (?:the requirement )?`([A-Za-z0-9_-]+)', r.stderr)
        if not m:
            sys.exit('build_rust: cargo could not resolve the project from local crates:\n' + r.stderr)
        name = m.group(1)
        found = [c for c in cached if re.fullmatch(re.escape(name) + r'-\d[^/]*', c.stem) and not (merged / c.stem).is_dir()]
        if not found:
            sys.exit(f'build_rust: crate `{name}` is not in the local cargo cache (nothing is downloaded):\n' + r.stderr)
        for c in found:
            with tarfile.open(c) as tar:
                tar.extractall(merged, filter='data')
            (merged / c.stem / '.cargo-checksum.json').write_text(json.dumps({'files': {}, 'package': hashlib.sha256(c.read_bytes()).hexdigest()}))
        lock.unlink(missing_ok=True)
    sys.exit('build_rust: too many crates to gather')


def build(project: Path) -> Path:
    sysroot = Path(subprocess.check_output(['rustc', '--print', 'sysroot'], cwd=ROOT, text=True).strip())
    vendor = sysroot / 'lib/rustlib/src/rust/library/vendor'
    if not vendor.is_dir():
        sys.exit(f'build_rust: {vendor} is missing (the rust-src component with its vendored crates)')
    if '[dependencies]' in (project / 'Cargo.toml').read_text():
        vendor = with_cached(vendor, project)
    sdk = OUT / 'sdk' / 'bin'
    if not any(sdk.glob('x86_64-prismos-cc*')):
        sys.exit('build_rust: the SDK is missing (python tools/build_musl.py, cargo xtask sdk)')
    env = dict(os.environ, RUSTC_BOOTSTRAP='1', CARGO_TARGET_DIR=str(WORK), PATH=str(sdk) + os.pathsep + os.environ['PATH'])
    env.pop('CARGO_ENCODED_RUSTFLAGS', None)
    cmd = ['cargo', 'build', '--release', '--offline', '-Zjson-target-spec', '-Zbuild-std=std,panic_abort,panic_unwind', '--target', str(SPEC),
           '--config', 'source.crates-io.replace-with="rust-src-vendor"',
           '--config', f'source.rust-src-vendor.directory="{vendor.as_posix()}"']
    # The C library is not something cargo knows of: the programs are linked again.
    release = WORK / SPEC.stem / 'release'
    for f in list(release.glob('*')) + list(release.glob('deps/*')):
        if f.is_file() and f.suffix == '':
            f.unlink()
    if subprocess.run(cmd, cwd=project, env=env).returncode:
        sys.exit('build_rust: the build failed')
    return release


def main():
    if sys.argv[1:] == ['tokio']:
        copy = WORK / 'rust-tokio-check'
        copy.write_bytes((build(PORT / 'tokio-check') / 'rust-tokio-check').read_bytes())
        if subprocess.run(['cargo', 'xtask', 'sdk-add', str(copy), str(PORT / 'rust-tokio-check.manifest.toml')], cwd=ROOT).returncode:
            sys.exit('build_rust: sdk-add rust-tokio-check failed')
        return
    if len(sys.argv) > 1:
        print(build(Path(sys.argv[1]).resolve()))
        return
    built = build(PORT / 'std-check') / 'rust-std-check'
    # The program twice: by its own name as a service with an address (it listens on
    # the loopback address), and as the child it starts.
    for name in ('rust-std-check', 'rust-std-child'):
        copy = WORK / name
        copy.write_bytes(built.read_bytes())
        if subprocess.run(['cargo', 'xtask', 'sdk-add', str(copy), str(PORT / f'{name}.manifest.toml')], cwd=ROOT).returncode:
            sys.exit(f'build_rust: sdk-add {name} failed')


if __name__ == '__main__':
    main()
