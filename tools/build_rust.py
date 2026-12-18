#!/usr/bin/env python3
"""Rust programs with std on PrismOS's C library (ports/rust).

    python tools/build_rust.py            build ports/rust/std-check and stage it
                                          (`cargo xtask probe-boot`, `run rust-std-check`)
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


def build(project: Path) -> Path:
    sysroot = Path(subprocess.check_output(['rustc', '--print', 'sysroot'], cwd=ROOT, text=True).strip())
    vendor = sysroot / 'lib/rustlib/src/rust/library/vendor'
    if not vendor.is_dir():
        sys.exit(f'build_rust: {vendor} is missing (the rust-src component with its vendored crates)')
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
