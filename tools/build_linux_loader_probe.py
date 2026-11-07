"""Build an interpreter/PIE probe locally; needs only the installed Rust toolchain.

This tests ELF loading, auxiliary vectors and execve, not glibc or Frigate.
Outputs the same Linux-package artifacts that `cargo xtask build` already consumes.
"""
import io
from pathlib import Path
import platform
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out/linux'


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    sysroot = Path(subprocess.check_output(['rustc', '--print', 'sysroot'], text=True).strip())
    host = next(line.split(': ', 1)[1] for line in subprocess.check_output(['rustc', '-vV'], text=True).splitlines() if line.startswith('host: '))
    linker = sysroot / 'lib/rustlib' / host / 'bin' / ('rust-lld.exe' if platform.system() == 'Windows' else 'rust-lld')
    for source, output, flags in [
        ('linux-interpreter', 'loader-interpreter', ['-shared', '-Bsymbolic']),
        ('linux-dynamic', 'loader-linux', ['-pie', '--dynamic-linker', '/lib/prism-test-ld.so']),
    ]:
        obj = ROOT / 'out' / f'{source}.o'
        subprocess.run(['rustc', '--edition=2024', '--crate-type=lib', '--emit=obj', '--target=x86_64-unknown-none',
                        str(ROOT / 'tools/fixtures' / f'{source}.rs'), '-o', str(obj)], check=True)
        # Files other than programs/rootfs must stay outside out/linux: build seeds all files there.
        destination = ROOT / 'out/loader-interpreter' if output == 'loader-interpreter' else OUT / output
        subprocess.run([str(linker), '-flavor', 'gnu', '-m', 'elf_x86_64', '-e', '_start', *flags,
                        '-o', str(destination), str(obj)], check=True)
    data = (ROOT / 'out/loader-interpreter').read_bytes()
    with tarfile.open(OUT / 'loader-linux-rootfs.tar', 'w', format=tarfile.USTAR_FORMAT) as archive:
        member = tarfile.TarInfo('lib/prism-test-ld.so')
        member.size = len(data)
        member.mode = 0o755
        archive.addfile(member, io.BytesIO(data))
    print('Built local loader-linux probe (no glibc or Frigate dependencies).')


if __name__ == '__main__':
    main()
