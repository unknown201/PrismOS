"""Build linux/detect-probe as a static Linux ELF locally with Rust; no Linux build host
required. The image picks it up from out/linux/detect-probe."""
from pathlib import Path
import platform
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    out = ROOT / 'out/linux'
    out.mkdir(parents=True, exist_ok=True)
    sysroot = Path(subprocess.check_output(['rustc', '--print', 'sysroot'], text=True).strip())
    host = next(line.split(': ', 1)[1] for line in subprocess.check_output(['rustc', '-vV'], text=True).splitlines() if line.startswith('host: '))
    linker = sysroot / 'lib/rustlib' / host / 'bin' / ('rust-lld.exe' if platform.system() == 'Windows' else 'rust-lld')
    subprocess.run(['rustc', '--edition=2024', '--crate-type=bin', '--target=x86_64-unknown-none',
                    '-C', 'relocation-model=static', '-C', 'opt-level=2', '-C', 'panic=abort',
                    '-C', f'linker={linker}', '-C', 'linker-flavor=ld.lld', '-C', 'link-arg=-static',
                    '-C', 'link-arg=--entry=_start',
                    str(ROOT / 'linux/detect-probe/main.rs'), '-o', str(out / 'detect-probe')], check=True)
    print('Built out/linux/detect-probe.', flush=True)


if __name__ == '__main__':
    main()
