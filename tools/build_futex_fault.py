"""Build linux/futex-fault (a static Linux binary without libc) into out/linux/futex-fault.

Uses the host's rustc (target x86_64-unknown-linux-musl) and rust-lld: no package
container. `cargo xtask build` then packs it into the boot image with its manifest.
"""
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out' / 'linux'
OUT.mkdir(parents=True, exist_ok=True)
subprocess.run(['rustc', '--edition', '2024', '--target', 'x86_64-unknown-linux-musl', '-C', 'panic=abort', '-C', 'opt-level=2',
                '-C', 'linker=rust-lld', '-C', 'linker-flavor=ld.lld', '-C', 'relocation-model=static',
                '-C', 'link-self-contained=no', '-C', 'link-arg=-nostdlib', '-C', 'link-arg=-static', '-C', 'strip=symbols',
                str(ROOT / 'linux/futex-fault/futex_fault.rs'), '-o', str(OUT / 'futex-fault')], check=True)
print('futex-fault:', (OUT / 'futex-fault').stat().st_size, 'bytes')
