"""Build the Linux test programs written in Rust without libc (linux/futex-fault,
linux/signal-isolation, linux/madvise-check, linux/signal-async) into out/linux/<name>: static binaries from the host's rustc
(target x86_64-unknown-linux-musl) and rust-lld, no package container.
`cargo xtask build` then packs them into the boot image with their manifests.
"""
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out' / 'linux'
PROGRAMS = {'futex-fault': 'linux/futex-fault/futex_fault.rs', 'signal-isolation': 'linux/signal-isolation/signal_isolation.rs',
            'madvise-check': 'linux/madvise-check/madvise_check.rs', 'signal-async': 'linux/signal-async/signal_async.rs'}

OUT.mkdir(parents=True, exist_ok=True)
for name, source in PROGRAMS.items():
    subprocess.run(['rustc', '--edition', '2024', '--target', 'x86_64-unknown-linux-musl', '-C', 'panic=abort', '-C', 'opt-level=2',
                    '-C', 'linker=rust-lld', '-C', 'linker-flavor=ld.lld', '-C', 'relocation-model=static',
                    '-C', 'link-self-contained=no', '-C', 'link-arg=-nostdlib', '-C', 'link-arg=-static', '-C', 'strip=symbols',
                    str(ROOT / source), '-o', str(OUT / name)], check=True)
    print(f'{name}:', (OUT / name).stat().st_size, 'bytes')
