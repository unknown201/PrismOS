"""Build the native Linux ELF C ABI locally with Rust; no Linux build host required."""
from pathlib import Path
import platform
import subprocess

ROOT = Path(__file__).resolve().parents[1]

def main():
    out = ROOT / 'out/gpu-buffer'
    out.mkdir(parents=True, exist_ok=True)
    sysroot = Path(subprocess.check_output(['rustc', '--print', 'sysroot'], text=True).strip())
    host = next(line.split(': ', 1)[1] for line in subprocess.check_output(['rustc', '-vV'], text=True).splitlines() if line.startswith('host: '))
    linker = sysroot / 'lib/rustlib' / host / 'bin' / ('rust-lld.exe' if platform.system() == 'Windows' else 'rust-lld')
    obj = out / 'prism-gpu.o'
    subprocess.run(['rustc', '--edition=2024', '--crate-type=lib', '--emit=obj', '--target=x86_64-unknown-none',
                    '-C', 'relocation-model=pic', '-C', 'opt-level=2', '-C', 'panic=abort',
                    str(ROOT / 'linux/gpu-buffer/lib.rs'), '-o', str(obj)], check=True)
    subprocess.run([str(linker), '-flavor', 'gnu', '-m', 'elf_x86_64', '-shared', '--no-undefined',
                    '-soname', 'libprism-gpu.so.1', '-o', str(out / 'libprism-gpu.so.1'), str(obj)], check=True)
    print('Built local libprism-gpu.so.1 (native buffer API only).', flush=True)

if __name__ == '__main__':
    main()
