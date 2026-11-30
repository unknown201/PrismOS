"""Unpack the parts of the LLVM source the PrismOS C and C++ runtimes are built from.

    python -I tools/unpack_llvm_src.py

Input: out/llvm-src-download/llvm-project-23.1.6.src.tar.xz (verified: SHA-256 below, the
digest the release llvmorg-23.1.6 publishes). Output: out/llvm-src/<part> for compiler-rt,
libunwind, libcxxabi, libcxx, libc (headers libcxx shares), runtimes, cmake and
llvm/cmake, llvm/utils/llvm-lit. Nothing else of the 180 MiB archive is written.
"""
import hashlib
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / 'out/llvm-src-download/llvm-project-23.1.6.src.tar.xz'
SHA256 = 'd3b86ab29cfb4445a6652e5c2642ccc75e04e38084dde3701d323320f35a31da'
OUT = ROOT / 'out/llvm-src'
TOP = 'llvm-project-23.1.6.src/'
PARTS = ('compiler-rt/lib/builtins/', 'compiler-rt/cmake/', 'compiler-rt/CMakeLists.txt', 'libunwind/', 'libcxxabi/', 'libcxx/', 'libc/', 'runtimes/', 'cmake/', 'llvm/cmake/', 'llvm/utils/llvm-lit/', 'third-party/')


def main():
    digest = hashlib.sha256()
    with open(ARCHIVE, 'rb') as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    if digest.hexdigest() != SHA256:
        sys.exit(f'unpack_llvm_src: {ARCHIVE} is not the verified archive ({digest.hexdigest()})')
    count = 0
    with tarfile.open(ARCHIVE, 'r:xz') as tar:
        for member in tar:
            if not member.name.startswith(TOP):
                continue
            name = member.name[len(TOP):]
            if not name.startswith(PARTS) or not (member.isfile() or member.isdir()):
                continue
            member.name = name
            tar.extract(member, OUT, filter='data')
            count += member.isfile()
    print(f'unpack_llvm_src: {count} files in {OUT}')


if __name__ == '__main__':
    main()
