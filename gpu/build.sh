#!/bin/sh
# Compile every kernel under gpu/kernels to an sm_75 cubin (run in the package container by
# `cargo xtask cuda`; the Debian nvidia-cuda-toolkit provides nvcc there).
set -e
cd "$(dirname "$0")"
rm -rf out && mkdir out
for f in kernels/*.cu; do
    n=$(basename "$f" .cu)
    nvcc -arch=sm_75 -O3 -cubin -Xptxas -v -o "out/$n.cubin" "$f" 2>&1 | tee "out/$n.ptxas.txt"
    cuobjdump -elf "out/$n.cubin" > "out/$n.elf.txt" 2>&1 || true
    cuobjdump -sass "out/$n.cubin" > "out/$n.sass.txt" 2>&1 || true
done
ls -l out
