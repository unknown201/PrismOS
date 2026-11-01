// First kernels for the native GPU service (stage G4). Built by `cargo xtask cuda` with
// nvcc -arch=sm_75 -cubin in the package container; gpud loads the cubin from the ramdisk
// and launches the functions through a QMD on its TURING_COMPUTE_A channel.
//
// extern "C" keeps the symbol names plain; parameters land in constant bank 0 at the
// offset the cubin's .nv.info reports (0x160 on sm_75).

extern "C" __global__ void fill(unsigned *out, unsigned n, unsigned mul)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n)
        out[i] = i * mul + 1;
}

extern "C" __global__ void vadd(const float *a, const float *b, float *c, unsigned n)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n)
        c[i] = a[i] + b[i];
}
