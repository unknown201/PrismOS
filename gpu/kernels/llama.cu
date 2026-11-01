// Inference kernels for llama-family models (stage G5): one token at a time, f32
// activations, Q8_0 weights read straight from the GGUF layout (blocks of 32: an f16 scale
// and 32 int8, 34 bytes, so block data is only 2-byte aligned).
//
// Buffers are plain global memory; shapes come in as parameters. No kernel uses a stack.

#include <cuda_fp16.h>

#define Q8_BLOCK 34

__device__ __forceinline__ float warp_sum(float v)
{
    for (int o = 16; o > 0; o >>= 1) v += __shfl_xor_sync(0xffffffffu, v, o);
    return v;
}

__device__ __forceinline__ float warp_max(float v)
{
    for (int o = 16; o > 0; o >>= 1) v = fmaxf(v, __shfl_xor_sync(0xffffffffu, v, o));
    return v;
}

// Dequantise row `row` of a Q8_0 matrix with `cols` columns into out (one block, any size).
extern "C" __global__ void embed_q8(float *out, const unsigned char *table, unsigned row, unsigned cols)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= cols) return;
    unsigned b = row * (cols / 32) + i / 32;
    const unsigned short *p = (const unsigned short *)(table + (size_t)b * Q8_BLOCK);
    float d = __half2float(__ushort_as_half(p[0]));
    unsigned short pair = p[1 + (i % 32) / 2];
    signed char q = (signed char)((i & 1) ? (pair >> 8) : (pair & 0xff));
    out[i] = d * (float)q;
}

// RMS normalisation: out = x * rsqrt(mean(x^2) + eps) * w. One block of 1024 threads.
extern "C" __global__ void rmsnorm(float *out, const float *x, const float *w, unsigned n, float eps)
{
    __shared__ float part[32];
    float s = 0.f;
    for (unsigned i = threadIdx.x; i < n; i += blockDim.x) s += x[i] * x[i];
    s = warp_sum(s);
    if ((threadIdx.x & 31) == 0) part[threadIdx.x >> 5] = s;
    __syncthreads();
    if (threadIdx.x < 32) {
        float v = (threadIdx.x < (blockDim.x >> 5)) ? part[threadIdx.x] : 0.f;
        v = warp_sum(v);
        if (threadIdx.x == 0) part[0] = v;
    }
    __syncthreads();
    float scale = rsqrtf(part[0] / (float)n + eps);
    for (unsigned i = threadIdx.x; i < n; i += blockDim.x) out[i] = x[i] * scale * w[i];
}

// out[r] = sum_c W[r][c] * x[c] for a Q8_0 matrix of `rows` x `cols`: one warp per row.
// Blocks of 256 threads (8 rows each).
extern "C" __global__ void matvec_q8(float *out, const unsigned char *w, const float *x, unsigned rows, unsigned cols)
{
    unsigned warp = (blockIdx.x * blockDim.x + threadIdx.x) >> 5;
    unsigned lane = threadIdx.x & 31;
    if (warp >= rows) return;
    unsigned nb = cols / 32;
    const unsigned char *rowp = w + (size_t)warp * nb * Q8_BLOCK;
    float acc = 0.f;
    for (unsigned b = lane; b < nb; b += 32) {
        const unsigned short *p = (const unsigned short *)(rowp + (size_t)b * Q8_BLOCK);
        float d = __half2float(__ushort_as_half(p[0]));
        const float4 *xv = (const float4 *)(x + b * 32);
        float s = 0.f;
#pragma unroll
        for (int j = 0; j < 16; j++) {
            unsigned short pair = p[1 + j];
            float q0 = (float)(signed char)(pair & 0xff);
            float q1 = (float)(signed char)(pair >> 8);
            float2 xx = ((const float2 *)xv)[j];
            s += q0 * xx.x + q1 * xx.y;
        }
        acc += d * s;
    }
    acc = warp_sum(acc);
    if (lane == 0) out[warp] = acc;
}

// Rotary embedding in place on `heads` heads of `hd` floats (llama's adjacent pairs).
extern "C" __global__ void rope(float *x, unsigned pos, unsigned heads, unsigned hd, float theta)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;   // one thread per pair
    unsigned pairs = heads * hd / 2;
    if (i >= pairs) return;
    unsigned h = i / (hd / 2), p = i % (hd / 2);
    float freq = powf(theta, -(float)(2 * p) / (float)hd);
    float ang = (float)pos * freq;
    float c, s;
    __sincosf(ang, &s, &c);
    float *v = x + h * hd + 2 * p;
    float a = v[0], b = v[1];
    v[0] = a * c - b * s;
    v[1] = a * s + b * c;
}

// Single-query attention over the cache for positions 0..pos. One block per head; the
// cache holds `kvh` heads of `hd` floats per position (kcache[t][kvh*hd]).
extern "C" __global__ void attention(float *out, const float *q, const float *kcache, const float *vcache,
                                     unsigned pos, unsigned heads, unsigned kvh, unsigned hd, unsigned max_ctx)
{
    __shared__ float scores[2048];
    __shared__ float red[32];
    unsigned h = blockIdx.x;
    if (h >= heads) return;
    unsigned kh = h / (heads / kvh);
    unsigned kvdim = kvh * hd;
    const float *qh = q + h * hd;
    float inv = rsqrtf((float)hd);
    unsigned n = pos + 1;
    if (n > max_ctx) n = max_ctx;
    float m = -1e30f;
    for (unsigned t = threadIdx.x; t < n; t += blockDim.x) {
        const float *k = kcache + (size_t)t * kvdim + kh * hd;
        float s = 0.f;
        for (unsigned d = 0; d < hd; d++) s += qh[d] * k[d];
        s *= inv;
        scores[t] = s;
        m = fmaxf(m, s);
    }
    m = warp_max(m);
    if ((threadIdx.x & 31) == 0) red[threadIdx.x >> 5] = m;
    __syncthreads();
    if (threadIdx.x < 32) {
        float v = (threadIdx.x < (blockDim.x >> 5)) ? red[threadIdx.x] : -1e30f;
        v = warp_max(v);
        if (threadIdx.x == 0) red[0] = v;
    }
    __syncthreads();
    m = red[0];
    __syncthreads();
    float sum = 0.f;
    for (unsigned t = threadIdx.x; t < n; t += blockDim.x) {
        float e = __expf(scores[t] - m);
        scores[t] = e;
        sum += e;
    }
    sum = warp_sum(sum);
    if ((threadIdx.x & 31) == 0) red[threadIdx.x >> 5] = sum;
    __syncthreads();
    if (threadIdx.x < 32) {
        float v = (threadIdx.x < (blockDim.x >> 5)) ? red[threadIdx.x] : 0.f;
        v = warp_sum(v);
        if (threadIdx.x == 0) red[0] = v;
    }
    __syncthreads();
    float invsum = 1.f / red[0];
    for (unsigned d = threadIdx.x; d < hd; d += blockDim.x) {
        float acc = 0.f;
        for (unsigned t = 0; t < n; t++) acc += scores[t] * vcache[(size_t)t * kvdim + kh * hd + d];
        out[h * hd + d] = acc * invsum;
    }
}

// out = silu(gate) * up.
extern "C" __global__ void silu_mul(float *out, const float *gate, const float *up, unsigned n)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    float g = gate[i];
    out[i] = g / (1.f + __expf(-g)) * up[i];
}

// x += y.
extern "C" __global__ void add(float *x, const float *y, unsigned n)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) x[i] += y[i];
}

// out[0] = index of the largest of n values (one block of 1024 threads).
extern "C" __global__ void argmax(unsigned *out, const float *v, unsigned n)
{
    __shared__ float bestv[32];
    __shared__ unsigned besti[32];
    float m = -1e30f;
    unsigned mi = 0;
    for (unsigned i = threadIdx.x; i < n; i += blockDim.x) {
        if (v[i] > m) { m = v[i]; mi = i; }
    }
    for (int o = 16; o > 0; o >>= 1) {
        float om = __shfl_xor_sync(0xffffffffu, m, o);
        unsigned oi = __shfl_xor_sync(0xffffffffu, mi, o);
        if (om > m || (om == m && oi < mi)) { m = om; mi = oi; }
    }
    if ((threadIdx.x & 31) == 0) { bestv[threadIdx.x >> 5] = m; besti[threadIdx.x >> 5] = mi; }
    __syncthreads();
    if (threadIdx.x == 0) {
        for (unsigned w = 1; w < (blockDim.x >> 5); w++) {
            if (bestv[w] > m || (bestv[w] == m && besti[w] < mi)) { m = bestv[w]; mi = besti[w]; }
        }
        out[0] = mi;
    }
}
