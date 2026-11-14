// Kernels for a convolutional detection model (YOLOv9 as Frigate exports it), launched from
// the list crates/prism-detect plans. Tensors are f32 in global memory. An image
// ([1, C, H, W]) is stored channels-last, possibly as a run of channels inside a wider
// image: element (c, y, x) is at (y * W + x) * stride + c from the address the kernel is
// given. Other tensors are in ONNX's order. Every shape arrives as a parameter and every
// index stays below 2^31. No kernel uses a stack (gpud does not set local memory up), so
// there are no local arrays.
//
// tools/check_detector.py runs this file's kernels on a development GPU and compares every
// value of the graph with ONNX Runtime.

__device__ __forceinline__ float silu(float v)
{
    return v / (1.f + __expf(-v));
}

// Convolution with bias and an optional SiLU. A thread computes four adjacent output
// channels of one output position over a slice of the input channels; the 2^split lanes
// that share a position (neighbours in a warp) then add their sums, so a wide layer's
// long sum is spread over idle lanes instead of being one thread's serial loop.
// Weights are laid out for that: [oc / 4][ky][kx][ic][4] (zero past the last channel), the
// bias padded to a multiple of four.
// cfg = kernel | stride << 8 | pad << 16 | silu << 24 | split << 32 | vec << 40 | groups << 48;
// vec: the input may be read four channels at a time (16-byte aligned, counts divisible).
// strides = floats per position of the input | of the output << 32.
extern "C" __global__ void conv(float *dst, const float *src, const float *w, const float *bias,
                                unsigned icg, unsigned ih, unsigned iw, unsigned oc, unsigned oh, unsigned ow,
                                unsigned long long cfg, unsigned long long strides)
{
    unsigned k = cfg & 0xff, stride = (cfg >> 8) & 0xff, pad = (cfg >> 16) & 0xff, act = (cfg >> 24) & 0xff;
    unsigned split = (cfg >> 32) & 0xff, vec = (cfg >> 40) & 0xff, groups = (unsigned)(cfg >> 48);
    unsigned sstride = (unsigned)strides, dstride = (unsigned)(strides >> 32);
    unsigned npix = oh * ow;
    unsigned gid = blockIdx.x * blockDim.x + threadIdx.x;
    unsigned slice = gid & ((1u << split) - 1);
    unsigned t = gid >> split;
    unsigned q = t / npix, pix = t - q * npix;
    // Every lane takes part in the warp's reduction: a lane past the end sums nothing.
    bool valid = q * 4 < oc;
    if (!valid) q = 0;
    unsigned n = valid ? icg >> split : 0;
    unsigned ic0 = slice * (icg >> split);
    unsigned oy = pix / ow, ox = pix - oy * ow;
    // The group of these four channels selects the input channels.
    const float *in = src + ((q * 4) / (oc / groups)) * icg + ic0;
    const float4 *wq = (const float4 *)w + (size_t)q * k * k * icg + ic0;
    float4 acc = make_float4(0.f, 0.f, 0.f, 0.f);
    if (slice == 0) acc = ((const float4 *)bias)[q];
    int y0 = (int)(oy * stride) - (int)pad, x0 = (int)(ox * stride) - (int)pad;
    for (unsigned ky = 0; ky < k; ky++) {
        unsigned iy = (unsigned)(y0 + (int)ky);
        if (iy >= ih) continue;
        for (unsigned kx = 0; kx < k; kx++) {
            unsigned ix = (unsigned)(x0 + (int)kx);
            if (ix >= iw) continue;
            const float *p = in + (size_t)(iy * iw + ix) * sstride;
            const float4 *wp = wq + (ky * k + kx) * icg;
            if (vec) {
                for (unsigned ic = 0; ic < n; ic += 4) {
                    float4 x = *(const float4 *)(p + ic);
                    float4 w0 = wp[ic], w1 = wp[ic + 1], w2 = wp[ic + 2], w3 = wp[ic + 3];
                    acc.x += x.x * w0.x + x.y * w1.x + x.z * w2.x + x.w * w3.x;
                    acc.y += x.x * w0.y + x.y * w1.y + x.z * w2.y + x.w * w3.y;
                    acc.z += x.x * w0.z + x.y * w1.z + x.z * w2.z + x.w * w3.z;
                    acc.w += x.x * w0.w + x.y * w1.w + x.z * w2.w + x.w * w3.w;
                }
            } else {
                for (unsigned ic = 0; ic < n; ic++) {
                    float x = p[ic];
                    float4 ww = wp[ic];
                    acc.x += x * ww.x;
                    acc.y += x * ww.y;
                    acc.z += x * ww.z;
                    acc.w += x * ww.w;
                }
            }
        }
    }
    for (unsigned o = (1u << split) >> 1; o > 0; o >>= 1) {
        acc.x += __shfl_xor_sync(0xffffffffu, acc.x, o);
        acc.y += __shfl_xor_sync(0xffffffffu, acc.y, o);
        acc.z += __shfl_xor_sync(0xffffffffu, acc.z, o);
        acc.w += __shfl_xor_sync(0xffffffffu, acc.w, o);
    }
    if (!valid || slice != 0) return;
    if (act) {
        acc.x = silu(acc.x);
        acc.y = silu(acc.y);
        acc.z = silu(acc.z);
        acc.w = silu(acc.w);
    }
    float *o = dst + (size_t)pix * dstride + q * 4;
    o[0] = acc.x;
    if (q * 4 + 1 < oc) o[1] = acc.y;
    if (q * 4 + 2 < oc) o[2] = acc.z;
    if (q * 4 + 3 < oc) o[3] = acc.w;
}

// conv for four adjacent output positions of a row per thread (the last tile of a row may
// hang over its end): each weight is loaded once for four positions. Parameters, weights
// and the split among lanes are conv's; the grid covers oh * ceil(ow / 4) tiles.
#define CONV4_VEC(A, X) \
    A.x += X.x * w0.x + X.y * w1.x + X.z * w2.x + X.w * w3.x; \
    A.y += X.x * w0.y + X.y * w1.y + X.z * w2.y + X.w * w3.y; \
    A.z += X.x * w0.z + X.y * w1.z + X.z * w2.z + X.w * w3.z; \
    A.w += X.x * w0.w + X.y * w1.w + X.z * w2.w + X.w * w3.w;
#define CONV4_ONE(A, X) \
    A.x += X * ww.x; \
    A.y += X * ww.y; \
    A.z += X * ww.z; \
    A.w += X * ww.w;
#define CONV4_SUM(A) \
    A.x += __shfl_xor_sync(0xffffffffu, A.x, o); \
    A.y += __shfl_xor_sync(0xffffffffu, A.y, o); \
    A.z += __shfl_xor_sync(0xffffffffu, A.z, o); \
    A.w += __shfl_xor_sync(0xffffffffu, A.w, o);
#define CONV4_OUT(A, P) \
    if (ox0 + P < ow) { \
        if (act) { \
            A.x = silu(A.x); \
            A.y = silu(A.y); \
            A.z = silu(A.z); \
            A.w = silu(A.w); \
        } \
        float *o = dst + (size_t)(oy * ow + ox0 + P) * dstride + q * 4; \
        o[0] = A.x; \
        if (q * 4 + 1 < oc) o[1] = A.y; \
        if (q * 4 + 2 < oc) o[2] = A.z; \
        if (q * 4 + 3 < oc) o[3] = A.w; \
    }

extern "C" __global__ void conv4(float *dst, const float *src, const float *w, const float *bias,
                                 unsigned icg, unsigned ih, unsigned iw, unsigned oc, unsigned oh, unsigned ow,
                                 unsigned long long cfg, unsigned long long strides)
{
    unsigned k = cfg & 0xff, stride = (cfg >> 8) & 0xff, pad = (cfg >> 16) & 0xff, act = (cfg >> 24) & 0xff;
    unsigned split = (cfg >> 32) & 0xff, vec = (cfg >> 40) & 0xff, groups = (unsigned)(cfg >> 48);
    unsigned sstride = (unsigned)strides, dstride = (unsigned)(strides >> 32);
    unsigned tw = (ow + 3) / 4, ntile = oh * tw;
    unsigned gid = blockIdx.x * blockDim.x + threadIdx.x;
    unsigned slice = gid & ((1u << split) - 1);
    unsigned t = gid >> split;
    unsigned q = t / ntile, tile = t - q * ntile;
    bool valid = q * 4 < oc;
    if (!valid) q = 0;
    unsigned n = valid ? icg >> split : 0;
    unsigned ic0 = slice * (icg >> split);
    unsigned oy = tile / tw, ox0 = (tile - oy * tw) * 4;
    const float *in = src + ((q * 4) / (oc / groups)) * icg + ic0;
    const float4 *wq = (const float4 *)w + (size_t)q * k * k * icg + ic0;
    float4 a0 = make_float4(0.f, 0.f, 0.f, 0.f);
    if (slice == 0) a0 = ((const float4 *)bias)[q];
    float4 a1 = a0, a2 = a0, a3 = a0;
    int y0 = (int)(oy * stride) - (int)pad, x0 = (int)(ox0 * stride) - (int)pad;
    for (unsigned ky = 0; ky < k; ky++) {
        unsigned iy = (unsigned)(y0 + (int)ky);
        if (iy >= ih) continue;
        const float *row = in + (size_t)iy * iw * sstride;
        for (unsigned kx = 0; kx < k; kx++) {
            // The four positions' input columns; one outside the image contributes nothing
            // (its address is replaced by column 0 and its value by 0).
            unsigned i0 = (unsigned)(x0 + (int)kx), i1 = i0 + stride, i2 = i1 + stride, i3 = i2 + stride;
            float m0 = i0 < iw ? 1.f : 0.f, m1 = i1 < iw ? 1.f : 0.f, m2 = i2 < iw ? 1.f : 0.f, m3 = i3 < iw ? 1.f : 0.f;
            const float *p0 = row + (size_t)(i0 < iw ? i0 : 0) * sstride, *p1 = row + (size_t)(i1 < iw ? i1 : 0) * sstride;
            const float *p2 = row + (size_t)(i2 < iw ? i2 : 0) * sstride, *p3 = row + (size_t)(i3 < iw ? i3 : 0) * sstride;
            bool inside = i0 < iw && i3 < iw && i1 < iw && i2 < iw;
            const float4 *wp = wq + (ky * k + kx) * icg;
            if (vec && inside) {
                for (unsigned ic = 0; ic < n; ic += 4) {
                    float4 w0 = wp[ic], w1 = wp[ic + 1], w2 = wp[ic + 2], w3 = wp[ic + 3];
                    float4 x0v = *(const float4 *)(p0 + ic), x1v = *(const float4 *)(p1 + ic);
                    float4 x2v = *(const float4 *)(p2 + ic), x3v = *(const float4 *)(p3 + ic);
                    CONV4_VEC(a0, x0v)
                    CONV4_VEC(a1, x1v)
                    CONV4_VEC(a2, x2v)
                    CONV4_VEC(a3, x3v)
                }
            } else {
                for (unsigned ic = 0; ic < n; ic++) {
                    float4 ww = wp[ic];
                    float x0s = p0[ic] * m0, x1s = p1[ic] * m1, x2s = p2[ic] * m2, x3s = p3[ic] * m3;
                    CONV4_ONE(a0, x0s)
                    CONV4_ONE(a1, x1s)
                    CONV4_ONE(a2, x2s)
                    CONV4_ONE(a3, x3s)
                }
            }
        }
    }
    for (unsigned o = (1u << split) >> 1; o > 0; o >>= 1) {
        CONV4_SUM(a0)
        CONV4_SUM(a1)
        CONV4_SUM(a2)
        CONV4_SUM(a3)
    }
    if (!valid || slice != 0) return;
    CONV4_OUT(a0, 0)
    CONV4_OUT(a1, 1)
    CONV4_OUT(a2, 2)
    CONV4_OUT(a3, 3)
}

// The elementwise kernels read tensors that fill their buffers and write element i to
// dst[(i / c) * dstride + i % c]: an image of c channels inside a wider one, or (c = n)
// a plain run.

// op 0: sigmoid, 1: SiLU.
extern "C" __global__ void unary(float *dst, const float *src, unsigned n, unsigned op, unsigned c, unsigned dstride)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    float v = src[i];
    float s = 1.f / (1.f + __expf(-v));
    unsigned pos = i / c;
    dst[(size_t)pos * dstride + (i - pos * c)] = op ? v * s : s;
}

// op 0: a + b, 1: a - b, 2: a * b, 3: a / b, over n elements.
extern "C" __global__ void binary(float *dst, const float *a, const float *b, unsigned n, unsigned op, unsigned c, unsigned dstride)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    float x = a[i], y = b[i];
    unsigned pos = i / c;
    dst[(size_t)pos * dstride + (i - pos * c)] = op == 0 ? x + y : op == 1 ? x - y : op == 2 ? x * y : x / y;
}

// Copy `outer` runs of `chunk` elements: run o goes from src[o * src_stride + src_off] to
// dst[o * dst_stride + dst_off]. Concatenation and splitting along any axis.
extern "C" __global__ void gather(float *dst, const float *src, unsigned outer, unsigned chunk,
                                  unsigned dst_stride, unsigned dst_off, unsigned src_stride, unsigned src_off)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    unsigned o = i / chunk, j = i - o * chunk;
    if (o >= outer) return;
    dst[(size_t)o * dst_stride + dst_off + j] = src[(size_t)o * src_stride + src_off + j];
}

__device__ __forceinline__ unsigned pick(unsigned a, unsigned v0, unsigned v1, unsigned v2, unsigned v3)
{
    return a == 0 ? v0 : a == 1 ? v1 : a == 2 ? v2 : v3;
}

// Permute the axes of a [d0, d1, d2, d3] tensor: output axis i is input axis p_i.
extern "C" __global__ void transpose(float *dst, const float *src, unsigned d0, unsigned d1, unsigned d2, unsigned d3,
                                     unsigned p0, unsigned p1, unsigned p2, unsigned p3)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= d0 * d1 * d2 * d3) return;
    unsigned e1 = pick(p1, d0, d1, d2, d3), e2 = pick(p2, d0, d1, d2, d3), e3 = pick(p3, d0, d1, d2, d3);
    unsigned c3 = i % e3, r = i / e3;
    unsigned c2 = r % e2;
    r /= e2;
    unsigned c1 = r % e1, c0 = r / e1;
    // Strides of the input's axes.
    unsigned s2 = d3, s1 = d2 * d3, s0 = d1 * d2 * d3;
    dst[i] = src[c0 * pick(p0, s0, s1, s2, 1) + c1 * pick(p1, s0, s1, s2, 1) + c2 * pick(p2, s0, s1, s2, 1) + c3 * pick(p3, s0, s1, s2, 1)];
}

// Softmax along the middle axis of an [outer, n, inner] tensor; one thread per vector.
extern "C" __global__ void softmax(float *dst, const float *src, unsigned outer, unsigned n, unsigned inner)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    unsigned o = i / inner, c = i - o * inner;
    if (o >= outer) return;
    const float *x = src + (size_t)o * n * inner + c;
    float *y = dst + (size_t)o * n * inner + c;
    float m = x[0];
    for (unsigned j = 1; j < n; j++) m = fmaxf(m, x[(size_t)j * inner]);
    float sum = 0.f;
    for (unsigned j = 0; j < n; j++) sum += __expf(x[(size_t)j * inner] - m);
    float inv = 1.f / sum;
    for (unsigned j = 0; j < n; j++) y[(size_t)j * inner] = __expf(x[(size_t)j * inner] - m) * inv;
}

// Max (mode 0; positions outside the image do not count) or average (mode 1, no padding)
// over a square window of an image. cfg = window | stride << 8 | pad << 16 | mode << 24;
// strides as for conv.
extern "C" __global__ void pool(float *dst, const float *src, unsigned c, unsigned ih, unsigned iw, unsigned oh, unsigned ow,
                                unsigned cfg, unsigned long long strides)
{
    unsigned k = cfg & 0xff, stride = (cfg >> 8) & 0xff, pad = (cfg >> 16) & 0xff, mode = cfg >> 24;
    unsigned sstride = (unsigned)strides, dstride = (unsigned)(strides >> 32);
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    unsigned pix = i / c, ch = i - pix * c;
    if (pix >= oh * ow) return;
    unsigned oy = pix / ow, ox = pix - oy * ow;
    int y0 = (int)(oy * stride) - (int)pad, x0 = (int)(ox * stride) - (int)pad;
    float m = -3.402823466e38f, sum = 0.f;
    for (unsigned ky = 0; ky < k; ky++) {
        unsigned iy = (unsigned)(y0 + (int)ky);
        if (iy >= ih) continue;
        for (unsigned kx = 0; kx < k; kx++) {
            unsigned ix = (unsigned)(x0 + (int)kx);
            if (ix >= iw) continue;
            float v = src[(size_t)(iy * iw + ix) * sstride + ch];
            m = fmaxf(m, v);
            sum += v;
        }
    }
    dst[(size_t)pix * dstride + ch] = mode ? sum / (float)(k * k) : m;
}

// Nearest-neighbour enlargement of an image by an integer factor; strides as for conv.
extern "C" __global__ void upsample(float *dst, const float *src, unsigned c, unsigned ih, unsigned iw, unsigned s, unsigned long long strides)
{
    unsigned sstride = (unsigned)strides, dstride = (unsigned)(strides >> 32);
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    unsigned ow = iw * s;
    unsigned pix = i / c, ch = i - pix * c;
    if (pix >= ih * s * ow) return;
    unsigned oy = pix / ow, ox = pix - oy * ow;
    dst[(size_t)pix * dstride + ch] = src[(size_t)((oy / s) * iw + ox / s) * sstride + ch];
}

// [C][positions] (ONNX's order) to an image of `dstride` floats per position.
extern "C" __global__ void to_image(float *dst, const float *src, unsigned c, unsigned positions, unsigned dstride)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    unsigned pos = i / c, ch = i - pos * c;
    if (pos >= positions) return;
    dst[(size_t)pos * dstride + ch] = src[(size_t)ch * positions + pos];
}

// An image of `sstride` floats per position to [C][positions].
extern "C" __global__ void to_plain(float *dst, const float *src, unsigned c, unsigned positions, unsigned sstride)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    unsigned ch = i / positions, pos = i - ch * positions;
    if (ch >= c) return;
    dst[i] = src[(size_t)pos * sstride + ch];
}

// Bytes (a camera frame, [H][W][C]) to a float image of the same order: dst = src * scale.
extern "C" __global__ void image_u8(float *dst, const unsigned char *src, unsigned n, float scale)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) dst[i] = (float)src[i] * scale;
}
