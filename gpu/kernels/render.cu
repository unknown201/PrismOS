// Image-producing kernels for the native GPU service: a small ray tracer and a triangle
// rasteriser with a depth buffer. Pixels are packed BGRX (byte 0 = blue) and rows are stored
// bottom-up so the buffer is a 32-bit BMP pixel array as it stands; `gpu render` prepends
// the header and writes it to /data/www for nginx to serve.
//
// Scene data arrives in global memory (a sphere list, a triangle list) rather than
// __constant__ arrays so that nothing needs constant-bank setup beyond the parameters.
// No local arrays are indexed dynamically: the kernels run without a stack (ptxas reports
// 0 bytes stack frame), which is what gpud's launcher supports today.

struct Sphere {
    float cx, cy, cz, r;
    float cr, cg, cb;   // colour 0..1
    float refl;         // reflectivity 0..1
};

struct Tri {
    float x0, y0, z0;   // screen-space vertices (pixels, depth 0..1)
    float x1, y1, z1;
    float x2, y2, z2;
    unsigned color;     // BGRX
};

__device__ __forceinline__ unsigned pack(float r, float g, float b)
{
    r = fminf(fmaxf(r, 0.f), 1.f);
    g = fminf(fmaxf(g, 0.f), 1.f);
    b = fminf(fmaxf(b, 0.f), 1.f);
    return (unsigned)(b * 255.f) | ((unsigned)(g * 255.f) << 8) | ((unsigned)(r * 255.f) << 16);
}

// Nearest hit along o + t d: returns t (or 1e30) and the object index (-1 = ground plane).
__device__ __forceinline__ float trace_hit(const Sphere *s, unsigned n, float ox, float oy, float oz,
                                           float dx, float dy, float dz, int *obj)
{
    float best = 1e30f;
    *obj = -2;
    // Ground plane y = -1.
    if (dy < -1e-6f) {
        float t = (-1.f - oy) / dy;
        if (t > 1e-4f) { best = t; *obj = -1; }
    }
    for (unsigned i = 0; i < n; i++) {
        float lx = ox - s[i].cx, ly = oy - s[i].cy, lz = oz - s[i].cz;
        float b = lx * dx + ly * dy + lz * dz;
        float c = lx * lx + ly * ly + lz * lz - s[i].r * s[i].r;
        float disc = b * b - c;
        if (disc < 0.f) continue;
        float sq = sqrtf(disc);
        float t = -b - sq;
        if (t < 1e-4f) t = -b + sq;
        if (t > 1e-4f && t < best) { best = t; *obj = (int)i; }
    }
    return best;
}

// raytrace(img, w, h, spheres, n, frame): one thread per pixel, 2x2 supersampling,
// Phong shading, hard shadows, up to three mirror bounces.
extern "C" __global__ void raytrace(unsigned *img, unsigned w, unsigned h, const Sphere *spheres,
                                    unsigned n, unsigned frame)
{
    unsigned x = blockIdx.x * blockDim.x + threadIdx.x;
    unsigned y = blockIdx.y * blockDim.y + threadIdx.y;
    if (x >= w || y >= h) return;

    const float lx = 5.f, ly = 6.f, lz = -3.f;             // point light
    const float ang = (float)frame * 0.05f;
    const float camx = 3.5f * __sinf(ang), camz = -6.f + 1.5f * __cosf(ang), camy = 1.2f;
    const float aspect = (float)w / (float)h;
    float accr = 0.f, accg = 0.f, accb = 0.f;

    for (int sy = 0; sy < 2; sy++)
    for (int sx = 0; sx < 2; sx++) {
        float px = ((float)x + 0.25f + 0.5f * (float)sx) / (float)w * 2.f - 1.f;
        float py = 1.f - ((float)y + 0.25f + 0.5f * (float)sy) / (float)h * 2.f;
        // Look from the camera towards (0, 0.3, 1).
        float fx = 0.f - camx, fy = 0.3f - camy, fz = 1.f - camz;
        float fl = rsqrtf(fx * fx + fy * fy + fz * fz); fx *= fl; fy *= fl; fz *= fl;
        float rx = fz, rz = -fx;                                    // right = f x up(0,1,0)
        float rl = rsqrtf(rx * rx + rz * rz); rx *= rl; rz *= rl;
        float ux = -(fy * rz), uy = fz * rx - fx * rz, uz = fy * rx;  // up = r x f
        float dx = fx + 0.9f * (px * aspect * rx + py * ux);
        float dy = fy + 0.9f * (py * uy);
        float dz = fz + 0.9f * (px * aspect * rz + py * uz);
        float dl = rsqrtf(dx * dx + dy * dy + dz * dz); dx *= dl; dy *= dl; dz *= dl;
        float ox = camx, oy = camy, oz = camz;

        float cr = 0.f, cg = 0.f, cb = 0.f, weight = 1.f;
        for (int bounce = 0; bounce < 4 && weight > 0.01f; bounce++) {
            int obj;
            float t = trace_hit(spheres, n, ox, oy, oz, dx, dy, dz, &obj);
            if (obj == -2) {
                // Sky gradient.
                float k = 0.5f * (dy + 1.f);
                cr += weight * (0.55f + 0.25f * k); cg += weight * (0.7f + 0.2f * k); cb += weight * (0.95f);
                break;
            }
            float hx = ox + t * dx, hy = oy + t * dy, hz = oz + t * dz;
            float nx, ny, nz, mr, mg, mb, refl;
            if (obj == -1) {
                nx = 0.f; ny = 1.f; nz = 0.f;
                int cx = (int)floorf(hx), cz = (int)floorf(hz);
                float chk = ((cx + cz) & 1) ? 0.9f : 0.25f;
                mr = chk; mg = chk; mb = chk; refl = 0.15f;
            } else {
                const Sphere s = spheres[obj];
                nx = (hx - s.cx) / s.r; ny = (hy - s.cy) / s.r; nz = (hz - s.cz) / s.r;
                mr = s.cr; mg = s.cg; mb = s.cb; refl = s.refl;
            }
            float tlx = lx - hx, tly = ly - hy, tlz = lz - hz;
            float tl = rsqrtf(tlx * tlx + tly * tly + tlz * tlz); tlx *= tl; tly *= tl; tlz *= tl;
            int sobj;
            float st = trace_hit(spheres, n, hx + nx * 1e-3f, hy + ny * 1e-3f, hz + nz * 1e-3f, tlx, tly, tlz, &sobj);
            float lit = (sobj == -2 || st * tl > 1.f) ? 1.f : 0.f;
            float diff = fmaxf(nx * tlx + ny * tly + nz * tlz, 0.f) * lit;
            float rfx = dx - 2.f * (dx * nx + dy * ny + dz * nz) * nx;
            float rfy = dy - 2.f * (dx * nx + dy * ny + dz * nz) * ny;
            float rfz = dz - 2.f * (dx * nx + dy * ny + dz * nz) * nz;
            float spec = powf(fmaxf(rfx * tlx + rfy * tly + rfz * tlz, 0.f), 40.f) * lit;
            float shade = 0.12f + 0.85f * diff;
            cr += weight * (1.f - refl) * (mr * shade + spec);
            cg += weight * (1.f - refl) * (mg * shade + spec);
            cb += weight * (1.f - refl) * (mb * shade + spec);
            weight *= refl;
            ox = hx + nx * 1e-3f; oy = hy + ny * 1e-3f; oz = hz + nz * 1e-3f;
            dx = rfx; dy = rfy; dz = rfz;
        }
        accr += cr; accg += cg; accb += cb;
    }
    img[(h - 1 - y) * w + x] = pack(accr * 0.25f, accg * 0.25f, accb * 0.25f);
}

// Depth buffer entries: depth bits in the high word (positive floats order as integers),
// colour in the low word, so one 64-bit atomicMin does both the depth test and the write.
extern "C" __global__ void tri_clear(unsigned long long *zbuf, unsigned n)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) zbuf[i] = ~0ull;
}

// One thread per triangle: rasterise its bounding box with edge functions.
extern "C" __global__ void tri_raster(unsigned long long *zbuf, unsigned w, unsigned h,
                                      const Tri *tris, unsigned ntris)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= ntris) return;
    const Tri t = tris[i];
    float area = (t.x1 - t.x0) * (t.y2 - t.y0) - (t.x2 - t.x0) * (t.y1 - t.y0);
    if (fabsf(area) < 1e-6f) return;
    float inv = 1.f / area;
    int minx = max((int)floorf(fminf(t.x0, fminf(t.x1, t.x2))), 0);
    int maxx = min((int)ceilf(fmaxf(t.x0, fmaxf(t.x1, t.x2))), (int)w - 1);
    int miny = max((int)floorf(fminf(t.y0, fminf(t.y1, t.y2))), 0);
    int maxy = min((int)ceilf(fmaxf(t.y0, fmaxf(t.y1, t.y2))), (int)h - 1);
    for (int y = miny; y <= maxy; y++) {
        float py = (float)y + 0.5f;
        for (int x = minx; x <= maxx; x++) {
            float px = (float)x + 0.5f;
            float w0 = ((t.x1 - px) * (t.y2 - py) - (t.x2 - px) * (t.y1 - py)) * inv;
            float w1 = ((t.x2 - px) * (t.y0 - py) - (t.x0 - px) * (t.y2 - py)) * inv;
            float w2 = 1.f - w0 - w1;
            if (w0 < 0.f || w1 < 0.f || w2 < 0.f) continue;
            float z = w0 * t.z0 + w1 * t.z1 + w2 * t.z2;
            unsigned long long key = ((unsigned long long)__float_as_uint(z) << 32) | t.color;
            atomicMin(&zbuf[(h - 1 - y) * w + x], key);
        }
    }
}

// Depth buffer to pixels; untouched pixels get the background colour.
extern "C" __global__ void tri_resolve(unsigned *img, const unsigned long long *zbuf, unsigned n,
                                       unsigned background)
{
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    unsigned long long k = zbuf[i];
    img[i] = (k == ~0ull) ? background : (unsigned)(k & 0xffffffffu);
}
