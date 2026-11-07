#ifndef PRISM_GPU_H
#define PRISM_GPU_H
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* All functions return a nonnegative result or a negative Linux errno.
 * errno is not modified. Handles are opaque, process-owned and never GPU pointers.
 * Fork inherits authorization with a fresh lazy context; exec/reset revoke handles.
 * This interface provides no CUDA, kernel launch, NVDEC or NVENC API.
 */
typedef struct prism_gpu_info {
    uint64_t version, devices, principal, principal_bytes;
    uint64_t principal_limit, pool_limit, healthy, generation;
} prism_gpu_info_t;

int64_t prism_gpu_info(prism_gpu_info_t *output, uint64_t capacity);
int64_t prism_gpu_alloc(uint64_t bytes);
int64_t prism_gpu_free(uint64_t handle);
/* Up to 16 MiB per transfer. Success returns the number of bytes copied. */
int64_t prism_gpu_upload(uint64_t handle, uint64_t offset, const void *source, uint64_t bytes);
int64_t prism_gpu_download(uint64_t handle, uint64_t offset, void *destination, uint64_t bytes);
int64_t prism_gpu_reset(void);

#ifdef __cplusplus
}
static_assert(sizeof(prism_gpu_info_t) == 64, "PrismOS GPU info ABI");
#else
_Static_assert(sizeof(prism_gpu_info_t) == 64, "PrismOS GPU info ABI");
#endif
#endif
