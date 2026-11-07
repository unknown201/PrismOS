# Frigate GPU support

GPU video and object detection are required for the native Frigate package. The current
project hardware target is its NVIDIA RTX 2060. **Frigate GPU operation is not implemented or
qualified yet:** native gpud compute/inference does not expose the Linux CUDA driver,
NVDEC or NVENC interfaces consumed by FFmpeg and ONNX Runtime. No GPU success is inferred
from the passing CPU probes.

The package manifest requires three separate placement features: `linux-nvdec`,
`linux-nvenc` and `linux-onnx-cuda`. These must be advertised only after real hardware
qualification, not because a node has the existing `gpu` tag. The service remains
`svc:frigate`, without machine authority.

## Native buffer broker

gpud now implements the first restricted driver interface, `gpu::buffer`. A trusted
binder supplies a live process capability and principal; gpud returns a context-badged
endpoint without DERIVE. Scoped endpoints cannot access registers, submit kernels, map
arbitrary memory or use the legacy GPU interface. Allocations return opaque handles,
not GPU virtual addresses. Each handle belongs to one context, even when two contexts
share a principal. Transfers check both buffer ranges and the host frame's capability
rights. Process death reclaims the context on the next broker transaction; explicit
close also invalidates all its handles.

The defaults are 256 MiB of live buffers per principal (across contexts), a 512 MiB
retained VRAM pool, 64 total contexts and 16 contexts per principal. Freed extents are
split/coalesced within their address space and scrubbed through its copy engine before
reuse. Pool memory remains reserved in its private channel; it is not returned to the bump
allocator. These defaults are a bounded bring-up budget, not final camera/model sizing.

A DMA failure poisons the buffer broker and stops reuse. Transferred host frames and
failed scrub staging buffers are retained so a late DMA cannot access freed memory
while gpud remains alive. Device reset and daemon-death DMA pinning remain release
gates; restarting gpud is not a qualified recovery mechanism. Untrusted GPU kernel
submission also needs separate GPU address spaces before it can be enabled.

`gpu broker-test` runs native isolation and buffer-transfer checks on a GPU node.
`run gpu-buffer-probe` can run locally even without a card: it checks capability
restrictions, context invalidation, actual process-death cleanup and `ENODEV` allocation
behavior. On a card it additionally tests upload/download, frame permissions and scrubbed
reuse. The local QEMU test covers the no-card path; GPU transfers remain unverified on
hardware. Nine host tests cover ownership, quotas, range overflow, reuse and failures.

### Linux service-account bridge

linuxd now connects authorized Linux processes to this broker. A component must request
`services = ["gpu-buffer"]`, and authd denies that service by default. The intended
Frigate policy grant is:

```text
policy allow use service:gpu-buffer to svc:frigate
```

This grant authorizes the buffer interface only. procd transfers the privileged broker
endpoint to trusted linuxd; the Linux application never receives it. linuxd binds a
restricted context to the actual service principal and process. Fork inherits permission,
but binds an independent context lazily on first use. Successful exec and explicit reset
close the previous context and invalidate its handles; permission survives. Process exit
closes its context. Workloads holding this authority cannot migrate to another node.

`linux/gpu-buffer/prism_gpu.h` declares a small C ABI for info, allocation, free,
upload/download and reset. `python tools/build_gpu_buffer_lib.py` builds the real
`out/gpu-buffer/libprism-gpu.so.1` locally with Rust and its bundled linker. The Python
probe installs it at `/lib/libprism-gpu.so.1` and loads it through ctypes. Calls return
nonnegative results or negative Linux errno values without modifying libc's errno.
Info is eight 64-bit words, including the owning principal and context generation;
buffer handles are opaque. Transfers validate the entire buffer and guest-memory ranges,
require writable download destinations, and copy through bounded 64 KiB staging frames.
Each call permits at most 16 MiB.

The local QEMU suite exercises the compiled ELF library under a real service account:
ungranted workloads are denied, explicitly granted workloads report their service
principal, and fork/exec/reset get independent contexts. Invalid and read-only download
destinations are rejected before buffer lookup. Its CPU-only guest returns
`ENODEV` for allocation. Real VRAM transfers, including multi-chunk transfers, remain a
hardware check. This bridge does not implement CUDA, kernel launch or video engines and
advertises no Linux GPU features.

### GPU address-space groundwork

The native compute channel's memory manager now reserves addresses explicitly. Mapping
requires a reservation in that address space and rejects any existing destination PTE.
The allocator checks alignment, page rounding, overflow and its 49-bit software bound;
it skips the compute shared/local windows and GSP-RM's reserved window. VRAM allocations
also check bounds and own whole pages. Failure leaves allocation cursors unchanged.

Mapping prepares all leaf tables and checks all destinations before publishing data
PTEs. A table-allocation failure can leave empty tables, without partially mapping the
buffer. Page-table reads/writes use aligned volatile accesses, with a memory fence
before TLB invalidation. The encoding follows Nouveau's
[GP100 page tables](https://github.com/torvalds/linux/blob/v6.12/drivers/gpu/drm/nouveau/nvkm/subdev/mmu/vmmgp100.c),
which this driver's Turing walker already uses.

Twenty-six host tests exercise the production allocator, walker and frame residency using simulated DMA
frames: address exhaustion, independent roots, reservation ownership, every directory
boundary, PTE permissions, protected firmware entries, overlap rejection, allocation
failures, revocation and TLB timeout reporting. These checks do not execute on the card. The current
buffer broker now has an independent hardware-channel construction path described below.
Hardware qualification, unprivileged submission and DMA-safe channel teardown remain
necessary before any untrusted Linux kernel submission can be enabled.

### Private buffer channels

Each live buffer context now owns a distinct address-space slot. On its first allocation,
gpud builds a separate RM VA space and compute/copy channel, with its own page tables,
GR context buffers, pushbuffer, semaphores, completion counters and constant/QMD arenas.
The native debug/compute channel does not map these buffers. All channels allocate VRAM
through one shared checked cursor, preventing overlapping physical allocations.

The slot has unique RM handles and its own USERD page group. Nouveau's
[r535 channel setup](https://github.com/torvalds/linux/blob/v6.12/drivers/gpu/drm/nouveau/nvkm/engine/fifo/r535.c)
groups eight USERD entries per page; private slots use a fresh page group instead of
sharing page zero with the native channel. Construction runs the existing semaphore
round trip before returning the channel. RPC/initialization failures retain published
DMA backing and stop the broker; short RM-free acknowledgements cannot release it.

There are at most 64 retained slots, bound lazily to live contexts. Context close/death
releases its logical slot and handles. The next context using that slot can reuse its
pool after scrubbing, while active contexts keep different slots. Free extents never
move between address spaces or coalesce across them, even when their numerical VAs
match. The 512 MiB data pool is still global: it can report exhaustion when its remaining
free extents belong to other slots. Retained channel/GR overhead is additional to that
data budget and requires hardware sizing.

Five host checks cover equal-VA separation, per-slot scrubbing/reuse, pool fragmentation,
process-death slot reuse, handle/USERD identities and the shared physical allocator.
They use simulated memory; private channel construction and simultaneous copies are
not yet verified on a physical card. The interface still accepts only opaque buffer
operations. Before enabling user kernels, qualify unprivileged channels and either
revoke or scrub all retained slot state on reassignment, including unallocated extents
and context/arena state. This retained-channel path does not provide fresh CUDA contexts.

### Mapping revocation and host-frame lifetime

An idle native channel can now revoke an entire GPU VA reservation. The walker validates
all its pages before clearing anything, unlinks empty private page tables, and waits for
TLB invalidation before releasing table frames. Firmware directory backing is retained
even when empty. Revoked VA is not reused, so stale addresses cannot name later buffers.
Invalidation failure poisons the address space and retains its table backing.

Temporary native compute/render frames and the constant/QMD arenas now use a residency
owner. Client references keep their frames alive; after the last client drops, a later
operation on the completed channel revokes the mapping before freeing the frame. Partial
initialization and error returns cannot drop mapped data implicitly. Compute/copy timeout
or an RM event error stops further submissions and prevents frame retirement. Failed
physical transfer frames are quarantined, and the restricted buffer broker also reports
the channel fault. Completion fence counters stop before wrapping.

Copy commands now preserve all 49 address bits and validate the complete transfer range
before constructing a bounded pushbuffer. The prior 8-bit upper-address mask could alias
addresses above 1 TiB. NVIDIA documents 17-bit upper fields for the Turing copy offsets
and semaphore in [the C5B5 class](https://github.com/NVIDIA/open-gpu-doc/blob/master/classes/dma-copy/clc5b5.h).

These are live-daemon lifetime guarantees, validated with simulated DMA frames. They do
not establish safe DMA pinning across gpud death, device reset, all GSP boot failure
paths, or isolated Linux compute contexts. A poisoned channel retains memory
until qualified device recovery/reboot; restarting gpud alone remains unsupported.

## Implemented profile and checks

`linux/frigate/config.example.yml` selects `preset-nvidia` and the `prism_nvidia` detector
on device 0, with a user-supplied ONNX detection model. The plugin creates a CUDA session,
disables graph-node CPU fallback and runtime provider fallback, and checks the selected
device. It reuses upstream Frigate's ONNX model execution and postprocessing. A model
containing CPU-assigned operators fails initialization; use a qualified GPU-compatible
model. The CPU TFLite probe is not the package's configured detector.

Package assembly must install `runtime/prism_gpu.py` as `frigate/prism_gpu.py` and
`runtime/prism_nvidia.py` as `frigate/detectors/plugins/prism_nvidia.py`. The development
native-probe builder does this already. A CPU-only guest validates plugin discovery and
that the detector refuses to start when NVIDIA dependencies are missing. Host tests in
`tools/test_frigate_gpu.py` check provider-fallback rejection and qualification policy;
these tests do not certify GPU execution.

Run the hardware check **inside PrismOS**, under `svc:frigate`, after the driver bridge,
FFmpeg and GPU-enabled ONNX Runtime dependency closure are installed:

```sh
python /opt/probe/qualify_gpu.py --device 0 \
  --model /config/models/yolov9-t-320.onnx \
  --h264 /config/qualification/h264-8bit.mp4 \
  --hevc /config/qualification/hevc-8bit.mp4
```

The two fixtures must contain at least two 8-bit 4:2:0 frames. The default model contract
is a 320x320 RGB NCHW floating-point YOLO model; width, height and supported model type
can be specified on the command line. Qualification runs the real Frigate GPU detector
three times and requires executed CUDA kernel events in ONNX Runtime's profile. It
forces FFmpeg's H.264/HEVC CUVID decoders, downloads their GPU frames and compares frame
hashes with CPU references. It also encodes two frames through each NVENC encoder and
checks the resulting bitstreams with ffprobe. Provider enumeration, `ffmpeg -hwaccels`
and GPU detection alone do not pass this check. Stream-copy recording needs no encoder;
NVENC is qualified for paths that actually transcode.

## A native detector (proposed 2026-11-05)

Josh asked whether Frigate can use a GPU detector, with `onnx` on the CPU as the backup.
Every upstream GPU detector (`onnx` with the CUDA or TensorRT provider, `openvino` on a
GPU, `tensorrt`) is a thin layer over NVIDIA's Linux user space: `libcuda.so.1`, cuDNN,
cuBLAS or TensorRT, hundreds of driver entry points plus module loading, streams and
events, all closed. Providing that API from gpud is the long gate listed below and not a
near-term path.

What PrismOS can do instead is what the LLM milestone did: run the network itself on
gpud's compute path with kernels compiled by `cargo xtask cuda`. YOLOv9-s at 320x320 is a
convolutional graph of a few operator kinds: `Conv` (+ SiLU), `Concat`/`Split`, `Add`,
`MaxPool` (the SPP block), `Resize` (nearest upsample), `Reshape`/`Transpose`, `Softmax`
(the DFL head) and a final `Conv`, ending in a `[1, 84, 2100]` tensor Frigate's
`yolo-generic` post-processing already understands. A native detector is therefore:

1. An ONNX reader (protobuf, weights as FP32) and a planner that turns the graph into a
   list of launches with pre-allocated VRAM tensors: in `gpud` (as the LLM runner is) or in
   a `detectd` service holding a `gpu` capability.
2. Kernels: im2col + GEMM convolution (or direct 3x3), fused SiLU, concat/copy, max pool,
   nearest resize, softmax, with a CPU reference (ONNX Runtime in the fixture) to compare
   every layer's output on a fixed frame.
3. A Frigate plugin `prism_native` (beside `prism_nvidia`): uploads the 320x320x3 input
   through the existing `gpu-buffer` bridge, runs the plan, downloads 84x2100 floats;
   `onnx` on the CPU stays configured as the fallback detector.

Estimate: three to five days of work, verified layer by layer against the CPU results and
then by Frigate's own detections on the live cameras; expected inference time on the RTX
2060 in the single-digit milliseconds against 50 to 150 ms on the CPU. FFmpeg decoding
stays on the CPU until the NVDEC gate below; the detect streams are the cameras'
sub-streams, so that cost is modest.

## Remaining driver and release gates

1. Complete DMA lifetime/recovery across driver death and device reset, and qualify
   the Linux buffer bridge on hardware. Keep gpud's unrestricted MMIO register protocol
   inaccessible to Linux workloads.
2. Implement the CUDA driver and NVIDIA video API contracts needed by the libraries,
   including mappings, synchronization, context/buffer lifetime and process cleanup.
   Creating `/dev/nvidia*` names or copying shared libraries is insufficient.
3. Build/license-track FFmpeg with NVDEC/NVENC, the matching NVIDIA user libraries,
   GPU-enabled ONNX Runtime and its CUDA/cuDNN closure. FFmpeg's Linux
   [NVIDIA loader](https://github.com/FFmpeg/nv-codec-headers/blob/n12.2.72.0/include/ffnvcodec/dynlink_loader.h)
   loads `libcuda.so.1`, `libnvcuvid.so.1` and `libnvidia-encode.so.1`.
4. Pass the check on the RTX 2060 as `svc:frigate`, then run simultaneous camera decode,
   detection and optional transcode. Verify restart, VRAM exhaustion, unsupported codecs,
   GPU loss and isolation from other GPU clients. Keep Linux capability features absent
   until these gates pass.

The no-fallback implementation follows ONNX Runtime's
[session configuration checks](https://github.com/microsoft/onnxruntime/blob/v1.20.1/onnxruntime/core/session/inference_session.cc)
and [runtime fallback control](https://github.com/microsoft/onnxruntime/blob/v1.20.1/onnxruntime/python/onnxruntime_inference_collection.py).
ORT may register an implicit CPU provider even when no graph node is allowed to use it;
qualification therefore checks executed kernels as well as session settings.
