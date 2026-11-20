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

## A native detector (proposed 2026-11-05, in progress since 2026-11-13)

Josh asked whether Frigate can use a GPU detector, with `onnx` on the CPU as the backup.
Every upstream GPU detector (`onnx` with the CUDA or TensorRT provider, `openvino` on a
GPU, `tensorrt`) is a thin layer over NVIDIA's Linux user space: `libcuda.so.1`, cuDNN,
cuBLAS or TensorRT, hundreds of driver entry points plus module loading, streams and
events, all closed. Providing that API from gpud is the long gate listed below and not a
near-term path.

What PrismOS does instead is what the LLM milestone did: run the network itself on gpud's
compute path with kernels compiled by `cargo xtask cuda`.

### The model

`yolov9-s-320.onnx` as Frigate's `yolo-generic` export writes it is 653 nodes: 186 `Conv`
(3x3 and 1x1, stride 1 or 2, six of them grouped; batch normalisation already folded in),
179 `Sigmoid`/`Mul` pairs that are SiLU, 44 `Add`, 33 `Concat`, 10 `Split`, 5
`AveragePool` (2x2), 3 `MaxPool` (5x5, the SPP block), 2 `Resize` (nearest, 2x) and a
box-decoding head (`Reshape`, `Transpose`, `Softmax`, a 1x1 `Conv`, `Sub`/`Add`/`Div`/`Mul`
with constants, a last `Sigmoid`) ending in the `[1, 84, 2100]` tensor Frigate's
post-processing reads. About 3.3 billion multiply-adds per frame.

### What is built

- **`crates/prism-detect`** (host and PrismOS, no device code). `onnx.rs` reads the file:
  a bounds-checked protobuf reader for nodes, attributes and raw initializers; the file is
  untrusted. `plan.rs` turns the graph into a `Plan`: a constant blob, an activation
  arena, an input/output region and a list of launches whose arguments are offsets into
  those three. Every shape is static, so every address and grid is decided on the CPU and
  a model cannot make a kernel touch memory outside the regions (a host test recomputes
  each launch's reach for the real model and for mutated files).
  - Images are stored channels-last, possibly as a run of channels of a wider image
    (`stride`, first channel). A `Split` along the channels is a view; a value that feeds
    a `Concat` is computed directly in the `Concat`'s buffer; SiLU is fused into the
    convolution. 653 nodes become **260 launches** (186 convolutions, 48 elementwise, 8
    pools, 7 copies, 11 others).
  - Sizes: 27.8 MiB of constants (weights re-laid as `[oc / 4][ky][kx][ic][4]`), 51 MiB
    of activations (no reuse yet), 1.9 MiB shared with the caller.
- **`gpu/kernels/yolo.cu`**: ten kernels, none with a stack. `conv` computes four output
  channels per thread and splits the sum over input channels among up to 32 lanes of a
  warp (`__shfl_xor_sync` adds them): without the split a 10x10 layer with 256 input
  channels is one serial 2,304-step loop per thread and takes as long as a 40x40 one.
- **`tools/check_detector.py`** runs the plan with the same kernel source on a development
  GPU (CuPy) and compares every named value of the graph with ONNX Runtime on the CPU:
  305 values, worst relative error 4.8e-5. `--pattern --reference <file>` writes ONNX
  Runtime's output for a fixed input.
- **`detect check <url|model-name> [<reference url>] [<runs>]`** (`user/commands`,
  services `gpu`, `net`, `store`): loads the model (store or HTTP, as `llm` does), plans
  it, uploads constants, maps the input/output frame into the GPU, runs the launch list
  and reports milliseconds per inference (on the card, and as the caller sees it) and the
  difference from the reference. This is the hardware check.
- gpud: a launch list batch is 512 launches (was 256), so a frame is one submission; an
  entry may say the next launch need not wait for it, and that it invalidates no caches.

### Measured on the RTX 2060 (2026-11-14, VM 126: 2 vCPUs, 4 GiB)

```text
prism> detect check yolov9-s-320.onnx http://10.20.25.101/models/yolov9-s-320.reference.bin 300
260 launches of 10 kernels; 27849 KiB of constants and 52512 KiB of activations in VRAM, 1889 KiB shared; planned in 51 ms, loaded in 74 ms
input [1, 3, 320, 320], output [1, 84, 2100]; 300 inferences: 20.51 ms each on the GPU (best 19.39), 21.70 ms each as the caller sees it (best 20.48)
reference: largest difference 0.0006 of a range of 334.7 (1.69e-6): PASS
```

| Detector | Per inference |
|---|---|
| Native, RTX 2060 (this) | 20.5 ms on the card, 21.7 ms as the caller sees it |
| ONNX Runtime, CPU, 8 fast cores (local VM, after e82381e) | 18 ms |
| ONNX Runtime, CPU, VM 135 (Xeon X5650) | 72 ms quiet, up to 450 ms under load |

The output was right on the first run on the card, and the time does not depend on what
the CPUs are doing. That first figure was with one output position per convolution thread.

**Where the time went (`detect profile`, same day).** Not in launching: the cheapest launch
takes 3 µs, so 260 launches are under 1 ms, and launch by launch the frame is 19.2 ms of
which 18.7 ms is the 186 convolutions. (The first reading of the 20.5 ms, a fixed cost
per launch, was wrong; the profile was built to check it.) The 2060 is busy throughout,
where the development PC's card had idle cores: a thread that sums 36 products for one
output position is mostly setup, and every position loads every weight again.

`conv4` computes four adjacent positions of a row per thread and loads each weight once
for the four. Per frame on the card, all against the reference at 5e-6 or better:

| Convolution threads | Waiting after every launch | No waits, caches kept |
|---|---|---|
| 1 position, split down to 32 products (the first build) | 20.5 ms | 17.8 ms |
| 1 position, never split | 15.0 ms | 10.7 ms |
| **4 positions, split down to 32 products (now the default)** | **10.1 ms** | **7.9 ms** |
| 4 positions, split down to 128 products | 15.3 ms | 10.4 ms |
| 4 positions, never split | 28.8 ms | 12.3 ms |

So the native detector is at 10.1 ms a frame on the RTX 2060, against 18 ms for ONNX
Runtime on eight fast cores and 72 to 450 ms on VM 135's CPU. Submitting the list without
`WAIT_FOR_IDLE` between launches gave correct results in every run (the card ran them in
order) and 7.9 ms, but nothing yet says the order is guaranteed, so lists keep the waits
except between launches the planner knows are independent (12 of 260 here). Still open:
more positions or output channels per thread, a finer split, `Add` fused into the
convolution, and whether the order without waits can be relied on.

### How Frigate reaches it (built 2026-11-14; not yet run with Frigate or on the card)

The 2026-11-05 text proposed uploading the frame through the `gpu-buffer` bridge. That
cannot work as written: each buffer context has a private GPU address space, which the
compute channel that runs kernels does not map (by design). The interface is instead
narrower than buffers, and Frigate runs on the GPU node (Josh's decision, 2026-11-14):

- **`detectd`** (`user/detectd`, started by init after gpud) holds the `gpu` capability
  and answers `prism_abi::detect`: `INFO`, and `DETECT` with a frame capability holding
  `H x W x 3` bytes, in which the output tensor comes back. The model is the machine's:
  the one store object tagged `model onnx detector` (`store tag <target> detector` on a
  model `detect check <url>` stored). It is planned and loaded at the first request; a
  node without a card or a model answers `ENODEV` with the reason and tries again later.
- **procd** hands detectd's endpoint to linuxd, never to a program, for a Linux component
  that asks for `services = ["gpu-detect"]`. authd keeps `service:gpu-detect` closed by
  default; the grant is `policy allow use service:gpu-detect to svc:frigate`. Such a
  component stays on its node.
- **linuxd** (`detect.rs`) offers the system call `prism_abi::linux::gpu_detect`: `INFO`
  (frame size, shapes) and `RUN` (frame address, output address). It copies through one
  frame per process. A program without the grant gets `EACCES`.
- **Frigate** (`linux/frigate/runtime/prism_detect.py`, `prism_native.py`): the
  `prism_native` detector sends the frame Frigate already holds (`input_tensor: nhwc`,
  `input_dtype: int`) and gives the tensor to upstream's `yolo-generic` post-processing
  unchanged. When the service is unavailable at start, or a frame fails later, it logs
  why and continues with ONNX Runtime on the CPU from `model.path` (`fallback: false`
  refuses instead). `linux/frigate/config.example.yml` has the configuration.

Frigate never holds a GPU address, a kernel or the `gpu` capability, and needs no
`gpu-buffer` grant for detection. FFmpeg decoding stays on the CPU until the NVDEC gate
below; the camera benchmark measured decode at about 3% of the machine for five sub
streams at 20 fps, so that gate is not on this path.

Checked: the image boots in local QEMU with detectd started and no card; host tests
drive the plugin's model class against a stand-in for the system call
(`tools/test_frigate_gpu.py`); and on the RTX 2060 (2026-11-14) a bare Linux process,
`linux/detect-probe`, sent 50 frames through the system call, linuxd and detectd:

```text
prism> store tag #820 detector
prism> run detect-probe 50
detectd: node #820: 260 launches of 11 kernels; 27849 KiB of constants and 52512 KiB of activations in VRAM, 989 KiB shared; planned in 54 ms, loaded in 1426 ms
detect-probe: model input [1, 3, 320, 320] as 307200 bytes, output [1, 84, 2100, 0] as 705600 bytes
detect-probe: 50 frames: 14258 us each on the GPU, 15811 us each for the caller (best 11434); output sum 1247621527 largest 334635 (thousandths)
```

ONNX Runtime's output for the same byte frame sums to 1247621487 with the same largest
value (`check_detector.py --pattern --reference` on a plan made with `--bytes`). The
system call adds about 1.5 ms to a frame (two copies of the frame and the tensor, two
IPC hops). The average on the card is above `detect check`'s 10.1 ms here: VM 126 has two
vCPUs and gpud waits for the card by polling, so it competes with linuxd and the console
for them ("every CPU busy" on the console during the run). To be measured again once the
VM has the cores Frigate needs. Not yet checked: Frigate's detections through the plugin.

### Under load: the wait for the card (2026-11-14, evening)

The first Frigate run on VM 126 (8 vCPUs, 12 GiB, all five cameras streaming; the run
itself was not valid, see below) showed what `detect check` on an idle node could not: a
frame through detectd took 45 to 62 ms on the card's clock instead of 12. gpud waited for
the card by looking at the semaphore and yielding, and with every CPU busy each yield
cost a turn of the other service threads at its priority (linuxd's, mostly). The wait now
looks for 30 ms on its CPU before it starts yielding (`SPIN_US` in `chan.rs`; a long job
such as a model upload yields as before). Measured with `detect-probe 200`:

| VM 126, 8 vCPUs | On the card | For the Linux caller |
|---|---|---|
| Idle, yielding wait | 11.7 ms | 13.2 ms |
| Idle, spinning wait | 10.3 ms | 11.8 ms |
| Every CPU at 100% (eight `busybox dd bs=1` loops), spinning wait | 10.3 ms | 11.8 ms |

The 45 to 62 ms was under Frigate's own load, which could not be repeated without the
cameras; the same eight-loop load was not measured on the yielding build. gpud still has
no interrupt from the card: a frame occupies one CPU for its ten milliseconds.

That Frigate run, for the record: `frigate-gpu-check` was placed on the GPU node (it needs
`requires = ["gpu"]`: `gpu-detect` alone does not steer placement), all five cameras
streamed (about 25 fps in all), and `prism_native` brought detectd's model up. But the
workload's supervisor was started twice (the leader was on the other node of a two-node
cluster and its remote start of a 2 GiB rootfs appears to have timed out and been
repeated; the procd fix belongs to the Frigate bring-up thread), the two fought over the
recording files, Frigate's stats froze after about two minutes and it reported no
detections. There is no Frigate-level detector figure yet.

### Frigate's own detector on the card (2026-11-15)

`run frigate-gpu-check -B /gpu-detect.py` (`tools/fixtures/frigate-gpu-detect.py`) runs
inside the Frigate runtime on VM 126 without cameras: a 320x320 photo (a bus and people)
goes through `PrismNativeDetector.detect_raw` as Frigate's detector process calls it, then
through the same plugin on its CPU fallback:

```text
detectd: node #820: 260 launches of 11 kernels; ... planned in 74 ms, loaded in 2260 ms
gpu-detect: GPU: 13.29 ms per detect_raw (best 11.68; 10.03 ms of it on the card), 4 detections over 0.5
gpu-detect: CPU fallback (ONNX Runtime): 40.02 ms per detect_raw (best 34.10)
gpu-detect:   class 5 score 0.937 box [0.213, 0.021, 0.688, 0.993]
gpu-detect:   class 0 score 0.914 box [0.365, 0.062, 0.841, 0.303]
gpu-detect:   class 0 score 0.886 box [0.357, 0.827, 0.812, 0.999]
gpu-detect:   class 0 score 0.861 box [0.373, 0.275, 0.796, 0.426]
gpu-detect: OK: 5 detections agree with the CPU's to within 0.01; GPU 3.0x faster per call
```

So the plugin, the system call from CPython, detectd and upstream's post-processing give
the CPU's detections, at about a third of the CPU's time on this VM (8 vCPUs of an
i9-9900KF, ONNX Runtime's default threads). What is still missing is the same under a
running Frigate with cameras: that run needs VM 135's Frigate stopped, which the sessions'
safety checks left to Josh.

## GPU video decode (started 2026-11-15)

Josh's goal is decode on the GPU as well as detection. What the survey of 2026-11-13
called "weeks" is smaller than feared, because NVIDIA publishes the decoder's whole
interface and the card does the entropy decoding itself:

- [`classes/video/clc5b0.h`](https://github.com/NVIDIA/open-gpu-doc/blob/master/classes/video/clc5b0.h)
  in open-gpu-doc lists the decoder class's methods (`SET_APPLICATION_ID` with H.264 = 3
  and HEVC = 7, `SET_DRV_PIC_SETUP_OFFSET`, `SET_IN_BUF_BASE_OFFSET`, the picture luma and
  chroma offsets, `SET_NVDEC_STATUS_OFFSET`, `EXECUTE`). Turing's class is `0xc4b0`
  (`clc4b0.h` in open-gpu-kernel-modules has only the number); the methods are the same.
- [`classes/video/nvdec_drv.h`](https://github.com/NVIDIA/open-gpu-doc/blob/master/classes/video/nvdec_drv.h)
  has the picture setup structures (`nvdec_h264_pic_s`, `nvdec_hevc_pic_s`, the status
  block). They carry sequence and picture parameters and the reference list; the slice
  data goes to the card as it is in the stream.

**Step 1, done on the RTX 2060: the engine is reachable.** `gpu nvdec` makes a channel
bound to NVDEC0 (`NV2080_ENGINE_TYPE_NVDEC0` = 0x13; the FIFO table lists it on runlist 1)
and a `0xc4b0` decoder object on it:

```text
gpud: channel 2 (0xf1f00002): VA space 0x90f10002 ..., bound to engine 0x13 and scheduled
gpud: channel 2: NVDEC context of 0x1000 bytes at VRAM 0x306a000, VA 0x10001000, promoted
gpud: 52 classes on the device; video: 0xc4b0 0xc4b7
gpud: video decoder class 0xc4b0 (0xdec00000) on channel 2; work submit token 0x10002
```

The RM refused the object (`rpc_result 0x1f`, invalid argument) until the channel had an
engine context: as for graphics, the client supplies it. open-gpu-kernel-modules'
`kernel_falcon.c` (`kflcnAllocContext`) shows what the kernel driver does and gpud now
does the same: 4096 bytes (`FLCN_CTX_ENG_BUFFER_SIZE_HW`) of zeroed VRAM mapped in the
channel's VA space, then `NV2080_CTRL_CMD_GPU_PROMOTE_CTX` with that virtual address, the
engine type and the channel. The class list also shows the encoder (`0xc4b7`).

**Step 2, done on the RTX 2060 (2026-11-15): one intra frame, identical to FFmpeg's.**
`crates/prism-h264` reads the stream (NAL units, SPS, PPS, the start of a slice header;
checked against FFmpeg's `trace_headers`) and builds `nvdec_h264_pic_s` (0x2FC bytes: the
header's "0x10 bytes" comment on its first member is stale, it is 52). `Rm::nvdec_intra`
in gpud hands the decoder its buffers (system memory mapped in the decoder's channel),
pushes the methods in the order FFmpeg's nvtegra decoder uses and waits on a host
semaphore; `detect decode <h264 url> <nv12 url>` compares the picture with FFmpeg's:

```text
H.264 640x480 profile 66 (1 slice(s), 85444 bytes) decoded in 2505 us: 1200 macroblocks decoded, 0 in error, error status 0x0, 52474 cycles
against FFmpeg's picture: 0 of 460800 samples differ, largest difference 0: IDENTICAL
H.264 640x480 profile 100 (1 slice(s), 81800 bytes) decoded in 2735 us: 1200 macroblocks decoded, 0 in error, error status 0x0, 64207 cycles
against FFmpeg's picture: 0 of 460800 samples differ, largest difference 0: IDENTICAL
```

(Baseline with CAVLC and High with CABAC and the 8x8 transform; 2.5 to 2.8 ms includes
the submit and the wait, the very first picture after boot took 258 ms.) Three things
stood between the first attempt and this, none of them in the public headers:

- **The engine context is an unprivileged mapping.** With the context buffer mapped
  privileged, as the graphics context is, every decode ended in `RC triggered: engine
  type 0x13 ... exception type 31` before a macroblock was decoded.
- **The context size comes from the RM** (`NV2080_CTRL_CMD_INTERNAL_GET_CONSTRUCTED_FALCON_INFO`,
  0x1000 bytes for every falcon on this card).
- **The surface is in blocks, and `tileFormat` must be 1.** FFmpeg's Tegra decoder sets
  `tileFormat` 0; on this card that loses a quarter of the picture (rows 2 and 3 of every
  four overwrite each other). With 1 the whole picture is there, in what NVIDIA calls
  block linear: blocks of 64 bytes by 16 rows, left to right then down; a block is two
  64-by-8 halves; in a half, bytes go by `(x % 64 / 32) * 256 + (y % 8 / 4) * 128 +
  (x % 32 / 16) * 64 + (y % 4) * 16 + x % 16`. Luma and the interleaved chroma plane are
  laid out the same way. `prism_h264::nvdec::Plane` holds this, with a host test; gpud
  reads the picture out of it on the CPU for now, and the kernels that scale a frame for
  the detector (step 5) will read the blocks directly.

**Step 3, done on the RTX 2060 (2026-11-15): whole streams of frames.** `prism-h264` now
reads a slice header through its reference marking, and `prism_h264::dpb::Dpb` keeps the
reference frames as the standard has them (picture order counts of types 0 and 2, the
sliding window, the memory management operations, long-term references). The card builds
the reference lists itself from the slice data; it is told which frames are references,
their numbers, and which surface each is in (`nvdec_dpb_entry_s`). `Rm::nvdec_stream`
decodes picture after picture into one surface per reference frame and one more, and
hands back what is displayed of each (the crop). `detect decode <h264 url> <nv12 url>`
compares every picture with FFmpeg's:

| Clip | Pictures | Each, after the first | Against FFmpeg |
|---|---|---|---|
| 320x240 Baseline, 2 references, 300 frames (frame numbers wrap) | 2 I, 298 P | 0.69 ms | identical |
| 640x480 High, 4 references, weighted prediction | 1 I, 11 P | 1.3 ms | identical |
| 640x480 High, 3 references, B frames | 1 I, 13 P, 10 B | 1.5 ms | identical (in decoding order) |
| 1920x1080 Main, 2 references | 1 I, 9 P | 4.5 ms | identical |
| The garage camera's main stream, 2592x1944 Main, 6 s recorded from go2rtc | 5 I, 116 P | 2.7 ms | identical (the 6 compared) |

The times are from submit to the engine's semaphore, per picture; the first picture after
the engine wakes takes about 250 ms. Reading a picture out of the surface's blocks on the
CPU is not in them and is not how step 5 will take frames.

Not done: field pictures and MBAFF (refused), picture order count type 1 (refused),
scaling lists in the stream (refused), gaps in `frame_num`, output in display order for
streams with B frames (pictures come out in decoding order; the cameras here send none).

**Decode sessions (2026-11-15).** A camera's stream arrives a picture at a time, so gpud
decodes in sessions (`gpu::NVDEC_OPEN`, `NVDEC_PICTURE`, `NVDEC_CLOSE`): a session keeps
the stream's parameter sets and reference frames, takes one access unit per request and
writes the displayed picture, scaled to the size asked for, as planar 4:2:0. The scaling
is done by gpud on the CPU straight out of the surface's blocks (the mean of four samples
per output sample, 3 to 4 ms for 2592x1944 to 640x480); a kernel on the card can replace
it. A session's buffers serve the next stream of that size when it closes.

Two things the camera's pace changes. The card clocks down between pictures: decoding
the garage camera's 5 MP stream back to back took 2.7 ms a picture, at the pace of a
stream 8 to 10 ms. And gpud must not burn that time: a picture nobody takes out (three of
four when Frigate wants 5 of a camera's 20 frames a second) is submitted and not waited
for, the stream's next unit waits for it instead, and a wait sleeps a millisecond at a
time rather than looking.

**Step 5, first form, running live (2026-11-15): Frigate's detect streams.** Frigate
reaches the decoder the way it reaches the detector, through the `gpu-detect` service
(`detectd` hands `DECODE_OPEN`, `DECODE`, `DECODE_CLOSE` on to gpud; linuxd gives a
process its own sessions through the detection system call, operations 2 to 4, and closes
them when the process ends). The launcher opens and closes one session at start; where
that works it sets `PRISM_GPU_DECODE=1`, and Frigate's command for a detect stream is then
run by `frigate/prism_decode.py` (a patch of `_get_ffmpeg_cmd`, in
`tools/build_frigate_runtime.py`). That program has FFmpeg copy the camera's H.264 stream
to a pipe, cuts it into access units, has the card decode every picture and takes out,
scaled, the ones Frigate's frame rate asks for. FFmpeg decodes as before wherever this
cannot be: no grant, no GPU, a camera that sends HEVC, a stream the decoder refuses.
`PRISM_GPU_DECODE=0` in `/config/prism.env` turns it off.

Checks: `run frigate-gpu-check -B /gpu-decode.py [clip]` decodes a recorded stream from
inside the Frigate runtime and compares every picture with FFmpeg's (PASS for `p-high`
and for the garage camera's recording); `tools/test_frigate_gpu.py` has the cutting of a
stream into access units. Live on VM 126 with the five cameras (10:13 to 10:18 UTC): all
five detect streams decoded by the card at 5.0 to 5.1 frames a second, the garage
camera's from its 2592x1944 main stream, pictures clean.

**What it did to the CPU, and what the CPU is really spent on (VM 126, 8 vCPUs, 12 GiB,
the five cameras at 5 frames a second, GPU detector; 2026-11-15).** Busy CPU is from the
node's idle counters over 60 s, the shares from a 25 s kernel profile (`top prof`):

| Configuration | Guest busy | At the host (kvm) | linuxd | netd |
|---|---|---|---|---|
| FFmpeg decodes and records (the night before) | 1.3 cores | 1.9 | | |
| GPU decode, FFmpeg records | 1.70 | 1.9 | 1.19 | 0.23 |
| the same with a block cache per thread in prism-rt | 1.10 | 1.6 | 0.66 | 0.24 |
| the same with the native recorder (`PRISM_RECORDER=1`) | 0.57 | 0.86 | 0.24 | 0.27 |
| Docker on the same host, same cameras, CPU detector (2026-11-14) | 0.28 to 0.43 | | | |

Three things, none of them the decoder:

- **Decoding was never the cost.** With the card decoding, gpud is 0.03 cores and every
  Linux program together about 0.2; the node was busy serving Linux system calls.
- **Half of linuxd's time was its allocator.** `alloc_small` and `dealloc`, one spin lock
  per block size shared by every serve thread: 0.56 of linuxd's 1.19 cores. Each thread
  now has a cache of its own (`user/prism-rt/src/small.rs`, "A cache per thread"; every
  native service gets it).
- **The record FFmpegs were most of the rest.** Five of them read the cameras' main
  streams with a `poll` and two `recvfrom` per packet (9000 of each a second through
  linuxd and netd). With `recorderd` recording (29 segments a minute, 165 MiB a minute
  into the store) they are gone. Getting it to run beside Frigate on a two-node cluster
  needed three fixes: procd's leader gave up on a workload's later components when the
  first, started on another node, answered late (the fabric's proxy waits three seconds;
  Frigate's root file system takes longer), a workload's components on a node that is not
  the leader did not end together, and `abi = "native"` on a component of a Linux program
  was not read; and the launcher did not read `PRISM_RECORDER` from `/config/prism.env`
  as its manifest says.

The detector is not slowed by sharing the card with the decoder: `detect check` with the
five streams being decoded gives 12.8 ms a frame on the card, 17.6 ms as the caller sees
it (12.4 and 14.9 before).

What is left of the difference to Docker, by the last profile: netd 0.27 (the recorder's
and FFmpeg's stream reads), linuxd 0.24, recorderd 0.05, gpud 0.03. The detect streams
still pass through FFmpeg and a Python program each; a native reader would take them out
of linuxd as the recorder did for the main streams.

**Memory** was 6.4 GiB in use of 10.1 on this node in every configuration (Docker: 1.4
GiB). Where it is (VM 126, 12:12 UTC, from the node's free frames and linuxd's line per
process):

| | GiB |
|---|---|
| The node after boot, nothing started | 0.55 |
| Frigate's processes, private pages (27 reported: 16 Python at 80 to 180 MiB, 5 FFmpeg, 5 nginx, go2rtc) | 1.55 |
| `/dev/shm` (frames) and `/tmp/cache` | 0.11 |
| The rest: Frigate's root file system and its page cache | 4.2 |

What the processes themselves hold is Docker's figure. The rest is the root file
system, which procd hands linuxd whole in memory (a 2.2 GiB archive) and which Docker
keeps on disk: 2.8 GiB of it stays after `stop` and is used again by the next start
(free frames go from 9.58 GiB at boot to 6.8 after a stop, and no lower after a second
one). Reading the root file system from the store as it is needed is what would close
this; nothing here changes it.

Separately, on VM 135 the fourth start of Frigate on one boot failed with
`frigate-check-rootfs.tar: frame: OutOfMemory` (11:41 UTC, after long runs with its
1 GiB cache mount in use); the VM had to be rebooted. Not reproduced on VM 126 with
short runs.

**What remains, in order, with my estimates:**

| Step | Size |
|---|---|
| 4. HEVC: the porch camera's main stream is HEVC (2026-11-15); every detect stream here is H.264, so nothing waits on it | 3 to 4 days |
| 5, second form. Scaling on the card and the frame handed to the detector in VRAM; a native reader instead of FFmpeg and a Python program per camera | 1 to 2 weeks |

The camera benchmark measured CPU decode at about 3% of the machine for five sub streams
at 20 fps, so step 5's gain is in the copies and the scaling around decode more than in
decode itself; it is still what "decoder on the GPU" needs.

### Checking it

```sh
# host: plan, compare with ONNX Runtime on a local GPU, write the reference
cargo run -q -p prism-detect --example plan -- model.onnx out/detect
python tools/check_detector.py model.onnx out/detect --profile 12
python tools/check_detector.py model.onnx out/detect --pattern --reference out/detect/reference.bin
PRISM_DETECT_MODEL=model.onnx cargo test -p prism-detect
# on the GPU node (after `cargo xtask cuda` and a deploy that carries cuda/yolo.cubin)
detect check http://<host>/models/yolov9-s-320.onnx http://<host>/models/reference.bin
```

### Limits

- gpud never frees VRAM and has one compute channel for every native client: each
  `detect check` leaves about 80 MiB behind until the node restarts, and a launch list
  blocks other GPU clients (the LLM) while it runs. A resident service loads once.
- The plan allocates every activation separately (51 MiB); lifetimes would allow reuse.
- One model shape: a single `[1, C, H, W]` float input, batch 1, the operators above.
  Anything else is refused with the node that is not supported.

### The recorder feeds the decoder (built 2026-11-20; run in QEMU only, not yet on the card)

With GPU decode, each camera still had an FFmpeg: it read the detect stream from the
camera and copied the H.264 out, and `prism_decode.py` passed every picture to the card.
On VM 136 (five cameras) those five FFmpegs made about 85% of all Linux system calls:
RTSP over TCP is read a few bytes at a time (the busiest camera: 1,380 `recvfrom` a
second), each a round trip through linuxd and often netd. The native recorder already
reads RTSP without any of that, so it now reads the detect streams too:

- The launcher, when `/config/prism.env` says `PRISM_RECORDER_DECODE=1` and the card
  decodes here, writes `detect <camera> <width> <height> <fps> <url>` lines into the
  recorder's file for every camera whose detect input is the camera itself over RTSP and
  whose detect size is configured, and names those cameras to Frigate
  (`PRISM_RECORDER_DECODE_CAMERAS`).
- `recorderd` (granted `gpu-detect` in the workload's manifest; its capability is badged
  with the workload's principal) opens a decode session per stream, has the card decode
  every picture, and leaves the ones Frigate wants (`fps` a second, at the detect size)
  with detectd under the camera's name: `detect::PICTURE_PUT`, the latest picture per
  name and owner.
- Frigate's reader for such a camera is `prism_decode.py <w> <h> <fps> --recorder
  <camera> -- <the FFmpeg command>`: it fetches each new picture
  (`linux::gpu_detect::PICTURE_GET`, a few calls a second) and writes it to Frigate. No
  FFmpeg runs. If no picture comes for 12 s at its start it reads the stream itself as
  before (FFmpeg copy and the card, or FFmpeg alone); if the pictures stop later it ends,
  Frigate starts it again, and the same choice is made anew.

Pictures belong to their owner: detectd keys them by the badge of the capability they
came through, and for a Linux program by the principal linuxd names (linuxd's capability
carries no badge; no program holds it). A stream that is not H.264, or that the card
refuses, is left to FFmpeg as before.

Check without a card: `python tools/test_recorder.py --decode` (workload
`rec-decode-check`: the recorder with `fake-pictures` makes each picture up, a Python
program of the same workload fetches twenty and runs the reader; the workload is refused
until `use service:gpu-detect` is allowed). Off by default; to try it on a node, add
`PRISM_RECORDER_DECODE=1` to `/config/prism.env` and restart the workload, and remove the
line to go back.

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
