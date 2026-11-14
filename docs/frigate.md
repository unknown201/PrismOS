# Native Frigate port

Status: runtime port in progress, 2026-11-06. **The full Frigate NVR is not runnable yet.**
With the operator's real configuration (five cameras) the whole service tree starts on a
2-core/12 GiB VM: go2rtc, nginx, the application, recording/review/output, the ONNX CPU
detector and every camera processor; the first capture process starts and FFmpeg opens
RTSP streams (verified by hand); then the main process stops making progress before the
second capture process (a Python-level wait it does not leave; see the findings below).
No camera has streamed through the UI yet and no recording has been made.
The manifest is a port target, not a working Frigate distribution. No Frigate binary or
rootfs is supplied or published by this change. No remote build or deployment is needed
for the local loader tests below.

## Package and identity

`linux/frigate/frigate.manifest.toml` declares an optional Linux-personality workload,
with one supervised instance, no autostart and no machine authority. `run_workload`
obtains the existing service principal `svc:frigate`; no interactive user account or
Linux root privilege grants access to the machine's store. Its private persistent mounts:

| Application path | Store path | Purpose |
| --- | --- | --- |
| `/config` | `/var/frigate/config` | Camera credentials, configuration, database |
| `/media/frigate` | `/var/frigate/media` | Recordings, snapshots and exports |
| `/tmp/cache` | `/var/frigate/cache` | Recording segments shared between FFmpeg and the recording manager |

All three mounts tag created files `frigate`. No other read/write tags are requested.
The cache mount is necessary because each Linux process's unmounted rootfs is private;
FFmpeg and the recording manager must see the same newly created segment files.
The workload has its own DHCP address. Migration is disabled until shared-memory and
stream state can be preserved. The GPU profile requires `linux-nvdec`, `linux-nvenc` and
`linux-onnx-cuda`; the native `gpu` feature alone does not satisfy these requirements.
The current driver advertises none of these Linux capabilities. Raw gpud register/device
authority is not granted to the service account. The scoped Linux buffer bridge now
exists and requires an explicit `service:gpu-buffer` policy grant to `svc:frigate`;
CUDA compute and NVIDIA video interfaces remain required. See [GPU support](frigate-gpu.md).

The `optional = true` program metadata has two effects:

- `xtask build` excludes its binary, rootfs and manifest even if artifacts exist locally.
- The publisher marks its repository index row with a seventh `optional` field. Updated
  `pkgd` skips uninstalled optional packages during `pkg update` and `pkg update @all`;
  after an explicit install their updates work normally. Removing the package keeps it
  out of subsequent updates.

Update pkgd on older nodes **before** advertising optional packages: old package managers
ignore the seventh index field. Publishing requires both `out/linux/frigate` and
`out/linux/frigate-rootfs.tar`; the manifest alone is not published. This presence check
does not certify compatibility: a maintainer must complete the runtime gates below.

Once a native build passes all gates, the intended operator flow is `pkg install frigate`,
write `/var/frigate/config/config.yml` (see `linux/frigate/config.example.yml`), `run frigate`,
and `stop frigate`. These are not working installation instructions yet.

## Runtime work in this change

`prism-elf::linux::Image` parses ELF64 x86-64 load segments and PT_INTERP separately from
the native static-PIE loader. linuxd maps a dynamic application's interpreter from its
rootfs, starts at the interpreter entry point and passes AT_BASE, AT_ENTRY and the
application's program-header table in auxv. execve validates and resolves both images
before discarding the old process image. The ELF interpreter handles relocations and
shared-library loading; linuxd does not resolve ELF symbols itself. Static non-PIE Linux
programs retain their loading path. Interpreterless static PIE remains unsupported.

Host tests cover malformed/truncated/overflowing ELF metadata, interpreter paths, BSS,
optional boot artifacts, package update selection and the actual service manifest.
The local snapshot QEMU tests pass for static musl, dynamic PIE/execve and unmodified
CPython 3.11 with a native OpenSSL extension, fork/wait and execve. Bringing up glibc also
fixed *at path handling for zero-extended AT_FDCWD and absolute paths, the kernel TCGETS
structure size (36 bytes) and the AT_EXECFN string terminator. The generated ELF probe
checks both path cases and a canary immediately beyond the terminal structure.
It also reserves 2 GiB in the 1 GiB guest, commits one page, removes/restores access,
checks that syscall access to a guard page returns `EFAULT`, verifies retained bytes,
and unmaps the reservation, both before and after execve.

Local tests, using only the existing Rust toolchain and QEMU:

```powershell
cargo test -p prism-elf -p xtask
python tools/build_linux_loader_probe.py
cargo xtask build
python tools/test_linux_loader.py
```

The generated relocation-free interpreter checks the auxiliary vector and jumps into a
PIE that execs itself. This verifies initial entry and execve, not libc relocation or
Frigate. The test also runs the existing static-musl hello binary and checks that
Frigate is absent from the initrd. QEMU uses a snapshot and localhost serial sockets.

For the real CPython/glibc probe (downloads runtime files into `out/`, with SHA-256 pins;
installs nothing on the development host and executes no Debian maintainer scripts):

```powershell
python tools/build_python_probe.py
cargo xtask build
python tools/test_linux_loader.py --python
```

The Python probe imports CPython's unmodified `_hashlib` extension and computes a known
SHA-256 result through OpenSSL. It also tests libc fork/wait and execve. This qualifies a
real dlopen dependency chain, rather than only the relocation-free interpreter fixture.
It does not require or upload to the project's build container.

### Shared memory and multiprocessing

linuxd now maps shared backing frames into each participating process. Anonymous
`MAP_SHARED` mappings survive fork without being copied; `MAP_PRIVATE` mappings still
copy. `/dev/shm` names are scoped by authd principal, so two service accounts can use the
same name without sharing data. Open descriptors and mappings retain backing after
unlink, and recreating the name creates a distinct zeroed object. File reads/writes,
fstat/stat, directory listings, hard links, rename, unlink, growth and mapping offsets
use the same backing. glibc's `sem_open` publication through a temporary hard link works.

Futex waits now support bitsets, absolute monotonic/realtime deadlines and cross-process
wakeups keyed by the shared frame and byte offset. Private futexes remain process-local.
Signal interruption, thread exit and process cleanup remove wait registrations. Shared
memory workloads are refused by the migration exporter until shared state can travel
between nodes without becoming independent copies.

The local Python checks exercise real `multiprocessing.SharedMemory`, its resource
tracker, threads, process locks/events, queues and subprocess pipes. Separate supervised
service workloads verify private shared-memory namespaces. Rootfs permission bits and
the executable symlink survive loading/exec, so Python can find its helper executable.
Immutable rootfs file contents are cached by BLAKE3 digest and shared with copy-on-write
between tasks; private file writes are checked across fork and service-account boundaries.
Files borrow read-only ranges of the received archive frame, which remains alive through
their references. A write detaches that file into owned bytes. procd fills rootfs transfer
frames directly from the store in bounded chunks, without allocating an archive-sized
heap buffer. Missing/unreadable declared rootfs files fail launch explicitly. This avoids
copying the complete dependency tree into service heaps or for every process.

Limits: truncating a currently mapped object returns `EBUSY`; invalidating those pages
and delivering `SIGBUS` is not implemented. A mapping extending past the rounded file
size is rejected. Writable shared mappings of private rootfs files remain unsupported;
mounted store files now support the shared backing described below. Named POSIX
shared-memory objects are node-local and transient; recording
and configuration persistence still uses the workload's store mounts.

### Unix sockets and Frigate IPC

Named Unix stream sockets now support pathname and abstract addresses, bind/listen,
connect/accept, peer credentials, vectored I/O, polling/epoll, bounded buffers and
half-close. Descriptor duplication and fork share socket state, including nonblocking
mode. Names are scoped by service principal, including filesystem queries/unlink, so
unrelated accounts cannot connect to another workload's IPC endpoint. Pathname sockets
remain until unlink; abstract names disappear when the final socket reference closes.
Descriptor passing currently supports local socketpair endpoints, not arbitrary files;
named sockets and their namespaces cannot migrate between nodes.

The Python suite exercises these operations, actual PyZMQ 26.2.1/libzmq multipart IPC
across exec'd processes, and the upstream Frigate v0.16.2 `InterProcessCommunicator` and
`InterProcessRequestor` classes. Those hash-pinned, unmodified source files and their MIT
license are downloaded into the probe only. The Frigate check exercises JSON dispatch,
the reader thread, multiprocessing event and orderly shutdown. Three additional starts
reuse the same endpoint without rebooting the 1 GiB guest, after the service-account
isolation checks. These checks do not load the whole application or run a camera.

glibc's private anonymous `PROT_NONE` reservations consume address space without
allocating backing frames. `mprotect` commits just the enabled ranges and preserves
bytes when access is temporarily removed. Shared/file mappings retain their backing
while protected. Exit releases both foreign and mirror mappings even when procd retains
the process history; partial unmaps split the kernel's mapping records. Unbacked
reservations currently prevent process migration rather than being flattened on export.

### Native image and configuration dependencies

The larger development probe adds SHA-256-pinned Linux wheels listed in
`tools/fixtures/frigate-native-wheels.json`, libffi, and Frigate's source archive. Wheel
license/metadata files and the application license are retained. It executes NumPy
1.26.4 matrix multiplication and inversion (OpenBLAS/LAPACK), OpenCV 4.11 color conversion
and PNG round trips, and Pydantic 2.10/YAML validation. The unmodified Frigate
`create_mask` utility runs against those native extensions.
Its actual `FrigateConfig` models also validate a configuration with no cameras or
detectors, generate a JSON schema and reject unknown fields. This calls the models
directly; `python -m frigate --validate-config` also imports the entire application and
remains a separate gate. Missing optional detector runtimes are logged by upstream.

Build and run it locally:

```powershell
python tools/build_python_probe.py
python tools/build_python_probe.py --native
cargo xtask build
cargo xtask probe-boot
python tools/test_linux_loader.py --native
```

The extended rootfs is approximately 272 MiB and stays under `out/native-python/`, outside
the normal boot artifacts. `probe-boot` creates a separate FAT boot volume under
`out/native-probe/`; the test attaches both disks as disposable QEMU snapshots with 4 GiB
RAM. The normal 128 MiB ESP/112 MiB installer ramdisk slot remains unchanged. This is a
development acceptance fixture, not an installable Frigate package. The source archive
omits `frigate/version.py`, so the builder generates it as upstream's Makefile does,
using `0.16.2-prismos-probe`, and includes upstream label maps.

The CPU inference check uses Frigate's unmodified `CpuTfl` class, the exact TFLite 2.17.1
wheel named by upstream's requirements, and its default quantized MobileDet CPU model.
Two blank 320x320 RGB frames pass through allocation, XNNPACK and inference; returned
detection arrays are checked for shape, finite values and valid confidence ranges. Run
the complete suite with `python tools/test_linux_loader.py --inference`. This proves CPU
inference, not camera accuracy, throughput, FFmpeg or a working NVR. The model's
redistribution/license inventory remains part of the release qualification.

TFLite requires read-only `MAP_SHARED` file mappings. In-memory/rootfs files now have
stable shared frames for that case, retained across fork and after descriptor close or
unlink. These mappings cannot become writable through `mprotect`. File writes/truncation
return `EBUSY` while a read-only shared mapping is active; after the last mapping is
released, normal private file writes resume. Extending beyond the rounded file size is
rejected, rather than attempting unimplemented `SIGBUS` behavior. Syscall output buffers
now require writable VMAs, so `read` and metadata syscalls cannot modify protected pages
through linuxd's mirror. The native fixture checks permissions, fork lifetime and writes
after unmap.

## Complete upstream runtime bring-up

`tools/build_frigate_runtime.py --assemble` downloads and verifies the pinned public
amd64 v0.16.2 OCI artifacts as a source of runtime files. It neither runs a container
nor uploads project sources. Linux paths and links are resolved into digest-named
local content objects; selected files are assembled into a separate development
rootfs containing the real application, Python extensions, FFmpeg 7, go2rtc, nginx,
web assets and label maps. GNU long archive names are supported by `prism-tar`.
This development payload is about 1.7 GiB and is not published as a package.

```powershell
python -B tools/build_frigate_runtime.py --assemble
cargo xtask build
cargo xtask probe-boot --frigate
python tools/test_linux_loader.py --frigate --only frigate-check
python tools/test_linux_loader.py --serve --only frigate-serve-check
```

These tests use a separate boot volume, disposable disk snapshots and 16 GiB of guest
RAM. They use a generated configuration without cameras or credentials, under separate
service principals and private store mounts. The complete upstream configuration
validation has passed. Full service startup is being tested independently; configuration
validation does not qualify recording, web access or GPU operation.

The upstream ONNX Runtime library requests an executable stack. linuxd now implements
`mprotect(PROT_GROWSDOWN)` for its explicitly marked initial stack, including pages below
the requested address. Other VMAs reject this flag. The dynamic ELF regression executes
code on a lower stack page before and after exec. The Linux migration format is
`LNXTASK3` (including bound socket addresses, timer clocks and process metadata), so nodes must agree on this version
before moving Linux processes. netd's TCP snapshot format is now `TCPSNAP2`.

The real application exposed capability-slot exhaustion during its logging-manager
fork: more than 2,200 VMAs could not fit twice into the former 4,096-slot personality
table. Tables now grow lazily to a bounded 65,536 slots, with a reusable free-slot cursor
instead of scanning from slot one for every allocation. Tests cover 60,000 live slots,
sparse explicit insertion, exhaustion, reuse and object release.

POSIX record locks now implement `F_GETLK`, `F_SETLK` and `F_SETLKW`, including signed
byte ranges, read/write conflicts, partial unlocks and cleanup on close or process exit.
Mounted files use their store inode as identity. Blocking waits retain the original
file and can be interrupted by signals. Held or pending locks prevent process migration.
Host range tests and an actual CPython/glibc test cover contention between processes,
lock-owner reporting, blocking wakeup and release on close. The service fixture also
runs this check on its persistent `/config` mount before starting Frigate.

The account-scoped `/proc` view exposes live supervised Linux PIDs, executable links,
names, launch arguments, parent/group/session IDs, start ticks, thread counts and mapped-memory sizes. It refreshes for
absolute and relative proc lookups and directory enumeration, removing exited PIDs.
Other principals and native machine services are excluded. This fixes upstream psutil
process discovery. Per-process runtime and per-CPU idle accounting come from the native
kernel APIs; combined user/kernel busy time is reported in the user-time column rather
than inventing a split. Memory counters report the native pool budget and remaining
pages. Descriptor links/flags/positions and mount listings support psutil open-file and
disk-partition discovery. Launch arguments do not yet follow in-place setproctitle
rewrites. Regression checks cover fork/exit, links, relative lookups and service-principal
isolation.

Linux realtime now uses the machine RTC with a stable uptime offset; the development
epoch is only a fallback when the RTC is unavailable. Realtime futex/nanosleep deadlines
use the same offset, and timerfds retain their chosen clock, including already-expired
absolute deadlines. A local fixture compares wall time to the host and checks absolute
realtime and monotonic timers. Mounted filesystem capacity/free space comes from casd's
segment accounting; temporary filesystem capacity comes from the memory budget.

netd now keeps `127.0.0.1` TCP traffic inside its originating virtual interface. Local
ARP discovery is answered internally; packets containing localhost addresses are
rejected at physical and internal-tunnel ingress and never sent to the NIC or tunnel.
TCP listeners retain their bound address instead of silently listening on every address.
Two real DHCP workloads can bind the same localhost port and exchange traffic
independently; an outsider cannot connect to either. Byte-level tests also verify
reflection, ingress classification and dropping packets between localhost and LAN IPs.

Mounted-file `MAP_SHARED` now shares stable backing by store inode across Linux
processes. Mapping creation checks the current caller's store authority, and each file
retains an independently authorized handle for its lifetime. A read-only fd cannot gain
write access through `mprotect`. Linux fd reads/writes and mappings share bytes;
`msync`, `fsync` and final unmap/exit write back through the retained original principal.
The cache uses 64 KiB extents and a bounded 128 MiB budget. Truncation while mapped
returns `EBUSY`; failed final writeback retains data and authority for retry. Coherence
with writes made directly through other native store clients is not implemented, so
simultaneous native writers remain a release limitation.

`python tools/build_python_probe.py --sqlite` adds the verified SQLite library from the
cached upstream image to the small Python fixture. After `cargo xtask build`, run
`python tools/test_linux_loader.py --sqlite --only sqlite-check` for WAL connections
across threads/processes and a final integrity check on an isolated persistent mount.
This reproduces the actual `SQLITE_IOERR_SHMMAP` startup failure without loading the
entire application for each iteration.

## The supervisor, UDP and the live cameras (2026-11-05)

The Docker image runs go2rtc, nginx and Frigate under s6 with shell helpers (tempio,
jq, openssl) that PrismOS does not carry. `linux/frigate/runtime/launch.py`, the package's
entry point (`args = "-B /prism-frigate.py"` in the manifest), now does what those run
scripts did: it exports the image's environment and the `FRIGATE_*` variables from
`/config/prism.env` (the RTSP password), probes `libavformat`'s major version, renders
nginx's generated includes (`listen.conf` without TLS unless a certificate exists under
`/etc/letsencrypt/live/frigate`, since the cluster gateway terminates TLS; `base_path.conf`),
writes go2rtc's `/dev/shm/go2rtc.yaml` with upstream's `create_config.py`, starts the
three programs and restarts go2rtc/nginx with a backoff. It exits with Frigate's status, so
procd's workload supervision decides about a restart. An empty `/config` is seeded from
`/opt/prism/seed/config` when the rootfs carries one (`build_frigate_runtime.py --seed DIR`,
development only: the operator's `config.yml`, model and `prism.env`).

Linux programs can now use UDP: netd keeps per-network UDP sockets (`net::UDP_OPEN`,
`UDP_SENDTO`/`UDP_RECVFROM` through frames, `UDP_INFO`, `UDP_SUBSCRIBE`, `UDP_CLOSE`; a
handle space apart from TCP's), and linuxd implements `SOCK_DGRAM` on them: bind,
connect (a default destination), sendto/sendmsg, recvfrom/recvmsg with the source
address, poll/epoll readiness, `SO_TYPE`. An explicit port needs a network of the
workload's own (outbound-only programs get ephemeral ports). glibc's resolver works on
top: linuxd rewrites `/etc/resolv.conf` from the network's DHCP lease (`net::INFO` word 5)
whenever a program opens it, so camera names such as `deckcam.gs` resolve through the
LAN's server (QEMU's user network answers 10.0.2.3). go2rtc's STUN/WebRTC candidates use
the same sockets. UDP sockets do not travel with a moving workload yet (`connections_move`
refuses). Frigate's manifest now says `prefer = ["gpu"]` instead of requiring the Linux GPU
features, so the package is placeable while FFmpeg and the detector run on the CPU.

The live fixture `frigate-live-check` (`tools/fixtures/frigate-app.py live`) runs the seeded
operator configuration against the real cameras and reports, through the API: cameras
configured, per-camera `camera_fps`/`process_fps`/`detection_fps`, detector inference
speed, go2rtc producers online, a JPEG from `latest.jpg`, nginx fronting the UI and API
on port 5000, recording summaries and segment files on the store.

```powershell
python -B tools/build_frigate_runtime.py --assemble --seed out/frigate-seed
cargo xtask build
cargo xtask probe-boot --frigate
python tools/test_linux_loader.py --live --only frigate-live-check --keep 1800
```

With `--keep` the UI stays reachable at `http://127.0.0.1:15000/` or `:16000/` (the
workload's first or second user-network lease).

What the first live runs found and what changed for them:

- The kernel heap was a fixed 8 MiB and ran out once ONNX Runtime's mappings and twenty
  processes' capability tables existed; it is now 1/32 of RAM (8 MiB to 512 MiB).
- `fork` copied every private page; Frigate's multiprocessing forks its large main
  process for each camera and detector, which exhausted the workload's memory budget.
  linuxd's `fork` is copy-on-write now: private VMAs are shared read-only by parent and
  child, a write fault (or a linuxd write into a guest buffer) copies the 2 MiB chunk it
  touches, and the last holder of a chunk gets write access back without a copy.
  Copy-on-write tasks do not migrate.
- paho-mqtt makes a socket pair by listening on `127.0.0.1:0`; netd's `TCP_LISTEN` now
  picks an ephemeral port for port 0 (it refused it, which Frigate reported as
  "Address already in use" for its MQTT server).
- The OpenVINO CPU detector crashed in `compile_model` (hwloc found no CPU topology and
  every process saw one CPU); `/sys/devices/system/cpu` now describes the node's CPUs and
  `sched_getaffinity` reports them all. The seeded configuration runs the same YOLOv9
  model through the `onnx` detector (CPU provider) until OpenVINO is re-qualified.
- nginx wanted `ioctl(FIONBIO)` on an eventfd and Linux AIO (`io_setup`): the ioctl works
  on every descriptor kind now; AIO stays unimplemented and nginx falls back (its
  per-worker emergency line is noise).
- go2rtc's hardware probes run FFmpeg with `-init_hw_device` for CUDA/VAAPI/Vulkan; those
  runs abort (no such devices), which is what the probe expects. FFmpeg itself runs.
- linuxd supervised at most 23 Linux processes (one 4 TiB mirror slot each); Frigate with
  five cameras runs about thirty (launcher, go2rtc, nginx and its workers, the application,
  recording, review, detector, output, a processor and a capture process per camera, two
  FFmpegs per camera). Slots are 1 TiB now and there are 64; a process's addresses stay
  below 1 TiB (the interpreter loads at 512 GiB, the stack and mmap area just under 1 TiB).
- `select`/`pselect6` are implemented on the poll readiness (paho-mqtt's network loop and
  Python's `select` module); `symlink`/`symlinkat` in the private file view (the launcher
  points `/etc/localtime` at the `TZ` zone from `prism.env`); the rootfs carries OpenSSL's
  default CA bundle paths so HTTPS clients verify certificates.
- Other syscalls met on the way: `sendmmsg`/`recvmmsg` (glibc's resolver), `close_range`,
  `sched_setaffinity` (accepted, ignored), `mbind`, `pidfd_open`, `waitid` (ENOSYS).
- Every Frigate process logs through one thread of the main process to stdout, and stdout
  was the node's serial console: when a camera's FFmpeg retried in a loop, the serial line
  saturated and every process blocked at its next log line (the startup looked hung after
  the camera processors). The launcher now pumps each program's output into
  `/config/logs/<program>.log` on the store and echoes only error lines to the console,
  at most twenty per ten seconds. Since then (frigate-quiet): each log moves to
  `<program>.log.1` at 8 MiB, so go2rtc, nginx and Frigate hold at most 48 MiB of the
  workload's quota (store path `/var/frigate-live-check/config/logs/`). The console gets
  only Frigate ERROR/CRITICAL lines, a Traceback's first line, nginx emerg/alert/crit,
  go2rtc fatal lines and disk-full errors; known chatter (nginx's per-worker `io_setup()`,
  FFmpeg's RTSP `CSeq`/`Last message repeated`/unset timestamps) stays in the file. Each
  distinct line (digits ignored) is shown at most once a minute, at most ten lines per ten
  seconds, written by a thread of their own so a pump never waits on the console (a
  console write costs about 55 ms), and once a minute a program with hidden lines gets one
  `[prism-frigate] <program>: N line(s) ... not shown; see /config/logs/<program>.log`.
  Start, exit and restart lines of the launcher are unchanged.
- A workload on a scratch VM on piper with four vCPUs ran about ten times slower than with
  two: one CPU saturated with a run queue of a dozen threads while the others spun stealing
  (the host saw the VM at 380 %). Every Linux syscall was served on the one CPU that owned
  linuxd's supervisor endpoint, which pulled every Linux thread there. linuxd now serves a
  supervisor endpoint per CPU and locks per task; syscall throughput scales about 10x at
  16 CPUs (docs/proposals/2026-11-02-smp.md, Section 7), and the Frigate VM runs 8 cores.
- FFmpeg's RTSP client reads replies one byte per `recv`; linuxd now keeps a read-ahead
  buffer per connection for reads under 1 KiB, shared by forked holders of the socket.
- go2rtc (Go) dials with a non-blocking `connect`, registers the socket with edge-triggered
  epoll before connecting, and after each wake-up asks `getpeername` whether the connection
  is up. linuxd answered with the peer while the handshake was still running and never
  re-reported writability, so every go2rtc dial (cameras, and the UDP DNS lookups before
  them) stalled until Go's timeout. `getpeername` now says ENOTCONN until the handshake is
  done, `SO_ERROR` reports a refused connect once, and an in-progress connect re-arms the
  writability edge; a Python replay of Go's sequence against the doorbell gets its RTSP
  reply in QEMU.
- Memory on the 12 GiB piper VM: the 2.2 GiB ramdisk, the 1.8 GiB rootfs frame of the
  workload (procd reads the archive into a fresh frame for every exec; linuxd keeps one per
  digest and drops duplicates, but the allocation itself is transient and contiguous) and
  Frigate's processes left 2.5 GiB free with the 2 MiB copy-on-write chunks and 4 MiB eager
  thread stacks; the chunks are 512 KiB and the thread stack limit 2 MiB now, and the
  per-process summary reports private pages so the next run shows where the rest goes.
  Lazy (fault-allocated) anonymous memory is the structural fix still missing.
- The Amcrest cameras live on a separate VLAN (10.20.125.0/24) that the house firewall
  opens only to chosen addresses: the docker VM's and the workstation's. Neither Proxmox
  host reaches them, so a Frigate workload on PrismOS needs its address (or the docker
  VM's MAC and address, with a static network) allowed before those three cameras connect;
  the Reolink doorbell and porch cameras on the main LAN connect from anywhere. Tagging the
  VM's interface with VLAN 3 (2026-11-06) put it on 10.20.50.0/24, where DNS and UDP
  work but TCP to every other subnet (the cameras, the MQTT broker) times out, from the
  VM and from a test interface on the host alike; the VM is back on the untagged LAN.

## Remaining gates before Frigate can ship

The initial compatibility target is upstream
[Frigate v0.16.2](https://github.com/blakeblackshear/frigate/tree/v0.16.2), whose
[requirements](https://github.com/blakeblackshear/frigate/blob/v0.16.2/docker/main/requirements-wheels.txt)
include CPython 3.11 native extensions (NumPy, OpenCV, inference runtimes and pyzmq).
This version is a bounded porting baseline, not a claim that it is the latest release.

1. Extend the passing CPython/glibc, threads, native-extension and multiprocessing checks
   to the complete Frigate extension set and its actual camera workload.
2. Qualify shared-memory resource limits and load with real camera frames. Complete
   mapped truncation/SIGBUS and writable ordinary-file shared mappings if dependencies require them.
3. Extend the Unix-domain IPC qualification to Frigate's remaining messaging patterns
   and sustained camera load. Qualify DNS and outgoing networking under load; IPv4 TCP
   and UDP sockets exist (IPv6 does not).
4. Assemble and license-track the Python dependency closure, FFmpeg/ffprobe, go2rtc,
   Frigate's application/UI and its web frontend. Supervise their lifecycle and signal
   shutdown in a native launcher; do not assume Docker/s6 exists on PrismOS. Check package
   transfer/allocation limits: pkgd's current HTTP body cap is 16 MiB, below a full runtime.
5. Complete the [mandatory GPU gates](frigate-gpu.md), then prove the camera pipeline:
   validate configuration, play RTSP, record and read
   video, detect objects, use the authenticated UI, stop/restart and retain configuration
   and recordings after reboot. Both FFmpeg and the detector must use the GPU. CPU probes
   remain compatibility regressions and do not qualify the shipping package.
6. Install/update/remove the qualified package; verify no default installation, restart
   recovery and that `svc:frigate` cannot read unrelated private store files.

The upstream [entry point](https://github.com/blakeblackshear/frigate/blob/v0.16.2/frigate/__main__.py)
provides `python -m frigate --validate-config` as an early application acceptance check.
Passing this check alone is insufficient to claim a working NVR.

## Start-up on piper and unreachable cameras (2026-11-06, late)

With the S5/S6 kernel the node no longer stalls, leaks or hangs under Frigate, and its
camera processors start seconds apart. What kept the API from coming up was netd: a
TCP connect to a host that never answers (the three Amcrest cameras on the VLAN piper
cannot reach) stayed in SYN-SENT for ever, so Frigate's probe of such a camera (an
ffprobe child whose output the main thread reads) never returned and the start-up loop
never reached the remaining cameras. netd now gives every connect a 30 s timeout (the
timeout applies to data in flight only once a connection is up, so idle connections are
untouched); the probe then fails like it does on Linux and Frigate moves on.

With the connect timeout in place the three unreachable cameras cost about 40 s each
and the start-up moved on, and the next thing it waited on was the probe of a reachable
camera: its receive buffer sat full (131,072 bytes) while the reader slept. netd told a
socket's subscriber about readiness changes only, and remembered the last readiness
only when it polled; a reader that drained the buffer and parked just before more data
arrived saw no edge and was woken by linuxd's one-second safety pass alone. Since the
targeted wake-ups (SMP S5), that pass is all a socket reader gets without netd's
signal, so camera streams crawled. netd now refreshes the remembered readiness as each
receive or send leaves it, so the next change is an edge.

## A write fault answered for ever, and a lock that let go (2026-11-08 to 2026-11-12)

Soak 37 on piper showed Frigate's main process at 100 % of a CPU on one write fault:
134 million faults at the same address, each answered "the mapping permits it: run
again". The API never came up (nginx :5000 answered 500, FastAPI on :5001 never
listened). A new kernel call, `MemQuery`, reports what a process's page tables hold at
an address; with it linuxd compares its record with the tables when such a fault comes
back. Soak 38 confirmed the mismatch: the record said private and writable, the tables
held another frame read-only. Mapping the record's frame again (the first reaction)
was wrong: in soak 40 Frigate then failed with `'dict' object is not callable` and a
general protection fault, because the process had been reading the page the tables
held all along. The comparison now stays a detector: when the tables and the record
disagree, the program gets SIGSEGV and the console says so ("its memory is not what
linuxd's record says"); a soak that prints it has failed.

Two causes turned up. The first was in the kernel: `prune_tables` freed a page table as
soon as its entries were clear, while another CPU could still cache it (after the
unmap's shootdown, or because another unmap in the same table had not been shot down
yet), and walked its frame after reuse. Emptied tables are now detached under the lock,
every CPU flushes (the current one too, for linuxd's own mirror), and only then are
they freed; blocks with lazily unmapped entries keep their tables, and pruning waits
while any unmap is between clearing its entries and its shootdown. A kernel map that
meets a mapped page now takes back what it mapped and names the page, and linuxd names
every failed unmap of a process's pages.

The second, and the one Frigate hit, was in linuxd. `TaskCell::try_lock` built its
guard with `bool::then_some`, which evaluates the guard even when the compare-exchange
fails; the guard was dropped at once and its drop cleared the lock its real holder
still had. The event thread tries busy tasks constantly, so a fork of Frigate's large
main process lost its lock part way, and a page fault of the same process ran
copy-on-write in the middle of fork's write-protect pass. The record then said
writable (or named a child's frame) while the tables kept fork's read-only page. The
way there: a per-process ring of page-table operations with physical addresses, a
per-mapping "last operation", an entry guard on each memory map ("the task lock let two
in") and a frame allocator check for a frame freed twice from any CPU's cache.

`python-probe -S -B /forkchurn.py` (in `test_linux_loader.py --python`) is the
regression: worker threads map, fill, check and unmap 2-4 MiB regions while the main
thread forks children that check and rewrite an inherited 8 MiB buffer. Before the fix
it breached the lock in 5 of 8 runs at 8 CPUs under QEMU and failed 3; after it, 8 of
8 were clean. The loader test fails on either diagnostic line.

A review of the memory paths after the fix found more ways for memory to go wrong
without a trace, fixed in their own commits: `mem::unmap_from` called `MemUnmap` with
three arguments, so its lazy flag was whatever `r10` held and an unmap meant to wait for
every CPU sometimes did not; a shootdown skipped the calling CPU; an `mmap` address hint
replaced live memory at that address (it was handled like `MAP_FIXED`);
`break_cow_range` skipped the rest of a chunk that `break_cow` had halved, so linuxd
wrote through its mirror into a frame still shared with another process; a failed
copy-on-write map left the process unmapped; a reply built in the IPC buffer was
overwritten by the store calls of a teardown run before it was sent (a fork could
return the store's answer instead of the child's pid); a resume of a thread whose
REPLY_PARK had not been sent yet was refused ("resume failed: Busy") or let the late
reply park the thread's next call for good (the kernel now keeps such a resume until
the supervisor's reply); a fork-type `clone` ignored its stack, TLS and tid arguments
(glibc's fork asks for the child's tid in its thread block); a handler that locked a
task after its teardown went on with capability slots that may already name another
task's objects.

The diagnostic start script used for the piper soaks (`faulthandler.dump_traceback_later`
every minute, stacks into `/config/logs/stacks-<pid>.log`) crashed Frigate itself in
soaks 43 and 44: the watchdog thread walks every thread's frames without the GIL, and
both crash addresses (`0x445ca0`, `0x461187` in Debian's python3.11) are in that walk.
Soaks start Frigate with its manifest arguments again.

`clone` with `CLONE_VM` but without `CLONE_THREAD` (posix_spawn's vfork) is still a
copy-on-write fork here; a child that writes its exec error into the parent's memory
is not seen by the parent. `madvise` is still a no-op returning success, so
`MADV_DONTNEED` does not zero pages.

## The API behind a held task table (2026-11-12 to 2026-11-13)

Once the memory fixes were in, Frigate's main process stayed up and logged "Starting
FastAPI app", but nginx answered 500 for every API call. Two things stood between them.
netd left a listener's backlog socket Closed for good when its connection was reset
before the program accepted it (nginx giving up on a slow `/auth` subrequest); after
eight of those FastAPI's port refused every connection. Such sockets now listen again,
and an aborted socket stays until its reset has actually been sent. With that,
`/api/version` answered for the first time (soak 49, after 18 s).

The rest of the time went to linuxd's task table. The event thread, which wakes every
parked Linux thread, reported waiting up to 47 s for the table in one pass (soak 51).
Every holder of the table's write lock that then waited for a task's own lock let one
task's slow call (a 3 s poll, a store read) stop every other Linux syscall: creating a
thread, `kill`/`tgkill` (which locked every task to compare pids), a process's end
(which did the same to find its children and parent) and the `/proc` rebuild (which
locked every process of the principal and rebuilt all their entries, descriptors
included, on each open under `/proc`; Frigate's psutil and its ffmpeg children open them
by the hundred). A new thread is now made under its own task's lock; pid, owner and
parent pid live in the task's cell and are matched without locking; `/proc` is rebuilt
under a shared hold, for the one process a path names (or only the machine's files),
and a full rebuild for a listing of `/proc` at most once a second unless a process came
or went. linuxd's event and serve threads also run above the programs they serve.

Soak 53 reached the first camera frames: porch at 1.0 fps and doorbell at 0.4 fps
processed by Frigate, the ONNX detector at 72 ms per inference, `/api/version` in 16-26 s.
`latest.jpg` and the recordings summary still timed out in nginx.

Soak 54 (build dfba9e5, the scoped `/proc` rebuild) reached the camera milestone: nine
minutes after start `/api/version` answered in 0.2-0.6 s and `/api/stats` in 0.3 s, the
doorbell and porch ran at their configured 5 fps, `/api/porch/latest.jpg` returned a
91 KB JPEG, and the porch had recorded segments on the store (15 s and 12.5 s, about
1.25 MB each; one served as a 556 KB MP4 clip). The event thread waited 10-77 ms per 30 s
for the table instead of tens of seconds. Still open: occasional replies after ~35 s
(and 77 s for the clip), the doorbell's recordings, MQTT disconnects, and the three
Amcrest cameras, which piper cannot reach (house firewall).

## Cameras that stay up (2026-11-13)

Three more faults sat between the first frames and steady recording. netd kept the 30 s
connect timeout on established connections, and smoltcp aborts a connection whose peer
has been quiet that long as soon as there is something to send: Frigate's MQTT link
died every 30-60 s. The timeout is now cleared once a connection is up; a close with
unread bytes resets the connection and a close the peer never finishes is aborted after a
minute, as on Linux (half-closed camera connections of killed ffmpegs had piled up in
FIN-WAIT-2). And a blocking TCP write returned EAGAIN whenever netd's send buffer was
full; Python's `sendall` raised and FFmpeg's RTSP client gave up. A 3 MiB loopback
stream, read back byte for byte with mixed read sizes, is the regression.

Soaks 56-60 also wedged with every CPU in linuxd's own serve threads: a priority boost
for linuxd's threads (d1d6178) let a busy linuxd starve the programs it serves and the
console. It is undone (9e19c43); the kernel now names, every 10 s while every CPU runs a
program, what each CPU runs, which is how it was found.

Soak 62 (build c1509ea) ran both Reolinks at 5 fps with recordings on both for about 20
minutes, the API answering in 0.2-2 s. After that the node is CPU-bound: linuxd's serve
threads hold most CPUs serving the programs' calls and the camera rate falls to ~3 fps
with the API answering intermittently. linuxd's cost per call is the next target.

## Wake-ups by name, a thread budget, and frames that wait for a thread (2026-11-13)

Soak 63 showed what made soak 62 CPU-bound: each wake-up re-checked every parked thread of
the task, 30 threads with a hundred epoll items in Frigate's main process, 8-12 s of the
event thread's 30 s. A wake-up now names what changed (a pipe, a socket pair, an eventfd,
the network) and only the threads waiting on it are re-checked; a deadline re-checks only
the threads whose deadline came (e27cc7c, dcf715b). The once-a-second full pass stays as a
safety net and names any thread only it woke. Its first reports found two holes (e433919):
netd's network signal drained the list of tasks parked on sockets, losing a task whose
lock was busy at that moment, and a task's own kicks beyond four re-check rounds were
dropped after the object's waiter list was taken. Soak 66 (two Reolinks): the event thread
attends 4.7 s per 30 s instead of 11-15, a full pass takes 10-18 ms instead of 90-155, and
two hours passed without the decay.

Recordings still failed. A test that reads a long offset-stamped stream from the PC through
virtio-net, smoltcp, netd and linuxd the way FFmpeg reads a camera (1- and 4-byte reads,
poll, keep-alives on the same socket, reader stalls) gets 24 and 64 MiB byte-exact
(`stream.py`, regression case 31), so the network path is not at fault. netd now reports
stalls of RTSP connections (port 554) as they happen (3fe4322): on Frigate's Reolink
streams the receive buffer stayed **full** for 10-73 s at a time, the camera sending and
FFmpeg not reading. FFmpeg sat in `write()` on the pipe that carries raw frames to
Frigate's capture process, and that process waited for its wake-up. The quick stress case
`framepipe` (`test_linux_loader.py --stress`: eight camera-shaped process pairs passing
460 KB frames through pipes under unrelated load) fails the same way in 40 s, and
linuxd's summary says why: the wake-ups are not lost, they **wait up to 2.2 s for the
event thread**, which competes for the busy CPUs like any other thread. Removing that
thread from the path is the first stage of the rebuild in
`docs/proposals/2026-11-13-linuxd-waiting-core.md`.

Two other faults surfaced on the way:

- Frigate's recording maintainer failed with "can't start new thread" after 18-20 minutes
  (soaks 67, 68). A process's thread index came from a counter that never went back, so a
  process could create 256 threads in its life; indices are reused now, the old IPC page
  shot down before the new one is mapped, and linuxd's own cap of 64 threads per process
  is 240 (44410af). The wake-up fixture creates 400 threads in a row and 100 at once; the
  old code fails at "thread 226 of 400".
- A parked thread checked from another task's call (a signal's check from the sender)
  registered the sender on the object's waiter list (84848d9).

With the gateway rule for the workload's MAC (02:75:ff:93:25:87, 10.20.25.169), the
Amcrest cameras on 10.20.125.0/24 connect (soak 67). Five cameras raise the event
thread's attending time to 11.5-14.5 s per 30 s; that is a performance item for after the
rebuild.

Still open: Frigate's own logging and watchdog stopped at 14:00 in soak 66 while its
processes kept running (not yet looked at).

## Two networks: the LAN and the camera VLAN (2026-11-13)

The Reolinks and MQTT are on the LAN, 10.20.25.0/24 (VLAN 2, the VM's untagged network);
the Amcrests are on 10.20.125.0/24, VLAN 5, which piper delivers tagged to VM 135. Frigate
and frigate-live-check now list two networks instead of `network = "dhcp"`
(docs/proposals/2026-11-13-vlan-networks.md, V5): `lan` by DHCP first, so the workload
keeps its MAC, its lease and the default route, then `cameras` by DHCP. Each has its own
interface and MAC (the second is kept in the row as `mac.cameras`); linuxd sends a
connection to 10.20.125.x through the camera VLAN and everything else (the Reolinks, MQTT,
DNS, the internet) through the LAN. A DHCP network counts as the default route before its
lease arrives, so a camera lease that comes first never takes the default. Port 5000
listens on the LAN (the first network) as before.

Once per machine, before Frigate starts:

```
net define cameras vlan 5
policy allow use network:cameras to svc:frigate
policy allow use network:cameras to svc:frigate-live-check
```

Without the grant the workload does not start, and the refusal is in `user audit`. A
workload with two networks restarts on failover instead of moving live (Frigate is not
movable anyway).

## Store calls off the serve threads, the load limit, and the camera VLAN (2026-11-13, evening)

The frame-pipe stall was not one bug. The waker now runs the calls it wakes (S0 of
`docs/proposals/2026-11-13-linuxd-waiting-core.md`, 62b71e1), a busy task's wake-ups go to
a mailbox its next call runs (d00fed1), and the mailbox also runs after faults, interrupts
and the event thread's attend. `/dev/stdin` and `/proc/self/fd/N` open what the descriptor
refers to (a92eb7f): Frigate's ffmpegs reading `-i /dev/stdin` got the console, whose read
answers EAGAIN, and retried it 130 times a second for ever.

Store calls held both the program's lock and the per-CPU serve thread (casd serves one
request at a time; a path resolve took up to 2.86 s): every thread of the process, and every
Linux thread on that CPU, waited. Store-file reads, writes, fsync and opens now park the
calling thread and run on one of two store workers, which complete the call under the task
lock and resume the thread (S3, 24beec5). File positions are reserved per call, O_APPEND is
placed by the store, a store wait is not interrupted (its signal is delivered at completion,
which also mended a signal to a thread in a long write being lost). The C stress cases
`slowstore`, `storerace` and `sigwrite` (`test_linux_loader.py --stress`) cover it.

Five cameras still overload the node: the Reolink ffmpeg made 172,424 `recvfrom` calls in
30 s (RTSP over TCP reads each RTP packet in pieces, every call through linuxd), and with
every CPU busy it fell behind; the camera dropped data (soak 72: 75 buffer-full stalls, the
worst 68 s; porch 0 fps; the API at 6.7 s). With the three Amcrests disabled for a test
(soak 73, config restored byte for byte afterwards) both Reolinks held 5 fps for 25 minutes,
the API answered in 0.1-1.7 s, porch recorded throughout, and doorbell's recording was
restarted 4 times: casd spent 25.7 s of work on one write request (8.8 s on a delete), and
doorbell's record ffmpeg, writing a segment, read nothing from its camera for 20 s. casd's
write latency is the next functional item; the per-call cost of small socket reads (five
cameras on 8 vCPUs) the next performance item. linuxd's deadlines still wait for its event
thread on busy CPUs (the `mixed` stress case: 352-937 ms late); serving them from the serve
threads does not help (they wait their turn too), so it needs either the kernel to enforce
the timeout or linuxd's spinlocks made blocking so its threads can run above the programs.

Frigate now has two networks (1ee7318): `lan` (VLAN 2, the VM's untagged network; it kept
MAC 02:75:ff:93:25:87 and 10.20.25.169) and `cameras` (VLAN 5, tagged; MAC
02:50:40:09:19:2b, DHCP 10.20.125.217), after `net define cameras vlan 5` and `policy allow
use network:cameras to svc:frigate-live-check` (and `svc:frigate`). The Amcrests (garage,
door, deck) connect over `cameras`; the Reolinks, MQTT, DNS and port 5000 stay on `lan`
(`net` lists every connection with its peer, 8c87f3f).

## The store under recording load (2026-11-13, night)

S3 deferred fsync answered 4095 instead of being parked (403ab21): SQLite failed with
SQLITE_IOERR_FSYNC once in each of soaks 74 and 75. A read-only check run as the workload
(`run frigate-live-check -B /db-check.py` with Frigate stopped; `db-check.py` opens the
database with `mode=ro`) found it intact: quick_check and integrity_check ok, 40 recordings,
12 previews. (`run <workload> <args>` also sets the workload's desired arguments: put them
back with `run frigate-live-check -B /app-probe.py live`.) The C stress case `storecalls`
now checks every deferred store call's result and errno; it also found a write-only
descriptor's read returning the file and fsync of a pipe answering 0 (1980f4c).

casd times every request by phase and prints any over a second (fd17890), and
`prism-casfs/tests/recording.rs` runs Frigate's recording pattern on an in-memory pool:
there the worst request is 15 ms, so the store's logic is not slow. On piper the time went
to the device and to the cleaner: blkd keeps one request in flight (2.5-13 MB/s writes,
about 40 ms per metadata write, at times 2 s per small write on the host's side), and the
segment cleaner, run on every tick with nothing dirty, moved 12-16 MB in 1-2 s tick after
tick while every request waited behind it (casd has one thread). It now runs while clients
are quiet, 2 MiB at a time (05c1474), and by space pressure while busy (cdb8867: 2-16 MiB a
tick below a quarter free, and a free segment made from dead data before a write when none
is left): an NVR never leaves casd quiet, and deleted recordings leave segments part-live
(shared with clips and the database) that only the cleaner gives back. `recording_never_fills`
writes six times a small pool's capacity with no idle gaps: with the pressure path it never
runs out, without it writes fail with NoSpace. Soak 77: slow store requests fell from 64 in
5 minutes to 21 in 25, the pool grew from 2.2 to 4.4 GiB (about 1.4 MB/s for five cameras),
and the Reolink recording restarts that remain are reader throughput (porch's buffer full for
3-15 s while ffmpeg read flat out), not the store. `store info` prints the reclaimable dead
data (2bdef15). Write-behind for recordings and several requests in flight in blkd are the
performance items that would hide the device's latency from writers.

## Where the cameras' CPU went (2026-11-13, branch perf-cameras)

The Reolinks send 20 frames a second (doorbell sub stream 640x480 H.264, porch sub stream
1920x576 H.264; main streams 2560x1920 H.264 and 5120x1552 HEVC); the 5 fps Frigate reports
is its configured `detect.fps`. What kept the node from more was CPU, and not where it was
expected. Measured with the kernel's profiler (`top prof start`, `top prof stop`: tick
samples per process, thread and code address, time per kind of kernel entry, service time
per Linux syscall) around the cases of `tools/bench_cameras.py`, which boots the Frigate
probe volume under WHPX (guest code at the host's speed; 8 CPUs) and runs
`tools/fixtures/camera-bench.py` one stage at a time:

| Stage | Before | After | What changed |
| --- | --- | --- | --- |
| One RTSP-shaped stream, unpaced | 368-446 us per packet, 3-3.6 MiB/s | 33-48 us, 28-40 MiB/s | one netd call per batch of packets |
| Five streams of 400 packets/s | 1.15 CPUs (linuxd 0.70, netd 0.38) | 0.50 CPUs (linuxd 0.12, netd 0.34) | the same |
| ONNX detector, Frigate's default session | 104-118 ms per inference, one thread | 18 ms, eight threads | `/proc/cpuinfo`, wake-ups on idle CPUs |
| Frigate's detect command, porch clip, unpaced | 554-593 frames/s | 659-694 frames/s | wake-ups on idle CPUs |
| Five cameras decoded, scaled and piped at 5 and at 20 fps | 2-3 % of the machine | the same | nothing: never the limit |

- **Socket reads.** FFmpeg reads RTSP as poll, 4 header bytes, poll, the packet. Each poll
  asked netd for readiness and each read took at most 936 bytes: five round trips per
  packet, each one a trip of linuxd's serve thread to netd's CPU and back (two IPIs). A
  read or a read-only poll now takes all netd holds in one `TCP_RECV_FRAME` (which also
  returns the readiness); later reads and polls are served from linuxd's read-ahead buffer.
- **The detector ran on one thread.** ONNX Runtime starts a thread per core, and counts
  cores through the cpuinfo library, which groups processors by the `apicid` lines of
  `/proc/cpuinfo`. There were none, so every processor was core 0. The file now reads as
  Linux writes it (CPUID's vendor, model and flags; core id and APIC id per processor).
- **Woken threads waited behind their waker.** A futex wake or a finished parked call
  queued the thread on its home CPU, usually the waker's, until an idle CPU's tick stole
  it. A Linux thread whose home is busy now goes to an idle CPU; priorities are unchanged.
  `sched_yield` is answered by the kernel.

Not changed, and measured: decoding the sub streams and passing 460 KB frames through
pipes cost a few percent of the machine at 20 fps for five cameras. Still open: a
console write takes about 54 ms (a `memmove` in the console service); netd maps and unmaps
the caller's frame on every bulk receive; each netd call still moves the calling thread to
netd's CPU; AVX state is not kept across thread switches (irrelevant on piper's X5650,
worth 2-3x for the detector on newer CPUs); the GPU gates of docs/frigate-gpu.md. These
numbers are from WHPX on a Ryzen 9950X3D, where an IPI costs more than under KVM: the
ratios need a VM 135 soak to confirm.

## On VM 135 after perf-cameras: the heap, the table, vfork (2026-11-14)

Soaks 80-83 on VM 135 (8 vCPUs of piper's Xeon X5650, 12 GiB), five cameras over the VLAN:

- **The heap.** With socket reads batched (perf-cameras) the read-ahead path allocated on
  every poll and recvfrom (about 22,000 of each a second), and linuxd's heap was one
  spin-locked first-fit list: a quarter of the node's samples were in it, getpid averaged
  6 ms (soak 80). Fixed without allocations on that path (198bb3b, 9a1901a: per-connection
  buffers allocated once, 16 bulk frames of 64 KiB; netd maps nothing for an empty
  receive, abaa1e2). linuxd went from 42% to 19% of the machine (soak 81).
- **The process table.** Every Linux call had the same worst time (about 1.68 s) because
  every call takes linuxd's table briefly, and the table prefers writers. An exiting
  child's `finish` held the table for writing while it waited for its busy parent's lock
  (782 ms in soak 83), and a /proc refresh walked every task under the read lock (up to
  1.38 s). Fixes: a child's end goes to a busy parent's mailbox; the /proc view is built
  from cells taken under a short read hold. The 30 s summary prints the table's holds
  ("the table in 30 s").
- **vfork.** About three quarters of linuxd's map and unmap calls (soak 83: fork 46-54k,
  teardown 23-27k, munmap 25-31k per 30 s) are vfork and clone(CLONE_VM) children copied
  as full forks and thrown away at their exec. Real vfork semantics are the next change
  (docs/proposals/2026-11-13-linuxd-waiting-core.md).
- **Futex.** No futex call reaches linuxd under this load ("futex calls passed on by the
  kernel in 30 s"); the profiler's "linux syscall 202 (to its supervisor)" line counts
  the kernel's own.
- **casd.** With more of each camera stream arriving, recording writes are real: commit
  "materialize" averages 1.2 s per slow request (soak 81), casd 57-87% busy.

Open items:

- Soak 82 did not boot: authd never printed its accounts and the shell never started
  (linuxd and procd up). Serial log `out/serial-soak82-full.log`. Once; the same build plus
  one commit booted normally. A second occurrence makes it a bug to chase.
- linuxd hangs in the `mixed` stress case about 1 run in 10 (WHPX, 8 CPUs): its event
  thread stops printing, the guest and casd go on, no CPU reset. `PRISM_TEST_HANG_PROFILE=1`
  profiles a case that never finishes before QEMU is stopped.
- linuxd sometimes never comes up: it starts, and its main thread never sees all eight
  per-CPU serve threads make their endpoints ("linuxd: up" never printed; the shell then
  hangs in the soak script's `top`). Soaks 82 and 85, 2 of 6 boots since perf-cameras
  (kernel: woken and new threads placed on idle CPUs), none before. Logs
  `out/serial-soak82-full.log`, `out/serial-soak85-noboot.log`.
- linuxd's small-block slabs are never given back: 68 MiB kept after an hour of Frigate
  (soak 84; casd 4 MiB). With the allocator's authors: return fully free slabs, or a cap
  per size.
- `timers` fails after `framepipe` in the same boot with and without the small-block
  allocator (deadlines 128-355 ms against 200; 5 of 6 runs): deadlines are still the
  event thread's (S2 of the waiting-core proposal).
  test_linux_loader.py lists it in KNOWN_FAILURES (2026-11-14): its figure is printed as a
  known failure and the stress sequence goes on, instead of stopping every run before the
  cases after it; `mixed`, judged by the same deadlines, is listed with it. Remove both when
  S2 lands.
- The API waits on store calls made under its process's lock: newfstatat, fstat, lseek,
  unlink on store paths take 270-530 ms each with casd 85-90% busy, and the process's
  other threads (the API's) wait behind them. S3 made store open, read, write and fsync
  unlocked; the stat family, unlink, rename and lseek of store files are next.
- linuxd's BLAKE3 in soak 84's first report was a symbolisation of the wrong build (the
  binary was rebuilt after the deploy): profile against the deployed commit's build.
- Frigate's camera watchdog does not catch an exception from restarting the detect
  ffmpeg: an OSError there (exec refused with ENOMEM, as linuxd now answers when memory
  is short, 28a5bce) ends the watchdog thread, and the camera stays down. Linux behaves
  the same; the cure is enough memory (one copy of each program image, 61a5e26). Its
  capture loop also refreshes the "last frame" time on every failed read, so the
  watchdog's 20 s no-frames check never fires while it spins; it leaves only when
  `poll()` says the ffmpeg ended.
- A native service's failed allocation aborts it ("memory allocation of N bytes failed"):
  a Linux program with 8,000 mappings and 40 forked copies of them exhausted the 1 GiB
  test VM and linuxd stopped with it.

## Open items (2026-11-14)

- **Two machines sharing a pool key join silently.** VM 136, built from VM 135's
  instructions with the same dev pool key, joined VM 135's machine across hosts on the LAN
  within seconds of booting (`fabric: node prism-ca00 joined`): VM 135's casd backed up its
  15 `backup` records to it (policy, principals, the gate's signing key, workload and
  placement rows, the cameras network) and kept three of VM 136's records as backup copies.
  Whether a join should need explicit admission (a node seen for the first time held until an
  admin admits it) is a design question for the proposal; until then a clone must get its
  own key (docs/vm135-setup.md).
- **Port 8971 serves plain HTTP.** launch.py writes `listen 8971 ssl` only when
  /etc/letsencrypt/live/frigate has a certificate; the workload has none and the runtime has
  no openssl to make Frigate's self-signed one, so a TLS client on 8971 fails (curl exit 35).
  A certificate for the workload (store-mounted, or made at start without openssl) fixes it.
- **Shared memory outlived Frigate (fixed 2026-11-14).** /tmp/cache in memory (5033a8f)
  and /dev/shm kept their files after Frigate ended: a restarted Frigate found the last
  instance's full cache (ENOSPC at start, a crash loop) and 7.2 GiB of old frames in
  /dev/shm. Names now go with the program instance, and /dev/shm is a memory mount with a
  size (2 GiB in Frigate's manifests; Frigate sizes its frame count from it). Soaks from 97
  on ran with /tmp/cache in memory; every run after the first in one boot (soaks 98-102,
  the 16:43 and 17:38 checks) started with the earlier instances' cache and frames still
  held: their free-memory figures, cache use and snapshots are not representative.

