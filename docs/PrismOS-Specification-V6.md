# PrismOS Architecture Specification (V6)

V6 supersedes V5 (kept at `docs/history/Specification-V5.md`). It keeps the V5 vision and
closes the gaps that blocked implementation. Every change from V5 is listed in Appendix A, and
every decision that was open is written down as an ADR in Section 9 so that code and document
stay in step.

The repository is a Cargo workspace of small projects (Section 8). Each project maps to a
component named in this document.

---

## 1. Vision and Core Principles

PrismOS is a capability-based microkernel operating system for secure, low-latency, distributed
AI computing workloads.

- **Zero-trust microkernel.** Drivers, protocol stacks, file systems and compatibility layers
  run as isolated user-space services. The kernel (`PrismCore`) only schedules, maps memory,
  routes interrupts and moves capabilities and messages.
- **Deterministic native performance.** High-bandwidth devices (GPUs, NPUs, RDMA NICs) are
  delegated directly to user-space processes through IOMMU-backed Direct Assignment
  Capabilities, with no kernel on the data path.
- **Supply-chain and exploit resistance.** No mutable library paths or dynamic linking. Every
  executable unit is an immutable, content-addressed object pinned by hash in a signed
  manifest. Shared components run in their own address spaces and talk over IPC.
- **Native distributed AI acceleration.** Primitives for tensor partitioning, remote page
  migration and zero-copy IPC are planned as user-space services over kernel-provided shared
  memory and RDMA delegation.

---

## 2. System Requirements

### 2.1 Hardware Tiers

V5 stated a single minimum of x86_64-v4. That excludes the development host this project is
built and tested on (a Westmere Xeon without AVX), and nothing in the kernel needs vector
extensions. V6 defines a baseline the kernel must boot on, and optional features it detects at
runtime.

| Tier | Requirement |
| :--- | :--- |
| **Boot baseline (required)** | x86_64-v2 (SSE4.2, POPCNT, CMPXCHG16B), UEFI 2.x firmware with GOP, local xAPIC, HPET or TSC-deadline-less APIC timer, 512 MiB RAM. |
| **Detected at runtime (optional)** | x2APIC, 1 GiB pages, AVX/AVX2/AVX-512, TSC-deadline, invariant TSC, RDRAND. Services may require some of these and refuse to start without them. |
| **Required for hardware pass-through (Phase 2)** | VT-d / AMD-Vi / SMMUv3 IOMMU. Without an IOMMU, device drivers still run in user space but PrismCore refuses to grant DMA-capable device memory, so only polled or non-DMA devices work. |
| **Required for MicroVMs (Phase 3b)** | VT-x with EPT or AMD-V with NPT. Nested virtualization is sufficient (the Proxmox development host exposes it). |
| **Recommended production** | 64 GB+ ECC, PCIe Gen 5 accelerators with CXL 2.0/3.0, 100 GbE RoCEv2 or InfiniBand. |

AArch64 and RISC-V remain targets. The boot protocol and architecture layer are abstracted
(ADR-002) so adding them does not touch the kernel core.

### 2.2 Build Host

| Component | V6 requirement |
| :--- | :--- |
| Rust | Stable 1.98+ with the `x86_64-unknown-none` and `x86_64-unknown-uefi` targets and the `rust-src` and `llvm-tools` components. Nightly is not required: inline assembly, naked functions and `x86_64-unknown-none` are all stable. |
| Linker | `rust-lld` (ships with Rust). No system C toolchain is needed to build PrismOS itself. |
| Emulator | QEMU 8+ with OVMF for local testing. |
| Verification suite | Kani, Z3, F* are Phase 6 tooling and are not needed to build or boot. |

---

## 3. High-Level Architecture

```
+-----------------------------------------------------------------------------+
|                           User-space applications                           |
|  +----------------+  +---------------------+  +----------+  +------------+  |
|  | Native (ELF)   |  | WASM modules        |  | Ported   |  | Unmodified |  |
|  | PrismOS apps   |  | (via wasmd)         |  | POSIX    |  | Linux ELF  |  |
|  +-------+--------+  +----------+----------+  +----+-----+  +-----+------+  |
|          | syscalls/IPC         | IPC               | prism-libc    | linux-abi |
+----------|----------------------|-------------------|---------------|---------+
|                              PrismOS services (user space)                    |
|  +---------+ +--------+ +------+ +------+ +------+ +-------+ +--------------+ |
|  | console | | netd   | | blkd | | casd | | wasmd| | linuxd| | vmmd (later) | |
|  | serial, | |smoltcp,| |virtio| | CAS  | |wasmi | | Linux | | MicroVMs via | |
|  | fb, kbd | |virtio- | |-blk  | | store| |      | | ABI   | | VCpu objects | |
|  +---------+ |net     | +------+ +------+ +------+ +-------+ +--------------+ |
|              +--------+                                                       |
+-------------------------------------------------------------------------------+
|                          PrismCore kernel (ring 0)                             |
|   [ Capability tables ]  [ IPC endpoints ]  [ Address spaces ]  [ Scheduler ] |
|   [ Interrupt routing ]  [ Frame allocator ]  [ Syscall ABI ]  [ Boot glue ]  |
+-------------------------------------------------------------------------------+
|                                  Hardware                                     |
|      [ CPUs ]    [ RAM / CXL ]    [ NPUs / GPUs ]    [ NICs ]    [ Storage ]  |
+-------------------------------------------------------------------------------+
```

The kernel has no file system, no network stack, no console driver beyond a debug serial
writer that is compiled out of release builds, and no knowledge of ELF beyond loading the
single root process from the boot ramdisk.

### 3.1 PrismCore Object Model

V5 called the kernel "capability-based" without naming any kernel object. V6 fixes the object
set so that user-space code can be written against it. The model is deliberately close to seL4
but merges the address space and capability table into a `Process` object to keep the first
implementation small.

| Object | Purpose | Operations |
| :--- | :--- | :--- |
| `Process` | Owns one address space (page-table root), one capability table (CSpace) and a set of threads. | `create`, `destroy`, `map`, `unmap`, `cap_*` |
| `Thread` | Execution context within a Process. Has priority, time slice, a user stack and an IPC buffer page. | `create`, `start`, `exit`, `yield`, `set_priority` |
| `MemoryPool` | A set of free physical frames from which `Frame` objects are carved. The root process receives one pool covering all free RAM. | `alloc_frames`, `split` |
| `Frame` | One or more contiguous physical pages (4 KiB or 2 MiB). Mappable into Processes with rights R/W/X. | `map`, `unmap` (via Process) |
| `DeviceMemory` | MMIO frames. Like `Frame` but uncacheable and never handed out as RAM. | `map` |
| `IoPort` | A range of x86 I/O ports. | `in8/16/32`, `out8/16/32` |
| `Endpoint` | Synchronous rendezvous IPC. Messages carry up to 60 words plus up to 4 capabilities. Receivers see the sender's badge. | `send`, `recv`, `call`, `reply`, `reply_recv` |
| `Notification` | Asynchronous 64-bit signal word. Used for interrupts and shared-ring doorbells. | `signal`, `wait`, `poll` |
| `Interrupt` | Binds one IRQ (GSI or MSI vector) to a Notification. | `bind`, `ack` |
| `VCpu` | (Phase 3b) A hardware-virtualized CPU context for MicroVMs. | `run`, `set_state` |

**Capabilities** are indices into a Process's capability table. Each slot holds an object
reference, a rights mask and a 64-bit badge. Capabilities can be copied, minted (copied with
reduced rights and/or a new badge) and deleted. Revocation of derived capabilities is a Phase 1
follow-up and is tracked by a derivation tree in the kernel. There is no ambient authority: a
process without a capability to an object cannot name it.

**Rights:** `READ`, `WRITE`, `EXEC` (frames); `SEND`, `RECV`, `GRANT` (endpoints,
notifications); `MAP` (frames into a process); `CONTROL` (process/thread management);
`DERIVE` (may mint or copy).

### 3.2 Syscall ABI

- Instruction `syscall`. Number in `rax`; arguments in `rdi, rsi, rdx, r10, r8, r9`; result in
  `rax` (negative values are error codes defined in `prism-abi`), second result in `rdx`.
- IPC payload lives in the thread's IPC buffer page (fixed virtual address per thread,
  layout defined in `prism-abi`): a header word (length, capability count, label), 60 data
  words, 4 capability slots.
- The full numbered list lives in `crates/prism-abi` and is the single source of truth for
  both kernel and user space. The document does not duplicate it.

### 3.3 Boot and the Root Process

1. UEFI firmware loads the bootloader from the EFI System Partition.
2. The bootloader (ADR-002) loads the PrismCore ELF and the boot ramdisk, builds a memory map,
   maps all physical memory at a fixed offset, sets up a framebuffer via GOP, and jumps into
   the kernel with a `BootInfo` structure.
3. PrismCore initialises the CPU (GDT, IDT, TSS, paging, APIC, timer), the frame allocator and
   the kernel heap, then creates the **root process** from `/init` in the ramdisk.
4. The root process receives capabilities to everything: the full `MemoryPool`, every
   `IoPort`, `DeviceMemory` for the framebuffer and all MMIO discovered through ACPI, the
   `Interrupt` control capability, and `Frame`s covering the ramdisk.
5. `init` starts `console`, then `shell`, and later `blkd`, `casd`, `netd`. Everything after
   step 3 is policy, lives in user space and can be replaced without touching the kernel.

### 3.4 Executable Formats

- **Native:** static ELF64 built for `x86_64-unknown-none`, linked by `rust-lld` against
  `prism-rt`. Loaded by `init` (and later `casd`), not by the kernel, except for `init` itself.
- **WASM:** WebAssembly modules are a second, portable executable format. `wasmd` hosts them
  with the `wasmi` interpreter and exposes a WASI-flavoured import set whose handles are
  PrismOS capabilities. WASM is the sandbox-within-a-process story for plugins and shared
  components (Section 5.4); it is not the kernel ABI.
- **Linux ELF:** unmodified static Linux x86_64 binaries run under `linuxd` (Section 4).

---

### 3.5 Cluster Model: Two Nodes, One Machine (Milestone 2)

PrismOS nodes that share a network form one machine. "One machine" means exactly this:

1. **One process namespace.** Every process has a cluster-wide id `<node>:<pid>`. `ps` on any
   terminal lists processes on every node; `kill` works on any of them from any terminal.
2. **One service namespace.** Services register names (`console`, `procd`, later `netd`,
   `casd`) with the fabric. A lookup returns a local capability: the real endpoint when the
   service is on this node, a *proxy endpoint* when it is elsewhere. Clients cannot tell.
3. **Processes run anywhere.** `run <program> [@node]` starts a program from the ramdisk on
   the named node, or on the least-loaded node when none is named. The program's output goes
   to the terminal that launched it, wherever it runs, because the console capability it
   receives is a proxy back to that terminal's console service.
4. **Every terminal is a terminal of the whole machine.** Each node's serial console and
   framebuffer runs its own shell session (as two ttys on one Unix machine do), and every
   session sees and controls the same global state.

What it does not mean, yet: no shared memory across nodes and no fault tolerance beyond
reporting a node as gone. Process migration is part of Milestone 2 (Section 3.6.1); the
remote memory tier is Phase 7.

#### Components

| Component | Node | Role |
| :--- | :--- | :--- |
| `netd` | each | virtio-net driver (modern PCI, MSI-X), smoltcp Ethernet/IPv4/UDP, DHCP client. Exposes a UDP socket service over IPC with shared-frame rings for payloads. |
| `fabricd` | each | Membership (UDP broadcast HELLO on port 7700 every 500 ms; node id derived from the MAC; three missed HELLOs = gone), a request/reply transport with ids and retries, remote endpoint proxies, and the cluster name service. With the cluster secret every datagram is sealed (see *Fabric encryption* below). |
| `procd` | each | Process table for this node: spawn from the ramdisk (moves out of `init`), exit tracking through kernel exit notifications, `kill` via `ProcDestroy`. Answers global queries by fanning out through `fabricd`. |
| `shell` | per terminal | Cluster-aware commands: `nodes`, `ps`, `run`, `kill`, plus the Milestone 1 set. |

#### Fabric encryption

When the hosts supply the cluster secret (the key file passed through QEMU fw_cfg
`opt/prism/pool-key`, the same one that encrypts the store, Section 5.7), init gives it to
fabricd first (`fabric::SET_KEY`, again after a fabricd restart) and every fabric datagram
travels as `PRSE | sender:u64 | boot:u64 | counter:u64 | ChaCha20-Poly1305(datagram) |
tag[16]` (`user/fabricd/src/seal.rs`), the 28-byte header authenticated as associated
data. The fabric key is derived from the secret; each sender boot has its own subkey (a
random boot nonce), so the counter never repeats under one key, even across reboots.
Receivers keep a 64-packet replay window per peer and refuse boots a peer has moved on
from. A keyed node drops datagrams in the clear and an unkeyed node drops sealed ones, so
only nodes holding the secret form one cluster, and fabricd sends nothing until init says
which it is (a node in setup mode stays silent until setup gives it the secret; a node with
an unencrypted pool and no secret talks in the clear). It is a pre-shared key: no
forward secrecy, and the key file reads recorded traffic. Captured on the piper host after
the 2026-11-01 deploy: 30 of 30 fabric datagrams `PRSE`, no node names readable.

#### Remote endpoints

A proxy endpoint is an ordinary kernel `Endpoint` whose receiver is a `fabricd` thread. A
`call` on it is serialised (label, data words, no capabilities) into a fabric request,
sent to the owning node, executed there by `fabricd` as a `call` on the real endpoint, and
the reply travels back. Capabilities do not cross nodes; the one exception is the console
proxy a remote-spawned program receives, which `fabricd` constructs by name. Message size is
bounded by the IPC buffer (480 bytes), which fits in one UDP datagram.

#### Kernel additions required

| Syscall | Why |
| :--- | :--- |
| `TimerSet(notification, ms, bits)` | smoltcp retransmits, HELLO heartbeats, request timeouts. One-shot, re-armed by the caller. |
| `DevMemCreate(irq_control, phys, frames)` | PCI BARs of the virtio-net device as `DeviceMemory`. |
| `IrqBindMsi(irq_control, notification, bits) -> (Interrupt, addr, data)` | MSI-X vectors for virtio queues; no I/O APIC routing tables to guess for PCI INTx. |
| `ProcDestroy(process)` | `kill`. Tears down threads, unmaps memory, drops the capability table. |
| `ProcSetExitNotification(process, notification, bits)` | `procd` learns when a process's last thread dies. |
| `ProcGetInfo(process)` | thread count and memory frames, for `ps`. |
| `SchedInfo(thread)` / `SchedSetClass(thread, class)` | local scheduler telemetry and latency class (Section 3.6). |
| `ProcFreeze`, `ProcExport`, `ProcImport`, `ThreadRestore` | process migration (Section 3.6.1), stage 2f. |

Nothing about the fabric lives in the kernel; it is all user-space services talking over
the Milestone 1 IPC. That is the point of the exercise: the microkernel should not need to
know that the machine spans two hosts.

#### Node identity and configuration

One image boots on both nodes. A node's id is its primary MAC; its name is `prism-<last two
MAC bytes>` until a `hostname <name>` command renames it (not persisted until `casd`
exists). IP addresses come from the house DHCP server through `netd`.

### 3.6 Placement and Scheduling

Scheduling in PrismOS is one responsibility carried out at two levels, and the two levels
share one vocabulary (resources, demand, latency) and one set of hints (the manifest,
Section 3.7).

| Level | Where | Decides | Sees |
| :--- | :--- | :--- | :--- |
| **Local scheduler** | PrismCore, per node | Which thread runs on which CPU, for how long; priority, latency class, affinity. | Per-thread CPU time, run-queue depth, IPC wait times, page-fault and interrupt counts. Exported through `SchedInfo`. |
| **Placement scheduler** | `fabricd`, cluster-wide | On which node each component of a program runs, and when to move one. | Every node's local telemetry, node capabilities (CPU model, memory, GPU, storage), the inter-node latency matrix, and the IPC traffic matrix between components. |

#### Unit of placement: the component

A program is one or more **components**. A component is a process (address space plus
threads) with a declared role and resource profile. Components of one program talk over
IPC, and IPC is location-transparent (Section 3.5), so the placement scheduler may put each
component on a different node. This is how a program is "split across both hosts":

- a `gpu` component placed on the node that owns the accelerator,
- a `compute` component placed on the node with the most free CPU,
- a `store` component placed next to the disk,

with the fabric proxying the IPC between them. A program with a single component is placed
as a whole.

**Memory follows the component.** A component's address space is on the node where it
runs. "Memory on one node, CPU on another" at page granularity is a **remote memory tier**:
frames backed by another node and faulted in over the network (and later CXL/RDMA). It costs
at least one network round trip per cold page, so it is never chosen automatically; a
manifest opts a component in. It is Phase 7 work and is listed here so that the placement
API carries the concept from day one.

**Devices are services.** A GPU, NIC or disk is driven by a service on the node that owns
it. A component that needs it either runs there (the scheduler's default when the manifest
declares the device as a `requires`) or talks to it through a proxy endpoint (when the
manifest marks the dependency `remote-ok`).

#### Demand and latency model

Each node publishes, every 250 ms, a telemetry record: per-CPU utilisation, run-queue
depth, free frames, per-process CPU time and resident frames, per-endpoint IPC rate and
mean wait, device queue depths. `fabricd` keeps a sliding window and derives:

- **demand** per component: CPU share, memory growth, IPC rate with each peer,
- **latency**: measured round-trip between every pair of nodes (piggy-backed on HELLO), and
  the observed IPC latency between every pair of communicating components,
- **pressure** per node: CPU saturation, memory headroom, interrupt load.

#### Placement decisions

At start (`run`), the scheduler scores every node for every component:

```
score(node, component) =
    fit(resources required vs node free)          hard constraint; infinite if unmet
  + affinity(component, peers already placed)     prefers nodes close to chatty peers
  + device_locality(required devices)             prefers the node owning them
  - pressure(node)                                avoids saturated nodes
```

and places components in order of their constraints (device-bound first). A manifest
`placement = "fixed"` or an explicit `run ... @node` bypasses scoring for that component.

At run time, every 2 s, the scheduler re-scores placed components whose manifest allows
movement. A component moves when its best node has scored better than its current node by
more than a hysteresis margin for three consecutive windows. Moving means **process
migration** (Section 3.6.1), which costs a pause proportional to resident memory; the
scheduler only moves when the modelled gain (IPC latency saved, CPU gained) exceeds that
cost within the component's declared horizon.

#### 3.6.1 Process migration

Migration is a kernel-assisted, fabric-driven operation:

1. `fabricd` on the source asks the kernel to `ProcFreeze` the component: all threads are
   stopped at a syscall boundary and their frames captured.
2. `ProcExport` yields the address-space layout (mappings and their rights), the contents of
   writable private frames, and every thread's register state. Read-only, executable pages
   are not copied: the destination reloads them from the same CAS object (or ramdisk file).
3. The destination `fabricd` creates the process, replays the layout, imports pages, and
   recreates threads with `ThreadRestore`.
4. Kernel objects do not travel. Endpoints and notifications the component held are
   re-established by name through the fabric; proxies on other nodes are repointed; in-flight
   calls are retried by the fabric transport. Components that hold device capabilities are
   not movable (the manifest cannot mark them movable; the loader rejects it).
5. The source process is destroyed. Total pause for a 32 MiB component on the house LAN is
   budgeted at under 100 ms; the budget is a tracked metric, not a promise.

#### 3.6.2 Inspection API

Everything the schedulers know and decide is observable, by the shell and by programs:

| Query | Answer |
| :--- | :--- |
| `placement.where(pid)` | node, placement reason (fixed / hint / auto score breakdown), time placed, moves so far |
| `placement.history(pid)` | each move: from, to, trigger metrics, pause duration |
| `placement.explain(program)` | what the scheduler would do for this manifest right now, without running it |
| `nodes.telemetry()` | the latest telemetry record of every node and the latency matrix |
| `sched.info(thread)` | the local scheduler's view: CPU time, wait time, priority, latency class |
| `placement.subscribe(pid)` | a notification signalled before and after the program is moved, so it can flush caches or re-resolve services |

The shell exposes these as `where <pid>`, `top`, `explain <program>`, `nodes`. Programs reach
them through the `placement` service name like any other service.

### 3.7 Application Manifest

Every program ships with a manifest, `<name>.manifest.toml` next to it in the ramdisk and,
from Phase 5a, inside its signed CAS object (V5's dependency manifest and this one are the
same file). The manifest describes what the program needs and how much freedom the
scheduler has. Absent manifest means one component, `placement = "auto"`, no requirements.

```toml
[program]
name = "infer"
version = "0.1.0"

[[component]]
name = "gpu"                 # the process this component runs as
binary = "infer-gpu"
requires = ["gpu:any"]       # devices this component must be co-located with
placement = "fixed"          # fixed | hint | auto
cpu = { min = 1, want = 2 }  # cores reserved / desired
memory = { min = "512MiB", max = "4GiB" }
latency_class = "realtime"   # realtime | interactive | batch

[[component]]
name = "compute"
binary = "infer-compute"
placement = "auto"
cpu = { min = 2, want = 8 }
memory = { min = "1GiB" }
movable = true               # may be migrated at run time
horizon = "60s"              # amortisation window for migration cost

[[component]]
name = "store"
binary = "infer-store"
requires = ["blk:any"]
placement = "hint"
prefer = ["host"]            # node names, tried first
remote_ok = ["blk:any"]      # may use the device through a proxy instead of co-location

[[link]]                     # IPC relationships the scheduler should keep tight
from = "compute"
to = "gpu"
latency = "200us"            # target one-way; the scheduler weighs affinity by this
bandwidth = "high"

[dependencies]               # V5 Section 5.4: pinned by digest from Phase 5a
libtensor = "blake3:8f434346648f6b96df89dda901c5176b10a6d83961dd..."
```

Rules:

- `fixed`: never moved; placement fails rather than violate `requires`/`prefer`.
- `hint`: start on a preferred node when it fits; may be moved only if `movable = true`.
- `auto`: scored placement; movable by default.
- `run <name> @node` overrides `prefer` for every component that is not `fixed` to a
  different node; it is an error for a `fixed` component bound elsewhere.
- A component that holds device capabilities is never movable, whatever the manifest says.
- `latency_class` maps onto the local scheduler's priority bands: `realtime` 12 to 15,
  `interactive` 6 to 11, `batch` 1 to 5. The kernel enforces that only `init`/`procd`
  may assign `realtime`.

## 4. Linux Compatibility Layer

V5 described "Linux Kernel Library (LKL) enclaves executing full Linux kernels in ring 3
MicroVMs". LKL is Linux built as a library that runs *inside* a host process; it is not a
virtualization mechanism and cannot run unmodified binaries by itself. V6 separates the three
things V5 conflated and orders them by cost.

### 4.1 Tier 1: Native POSIX (`prism-libc`)

A libc (musl-derived) whose syscalls are PrismOS IPC calls to `console`, `casd`, `netd`. For
software that is recompiled against PrismOS. No fork; `posix_spawn` only.

### 4.2 Tier 2: Linux ABI personality (`linuxd`)

The primary compatibility path, built in Milestone 4 (nginx). **Implemented 2026-10-31.**

**Isolation model: one `linuxd` per Linux program (decided 2026-11-12; not built yet).**
A Linux program must have the same boundary as a native one: its own service account, its
own capabilities and nothing ambient. The supervisor is therefore part of the program, not a
machine service. `procd` starts one `linuxd` instance for each Linux program it runs (a
workload, or a program a person starts), as the parent of that program's `FOREIGN_ABI`
processes, and that instance supervises that program and its `fork`/`clone` descendants and
nothing else. Each Linux program so has a Linux "kernel" of its own, and the PrismCore
kernel, not `linuxd`'s bookkeeping, keeps two Linux programs apart. The rules:

- **Identity.** The instance runs as the program's principal (`svc:nginx`, `svc:frigate`, or
  the person who started it). `procd` mints its store, fabric, network, share and GPU-buffer
  capabilities with that badge and without `DERIVE`, exactly as for a native program
  (Section 5.9). No instance holds an unbadged store or fabric capability, netd's substrate
  endpoint or gpud's privileged endpoint, and there is no `act_as`: an instance has one
  identity for its whole life. A singleton always runs as its own service principal, however
  it was started (`run <name> @node` included).
- **Policy.** `procd` checks `use service:net`, `use service:store`, `use service:share` and
  `use service:gpu-buffer` for a Linux program as it does for a native one, and grants a
  network endpoint only when the manifest declares a network or `net`.
- **Budgets.** The instance and every frame it maps into its processes are charged to the
  principal's `MemoryPool`; the principal's process limit counts its Linux processes and
  threads. One program cannot take memory or task slots from another.
- **Namespaces.** Pids, process groups, sessions, `/proc`, `/dev/shm`, Unix sockets, file
  locks and pipes are per instance. A signal can only name a process of the same program.
  Two Linux programs talk over the network (the internal network, Section 5.7) or the store,
  never through a shared supervisor.
- **Network.** A Linux workload may hold an internal interface for the connections it
  accepts (`accept = ["gate"]`) and a LAN interface for the connections it makes (Frigate's
  cameras); a web interface is reached through the gate, not on the LAN.
- **Supervision.** `procd` tracks the instance as the program's process: `ps`, `kill`,
  `stop`, exit tracking and migration address the instance, which reports and carries its
  own tree. An instance that dies takes its Linux processes with it and is restarted by the
  workload leader like any other workload.

Until this is built, the text below describes the first implementation: one `linuxd` service
per node supervising every Linux program, acting for each through capabilities it mints
itself. Its gaps against these rules are listed in Section 5.5. New Linux-personality work
is written for the per-program model (no new node-wide tables, no new use of `linuxd`'s
machine capabilities). ADR-018.

- A `Process` created with `ProcFlags::FOREIGN_ABI` never has its `syscall` instructions
  interpreted. The kernel copies the thread's registers (rax, the six argument registers,
  rip, rsp, rbp, rbx, r12 to r15, fs base, and rcx/r11 for signal frames) into the thread's
  IPC buffer and performs a `call` on the process's **supervisor endpoint**
  (`ProcSetSupervisor`), badge = `pid << 16 | thread index`. The supervisor's reply is one
  of: `REPLY_RETURN` (rax only, every other register preserved as the Linux ABI requires),
  `REPLY_REGISTERS` (all of the above, also used to set the fs base for TLS), `REPLY_KILL`,
  or `REPLY_PARK`, which leaves the thread blocked until the supervisor finishes the call
  later with `ForeignResume` (thread capability, reply in the caller's IPC buffer).
  `ForeignInterrupt` (thread capability) makes a running foreign thread call the supervisor
  with an `INTERRUPT` message (same register words) at its next return to user mode from an
  interrupt; the flag is cleared by any supervisor reply. The kernel saves and restores each
  thread's x87/SSE state (`fxsave64`) at the context switch. User faults in a foreign process are
  delivered the same way with a `FAULT` label (vector, error code, address). This is the
  seL4 fault-endpoint / `seccomp` user-notification model (`kernel/src/foreign.rs`).
- `linuxd` (`user/linuxd`) is the supervisor. `procd` creates the process (so exit tracking,
  `ps` and `kill` are unchanged), points its supervisor at `linuxd`, and sends `linux::EXEC`
  with the process, the console, the ELF and an optional root-file-system archive. `linuxd`
  loads static, non-PIE x86_64 ELF binaries (`argv`/`envp`/auxv on a 2 MiB stack), and
  implements the syscall subset nginx needs: memory (`brk`, `mmap`, `munmap`, `mprotect`),
  files on a per-process RAM file system seeded from the archive (`open*`, `read*`,
  `write*`, `stat*`, `getdents64`, `mkdir`, `unlink`, `rename`, `fcntl`, `dup*`, `ioctl`,
  `sendfile`), process and time (`uname`, `getpid`, `clock_gettime`, `nanosleep`,
  `prlimit64`, `sched_getaffinity`, signals recorded but never delivered), `eventfd`, and
  BSD sockets (`socket`, `bind`, `listen`, `accept4`, `connect`, `recvfrom`, `sendto`,
  `sendmsg`, `shutdown`, `getsockname`, `getpeername`, `*sockopt`) plus `epoll` and `poll`
  on `netd`'s TCP API, which gained server sockets for this (`TCP_LISTEN` with a backlog of
  listening smoltcp sockets, `TCP_ACCEPT`, `TCP_INFO` readiness bits, `TCP_SHUTDOWN`).
- **Memory mirror.** Every frame `linuxd` maps into a Linux process is also mapped into
  `linuxd` at `0x1000_0000_0000 + task_slot * 4 TiB + address`, so a user pointer is a
  plain offset for the supervisor; Linux processes are confined to the low 4 TiB. There is
  no page-fault-driven lazy mapping yet: `mmap` allocates and zeroes eagerly.
- **Blocking.** `linuxd`'s request loop never blocks. A syscall that must wait (accept,
  recv, `epoll_wait`, `poll`, `nanosleep`, `futex`, console read) is parked; an event thread
  woken by kernel timers, by `netd` readiness notifications (every socket handle is
  subscribed to it) and by the request loop re-runs the parked syscall, which is
  side-effect free until it succeeds, and resumes the thread with `ForeignResume`.
  `EPOLLET` is emulated by reporting an fd only when its readiness bits changed.
- **Files.** The package's rootfs archive is unpacked into a private RAM tree per process
  (`/etc/nginx/nginx.conf`, `/www`). The node's **store** (Section 5.7, `casd`) is mapped
  only where the manifest's `mounts` say (nothing by default since 2026-11-03: the Linux
  view is an abstraction of the store, used where a program needs paths): a Linux path
  prefix onto an alias prefix (`"/www=/www"`, `"/data=/var/nginx tags=nginx"`; the folder is
  made when the program starts) or onto a tag query (`"/www/models=?model+public"`,
  read-only, one file per matching node). nginx sees its site, its own folder for the pid
  file and the log, and the published models, nothing else of the store. A Linux program
  acts in the store as its owner (Section 5.9): a person's sees what that person may see and
  writes only in their home. `linuxd` owns the POSIX
  view (`user/linuxd/src/remote.rs`): `open`, `stat`, `getdents64`, `mkdir`, `unlink`,
  `rename`, `truncate`, reads, writes and `sendfile` become store requests by node id;
  files a Linux program creates are nodes tagged `linux linux:<program>` plus the mount's
  `tags=`, and `unlink` deletes a node only when linuxd made it and no alias is left. A file
  written with `store put` on the shell is served by nginx and nginx's access log is
  readable with `store cat`, before and after a reboot.
- **Processes and threads** (stage 4e, `user/linuxd/src/process.rs`). A Linux thread is
  another kernel thread of the same `FOREIGN_ABI` process: `clone(CLONE_THREAD)` creates it
  suspended (`ThreadCreate` now also returns the thread's index, the low half of its badge),
  loads the parent's registers with rax = 0, the new stack and the `CLONE_SETTLS` fs base
  through `ForeignResume` (accepted on a not-yet-started foreign thread), then starts it;
  `CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID` and `CLONE_CHILD_CLEARTID` (the tid word is
  cleared and futex-woken when the thread exits) make musl's `pthread_create` and
  `pthread_join` work. `fork` (also `vfork` and `clone` without `CLONE_VM`) creates a new
  `FOREIGN_ABI` process supervised by `linuxd`, copies every mapping into fresh frames
  through the mirror (no copy-on-write yet), clones the descriptor table (sockets keep
  sharing their `netd` handle through a reference count, socket-pair ends likewise), the
  private file tree, signal state and cwd, and starts one thread with the parent's
  registers and rax = 0. `execve` loads a new image (from the private tree, `/data` or
  `/proc/self/exe`) into the cleared address space of the calling process, closes
  `O_CLOEXEC` descriptors and resets handlers. `wait4` collects zombies (`WNOHANG` or
  parked until a child ends); `kill`/`tgkill` end the target with the signal as its wait
  status (handlers run since stage 4f). `getppid`,
  `socketpair(AF_UNIX, SOCK_STREAM)` with message boundaries and `SCM_RIGHTS` descriptor
  passing (`local.rs`) complete what an nginx master needs: `run nginx` now runs
  `master_process on` with two forked workers accepting on the shared listening socket.
  Children stay inside the personality: `procd` tracks the program it started, `ps`
  shows it as `nginx (+2 children)` with the tree's thread count, and killing it from the
  shell takes its descendants down with it (a parent that exits normally orphans them to
  ppid 1).
- **Signals, pipes, timers and process groups** (stage 4f, `signal.rs`, `pipe.rs`). A
  signal is queued for a thread (`tgkill`, a fault) or for the process (`kill`, `SIGCHLD`,
  `SIGALRM`, `SIGPIPE`) and taken by a thread that does not block it when that thread is
  about to return to user mode: at the end of a syscall we are answering, when a parked
  syscall is abandoned on its behalf (`EINTR`, or a transparent restart under `SA_RESTART`
  for read/write/accept/wait4/futex; sleeps and polls always return `EINTR`), or, for a
  thread that is running, after the kernel interrupts it (`ForeignInterrupt`, delivered as an
  `INTERRUPT` message at the next timer tick). Delivery builds the Linux `rt_sigframe`
  (ucontext with the saved registers and mask, siginfo, an fxsave area) on the thread's
  stack or its `sigaltstack`, blocks the signal and `sa_mask` for the handler, and enters a
  one-page trampoline mapped into every Linux process that saves the SSE/x87 state before
  jumping to the handler and restores it before `rt_sigreturn`, which pops the frame back
  into the registers and the mask. Per-thread masks (`rt_sigprocmask`), `rt_sigsuspend` and
  `pause` (parked until a handler runs, the old mask restored afterwards), `rt_sigpending`,
  `rt_sigtimedwait` (takes a pending signal as its result), `sigaltstack`, default actions
  (terminate, or ignore for `SIGCHLD`/`SIGURG`/`SIGWINCH`/`SIGCONT`; stop signals are
  dropped), `SA_RESETHAND`, `SA_NODEFER`, `SIG_IGN` of `SIGCHLD` (no zombies), `SIGSEGV`,
  `SIGBUS`, `SIGILL` and `SIGFPE` from faults when a handler is installed (with `si_addr`).
  `alarm`/`setitimer(ITIMER_REAL)` raise `SIGALRM` from the event thread's deadlines;
  `timerfd_create/settime/gettime` give readable, pollable expiration counts. `pipe`/`pipe2`
  are 64 KiB byte streams shared across `fork` (EOF when the last writer closes, `EPIPE`
  plus `SIGPIPE` when the last reader has). Process groups and sessions (`setpgid`,
  `getpgid`, `getpgrp`, `setsid`, `getsid`) make `kill(0)`, `kill(-pgid)`, `kill(-1)`,
  `wait4(0)` and `wait4(-pgid)` work. `run busybox` runs a BusyBox shell script through
  pipelines, `$(...)`, background jobs, `trap` and `kill`; nginx's master now reaps and
  replaces workers, and `run nginx -s reload|quit|stop` from a second process signals the
  master through the pid file on `/data`. Testing this found a scheduling trap in `linuxd`:
  its task table is a spin lock held across IPC calls to `fsd`, `netd` and the console, and
  the event thread spinning on it at the services' priority starved `fsd` for seconds while
  the holder waited for an `fsd` write; contenders now yield instead of spinning.
- **Not yet:** IPv6 sockets (UDP arrived 2026-11-05 for the Frigate port: netd's per-network
  UDP tables, `SOCK_DGRAM` in linuxd, `/etc/resolv.conf` from the lease), `execve` of a multi-threaded `execve` of a multi-threaded
  process with running threads (`fork` is copy-on-write since 2026-11-05: 2 MiB chunks shared
  read-only, copied on the first write fault or linuxd write), stop/continue signals and job control, `signalfd`,
  `mmap` of `/data` files, `chdir` into `/data`, lazy page mapping, and migration of
  foreign processes. The gaps are listed with their designs in `out/design-review.md`
  (Linux compatibility: next steps).

Each Linux program ships as a `linux` package: the static binary built by `linux/build.sh`
in the `prism-pkg` container (`cargo xtask linux`), its manifest with `abi = "linux"` and
`rootfs = "<name>-rootfs.tar"`, and the archive. Scope for nginx was about sixty syscalls;
`linuxd` answers 147. This is the gVisor / WSL1 approach and needs no hardware
virtualization.

### 4.3 Tier 3: MicroVMs (`vmmd`, Phase 3b)

For workloads that need a real Linux kernel (kernel modules, exotic syscalls, drivers). The
kernel exposes a `VCpu` object backed by VT-x/AMD-V; `vmmd` provides virtio devices over
PrismOS services and runs a stock Linux guest. This is the "MicroVM isolation" V5 referred to
and is where LKL-free, full-kernel compatibility lives.

**Milestone 5 (decided 2026-10-31): an LLM on the GPU, natively.** The owner chose the long
road: no Linux guest, a PrismOS device service drives the RTX 2060 of the `host` node itself.
The MicroVM design above stays as written for workloads that need a Linux kernel; it is no
longer the path to the GPU. The native path, `gpud` (`user/gpud`), follows what the open
NVIDIA kernel module, nouveau and the Linux `nova-core` driver (Rust, GSP-based, Turing and
later) do, in stages that each show something on the console:

- **G0 Discovery (done 2026-10-31 on the card).** `gpud` finds the display controller on the PCI
  bus, maps its 16 MiB register BAR as device memory, waits for the card's own boot firmware
  (GFW, scratch group 05 after FWSEC lowers its privilege level), decodes `BOOT_0` (chipset
  0x166 = TU106), reads the local memory range and the usable frame buffer size, parses the
  VBIOS through the PROM window (ROM image chain, BIT table, BIOS version, the falcon data
  pointer) and answers the `gpu` shell command (`gpu`, `gpu rd|wr <reg>`, `gpu bios`).
- **G1 Firmware (done 2026-11-01).** `cargo xtask firmware` clones linux-firmware sparsely
  in the package container and fetches the 535.113.01 set nouveau uses for TU10x
  (`booter_load`, `booter_unload`, `bootloader`, `gsp`, 24 MB) into `out/firmware`; the
  ramdisk carries them as `fw/<name>` and `gpud` reads them through the ramdisk capability.
  `fw.rs` parses the heavy-secured booters (`nvfw_bin_hdr`, HS header v2, load header v2,
  production signatures, fuse/engine/ucode ids), the RISC-V bootloader descriptor, the GSP-RM
  ELF (`.fwimage`, `.fwsignature_tu10x`, `.fwversion`) and FWSEC from the VBIOS: the BIT 'p'
  pointer and the PMU table entries are offsets in the firmware's view of the ROM, where the
  FWSEC section follows the PC-AT image directly, so they are translated past the EFI image;
  the type 0x85 entry gives the descriptor (v2 or v3), the IMEM and DMEM images and the
  DMEMMAPPER application interface whose command buffer the FRTS command is written into.
  `gpu fw` prints the set; on the RTX 2060 it is complete: FWSEC v2 with 0x9600 bytes of IMEM
  and 0x420 of DMEM, booters with one 16-byte signature each, bootloader desc v4, GSP-RM
  23.7 MB in 5796 pages.
- **G2 GSP boot (done 2026-11-01).** `gpu boot` runs `gsp::boot` (`user/gpud/src/gsp.rs`,
  with `falcon.rs` for the falcon microcontrollers and `dma.rs` for card-visible memory),
  nouveau's `tu102_gsp_oneinit`/`tu102_gsp_init` sequence for the 535 series: the frame
  buffer layout (VGA workspace, FRTS 1 MiB, bootloader, GSP-RM image, a 105 MiB RM heap,
  WPR2 covering them, a 1 MiB non-WPR heap below) written into a `GspFwWprMeta`; the image,
  its signature, the bootloader, a radix-3 page table of the image, the libos arguments
  (three 64 KiB log buffers and the RM arguments naming the shared memory) and the shared
  memory (page table, 256 KiB command queue, 256 KiB message queue) in physically contiguous
  frames; `GSP_SET_SYSTEM_INFO` and `SET_REGISTRY` queued before the firmware runs;
  FWSEC-FRTS from the VBIOS carried into the GSP falcon by the ACR bootloader (`acr/bl.bin`,
  now part of `cargo xtask firmware`) with the FRTS command patched into its DMEMMAPPER
  buffer, verified through `NV_PBUS_SW_SCRATCH(0xe)` and the WPR2 registers; the GSP falcon
  reset with the libos arguments in its mailboxes; `booter_load` on SEC2 with the WPR meta's
  address, loaded by programmed I/O (non-secure and secure IMEM blocks, DMEM, production
  signature patched in); then the message queue polled with the CPU sequencer scripts
  executed (register writes, polls, delays, GSP core reset/start/halt/resume) until
  `GSP_INIT_DONE`, and `GET_GSP_STATIC_INFO` answered. On the RTX 2060 the whole boot takes
  1.2 s and the firmware reports "NVIDIA GeForce RTX 2060 (TU106-A)", 6144 MiB, five FB
  regions, and the internal client/device/subdevice handles G3 builds on. Interrupts are
  not used yet (`gpud` polls); the GSP's memory stays mapped for the life of the service.
- **G3 Objects (done 2026-11-01).** `gpu chan` runs `chan::bring_up` (`user/gpud/src/chan.rs`,
  with `rm.rs` for `GSP_RM_ALLOC`/`GSP_RM_CONTROL`/`FREE` and `mmu.rs` for page tables):
  the RM's internal subdevice answers the FIFO device info table (GR on runlist 0 with CE0/1,
  three NVDEC, NVENC, SEC2), the fault method buffer size and the GR context buffer sizes;
  `gpud` allocates its own client, device and subdevice; VRAM is handed out from the usable
  FB region the firmware reported (the CPU zeroes instance blocks and context buffers that
  must start blank through the BAR0 PRAMIN window at 0x700000, base in 0x1700); each
  channel gets a `FERMI_VASPACE_A` whose five-level page directory lives in system memory
  frames written by `gpud` (`NV90F1_CTRL_CMD_VASPACE_COPY_SERVER_RESERVED_PDES` hands the
  RM the directory levels around its reserved 512 MiB at 4 GiB); `TURING_CHANNEL_GPFIFO_A`
  is allocated under the device with the instance block in VRAM and USERD, GPFIFO and fault
  method buffer in system memory, then bound to the graphics engine and scheduled. The GR
  context follows nouveau's `r535_gr`: nine buffers (main, patch, bundle, pagepool, attribute,
  RTV, FECS event, two priv access maps) allocated in VRAM, mapped, and promoted with
  `NV2080_CTRL_CMD_GPU_PROMOTE_CTX`; a golden channel with a `TURING_A` object makes the RM
  build the golden image once, then the compute channel gets `TURING_COMPUTE_A` and its
  work-submit token. Submission is a pushbuffer in system memory, one GPFIFO entry, `GP_PUT`
  in USERD and the token written to the usermode doorbell at 0x810090. The test releases a
  host semaphore, has the compute class report one (the GR engine's first work), waits on
  one the CPU releases and releases a last one: all four complete; G3 takes 114 ms after
  the GSP boot. Not done here: no channel group (the RM makes the TSG), no BAR1 mapping (the
  CPU reads VRAM through PRAMIN and keeps what it must read in system memory), `gpud` still
  polls the message queue.
- **G4 First kernel (done 2026-11-01).** `cargo xtask cuda` compiles `gpu/kernels/*.cu` with
  the package container's nvcc (Debian's nvidia-cuda-toolkit 12.4) to `sm_75` cubins in
  `out/cuda`, shipped in the ramdisk as `cuda/<name>.cubin`. `gpu run` runs
  `compute::demo` (`user/gpud/src/compute.rs`, with `cubin.rs` for the ELF): the cubin's
  symbol table names the kernels, `.nv.info` gives register and stack sizes, `.nv.info.<fn>`
  the parameter bank offset (0x160 on sm_75) and each parameter's offset and size, as Mesa's
  `nv_cubin.c` reads them. The SASS is written into VRAM through PRAMIN and mapped; once per
  channel the compute class gets its shared- and local-memory windows (0xfe000000 and
  0xff000000, as NVK) and cache invalidates; per launch the CPU fills constant bank 0 (block
  and grid dimensions at 0, parameters at the bank offset) and a QMD v2.2 (dimensions,
  program address, register count, Turing's 32/64 KiB shared-memory carveouts, constant
  buffer 0) and pushes `SEND_PCAS_A`/`SEND_SIGNALING_PCAS_B`, then `WAIT_FOR_IDLE` and a
  compute report semaphore the CPU waits on (the semaphore alone ran ahead of the grid on
  the first try). On the RTX 2060 `fill` (16 blocks of 256 threads over 4096 words) and
  `vadd` (1024 floats) complete in about 10 µs each with every result checked by the CPU.
  Output buffers are in system memory, so BAR1 is still not needed; kernels that want local
  memory (a stack) are refused until the SLM area is set up.
- **G4b Images from the card (done 2026-11-01).** Two visible milestones on the G4 launcher
  (Josh's suggestion): `gpu render rt` ray-traces a scene (`gpu/kernels/render.cu`: four
  spheres over a checkerboard, point light with shadows, mirror bounces, 2x2 supersampling)
  and `gpu render tri` rasterises random triangles with a 64-bit depth buffer in VRAM
  (`atomicMin` of depth and colour per pixel) at 1 000 to 1 000 000 triangles as a
  benchmark. `gpud` answers `gpu::RENDER` with the pixel frame itself (BGRX, rows
  bottom-up: a 32-bit BMP pixel array) as a Frame capability; the `gpu` command maps it,
  writes a BMP header and hands the frame to `fsd` with the new `fs::WRITE_FRAME`, so the
  image lands in `/www/<name>.bmp` and nginx serves it at `/data/<name>.bmp`
  (`docs/images/gpu-raytrace.png`, `docs/images/gpu-triangles.png`). On the RTX 2060 a
  1024x768 frame ray-traces in 0.44 ms (1.8 Gpixel/s) and a million triangles rasterise in
  79 ms (12.6 Mtri/s, one thread per triangle over its bounding box). The image path
  exposed the file system's cost: a 3 MB file took 45 s through 488-byte writes, so `blkd`
  gained `blk::WRITE_FRAME` (up to 128 sectors per virtio request from a Frame), `fsd`
  gathers whole-block runs into 64 KiB bulk writes and writes metadata and partial blocks
  back once per request (`Disk::flush`, called inside each operation before its reply is
  built, because the flush's own IPC shares the thread's buffer with the reply); the same
  file now takes 45 ms.
- **G5 Inference (done 2026-11-01).** `llm run <url> <prompt>` answers from the card.
  `gpud` gained a client protocol (`gpu::MEM_ALLOC`, `MEM_MAP` of a client frame into the
  channel's VA space, `MEM_UPLOAD`/`MEM_DOWNLOAD` through the copy engine, `KERNEL_LOAD`
  by `<cubin>:<function>`, `LAUNCH_LIST`: a frame of launches run in order with a
  WAIT_FOR_IDLE between them and one completion semaphore at the end), the copy engine on
  the compute channel (`TURING_DMA_COPY_A` allocated on the channel; its methods go to
  subchannel 4, which the host binds to the copy engine on Volta and later, a SET_OBJECT
  of the class faults the channel: 64 MiB move in 5 ms, 12.7 GB/s either way, from a
  physical system-memory address), and arenas of 256 constant-bank-0 pages and QMDs so a
  whole forward pass is one request. The `llm` program (`user/commands/src/llm/`: `gpu`
  client, streaming `http` over netd's new `TCP_RECV_FRAME`, the GGUF parser, the llama
  SentencePiece tokenizer, and `model` with the forward pass) streams the GGUF file from
  the package container's nginx (`/srv/pkg/models`) through a 32 MiB staging frame into one
  VRAM region laid out like the file's data section, so every tensor is a VA offset,
  storing it on the way as an object tagged `model` in the node's store (Section 5.6) from
  which later runs load it in 7 s (`llm models` lists them); the
  KV cache and activations are VRAM, the logits land in a frame the CPU reads. Kernels in
  `gpu/kernels/llama.cu`: `embed_q8`, `rmsnorm`, `matvec_q8` (one warp per row over the
  34-byte Q8_0 blocks), `rope`, `attention` (one block per head over the cache), `silu_mul`,
  `add`, `argmax`; 334 launches per token for TinyLlama. On the RTX 2060 TinyLlama-1.1B-Chat
  Q8_0 (1.1 GB) loads in 48 s (the network path, about 23 MB/s, is the limit), tokenizes a
  39-token chat prompt in 1.2 s and generates 114 tokens in 2.7 s: **42.9 tokens per
  second**, greedy. Programs with the `gpu` service are pinned to their node (procd's mover
  froze the first run mid-call). Not done: sampling with temperature, a resident model
  between runs (each `llm run` streams the file again), batched prompt processing, local
  memory for kernels that need a stack, larger models.

Kernel needs along the way: device memory above 4 GiB (BAR1 lands there), MSI binding for
the card's single MSI (not MSI-X), large pinned system memory with known physical addresses
for GSP's heap and queues, and the documented development-mode exception to the IOMMU rule
(Proxmox's IOMMU bounds the card to the VM; PrismOS has no IOMMU driver yet).

Host facts: the RTX 2060 was `hostpci0` of the docker VM 150 on 10.20.25.5; on 2026-10-31
VM 150 was shut down, the card removed from it and attached to the PrismOS VM 126
(`hostpci0: 0000:01:00,pcie=1`, memory 4096), and VM 150 restarted without it. In the VM
the card's BARs land at 0x81000000 (registers), 0x7000000000 (frame buffer window, 256 MiB)
and 0x7010000000 (32 MiB); its interrupt is a single MSI. The WASM UI arrived as the web interface of Section 5.8
and the Linux-personality stages 4g and later wait behind Milestone 5.

### 4.4 Where LKL fits

LKL is an optional implementation strategy *inside* `linuxd` for reusing Linux's file system
or network code as a library. It is not an isolation mechanism and is not on the critical path
for either milestone.

---

## 5. Security and Hardening Architecture

### 5.1 Zero-Overhead Hardware Delegation

High-bandwidth accelerators are mapped straight into user-space processes as `DeviceMemory`
and DMA-capable `Frame`s whose physical addresses are pinned and installed in the IOMMU under
the device's PASID. These Direct Assignment Capabilities (DACs) are minted by a `devmgr`
service from the root process's authority. Without an IOMMU the kernel refuses to mint
DMA-capable DACs (Section 2.1).

### 5.2 Exploit Hardening

- Kernel and services in Rust; `unsafe` confined to `arch/`, MMIO accessors and the
  allocator, each with a safety comment. CI counts `unsafe` blocks per crate.
- User-space ASLR for stacks and heaps from day one; PIE loading and fine-grained ASLR for
  text when `casd` becomes the loader.
- Shadow stacks (CET) and forward-edge CFI are enabled when the CPU supports them; the
  baseline hardware (Section 2.1) does not, so they are runtime-detected features.
- SMEP, SMAP, UMIP, NX, and `KPTI`-style separate kernel mappings are enabled on the baseline.

### 5.3 Distributed Inference Optimisations

Unchanged in intent from V5 (zero-copy memory fabric via CXL and RDMA, collective operation
offload). These are Phase 5 user-space services built on `Frame` sharing and DACs; nothing in
the kernel core is specific to them.

### 5.4 Supply Chain and Dynamic Linking Defenses

V5 Section 5.4.5 is kept in full in intent. Summary of the enforced rules:

1. **No mutable library paths.** There is no `/lib`, `/usr/lib` or `LD_LIBRARY_PATH`. Every
   executable object is stored in the Content-Addressable Store (CAS) under its BLAKE3 digest.
2. **Explicit manifests.** An application's `manifest.toml` lists every dependency by digest,
   transitively flattened. The manifest is signed. `casd` refuses to load anything not named in
   the manifest and verifies every object's digest before mapping it.
3. **Address-space isolation for shared components.** A shared component is a separate
   `Process` (native) or a WASM module in `wasmd`, reached over IPC. Nothing is ever mapped
   into another process's text, so interposition and GOT/PLT hijacking do not exist.
4. **Deduplication.** CAS objects are chunked with content-defined chunking at the storage
   layer; identical read-only text pages map to shared physical frames across processes.

The milestone path does not yet implement signing or deduplication. The ramdisk is a plain
`ustar` archive, and `init` loads from it directly. `casd` replaces that in Phase 5a.

### 5.5 Known gaps after Milestone 1

- `init` does not yet restart a service whose thread died (a `fault` in the shell leaves no
  shell). The supervisor loop in `init` is the first Milestone 2 task.
- Capability revocation and `ProcDestroy` are unimplemented; memory mapped into a process is
  only reclaimed when the process's objects drop.
- User pointers passed to `DebugLog` and `ProcSetName` are range-checked but an unmapped
  page faults in the kernel instead of returning `Fault`.
- Single CPU. SMP startup, per-CPU run queues and TLB shootdown are Phase 1 follow-ups.
- The kernel's own serial writer and the console service share COM1; kernel output after
  boot is diagnostics only.
- Uptime and kernel timers are derived from the TSC calibrated against the PIT at boot
  (tick counting lost time whenever the guest was descheduled under TCG). `UptimeUs` gives
  microsecond RTTs; a cross-node clock is not synchronised.
- Proxied messages carry at most 40 data words and no capabilities (one UDP datagram
  through `netd`'s IPC path); a proxy serialises its callers, one call in flight per
  remote (node, service). Requests are retried three times at 400 ms and de-duplicated by
  the owner through a replay cache, so a lost reply does not re-run a request.
- Services are published by whoever owns the endpoint (`init` registers `console`,
  `procd` registers itself). Programs started by `procd` receive only their console; a
  general capability-granting policy for spawned programs comes with `casd` manifests.
- Placement scoring uses free memory, CPU busy percent, sibling spread and a small
  launch-node affinity; IPC traffic between components and the pairwise latency matrix
  arrive with stage 2f. Node features (`gpu`) are operator-set with `feature add` until
  device discovery exists.
- Kernel telemetry is CPU cycles per thread (charged at context switches, so a thread's
  own time is visible only after it is switched out), idle time, run-queue depth and IPC
  operation counts per process. `SchedInfo` as specified became `SysInfo` (node) plus
  `ProcGetStats` (process); per-thread wait times are not yet recorded.
- `latency_class` maps to kernel priorities 4/8/11 (batch/interactive/realtime); `procd`
  caps programs at 11 so only `init`'s services run at 12 and above.
- Migration (stage 2f) moves a process's mappings (zero pages elided), its capability
  slots and its threads. Endpoints and notifications come back empty on the new node; a
  thread blocked in a syscall resumes with `Interrupted`, which `prism-rt` callers treat as
  a retry. Capabilities to other processes' objects are re-granted by `procd` from the
  spawn record (console only, today). The blob travels in 776-byte proxied messages; a
  shared-frame bulk path is the follow-up when programs grow past a few MiB.
- The store is a 32 MiB partition inside the boot image, so `cargo xtask deploy` (which
  reflashes the whole disk) also empties it; that is the intended "fresh install" path.
  Removed packages leave their sectors in place until a compaction pass exists. Writes go
  one 512-byte sector per IPC call (about 1.2 s for a 54 KB package on the Proxmox LVM
  disk); a shared-frame bulk path is the follow-up.
- The Proxmox VMs were switched from virtio-scsi to virtio-blk (`virtio0`), matching the
  driver; `vm/create-vm.sh` creates new VMs that way.
- **Commands are packages.** Every entry in `help`, `help` included, is a program of its
  own (`user/commands`, one binary each) with a manifest declaring the services it needs
  (`net`, `fabric`, `procd`, `pkgd`, `svc`); `procd` grants exactly those endpoints in a
  fixed slot layout. The shell is a line editor and launcher that asks `procd` to run the
  line and waits for the process to exit. Finished commands are pruned from `ps`.
- **The store is the CAS from Section 5.4, and it lives on the shared file system.** (Stage 3d, superseded on 2026-11-01 by CasFS: Section 5.7.)
  `pkgd`'s object store (`user/pkgd/src/store.rs`) keeps every object as a file named by
  its BLAKE3 digest, `/cas/objects/xx/yyyy...`, written through `/cas/tmp` and renamed into
  place so an object is whole or absent; identical content is stored once. Refs
  (`/cas/refs`, one line per alias) give objects their human face: an **alias** (`bin/gpu`,
  `models/tinyllama-1.1b-chat-v1.0.Q8_0.gguf`, `pkg/gpu`), a version, **tags** saying what
  it is (a package's kind, `model`, `firmware`, `cuda`, `ramdisk` for what the boot image
  carried, `package:<name>` for a file that came out of a package), and a **path**: where
  the object is reachable in the POSIX-looking tree. The path is a hard link made by `fsd`
  (`LINK`, link counts on inodes), so `/bin/gpu`, `/lib/firmware/gsp-535.113.01.bin`,
  `/etc/manifests/gpu.manifest.toml`, `/models/...` and `/pkg/gpu.tar` are the objects
  themselves, not copies, and the tree is readable without knowing a digest. At boot
  `pkgd` seeds the store from the ramdisk (every program, manifest, firmware and kernel
  file, written once; later boots find them by digest in under a second) and drops objects
  no ref points at (`gc`, the previous ramdisk's binaries), so `cas ls` is the node's whole
  picture: one line per alias with size, tags, path and object id, in alias order, and no
  orphan digests. Installing a package stores the archive (`pkg/<name>` at
  `/pkg/<name>.tar`) and each file in it as its own object at its place in the tree, taking
  over the ramdisk's alias, so `/bin/gpu` is the version the node runs; removing the
  package drops those refs and links. Big objects stream in through frames
  (`CAS_PUT_BEGIN/CHUNK/END` with an optional path, hashed as they arrive, `CAS_PUT_ABORT`
  on failure) and `CAS_GET` answers an alias, a path or a digest prefix with the object's
  storage path and its tree path; `CAS_LINK` adds a path. The 1.1 GiB TinyLlama model
  loads from the store in 7 s against 74 s over the network. An object is re-hashed when a
  package is read back at boot and on `cas verify`; a mismatch is logged as a security
  violation and the ref is refused. `cas ls|refs|get|link|gc|verify` and `fs ln` on the
  shell. Aliases are visible to whoever can open the interface; per-user visibility of
  aliases waits for user accounts. Packages are unsigned, and the `prism-store` partition
  is reserved and unused.
- **Supervision.** `init` owns every service endpoint, so a restarted service keeps its
  clients. A cluster update fetches and verifies every stale package before applying any
  (restarting `netd` drops the lease for a moment), applies programs before services with
  `pkgd` last (it answers, then asks `init` to replace it), the console's `READ` reply
  carries an instance word so the shell re-subscribes to a replaced console, and the
  shell polls `procd` for a program whose `procd` was replaced under it. A service package is installed by `pkgd`, which hands the binary to `init` as
  a frame; `init` starts the new instance, kills the old one, and keeps the old binary for
  a 5 s trial: a death on trial rolls back, a death later restarts the same binary. The
  console and the shell are supervised but not safely restartable yet (the shell's input
  subscription belongs to the old console instance).
- **Kernel updates** write the package's `kernel-x86_64` over the fixed 4 MiB slot file
  on the FAT16 ESP (cluster chain followed through the FAT, only the needed sectors
  written) and `svc reboot` resets the machine. There is one slot: a kernel that fails to
  boot is recovered by `cargo xtask deploy`. A/B slots and a boot-success mark need a
  bootloader of our own.
- **Priorities.** New threads inherit their creator's priority. Services run at 12 and
  the commands they spawn at 11 or below. Before this, a service's helper thread sat at 8
  below the service's own threads and a shared spinlock deadlocked under priority
  inversion; user-space mutexes still spin, so the rule is "helpers inherit".
- **The user runtime heap grows on demand** (256 KiB chunks mapped into a reserved 256 MiB
  range) instead of a fixed arena; `init` keeps whole service binaries for rollback.
- **Linux personality limits (Milestone 4).** `fork` copies the whole address space (no
  copy-on-write; a few milliseconds for nginx's 5 MiB), a process may create at most 256
  threads over its life (kernel thread indices are not reused) and 64 at a time, forked
  children are not `procd` processes (they are counted into their program's `ps` row and
  die with it, but cannot be addressed or moved individually), no IPv6 and UDP sockets do not
  move with a workload, a signal for a
  running thread waits for the next timer tick (`ForeignInterrupt` is delivered from the
  interrupt path, not with an IPI), stop/continue signals are dropped and there is no job
  control, the private tree is a RAM copy of the package's rootfs archive (only `/data` is
  shared and persistent), `mmap` is eager (no lazy faults), socket data crosses `netd` in
  936-byte IPC chunks (the bulk shared-frame path is still the open item from 3a),
  wall-clock time starts at a fixed 2026-10-31 epoch (no RTC), `EPOLLET` is emulated, and
  foreign processes are pinned to the node that started them (`movable = false`).
- **Linux isolation gaps (found 2026-11-12, closed by the per-program `linuxd` of Section
  4.2 and ADR-018).** One `linuxd` per node supervises every Linux program, so: `kill`,
  `tgkill` and the process-group calls name any Linux process on the node, whoever owns it
  (`user/linuxd/src/process.rs`); `linuxd` holds the store and fabric endpoints with
  `DERIVE`, netd's substrate endpoint and gpud's privileged endpoint, and picks whom it acts
  for with a per-thread `act_as` (`user/linuxd/src/remote.rs`); Linux processes are charged
  to the machine's memory pool and share 64 task slots; every Linux program gets a network
  endpoint and a store view without a `use service:` check; a singleton started with
  `@node` runs as whoever typed it, not as its service principal; a Linux workload cannot
  hold an internal and a LAN interface, so Frigate's unauthenticated port is on the LAN;
  `sharefsd` checks no badge and takes credentials from the manifest. Shared memory, Unix
  sockets and `/proc` are already scoped by principal, and the store decides by the owner's
  badge.
- `pkgd` creates a fresh notification per fetch. With one shared notification the first
  fetch after boot timed out while sending on both VMs; the per-fetch notification removed
  the symptom, but the root cause (a stale or early timer bit) was not pinned down.
- Package digests are verified but packages are not signed yet; the index is trusted
  because the repository is on the house LAN. Signing arrives with the CAS store (5a).
- The package index is `index.txt` (space-separated) rather than JSON; it is read by a
  twenty-line parser and will become JSON when a client needs more structure.
- The mover's cost model is the hysteresis margin (300 score points, three consecutive
  2 s windows) rather than a measured pause-versus-gain estimate; pauses are recorded in
  the history so the estimate can be fitted later. Memory headroom above 512 MiB does not
  improve a node's score. The pairwise latency matrix and IPC traffic matrix remain to do.
- `ps` returns at most eight processes per node and `ProcDestroy` releases a process's
  memory only when its last capability is dropped (`procd` keeps one, so killed processes
  are reclaimed when their table entry is pruned).
- `netd` drives one virtio-net device with a single MSI-X vector and one receive and one
  transmit queue; multi-queue, checksum offload and TCP come with Milestone 3.
- Proxmox attaches virtio devices behind a PCI bridge (`pci.0` is a bridge at 0:30.0 on
  the `pcie.0` root); the PCI scan therefore walks bridges from bus 0.

---

### 5.6 Packages and Updates (Milestone 3)

Everything above the bootloader is a package, and the machine updates itself the way
`apt` or `npm` updates a system: resolve, fetch, verify, install, activate, roll back.

**Repository.** An LXC container on piper (`prism-pkg`, one service per container as the
house convention has it) serves a static repository over HTTP: an index (`index.json`:
package name, version, BLAKE3 digest, size, dependencies, target node features) and the
package files. `cargo xtask publish` builds packages from the workspace and pushes them to
the container; `prod-prox` can expose the repository as `pkg.example.com` later.

**Package format.** A `ustar` archive holding `package.toml` (name, version, kind,
dependencies, the component manifest where applicable), the binaries, and a detached
signature. `kind` is `kernel`, `service`, `program` or `manifest-only`. The digest in the
index is the digest of the archive, so a package is also a CAS object (Section 5.4) and the
Phase 5a store is the package cache.

**`pkgd`** on every node (`pkg` on the shell): keeps the installed set and the local cache,
fetches over TCP through `netd` (smoltcp's TCP socket; the first TCP user, which Milestone
4 also needs), verifies digests before anything is unpacked, and installs:

- **programs and manifests**: dropped into the local store; `procd` loads from the store
  before the ramdisk, so the next `run` uses the new version.
- **services**: installed into the store, then restarted in place by `procd` (`init` is the
  supervisor for the core set); a service that fails to come up is rolled back to the
  previous version automatically.
- **kernel and bootloader**: written to the inactive boot slot of an A/B pair on the boot
  disk (two kernel files and two ramdisks on the ESP; `boot.json` selects the slot), the slot
  is marked "trial", and the node reboots. The first successful `pkgd` start on the new
  kernel marks the slot good; a failure to reach that point within a boot timeout makes the
  bootloader fall back to the previous slot.

**Cluster semantics.** `pkg update` on one console updates every node, one node at a time,
waiting for each to rejoin the fabric before the next, so the machine never loses both
halves at once. Versions are visible per node in `nodes`, and a mixed-version cluster is
tolerated for services whose protocol version matches.

**Dependencies on earlier work.** Needs TCP in `netd`, a block-device service (`blkd`) and
a writable file system for the store on the boot disk, and `casd`-style digests. The
ramdisk stays as the fallback image a node boots when the store is unusable.

### 5.7 The store (`casd`, CasFS)

Every node keeps everything durable in one store, a CasFS pool (design and measurements:
`docs/proposals/2026-11-01-casfs.md`) on two GPT partitions that `casd` alone can reach
(its `blkd` capability is badged for exactly those two): **`prism-meta`** (256 MiB) holds
two superblocks, the page bitmaps, an intent log and a copy-on-write B+tree of every table;
**`prism-data`** (the rest of the 8 GiB disk) holds nothing but content-addressed chunks
(BLAKE3, FastCDC, 512 KiB average by default, `chunk:<avg>` per node) appended into 32 MiB
segments and deduplicated. A commit writes the changed tree pages, the bitmap, then the
other superblock, so a crash leaves the previous generation intact; commits follow the
heuristic of the proposal's Section 6 (close, fsync, a replace and tag changes durable at
once through the intent log; otherwise 250 ms quiet, 8 MiB dirty, 5 s age).

The unit is the **node**: a stable id, its content, an owner, **tags** and small
**attributes**. **Aliases** are paths that organise nodes for people and for `linuxd`;
nothing else depends on them. The system finds what it needs by tag: every file of the boot
image and of every package is a node with an identity tag (`program:gpu`, `manifest:gpu`,
`firmware:<f>`, `cuda:<f>`, `rootfs:<f>`, `ui:<f>`, `package:<name>` for an archive; from
`prism_abi::store::identity`), what it is (`program`, `command`, `service`, `manifest`,
...), `version:<v>`, its origin (`ramdisk` or `origin:<package>`) and `installed`, which
casd keeps unique per identity, so installing or falling back is one tag move. `procd`
spawns `program:<name> installed` and reads `manifest:<name> installed`, `gpud` loads
`firmware:` and `cuda:` nodes, `webd` serves `ui:` nodes (the ramdisk is the fallback before
the store is up), `llm` keeps models as `model gguf model:<name>`. History is a tag
(`history`, `history:<n>`): a node tagged so keeps its previous contents. The owner is the
principal that created the node, and casd answers every request for its caller: a person
sees their own nodes, what is shared with them and the machine's files (Section 5.9).

**The interface** is `prism-abi::store`, the only storage protocol, served by `casd` and
used through `user/prism-store`: `RESOLVE` (a path, `#<id>` or `@<digest prefix>`), `STAT`,
`CREATE`, `OPEN`/`READ`/`WRITE`/`READ_FRAME`/`WRITE_FRAME`/`TRUNCATE`/`FSYNC`/`CLOSE` (by
handle, or by `NODE | id`), `TAG`/`UNTAG`, `SETATTR`/`GETATTR`/`DELATTR`/`ATTRS`, `FIND` (tag
queries `tag key:* -tag`, paged), `INSTALLED`, `LIST`, `ALIAS_SET`/`ALIAS_DEL`/`ALIAS_MOVE`,
`MKDIR`/`RMDIR`, `DELETE`, `HISTORY`/`RESTORE`, `DIGEST`, `VERIFY`, `INFO`. Programs get it
with `services = ["store"]`. The shell's `store` command (`ls`, `find`, `stat`, `cat`,
`put`, `append`, `tag`, `untag`, `attr`, `alias`, `unalias`, `mv`, `rm`, `history`,
`restore`, `verify`, `info`) replaces the earlier `fs` and `cas` commands; the web
interface's Files pane is the alias tree and its Tags pane a query over every node.
Documents for people are `doc:<name>` nodes with no alias, found by tag: the welcome note
is `doc:README.md readme welcome` (from `docs/welcome/` in the boot image), and `store cat
readme` shows it, since a `store` target may be tags naming one node (the installed one,
and one copy when every node holds the same content).
`cargo xtask deploy --format` wipes both partitions (`vm/flash.sh --format`); otherwise a
flash keeps the store. A deploy writes the head of the image (partition table and ESP, up
to the first sector of `prism-meta`) and, since 2026-11-03, the backup GPT of the same build
at the end of the disk (`prismos-tail.img`, the last 33 sectors): before that the backup
header kept the disk GUID of the disk's first format, which `sgdisk -v` reported on both
VMs (the partition entries agreed, so nothing misbehaved).

**Updates, rollback, maintenance.** init starts every service (except blkd and casd) from
its installed node, so a package update survives a reboot; a boot image the store has not
seen before wins over packages, so a flash always runs what was flashed. A service that
dies within its trial window is rolled back in memory and in the store; `pkg rollback
<name>` returns to the previous version (or the boot image's copy). `store snapshot
create <name> [query]` pins the content of matching nodes without copying (`restore`,
`show`, `drop`); a segment cleaner compacts half-empty chunk segments when the store is
idle (`store clean` on demand).

**One store for the machine.** Each node's casd is published in the fabric as `store`;
`prism_store::Cluster` (used by the `store` command, webd and linuxd) looks paths up on
this node first, then on the others, lists folders and answers tag queries as the union of
all nodes, and names every id with its node (`#93@prism-0001`). New data lands on the node
of the writer. A node tagged `backup` is copied to another node's store by its casd and
found by its path when its own node is gone; `backup = true` in a manifest tags what a Linux
program writes. One-machine proposal Section 7.

**Workloads.** A manifest with `singleton = true` makes a program a workload, one instance
for the machine (`autostart = true`: started unasked, as webd is). Its desired state is a
store node `/etc/workloads/<name>` (backed up to another node, attributes included);
`run` and `stop` change it, and the leader (the procd of the live node with the lowest
fabric id) starts and stops instances to match, restarting with backoff when one ends or
its node goes away, and records the instance, restarts and history. `ps` shows workloads and
processes without nodes (`ps -n` with them). One-machine proposal Section 8.

**Workload networks.** `network = "dhcp" | "static <ip>/<prefix> via <gw>" |
"shared:<workload>"` gives a workload an interface of its own in netd: its own MAC (made
once, kept in its row, so the lease follows it), smoltcp stack and address, announced with
gratuitous ARPs on the node it runs on. The badge of a program's netd endpoint selects its
network; programs without a `network` may only connect out, through their node's address.
One-machine proposal Section 9.

**The internal network (gateway proposal G2).** `network = "internal"` gives a workload an
interface that never touches the LAN. Its address comes from its principal
(`100.64.<hi>.<lo>/16`), as does its MAC (`02:49:4e` and the principal's low 24 bits), so
both follow it to any node. netd never sends its frames to the NIC and never takes one for
it from there, and drops a frame whose source MAC or IPv4 (or ARP sender) address is not
the interface's own. On one node netd hands frames between internal interfaces itself.
Between nodes it seals each frame, with the sending principal, under a key derived from
the cluster secret (`PrismOS internal network v1`, ChaCha20-Poly1305, the header `PRIN |
boot | counter` as associated data, a 64-datagram replay window per sender) into a UDP
datagram to port 7701 (`net::INTERNAL_PORT`) of the node a MAC was last seen from (kept for
five minutes; an unknown or broadcast destination goes to every node). So netd always knows
which principal sent a frame. `accept = ["gate"]` in a manifest admits new connections (a
TCP SYN, any UDP) only from those services' principals: netd drops the rest and logs the
refusal by principal (at most every 30 s). `net::TCP_PEER` tells a native server the
principal at the other end of a connection on an internal interface. Frames are at most
1436 bytes (IP packets of 1422), so a sealed one fits a LAN datagram. init gives netd the
cluster secret (`net::SET_KEY`, again after a netd restart); without it frames stay on their
node. A `machine = true` workload has no principal of its own, so no internal interface.

**Moving services.** Any process but a GPU context moves live (`move`, or the mover): the
destination grants its services from its own node and brings its network interface up at
the same address while the source pauses it; a Linux program is written out and rebuilt
by the two linuxd (memory, threads re-running their parked syscalls, descriptors, sockets,
pairs, pipes, signals, file system), listeners listen again, connections are reset. The
source keeps its copy until the destination confirms or denies the import. One-machine
proposal Section 10.

**Placement history.** procd records per workload and node (in the store, backed up)
runs, crashes, node losses, moves and their pause, run and CPU time and peak memory.
Placing a workload weighs a node by it (crashes there, a long clean run, CPU and memory it
is known to need); the mover weighs a move by how much more even the CPU load becomes with
the process's measured use, free memory, history, and the cost of its pause. `where
<workload>` shows the history. One-machine proposal Section 11.

**Replicas and moving connections.** A node tagged `backup` has a copy on another node,
synced by chunks (only the chunks the other store lacks travel); while the original's node
is gone the copy takes writes, and when both sides changed the newer write (a hybrid clock
over the machine's CMOS clock) wins, the other kept as a version. A workload with its own
network keeps its TCP connections across a move: netd's per-network TCP table travels with
the process (smoltcp vendored with socket snapshots). One-machine proposal Section 12.

**Encryption at rest.** When the host passes the cluster secret through QEMU's fw_cfg
(`-fw_cfg name=opt/prism/pool-key,file=...`; the same random key file on every host),
init hands it to casd at boot and blank partitions are formatted encrypted: chunks,
inline objects and the intent log are ChaCha20-Poly1305/ChaCha20 under keys derived from
a content key derived from the secret, the same on every node, so encrypted chunks can
move between nodes as they are; chunk headers carry keyed ids. The disk alone reveals no
content. Without the secret nothing is written: casd formats no blank partitions and keeps
an encrypted pool locked, and the node is in setup mode (Section 5.9) until the setup page
creates a cluster, joins one or unlocks the pool with the join key.

**History.** Stage 4d (2026-10-31) introduced a per-node file system, `fsd`, with an inode
format (`PRSMFS02`) on `prism-data`, and stage 3d moved `pkgd`'s object store onto it as
files under `/cas`. CasFS replaced both on 2026-11-01 (stages C1-C3 of the proposal): `fsd`,
`pkgd`'s `store.rs` files, `pkg::FILE`, `pkg::CAS_*` and the `fs`/`cas` commands are gone.

### 5.8 The web interface (`webd` and the `ui` package)

The interface to the machine from a browser is a WebAssembly application, so that the
rendering, sorting, filtering and searching happen on the client and the node does nothing
but relay. Two parts:

- **`webd`** (`user/webd`), a service on every node, listens on TCP port 8080 through `netd`.
  It serves the files of the `ui` package (`ui/index.html`, `ui/app.js`, `ui/app.wasm`;
  an installed package wins over the ramdisk's copy, like any program) and upgrades
  `/ws` to a WebSocket per browser tab. A tab's requests are text frames `id\top\targs`,
  answered with `id\tkind\tpayload` (`ok`, `rows` as tab-separated lines, `started`,
  `done`, `err`). The tables are answered straight from the services: `procd` LIST on every
  node (through the fabric for the others), `fabricd` NODES, `pkgd` LIST and the paged
  `CAS` listing, `init`'s service list, `fsd` READDIR/READ/MKDIR/UNLINK/WRITE; actions are
  `kill`, `pkg install|update|remove`, file operations.
- **Running programs.** `run <line> [@node]` goes to `procd` as an ordinary RUN, but the
  request carries a capability: a copy of `webd`'s own endpoint minted with the command id
  as its badge. `procd` hands that cap to the program as its console (a handed-over console
  beats the name lookup; each local component gets its own copy), so the program's console
  WRITEs arrive at `webd` with the badge saying which tab and command they belong to, and
  stream back as binary frames `[id][bytes]`. READ, SUBSCRIBE and CLEAR are served the same
  way, so a program that reads its console gets the lines typed into the tab. `webd`
  subscribes to the process's exit and tells the tab `done` once `procd` no longer lists
  it running. Remote components (`@node`) still get a console by name, since capabilities do
  not cross nodes yet.
- **Files and objects stream through frames.** `GET /file?path=` and `GET /object?id=`
  (a ref name or digest prefix) answer with `Content-Disposition: attachment` and feed the
  connection from `fsd` `READ_FRAME` in 256 KiB pieces, keeping half a megabyte queued;
  `PUT /file?path=` and `PUT /object?name=&tags=` receive the body with `netd`'s
  `TCP_RECV_FRAME` straight into a per-connection frame and hand each full frame to
  `WRITE_FRAME` or `CAS_PUT_CHUNK`, so a gigabyte model uploads from a browser into the
  store as a tagged object without ever being whole in memory. `netd` gained
  `TCP_SEND_FRAME` for the way out. In QEMU a 3 MiB upload takes 0.3 s and the download
  0.1 s.
- **Access.** Accounts (Section 5.9): `GET /auth` says `locked` until the browser has a
  session, and the socket, files and objects answer 401; only the page, the setup page and
  the cluster's CA certificate are served without one. People log in with **passkeys only**
  (since the setup proposal's S1; tokens are gone and `POST /login` answers 410): the login
  pane's *Log in with a passkey*, or an admin's invite (a link `https://<name>/#invite=...`
  or its code typed into the pane) to enroll a first passkey. A session's secret becomes an
  `HttpOnly; SameSite=Strict` cookie for thirty days (`Secure` over TLS); `POST /logout`
  ends the session. Every request from a logged-in browser is made with capabilities webd
  mints with that person's badge, so procd, pkgd and the store see the person, not webd.
  The *Accounts* pane (admins) adds people (showing their invite), issues new invites and
  removes accounts; the *Audit* pane shows the trail.
- **TLS.** `webd` also listens on 443 with TLS 1.3 through `rustls` and a pure-Rust crypto
  provider (`rustls-rustcrypto`: x25519, ChaCha20-Poly1305 and AES-GCM, HKDF-SHA256, ECDSA
  P-256), built for the node like any other crate; the RustCrypto SIMD paths are turned
  off for the target in `.cargo/config.toml` since the target has no SSE. rustls's
  unbuffered API is driven from the socket loop (`user/webd/src/tls.rs`): socket bytes in,
  records out, application data to and from the same HTTP and WebSocket code as the plain
  port. Random bytes come from `entropy.rs`: `rdrand` where the CPU has it, otherwise
  time-stamp-counter jitter around yields and syscalls, hashed into a ChaCha20 stream that
  is re-keyed every 64 KiB; `getrandom`'s custom backend points the crypto crates at it.
  The certificate is made by `cargo xtask cert` with `openssl`: a CA in `vm/ca` (made once;
  import `vm/ca/ca.crt` into the browser) signs a P-256 certificate for the names in
  `vm/cert-sans.txt` (the node addresses, `localhost`, QEMU's `10.0.2.15`); `build` ships
  `etc/web.crt` and `etc/web.key` in the ramdisk and `webd` prefers `/etc/web.crt` and
  `/etc/web.key` on the file system when they exist. With a certificate present the login
  cookie is `Secure`, `/auth` carries `X-Prism-Https: 1`, and the page moves itself from
  `http://node:8080/` to `https://node/` (not on localhost, where the QEMU tests stay plain).
  The node has no wall clock yet, so rustls is told a fixed time inside the certificate's
  validity; it only needs one for tickets, which are not issued. OAuth/OIDC can now sit
  behind the same `authorized` check once a TLS client and a clock exist; it is not the
  default, since a node should log its operator in with the internet down.
- **The `ui` package** (`ui/`) is a Rust `cdylib` built for `wasm32-unknown-unknown` by
  `cargo xtask ui` (`build` and `publish` run it too) with no bindings generator: four
  exports (`ui_alloc`, `ui_init`, `ui_event`, `ui_tick`) and four imports (`js_html`,
  `js_send`, `js_scroll`, `js_log`) that pass UTF-8 byte ranges. `app.js` is forty lines:
  it loads the module, opens the socket, forwards clicks (`data-ev`), Enter and input
  changes, and sets the HTML the module renders. Panes: a terminal (every command is a
  process with the tab as its console), processes on every node with kill, nodes with
  their telemetry, packages with install/update/remove/run, the store's objects with their
  refs, the shared file system (breadcrumbs, filter, sort, view, create, remove) and the
  services. Tables sort by column and filter as you type; processes, nodes and services
  refresh every two seconds while shown. Files and objects have Download links (the cookie
  travels with them) and Upload buttons (the page PUTs the chosen file with progress in
  the status line); the store pane uploads as a plain `file` object or as a `model,gguf`
  one.

**Done 2026-11-01.** In QEMU (port 8088 forwarded) and on both VMs: the page loads from the
ramdisk's `ui` files, commands typed in the browser run on the node with their output
streaming back and the prompt returning when they exit, `hello --loop` shows up under
Processes and dies from its Kill button, the file browser walks `/cas` and opens files.
Upload, download and the token login were added the same day and checked in QEMU (a 3 MiB
file and a 1 MB object round-trip byte for byte; `web token` locks the socket, files and
objects behind the cookie and `web token off` opens them again), then TLS: in QEMU the
page, the socket, a 3 MiB upload (0.7 s) and download (0.3 s) and the Secure cookie all
work over `https://` against the PrismOS CA. Known gaps: one HTTP request per connection;
`pkg info`-style long text replies are cut at one IPC message; no rate limit on `/login`;
the entropy on a CPU without `rdrand` is timing jitter, not a hardware source.

### 5.9 Accounts, sessions and policy (`authd`)

The design and its later steps are in `docs/proposals/2026-11-01-user-access.md`; steps U1
(accounts), U2 (owners, private and shared files), U3 (quotas, limits, the audit trail's
filters and rotation) and U4 (passkeys) are built (2026-11-03). The kernel
knows nothing of people: identity is the **badge** a capability carries, which the
receiving service sees and the holder cannot change.

- **Principals.** A badge is `(principal << 32) | session` (`prism_abi::auth`). Principal 0
  is `system`: every unbadged capability init hands to a service, and the workloads the
  machine runs; 1 is `console`, whoever is at a node's serial line; 2 is `node`, a request
  from another node that carried no identity; people and groups start at 16. `authd` keeps
  each as a store node tagged `principal principal:<name> history sync`, with no alias, so
  no folder listing or Linux program ever shows one: id, kind, tags, the BLAKE3 of the login
  token, group members, a memory limit and a process limit. Every node's authd reads every
  node's principals through the federated store, so the machine has one set of accounts. The
  first boot makes `admin` (tagged `role:admin`, with no credential: the setup page or `user
  invite admin` enrolls its passkey) and the group `admins`. Accounts, the policy and the
  cluster record are replicated (`backup`, CasFS C7), so a node logs people in while the
  node that holds the originals is down; deleting an account deletes its copies too.
- **Sessions.** A passkey login in the web interface (U4; tokens and console logins for
  people are gone since S1) makes authd issue a session whose id carries the issuing node's
  tag (five failed logins pause that account for 30 s). Its badge is what the person's programs act as.
  Another node that meets the badge asks the issuing node's authd (`auth@<node>`) whether
  the session is live, and remembers the answer for 10 s, so a logout or `user kick` ends
  it everywhere. Sessions live in authd's memory: a reboot logs everyone out.
- **Every capability a program gets is badged.** procd mints each service capability it
  hands a program (procd, pkgd, svc, store, fabric, authd) with the owner's badge; it holds
  `DERIVE` on them (init's grants) and the program does not. The shell runs as `console`
  until `login`, then passes the session to procd in `RUN`; procd honours that only from
  callers whose own badge is `system` or `console`. webd is a workload of the machine with
  the `login` service, which gives it `DERIVE` on its own capabilities: after a browser logs
  in, webd mints that person's set and handles every request from that browser with it.
  fabricd carries the caller's badge to the other node and delivers the request there
  through a capability minted with it (registrations carry `DERIVE` for that), local
  lookups hand out the caller's badge rather than the registration's, a sender that says
  nothing is treated as `node`, and only the machine may register services, set the key,
  rename a node or change its features (fabricd never calls authd: authd calls the fabric,
  so waiting on it could deadlock).
- **Policy** is one store node tagged `policy` for the whole machine: lines `allow|deny
  <verb> <what> to <who>,...`; verbs `run` (a program), `use` (a service inside a
  program), and `read` and `write` (store nodes with a tag: what is `tag:<t>`); what is
  `program:<name>`, `service:<name>`, `tag:<t>` or `*`; who is `user:<name>`,
  `group:<name>`, a tag or `*`. Open by default: a verb and thing no rule names is allowed, except the services that
  reach hardware or the machine itself (`gpu`, `svc`, `ramdisk`, `endpoint`, `login`), which
  need a rule; the first rule about a thing closes it to everyone it does not name; deny
  wins; `role:admin` is never limited. procd checks `run` for the program and `use` for each
  service its manifest asks for before any component starts; a refused ordinary service is
  left out, a refused closed one refuses the run. The milestone's example is three rules:
  `allow use service:gpu to user:alice,user:bob`, `allow run program:llm to user:alice`,
  `allow run program:gpu to user:bob`.
- **What the machine guards for itself.** pkgd refuses installs, updates, removals,
  rollbacks and repository changes from anyone but the machine and admins; init refuses
  service restarts from anyone but the system and reboots from non-admins; procd lets a
  person kill only their own processes, and starting, stopping and moving workloads (the
  machine's singletons) is an admin's; node-to-node `SPAWN` and migrations are accepted only
  from the system. Programs keep the latency limit procd always applied (realtime is init's).
- **Budgets.** The kernel's `MemoryPool` became a real budget: frames return to the pool
  they were charged to when their last capability goes (before, freed frames never went
  back), and `PoolSplit` makes a sub-budget that also draws on its parent. procd gives each
  person one per node, by default a quarter of the node's memory (`user limit <name> memory
  <MiB>`; admins are unlimited), charges the program's image, stack and every allocation to
  it, and enforces a process limit (`user limit <name> procs <n>`). A program over budget
  fails its allocation; nothing else is affected.
- **Audit.** Every login, logout, admin action, `run` and `use` decision for a person, and
  every refusal (including the process limit and services' own refusals, sent with
  `auth::NOTE`) is a line in a store node per node tagged `audit audit:<node> append`, each
  line ending with 16 hex digits of a keyed BLAKE3 chain over the previous one. `user audit
  [n] [word...]` pages it for admins, showing only lines that hold every word given (a
  name, an event, a path), and the web interface's Audit pane lists the newest 200 lines.
  At 1 MiB the node is retagged `audit-archive` (kept, an admin's to read) and a new one
  continues the chain with a `rotate` line naming the old one.
- **Owners, private and shared files (U2).** Every store node has an owner, the principal
  whose badge created it (the machine, shown as `system`, for everything the services make),
  and casd decides every request from the badge it came with (`user/casd/src/access.rs`):
  - the owner may read, write, tag and delete a node; admins may do everything;
  - everyone may read nodes tagged `public` and the machine's own files (an identity tag:
    `program:`, `manifest:`, `firmware:`, `cuda:`, `rootfs:`, `ui:`, `package:`, `doc:`);
  - people may read and write nodes tagged `shared` (every person) or `share:<name>` (that
    person, or that group's members), and what `allow read|write tag:<t>` rules give them;
    `deny` rules take that away again (never from the owner); the machine's files change
    only by installing packages;
  - everything else is invisible: absent from `FIND` and `LIST`, and "not found" on every
    lookup by path, `#id` or `@digest`, so neither a private node's name nor its id leaks. A
    folder shows when it leads to the caller's home or holds something it may read;
  - a person's aliases and folders live in their home, `/home/<name>`, which `~` names in
    every path (the root for the machine); authd makes each person's home on every node;
  - the tags the machine trusts when it looks things up (identity tags, `installed`,
    `ramdisk`, `principal`, `policy`, `audit`, `workload`, `placement-history`, backups,
    `origin:`, `version:`; `store::machine_tag`) are the machine's and admins' to set, so a
    person cannot make a node that procd, pkgd or authd would take for theirs; authd and
    procd also read accounts, rules and workload rows only from nodes the machine owns;
  - a handle belongs to the principal that opened it.

  casd never asks authd (authd uses the store): authd compiles an **access table** (per
  person: admin or not, the names `share:` tags may use, the tags of read and write rules)
  and sends it to its node's casd (`store::ACCESS`, system only) when it changes and every
  30 s; until it arrives, people are guests (public and system files only). A person's
  programs act as them everywhere: procd badges their store and fabric capabilities, a
  remote store sees the badge through the fabric, `linuxd` mints store capabilities badged
  as each Linux program's owner (procd passes it in `EXEC`) and keeps one handle per owner
  and file, and webd lists and uploads with the person's capabilities (uploads go to
  `~/objects`, `~/models`; `llm fetch` to `~/models`). nginx, a workload of the machine,
  maps only `model public` nodes. `store share <file> public|everyone|<name>` and `store
  unshare` set the tags; `store stat` shows the owner and who else may use a node; the web
  interface's Files pane opens in the person's home with an Owner column and Make public /
  Share buttons, and its Tags pane shows owners.
- **Passkeys (U4).** A person enrolls their first passkey from an invite (S1: `user add`
  and `user invite` make one, 12 characters, valid 24 hours, used once, stored hashed) and
  adds more with *Add passkey* once logged in (WebAuthn: the browser's or phone's passkey, a
  security key); they log in with *Log in with a passkey*, nothing typed. authd checks every step itself
  (`user/authd/src/webauthn.rs`), so webd, which only carries the browser's messages, cannot
  log anyone in: it issues single-use challenges good for two minutes (`auth::KEY_CHALLENGE`),
  and on registration (`KEY_REGISTER`, for the session the challenge was issued to) checks
  the client data (type, challenge, origin), the site hash, user presence and a P-256 (ES256)
  key in the attested credential (attestation `none`: the authenticator's make is not
  checked); on login (`KEY_LOGIN`) it checks the same and the ECDSA signature over
  `authenticatorData || SHA-256(clientDataJSON)`, and refuses a counter that does not grow
  (both 0 is allowed: synced passkeys keep none). Passkeys are discoverable (`residentKey`
  required), so the login needs no name. Each is a line in the person's record (label,
  credential id, public key, counter, site), so every node knows it; `user keys` lists
  one's own, `user unkey <n>` removes one, admins `user keys|unkey <name>`; additions,
  logins and refusals are in the audit trail, and failed passkey logins count towards the
  same five-try pause as tokens. WebAuthn names a site, never an address: the site is the
  name the browser used (the Host header), `localhost` included, and a browser that came by
  IP address is told to use a name; the page must be https (or localhost) with a
  certificate the browser trusts, so the interface needs a DNS name for its address in the
  certificate (`vm/cert-sans.txt`).
- **Limits (U3).** For people other than admins:
  - **Storage quotas**, per person and per node's store: bytes (by default a quarter of the
    store's data partition) and nodes (50000), set with `user limit <name> store <MiB>` and
    `nodes <n>`. casd counts what each owner's nodes hold (their current size; shared
    content counts in full for each owner) once at start and keeps the totals with every
    write, truncate, create, delete, restore and replication; a change that would pass the
    quota answers EDQUOT (a Linux program sees "Quota exceeded"), and the owner is charged
    whoever writes. `store usage` shows a person what they keep on each node against their
    quota, `store usage all` shows admins every owner's, and the web Files pane shows it.
  - **Open handles**: 256 per person in each store (EMFILE).
  - **Scans**: lookups that walk many entries (FIND, LIST, the folder visibility checks
    behind them, `@digest`) spend a budget of entries that refills at 50000 a second; an
    empty budget answers EAGAIN, so no account can keep a store busy walking its tree.
    Plain reads and writes are not limited.
  - **Sockets**: netd's endpoint badges carry the person in their high half (procd asks netd
    for an outbound endpoint per person); each person may hold 32 TCP sockets on a node.
    People's programs connect out only (they get no listening network).
  - **Refusals are audited**: what the store refuses a person (EACCES, EDQUOT, EMFILE,
    EAGAIN) goes to the audit trail through a casd thread of its own (`auth::NOTE`; casd
    never waits on authd), once per person and reason every 10 s.
- **The cluster's name and certificate (setup proposal S2).** Passkeys are made for one
  site name, so the cluster has one: `cluster setup` at a console prints a one-time code
  (ten minutes, five tries) and the setup page's address; the setup page
  (`/setup`, served without a login, every step checked against the code by authd) takes the
  name, then the certificate: **your own** (certbot's `fullchain.pem` and `privkey.pem`,
  ECDSA or RSA, PKCS#8, SEC1 or PKCS#1; a wildcard covers one label: `*.example.com` serves
  `prism.example.com`), which webd checks (the key belongs to the leaf, the leaf names the
  cluster, days left) before storing it, or **a local CA** made by authd (P-256, ten years,
  key identifiers for strict clients) that signs a 397-day certificate for the name and the
  names under it, with `/ca.crt` to trust once per device; it ends with an invite for
  `admin`. The certificate, its key, the CA and its key and the cluster record
  (`cluster-config`) are machine records in the store (machine tags, replicated, the keys
  invisible to people); webd serves the cluster's certificate from the store and swaps in a
  new one within ten seconds (the build's certificate, the same in every image, is only the
  stand-in before setup), and passkeys work only under the cluster's name. `cluster`,
  `cluster name <name>` and `cluster local` do the same at a console.
- **Certificates by ACME (setup proposal S2b).** The setup page's third choice: Let's
  Encrypt, or another ACME CA (with a CA certificate to trust, for test CAs), issues the
  certificate for the cluster's name. webd speaks RFC 8555 itself (`acme.rs`: ES256 JWS, the
  account key in the machine record `acme-config`, orders, the DNS-01 challenge, a new P-256
  key and CSR per certificate) over its own HTTPS client (`https.rs`: rustls TLS 1.3 with
  the Mozilla roots; names resolved by netd's DNS client, `net::DNS_QUERY`/`DNS_RESULT`,
  with the DHCP servers). The TXT record is set through Cloudflare's API (a token with
  *Zone: DNS: Edit*) or by hand (the page shows it and waits), so the name must be in a
  zone the owner controls while the interface stays on the LAN. The page shows the CA's
  terms from its directory and the person agrees to them. webd renews twice a day once
  fewer than 30 days are left (by hand: an audit line asks for it).
- **Setup mode (setup proposal S3).** A node whose host gives no secret and whose pool is
  blank or locked, or whose disk holds no PrismOS, starts only the console, netd, fabricd
  (silent), blkd, casd (waiting: it formats nothing without a secret) and a webd that init
  starts itself in setup mode: on the node's own address, port 80, the setup page only
  (from the ramdisk; nothing that needs authd). The console shows `PrismOS setup: open
  http://<address>/setup` and an eight-digit code (five tries, then a new code). The page
  offers *Create a cluster* (a join key from the node's and the browser's randomness, 52
  base32 characters in groups of four, shown once; casd formats the pool encrypted with
  it, the boot goes on, and the page continues with the name, certificate and admin invite
  through a code webd asks authd for as the console), *Join a cluster* (a pasted join
  key), *Unlock* (an encrypted pool after a reboot: the join key, any case, dashes
  optional) and *Install to this disk* (below). The join key is the cluster secret: a
  host's fw_cfg file holding it boots the node straight up. init takes these steps only
  from webd's badged `svc` capability (`svc::SETUP`, `svc::SETUP_BADGE`) and only until the
  node has its secret. Development images get `out/dev-pool.key` from `cargo xtask
  run|test` (`run --setup` leaves it out). Joining by approval (S5) is not built yet.
- **Unlocking with a passkey (setup proposal S4).** When an admin adds or enrolls a passkey
  whose provider offers the WebAuthn PRF extension, the interface asks for one more touch:
  PRF for a fresh random salt, with an assertion to a new challenge (`auth::KEY_SLOT`,
  checked like a login). authd has init seal the cluster secret under
  `BLAKE3-derive_key("PrismOS unlock v1", PRF output)` (`svc::SEAL`: ChaCha20-Poly1305,
  zero nonce since each key seals one message, only with authd's badge) and keeps the slot
  in the replicated machine record `key-slots`. Each node's authd keeps an **unlock
  record** on its ESP (`prism_abi::unlock`: a 64 KiB file `unlock` that xtask leaves in
  every ESP, rewritten in place through `prism-esp`, the crate pkgd's kernel slot uses
  too): the cluster's name, the web interface's MAC and address, the slots and, while slots
  exist, the interface's certificate and key. That key on the disk is the price of a locked
  node answering as the cluster (as an SSH host key in an initramfs is for remote disk
  unlock): the disk then reveals that key, not the store. A locked node's setup-mode webd
  reads the record, takes over the interface's network (its MAC, so DHCP gives it the
  interface's address) unless something answers there already, and serves the setup page
  under the cluster's name with the cluster's certificate (443, and 8080 in the clear).
  *Unlock with a passkey* asks the browser for PRF over each slot's salt
  (`evalByCredential`); the output opens the slot, init gets the secret, the boot goes on,
  and two seconds later webd releases the network for the interface. No console code is
  needed (the passkey is the proof); ten wrong answers a minute at most. `cluster slots`
  lists the slots and `cluster unslot <n>` removes one; removing a passkey or a person
  removes theirs. A passkey without PRF still logs in but cannot unlock (the join key and
  host files remain). A node of a cluster whose interface runs on another member unlocks
  with the join key until network unlock (cluster-join K2) exists.
- **Live media and installing (setup proposal S6).** `cargo xtask media` builds
  `out/media/prismos.iso` (ISO 9660 with an El Torito UEFI image), `prismos-live.img` (a
  GPT disk with only the ESP, for a USB stick) and `pxe/` (bootx64.efi, kernel-x86_64,
  ramdisk, boot.ipxe). A live boot runs from memory: the firmware loads everything and
  PrismOS never reads the medium again (blkd drives only virtio-blk). Every ramdisk carries
  the installer's template (`install/esp-head`, `install/esp-layout`: the ESP as a disk
  image has it, up to a 112 MiB ramdisk slot). *Install to this disk* has init write a GPT
  sized to the disk (ESP 128 MiB, `prism-meta` 256 MiB, `prism-data` the rest), the
  template, the running ramdisk into its slot (its directory entry and FAT chain trimmed)
  and blank store partitions through blkd (`blk::PART_DISK`, unbadged capabilities only,
  then `blk::RESCAN`); the node is then blank, continues with *Create* or *Join*, and boots
  from the disk next time. Network boot: firmware with a PXE driver loads bootx64.efi and
  the bootloader fetches the rest by TFTP; current OVMF builds (QEMU's, Proxmox's,
  Debian's) have no PXE driver, so there DHCP hands out iPXE (`ipxe.efi`), which runs
  boot.ipxe: it fetches the kernel and ramdisk and starts the bootloader, which reads them
  from iPXE's file system. `cargo xtask live --boot iso|usb|pxe` boots one in QEMU with a
  blank disk.
- **Workloads as service principals (gateway proposal G1).** A workload runs as a
  principal of its own (`kind = service`, `svc:<name>` in rules), which authd makes the
  first time procd starts it (`auth::SERVICE`, before the store is told: its first request
  is not a stranger's). procd mints every capability of the workload with that badge, so
  casd decides its requests as for a person, without `shared`: its own nodes, public and
  system files, nodes tagged with its own name (read and write), the tags its manifest
  asks for (`reads = [...]`, `writes = [...]`), what rules give it (`policy allow read
  tag:x to svc:<name>`) and `share:<name>`. Its place is `/var/<name>` (`~`), as a
  person's is `/home/<name>`; the folders its mounts map are shown to it even when empty
  (what they hold, only as far as it may read). It is not one of everyone (`group:everyone`
  rules do not reach it); memory, process, quota and handle limits apply; its refusals are
  audited under its name; `user list` shows it with what it reads and writes. A workload
  that acts for the machine says `machine = true` (webd, the admin interface). nginx runs
  as `nginx` and reads `www`: `gpu render` tags its images `www`, and anything a person
  tags `www` is the site. `store put|append` take `\n` and `\t` in the text (a console
  passes a program at most 128 bytes).
- **Commands.** `user` (who am I), `user
  list|sessions|add|invite|keys|unkey|del|tag|join|leave|limit|kick|audit`; `policy [allow|deny
  ... | rm <n>]`; `cluster [setup|name|local]`; `web` (where the interface is). The console
  is the machine's and needs no login (`login` says so). The web interface shows who is
  logged in; its Processes pane and `ps` show each process's owner.

**Built and checked 2026-11-03** in QEMU (two boots: accounts, rules and limits persist,
the audit chain continues) and on both VMs: accounts and rules made at piper's console are
seen by host's; bob runs `gpu` on host and is refused `llm`; alice is refused `gpu`, and her
`llm run` typed on piper is placed on host's GPU as alice and answers at 41.1 tokens per
second; refusals for `pkg install`, `svc`, `user add`, `policy` and killing others'
processes; a 1 MiB budget stops alice's large allocation; a process limit of 1 stops bob's
second program; the web login, its session and its refusals.

**U2 built and checked 2026-11-03**: in QEMU, 34 checks over two boots (alice's private
file is invisible to bob by path and by id; bob reads and writes what she shared with him,
cannot re-tag or delete it, and only reads what she made public; carol sees the file shared
with her group and the one a `read tag:team` rule gives her, and cannot write it; accounts,
the policy and workload rows are invisible to people; machine and identity tags and aliases
outside the home are refused; busybox run by alice sees her home, writes there and is
refused elsewhere; everything holds after a reboot; the web interface lists per person). On
both VMs: alice's file on piper, shared with bob, is read and appended by bob on host
through the fabric, her private one is not found there; the console published the model
(`store share model:... public`), alice's `llm` used it at 41.0 tokens per second and nginx
serves it.

**U3 built and checked 2026-11-03**: in QEMU, 17 checks over two boots (a 1 MiB quota stops
alice's copy of a 2 MiB file with "Quota exceeded" and lets a small one through; a 3-node
quota stops her fourth node, also after a reboot, when the totals are counted again from
disk; bob keeps the default; the refusals are in the audit trail and `user audit 10 quota`
finds them; the web Audit pane lists the trail for an admin and refuses alice), and U2's 34
checks still pass. On both VMs: alice's usage on both nodes, her busybox fetching the
package index through her own netd endpoint, a quota refusal and its audit line. Found on
the VMs: casd counted usage before reading init's first request, and the disk reads behind
the count overwrote it in the IPC buffer, so init saw no store and nothing registered
`store@<node>` (QEMU's small, cached store hid it); the first request is now read first. Not
yet: gpud does not look at badges (GPU memory is never freed and one channel serves every
caller, so a per-person GPU limit needs GPU memory management first), workloads act as the
machine and see everything (program principals, U6), no `chown`, a deleted account's nodes
stay, visible to admins only, and the scan and socket limits were not driven to their edge
in a test.

**U4 built and checked 2026-11-03**: in QEMU through the browser pane at `localhost`, with a
software authenticator in the page (WebCrypto P-256 keys, CBOR attestation, DER signatures:
app.js, webd and authd run unchanged) standing in for a hardware one: alice added a
passkey after a token login, logged out and logged in with it, also after a reboot (the
counter kept); a replayed answer, a flipped signature bit, a counter going back, a wrong
origin and a wrong site were each refused with their reason and audited; an IP-address
host is refused, and a registration without a session. On both VMs, through an SSH tunnel
to webd's plain port as `localhost`: a passkey added and used, seen by the other node's
console, then removed. Not yet: a real authenticator (platform or security key) has not been
used; the VMs' interface has no DNS name in its certificate (webd's own address is not in
it either), so browsers there cannot offer passkeys until one is set up; sessions still do
not survive a reboot.

## 6. Verification Strategy

Unchanged from V5 in intent. Kani proofs target the capability table, the scheduler's queue
invariants and the IPC transfer path. Proof work starts once the Phase 1 object model has
stabilised. Until then, the verification obligations are kept as `debug_assert!`s and
property tests on the host.

---

## 7. Roadmap

V5 marked Phases 1 through 3 "Complete". No code existed. V6 resets the roadmap and adds the two
near-term milestones.

| Phase | Milestone | Scope | Status |
| :--- | :--- | :--- | :--- |
| **0** | Foundation | Workspace, build tooling (`xtask`), UEFI boot on QEMU and on the `piper` Proxmox VM, serial and framebuffer output, frame allocator, heap, interrupts, timer. | **Done** 2026-10-30 |
| **1** | **Interactive shell** | Processes, threads, scheduler, capability tables, endpoints, notifications, syscall ABI, ELF loading from ramdisk, `init`, `console` (serial + framebuffer + PS/2 keyboard), `shell`. Done when a human can type commands at a prompt over the VM's serial console and see them on the framebuffer. | **Done** 2026-10-30 (verified on QEMU and VM 124 on piper) |
| **2** | **Two nodes, one machine** | Second VM on the `host` Proxmox node. `netd`, `fabricd`, `procd`, cluster-aware shell, two-level scheduling with manifest-driven placement, telemetry, inspection API and process migration. Sections 3.5 to 3.7. Done when the acceptance tests of 2d and 2f pass from both consoles. | **Done** 2026-10-30 |
| **2a** | Networking | Second VM created. `netd` with virtio-net and smoltcp; the two nodes exchange UDP datagrams; `ping`-style test from the shell. | **Done** 2026-10-30: VM 124 (piper, 10.20.25.137) and VM 126 (host, 10.20.25.82) ping each other at under 1 ms |
| **2b** | Membership | `fabricd` HELLO protocol with latency measurement; `nodes` lists both nodes and the round-trip on both consoles; a stopped VM disappears within two seconds. | **Done** 2026-10-30: both consoles list both nodes at about 530 us RTT; VM 124 dropped a stopped VM 126 within 1.4 s and saw it rejoin |
| **2c** | Remote endpoints and names | Request/reply transport; name service; `echo` through a remote console proxy. | **Done** 2026-10-30: `say <node> <text>` prints on the other VM's console through a proxy endpoint in 1.2 to 1.6 ms; `services` lists `console@<node>` for both nodes |
| **2d** | Processes and placement | `procd`, kernel `ProcDestroy` and exit notifications, manifests, scored placement at start, multi-component programs split across nodes. Acceptance: from either console, `nodes` shows both; `run hello @other` prints there; `ps` on the other console shows it; `kill` from either ends it; `run infer` with a two-component manifest lands the components on different nodes and `where` explains why. | **Done** 2026-10-30 on VM 124 and VM 126: `run hello @prism-5fb6` from piper printed on piper's console; `run infer` put `gpu` on the node tagged `gpu` and `compute` on the other; `ps` identical on both; `where` gives the reason; cross-node `kill` works |
| **2e** | Telemetry and inspection | `SchedInfo`, 250 ms telemetry, latency and traffic matrices, `top`, `where`, `explain`, `placement.subscribe`. | **Done** 2026-10-30 (partial: per-node CPU busy, run-queue depth, free memory and RTT every 250 ms; per-process CPU time and IPC counts; `top`, `explain`, `where`, `subscribe`. The pairwise latency matrix and the IPC traffic matrix between components are deferred to 2f, where the mover first needs them) |
| **2f** | Adaptive placement | Process migration (`ProcFreeze`/`Export`/`Import`), re-scoring every 2 s with hysteresis, cost model. Acceptance: a `movable` compute component started on the loaded node moves to the idle node within 10 s of load appearing, with the move visible in `where`'s history and the program's output uninterrupted. | **Done** 2026-10-30: under `run burn` the movable programs moved to the other node within 7 s, a 62 KB blob with a 35 ms pause; the heartbeat counter continued (19 on the old node, 20 on the new) on the launching console; `where` lists the move |
| **3** | **Packages and updates** | **Done** 2026-10-31. A package repository in an LXC container on piper (`prism-pkg`) and a `pkgd` service on every node. Everything above the bootloader ships as a package: kernel, services, programs and manifests. `pkg list/install/update/remove` on the shell; the whole OS updates itself the way `apt` or `npm` does, with A/B boot slots for the kernel and restart-in-place for services. Section 5.6. | Planned |
| **3a** | Repository and program packages | `prism-pkg` LXC container (127 on piper, nginx, `/srv/pkg`), `cargo xtask publish` (stripped binaries, ustar packages, `index.txt` with BLAKE3), TCP client sockets in `netd`, `pkgd` with `pkg list/install/update/remove/repo/info`, `procd` loads programs and manifests from installed packages before the ramdisk. Store is RAM-only. | **Done** 2026-10-30: `pkg install hello` in 4 to 8 ms on both VMs, `run hello` ran the packaged build; a banner change published as a new version was picked up by `pkg update` without reflashing |
| **3b** | Persistent store | `blkd` (virtio-blk) and a store partition on the boot disk; installed packages survive reboot. | **Done** 2026-10-30: `prism-virtio` crate (PCI transport, MSI-X, chained virtqueues), `blkd` serves the `prism-store` GPT partition (32 MiB, zeroed in every image), `pkgd` keeps a superblock + 64-entry directory + sector-aligned archives; packages installed on VM 124 survived a hard stop/start and ran from the store. Per-node package state in `nodes` deferred |
| **3c** | Service and kernel updates | `init` restarts updated services in place with rollback; kernel packages written to the ESP; cluster-wide `pkg update @all` one node at a time. A/B kernel slots need a loader of our own (the rust-osdev bootloader loads one fixed file), so this version is single-slot with reflash as recovery. | **Done** 2026-10-31: `pkg install fabricd` restarted the service on a 5 s trial and promoted it; a deliberately broken fabricd package was rolled back by init; `pkg install kernel` wrote a new kernel into the ESP slot and `svc reboot` booted it (build id in the banner changed) |
| **3d** | The store is the file system | `pkgd`'s object store moves onto `fsd` (`/cas/objects`, `/cas/refs` with tags), seeded from the ramdisk at boot; streamed puts and `cas get`; `llm` models as `model` objects; an 8 GiB disk whose data partition survives flashes; 1 MiB bulk I/O; program-level `requires` placement so `gpu`/`llm` typed anywhere run on the GPU node; Linux `mounts`. | **Done** 2026-11-01 on QEMU and both VMs: `cas ls` lists the 88 ramdisk objects after the first boot and finds them again on the next (`cas verify` re-hashes all of them); `llm run <url> ...` stores TinyLlama as `tinyllama-1.1b-chat-v1.0.Q8_0.gguf [model,gguf]` and `llm run <name> ...` loads it from the store in 7 s; the file system kept its files across three flashes. Aliases, tags and tree paths (hard links) came on 2026-11-01: `cas ls` is a table of `bin/gpu`, `lib/firmware/...`, `models/...`, each at its path, and `gc` drops orphans. `pkg update @all` after `cargo xtask publish` brought both nodes from the ramdisk build to the repository build: 45 packages each (programs, manifests, kernel to the ESP, every service restarted in place, pkgd itself last), the shell prompt back on both consoles, `cas ls` showing the installed refs over the ramdisk ones. Known gaps: the fabric proxy answers a remote update with its 1 s request timeout although the node completes it; unreferenced objects are never collected; services come back from the ramdisk at the next boot (3c) |
| **3e** | Web interface | `webd` serves the `ui` package (a `wasm32` application, no bindings generator) and bridges a WebSocket per tab to the OS; programs started from the browser get a badged copy of `webd`'s endpoint as their console through a capability carried in `procd` RUN. Section 5.8. | **Done** 2026-11-01 on QEMU and both VMs: terminal, processes (kill), nodes, packages (install/update/remove/run), store, files (browse, view, create, remove) and services panes; then upload/download of files and store objects through frames (`TCP_RECV_FRAME`/`TCP_SEND_FRAME`, `READ_FRAME`/`WRITE_FRAME`, `CAS_PUT_*`) and a token login (`web token <secret>`, cookie); then TLS 1.3 on 443 with rustls and pure-Rust crypto, certificates from `cargo xtask cert` |
| **4** | **nginx under `linuxd`** | `FOREIGN_ABI` processes and supervisor endpoints, `linuxd` with the nginx syscall subset, static musl nginx serving a page on the LAN. Section 4.2. | **Done** 2026-10-31 |
| **4a** | Foreign-ABI processes | Kernel syscall and fault redirection to a supervisor endpoint (`REPLY_RETURN/REGISTERS/KILL/PARK`, `ForeignResume`), per-thread fs base; `linuxd` ELF loader, stack/auxv, memory mirror, RAM file system, core syscalls; `procd` runs `abi = "linux"` manifests through `linuxd`; `cargo xtask linux` builds static musl binaries in the package container. | **Done** 2026-10-31: `run hello-linux a b` (static musl C) printed its arguments through the console on QEMU and on VM 124 and exited with its status |
| **4b** | Sockets | `netd` TCP server sockets (`TCP_LISTEN/ACCEPT/INFO/SHUTDOWN`, graceful close); `linuxd` BSD sockets, `epoll`, `poll`, `eventfd`; parked syscalls resumed from the event thread on readiness. | **Done** 2026-10-31: `run echo-linux` (epoll echo server) echoed two host connections byte for byte and exited on `quit` |
| **4c** | nginx | nginx 1.26.3 built static with musl (`linux/build.sh`, no PCRE/zlib/OpenSSL modules), packaged with its config and site as `nginx` (kind `linux`), `run nginx` serves `/www` on port 80 of the node it lands on. | **Done** 2026-10-31 on both VMs: `run nginx` on VM 124 (from the ramdisk) and on VM 126 (after `pkg install nginx` from the repository, 2.4 s) served `/` and `/index.html` with 200 and `/missing` with 404 to the workstation over the LAN in 12 to 25 ms per request, with nginx's notice and access logs on the node's console and both processes listed by `ps` from either node. First LAN attempt exposed an `accept` race (a socket handed out in SYN-RECEIVED read as closed); `netd` now accepts and reports only established connections |
| **4d** | Shared file system | `fsd` on the `prism-data` partition, the `fs` shell command, `/data` in Linux processes; nginx logs to it and serves from it. Section 5.7. | **Done** 2026-10-31 on QEMU and both VMs: files written on the shell are served by nginx and the access log is readable on the shell, across a reboot. Replaced by CasFS (3e) |
| **3f** | CasFS maintenance and encryption | Durable service updates and rollback (init boots from the store, `pkg rollback`), snapshots, the segment cleaner, unlink-while-open and `chmod` in linuxd, encryption at rest with a host-supplied key (fw_cfg). Proposal C4-C5. | **Done** 2026-11-01 in QEMU: an installed `linuxd` package ran from the store after a reboot and the boot image's copy after `pkg rollback`; a snapshot of 95 nodes restored a changed file; busybox read a file it had unlinked; an encrypted pool showed no plaintext on disk, refused a missing or wrong key and opened with `store unlock`. 28 host tests |
| **3p** | The internal network (gateway proposal G2) | `network = "internal"` interfaces with addresses and MACs from the principal, never on the LAN; netd's sealed tunnel between nodes (UDP 7701, a key from the cluster secret, the sending principal inside the seal, replay window, MAC learning); manifest `accept = [...]` admission by principal; `net::TCP_PEER`; init's `net::SET_KEY`. netd also keeps a socket that a program shut down before closing until its data and FIN are delivered (busybox httpd's replies were cut short, 3 in 30 across nodes). | **Done** 2026-11-04 in QEMU (8 checks over two nodes: the accepted service reaches the back end across nodes and on its own node, another internal service is refused and logged by principal, a LAN workload cannot reach the address) and on both VMs (a back end on piper serving the gate on host, 50 of 50 fetches; another service refused; a LAN workload timed out) |
| **3o** | Workloads as service principals (gateway proposal G1) | `kind = service` principals made by authd for each workload (`auth::SERVICE`), procd minting a workload's capabilities with its badge, casd's rules for services (own name's tag, manifest `reads`/`writes`, rules, `/var/<name>`, mapped folders), `machine = true` for webd, nginx confined to `www`. | **Done** 2026-11-04 in QEMU (15 checks: native workloads see their own and granted files only, an untagged machine file and another service's files stay invisible, writes outside `/var/<name>` refused and audited under the service's name, a rule widens one service's view; nginx as `nginx` serves `www` pages, not untagged ones, lists only what it may read and keeps its log) and on both VMs (nginx as `nginx`, the site and the public model listing served, webd as `system`) |
| **3n** | Unlocking with a passkey (setup proposal S4) | Key slots from the PRF extension (`auth::KEY_SLOT`, `svc::SEAL`, the `key-slots` record), the unlock record on every ESP (`prism-esp`, 64 KiB `unlock` file), a locked node taking over the interface's network with the cluster's certificate, *Unlock with a passkey* on the setup page, `cluster slots|unslot`; the interface asks for the slot after a passkey is added or enrolled. | **Done** 2026-11-03 in QEMU with a software authenticator offering PRF in the browser pane (16 checks over two boots): an admin's added passkey made a slot, authd wrote the unlock record; after a reboot without a key the node answered for `localhost` with the cluster CA's certificate (verified by OpenSSL), refused a wrong PRF output, and unlocked with the passkey; the interface came back as the workload. A real authenticator's PRF not yet tried |
| **3m** | Setup mode, the join key and live media (setup proposal S3, S6) | A node without its secret starts only what setup needs (casd formats nothing), init starts webd in setup mode on the node's address with a console code; *Create* (join key from node and browser randomness), *Join*, *Unlock* with the join key; `cargo xtask media`: ISO, USB image, PXE folder with an iPXE script; *Install to this disk* from the ramdisk's ESP template; a development key for `xtask run|test`; fabricd silent until init gives the key. | **Done** 2026-11-03 in QEMU: a blank disk without a key comes up in setup mode and formats nothing; *Create* gives the join key, formats the pool encrypted and continues to the name, a local certificate and the admin invite with the interface's address; after a reboot the node is locked until the join key unlocks it, and with the join key as its host file it boots straight up (20 checks); the ISO installs PrismOS on a disk without a partition table, creates a cluster, and the disk then boots alone and unlocks (11 checks); the USB image and PXE through iPXE boot into setup mode; both VMs (host files) boot as before |
| **3l** | Certificates by ACME (setup proposal S2b) | netd's DNS client, webd's HTTPS client (rustls, Mozilla roots, wall clock), RFC 8555 with DNS-01 through Cloudflare or by hand, the CA's terms on the setup page, renewal under 30 days; Let's Encrypt or any ACME directory with a CA to trust. | **Done** 2026-11-03 in QEMU against a Pebble test CA in the package container (10 checks over two boots: Let's Encrypt's directory and terms reached through netd's DNS and the Mozilla roots, the terms required, Pebble's certificate issued through its test DNS server and verified under the name, renewed after a reboot with a 10-day certificate). Let's Encrypt staging did not answer from this network that day (production did); no real Let's Encrypt certificate requested yet |
| **3k** | Passkey-only accounts and the cluster's name (setup proposal S1-S2) | Invites (`user add|invite`, the login pane, `#invite=` links), tokens removed, accounts and policy replicated; `cluster setup` codes and the setup page: the cluster's name, the owner's certificate (certbot PEM, checked) or a local CA (`/ca.crt`), webd serving and reloading the cluster's certificate, passkeys under the name; the Accounts pane; `cluster` command. `docs/proposals/2026-11-03-setup.md`. | **Done** 2026-11-03 in QEMU (29 checks over two boots: own ECDSA wildcard and RSA certificates served and verified under the name, a mismatched key and a certificate for another name refused, a local CA certificate verified by OpenSSL's strict checks, invites enrolling admin and alice in the browser, logins after a reboot) and on both VMs (token logins refused, account and policy records copied to the other node, the setup page reachable); the VMs await their name and certificate |
| **3j** | Passkeys (user access U4) | WebAuthn ES256 registration and login checked by authd (`webauthn.rs`: CBOR, client data, site hash, user presence, P-256 signature, counters) against single-use challenges; webd carries the browser's messages (`/passkey/options|register|login`, the site from the Host header, names only); the web login pane and *Add passkey*; `user keys|unkey`. Section 5.9. | **Done** 2026-11-03 with a software authenticator in the browser pane: QEMU (two boots, five forged or replayed answers refused) and both VMs through a tunnel; a hardware authenticator not yet used |
| **3i** | Quotas, limits and the audit trail (user access U3) | Per-person storage quotas (bytes, nodes) kept by casd for every change, `user limit ... store|nodes`, `store usage [all]`; open-handle and scan limits in casd; per-person socket limit in netd (principal in the endpoint badge); store refusals audited; `user audit [n] [words]`, audit rotation at 1 MiB, the web Audit pane and usage line. Section 5.9. | **Done** 2026-11-03: 17 QEMU checks over two boots; on both VMs quota refusal and its audit line, per-person network, usage on both nodes |
| **3h** | Private and shared files (user access U2) | Node owners enforced by `casd` for every request (`access.rs`): private by default, `public`, `shared`, `share:<name>` and `read`/`write` tag rules, invisible nodes and folders, homes (`~`), machine-only tags, handles per principal; authd's access table (`store::ACCESS`); Linux programs, web sessions and remote requests act as their owner; `store share|unshare`, owners in `store`, the Files and Tags panes. Section 5.9. | **Done** 2026-11-03: 34 QEMU checks over two boots; on both VMs a file shared across nodes, a private one invisible, a published model used by alice's `llm` and served by nginx |
| **3g** | Accounts (user access U1) | `authd` (principals, sessions, machine-wide tag-and-rule policy, audit trail as store nodes), every program capability badged with its owner by procd, `run`/`use` gates, per-person memory budgets (`PoolSplit`, frames refunded to their pool) and process limits, admin-only package, service and workload control, badges carried across the fabric, console `login`, web login by account. Section 5.9, `docs/proposals/2026-11-01-user-access.md`. | **Done** 2026-11-03 on QEMU and both VMs: alice may run `llm`, bob `gpu`, each refused the other's, alice's `llm` typed on piper runs on host's GPU as alice at 41.1 tok/s; budgets, limits, refusals and the audit chain checked; Linux programs map the store only where their manifest says; the welcome note is a tagged node (`store cat readme`) |
| **3e** | CasFS: the store as the one storage interface | `prism-casfs` (pool format), `casd` on `prism-meta` + `prism-data`, the `store` protocol and command; packages, programs, firmware, models and Linux files as tagged nodes; `linuxd` mounts by alias prefix or tag query. Section 5.7, proposal `docs/proposals/2026-11-01-casfs.md`. | **Done** 2026-11-01 (C1-C3): 24 host tests including a power-cut test; on QEMU the ramdisk seeds 94 tagged nodes, `procd` runs `program:<name> installed`, nginx serves `/www` and lists models through `/www/models=?model`, webd uploads round-trip, all nodes verify across a reboot; on VM 126 the 1.1 GiB model stores in 60 s and loads in 4.2 s (C2) |
| **4e** | Threads and processes | `clone` threads with TLS and tid words, `fork` by copying the address space into a second `FOREIGN_ABI` process, `execve`, `wait4`, `kill`, `socketpair` with `SCM_RIGHTS`; nginx in `master_process on` mode with forked workers; `ps` counts a program's children; `kill` ends the tree. | **Done** 2026-10-31 on QEMU and both VMs: `run fork-linux` (4 pthreads with a mutex, fork + wait status, `execve` of `/proc/self/exe`, `kill` of a child, `ECHILD`) passes; `run nginx` starts a master and two workers (`nginx (+2 children)`, 3 threads in `ps`), serves 200/404 over the LAN, and `kill` of the master ends all three |
| **4f** | Signals, pipes, timers, process groups | Signal frames and the SSE-saving trampoline, per-thread masks, `sigsuspend`/`sigtimedwait`/`sigaltstack`, `SA_RESTART`, faults as signals, `alarm`/`setitimer`/`timerfd`, `pipe2`, `setpgid`/`setsid` and group-directed `kill`/`wait4`; kernel `ForeignInterrupt` and per-thread FPU state. | **Done** 2026-10-31 on QEMU and both VMs: `run fork-linux` passes its 16 checks (SIGCHLD, `alarm` interrupting a read, `SA_RESTART`, an alternate stack, a signal landing in a spinning thread with its floating-point sum intact, sigsuspend, sigtimedwait, a caught `SIGSEGV`, pipes, `SIGPIPE`, process groups, timerfd); `run busybox` runs a shell script with pipelines, `$(...)`, a background job, `trap` and `kill`; `run nginx -s reload` replaces the workers and `run nginx -s quit` ends master and workers while the page keeps being served in between |
| **4g** | One `linuxd` per Linux program | Section 4.2 *Isolation model*, ADR-018: owner-scoped signals and service principals on every start path; per-owner capabilities and pools passed by `procd`, no `DERIVE` or substrate authority in `linuxd`; an instance per program spawned by `procd`; internal plus LAN interfaces for Linux workloads. Acceptance: two Linux workloads of different principals cannot signal each other, see each other's pids or exhaust each other's memory; a workload over its budget fails alone; killing one instance leaves the other serving; Frigate's interface answers only through the gate. | Planned (decided 2026-11-12); takes precedence over further Linux workload ports |
| **5a** | CAS and manifests | `casd`, BLAKE3 digests, signed `manifest.toml`, flattened dependency rule, `wasmd` with `wasmi`. | Planned |
| **5b** | MicroVMs | `VCpu` objects, `vmmd`, virtio device models, stock Linux guest (for workloads that need a Linux kernel; not the GPU path). | Planned |
| **5d-0** | GPU discovery (`gpud`) | PCI discovery, BAR0 as device memory, GFW boot wait, `BOOT_0`/chipset, VRAM size, VBIOS image chain and BIT table, `gpu` shell command. Section 4.3. | **Done** 2026-10-31 on the RTX 2060 (moved from the docker VM to VM 126): `gpu` reports TU106, BOOT_0 0x166000a1, GFW boot done, 6144 MiB of VRAM, BARs at 0x81000000/0x7000000000/0x7010000000, VBIOS 90.06.2E.40.1F; `gpu bios` lists PC-AT, EFI, two FWSEC and the NBSI image (319 KB) and 17 BIT tokens with the falcon data pointer; nodes without a card answer every `gpu` command with the reason |
| **5d-1** | GSP firmware set | FWSEC from the VBIOS, booter/bootloader/GSP-RM from linux-firmware in the ramdisk, ucode descriptors and signatures, `gpu fw`. | **Done** 2026-11-01 on the RTX 2060: `gpu fw` reports the 535.113.01 set complete (FWSEC v2 from the VBIOS with its DMEMMAPPER interface, two booters, bootloader, GSP-RM 23.7 MB with the Turing signature) |
| **5d-2** | GSP boot | Falcon loads, FWSEC-FRTS, WPR2, booter on SEC2, GSP-RM up with command and message queues; the card names itself from inside PrismOS. | **Done** 2026-11-01 on the RTX 2060: `gpu boot` reaches `GSP_INIT_DONE` in 1.2 s and `GET_GSP_STATIC_INFO` says "NVIDIA GeForce RTX 2060 (TU106-A)" |
| **5d-3** | RM objects and a channel | Client/device/subdevice, VRAM and sysmem objects, VA space, GPFIFO channel with `TURING_COMPUTE_A`, semaphore round trip. | **Done** 2026-11-01 on the RTX 2060: `gpu chan` builds the GR golden context, schedules a compute channel and completes the host/compute semaphore round trip in 114 ms (BAR1 deferred: VRAM is reached through PRAMIN) |
| **5d-4** | First compute kernel | `nvcc`-built `sm_75` cubin launched through a QMD, results checked by the CPU. | **Done** 2026-11-01 on the RTX 2060: `gpu run` launches `fill` and `vadd` from `cuda/hello.cubin`, every value correct, about 10 µs per launch |
| **5d-4b** | Images from the card | A GPU ray tracer and a triangle rasteriser benchmark whose images nginx serves; bulk file writes. | **Done** 2026-11-01: `gpu render rt|tri` writes BMPs to `/www` served at `/data/<name>.bmp`; 1024x768 ray trace 0.44 ms, 1 M triangles 79 ms; file writes 1000x faster through `WRITE_FRAME` |
| **5d-5** | Inference on the card | GGUF loader, tokenizer, CUDA C kernels for a llama-family model; a prompt answered from the console with tokens per second. | **Done** 2026-11-01: `llm run` answers with TinyLlama-1.1B Q8_0 at 42.9 tok/s on the RTX 2060 (load 48 s over the network) |
| **5c** | Hardware pass-through proper | IOMMU driver, DACs, `devmgr`, device-scoped grants replacing the development-mode exception. | Planned |
| **6** | Advanced hardening | Revocation trees, deduplication, CET/CFI, Kani proofs. | Planned |
| **7** | Distributed inference | Process migration, CXL page migration, RDMA collectives, shared memory across nodes. | Scheduled |

---

## 8. Repository Layout

```
PrismOS/
  Cargo.toml                workspace; default member is tools/xtask only
  docs/                     this spec, ADRs, runbooks
  kernel/                   prism-core  (x86_64-unknown-none)
    src/arch/x86_64/        gdt, idt, exceptions, apic, timer, paging, syscall entry, context switch
    src/mm/                 frame allocator, kernel heap, address spaces
    src/cap/                capability tables and kernel objects
    src/sched/              threads, run queues
    src/ipc/                endpoints, notifications
    src/syscall/            dispatch
    src/boot/               BootInfo adapter, root process construction
  crates/
    prism-abi/              syscall numbers, error codes, IPC buffer layout, rights (kernel + user)
    prism-tar/              ustar reader (kernel + user)
  user/
    prism-rt/               user runtime: _start, syscall wrappers, allocator, panic handler
    init/                   root process: loads services from the ramdisk
    console/                serial, framebuffer text, PS/2 keyboard; owns the console endpoint
    shell/                  interactive shell
    (phase 2) netd/ blkd/ linuxd/     (phase 3) casd/ wasmd/ vmmd/
  tools/
    xtask/                  cargo xtask build | run | deploy  (host binary)
  vm/                       piper VM definition and deploy scripts
```

Every directory under `kernel/`, `crates/`, `user/` and `tools/` is a Cargo package. The
kernel and user packages target `x86_64-unknown-none`; `xtask` builds them, packs the ramdisk,
produces the UEFI disk image and drives QEMU or the Proxmox host.

---

## 9. Architecture Decision Records

### ADR-001: Hardware baseline is x86_64-v2 with runtime feature detection
**Context.** V5 required x86_64-v4. The development and first deployment host is a Westmere
Xeon (SSE4.2, no AVX, no x2APIC). Nothing in a microkernel needs vector extensions.
**Decision.** Baseline per Section 2.1. The kernel is compiled for the generic `x86-64` target
CPU; services that need AVX or later check `cpuid` and refuse to start otherwise.
**Consequences.** Boots on the available hardware. Production builds may later ship with
`-C target-cpu=x86-64-v3` service binaries selected by `casd` at install time.

### ADR-002: UEFI-only boot through the `bootloader` crate, abstracted behind `BootInfo`
**Context.** V5 named no boot protocol or firmware model.
**Decision.** UEFI only (no legacy BIOS). The rust-osdev `bootloader` crate (0.11, UEFI
feature only) produces the disk image and hands the kernel a memory map, a full physical-memory
mapping, the GOP framebuffer, the ACPI RSDP and the ramdisk. The kernel consumes its own
`prism_core::boot::BootInfo`, filled from `bootloader_api`, so Limine (for AArch64/RISC-V) or a
native PrismOS UEFI loader can replace it without touching the kernel.
**Consequences.** Pure-Rust, stable-toolchain image build with no external tools. SMP startup
is the kernel's job via the APIC.

### ADR-003: Stable Rust, no nightly
**Context.** V5 required nightly. Every feature we need (inline asm, naked functions,
`x86_64-unknown-none`, `alloc` without std) is stable as of Rust 1.98.
**Decision.** Stable toolchain pinned in `rust-toolchain.toml`.
**Consequences.** Faster builds, fewer breakages. Kani later runs on its own toolchain.

### ADR-004: Process object merges address space and capability table
**Context.** seL4 separates VSpace, CSpace and TCB, which gives maximum flexibility and
maximum boilerplate for every spawn.
**Decision.** `Process` owns both. Threads belong to a Process. Section 3.1.
**Consequences.** Spawning is three syscalls. Sharing a CSpace between address spaces is not
possible; no planned component needs it.

### ADR-005: Synchronous endpoints plus notifications, with an IPC buffer page
**Context.** V5 said "ring-buffer binary IPC" without defining who owns the ring.
**Decision.** Kernel IPC is synchronous rendezvous (`call`/`reply_recv`) with small messages
and capability transfer, plus asynchronous `Notification`s. Bulk data moves through shared
`Frame`s with user-space rings whose doorbells are Notifications. This is the seL4 shape and is
what makes zero-copy possible: the kernel never copies bulk data.
**Consequences.** Every service defines its ring layout in user space. Kernel IPC path stays
small enough to verify.

### ADR-006: Linux compatibility via a syscall personality server, not LKL
**Context.** Section 4. V5's LKL description did not correspond to what LKL is.
**Decision.** `FOREIGN_ABI` processes with supervisor endpoints; `linuxd` implements Linux
syscalls. MicroVMs are a separate, later tier.
**Consequences.** Milestone 2 needs no virtualization. The kernel gains one mechanism
(syscall redirection to a supervisor endpoint) that also serves debugging and sandboxing.

### ADR-007: WASM is a hosted module format, not the kernel ABI
**Context.** A WASM-native OS (all user code is WASM) was considered.
**Decision.** Native ELF is the kernel ABI. `wasmd` hosts WASM modules with `wasmi` and maps
WASI-like imports to capabilities. Drivers and performance-critical services stay native.
**Consequences.** Drivers get real pointers to MMIO and rings. Portable plugins and untrusted
shared components get a second sandbox boundary inside `wasmd`'s process.

### ADR-008: Network and storage stacks live in user space
**Context.** V5 did not place them.
**Decision.** `netd` uses smoltcp over a virtio-net driver; `blkd` drives virtio-blk. Both
receive their device's `DeviceMemory`, `IoPort` and `Interrupt` capabilities from `init` (later
`devmgr`).
**Consequences.** Kernel stays free of protocol code. Each stack can be restarted
independently.

### ADR-010: Interrupts are masked at the I/O APIC on delivery and unmasked by `IrqAck`
**Context.** A user-space driver cannot quiet its device before the kernel acknowledges the
local APIC, so a level-triggered line (and, under QEMU, an edge line re-raised on every
register access) storms the CPU.
**Decision.** On a user interrupt the kernel masks the pin, sends EOI and signals the
bound `Notification`. The driver services the device and calls `IrqAck`, which unmasks the
pin. Pins are programmed level-triggered, active-high, so a still-pending device fires
again immediately after the ack.
**Consequences.** No interrupt storms, no lost interrupts, one extra syscall per interrupt.
Polarity and trigger overrides from the ACPI MADT are a follow-up.

### ADR-011: `extern "x86-interrupt"` is not used; entry stubs are naked assembly
**Context.** The `x86-interrupt` ABI is still unstable on the stable toolchain, and the
kernel needs the full register file at every entry for context switching and `FOREIGN_ABI`
syscall redirection anyway.
**Decision.** Every vector has a naked stub that normalises the stack into a `TrapFrame`;
the `syscall` entry builds the same frame. The dispatcher returns the frame to resume, and
returning a different thread's frame is the context switch.
**Consequences.** One code path for interrupts, exceptions and syscalls; exits always use
`iretq`. The frame holds the general registers only; the x87/SSE state is saved with
`fxsave64` into a per-thread area when the scheduler switches threads and restored with
`fxrstor64` before the next one runs (added in stage 4f, when signal handlers made the
missing save visible).

### ADR-009: Development and first deployment target is a Proxmox VM on `piper`
**Context.** Section 2.1 tiers. The house Proxmox host `piper` runs KVM with nested
virtualization and has OVMF.
**Decision.** VM definition: q35, OVMF (4M, no pre-enrolled keys, Secure Boot off), `cpu:
host`, 2 cores, 2 GiB, VirtIO SCSI disk imported from the `xtask` image, VirtIO NIC on
`vmbr0`, `serial0: socket`, `vga: std`. The serial socket is the console for automated
testing. Local iteration uses QEMU with the same device set.
**Consequences.** Milestone 1's "terminal" means the serial console of this VM, mirrored on the
framebuffer. The framebuffer shows the same shell for the Proxmox noVNC console.

---

### ADR-012: The cluster is built entirely in user space over Milestone 1 IPC
**Context.** Milestone 2 makes two VMs on two Proxmox hosts one machine (Section 3.5).
The kernel could learn about nodes (distributed capabilities, kernel-level RPC), or the
fabric could be ordinary services.
**Decision.** User-space services only: `netd`, `fabricd`, `procd`. The kernel gains timers,
device-memory and MSI-X capabilities, and process destroy/exit notification, none of
which know about the network. Remote endpoints are proxies owned by `fabricd`.
**Consequences.** The microkernel stays small and verifiable; a fabric bug cannot crash a
node. Cross-node capability transfer is not available, so remote services are addressed by
name, and the console proxy for remote programs is constructed by `fabricd`.

### ADR-013: One shell per terminal, one global namespace
**Context.** "One terminal" could mean a single shared shell session mirrored on every
console, or independent sessions over shared state.
**Decision.** Each console runs its own shell session; all sessions see the same process
and service namespaces, and a program's output follows the terminal that launched it. This
is the model of multiple ttys on one machine.
**Consequences.** No session replication protocol. Two people can work on the machine at
once from two consoles.

### ADR-014: Fabric transport is UDP/IPv4 on the house LAN with DHCP
**Context.** Nodes could talk over a private EtherType (no IP) or over IP.
**Decision.** UDP over IPv4 with addresses from the house DHCP server; discovery by
broadcast on port 7700. Request/reply with ids and retransmission in `fabricd`.
**Consequences.** Works on the existing bridge with no host configuration, reaches other
LAN hosts later (Milestone 3 needs IP anyway), and smoltcp provides the stack.

### ADR-015: Two-level scheduling with the component as the unit of placement
**Context.** The machine must place work on either host or split it across both (GPU on
one, CPU on the other, storage on a third) and adjust to demand and latency. A kernel cannot
see the other host; a cluster service cannot pick the next thread on a CPU.
**Decision.** The local scheduler (kernel) and the placement scheduler (`fabricd`) share one
model and one set of hints. Placement is per component (a process with a declared role);
a program splits across nodes by having several components. Memory stays with its
component; page-granular remote memory is an opt-in tier for Phase 7. Devices are reached by
co-location or by proxy, as the manifest allows.
**Consequences.** Splitting a program is an explicit act of the program's author (declaring
components), not something the scheduler invents by cutting an address space. That keeps the
cost model honest and the kernel simple. Migration is at process granularity.

### ADR-017: Foreign-ABI syscalls as IPC with a parked-thread resume

**Decision.** A `FOREIGN_ABI` thread's syscall is a kernel-made `call` on its supervisor
endpoint carrying the register file; the supervisor replies with a return value, a full
register set, a kill, or parks the thread and resumes it later with `ForeignResume`. The
supervisor sees the process's memory through a fixed-offset mirror mapping.

**Why.** The kernel stays free of Linux knowledge (ADR-004; the closed list of fast paths
in ADR-019 is the one exception) and the full trap frame
(ADR-011) already holds everything a personality needs. Parking keeps the personality's
request loop single-threaded and non-blocking while blocking syscalls wait on timers or
network readiness; re-running a parked syscall is correct because the blocking calls are
side-effect free until they succeed. The mirror avoids a copy-in/copy-out API and makes a
user pointer an address the personality can read directly.

**Consequences.** One IPC round trip per syscall (tens of microseconds; nginx makes about
twenty per request). Lazy page mapping needs kernel help (fault-driven mapping is already
delivered as a `FAULT` message). `fork` did not: the supervisor creates a second
`FOREIGN_ABI` process and copies the mappings through its mirror, which costs a few
milliseconds per fork of nginx and would want copy-on-write frames from the kernel to get
cheaper. Threads needed two small kernel additions: `ThreadCreate` returns the thread index
(the badge) and `ForeignResume` loads a suspended thread's registers, so the personality
sets the child's full register set and fs base before the first instruction runs. The
supervisor must preserve every register except rax on `REPLY_RETURN`: the first nginx run
crashed in musl's `sysconf` when rdx was zeroed with the native two-value convention.
Signals (stage 4f) needed one more kernel verb, `ForeignInterrupt`, so a signal can reach a
thread that is not in a syscall: the kernel flags the thread and, at its next return to
user mode from an interrupt, sends an `INTERRUPT` message instead; the supervisor answers
with the registers of a signal frame or unchanged. Everything else about signals (queues,
masks, frames, `sigreturn`, restarts, the SSE-saving trampoline page) is personality code.
Building those frames exposed that the kernel never saved the FPU state across context
switches; it now does (`fxsave64`/`fxrstor64` per thread), which every multi-threaded
program needed anyway.

### ADR-018: One `linuxd` instance per Linux program

**Context.** ADR-017 made `linuxd` one service per node. It then supervises programs of
different service principals (nginx, Frigate) and of different people in one address space,
with machine-wide store, fabric and network authority and a memory mirror of all of them.
The 2026-11-12 review found that this leaves Linux programs with a weaker boundary than
native ones: signals cross owners, budgets do not apply, and one supervisor bug reaches
every Linux program and the machine's own records.

**Decision.** The supervisor belongs to the program. `procd` starts a `linuxd` instance per
Linux program, as that program's principal, holding only capabilities badged for it and
drawing on its memory pool; the instance is the parent and supervisor of the program's
`FOREIGN_ABI` processes and of nothing else (Section 4.2, *Isolation model*). The kernel
mechanism of ADR-017 is unchanged: a supervisor endpoint per process already exists.

**Consequences.** The kernel enforces the boundary between two Linux programs; a
compromised `linuxd` is a compromised program, not a compromised node. Cross-owner signals,
shared task slots and the `act_as` identity switch disappear by construction. Each program
costs one more process and its private data (the `linuxd` text can be shared read-only
frames later); `procd`, `ps`, `kill` and migration address many instances; two Linux
programs can no longer share a Unix socket or shared memory, and use the internal network
instead. A real Linux kernel per program remains the MicroVM tier (Section 4.3), for
programs that need one.

**Order of work.** (1) Owner checks on signals and process-group calls in today's `linuxd`,
and singletons always as their service principal. (2) `procd` mints the owner's store,
fabric and share capabilities and passes them and the owner's pool in `EXEC`; `linuxd`
keeps them per task, loses `DERIVE` and the substrate endpoint, and `act_as` goes. (3)
`procd` spawns an instance per program and the node-wide `linuxd` service is removed from
`init`. (4) Dual-homed Linux workloads, and Frigate behind the gate.

### ADR-019: Kernel fast paths for a closed list of foreign-ABI syscalls

**Context.** ADR-017 sends every syscall of a `FOREIGN_ABI` thread to its supervisor and
says the kernel stays free of Linux knowledge. Running Frigate showed the cost of that
for the hottest calls. Every futex wait and wake was a round trip to `linuxd` and a
`ForeignResume` back, measured at 22.7 us per call in soak 81. The woken thread reached its
CPU hundreds of microseconds later, by which time the waker had taken the lock again, and
CPython's interpreter lock turned that into lost recording time. The clock calls and the
ONNX runtime's `sched_yield` loops had the same shape. The kernel now answers these calls
itself (`kernel/src/futex.rs`, `kernel/src/vclock.rs`, `kernel/src/foreign.rs`), so ADR-017's
rule no longer describes the code. The 2026-11-16 audit (F7) asked for the exception to be
written down rather than left implicit.

**Decision.** The kernel may answer a foreign thread's syscall itself only for calls on this
list, and every one must fit these limits:

- The list is futex `FUTEX_WAIT`, `FUTEX_WAKE`, `FUTEX_WAIT_BITSET` and `FUTEX_WAKE_BITSET`;
  `clock_gettime`, `clock_getres`, `gettimeofday` and `time`; and `sched_yield`. Adding a
  call needs a measurement and an amendment of this ADR.
- The fast path only parks, wakes or reads the clock. It creates no object, grants no
  right, keeps no per-program state beyond a waiter entry and holds no Linux policy.
- Whatever the fast path does not handle goes to the supervisor unchanged. That covers
  the other futex operations (requeue, wake-op), a wait by a thread with a signal pending,
  a word or timespec on a page that is not present, and a clock answer for a page that is
  not writable. The supervisor stays the authority for the semantics.
- The kernel never reads program memory through a user pointer. A fast path reads a
  futex word or a timespec by looking its page up with `AddressSpace::translate` while
  holding the process's space lock, then reading the frame through the physical window
  (`read_user_u32`, `read_user_timespec`; master `77de9e7`). A page that is missing or
  being unmapped is then a lookup failure (the call goes to the supervisor, or EFAULT),
  never a kernel page fault, and the held lock keeps the frame from being freed between
  the lookup and the read.
- A private futex is keyed by (process, virtual address): the same address in two
  processes is two different words. Only that process's own threads can wake it, or its
  supervisor through `FutexWake`, for a thread's `clear_child_tid`. A shared futex is keyed by physical
  address, so two processes that map the same frame can wake each other's waiters. That
  wake is spurious and harmless to correct futex users, but it is a channel between
  programs that share frames, so frames are shared only by programs that may talk to
  each other (the same principal, or read-only images whose futex words nobody writes).
- Diagnostics (`FutexReport`, `KernelStats`) report counts and ages, never contents.

**Why.** Only the kernel can make a wait or a wake cheap: it owns the run queues and the
waiting thread is already in kernel mode. Moving the calls back to the supervisor
would bring back the 22.7 us per call and the lost wake-ups. Keeping the list closed,
small and free of policy keeps the kernel to scheduling, mapping and moving
messages (principle 1). These calls only schedule and read time.

**Consequences.** The kernel knows a handful of Linux syscall numbers and the futex
operation encoding, and that knowledge is confined to `futex.rs`, `vclock.rs` and the
`sched_yield` branch of `foreign.rs`. Another personality (a future WASI or BSD tier)
would need its own entry in this list. The decided `AnonMem` object of the forked-memory
proposal (2026-11-16: page-granular anonymous memory with zero-fill and copy-on-write
faults in the kernel) is a kernel object, not a syscall fast path. It holds no Linux
semantics, because linuxd keeps VMAs, `mmap`, `madvise` and `fork`, so it needs no entry
here. Its own ADR comes with its merge.

### ADR-016: Manifest-driven placement with fixed, hint and auto modes
**Context.** Placement must be hintable or fixed per application, and every decision must
be inspectable.
**Decision.** `<name>.manifest.toml` (Section 3.7) declares components, requirements,
preferences, latency class, movability and horizon. `fixed` is never moved and fails
rather than violate its constraints; `hint` starts where asked and moves only if movable;
`auto` is scored. Every decision and every move is recorded with its inputs and exposed
through the `placement` service (Section 3.6.2).
**Consequences.** A program can be pinned by its author, guided by the operator, or left to
the scheduler, and in all three cases `where` says exactly why it is where it is.

## Appendix A: Changes from V5

| V5 | V6 |
| :--- | :--- |
| Minimum CPU x86_64-v4 | Boot baseline x86_64-v2 plus detected optional features (ADR-001) |
| Rust nightly 1.78 | Stable 1.98+ (ADR-003) |
| No boot protocol | UEFI via `bootloader` crate behind `BootInfo` (ADR-002) |
| "Capability-based" with no objects named | Object model and rights (Section 3.1), syscall ABI (3.2) |
| Root of trust / first process undefined | Root process and initial capability hand-off (3.3) |
| Executable format undefined | ELF native, WASM hosted, Linux ELF via `linuxd` (3.4, ADR-007) |
| "LKL enclaves in ring 3 MicroVMs" | Three tiers: libc port, `linuxd` personality, `vmmd` MicroVMs; LKL repositioned (Section 4, ADR-006) |
| Network and storage stack placement undefined | User-space `netd` and `blkd` (ADR-008) |
| Phases 1 to 3 marked Complete | Roadmap reset with Milestones 1 to 4 (Section 7) |
| No package or update mechanism | Package repository container, `pkgd`, A/B kernel slots as Milestone 3 (Section 5.6) |
| Distribution described only as a Phase 5 inference fabric | Two-node single system image with two-level scheduling, manifests and migration as Milestone 2 (Sections 3.5 to 3.7, ADR-012 to ADR-016) |
| No repository structure | Workspace layout (Section 8) |
| IOMMU listed as a boot requirement | Required only for DMA pass-through (2.1) |
