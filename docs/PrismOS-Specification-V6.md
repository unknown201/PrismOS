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
| Verification suite | Kani, Z3, F* are Phase 4 tooling and are not needed to build or boot. |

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

What it does not mean, yet: no process migration, no shared memory across nodes, no fault
tolerance beyond reporting a node as gone. Those are Phase 6.

#### Components

| Component | Node | Role |
| :--- | :--- | :--- |
| `netd` | each | virtio-net driver (modern PCI, MSI-X), smoltcp Ethernet/IPv4/UDP, DHCP client. Exposes a UDP socket service over IPC with shared-frame rings for payloads. |
| `fabricd` | each | Membership (UDP broadcast HELLO on port 7700 every 500 ms; node id derived from the MAC; three missed HELLOs = gone), a request/reply transport with ids and retries, remote endpoint proxies, and the cluster name service. |
| `procd` | each | Process table for this node: spawn from the ramdisk (moves out of `init`), exit tracking through kernel exit notifications, `kill` via `ProcDestroy`. Answers global queries by fanning out through `fabricd`. |
| `shell` | per terminal | Cluster-aware commands: `nodes`, `ps`, `run`, `kill`, plus the Milestone 1 set. |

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

Nothing about the fabric lives in the kernel; it is all user-space services talking over
the Milestone 1 IPC. That is the point of the exercise: the microkernel should not need to
know that the machine spans two hosts.

#### Node identity and configuration

One image boots on both nodes. A node's id is its primary MAC; its name is `prism-<last two
MAC bytes>` until a `hostname <name>` command renames it (not persisted until `casd`
exists). IP addresses come from the house DHCP server through `netd`.

## 4. Linux Compatibility Layer

V5 described "Linux Kernel Library (LKL) enclaves executing full Linux kernels in ring 3
MicroVMs". LKL is Linux built as a library that runs *inside* a host process; it is not a
virtualization mechanism and cannot run unmodified binaries by itself. V6 separates the three
things V5 conflated and orders them by cost.

### 4.1 Tier 1: Native POSIX (`prism-libc`)

A libc (musl-derived) whose syscalls are PrismOS IPC calls to `console`, `casd`, `netd`. For
software that is recompiled against PrismOS. No fork; `posix_spawn` only.

### 4.2 Tier 2: Linux ABI personality (`linuxd`)

The primary compatibility path and the one Milestone 2 (nginx) targets.

- A `Process` can be created with the `FOREIGN_ABI` attribute. The kernel then does not
  interpret the process's `syscall` instructions. It saves the register state and delivers it as
  an IPC message on the process's **supervisor endpoint**; the supervisor replies with the
  register state to resume with. This is the same mechanism as seL4 fault endpoints and Linux
  `seccomp` user notification.
- `linuxd` holds the supervisor endpoint for every Linux process. It loads static Linux ELF
  binaries, implements the Linux syscall surface (files, sockets, `epoll`, `mmap`, signals,
  `clone`/`fork`, `execve`) on top of PrismOS services, and keeps Linux-side state (file
  descriptor tables, process tree, signal masks).
- `fork` is implemented by `linuxd` through a kernel `process_clone` operation that duplicates
  an address space copy-on-write. Until that lands, nginx runs with `master_process off`.
- The network stack is `netd` (smoltcp over virtio-net). `linuxd` maps BSD sockets to `netd`
  IPC. Files come from `casd` (read-only CAS) and a writable scratch file system in `blkd`.

Scope for nginx: roughly sixty syscalls. This is the same approach gVisor and WSL1 take, and it
needs no hardware virtualization, which keeps it usable inside nested or virtualization-less
environments.

### 4.3 Tier 3: MicroVMs (`vmmd`, Phase 3b)

For workloads that need a real Linux kernel (kernel modules, exotic syscalls, drivers). The
kernel exposes a `VCpu` object backed by VT-x/AMD-V; `vmmd` provides virtio devices over
PrismOS services and runs a stock Linux guest. This is the "MicroVM isolation" V5 referred to
and is where LKL-free, full-kernel compatibility lives.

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
`ustar` archive, and `init` loads from it directly. `casd` replaces that in Phase 3a.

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

---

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
| **2** | **Two nodes, one machine** | Second VM on the `host` Proxmox node. `netd` (virtio-net, smoltcp, DHCP), `fabricd` (membership, remote endpoints, name service), `procd`, cluster-aware shell. Kernel: timers, device memory, MSI-X, process destroy and exit notification. Done when, from either VM's console, `nodes` shows both, `run hello @<other>` prints in that console, `ps` on the other console shows it, and `kill` from either ends it. Section 3.5. | **Next** |
| **2a** | Networking | Second VM created. `netd` with virtio-net and smoltcp; the two nodes exchange UDP datagrams; `ping`-style test from the shell. | Planned |
| **2b** | Membership | `fabricd` HELLO protocol; `nodes` lists both nodes on both consoles; a stopped VM disappears within two seconds. | Planned |
| **2c** | Remote endpoints and names | Request/reply transport; name service; `echo` through a remote console proxy. | Planned |
| **2d** | Processes | `procd`, kernel `ProcDestroy` and exit notifications; global `ps`, `run @node`, `kill`. Acceptance test above. | Planned |
| **3** | **nginx under `linuxd`** | `FOREIGN_ABI` processes and supervisor endpoints, `linuxd` with the nginx syscall subset, `blkd` (virtio-blk) with a scratch file system, static musl nginx serving a page to a browser on the LAN; `netd` already exists from Milestone 2. | Planned |
| **4a** | CAS and manifests | `casd`, BLAKE3 digests, signed `manifest.toml`, flattened dependency rule, `wasmd` with `wasmi`. | Planned |
| **4b** | MicroVMs | `VCpu` objects, `vmmd`, virtio device models, stock Linux guest. | Planned |
| **4c** | Hardware pass-through | IOMMU driver, DACs, `devmgr`, GPU direct access. | Planned |
| **5** | Advanced hardening | Revocation trees, deduplication, CET/CFI, Kani proofs. | Planned |
| **6** | Distributed inference | Process migration, CXL page migration, RDMA collectives, shared memory across nodes. | Scheduled |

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
`iretq`.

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
| Phases 1 to 3 marked Complete | Roadmap reset with Milestones 1 to 3 (Section 7) |
| Distribution described only as a Phase 5 inference fabric | Two-node single system image as Milestone 2 (Section 3.5, ADR-012 to ADR-014) |
| No repository structure | Workspace layout (Section 8) |
| IOMMU listed as a boot requirement | Required only for DMA pass-through (2.1) |
