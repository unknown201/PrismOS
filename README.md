# PrismOS

A capability-based microkernel operating system in Rust, built as a set of small Cargo
packages that come together into one bootable image. The design lives in
[docs/PrismOS-Specification-V6.md](docs/PrismOS-Specification-V6.md); every component below
maps to a section there.

## Status

| Milestone | State |
| :--- | :--- |
| Phase 0: UEFI boot, memory, interrupts, timer | Done (QEMU and the `piper` Proxmox VM) |
| Milestone 1: interactive shell over the serial console | Done. `init` → `console` → `shell` as three isolated processes talking over kernel IPC. |
| Milestone 2: two VMs on two Proxmox hosts as one machine (shared process and service namespace, `run @node`, output follows the terminal) | In progress, see spec sections 3.5 to 3.7. Done. The two VMs form one machine: `run hello @node` starts a program on the other VM with its output on the launching console, `run infer` splits a two-component manifest across the nodes by feature and score, `ps`, `top`, `where`, `explain` and `kill` work from either console, every node gossips CPU, run-queue, memory and RTT telemetry four times a second, and a movable program on a node that becomes loaded is migrated to the idle node within seconds with its state intact (`run burn` to see it). |
| Milestone 3: packages and updates | Done. Stage 3a: `cargo xtask publish` builds stripped packages with BLAKE3 digests and pushes them to the `prism-pkg` container (10.20.25.101); `pkg list/install/update` on any node fetches over TCP, verifies, and `run` uses the installed version. Stage 3b: `blkd` drives virtio-blk and `pkgd` keeps a content-addressed store, so installs survive reboots. Stage 3d: the store lives on the shared file system (`/cas/objects`, `/cas/refs` with aliases, tags and paths), is seeded from the ramdisk at boot, holds the `llm` models as `model` objects, and survives flashes; every object is reachable at a human path by a hard link (`/bin/gpu`, `/lib/firmware/...`, `/models/...`, `/pkg/<name>.tar`), and `cas ls` is a table of aliases with sizes, tags and paths. Stage 3c: service packages are restarted in place by `init` with a rollback window, kernel packages are written into the ESP and booted with `svc reboot`, and `pkg update @all` updates every node. Every shell command is itself a package and a process (spec section 5.6). |
| Milestone 5: an LLM on the RTX 2060, driven natively by PrismOS | **Done 2026-11-01**: `llm run http://10.20.25.101/models/tinyllama-1.1b-chat-v1.0.Q8_0.gguf Why is the sky blue?` answers from the PrismOS console at 42.9 tokens per second (TinyLlama-1.1B-Chat Q8_0, greedy), the model streamed into VRAM through the copy engine and every token a launch list of 334 kernels. A native NVIDIA Turing driver as a PrismOS service, `gpud` (`user/gpud`), in stages: discovery and VBIOS (done: `gpu` on the `host` node reports TU106, 6144 MiB, VBIOS 90.06.2E.40.1F and the ROM image chain), the GSP firmware set (done: `cargo xtask firmware` ships the 535.113.01 files in the ramdisk and `gpu fw` shows them parsed, FWSEC included), GSP-RM boot (done: `gpu boot` runs FWSEC-FRTS, the booter and the RPC handshake; the firmware names the card "NVIDIA GeForce RTX 2060 (TU106-A)" from inside PrismOS in 1.2 s), RM objects and a compute channel (done: `gpu chan` promotes the GR context, schedules a `TURING_COMPUTE_A` channel and completes a semaphore round trip through the host and graphics engines), a first `nvcc`-built kernel (done: `cargo xtask cuda` compiles `gpu/kernels/hello.cu` in the container and `gpu run` launches `fill` and `vadd` through a QMD with every result verified), images from the card (done: `gpu render rt` ray-traces and `gpu render tri` rasterises a million triangles into BMPs that nginx serves; see docs/images/gpu-raytrace.png and gpu-triangles.png), and inference (done: the `llm` program's GGUF loader, llama tokenizer and `gpu/kernels/llama.cu` over gpud's client protocol). `gpu`, `gpu rd|wr <reg>`, `gpu bios`, `gpu render` and `llm` on the shell. A fetched model is an object tagged `model` in the node's store (`llm models`, `cas ls`); later runs load it from there in 7 s. Spec section 4.3. Linux-personality stages 4g onward wait behind this. |
| Web interface | **Started 2026-11-01**: `http://<node>:8080/` is a WebAssembly application (`ui/`, Rust, no bindings generator) served by the `webd` service and talking to the OS over one WebSocket per tab: a terminal whose commands run as processes with the tab as their console, processes on every node with kill, nodes, packages (install/update/remove/run), the store, a file browser (filter, sort, view, create, remove) and the services. Files and store objects upload and download through frames (a model goes from the browser straight into the store as a tagged object), and `web token <secret>` on the console puts the interface behind a login. `https://<node>/` is TLS 1.3 through rustls with pure-Rust crypto, with certificates from `cargo xtask cert` (import `vm/ca/ca.crt` once). The browser does the rendering; the node relays. Spec section 5.8. Next: configuration panes. |
| Accounts and access | **U1 done 2026-11-03**: several accounts, each with what it may run (`policy allow run program:llm to user:alice`) and which services its programs get (`policy allow use service:gpu to ...`), a memory budget and a process limit on every node; `login <name>` at a console or in the web interface, and every program then runs, on whatever node, with capabilities badged as that person; packages, services and workloads are the admins'; every login, run and refusal is in a chained audit trail (`user audit`). `authd` keeps accounts, policy and audit as tagged store nodes. New accounts find the welcome note by tag: `store cat readme`. **U2 done 2026-11-03**: every store node has an owner and is private by default; `store share <file> public|everyone|<name>` shares it; what a person may not read does not exist for them, on any node, in the shell, in Linux programs and in the web interface; each person keeps their files in `~` (`/home/<name>`). **U3 done 2026-11-03**: per-person storage quotas on every node (`user limit <name> store <MiB>|nodes <n>`, `store usage`), limits on open files, store scans and sockets, the store's refusals in the audit trail, `user audit [n] [words]` and a web Audit pane. **U4 done 2026-11-03**: passkeys for the web interface (*Add passkey* once logged in by token, then *Log in with a passkey*), checked by authd itself; `user keys|unkey`. **Passkeys only since 2026-11-03** (setup proposal S1-S2): tokens are gone, an admin's invite enrolls a person's first passkey, and `cluster setup` opens the setup page, which gives the cluster its name and its certificate (your own, such as certbot's for a domain you own, or one from a local CA). **Setup mode, ACME and live media 2026-11-03** (S2b, S3, S6): Let's Encrypt (or any ACME CA) issues and renews the certificate through a DNS-01 record (Cloudflare or by hand); a node without its key comes up in setup mode (only the setup page on its own address, a code on the console, nothing written to disk) to create a cluster (a join key, shown once, that is also the host file), join one, unlock after a reboot or, booted from the ISO, a USB stick or the network (iPXE), install itself on its disk (`cargo xtask media`, `cargo xtask live`). **Passkey unlock 2026-11-03** (S4): an admin's passkey whose provider offers PRF gets a key slot when it is added, and a locked node answers at `https://<name>/` so that passkey unlocks it (`cluster slots`). **Workloads as service principals 2026-11-04** (gateway proposal G1): each workload runs as a principal of its own (`svc:nginx`) and the store shows it only its own files, what is tagged with its name, the tags its manifest reads (nginx: `www`) and what rules give it. Spec section 5.9. **Internal network 2026-11-04** (gateway proposal G2): `network = "internal"` gives a workload an address that no LAN machine can reach, its traffic between nodes sealed with the cluster key, and `accept = ["gate"]` lets only the named services connect to it. Spec section 5.7. |
| Milestone 4: nginx under the Linux ABI personality (`linuxd`) | Done. `FOREIGN_ABI` processes have their syscalls delivered by the kernel to `linuxd` as IPC messages; `linuxd` loads static musl Linux binaries and answers 95 syscalls on top of the console, `netd` TCP sockets (now with listen/accept) and a per-process RAM file system. `run nginx` starts an unmodified static nginx 1.26.3, as a master with two forked workers, serving a page on port 80 of that node, and `run nginx -s reload|quit` signals it; `run busybox` runs a BusyBox shell script with pipelines, background jobs and `trap`; `run hello-linux`, `run echo-linux` and `run fork-linux` (pthreads, fork, execve, wait, signals, pipes, process groups, timerfd) are the smaller tests. Linux threads are kernel threads of the same process, `fork` copies the address space into a second supervised process, signal handlers run through a trampoline page that preserves the SSE state, and `ps` shows a program's children (`nginx (+2 children)`); `kill` ends the tree. Linux programs are built with `cargo xtask linux` in the package container and ship as `linux` packages (spec section 4.2, ADR-017). `fsd` adds a shared, persistent file system per node on the `prism-data` partition: the shell's `fs ls|cat|write|append|mkdir|rm|mv|info` and `/data` inside every Linux process are the same tree, so nginx serves files written from the shell and its access log is readable there, across reboots (spec section 5.7). |

## Layout

The [native Frigate port](docs/frigate.md) is in progress. Its optional workload manifest
uses `svc:frigate` and private persistent configuration/media mounts. The runtime can now
start unmodified CPython 3.11, native extensions and multiprocessing with isolated shared
memory and named Unix/ZeroMQ IPC under `linuxd`. Frigate's image utilities, configuration
models and CPU TFLite detector run in local probes. The full application, camera pipeline
and installable package still need qualification.
GPU video and detection are [required for the shipping Frigate profile](docs/frigate-gpu.md).
A service-authorized Linux GPU buffer API and ELF C library pass local isolation checks;
CUDA compute and NVIDIA video interfaces remain unfinished.

```
kernel/        prism-core   the microkernel (x86_64-unknown-none)
crates/
  prism-abi    syscall numbers, errors, rights, IPC buffer layout (kernel + user)
  prism-elf    ELF64 / static-PIE loader (kernel + user)
  prism-tar    ustar ramdisk reader/writer
  prism-fbtext framebuffer text renderer
  prism-virtio virtio 1.0 PCI transport, MSI-X and chained virtqueues for drivers
user/
  prism-rt     user runtime: _start, syscalls, caps, memory, threads, IPC
  init         root process: loads services from the ramdisk, hands out capabilities
  console      COM1 + PS/2 keyboard + framebuffer; serves the console protocol
  shell        line editor and launcher: every command is a program run through procd
  commands/    one binary per shell command (help, echo, nodes, ps, run, pkg, svc, store, user, policy, ...)
  netd         virtio-net (modern PCI, MSI-X) + smoltcp + DHCP; UDP over IPC
  fabricd      membership (HELLO/PING on UDP 7700), RTT, features, name service, proxy endpoints
  procd        process table, spawning from the ramdisk, manifests, placement, kill/exit tracking
  hello        test program (`--loop` keeps running until killed, `--burn` loads the CPU)
  pkgd         package manager: repository, verified installs as tagged store nodes, ramdisk seeding, updates
  casd         the store (CasFS on prism-meta + prism-data): nodes, tags, aliases, history, encryption (spec 5.7)
  authd        accounts, sessions, machine-wide policy and the audit trail, as store nodes (spec 5.9)
  blkd         virtio-blk driver serving the GPT partitions by sector and in 1 MiB frames
  linuxd       Linux ABI personality: supervises FOREIGN_ABI processes, Linux syscalls (spec 4.2)
  webd         web interface server: static files of the `ui` package, WebSocket bridge to the OS (spec 5.8)
  manifests/   `<program>.manifest.toml` files packed into the ramdisk (`infer`, `burn`)
linux/         Linux programs (static musl): build.sh, hello-linux, echo-linux, fork-linux, busybox, nginx (+ rootfs/)
ui/            the web interface: src/lib.rs (wasm32 cdylib), web/index.html + app.js (the loader)
tools/xtask    build driver (host)
vm/            piper VM scripts
docs/          specification and history
```

## Building and running

Requirements: stable Rust (the `rust-toolchain.toml` adds the targets and components),
QEMU with OVMF for local runs (`winget install SoftwareFreedomConservancy.QEMU` on Windows,
`apt install qemu-system-x86 ovmf` on Debian).

```bash
cargo xtask build            # kernel + user programs + ramdisk + out/prismos.img
cargo xtask run              # boot in QEMU, serial on stdio (with a development cluster key)
cargo xtask run --display    # same, with the framebuffer window
cargo xtask run --setup      # without the key: a blank disk comes up in setup mode
cargo xtask media            # live media: out/media/prismos.iso, prismos-live.img, pxe/
cargo xtask live --boot iso  # boot the ISO (or usb, pxe) in QEMU with a blank disk:
                             # setup page at http://localhost:8090/setup
cargo xtask test             # boot in QEMU, drive the shell over a TCP serial port, check output
cargo xtask deploy [--node piper|host|all]   # flash the VM(s): 124 on piper, 126 on host (default all)
cargo xtask publish          # build packages + index.txt, push to the prism-pkg container (vm/pkg-repo.txt)
cargo xtask linux            # build linux/* as static musl binaries in the container, fetch to out/linux/
cargo xtask firmware         # fetch the Turing GSP firmware set (535.113.01) from linux-firmware into out/firmware/
cargo xtask cuda             # compile gpu/kernels/*.cu to sm_75 cubins with the container's nvcc into out/cuda/
cargo xtask ui               # build ui/ for wasm32-unknown-unknown into out/ui/ (build and publish do this too)
cargo xtask cert             # CA in vm/ca (once) + node certificate in out/cert with openssl; build ships it as etc/web.{crt,key}
# models for `llm run` live on the package container's nginx: /srv/pkg/models/<name>.gguf (http://10.20.25.101/models/...);
# once fetched, a model is an object tagged `model` in the node's store (`llm models`, `cas ls`) and loads from there
cargo xtask clippy
```

The first `build` compiles the rust-osdev UEFI bootloader once into `out/bootloader/`.

On piper, attach to the serial console with `qm terminal 124`, or watch the framebuffer in
the Proxmox web console. The VM was created with [vm/create-vm.sh](vm/create-vm.sh).

Typing on Windows into `cargo xtask run` loses carriage returns to QEMU's stdio handling;
use `cargo xtask test`, which talks to the serial port over TCP, or press Enter twice.

## How a boot works

1. OVMF loads `efi/boot/bootx64.efi` (the rust-osdev bootloader) from the GPT image.
2. The bootloader loads `kernel-x86_64` and `ramdisk`, maps all physical memory, hands over a
   framebuffer and jumps to `prism-core`.
3. `prism-core` sets up the CPU, memory, APIC and scheduler, then loads `/init` from the
   ramdisk as the root process with capabilities to all memory, I/O ports, interrupts, the
   framebuffer and the ramdisk.
4. `init` creates an endpoint, spawns `console` with the hardware capabilities and the
   receive side of the endpoint, and `shell` with the send side.
5. `shell` subscribes to input notifications and runs commands; everything it prints goes
   through IPC to `console`, which writes COM1 and the framebuffer.

## Shell commands

`help`, `echo`, `uptime`, `caps`, `net`, `nodes`, `ping <node|ipv4>`, `hostname <name>`,
`services`, `say <node> <text>`, `run <prog> [args] [@node]`, `ps`, `kill <node:pid>`,
`where <node:pid>`, `top`, `explain <prog> [@node]`, `feature add|del <tag>`,
`pkg list|install|update [@all]|remove|repo|info|kernel`, `svc list|reboot`,
`store ls|find|stat|cat|put|tag|attr|alias|mv|rm|history|verify|info` (`store cat readme`: the welcome note),
`user [list|add|invite|keys|unkey|tag|join|limit|del|kick|sessions|audit]` (people log in to the web interface with passkeys; an invite enrolls one),
`cluster [setup|name <name>|local|slots|unslot <n>]` (the cluster's name and certificate; `setup`: a one-time code for the setup page; `slots`: the passkeys that unlock locked nodes),
`policy [allow|deny <verb> <what> to <who> | rm <n>]`,
`llm test|fetch <url>|run <url|name> <prompt>|models` (the GPU node answers, wherever it is typed),
`web` (the web interface's address),
`run nginx|hello-linux|echo-linux|fork-linux|busybox [@node]` (Linux programs under `linuxd`),
`clear`, `yield`, `fault` (null dereference: the kernel kills the shell thread and the
console stays up), `panic`.

## License

PrismOS is free to use, change and share for noncommercial purposes under the
[PolyForm Noncommercial License 1.0.0](LICENSE.md). Commercial use is not permitted.
See [NOTICE.md](NOTICE.md) for the copyright notice. The code under `third_party/smoltcp`
keeps its own license, [0BSD](third_party/smoltcp/LICENSE-0BSD.txt).
