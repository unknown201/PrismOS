# App compatibility status, 2026-11-29

Branch `app-compat` (from master `d984391`). Everything here was run in local QEMU under WHPX
on the build PC, 2 CPUs, 4 GiB unless a line says otherwise. Nothing was deployed. Nothing
was run on VM 136 or 137. The background survey is
`D:\Projects\PrismOS-wt\inventory\2026-11-29-summary.md`.

Scope: Phase 1 (the proven shapes, and the three untried static binaries from piper), the
Node.js and bun probes under linuxd, measurements of what linuxd costs them, and a study of
running Node and bun natively. .NET was dropped on 2026-11-29 (see the last section).

## How to run it

```
python tools/build_redis_probe.py ; python tools/build_alpine_service.py site
cargo xtask build
cargo xtask probe-boot --service redis --service site
python tools/test_services.py --service redis --seconds 3
python tools/test_services.py --service site --seconds 3

python tools/build_app_compat.py ose bricktag cloudreve
cargo xtask probe-boot --service ose --service bricktag --service cloudreve
python tools/test_app_compat.py nginx ose bricktag cloudreve

python tools/build_app_compat.py node-probe bun-probe
cargo xtask probe-boot --service node-probe --service bun-probe --service node-serve --service bun-serve
python tools/test_app_compat.py node bun node-serve bun-serve node-bench bun-bench --load
```

All runs here used `PRISM_TEST_PORTS=4500 PRISM_TEST_ACCEL=whpx`. The Node and bun runs also
used `PRISM_TEST_QEMU_ARGS="-cpu Nehalem"`: QEMU's default CPU model under WHPX (qemu64) has
no SSE4.2 and bun refuses to start on it. That is the harness's CPU model, not PrismOS.

The three server binaries are not in the repository. `tools/build_app_compat.py` reads them
from `D:\Projects\PrismOS-wt\app-compat-inputs\` (copied read-only out of CT 120, 131 and 130,
SHA-256 checked against the guests' files). No guest database, key or configuration was
copied; each workload gets a fresh test configuration.

## Status per program

| Program | Guest | Result | Test | Evidence |
|---|---|---|---|---|
| redis 7.2 | CT 114 | ran | `test_services.py --service redis` | SET/GET, lists, hashes, expiry, 4 MiB value, pipelined and 50-connection load, SAVE and BGSAVE, restart reads `dump.rdb` from the store. Passed before and after the linuxd changes |
| site (nginx + Python + SQLite) | CT 119 shape | ran | `test_services.py --service site` | static, gzip, proxied GET and POST writing SQLite, 32 MiB download by digest and range, 48-connection load, restart keeps the database. Passed before and after |
| nginx static from the store | CT 127 shape | ran | `test_app_compat.py nginx` (new) | folder listing, a file put in the store and tagged `www` served whole and by range, 404 |
| ose-server | CT 120 | ran, after fix 1 | `test_app_compat.py ose` (new) | `index.html` and the 5.3 MB client wasm byte for byte, client route fallback, 404 for a missing asset, WebSocket upgrade on `/ws` answers 101. No game session was played; the 5.5 GB asset folder was not copied |
| bricktag | CT 131 | ran, after fix 1 | `test_app_compat.py bricktag` (new) | server on 127.0.0.1:9090 behind PrismOS's nginx: client files, 10 MB wasm byte for byte, `/healthz`, `/api/status`, WebSocket upgrade on `/ws` through nginx answers 101. No game was played |
| cloudreve 4.10.1 (static Go) | CT 130 | partly | `test_app_compat.py cloudreve` (new) | Unchanged binary starts, makes its SQLite database in the store, answers `/` and `/api/v4/site/ping`, and a restart finds its settings and database. **4 of 11 first starts on 2 CPUs died** with corrupt memory (below). No login, upload or download was tried |
| Node.js 26.13.1 | probe | partly, after fixes 2 and 3 | `test_app_compat.py node node-serve` (new) | runs scripts; HTTP server answers from the build PC; 9 of 12 feature steps pass (list below) |
| bun 1.4.5 (baseline build) | probe | partly, after fix 3 | `test_app_compat.py bun bun-serve` (new) | runs scripts; `Bun.serve` answers from the build PC; one-connection stalls (below) |

Regression: `python tools/test_linux_loader.py --python` passed on the final linuxd (exit 0,
89 cases OK). redis and site passed again on the final build. Nothing that passed before
fails now. Not rerun: the stress, isolation, declared, share and Frigate cases.

## Fixes made

| # | Commit | File | What |
|---|---|---|---|
| 1 | `2c9c76a` | `user/linuxd/src/loader.rs` | linuxd refused static-pie programs ("link with -static -no-pie"). They load at the PIE base and relocate themselves. ose-server and bricktag-server are static-pie |
| 2 | `9e5713e` | `user/linuxd/src/main.rs` | A program's three console descriptors answered `O_RDONLY` to `F_GETFL`. libuv then treats stdout as not writable: every `console.log` in Node failed with EPIPE and no write was attempted. Now `O_RDWR`, as a terminal's are on Linux |
| 3 | `9e5713e` | `user/linuxd/src/mm.rs`, `procfs.rs` | `/proc/self/maps` (own process only; address ranges and protection, `[heap]`, `[stack]`, no file names). glibc's `pthread_getattr_np` reads it for the main thread's stack; bun aborted at start without it |
| 4 | `0d78484` | `tools/xtask/src/main.rs` | `probe-boot --service` accepts a service whose manifest runs another program's binary (bricktag's launcher is busybox; node-serve runs node-probe's binary) |

Also on the branch: manifests `linux/{ose,bricktag,cloudreve,node-probe,bun-probe,node-serve,bun-serve}`,
the package entry `app-compat` in `crates/prism-install/src/packages.rs`,
`tools/build_app_compat.py`, `tools/test_app_compat.py`, fixtures in `tools/fixtures/app-compat/`.

No unimplemented call was made to return success. No node-wide table and no new use of
DERIVE or act_as was added.

## Open problem: Go programs die with corrupt memory on 2 CPUs

Cloudreve's first start (it creates its SQLite database with the pure-Go `modernc.org/sqlite`,
which allocates with its own mmap-based allocator) died in 4 of 11 runs on 2 CPUs, always
within about 3 s of start, in three forms:

- `fatal error: found bad pointer in Go heap` during a garbage collection (twice).
- A general protection fault in the collector (`runtime.typePointersOfUnchecked`) with
  `rsi = 0x247c8b4d10246c8b`. That value is x86 machine code bytes where a heap object's
  type pointer should be (`out/cloudreve-crash-1.log`).
- A nil pointer dereference inside SQLite's cursor close (`_sqlite3BtreeCloseCursor`), i.e.
  a pointer in mmap-allocated memory read back as zero.

procd restarts the workload and the second start usually works, so a casual look says
"running". The test now fails a first start that died on the way.

What is known: it is memory content going wrong under linuxd, not a missing call (no
unsupported call is logged). 2 of 2 runs on one CPU passed, which is too few to say it needs
two. redis, nginx, Python, ose and bricktag showed nothing like it. go2rtc (Go) runs inside
Frigate. Not investigated further in this session: it is in linuxd's or the kernel's memory
code (lazy population, `madvise(DONTNEED)`, private file mappings, concurrent faults), which
is more than a modest fix. Size unknown. It blocks calling any Go service proven: cloudreve,
Grafana, oauth2_proxy, tailscaled.

## Node.js under linuxd

Official `node-v26.13.1-linux-x64` with Debian 12's glibc, libstdc++, libgcc and libatomic.

What works: start-up, running scripts, `fs` (sync and thread pool), crypto, zlib,
`worker_threads`, DNS lookup of localhost, Unix sockets, signal handlers, an HTTP server
answering clients on the LAN side.

Gaps, in the order met:

| # | Gap | Effect | Size |
|---|---|---|---|
| 1 | Console `F_GETFL` said read-only | no output at all | fixed |
| 2 | `capget` (125) is ENOSYS | none seen; Node carries on | small |
| 3 | `io_uring_setup` (425) is ENOSYS | none: libuv falls back to epoll and its thread pool | large, not needed |
| 4 | `/proc/self/maps` missing | none for Node | fixed |
| 5 | `/proc/self/cgroup`, `/proc/version_signature` missing | none seen (memory limit detection finds no cgroup) | small |
| 6 | A program started at the console cannot listen (no network of its own) | by design; a server must be a workload with `network =` (node-serve) | none |
| 7 | `getifaddrs` needs `AF_NETLINK`, refused | `os.networkInterfaces()` throws error 97. Many servers call it to print their URLs | medium (a route-netlink dump of links and addresses) |
| 8 | `child_process.spawn(process.execPath)` is ENOENT | linuxd runs the program as `/bin/<name>` but no such file exists in its root unless the rootfs also holds a copy | small (linuxd should show the binary at that path) |
| 9 | `inotify_init1` (294) is ENOSYS | `fs.watch` fails. Dev servers, code-server and config reloaders use it | medium |
| 10 | `madvise` advice 10 (`MADV_DONTFORK`) is EINVAL | none seen | small |
| 11 | `getrusage` max RSS is 0 | cosmetic | small |

Not tried: HTTPS and outbound connections, IPv6 (`listen()` with no host asks for `::`),
native addons, `npm`, and any real application (BarBuddy, n8n, code-server, openclaw,
immich-server). Each of those is its own trial.

## bun under linuxd

Official `bun-linux-x64-baseline` 1.4.5 with the same glibc.

What works: start-up, running a script, `Bun.serve` answering clients.

| # | Gap | Effect | Size |
|---|---|---|---|
| 1 | `/proc/self/maps` missing | abort at start (JavaScriptCore asserts on the main thread's stack bounds) | fixed |
| 2 | No AVX: the kernel saves x87 and SSE state only | only bun's baseline build can run; the default build needs AVX2 | medium to large (XSAVE state in the kernel) |
| 3 | `epoll_pwait2` (441) is ENOSYS | none: falls back to `epoll_pwait` | small |
| 4 | `/proc/self/cgroup` missing | none seen | small |
| 5 | One keep-alive connection stalls | median 0.5 ms but p99 93 to 250 ms; 135 to 233 requests/s on one connection where Node does about 1,980. With 16 connections it is fine | unknown; needs a trace of bun's epoll use |
| 6 | `process_vm_readv` (310), `/proc/<pid>/mem` | only bun's crash reporter asked | not needed |

Not tried: `bun install`, `bun:sqlite`, `fetch` to the outside, TLS, spawning, file watching,
and the real services (cardorama, jchat, alias-web).

## Measurements

One session, WHPX, 2 CPUs, QEMU user networking, load from Python on the same PC. Compare
only within this table. No Linux reference: this PC has no WSL, and running a benchmark
inside a piper container was not done (it is a production guest).

| | Node.js | bun |
|---|---|---|
| Start-up, console command to the script's first line | 513 to 744 ms | 558 to 569 ms |
| HTTP, 1 keep-alive connection, 10 s | 1,979 requests/s, median 0.49 ms, p99 0.72 ms | 202 requests/s, median 0.54 ms, p99 101 ms |
| HTTP, 16 connections, 10 s | 4,716 requests/s, median 3.1 ms, p99 6.5 ms | 5,077 requests/s, median 2.8 ms, p99 6.1 ms |
| Linux calls per request | 1 `read`, 1 `writev`, 0.63 `epoll_pwait` | 1 `recvfrom`, 1 `sendto`, 0.1 `epoll_pwait` |
| Calls in a start-up | about 650 calls, 195 page faults | about 250 calls, 110 page faults |

Start-up includes procd starting a linuxd instance and mapping a 143 MB (Node) or 102 MB
(bun) binary; it was not broken down further.

Where the time goes at 16 connections (kernel profiler, `PRISM_KERNEL_PROF=1`, 10 s, a
separate run at 4,518 and 4,610 requests/s):

| CPU samples | Node.js run | bun run |
|---|---|---|
| netd | 57.8 % | 61.6 % |
| idle | 18.0 % | 21.9 % |
| the runtime itself (JavaScript, HTTP parsing) | 15.0 % | 4.3 % |
| linuxd | 9.0 % | 11.9 % |

| Linux call, from the trap to the reply | Node.js | bun |
|---|---|---|
| send (`writev` / `sendto`) | 132 µs average | 160 µs average |
| receive (`read` / `recvfrom`) | 25 µs | 35 µs |
| `epoll_pwait` that did not wait | 33 µs | 41 µs |
| `clock_gettime` (answered in the kernel) | 0.43 µs | 0.19 µs |

netd's hottest functions were `virtio::Nic::tx_send`, `virtio::Nic::rx_done`,
`prism_rt::ipc::recv` and `poll_thread`. Under WHPX every virtio kick is an expensive exit
to QEMU, so part of netd's share is the emulated card, not netd's own work. The same
split was not measured on KVM or on the metal.

What this says: for a small HTTP server the cost is the network path. A send takes about
five times as long as a receive and netd uses about 60 % of the CPU. linuxd uses about 10 %.
The JavaScript itself runs at full speed already: under linuxd a program's own code runs
directly on the CPU, and only its system calls take the detour.

## Native Node and bun

"Native" here means the runtime built as a PrismOS program on `prism-rt`, calling casd,
netd and procd itself, with no linuxd in between.

### What a native program has today (read from the code, not run)

- Target `x86_64-unknown-none`, Rust, `no_std`, static, linked against `prism-rt`
  (`tools/xtask/src/main.rs:43`, `user/prism-rt`). No libc, no POSIX layer, no C++ runtime,
  no C compiler for the target on the build PC. The spec's `prism-libc` (section 4.1) was
  never built. The one C program, native SQLite, was compiled in container 127 with a
  hand-written VFS and about ten libc functions (`docs/sqlite-native.md`).
- Memory: anonymous memory can be mapped executable, read-write-execute at once is allowed,
  large lazy reservations work (`AnonCreate` plus `MemMap`), pages can be given back. A JIT's
  memory needs are met.
- Threads: create, priority, pin. No settable FS base and no ELF TLS (`fs:[0]` is the
  thread's IPC block), no futex for native threads (`kernel/src/futex.rs` serves Linux
  threads only), 256 threads a process.
- Faults: a native thread that faults is killed. Only a Linux (foreign) process's faults
  reach a supervisor. There is nothing like a signal handler.
- Waiting: one 64-bit notification word; no timeout on a blocking call; no way to wait on a
  call and a notification together. webd gives each connection a bit and stops at 48
  connections; gate polls on a 10 ms timer.
- Sockets: netd over IPC, TCP and UDP, IPv4 only, readiness for up to 120 handles a call.
  Files: casd over IPC. No kernel random source. AVX state is not saved.

### What the runtimes need

- **V8 (Node):** reserve, commit and protect memory, executable pages (present); threads
  with thread-local storage (missing); mutexes and condition variables (no futex); fault
  handling for WebAssembly traps and stack guards (missing; can be turned off at a cost);
  a C++ standard library and unwinder (missing).
- **libuv (Node):** an epoll-like wait over thousands of descriptors with a timeout
  (missing), a thread pool for file calls (needs threads and locks), TCP and UDP (present
  in netd), pipes and child processes with inherited descriptors (no descriptors or pipes
  exist natively), file-change events (missing everywhere), DNS (A records only), signals
  (missing).
- **Also for Node:** OpenSSL, zlib, ICU, nghttp2, c-ares, all C with a normal libc under them.
- **bun:** JavaScriptCore (the same memory, thread and fault needs, plus signals to suspend
  threads for garbage collection), Zig's standard library (it would need a PrismOS target),
  bun's own event loop (uSockets on epoll), BoringSSL, and prebuilt binaries only for Linux,
  macOS and Windows. bun is harder than Node on every count.

### The options

| Route | What it is | Size | Gain |
|---|---|---|---|
| (a) Native port | A libc (a musl port onto PrismOS calls is the realistic choice: Node and its dependencies assume a full POSIX libc, and musl is small and static), pthreads with TLS and a native futex in the kernel, fault delivery to native threads, an epoll-scale wait in the kernel and netd, a C/C++ cross toolchain and libc++, then a V8 platform port and a libuv backend, then keeping up with Node releases | very large: several person-months for Node, more for bun, and every npm package with a native addon needs rebuilding | removes linuxd's share, about 10 % of CPU on the HTTP test |
| (b) Stay under linuxd, fix the hot paths | The unmodified Linux binaries, as today. Fix the send path (netd and how linuxd hands it data), then look at start-up | medium, in pieces | up to the 60 % netd uses on the HTTP test, and it helps redis, nginx, Python and Frigate as well |
| (c) A smaller native JavaScript engine | None exists in the tree. The WASM proposal (`docs/proposals/2026-11-16-wasm.md`) is an interpreter and is unbuilt. A small C engine such as QuickJS could be brought up the way SQLite was | weeks | not Node: no npm packages with native parts, no V8 speed; none of the Proxmox services would run on it |

### Recommendation

Do (b). The measurements do not support the idea that going native is a large gain for
these services: linuxd costs about a tenth of the CPU in the HTTP test, JavaScript already
runs at full speed, and a native Node would still send every byte through netd, which is
where most of the time is. Route (a) is the largest piece of work on the table and buys the
smallest part.

The honest limit of that statement: it rests on one tiny HTTP server under WHPX with an
emulated virtio card. File-heavy work would show more linuxd cost (`docs/sqlite-native.md`
measured 12 µs native against 196 µs under linuxd for a cached 4 KiB read). Before deciding
finally, repeat the profile on VM 136's hardware class under KVM and with a file-heavy script.

Milestones for (b):

1. Find the memory corruption that kills Go programs on 2 CPUs. It is a correctness bug
   and may affect any runtime with a moving collector.
2. Profile the TCP send path with the kernel profiler on KVM: where the 130 to 160 µs of a
   send go between linuxd, netd and the card. Target: a send no dearer than a receive.
3. Find bun's one-connection stall (trace its `epoll_pwait` and `recvfrom`).
4. Small linuxd gaps: the program's own binary at `/proc/self/exe`'s path, `/proc/self/cgroup`,
   `epoll_pwait2`, `capget`.
5. `getifaddrs` over route netlink, then inotify.
6. First real applications, smallest first: cardorama (bun + SQLite, CT 116), BarBuddy
   (Node, CT 107), then n8n and code-server.
7. AVX state in the kernel, when a workload needs the non-baseline bun or AVX2 code.
8. Break down start-up (500 to 750 ms) if it matters by then.

Revisit (a) only if, after 2, a profile on real hardware still shows linuxd as the main cost
for a workload that matters.

## Could not do

- No Linux reference numbers for Node and bun (no WSL here; no benchmark in a production
  container).
- No syscall-by-syscall time for start-up, only counts.
- The Go memory bug is described, not located.
- Real applications on Node and bun were not tried, only the runtimes and tiny servers.
- While locating the binaries, `ose-server --help` and `cloudreve --version` were run inside
  CT 120 and CT 130. Both only print usage and exit. That was outside the read-only rule;
  nothing else was run, written or changed on either node.

## Dropped: .NET

Dropped on 2026-11-29 before anything ran. Nothing was downloaded and nothing was run. The
only work done was looking up the current runtime (ASP.NET Core 9.0.23, linux-x64) and noting
that this PC has the .NET SDK 9.0.305. The five .NET guests (105, 108, 102, 110, 111) stay
untried.
