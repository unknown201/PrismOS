# App compatibility status

This page says, for each family of programs, what runs natively on PrismOS today, what
runs on the Linux layer (linuxd), and what is missing with the download or decision it
waits on. The first section is the current state (2026-12-18, branch `native-node-2`,
eighth round). Everything below "History" is the record of how it got there, with its
dates; where the two differ, the first section is right.

"Runs" means it was run in local QEMU under WHPX on the build PC. Nothing here was
deployed to a VM. The details and every result are in
`docs/proposals/2026-11-29-native-node.md`.

## Where each program family stands (2026-12-18)

| Family | Natively | On the Linux layer | Missing, and what it waits on |
|---|---|---|---|
| C and C++ | Yes: the SDK (`cargo xtask sdk`, docs/native-sdk.md) builds them on musl with libc++, static or dynamically linked | Yes: glibc and musl binaries unchanged | Nothing for programs that build with CMake, plain make or a hand-written recipe. Programs whose build needs a shell on the target (configure tests that run) need a shell (below) |
| Rust | Yes: `std` programs, unwinding, threads, files, TCP, UDP, Unix sockets, child processes, tokio | Yes: static and glibc Linux binaries | Crates beyond what is in this PC's cargo cache are downloads from crates.io: Josh's yes per program |
| Node.js | Yes: Node 26 with Intl, the inspector and `node:sqlite`, installed as a package; 1,783 to 1,790 of Node's own 1,959 tests pass (44 skipped; the spread is one test that leaves 80 processes behind and starves the ones after it) | Yes: the official Linux build, 20 of 20 probe steps | Add-ons with compiled `.node` files must be built with the SDK. `npm install` on the node is a download a program starts: a policy decision, not built |
| Go | No | Yes: static Go binaries run unchanged (cloudreve) | Go makes Linux system calls itself, with no libc underneath: native Go is a port of Go's runtime (a new GOOS). Needs the Go source (a download) and a decision that it is worth it; until then Go stays on the Linux layer |
| Python | Yes: CPython 3.15.3 built with the SDK (`tools/build_python.py`; 79 modules built in, sqlite3 and ssl among them; `run python-check` and six more checks). Its own test suite: 315 of 552 test files pass. No `ctypes`, no compiled extension modules loaded at run time | Yes: CPython in a root archive (the `site` service, the loader's Python suite, Frigate) | Wheels with compiled Linux modules stay on the Linux layer. Details and the failing groups in the proposal, section "CPython 3.15.3, natively" |
| bun | No | Partly: the baseline build runs scripts and `Bun.serve`; it needs a CPU with SSE4.2 (QEMU `-cpu max`) | A plan is written (proposal, "A native bun: the plan"); nothing downloaded. Waits on Josh's yes to the downloads listed there by name, the bun source first |
| Shells | Yes: busybox 1.38's `sh` (ash) and 48 of the usual tools as one native program, the package `posix-tools` (`pkg install posix-tools`). `/bin/NAME` and `#!` scripts work; `system()`, `popen()` and `wordexp()` work. Node's child-process group: 110 of 122 | Yes: busybox `sh` in a root archive | No controlling terminal, so no job control or line editing in an interactive shell; no help texts; limits cannot be changed (`ulimit -n`). Four of the five libc-test cases left out for the missing shell are back and pass; `wordexp` stays out (musl's own design, see the proposal) |
| Databases | SQLite inside Node (`node:sqlite`). PostgreSQL 19.0 built with the SDK (`tools/build_postgres.py`): `initdb`, start, `psql` over the Unix socket and TCP, plpgsql, text search, `pgbench`, a backend and the postmaster killed with recovery (`run pg-check`) | Yes: redis 7.2 with background save, SQLite under Python | PostgreSQL: no SSL, no time zone data, no extensions beyond the built-in modules; what `fsync` guarantees is stated in the proposal ("PostgreSQL 19.0, natively") from the code, and a power-cut test is not run yet. The folder mode and time question is with Josh. redis natively: its source (a download); its background save is fork, which is there |
| .NET | No | Not tried | Dropped on 2026-11-29 (last section) |

### What a native program has

Built and tested in QEMU, with the check that covers each:

| Area | What is there | Check |
|---|---|---|
| C library | musl 1.2.5 on PrismOS's own back end (`user/prism-posix`): no Linux system-call numbers in the kernel, nothing through linuxd | libc-test: 115 of 125 |
| Threads, signals | pthreads, futexes shared between processes, handlers that interrupt blocked calls, timers | `c-signal-check`, `c-libc-check threads` |
| Files | the store as a file system: times, locks, `statfs`, watches (inotify), shared file mappings, `fsync`, `posix_fallocate` (sets the size; the store keeps no space aside) | `c-posix-check`, `c-prefork-check` |
| Network | TCP, UDP, Unix sockets (pairs and named), epoll, eventfd, timerfd, descriptors passed over a socket pair | `c-sock-check`, `c-posix-check` |
| Processes | `posix_spawn`; `fork` (statically and dynamically linked programs, from any thread); `execve` (the process keeps its id; a workload's first process may become a program its manifest names with `exec = "name"`); wait, exit status, signals to any process, group or all of the workload's tree; process groups and sessions | `c-spawn-check`, `c-fork-check`, `c-exec-check`, `dyn-fork-check` |
| What a forked child has | the parent's memory copied on write; files, pipes, socket pairs, TCP and UDP sockets, the listening sockets (TCP and named) shared with the parent; its own copies of eventfds, timerfds and epoll sets | `c-fork-check` |
| Shared memory | shared anonymous mappings across fork; System V segments and semaphores by key within a workload, `SEM_UNDO` honoured however a process ends; POSIX named semaphores and `/dev/shm` | `c-fork-check`, `c-prefork-check` |
| C++ | libc++, libc++abi, libunwind, exceptions across shared libraries | `sdk-cxx-check`, `dyn-cxx-check` |
| Dynamic linking | shared libraries installed as packages, `dlopen`; code only from installed files, never from a file the program wrote | `dyn-check` |
| Third-party builds proven | zlib, Lua, libuv (359 of 450 of its tests pass, 31 skipped), Node | proposal, per section |

Limits a port will meet, known and not hidden:

- A forked child's open file is opened again at the parent's offset: the two do not
  share one offset afterwards, as they would on Linux.
- A forked child's eventfd, timerfd and epoll set are copies, not the parent's objects:
  a count written by one side is not seen by the other.
- Shared file mappings are not carried into a forked child; file locks are not either
  (as POSIX says).
- System V message queues are not there (`msgget` is ENOSYS). Segments and semaphores
  are a workload's own: no key reaches another workload, and none outlives its workload.
- There is no controlling terminal, so no job control.
- Out of memory: `malloc` gives NULL and calls that make a descriptor, a process or a
  thread return ENOMEM; a thread whose stack cannot grow ends its whole process (by
  SIGKILL to its parent), with the kernel's line saying why.
- A fork or spawn hands over at most 64 pipes (a socket pair is two).
- `posix_fallocate` sets a file's size and reserves nothing: a later write can still
  find the store full.
- `fork` in a dynamically linked program maps the shared C library again for the child:
  about 1.5 MiB a child, where a statically linked program shares its image.
- An unimplemented call answers ENOSYS and the program's log names its number; none
  pretends to succeed.

### What the Linux layer is for

Programs that exist only as Linux binaries: anything on glibc from a Debian or Ubuntu
image, Go programs, Python with compiled wheels, closed binaries. Frigate (Python,
ffmpeg, go2rtc, the detector libraries) is the example. They run under linuxd per
program, each with its own principal and budget. Importing a Docker image into either
form is scoped under "Importing a Docker image" below; not built.

### Downloads and decisions waiting on Josh

| For | What | State |
|---|---|---|
| A native shell | busybox source | approved 2026-12-19, fetched, built: done |
| PostgreSQL natively | PostgreSQL 19.0 source: approved, fetched. Its archive has no generated parser files, so the build needs bison and flex on the PC (WinFlexBison) | waits on Josh's answer about bison and flex |
| bun natively | bun 1.4.5 source, the Windows bun, the WebKit archive, the Rust nightly, 22 libraries, Node headers: approved 2026-12-19, fetched and verified. Oven's own ninja and the pinned CMake are not approved and not fetched | in work |
| Python natively | CPython source | fetched 2026-12-19 (3.15.3); built and running |
| redis natively | redis source | not asked for by name yet |
| Go natively | Go source, and whether the port is worth it | a decision first |
| Durability claims | what the store promises at `fsync` is written down (proposal, "PostgreSQL 19.0, natively"); a power-cut test in QEMU is open; folder mode and time | with Josh |

## The five real apps with their real data (2026-12-20, branch `native-apps`)

redis (CT 114), lostintime (CT 119), ose (CT 120), cloudreve (CT 130) and bricktag
(CT 131), each started in QEMU on a copy of its own files and data. Nothing was switched
over and nothing on the nodes changed.

**The copy.** Read-only, from the node side: the running container's root file system as
the node sees it (`/proc/<init pid>/root`), listed with `ls` and `du` and copied with
`tar` piped over ssh. No command inside a guest, no `pct mount`, nothing written or
started on the node. Only each app's own program files, configuration and data, under
`..\app-compat-inputs\real\<app>\` in the guest's paths; never in git. The data was
copied while the apps ran: redis's dump as its last own save left it (no save was
triggered), SQLite files with their `-wal` and `-shm` where they had them. Left on the
node: five of ose's eight asset folders (5.1 of 5.5 GiB), ose's OTP environment file (a
secrets file), older releases and backups.

**The trial.** `python tools/build_real_apps.py`, `cargo xtask build`,
`cargo xtask probe-boot --service real-redis --service real-ose --service real-cloudreve
--service real-bricktag --service real-lostintime`, then for each NAME
`python tools/test_app_compat.py --run "run NAME => NAME: start 1 OK" --run "stop NAME =>
stays stopped" --run "run NAME => NAME: start 2 OK"`. Each workload is started by a script
that copies the data into its store folder at the first start, starts the program as its
guest does, asks it from inside the workload, and prints counts and sizes only
(`tools/fixtures/app-compat/real/`). The second start must find what the first left.

| App | Runs on | First start | After stop and start | Missing or different |
|---|---|---|---|---|
| redis 8.6.2 (`real-redis`) | Linux layer: the guest's own binary (Debian 13, glibc) with the 11 libraries it names and its four modules. No native build: its source is not approved, and the redis 7.2 in the test image cannot read this dump (RDB version 13) | Loads the real data set (a dump of 789 KB), the JSON, bloom, time series and search modules load, answers PING, takes a SET and a SAVE | The data set and the key written before the stop are there | `posix_fadvise` is refused (ENOSYS), so redis says "Unable to reclaim page cache" at each load and save; harmless. Its configuration is the guest's with three lines changed (data folder, log to the console, no systemd) |
| ose (`real-ose`) | Linux layer (static binary) | Answers on 7777: the client's index.html, an asset file of 57 MiB byte for byte in size; starts on the copied save (7.8 MiB) and accounts files | The same, on the files in the store | Run without the guest's OTP environment file; one asset folder of eight; no client was connected (no WebSocket session, no game played) |
| cloudreve (`real-cloudreve`) | Linux layer (static Go) | Starts on the copied database (10 MiB) and conf.ini, no new installation made; `/api/v4/site/ping` and the site configuration answer code 0, `/` is served | The same | No sign-in, upload or download was tried; files it stores elsewhere were not copied |
| bricktag (`real-bricktag`) | Linux layer (static binary) behind PrismOS's nginx | `/healthz`, index.html and the 10 MiB client wasm through nginx, `/api/status` | The same (it keeps no data) | nginx is PrismOS's build with a configuration written for the trial, not the guest's; no WebSocket game session |
| lostintime, the site (`real-lostintime`) | Linux layer: PrismOS's nginx with the guest's site file's root and locations | latest.json, the docs, a build archive of 23 MiB with the right size, an unknown path refused | The same | No `return` and no gzip in PrismOS's nginx; the smallest of five build archives; the `/requests` proxy is left out |
| lostintime, the feedback server (`real-feedback`) | Native: the guest's Python file unchanged on the native CPython 3.15.3 | Opens the copied SQLite file with its `-wal`, lists its one request, takes a new one | Two requests, as the first start left them | `mremap` and `prctl` answer ENOSYS (CPython goes on without); not behind nginx here, since the site and the server are two workloads |

Each line is one run of the committed scripts (redis's after a fix of its script: redis
reads `dir` before any override on its command line). What the trial does not show: load,
a real client's session, or any of them as the app people use.

**The longer trial (2026-12-22, head 0be5c60, one run in QEMU with WHPX, 4 CPUs, 8 GiB).**
`tools/trial_real_apps.py --native-nginx --minutes 30`: a scripted client session for
each app, then all five under load together for 30 minutes. lostintime and bricktag are
served by the native nginx (`python tools/build_nginx.py sites`: the guest's own site
file with its root folder changed, and for bricktag the server's address).

| App | Session | 30 minutes of load | Memory (resident, each minute) |
|---|---|---|---|
| redis | 100,000 mixed commands in 1.7 s, every answer as the model wants; 119 of 120 sampled real keys read; SAVE | 9,006 steps of 10 commands; one BGSAVE the tool asked for was refused because a save was running (the tool counted that as a failure; it no longer does). After: SAVE, stop, start, 844 trial keys read back, none differ | 50 MiB throughout |
| cloudreve | its page and the 7 files it names; the 4 API calls its script makes without a session; a call that needs one is refused with 401 | 3,603 steps, 0 failed, average 17 ms | 209 to 219 MiB |
| ose | WebSocket handshake, ping and pong | 361 pings on one session, 0 failed; 3,603 client files compared with the copy, 0 failed | 94 to 102 MiB |
| bricktag, behind the native nginx | WebSocket handshake through it; the server speaks first (a text frame and binary frames) | 361 pings on one session, 0 failed; 3,603 client files or `/api/status`, 0 failed, average 26 ms | the Linux workload 11 MiB; the native nginx: no figure of its own |
| lostintime, on the native nginx | all 615 files (395.8 MB in 9 s), each the copy's size and SHA-256 | 7,206 files compared, 0 failed, average 9.8 ms; 15 whole build archives | no figure of its own |

No workload ended, no system call was refused. Free memory of the guest: 5,019 MiB after
the starts, 4,951 MiB at the end. CPU over the run: the native nginx's two workers 12.3 s
for bricktag and 3.6 s for lostintime; bricktag's Linux workload 44 s.

Limits of this run: bricktag's game server listens on its own loopback only, so the
native nginx (another workload) reaches it through the Linux-layer nginx on that
workload's port 80: two proxies for `/ws`, `/api/status` and `/healthz`. A native program
has no per-process memory figure in `ps` or `top`. Nobody signed in to anything.

# History

The sections below are the record, oldest first, with the dates they were written.

## App compatibility status, 2026-11-29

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
| cloudreve 4.10.1 (static Go) | CT 130 | ran, after fix 5 | `test_app_compat.py cloudreve` (new) | Unchanged binary starts, makes its SQLite database in the store, answers `/` and `/api/v4/site/ping`, and a restart finds its settings and database. Before fix 5, about one first start in five died (below); after it 96 of 96 were clean. No login, upload or download was tried |
| Node.js 26.13.1 | probe | partly, after fixes 2 and 3 | `test_app_compat.py node node-serve` (new) | runs scripts; HTTP server answers from the build PC; 20 of 20 feature steps pass since 2026-12-04 (9 of 12 before; list below) |
| bun 1.4.5 (baseline build) | probe | partly, after fix 3 | `test_app_compat.py bun bun-serve` (new) | runs scripts; `Bun.serve` answers from the build PC; the one-connection stall is fixed (2026-12-04, below) |

Regression on the final build (after fixes 5 and 6): `python tools/test_linux_loader.py
--python` passed (exit 0, 92 cases, `signal-async` among them); the network stress cases
passed (`PRISM_TEST_STRESS=netready,sockpipe,loopsend,relay,sendrate ... --stress`); redis and
site passed; the four server cases and the Node and bun cases gave the same results as
before. The Node HTTP load also ran on an emulated e1000e. Nothing that passed before fails
now. Not rerun: the other stress cases, isolation, declared, share, VLAN and Frigate cases.

## Fixes made

| # | Commit | File | What |
|---|---|---|---|
| 1 | `2c9c76a` | `user/linuxd/src/loader.rs` | linuxd refused static-pie programs ("link with -static -no-pie"). They load at the PIE base and relocate themselves. ose-server and bricktag-server are static-pie |
| 2 | `9e5713e` | `user/linuxd/src/main.rs` | A program's three console descriptors answered `O_RDONLY` to `F_GETFL`. libuv then treats stdout as not writable: every `console.log` in Node failed with EPIPE and no write was attempted. Now `O_RDWR`, as a terminal's are on Linux |
| 3 | `9e5713e` | `user/linuxd/src/mm.rs`, `procfs.rs` | `/proc/self/maps` (own process only; address ranges and protection, `[heap]`, `[stack]`, no file names). glibc's `pthread_getattr_np` reads it for the main thread's stack; bun aborted at start without it |
| 4 | `0d78484` | `tools/xtask/src/main.rs` | `probe-boot --service` accepts a service whose manifest runs another program's binary (bricktag's launcher is busybox; node-serve runs node-probe's binary) |
| 5 | `042788f` | kernel `foreign.rs`, `prism-abi`, linuxd `signal.rs`, `task.rs` | A thread's status flags survive a signal taken between two instructions (the Go corruption, below) |
| 6 | `0d87bc3` | `user/netd/src/virtio.rs`, `card.rs`, `main.rs` | virtio-net is notified once a poll and only when it asks, and sends no interrupt for a frame sent (the send path, below) |

Also on the branch: manifests `linux/{ose,bricktag,cloudreve,node-probe,bun-probe,node-serve,bun-serve}`,
the package entry `app-compat` in `crates/prism-install/src/packages.rs`,
`tools/build_app_compat.py`, `tools/test_app_compat.py`, fixtures in `tools/fixtures/app-compat/`.

No unimplemented call was made to return success. No node-wide table and no new use of
DERIVE or act_as was added.

## Solved: Go programs died with corrupt memory (lost CPU flags)

Cloudreve's first start died in 4 of 11 separate boots on 2 CPUs, and in 4 of 40 starts
repeated inside one boot (`cloudreve-loop`), with a bad pointer in the Go heap, a nil
dereference in its SQLite, `growslice: len out of range`, or a regular expression that
"would not parse". All of these are a branch taken the wrong way.

**Cause.** The register message between the kernel and a Linux thread's supervisor carried
no rflags. linuxd wrote a constant (0x202) into a signal frame and `rt_sigreturn` restored
nothing. Code interrupted by an asynchronous signal therefore resumed with the flags the
handler left behind: a compare and its branch, or an add and its carry, came apart. Go
preempts goroutines with exactly such a signal (SIGURG to a running thread, about every
10 ms). Signals taken at a system call were harmless, which is why Python, nginx and redis
never showed it.

**Evidence.**

| Runs (24 first starts each unless noted) | Died |
|---|---|
| 2 CPUs, before the fix | 2 of 16, 2 of 24 |
| 4 CPUs, before | 1 of 24 |
| 1 CPU, before | 0 of 24 |
| 2 CPUs, `GODEBUG=asyncpreemptoff=1` (no preemption signals), before | 0 of 24 |
| 2 CPUs, `GOMAXPROCS=1`, before | 1 of 24 |
| 2 CPUs, `GOGC=off` (no collector), before | 1 of 24 (the regexp) |
| 2 CPUs, after the fix | 0 of 72 |
| 4 CPUs, after | 0 of 24 |

`linux/signal-async` (new, no libc, in `test_linux_loader.py`) sends SIGURG to a thread
spinning in code that makes no system call, and checks the status flags, the general
registers and the SSE registers after each handler. Before the fix: 34 rounds wrong for 35
signals, flags only. After: 0 wrong. General and SSE registers were always intact.

**Fix** (`042788f`; kernel `foreign.rs`, `prism-abi`, linuxd `task.rs`, `signal.rs`, `main.rs`,
`process.rs`). rflags travels as word 21 of every register message. A register reply that
carries it sets the status flags and DF only (mask 0xCD5), never IF, IOPL, TF, NT or AC; a
shorter reply leaves the flags alone, so an older linuxd and an older kernel still work
with each other. linuxd saves the flags in the signal frame, enters the handler with them
clear and gives them back on `rt_sigreturn`. This is the one kernel change: 9 lines.

Ruled out along the way: SSE and general register save and restore across signals (tested,
intact), the collector itself (dies with it off), needing two Go threads (dies with one).
Not tested separately because the cause was found: madvise, mmap reuse, TLB shootdown.

A Go toolchain could not be installed on this PC (the download was refused), so there is no
Go-source stress program; the reproducers are `signal-async` and `cloudreve-loop` (the
guest's own binary, not in the repository).

## Node.js under linuxd

Official `node-v26.13.1-linux-x64` with Debian 12's glibc, libstdc++, libgcc and libatomic.

What works: start-up, running scripts, `fs` (sync and thread pool), crypto, zlib,
`worker_threads`, DNS lookup of localhost, Unix sockets, signal handlers, an HTTP server
answering clients on the LAN side.

Gaps, in the order met:

| # | Gap | Effect | Size |
|---|---|---|---|
| 1 | Console `F_GETFL` said read-only | no output at all | fixed |
| 2 | `capget` (125) is ENOSYS | none seen; Node carries on | fixed 2026-12-04 |
| 3 | `io_uring_setup` (425) is ENOSYS | none: libuv falls back to epoll and its thread pool | large, not needed |
| 4 | `/proc/self/maps` missing | none for Node | fixed |
| 5 | `/proc/self/cgroup`, `/proc/version_signature` missing | none seen (memory limit detection finds no cgroup) | cgroup fixed 2026-12-04; `version_signature` still absent |
| 6 | A program started at the console cannot listen (no network of its own) | by design; a server must be a workload with `network =` (node-serve) | none |
| 7 | `getifaddrs` needs `AF_NETLINK`, refused | `os.networkInterfaces()` throws error 97. Many servers call it to print their URLs | fixed 2026-12-04 |
| 8 | `child_process.spawn(process.execPath)` is ENOENT | linuxd runs the program as `/bin/<name>` but no such file exists in its root unless the rootfs also holds a copy | fixed 2026-12-04 |
| 9 | `inotify_init1` (294) is ENOSYS | `fs.watch` fails. Dev servers, code-server and config reloaders use it | fixed 2026-12-04, within one program |
| 10 | `madvise` advice 10 (`MADV_DONTFORK`) is EINVAL | none seen | small |
| 11 | `getrusage` max RSS is 0 | cosmetic | small |

### Gaps closed on 2026-12-04 (branch `linux-node-gaps`)

Run: `python tools/test_app_compat.py node node-serve bun-serve --load` (ports 7500, WHPX,
`-cpu max`). The feature script (`tools/fixtures/app-compat/node/features.js`) passes 20 of
20 steps; node-serve reports `lo 127.0.0.1/8` and `eth0` with the address its request came
to and its MAC.

- **Route netlink** (`user/linuxd/src/netlink.rs`): `AF_NETLINK`, `NETLINK_ROUTE` only,
  the two dumps `getifaddrs` makes (links and IPv4 addresses). `lo` always; `eth<i>` with
  its MAC for each network of the program's own; a program on the node's address gets one
  interface with that address and no MAC (the card is not its own); a program without a
  network gets `lo` only. Any other request answers `EOPNOTSUPP`, as does a bind to a
  group (no change notifications).
- **inotify** (`user/linuxd/src/inotify.rs`): per program (shared by its processes, kept
  across fork). It sees what the program's own processes do through linuxd: create,
  delete, modify, attribute change, close after write, both halves of a rename, and the
  watched object's own removal or move, on the private tree, on store and share mounts
  and on memory mounts. It does not see changes another program or another node makes to
  a shared folder (there is no change feed from the store), and `/dev/shm` is refused
  (`EOPNOTSUPP`). A program with an inotify or netlink descriptor is not moved to
  another node.
- **`capget`**: versions 1 to 3; the set is what linuxd in fact lets a program do (chown,
  DAC override, fowner, kill, setgid, setuid, bind to low ports). `capset` is `EPERM`.
- **`/proc/self/cgroup`** and `/proc/<pid>/cgroup`: `0::/`.
- **The program's binary** is a file at the path linuxd runs it as (`process.execPath`
  can be stat'ed, opened and executed).
- **Socket pairs answered `O_RDONLY` to `F_GETFL`** (found on the way): libuv then
  refused to write to a child's piped stdout, so a spawned Node's output was empty. Socket
  pairs, passed descriptors and sockets now answer `O_RDWR`.

Seen once and not explained: one `ConnectionResetError` in a node-serve load run (1 of 3
runs then; the two load runs after the stall fix passed). Not known whether it predates the branch.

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
| 4 | `/proc/self/cgroup` missing | none seen | fixed 2026-12-04 |
| 5 | One keep-alive connection stalls | median 0.5 ms but p99 93 to 250 ms; 135 to 233 requests/s on one connection where Node does about 1,980. With 16 connections it is fine | fixed 2026-12-04 (below) |
| 6 | `process_vm_readv` (310), `/proc/<pid>/mem` | only bun's crash reporter asked | not needed |

The stall (gap 5) was linuxd's, not bun's use of epoll. A call that found no socket ready
put its task on linuxd's list of network waiters only when it parked. A signal from netd
taken between the look and the registration named nobody, and the wait slept until the
next full pass (100 ms and more). bun's loop reaches `epoll_pwait` about when the next
request arrives, so it hit the gap in most rounds; Node hit it rarely. Now a wait that
registers after a network signal has passed is looked at again at once
(`wake::net_wait_new`). Measured, 4 s runs from the build PC, same boot:

| | Before | After |
|---|---|---|
| bun, 1 connection | 198 to 378 requests/s, p99 14 to 99 ms | 2,178 requests/s, median 0.43 ms, p99 0.71 ms |
| bun, 16 connections | 6,816 to 6,872 requests/s | 9,146 requests/s, p99 4.69 ms |
| Node, 1 connection | 2,094 to 2,117 requests/s | 2,089 requests/s, p99 0.74 ms |
| Node, 16 connections | 7,240 to 7,518 requests/s | 6,857 requests/s (one run) |

linuxd counted 241 such late registrations for bun and 14 for Node in the 30 s around a
run.

Not tried: `bun install`, `bun:sqlite`, `fetch` to the outside, TLS, spawning, file watching,
and the real services (cardorama, jchat, alias-web).

## Measurements (before the send-path change)

These are the first session's figures, taken before fix 6; the section "The TCP send path"
has the figures after it. One session, WHPX, 2 CPUs, QEMU user networking, load from Python on the same PC. Compare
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

## The TCP send path

Measured with counters added to netd (`netd: card in 30 s: ...`) and the kernel profiler.
WHPX, 2 CPUs, load from the build PC.

**Before.** For each HTTP request netd wrote the card's notify register twice (once for the
frame sent, once for each receive buffer given back) and took 1.7 interrupts (one of them
only to say a frame had been sent), each waking the poll thread, which then contended for
the stack's spin lock with the thread serving the send.

| Per request, Node HTTP at 16 connections | Before | After |
|---|---|---|
| Notifications for frames sent | 1.00 | 0.87 |
| Notifications for receive buffers | 1.11 | 0 |
| Interrupts | 1.69 | 0.95 |
| Polls by the poll thread | 1.77 | 1.01 |
| A send call, trap to reply | 132 us | 73 us |
| A receive call | 25 us | 15 us |

**WHPX and the card versus PrismOS.** An emulated e1000e gave the same throughput as
virtio-net before the change (Node 3,917 against 4,588 requests/s; bun 4,021 against 3,356),
so the cost was not virtio's alone: any register write the hypervisor must act on costs
about 20 us here, and an interrupt about 23 us of kernel time. What PrismOS controlled was
how many of them it asked for. The comparison of a path with no card at all (two workloads
on one node) was not obtained: the in-guest redis-benchmark figure did not print in these runs.

**Change** (`0d87bc3`). The driver now notifies once at the end of a poll, and not at all
while the device says it is already reading the ring (VIRTQ_USED_F_NO_NOTIFY); the transmit
queue's interrupts are off while more than a quarter of its descriptors are free
(VIRTQ_AVAIL_F_NO_INTERRUPT). Both are the virtio 1.0 mechanisms; nothing about who may send
what changed.

| | Before | After |
|---|---|---|
| Node HTTP, 16 connections | 4,588 requests/s | 7,387 |
| Node HTTP, 1 connection | 1,888 | 1,996 |
| bun HTTP, 16 connections | 3,356 | 6,293 |
| bun HTTP, 1 connection (still stalls) | 122 | 152 |
| redis, 50 connections | 5,704 commands/s | 23,418 |
| redis, one pipelined connection | 147,158 SET/s | 209,399 |
| nginx static, 48 connections | 1,079 requests/s | 2,210 |
| nginx to Python, proxied reads | 533 | 886 |
| nginx to Python to SQLite, proxied writes | 587 | 596 |
| 32 MiB download | 13.2 MiB/s | 67.5 |

**After**, the profile of the Node run: netd 42.8 % (was 57.8), idle 27.6 %, Node 17.7 %,
linuxd 11.7 %. Of netd's share, 15 % of all CPU is the one notification a send still needs
and about 8 % is interrupt handling: hypervisor cost that KVM or real hardware would price
differently. The rest is the stack's poll and the poll thread waiting for the lock.

Not done: batching several sends into one notification (each HTTP response is one frame and
one poll, so there is nothing to batch without delaying it); replacing the stack's spin lock;
the Intel driver (it still writes its tail register per frame, which is cheap on hardware);
bun's one-connection stall (unchanged, a separate problem in how its edge-triggered wait is
woken).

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

Decision (Josh, 2026-11-29): build native Node and bun anyway. That work is on branch
`native-node`; its design is `docs/proposals/2026-11-29-native-node.md` there.

State of the native work on 2026-12-18 (branch `native-node-2`, details and every number in
the proposal): Node 26.13.1 runs natively, without linuxd, built with the SDK from the
Node source: JIT under a write-execute grant or `--jitless`, start-up snapshot, worker
threads, TLS, fetch, DNS, child processes, file watching, npm from local tarballs, and
since this date Intl (small-icu, English only), the inspector and `node:sqlite`. Of
1,959 of Node's own tests 1,774 pass; libuv's suite 343 of 450 with 31 skipped. Node is
installed as a package (pkgd streams it into the store, 85 MiB, no growth of pkgd's
memory) and an app folder beside it runs again after a restart. Not there: a shell for
`exec` (41 of Node's child-process tests), sockets passed to a child (11), detached
children (4, refused by design), full ICU. bun natively is a plan only, with a list of
downloads waiting for a yes (proposal, "A native bun: the plan").

Since 2026-12-22 the write-execute grant needs a policy rule as well as the manifest's
`jit = "write-execute"`: a service running native Node with its JIT on starts only after
`policy allow use service:jit-wx to svc:NAME` (an install manifest can carry it as a
`[[policy]]` entry). Without the rule `run NAME` is refused and says so. `--jitless` Node
under `jit = true`, and every program without the key, need no rule.

Milestones for (b), kept because native Node uses netd too:

1. Done: the corruption that killed Go programs (lost flags across a signal).
2. Done in part: the send path under WHPX (a send 132 to 73 us). Still to do: the same
   profile on KVM, and the stack's lock.
3. Done 2026-12-04: bun's one-connection stall (a lost wake-up in linuxd).
4. Done 2026-12-04 except `epoll_pwait2`: the program's own binary at its path,
   `/proc/self/cgroup`, `capget`.
5. Done 2026-12-04: `getifaddrs` over route netlink, inotify (within one program).
6. First real applications, smallest first: cardorama (bun + SQLite, CT 116), BarBuddy
   (Node, CT 107), then n8n and code-server.
7. AVX state in the kernel, when a workload needs the non-baseline bun or AVX2 code.
8. Break down start-up (500 to 750 ms) if it matters by then.

Revisit (a) only if, after 2, a profile on real hardware still shows linuxd as the main cost
for a workload that matters.

## Scoping: PostgreSQL natively, fork for native programs, Docker images (2026-12-18)

Written from the code on branch `native-node-2`; nothing here was built, run or
downloaded. PostgreSQL's needs are from knowledge of its source, not from a copy of it:
check the list against the release that is ported.

### What PostgreSQL needs, and what a native program has

(The "Native today" column is as it was when this was written, before the seventh and
eighth rounds. Since then: `fork`, shared anonymous mappings across fork, System V
segments and semaphores with `SEM_UNDO`, signals within a workload's tree, `setsid` and
process groups are built, and PostgreSQL 19.0 runs (`run pg-check`); see the first
section of this page and the proposal's section "PostgreSQL 19.0, natively", which also
answers the fsync row.)

| Need | What PostgreSQL does | Native today |
|---|---|---|
| `fork` without `exec` | The postmaster forks every backend and every helper (checkpointer, WAL writer, autovacuum). The child goes on with the parent's whole memory: configuration, catalog caches, the attached shared memory | Missing: the C library has `posix_spawn` only, and `fork` answers ENOSYS |
| Memory shared by fork | The main area (`shared_buffers`, lock tables) is `mmap(MAP_SHARED \| MAP_ANONYMOUS)` in the postmaster, inherited by every child at the same address | Missing with fork. A shared mapping of one file by two linked processes of one principal is the same frame (`link::MAP_SHARE`), but only whole, never at a fixed address, 64 MiB at most |
| System V shared memory | A small segment (`shmget`, `shmat`, `shmctl`) even when the main area is mmap: its attach count tells a new postmaster whether backends of a dead one still live | Missing (ENOSYS) |
| POSIX shared memory | `shm_open` and `mmap` for parallel-query segments (`dynamic_shared_memory_type = posix`) | `/dev/shm` is a store folder and two linked processes share the frame; held back by the 64 MiB and whole-mapping limits. `dynamic_shared_memory_type = mmap` has the same limits |
| Semaphores | One per backend: unnamed POSIX semaphores (`sem_init` with pshared) in the shared area by default on Linux, System V (`semget`, `semop`) otherwise | Process-shared futexes work across linked processes (K8; `c-posix-check` tests a semaphore in a shared mapping). System V semaphores are missing; PostgreSQL does not need them when built for POSIX ones |
| Signals between processes | The postmaster signals children; children signal the postmaster (`kill(getppid(), SIGUSR1)`); backends signal each other (`SIGURG` for latches, `SIGINT` to cancel a query, `SIGUSR1`) | `kill` reaches the caller itself and its own children only (`proc::kill_child`); anything else is EPERM. Needed: any process of one workload tree may signal another of it. procd knows the tree (`Links::tree_of`), so the rule is procd's and no kernel change |
| `setsid`, process groups | Each backend calls `setsid`; the postmaster signals groups (`kill(-pid)`) | `setsid` is ENOSYS (round five); `kill` with a negative pid is EPERM |
| fsync | WAL and data files: `fsync`/`fdatasync` per file, `fsync` of a folder after a rename, `O_DSYNC` or `open_datasync` as `wal_sync_method`, `sync_file_range` hints | `fsync` and `fdatasync` are one call to the store for the file (`store().fsync`); on a folder they answer 0 without a call. What the store promises at that point (the file's bytes and its name durable, or only the bytes) has to be read in casd and stated before PostgreSQL's durability can be claimed; `O_DSYNC` and `sync_file_range` are not looked at. Related measurement: linuxd's fsync finding in `docs/sqlite-native.md` |
| Not being root | Refuses to start as uid 0 | `getuid` answers 1000: fine |
| Locale, time zones, `getpwuid`, `/proc` | `initdb` wants a locale and the user's name; `/proc/self/oom_score_adj` is optional | musl's C locale; no `/etc/passwd`, so `initdb` needs `--username` and may need a passwd entry in its app folder. Not checked further |
| Named sockets and TCP | Listens on both | Both there (named sockets, round four; TCP) |

### Two ways to get there

1. `fork` for native programs (below). PostgreSQL then builds as it does on any Unix,
   and the remaining work is the shared-memory limits, System V `shmget` for the small
   interlock segment (or a patch that uses a lock file's `flock` instead), and signals
   inside a tree.
2. Without fork: PostgreSQL's `EXEC_BACKEND` build (the Windows design, selectable on
   Unix) starts each backend as a new program that attaches the shared area again at the
   same address and reads the postmaster's variables from a file. Its Unix code still calls
   `fork` then `execv`, so it needs a patch to use `posix_spawn`, and the shared area needs
   a mapping at a fixed address, which shared mappings do not have today. It is a test
   configuration upstream, slower at connection start, and every extension that keeps
   state in the postmaster breaks. Only worth it if fork turns out to be expensive.

Recommendation: fork. It is also what Python's `multiprocessing`, Redis's background
save, nginx's workers and most Unix servers want, and the kernel half exists.

### Proposal: fork for native programs

**Built on 2026-12-18** (seventh round; `docs/proposals/2026-11-29-native-node.md`,
section "Seventh round": fork, memory shared by a tree, System V segments and
semaphores, exec after fork, signals, groups and sessions within a tree; `run
c-fork-check`). It needed no kernel change. Where what was built differs from the design
below: the image's writable pages and the Rust half's heap are copied into a snapshot
object at each fork instead of living on anonymous objects (simpler, and they are small;
the program's own heap and mappings are cloned copy-on-write as designed); the parent's
other threads are not stopped, only the library's heap is held still while it is copied;
a dynamically linked program cannot fork yet. PostgreSQL itself was not tried: its
source is a download Josh has not approved.

The text below is the proposal as written before the work.

What exists, from the linuxd work (docs/proposals/2026-11-16-forked-memory.md): anonymous
memory objects filled lazily in 4 KiB pages; `AnonClone` gives a second object that
shares every page copy-on-write, with a share count per frame and a 4 KiB copy on the
first write by either side (`kernel/src/mm/anon.rs`, `share.rs`; `mem::anon_clone` in
prism-rt); `AnonAttach` puts a program image's frames into such an object so that the
image is shared until written. linuxd forks Linux programs this way. So copy-on-write at
4 KiB is in the kernel and is not Linux-specific: nothing in it knows about linuxd.

What a native process's memory is today: the C library's arena (one anonymous object,
`mm.rs`, 1 TiB of addresses) which holds malloc's memory, `mmap`s and thread stacks; the
prism-rt heap of the library's Rust half (frames mapped eagerly, not an anonymous
object); the program image, whose writable data is private frames; shared file mappings
(frames two processes map on purpose).

The design:

- A fork is a request to procd on the process's link, as `spawn` is: procd alone makes
  processes. The parent stops its other threads at a safe point, hands procd its
  anonymous objects with their addresses, and procd makes a process of the same program,
  principal, budget (the pool the principal already has; the rule of round six) and
  network, maps a clone of each object at the same address, maps the image at the same
  address, and starts one thread at a library entry point that restores the registers
  the parent saved. `fork` returns 0 there and the child's id in the parent.
- For that, everything a process may write privately has to live in anonymous objects:
  the Rust half's heap and the image's writable data move onto them (the image through
  `AnonAttach`, as linuxd's loader does it). That is library and loader work.
- Descriptors: the child gets what a spawned child gets when it inherits everything
  (shared pipes and socket pairs, held TCP and datagram sockets, files by id, the
  console), which procd and netd do already. The descriptor table itself arrives with
  the memory. File locks are not inherited, as POSIX says.
- What the library holds per process is made again in the child: its capabilities
  (procd installs a new link, store and network session at the same slots), its process
  id, its timers and notifications. Only the forking thread exists in the child; the
  library's own locks are taken across the fork so that none is left held by a thread
  that is not there (`pthread_atfork` for the program's).
- Shared anonymous memory (`MAP_SHARED | MAP_ANONYMOUS`) is the one kind that must not be
  cloned: procd maps the same object in the child. The library marks such mappings.

Cost in the kernel: none for the copy-on-write itself. Expected small additions, each to
be recorded in the proposal's kernel table when built: mapping an anonymous object that
another process made at a chosen address in a new process (procd does this for linuxd's
children; whether the call serves a native child as it is has to be read), and starting
a thread with a full register set if the restore cannot be done in the library (it
probably can: the child's first thread starts at a trampoline with one argument, the
address of the saved registers). No capability rule changes: the child is the parent's
principal with the parent's rights or fewer, made by procd, counted in the parent's
budget; a page is charged when it is copied, to the same pool.

What fork costs a program: the clone is a walk of the parent's page tables to write-
protect them, as on Linux, so a parent with gigabytes mapped pays milliseconds per fork;
every thread of the parent is stopped for that walk. Open questions: fork from a process
with several running threads while they hold library locks (the rule above has to be
tested hard), a forked child of a workload that is being moved to another node (linuxd
refuses to move copy-on-write memory today), and `vfork` (make it `fork`; the memory is
not copied anyway).

Order to build in: signals inside a tree and `setsid` (small, procd only); private
memory onto anonymous objects; fork itself with a test like c-posix-check's (pipes,
sockets, memory written on both sides, a hundred children); shared anonymous mappings
across fork; System V `shmget` as a thin layer over shared mappings; then PostgreSQL.
PostgreSQL's source is a download and needs Josh's yes.

### Importing a Docker image

An image is a manifest, a configuration and layers; each layer is a tar of files, with
whiteout entries (`.wh.name`, `.wh..wh..opq`) for what it removes from the layers below.
PrismOS already has both targets an import can produce:

- A Linux program with a root archive: `rootfs = "<name>-rootfs.tar"` in the manifest,
  pinned by its BLAKE3 digest, unpacked for the process by linuxd (this is how Frigate
  and the Python and Node probes are packaged).
- A native program with an app archive: `app = "<name>-app.tar"`, read-only at `/app`
  (regular files and folders, read into memory at first use).

What an importer does, on the build PC or in pkgd, with no change to the node:

1. Read the image from a registry or from `docker save` (a tar of layers): a download, so
   an explicit act by an administrator, never something a program triggers.
2. Apply the layers in order into one tree, honouring whiteouts, and write one sorted tar
   with times zeroed, so that the same image gives the same bytes and digest.
3. Turn the configuration into a manifest: `Entrypoint` and `Cmd` into the binary and
   its arguments, `Env`, `WorkingDir`, `ExposedPorts` into the network and the policy
   lines to propose, `Volumes` into store folders, `User` into nothing (a PrismOS
   program is its principal, not a uid). Memory and CPU limits come from the person who
   installs it, not from the image.
4. Offer the manifest for review. An image is someone else's program: it gets no service
   beyond what the manifest lists, and nothing in the image can add one.

What the image's format has that the archives do not yet: symbolic and hard links (most
images use them, `/bin/sh` first of all), device nodes, ownership and set-uid bits.
Neither archive keeps links today: linuxd's unpacker takes regular files only
(`user/linuxd/src/vfs.rs`), and so does the native app archive. Until they learn links,
the importer writes a copy of the target in place of each link (a busybox image grows
by its applet count; a Debian image by little). Size: an image of
hundreds of megabytes is read into a private RAM tree per process by linuxd and into
memory by the native archive; both need to become paged from the store before large
images are practical.

Which workloads stay on the Linux layer:

- Images whose program is a Linux binary with no source build for PrismOS: anything on
  glibc (most Debian and Ubuntu images), programs with compiled extension modules for
  Linux (Python wheels, Node add-ons with `.node` files), and closed binaries. Frigate
  (Python, ffmpeg, go2rtc, the detector libraries) is the example: it stays on linuxd.
- Go programs: static Linux binaries that make Linux system calls directly; there is no
  libc to replace under them. They stay on linuxd until Go has a PrismOS port.
- .NET: dropped (below).

Which can move to native programs, as the runtime exists natively: an image that is "a
runtime plus an app folder". For Node images the importer takes the app folder
(`WORKDIR`, usually `/app` or `/usr/src/app`) as the app archive and names the native
`node` as the binary, if the folder has no `.node` add-ons; it falls back to the Linux
root archive when it does. The same holds for Lua now, and for Rust and C programs only
by rebuilding from source, which an image does not carry. So in practice the importer's
first version produces Linux root archives for everything and marks the images that
could be native; the win of native (no linuxd in the path) is per program and measured
for Node in docs/proposals/2026-11-29-native-node.md.

## Could not do

- No Linux reference numbers for Node and bun (no WSL here; no benchmark in a production
  container).
- No syscall-by-syscall time for start-up, only counts.
- Real applications on Node and bun were not tried, only the runtimes and tiny servers.
- While locating the binaries, `ose-server --help` and `cloudreve --version` were run inside
  CT 120 and CT 130. Both only print usage and exit. That was outside the read-only rule;
  nothing else was run, written or changed on either node.

## Dropped: .NET

Dropped on 2026-11-29 before anything ran. Nothing was downloaded and nothing was run. The
only work done was looking up the current runtime (ASP.NET Core 9.0.23, linux-x64) and noting
that this PC has the .NET SDK 9.0.305. The five .NET guests (105, 108, 102, 110, 111) stay
untried.
