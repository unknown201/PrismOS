# Native Node.js and bun (proposal, 2026-11-29)

Status: proposal, work started. Decision by Josh on 2026-11-29: build Node.js and bun as
native PrismOS programs, although the measurements in `docs/app-compat-status.md` put most
of an HTTP server's cost in the network path and about a tenth in linuxd.

"Native" means: the runtime is compiled for PrismOS, linked against a PrismOS libc, and
talks to the kernel, casd, netd and procd itself. No Linux system call numbers in the
kernel, no linuxd in the path.

## What exists today

Read from the tree (details and file references in `docs/app-compat-status.md`, "Native
Node and bun"):

- Native programs are Rust, `no_std`, target `x86_64-unknown-none`, static, on `prism-rt`.
  The loader takes a static ELF, or a static PIE with relative relocations only.
- One C program runs natively (SQLite, `docs/sqlite-native.md`): compiled elsewhere, linked
  into a Rust program, with about ten libc functions written by hand.
- There is no libc, no C++ runtime, and no C compiler for this target on the build PC.
- Every thread's FS base is its IPC page (`ThreadBlock`); a program cannot set it. There is
  no thread-local storage, no futex for native threads, no fault delivery to a native
  program (a faulting thread is killed), no timeout on a blocking call, and one 64-bit
  notification word to wait on.
- Anonymous memory can be reserved lazily, mapped executable, and given back. Nothing
  enforces W^X.

## Layers

```
 node (V8, libuv, OpenSSL, zlib, ICU, ...)        C and C++, upstream sources, patched little
 libc++, libc++abi, libunwind                     LLVM runtimes built for the PrismOS target
 libuv backend  src/unix/prismos.c                new: the event loop on prism wait + netd
 V8 platform    src/base/platform/platform-prismos.cc   new: memory, threads, faults
 ------------------------------------------------------------------------------------
 libc: musl, top half unchanged                   stdio, string, math, malloc, time, locale, pthread API
 libc bottom half: user/prism-posix (Rust)        files -> casd, sockets -> netd, clock, memory,
                                                  threads, wait: built on prism-rt and prism-store
 ------------------------------------------------------------------------------------
 kernel                                           four small additions (below)
```

### Toolchain (M0)

clang and lld from an LLVM release, target `x86_64-unknown-none-elf` with our sysroot
(`out/sysroot`: musl headers, `libc.a`, `crt1.o`, later libc++). Programs are static PIE
(`-fPIE -static-pie`, relative relocations only), which the native loader already takes.
SSE is on (the scheduler saves it with `fxsave`); AVX is off (`-mno-avx`) until the kernel
saves that state. The Rust half is built by cargo for `x86_64-unknown-none` as a static
library and linked in; no floating-point value crosses that boundary (Rust there is
soft-float), as with SQLite.

### libc (M1): musl, split at its system call layer

Choice: **musl**, as the specification's Tier 1 says (`prism-libc`, "musl-derived"). Node,
OpenSSL, ICU and libc++ expect a complete POSIX libc; musl is complete, small, static-first,
MIT-licensed, and libc++ supports it upstream. The alternatives were weighed and left:

- newlib or picolibc: smaller, but no real pthreads, sockets or `getaddrinfo`; Node would
  need most of musl's surface written again.
- relibc (Redox, Rust): closer in spirit, but less complete than musl, and libc++ and Node
  have never been built on it.
- writing one: years.

musl funnels everything through `__syscall(n, ...)`. In a PrismOS build that macro calls a
function in the same program, `__prism_call`, in `user/prism-posix`. It is a `match` on
musl's internal call numbers that does the work with PrismOS means: a descriptor table in
the program, `openat`/`read`/`write`/`fstat`/`getdents` on the store through `prism-store`,
`mmap`/`munmap`/`mprotect` on the kernel's anonymous memory, clocks from `UptimeUs` and
`WallMs`, `writev` on the console, and so on. The numbers never reach the kernel: they are
a private interface between two halves of one library, as in wasi-libc. A call the bottom
half does not implement returns `-ENOSYS` and logs once; nothing pretends to succeed.

What is deliberately absent: `fork` (the spec: "No fork; `posix_spawn` only", through
procd), `ptrace`, users and groups beyond the one principal, `/proc` and `/dev` beyond
`/dev/null`, `/dev/urandom` and the console.

### Kernel additions

Each is small, explained here, and keeps capabilities and principals as they are.

| # | For | Addition (as built) | Why it cannot be done in user space |
|---|---|---|---|
| K1 | M2 | `ThreadSetFsBase(base)`: a native thread's FS base, kept with the thread across switches and CPUs. A native thread's GS base is now always its IPC page; `prism-rt` built with the feature `tls` finds its `ThreadBlock` there, so FS is free. Programs without the feature are unchanged | compiled C and C++ address thread-local storage through FS; only the kernel can load it per thread |
| K2 | M2 | `FutexWait(addr, expected, timeout us)` for native threads on the existing `kernel/src/futex.rs`, keyed by (process, address); `FutexWake` with process 0 wakes the caller's own; error `TimedOut`. `ThreadExit(addr)` clears a word and wakes its waiters once the thread runs no more user code (a join may then free its stack) | a thread must sleep and be woken on a memory word without a lost wake-up |
| K3 | M3 | `FaultHandler(entry)` per process, `FaultStack(top)` per thread, `FaultReturn(frame)`: a native thread's fault enters the handler with registers, rip, rsp, flags, vector, error code and address in a frame (`prism_abi::fault`); the handler returns through the frame, changed or not. A fault inside the handler kills the thread | V8's stack guards and WebAssembly traps, and libc's SIGSEGV, need the faulting context |
| K4 | M3 | W^X, checked in `MemMap`: a native process's memory is never mapped writable and executable at once; a native process maps executable memory into itself only with `ProcFlags::JIT`, which procd gives from `jit = true` in the manifest. Across mappings too: the same pages are never writable through one mapping and executable through another in one native process. Each mapping record carries its rights (`Mapping::rights`, an anonymous record's registration `Reg::rights`); `MemMap` refuses (NoRights) a mapping that would pair with another record of the same frames (compared by physical pages, so through a `FrameSub` view as well) or of the same pages of the same anonymous object. An anonymous object that holds frames' pages (`AnonAttach`) is never executable in a native process, and nothing is attached to one a native process maps executable | policy must be enforced where mappings are made |
| K5 | M3 | AVX state: threads are saved with `xsave64` (x87, SSE, AVX) where the CPU has XSAVE, `fxsave64` otherwise; AVX-512 and wider stay off. linuxd's signal frames carry the same image, so a Linux signal handler that uses YMM registers no longer costs the interrupted code their upper halves | the kernel owns XCR0 and the context switch |
| K7 | signals | `ThreadInterrupt(index)`: interrupt a native thread of the caller's own process, named by its index (no other process's thread can be named). One interrupt is remembered a thread (`Thread::interrupt_pending`, the flag linuxd's threads already had). It is taken in one of three places: a `FutexWait` the thread sleeps in ends with `Interrupted` (`futex::interrupt`); a `FutexWait` it is about to make returns `Interrupted` instead of sleeping (checked under the bucket lock the sender takes, so one of the two sees it); or, when the thread next returns to its own code from an interrupt (the timer's at the latest), it enters the process's fault handler as for a fault, with the vector `fault::INTERRUPT` and its registers and flags in the frame (`fault::check_interrupt`, called where linuxd's threads are checked). `FaultReturn` continues it, exactly as after a fault. Not taken while the thread is inside its fault handler; dropped if the process has none | only the kernel can stop a thread that is running its own code, and only the kernel can end, or refuse, a futex wait without a lost wake-up |
| K8 | named semaphores | `FutexWait` takes a fourth argument, `shared`: the wait is keyed by the word's physical address instead of (process, address), the key Linux threads' shared futexes already had (`futex::key_for`). `FutexWake` already woke a word's waiters under both keys. A process can name such a word only if it maps the page, and native processes come to map the same page only where procd handed both the frame (a shared file mapping of one principal's file) | a wake from another process has to find the sleeper; before this a waiter on a semaphore shared between processes looked again every 2 ms |
| K9 | Node (V8) | `ProcFlags::JIT_WX`: the one exception to K4. `MemMap` allows a mapping that is writable and executable at once, and skips the across-mappings check, only in a process with this flag; procd gives it (with `JIT`) from `jit = "write-execute"` in the manifest. Every other native process, `jit = true` ones included, is refused as before. A child has it only if its own manifest asks and its parent holds it (`link::INHERIT`, service word `jit-wx`). Decided by Josh on 2026-12-05 | V8 14 maps its code space read-write-execute and has no mode that flips protection; only the kernel can make an exception to a rule the kernel enforces |
| K10 | out of memory | `Syscall::FaultLast` (101): a process names code of its own that needs no stack. A native thread whose fault cannot be handed to the program's fault handler (the handler's frame goes on the thread's stack, and that stack cannot grow for want of memory; or the fault is inside the handler) continues there, once, instead of being killed alone, and the code ends the whole process (`ProcDestroy` on itself). The kernel writes why on the console. One word a process and one flag a thread; nothing changes for a process that names none (system services, native programs without the C library) or for programs under linuxd. No new right: a process could always destroy itself. |
| K6 | M1 | Not a kernel change after all: random bytes are made in the libc (`user/prism-posix/src/random.rs`), as webd's TLS makes its own. A ChaCha20 stream keyed with BLAKE3 over RDSEED and RDRAND words where the CPU has them, time-stamp-counter jitter around 512 yields and system calls always, and the clocks; keyed again every 64 KiB with the old stream folded in. Never fails | a kernel pool shared by all programs would be better on CPUs with neither instruction and is left as a later item |

Not needed in the kernel: an epoll object. The event loop (M4) waits on one notification:
netd signals a bit when any socket of the instance's watch set changes, a kernel timer
signals another, a wake-up from another thread a third. The loop then takes from netd the
sockets that changed, with their readiness (`TCP_WATCH_TAKE`; see "The network path").
That is a netd change, not a kernel one.

### W^X

The specification does not state a W^X rule; the WASM proposal
(`2026-11-16-wasm.md`, lines 103 and 210) calls it "a kernel policy question worth its own
decision" and assumes JIT pages are not granted today. The kernel in fact allows a mapping
that is writable and executable at once. Proposed here, to be confirmed before M3:

- A native program never has a page writable and executable at the same time.
- Only a program whose manifest says `jit = true` (a `ProcFlags::JIT` given by procd) may
  make anonymous memory executable at all, by changing it from read-write to read-execute.
- V8 and JavaScriptCore both run this way (they flip protection around code writes).
  (Not true of V8 14: see "V8 on PrismOS: first run". Since 2026-12-05 a manifest may say
  `jit = "write-execute"` instead, the one exception to the first rule: K9.)

linuxd's Linux programs are out of scope for this rule in this proposal; they keep what
they have.

### Security model

A native Node workload is a workload like any other: its own service principal, a manifest
that names its network and its store mounts, and only the capabilities procd grants for
those. The libc holds no authority of its own: `open` reaches what the principal's store
view shows, `socket` what its network allows, `posix_spawn` works only if the manifest
grants procd. Environment variables come from the manifest. There is no ambient root.

## Milestones

Each ends with a quick QEMU test and a commit. Sizes are honest guesses for one engineer.

| | What | Test | Size |
|---|---|---|---|
| M0 | clang/lld on the build PC, a sysroot skeleton, a C program linked with the Rust bottom half | `run c-hello` prints from C in QEMU | days |
| M1 | musl top half on `prism-posix`: start-up, malloc, stdio, files in the store, time, errno, `argv`, `environ` | `run c-libc-check`: printf, malloc stress, file write/read/rename/unlink/readdir in the store, `clock_gettime`, `qsort`, `snprintf` of doubles | 2 to 3 weeks |
| M2 | K1, K2; pthread create/join, mutex, condvar, TLS, `thread_local` | `run c-thread-check` and a stress variant (N threads on a mutex and a condvar, TLS values per thread) | 2 to 3 weeks |
| M3 | reserve/commit/protect/release with guard pages, K3, K4; libc++, libc++abi, libunwind with exceptions | `run cxx-check`: exceptions across frames, `std::thread`, a guard-page fault caught by a handler, RW to RX flip refused without `jit` | 4 to 6 weeks |
| M4 | wait primitive, TCP, UDP, DNS, pipes, thread-pool file I/O; libuv backend | a chosen subset of libuv's own tests (loop, timer, async, tcp, udp, fs, threadpool, getaddrinfo) | 6 to 8 weeks |
| M5 | V8 platform layer, Node built for the target with bundled OpenSSL, zlib, small ICU | `node -e`, the tiny HTTP server, the 12 feature steps of the linuxd baseline, and the same load figures side by side | 2 to 3 months |
| M6 | JavaScriptCore and bun | assessed after M5, size reported before starting | unknown, larger than M5 |

Risks worth naming now:

- V8's build needs a host build of its own tools (`mksnapshot`) and Node's build system
  (gyp, ninja, Python) has never targeted an unknown OS from Windows. Expect build-system
  work comparable to the porting work.
- Every npm package with a native addon needs rebuilding for PrismOS.
- The performance gain is bounded by what linuxd costs today (about 10 % of CPU on the
  HTTP test); the native build still goes through netd.

## State

| | State |
|---|---|
| Proposal | this document |
| M0 | done and tested (the owner allowed the compiler on 2026-11-29): `tools/xtask/src/native_c.rs` compiles `user/<name>/*.c` with clang 23.1.6 from `out/llvm` (`--target=x86_64-unknown-none-elf -ffreestanding -fPIE`, SSE2, red zone on) and links with `ld.lld -pie --no-dynamic-linker` against `out/sysroot/lib/libprism_crt.a` (`user/prism-crt`: entry point, runtime, `prism-posix`) into a static PIE with relative relocations only. `run c-hello`: 12 steps (arguments, relocated data, bss, compiler-emitted memcpy, SSE doubles, red zone, calls into the Rust half). A build PC without clang leaves C programs out with a note |
| M1, bottom half | done and tested: `user/prism-posix` (descriptors, files and folders in the store, console output and input with `termios`, `/dev/null`, `/dev/urandom`, anonymous memory, private file mappings, clocks, sleep, random bytes). `run posix-check`: 51 steps; `posix-check tty` (typed as a command, the test types at it): 7 steps |
| M1, top half | done and tested: musl 1.2.5 on it (`python tools/build_musl.py`); `run c-libc-check` (41 steps) |
| M2, kernel and bottom half | done and tested: K1, K2; `__prism_clone`, thread exit, `gettid`, `set_tid_address`, `futex`. `run posix-check threads [n [rounds]]`: 13 steps, passed on 1, 2 and 4 CPUs with 8 threads and 40,000 rounds |
| M2, top half | done and tested: musl's pthreads; `run c-libc-check threads 16 20000` |
| M3, kernel and bottom half | done and tested: K3, K4 (also across two mappings), K5; executable memory by `mprotect`. `run posix-check faults` (12 steps), `run posix-jit` (14 steps), `linux/signal-async`'s AVX case |
| M3, rest | done and tested: compiler-rt builtins, libunwind, libc++abi, libc++ (section "The C++ runtime"); `run sdk-cxx-check`, `run sdk-rt-check` |
| M4, sockets and waiting | done and tested for the calls listed: TCP and UDP on netd, `eventfd2`, `timerfd_create/settime/gettime`, `pipe`/`pipe2`, `socketpair` (AF_UNIX stream), `poll`/`ppoll`, `epoll_create1/ctl/pwait` (level, edge, one-shot, timeout) on netd's watch sets with several threads waiting on one instance, `/etc/resolv.conf` and `/etc/hosts` made up from the network's DNS server when the store has none (`user/prism-posix/src/net.rs`, `local.rs`). `run posix-check io`: 26 steps. `run posix-serve`: 18 steps (UDP over loopback, a DNS query answered through QEMU's resolver), then an HTTP server in one epoll loop |
| Processes | done and tested: `posix_spawn`/`posix_spawnp` with file actions, `waitpid`, exit status, `kill` of a child, `getpid`/`getppid`, pipes and socket pairs shared with children, arguments and environment (section "Processes"). `run c-spawn-check`: 10 steps, on 2 and 4 CPUs; `run c-spawn-check loop 300` |
| Signals | done and tested, with K7 (section "Signals"): `run c-signal-check` (28 steps) on 2 and 4 CPUs, its stress, and Ctrl-C at the console |
| libc-test | 110 of 119 functional and regression tests pass (section "libc-test"); `run libc-test` |
| SDK | done and tested: `cargo xtask sdk` (`docs/native-sdk.md`): compiler wrappers, CMake toolchain file, pkg-config on the sysroot. `python tools/build_sdk_check.py`, then `run sdk-cmake-check a b` and `run sdk-pkg-check` |
| M4, rest | done and tested: `select`, `pselect`, `sendmsg`/`recvmsg` without control messages (`run c-libc-check`, 44 steps). Not built: descriptor passing, IPv6, `EFD_SEMAPHORE`, frame-based sends for large buffers, the libuv backend |
| POSIX, rest | done and tested (section "The remaining POSIX pieces"): file times, `statfs`, socket timeouts, file locks, files across `posix_spawn`, shared file mappings and `msync`, named semaphores, AF_UNIX stream sockets with names, thread cancellation. `run c-posix-check` (35 steps), `run c-posix-solo solo` (29 steps). TCP sockets across `posix_spawn`: `run c-sock-check` (6 steps) |

Run the tests: `cargo xtask build`, `cargo xtask probe-boot --service redis` (any service
volume), then `PRISM_TEST_PORTS=5500 PRISM_TEST_ACCEL=whpx python tools/test_app_compat.py
--run "run posix-check" --run "run posix-check threads" --run "run posix-check faults"
--run "run posix-jit" --run "run posix-check io" --run "run c-hello" --expect " OK"` (add `posix-serve` before `--run` for the socket steps). The AVX paths need a CPU model that has AVX:
`PRISM_TEST_QEMU_ARGS="-cpu max"`.

Known limits so far:

- Addresses only inside the libc's own 1 TiB arena.
- A private file mapping is the file read into anonymous memory when it is made: right
  for what the call promises, but it costs the mapping's size at once (not page by page),
  and pages past the file's end read zero where Linux faults. A shared file mapping
  is a frame written back at `msync`, `munmap` and exit ("The remaining POSIX pieces").
- Console input reaches only a program started at the console and waited for by the shell
  (typed as a command; `run <name>` starts it beside the shell, which then reads the keys
  too). No signals: Ctrl-C ends the program, as an unhandled SIGINT does. One thread of
  the libc per program that reads the console.
- An edge-triggered item is reported when netd's view of it changes; more data arriving on
  a socket that was readable already is no new edge (a program that reads until EAGAIN
  after each report is not affected).
- netd's own poll costs in proportion to all the sockets of a network (see "The network
  path"): with 500 idle connections that, not the program's wait, is what limits a server.
- A program that dies without closing its epoll instance leaves its watch set at netd
  until its network goes (64 sets a network). Watch sets are not carried when a workload's
  interface moves to another node (nor were subscriptions).
- The two limits under "Open limits" below.
- Random bytes on a CPU without RDRAND or RDSEED are seeded from timing jitter alone.
- The libc's one lock is a spin lock; with many threads it wants to become a futex lock.
- The normal (AVX2) bun build was not tried under linuxd; only the baseline build was.

## The network path, native against linuxd

The first number for the path alone: `posix-serve` is a Rust HTTP responder on the libc's
bottom half (no JavaScript, no HTTP parser to speak of), so it is the ceiling for what
going native can give a server, not what Node will reach.

WHPX, 2 CPUs, load from the build PC, one boot (`python tools/test_app_compat.py --run "c-signal-check int" --type "\x03" --expect "int OK"
python tools/test_app_compat.py posix-serve
node-serve bun-serve posix-serve --load` with `PRISM_TEST_QEMU_ARGS="-cpu Nehalem"`):

| | 1 connection | 16 connections |
|---|---|---|
| native (`posix-serve`), first run | 2,694 requests/s, median 0.34 ms | 9,475 requests/s, median 1.52 ms |
| native, second run | 2,625 | 9,074 |
| Node.js under linuxd | 2,013, median 0.48 ms | 7,397, median 1.91 ms |
| bun under linuxd | 171 (its one-connection stall) | 4,306 (8,083 in an earlier boot) |

So about 25 % more requests than Node under linuxd at 16 connections, and 30 % at one. A
request costs the native server three IPC calls to netd (readiness, receive, send) and one
sleep; under linuxd each of those is a trap to linuxd first.

What netd could change to make the native path cheaper, in order of worth:

1. **A list of changed handles per subscriber. Done** (below, "Watch sets").
2. **Receive with the readiness answer.** Returning the first bytes of a ready connection
   with its readiness would save the separate `TCP_RECV` for small requests (three calls a
   request become two).
3. **A shared ring per connection** (memory both sides map) would remove the IPC from sends
   and receives altogether; that is a larger design and belongs with the send-path work.

### Watch sets (done)

Before, a wait asked netd for the readiness of every registered socket (`TCP_READY`, 120
handles a call), so its cost grew with the sockets registered. Now an epoll instance has
one watch set at netd (`net::TCP_WATCH`, `TCP_WATCH_ADD`, `_REMOVE`, `_TAKE`, `_CLOSE` in
`crates/prism-abi`; `WatchSet` in `user/netd/src/main.rs`). netd lists in it each handle
whose readiness changed, once, and signals the instance's notification; a handle's own
receive, send or accept that changes its readiness lists it without a signal. A wait is
one `TCP_WATCH_TAKE` (up to 59 handles with their readiness as of the call), then the
program reports from what it remembers of each socket: registered, idle sockets cost
nothing. A set lives in its caller's network's table, like the handles: a caller reaches
only its own network's sets and handles. One notification capability a set, where there
was one a socket.

Several threads may wait on one instance: one of them at a time polls (asks netd, sleeps
on the notification), the others sleep on a futex word and take turns; a thread that
leaves with events wakes the next, which finds what was left over without sleeping.

Measured (WHPX, 2 CPUs, `-cpu Nehalem`, load from the build PC, 8 s a run, one boot each;
`python tools/test_app_compat.py posix-serve --load --idle 500 --seconds 8`):

| requests/s (median latency) | 1 connection | 16 connections | 16 beside 500 idle |
|---|---|---|---|
| before (same netd, the old wait) | 2,804 (0.33 ms) | 8,543 (1.69 ms) | 2,774 (5.59 ms) |
| after | 2,708 (0.34 ms) | 9,524 (1.52 ms) | 2,920 (5.14 ms) |

Two runs of the old code in the earlier session gave 9,475 and 9,074 at 16 connections,
so the gain there (one call fewer is not it: a wait is one call either way) is within
what runs differ by. The idle connections are opened by the server to itself
(`GET /idle/500`), because QEMU's user network on Windows carries no more than 64
connections from the host (seen with the old wait: the 65th timed out, and 16 beside 60 were refused); each is
therefore two sockets at netd, 1,000 in all.

Where the CPU goes in the native run (kernel profiler, `PRISM_KERNEL_PROF=1 cargo xtask
build`, `PRISM_TEST_PROF=1`, 8 s, the new code; `python tools/prof_symbols.py` names the
addresses):

| CPU samples | 16 connections (8,395 requests/s) | 16 beside 500 idle (2,766) |
|---|---|---|
| netd | 74.6 % | 94.8 % |
| the server (`posix-check`) | 11.5 % | 0.8 % |
| idle | 13.6 % | 4.0 % |

Under linuxd the same test had netd at 42.8 %, Node at 17.7 % and linuxd at 11.7 % of a
slower run. So with many idle connections the program's wait is no longer a cost at all
(0.8 %), and what limits the server is netd's own poll: every poll walks every socket of
the network (`continue_tcp` for each entry, and smoltcp's egress and ingress loops over
its socket set; `poll_thread`, `seq_to_transmit`, `dispatch` and `InterfaceInner::now`
lead the profile). At 1,000 sockets and about two polls a request that is most of both
CPUs.

What that says about the other two changes: neither is justified by these numbers.
Change 2 would save one of three calls of a program that uses 11.5 % of the CPU, and
change 3 is a larger design for the same 11.5 %. The cost is inside netd: at 16
connections the card (`virtio::Nic::flush`, a notification per send under WHPX) and the
two threads meeting at the stack's lock, at 500 the per-socket walk. The change that
these numbers ask for is a fourth one, not built: netd's poll in proportion to the
sockets that have something to do (a list of dirty connections for `continue_tcp`, and
in the vendored smoltcp a lookup by address and port for ingress and a list of sockets
with something to send for egress).

## W^X across two mappings (closed)

The kernel refused one mapping that is writable and executable, but not the same frame or
anonymous-object pages mapped twice in one process, once writable and once executable. Now
(K4 in the table): every mapping record carries its rights, and `MemMap` into a native
process refuses a mapping that would pair writable with executable over pages another of
the process's records already maps the other way. What is compared:

- frames by the physical pages they cover (`AddressSpace::frame_alias`), so a view of a
  frame is the frame;
- anonymous memory by object and page range, among the registrations of the same process
  (`AnonMem::alias`). A copy-on-write clone is another object: a write on either side
  gets its own copy, so the two never show the same changing page;
- an object holding frames' pages (`AnonAttach`, used by linuxd for program images) is
  never executable in a native process, and an object a native process maps executable
  takes no attachment: the frame's own mapping could otherwise change what runs.

`MemProtect` only takes rights away; taken from a whole record, the record forgets them
too, so a runtime may map code writable, make that mapping read-only and then map it
executable elsewhere. Taken from part of a record, the record keeps what the rest has:
the check then refuses more than it must, never less. The check is made under the same
lock as the map. It walks the process's records (frames) or the object's registrations
(anonymous memory): a cost per map that grows with them, as an unmap's already does.

Not covered, by the rule's own terms: two different processes (a creator that keeps a
writable mapping of what it mapped executable into the process it made: procd's loader
unmaps its own), and Linux processes, which are linuxd's business.

Tests: `run posix-jit`, six steps asked of the kernel directly (refused whichever mapping
comes first, through a frame view, for an attached object; allowed for other pages, for
read-only beside executable, after the unmap, after write access is taken away).

## Open limits (asked to close; not closed)

- **SSE and AVX registers in a fault: closed for C programs.** The kernel's fault frame
  still holds the general registers and flags only, and the kernel does not touch the
  SSE or AVX registers on the way into a handler. The C library's signal layer now saves
  and restores them around a signal handler (section "Signals"). A Rust program that
  registers its own fault handler (`posix-check faults`) still has to mind them itself.

## Tests and rules

QEMU only, branch `native-node`, port offset 5500. Kernel changes are the table above and
nothing else without amending this document. Unimplemented calls return an error.

## Processes (posix_spawn; done, no kernel change)

A C program starts another program with `posix_spawn` or `posix_spawnp`, waits for it with
`waitpid` (`wait4`), reads its exit status, ends it with `kill`, and talks to it through
pipes and socket pairs. `getpid` and `getppid` are procd's process ids. There is no
`fork`, `vfork` or `exec`: they return ENOSYS (below, what they would need).

### Who may start what

Nothing new in the kernel, and no new authority anywhere: procd starts every process, as
before. What is new is a second endpoint at procd, the **link** (`prism_abi::link`,
`user/procd/src/links.rs`), served by its own thread.

- A program gets a link capability (slot `slots::LINK`) when its manifest lists the
  service `spawn`; every child gets one too. procd mints it with the process's own id as
  its badge. A program cannot mint (the capability has no DERIVE), so procd knows which
  process is asking without believing anything the process says.
- `link::SPAWN` names an installed program. procd refuses unless the caller's own
  services include `spawn`. The child is a native program (not a workload, not a Linux
  program, no network interface of its own) and runs under the **caller's principal**:
  the same badge, the same memory budget and process limit (`pool_for`,
  `under_process_limit`, as for any `run`).
- The child's services are the ones **its own manifest lists**, **that the parent
  holds**, and that are inheritable at all (`link::INHERIT`: `store`, `net`, `spawn`,
  `jit`). procd takes the parent's services from its own table (`Proc::services`), not
  from the request. So a child never holds a capability its parent lacks: a child whose
  manifest lists `net` under a parent without it gets no network, and a child whose
  manifest does not list `spawn` cannot start anything itself. Both are test steps.
- Another program than the caller's own needs what `run` needs: authd's yes to
  `run program:<name>` for that principal.
- Besides services a child receives only what the parent names in the request: the
  start block (a frame), the parent's own console, and the pipes it hands over, and for each pipe only ends the
  caller holds itself (procd checks its own record of the pipe's holders).
- `link::WAIT` and `link::KILL` act only on processes whose recorded parent is the
  caller. (One exception since 2026-12-18: a detached process may be signalled and
  ended by any process of its own tree; section "Detached children".) (procd's older `KILL`, for the `procd` service, still ends any process of the
  caller's principal; that is unchanged.)
- A linked process is not moved to another node (its link, children and pipes are this
  node's).

### A tree ends with its first process (2026-12-05)

The process procd starts for a workload's component or for a command is the first of a
tree: what it starts with `link::SPAWN`, and what those start, belongs to it, and still
does when a process in between has ended (`Linked::root` in `user/procd/src/links.rs`).
Nothing of a tree outlives its first process, however that ended (it left, it was
stopped or ended, its workload ended it with another component):

1. every process of the tree still running is sent SIGTERM through the link (the C
   library's signal layer takes it: a handler runs, or the default action ends the
   program), so a program can leave in order;
2. what has not left 2 seconds later is ended (`procd: N had not left 2000 ms after the
   process that started its tree: ended`). Ending it is what any end of a process is to
   procd: its pipes, sockets, locks, mappings and library holds are released;
3. a first process started under the same label before those 2 seconds are over (a
   restart, `stop` and `run`) ends at once what is left of the earlier run (`procd: N of
   the earlier run of L ended before the new one starts`): old and new are never side by
   side.

The first process itself is ended as before (at once on `stop`; it gets no SIGTERM).
Before this rule a child stayed, with no parent, until the node restarted: a stopped
service left its workers running, and a restarted one ran beside them. There is no way
for a child to leave its tree (no sessions, no `setsid`). libuv's `UV_PROCESS_DETACHED`
was refused at first (ENOTSUP); since 2026-12-18 it is taken, with a narrower meaning
than on Linux: the child goes on after its parent's process, not after its workload
(section "Detached children"). A workload whose components are a group
ends each component's tree (`end_group` told the links nothing before; it does now).

Check: `python tools/test_process_tree.py` (QEMU). A service with a child that leaves on
SIGTERM and one that ignores it, which has a grandchild that ignores it too; started,
stopped, started again at once, stopped, and `ps` four seconds later. Run on 2026-12-05:
the first child said it left on SIGTERM both times, the two stubborn processes of the
first run were ended before the second run's started, those of the second run were
ended after 2,000 ms, and no process of the test was left. Because of the rule,
`tools/test_app_compat.py` has `--keep`: it stops a workload once it has said its line,
and a test that needs the workload's children to stay must ask for that.

### What a child inherits

The parent's C library writes a **start block**: arguments, environment, the working
directory, the descriptor table, and the spawn's file actions. The child's C library
reads it before `main` (`user/prism-posix/src/proc.rs`) and carries the file actions out
itself, in order, on the inherited descriptors: `dup2`, `close`, `open`, `chdir`; then it
closes what was close-on-exec. An action that fails ends the child with status 127.

Inherited descriptor kinds: the console, `/dev/null`, pipe ends and socket-pair ends.
A file in the store is inherited as an open of its own in the child, at the parent's
position ("The remaining POSIX pieces"). Not inherited (absent in the child, as if
close-on-exec): folders, UDP sockets,
epoll instances, eventfds and timerfds. A child opens its own files (the `open` action
covers redirecting to a file).

### Pipes between processes

A pipe lives in the program that made it until an end of it goes to a child. Then its
bytes move into a frame of 17 pages (a header, 64 KiB of ring) that every holder maps,
and procd keeps the record: which process holds the reading end and which the writing
end. The header's `readers` and `writers` counts are procd's alone to write; a reader
sees the end of the data when `writers` is 0, a writer gets EPIPE when `readers` is 0.
Reads and writes are memory copies under a lock word in the header that holds the
owner's process id. When a process ends, however it ends, procd takes it out of every
pipe (so the other side sees the end of the data), and frees the lock if the dead
process held it.

Wake-ups go through procd: after a read or write of a shared pipe the program tells
procd (`link::PIPE_WAKE`), which signals the other holders' link notifications; one
thread in each program listens and wakes its sleepers, `poll` and `epoll` included (a
shared pipe is the same local object as before, only its bytes are elsewhere). That is
one IPC call a read or write on a shared pipe. Measured: 300,000 bytes to a child and
back, and 100 children each with a pipe in 224 ms (2.2 ms a child, WHPX, 2 CPUs).

### Exit status

`exit` tells procd the status (`link::EXIT`) before the process ends; `waitpid` gets it
from procd. A child ended by its parent's `kill` reports that signal. A child that a signal
ends (a fault nobody handled, SIGTERM, SIGPIPE, `abort`) says so itself: the C library's
default action reports the signal as the status. One that ends without a word is
reported as killed by SIGKILL.

### Limits

- `kill` of a child with SIGKILL is procd's; other signals go to the child's C library
  (section "Signals").
- No process groups, sessions, `waitid`, or `rusage` (zero).
- 16 pipes a spawn; arguments and environment within 128 KiB.
- A parent on a workload network interface (`vif=`) does not pass it on; `net` passes
  only the node's outbound address.
- `readv` and `writev` on pipes and sockets were missing and are added (stdio on a pipe
  needs them).

### fork, later

`fork` returns ENOSYS. What it would need: a copy-on-write clone of the address space
(the kernel has `AnonMem` clones for linuxd, but a native process also maps frames, its
IPC pages and its thread blocks, which a clone must make anew), duplication of the
capability table under procd's eye (the link badge is the process id, so procd must mint
the child's), and every libc object that names a kernel object (netd handles, store
handles, notifications) made valid in the child: the descriptor kinds that are not
inherited today are exactly those. `vfork` followed at once by `exec` is easier: it is
`posix_spawn` with the child's set-up run in the parent's memory; it could be built on
the start block by recording the calls made between the two.

## Signals (done in the C library; one kernel addition, K7)

The kernel knows nothing of signals; it has one call to interrupt a thread (K7 in the
table). Signals are the C library's
(`user/prism-posix/src/signal.rs`): a pending set a thread and one for the process, a mask
a thread, the process's actions. What works: `sigaction` (SA_SIGINFO, SA_ONSTACK,
SA_RESTART, SA_NODEFER, SA_RESETHAND), `sigprocmask`/`pthread_sigmask`, `sigpending`,
`sigaltstack`, `sigsuspend`, `pause`, `sigwait`/`sigtimedwait`, `raise`, `kill` (itself and
its children), `pthread_kill`, `abort`, `alarm`, `setitimer`/`getitimer` (the real-time
timer), SIGCHLD, SIGPIPE, SIGINT from the console, and the default actions.

### How a handler comes to run

- **At the edge of a library call.** Every call into the bottom half ends by looking at
  what is pending and not blocked for its thread, and runs those handlers there, as
  ordinary calls on that thread (on the alternate stack when the action says so). So
  `raise` has run its handler when it returns, and a signal from another thread or
  process reaches a thread at its next call.
- **In a blocked call.** A thread asleep in `read` on a pipe, a socket pair or the
  console, in a socket call, `poll`, `epoll_wait`, `nanosleep` or `waitpid` is woken for
  a signal it would take. Each such sleep first says what it sleeps on; whoever makes a
  signal pending pokes exactly that (bumps the sleeper's version word, or signals its
  notification), so the wake-up cannot fall between the sleeper's last look and its
  sleep. The call returns EINTR, the handler runs at the edge, and the call starts again
  when every handler that ran has SA_RESTART and the call is one that restarts (`read`,
  `write`, `readv`, `writev`, `recv`, `send`, `accept`, `connect`, `waitpid`). `waitpid`
  looks once more for an ended child before it gives EINTR.
- **A fault.** The kernel's fault delivery (K3) enters the library's handler, which maps
  the CPU exception onto SIGSEGV, SIGBUS, SIGFPE, SIGILL or SIGTRAP with `si_addr` and
  `si_code`. Without a handler (or with the signal blocked or ignored) the program ends
  with that signal as its wait status and a line in the kernel log (exception, rip,
  address). With one, the library answers the kernel's frame at once with a jump into
  its own dispatcher, so the kernel no longer counts the thread as inside a fault: the
  handler may fault again, or leave with `siglongjmp`. The dispatcher saves the
  interrupted code's x87, SSE and AVX registers (`xsave64`, or `fxsave64` on a CPU
  without it) around the handler: this closes the open limit "SSE and AVX registers in a
  fault" for C programs. The handler gets the registers in `ucontext_t` and may change
  them (rip, rax and the rest are loaded back). To resume, the dispatcher takes one
  deliberate invalid-opcode fault that the first handler answers with the kernel's
  `FaultReturn` of the saved frame: every register and the flags come back exactly, with
  no register juggling in user mode.

### Interrupting a thread (K7)

Whoever makes a signal pending for a thread asks the kernel to interrupt it
(`ThreadInterrupt`). For a signal for the process, the sleepers are poked as before and
one thread that lets the signal in is interrupted, in turn.

- The thread is **asleep in a futex wait**, or about to be: the wait returns
  `Interrupted`. The library turns that into EINTR if a signal is waiting for the
  thread, and into a wake-up without cause otherwise. musl then does what POSIX wants:
  `sem_wait` returns EINTR (unless SA_RESTART), a condition variable or mutex waits
  again after the handler ran.
- The thread is **running**: the kernel enters the library's fault handler with the
  vector `INTERRUPT`. If the thread is in its own code or in musl, the handler answers
  with a jump into the dispatcher, which saves the SSE and AVX registers, runs what is
  pending, restores them and resumes the interrupted code through the kernel's
  `FaultReturn` (the same deliberate-fault path as for faults): every register and the
  flags as they were. If the thread is inside a call into the bottom half, nothing runs
  there; the interrupt is asked for again, so that a futex wait the call may be heading
  for does not begin, and the call's edge runs the handler.

### Between processes, timers, the console

`kill(child, sig)`: SIGKILL is procd's `link::KILL` as before. Any other signal goes
through procd (`link::SIGNAL`, a child of the caller only) to the child's C library,
which takes it with `link::SIGNALS` when procd signals its link notification. SIGCHLD is
raised in the parent by the same notification when a child ends.

Three threads of the library never run a handler: the one that listens to procd, the
interval timer's, and the console's reader. They are where SIGTERM and friends, SIGALRM
and SIGINT (Ctrl-C with ISIG) arrive. If the signal's action is the default and that
default ends the program, they end it at once, whatever its other threads are doing: a
program that is busy and makes no calls is still ended by SIGTERM, SIGALRM or Ctrl-C.
Otherwise they make it pending and poke the sleepers.

### Limits

- (Closed with K7:) a handler now interrupts a thread that is running its own code,
  within a timer tick, and a thread asleep on a C-library lock, condition variable or
  semaphore is woken for it without a lost wake-up. See "Interrupting a thread" below.
- A handler does not run on a thread while that thread is inside a call into the
  library's bottom half (its locks may be held): it runs at that call's edge. Calls
  that sleep are ended for it; one that is busy for long without sleeping (a large read
  from the store) delays the handler until it returns.
- Delivery to a busy thread waits for the next interrupt on its CPU: the timer tick. On
  the test machine a 30 ms alarm reached a spinning thread after 38 to 40 ms, and a
  1 ms interval timer produced about 50 (2 CPUs) to 190 (4 CPUs) handler runs a
  second, not 1,000.
- A stack overflow cannot be caught on the alternate stack: the kernel writes the fault
  frame below the faulting stack pointer, and when that fails the thread ends. (The
  kernel has a per-thread fault stack, `FaultStack`; using it for this is not done.)
- Signals do not queue (`sigqueue` and the real-time signals' counts are not there).
  No job control: the stop signals do nothing. `timer_create` and the CPU-time interval
  timers return ENOSYS. A signal to a child is not carried in `posix_spawn`'s
  attributes (mask and defaults: a new process starts with everything unblocked and
  default).
- `ucontext_t` at a call's edge has no registers (they are only there for faults).

Tests: `run c-signal-check` (28 steps: handlers and masks, the alternate stack, threads,
`sigsuspend` and `sigwait`, faults with `siglongjmp` and with repair and resume, changed
registers, SIGPIPE, children, SIGCHLD, a handler ending a blocked `read` (from the timer
and from `pthread_kill`), SA_RESTART, `nanosleep` and `poll` ended early, the interval
timer, `waitpid` ended early, a busy child ended by its alarm; a handler interrupting a
loop that makes no calls, from the timer and from `pthread_kill`; four threads computing
with carries and doubles under a 1 ms timer, every result as without it; a thread asleep
on a semaphore or about to be, 200 times, each handler at once; a thread asleep on a
condition variable; and a stress of signals against threads), `run c-signal-check stress 8 2000`, and `c-signal-check int` typed at
the console with Ctrl-C.

## The C++ runtime (done)

libunwind, libc++abi and libc++ 23.1.6, static, from the verified LLVM source, and
compiler-rt's builtins. Nothing of them is in the repository: they are built on the build
PC into the sysroot.

```
python -I tools/unpack_llvm_src.py     # the runtime parts of the verified archive, out/llvm-src
python tools/build_compiler_rt.py      # out/sysroot/lib/libclang_rt.builtins.a (172 files)
cargo xtask sdk
python tools/build_cxx.py              # LLVM's runtimes build: CMake, Ninja, the SDK's toolchain file
cargo xtask sdk                        # the new headers and libraries into out/sdk
```

- **Builtins.** The compiler's helper functions (128-bit division, conversions between
  128-bit integers and floating point, `long double`, complex multiply and divide) come
  from compiler-rt, compiled like C. The Rust half has helpers of the same names for its
  own soft-float code, with another calling convention. `cargo xtask` therefore links
  `libprism_crt.a` into one relocatable object and makes those names local to it
  (`native_c.rs`, `seal`): C gets compiler-rt's, Rust keeps its own, neither can answer
  the other's calls. (Before this the Rust helpers were global: a C call to one,
  complex division for instance, could have been answered by code that expects its
  arguments elsewhere.)
- **Two changes to the LLVM source**, applied by `tools/build_cxx.py` (`PATCHES`):
  libc++ files the POSIX locale interface of glibc and musl under `__linux__`, and
  libc++abi builds its list of `thread_local` destructors for Linux and Fuchsia only;
  both conditions get `|| defined(__prismos__)`. `__linux__` itself stays undefined, so
  libc++ uses none of its Linux-only paths (no futex system call of its own: its waits
  go through pthread; no `sendfile` or `copy_file_range`).
- **How it is configured**: no shared libraries, pthread threads, musl
  (`LIBCXX_HAS_MUSL_LIBC`), compiler-rt and the LLVM unwinder, no time-zone database
  (there is no tzdata), no tests or benchmarks. CMake's checks link real programs against
  the sysroot's C library, so a function is "found" only if musl has it.
- **Unwinding** finds a program's frames through `.eh_frame_hdr` and musl's
  `dl_iterate_phdr`, which reads the program headers the start-up code passes in the
  auxiliary vector. The wrapper links with `--eh-frame-hdr`. musl itself is built without
  unwind tables: an exception cannot pass through a C library function that calls back
  (`qsort`'s comparison, a signal handler's caller).
- C++ is compiled with `_GNU_SOURCE`, as clang does on the systems it knows (libc++ and
  libunwind rely on the C library's whole interface).

Tested in QEMU: `run sdk-cxx-check` (`tools/sdk/check/cxx.cpp`, 9 steps: constructors
before `main`; an exception through 21 frames with its destructors; rethrow through
`exception_ptr`, a thrown `int`, `vector::at`, `bad_cast`; virtual calls, `dynamic_cast`,
`typeid`; 8 `std::thread`s on a mutex and a condition variable with `thread_local`
objects and their destructors; an exception carried out of a thread by a future,
`std::async`, `call_once`, `sleep_for`; string streams; containers, `std::function`,
`shared_ptr`; `std::cout`) and `run sdk-rt-check` (the builtins).

Not looked at: `std::filesystem` beyond compiling, `std::random_device`, locales other
than "C", C++ modules, `libc++experimental.a` (installed, untested).

## libc-test (a subset; 110 of 119 pass)

libc-test (commit 63e36e9 of 2026-11-01, in `out/libc-test`, not in the repository) is
musl's own test suite. `python tools/build_libc_test.py` builds its functional and
regression tests with the SDK's compiler and upstream's flags into one program,
`libc-test` (each test's `main` renamed, its other symbols made local); the runner
(`libc/libc-test/runner.c`) starts each test as a child process with `posix_spawn`, ends
one that runs longer than 30 s, and prints a line a test and the count.

```
python tools/build_libc_test.py && cargo xtask probe-boot --service redis
python tools/test_app_compat.py --run "run libc-test" --expect "libc-test: done" --timeout 900
```

144 tests in the two folders. **25 left out** (`out/libc-test-build/report.txt` lists each
with its reason): 13 need `fork`, `exec` or a shell (among them `popen`, `vfork`,
`wordexp`, upstream's `spawn` test, which runs `/bin/sh`), 5 need shared libraries, 6
exhaust memory, address space or descriptors on purpose or set resource limits, and one
makes Linux system calls by number. The math tests (`src/math`) and the header checks
(`src/api`) were not built.

**119 built, 110 pass** (WHPX, 2 CPUs, one run, 2026-11-30; 105 before the remaining
POSIX pieces). The 9 that do not:

| Test | Why |
|---|---|
| `functional/pthread_mutex_pi` | priority-inheritance mutexes: ENOSYS (no PI futex) |
| `functional/pthread_robust` (ended after 30 s), `regression/pthread-robust-detach` | robust mutexes: `set_robust_list` is ENOSYS |
| `functional/utime` | the access time: the store keeps one time for a file, so an access time set alone reads back as the modification time (the modification time is set and read back) |
| `functional/socket` | a program without a network of its own cannot listen (it may only connect out); its `SO_RCVTIMEO` step passes now |
| `functional/strptime` | musl 1.2.5 itself: its `strptime` has no `%s`, `%z` or `%F` (read in its source); the test is newer than the release |
| `functional/mntent`, `regression/regex-backref-oob`, `regression/regexec-backref` | library code with nothing of the system in it (string parsing, the regular-expression matcher); the suite is of November 2026, the release of 2024. Taken to be musl 1.2.5's own; not checked against a Linux build of 1.2.5 |

Passing since the remaining POSIX pieces: `functional/pthread_cancel`,
`regression/pthread_cond_wait-cancel_ignored`, `functional/sem_open`,
`regression/sem_close-unmap`, `regression/statvfs`. (`sem_close-unmap` also needed the
runner's build to compile each test's `main` as `main`: renamed by the preprocessor, a
`main` that ends without a `return` returned what was in the register.)

Fixed on the way, all found by these tests:

- **A file unlinked while open** was gone at once (so `tmpfile()` did not work: four
  tests). Now `unlink` removes the name and the node goes when its last descriptor in
  the program closes (`fs.rs`, `doomed`).
- **A child's console** was the node's, not its parent's: what a child printed did not
  reach the console its parent was started on. A parent now hands its own console to the
  child (`link::SPAWN`, cap[1]).
- `readv`/`writev` on pipes (found by the spawn work, needed here by every test that
  prints).

## The remaining POSIX pieces (done; one kernel addition, K8)

Built on 2026-11-30, in the C library and at procd's link; in the kernel only the shared futex key (K8), nothing in
casd, and in netd only the holders of a connection (last part of this section). `run c-posix-check` (35 steps, the program is its own child) and `run
c-posix-solo solo` (the same program under a manifest without `spawn`, 29 steps).

What procd's link gained (`prism_abi::link`, `user/procd/src/links.rs`), each kept **by
the caller's principal** (procd takes the principal from its own table, by the process id
in the capability's badge, as for `SPAWN`) and each cleared when the process ends, however
it ends:

| Request | What procd keeps |
|---|---|
| `LOCK`, `LOCK_DROP` | the file locks of the principal's processes (`user/procd/src/locks.rs`): who holds which bytes of which store file, and which processes wait |
| `MAP_SHARE`, `MAP_UNSHARE` | one frame for each (file, first page, pages) that processes have mapped shared, and who maps it |
| `UNIX_BIND`, `UNIX_LISTEN`, `UNIX_CONNECT`, `UNIX_ACCEPT`, `UNIX_CLOSE` | the names of listening stream sockets and the connections waiting at them |

A process of another principal cannot name any of these: locks, mappings and socket names
are looked up under the caller's principal only. Within a principal they give nothing the
store does not: the processes can already read and write each other's files. The cost is
that two principals that share a file do not see each other's locks.

**File times** (`utimensat`, `futimens`, `utimes`, `utime`). The store keeps one time for a
file. A time a program sets is the attribute `posix.mtime`, in the form linuxd and casd
already use (`prism_abi::store::set_mtime`): it stands until the store stamps the file
again, and a write by the same program drops it at once. `stat` and `fstat` report it
(`fstat` now asks by node, `#id`, as `stat` asks by path). The access time is not kept: it
reads as the modification time, and setting it alone changes nothing. Folders keep no time
a program can set.

**`statfs`, `fstatfs`, `statvfs`**: the pool's size and free space as the program's
principal has them (its quota, if it has one), 4 KiB blocks, names of 255 bytes. The store
has no table of files to run out of; `f_files` is the block count.

**Socket timeouts** (`SO_RCVTIMEO`, `SO_SNDTIMEO`, set and read back): a blocking receive,
accept, send or connect ends with EAGAIN after that long. Kept with the open file
(`Desc::timeouts`); TCP, UDP, socket pairs and named sockets.

**File locks** (`user/prism-posix/src/lock.rs`): `flock`, and `fcntl` with F_GETLK, F_SETLK,
F_SETLKW. A lock is on a store node. For a linked program procd's table holds them, so
they hold between processes; any other program keeps the same table for itself. As on
Linux, an `fcntl` lock is the process's (closing any descriptor of the file drops them), an
`flock` lock is the open file's, and the two kinds do not see each other. A blocked
F_SETLKW or `flock` is woken by procd (`NTF_LOCK`) and ends with EINTR on a signal. Not
done: open-file-description locks (F_OFD_*: EINVAL), deadlock detection, an `flock` lock
passing to a child with its descriptor.

**Files across `posix_spawn`**: a store file a parent has open is open in the child too:
the child's library opens it again by its node, with the parent's flags and position
(`FD_FILE` in the start block). The position is then each one's own, where POSIX shares
it; a child that appends (`O_APPEND`, a shell's `>>`) or only reads from where the parent
was is right, two processes that both move one shared position are not. Folders and
UDP sockets are not inherited (TCP sockets: the end of this section).

**Shared file mappings** (`MAP_SHARED` with a descriptor, `msync`; `mm.rs`). The mapping is
a frame filled from the file. What the program writes reaches the file at `msync`,
`munmap` and exit: the pages whose page-table dirty bit is set are written back. Two
linked processes of one principal that map the same pages of the same file get the same
frame from procd, and so see each other's writes at once (the test counts to 2,000 from
two children in memory the parent holds). W^X is untouched: such a frame is never mapped
executable (EACCES), in any process. What it is not, each of which the file says at its
top: the file's `read` and `write` and the mapping do not see each other's changes before a
sync; a killed program loses what it had not synced; programs procd does not link each
have a copy; a mapping is unmapped and protected whole, never at a fixed address, 64 MiB
at most.

**Named semaphores** (`sem_open`, `sem_close`, `sem_unlink`) are musl's own on top of that:
a file under `/dev/shm` (a folder of the store, made on first use), mapped shared, and
`link` (new: a second alias for a node; `unlink` now leaves a node that another name still
has). A futex wait on a word in memory that another process may map is keyed by the
word's frame (K8, added for this), so a child's `sem_post` wakes its parent's `sem_wait`
at once; the C library asks for that key for addresses inside the shared mappings procd
keeps.

**Stream sockets with names** (AF_UNIX: `bind`, `listen`, `accept`, `connect`; `unix.rs`). A
connection is a socket pair. Inside one program it is made and queued in the library.
Between processes the connecting side shares the pair's two pipes (`PIPE_SHARE`, as for a
child) and asks procd to connect them to the name; procd makes the listening process a
holder of the other ends, and `accept` maps the frames. A name is known among the linked
processes of one principal. It is not a file: nothing appears at the path, and it is free
when the listener closes or its process ends. Not done: datagram sockets, abstract names,
descriptor passing, peer credentials.

**Thread cancellation** (`pthread_cancel`, cleanup handlers, `pthread_setcancelstate` and
`-type`, `pthread_testcancel`). musl's design needs the cancellation signal's handler to
know whether the interrupted instruction is inside a cancellation point's system call.
Here a call is a function of the bottom half, so the test is made there: a cancellation
point goes through `__prism_call_cp`, which names the thread's cancellation flag for the
length of the call. A signal that finds the flag set ends the call with EINTR, the call is
not restarted, and musl's own `__syscall_cp_c` ends the thread; a request that arrives
between the C library's look at the flag and the call is seen before the call does
anything. The handler itself (the overlay's `pthread_cancel.c`) only acts on an
asynchronous request, which ends a thread that makes no calls at all through K7.

**TCP sockets across `posix_spawn`** (built on 2026-11-30, on the coordinator's word that
the owner may overrule; `run c-sock-check`, 6 steps). Two things were missing, and each
is now there:

- *A child on its parent's network.* A child whose manifest lists `net`, under a parent
  that holds `net` and has an interface of its own (a workload's `vif=`), is put on that
  interface: procd gives the child the parent's `vif=` entry, and netd shares an
  interface among its users as it already did for a workload's components. The child is
  the parent's principal, as every child is; it can listen and accept there. Under a
  parent without an interface `net` is the node's outbound address, as before. The seam
  is `child_services` in `user/procd/src/links.rs`.
- *Holders of a connection* (`net::TCP_HOLD`, `net::HOLDER_GONE`, both taken from procd
  only). The parent's C library offers the TCP sockets a child would inherit
  (`link::NET_OFFER`); when procd starts the child on the parent's network it tells netd
  that the child holds each of them too, and the child's library asks procd whether
  that happened (`link::NET_HELD`) before it believes the handles in its start block. A
  connection or listener closes at netd when every holder has closed it or is gone:
  procd tells netd when a holder ends, however it ends. Who holds what is procd's word
  to netd; neither process can claim a hold.

Tested: a child serves a connection its parent accepted and the peer sees the end when
the child closes; a child accepts on the listening socket it inherited; a child that
holds a connection is killed and the peer sees it end (31 ms); the process that accepted
a connection is killed while its own child holds it, and that child still answers on it.

Limits: netd wakes one waiter per connection, so two processes should not both wait on
the same socket (hand it over, as servers do). UDP sockets are not inherited. A child on
another network than its parent (none listed, or the parent has none) gets no sockets.
A process that is killed while it alone holds connections it never shared still leaves
them at netd, as before this work (netd learns of an end only for processes procd named
to it as holders).

## Dynamic linking (design of 2026-11-30; state at the end of the section)

Shared libraries, `dlopen`, `dlsym` and `dlclose` for native programs, with W^X as it
is: a program without `jit` never holds memory that is executable and was ever writable
by it.

### What does the linking

musl's own dynamic linker (`ldso/dynlink.c`, `ldso/dlstart.c`), unchanged, built into a
shared C library, `libc.so`, together with the Rust bottom half. As on Linux with musl,
that one object is both the C library of every dynamically linked program and its program
interpreter: symbol lookup, relocation, constructors, thread-local storage of shared
objects and `dlopen` are musl's code. What is PrismOS's is underneath it: how the process
starts, where a library's bytes come from, and how its code becomes executable.

Statically linked programs stay as they are (static PIE, relocated by procd). A static
program has no `dlopen` (musl's static `dlopen` fails, as on Linux).

### Start of a dynamically linked program

The program is a PIE with a `PT_INTERP` header and `DT_NEEDED` entries (the SDK's
compiler, without `-static`). procd, which loads every native program:

1. sees `PT_INTERP`, and loads two images into the new process instead of one: the
   program at its usual base, and the installed `libc.so` at a fixed base of its own.
   For both it applies the relative relocations, as it does today, and leaves the
   symbolic ones to the dynamic linker (`prism-elf` learns to pass over them for an
   object that has an interpreter or is one). Pages are mapped with the rights their
   segments ask for and never writable and executable at once: a segment that asks for
   both is refused, as the kernel would refuse it.
2. gives the process a link to procd (`slots::LINK`), whatever its manifest says of
   `spawn` (starting children stays bound to `spawn`).
3. starts it at `libc.so`'s entry point, not the program's.

`libc.so`'s entry is the same Rust start code a static program has (`user/prism-crt`):
the heap, then what a Linux kernel leaves on a new program's stack: argument count,
arguments, environment, auxiliary vector. In a dynamic start the vector also says where
the program's headers and entry are (read from the program's ELF header at its fixed
base) and where `libc.so` itself is (`AT_BASE`). The block is laid at the top of the
thread's stack, because the dynamic linker hands the stack, from the block down, to the
program. Then musl's `_dlstart_c` runs: it relocates `libc.so`'s own symbols, loads the
program's libraries, relocates everything, runs constructors and jumps to the program's
`_start` (musl's `crt1.o`), which calls `__libc_start_main` and `main`.

No kernel change, and nothing new in the process-start interface: no auxiliary vector
from procd, no new page.

### Where libraries live and how one is opened

A shared library is an installed object of the machine, like a program: a store node
with the identity tag `program:<file name>` and `installed`, or a file of the boot volume
(what `procd::file_bytes` finds today for a program's binary). Those tags are the
machine's (`store::MACHINE_TAGS`, identity prefixes): only the machine and administrators
set them, through pkgd. A workload cannot make one.

Libraries are found **by name through procd, not by path through the store**. To a
program, `/lib/<name>` is the folder of installed shared objects: `open("/lib/libz.so")`
that the store does not answer goes to procd (`link::LIB_OPEN`, the name), which answers
with a read-only frame holding the file and the file's length. The C library makes an
ordinary read-only descriptor of it (`read`, `pread`, `lseek`, `fstat`, `mmap`, `close`).
musl's linker searches `/lib` by default, so `DT_NEEDED libz.so` and `dlopen("libz.so")`
arrive there without any change to it; `dlopen` of a path elsewhere finds a store file,
which can be read and mapped as data but never executed (below).

procd keeps one frame for each installed library that is open somewhere, by the
content's digest, and drops it when the last process that opened it is gone.

### How code becomes executable

musl maps a library as a file: one mapping per segment, with the segment's rights. In the
C library's `mmap` (`user/prism-posix/src/mm.rs`):

- A mapping without PROT_EXEC is what a private file mapping is today: the program's own
  copy in its anonymous memory (data, relocation targets, RELRO; `mprotect` to read-only
  after relocation works as for any memory).
- A mapping with PROT_EXEC of a library descriptor goes to procd (`link::LIB_EXEC`:
  which library, which pages of the file, at which address of the caller). procd maps
  **those pages of its own frame** into the caller, readable and executable. The process
  never has them writable, and neither does anyone else once procd has filled the frame:
  procd's own writable view is unmapped before the first process sees the frame.
- A mapping with PROT_EXEC of anything else is the old rule: anonymous memory made
  executable, which the kernel allows only with `jit = true`.
- `mprotect` never adds PROT_WRITE or changes anything on pages procd mapped (EACCES).

So the text of a library is shared by every process that loads it (one frame), and W^X
holds without the kernel learning anything: K4 already refuses a native process a
writable mapping of pages it has executable.

**Text relocations are refused** as a consequence, not by a special rule: a library with
`DT_TEXTREL` makes musl ask for its text writable and executable at once, the C library
answers EACCES before the kernel is asked, and the load fails with musl's error message.

### What is checked, and where

| Check | By |
|---|---|
| the object is installed (the machine's tags, or the boot volume) | procd, at `LIB_OPEN`, from the store itself, not from anything the process says |
| it is an ELF shared object for x86_64 whose segments are page-aligned and none of which is writable and executable | procd, at `LIB_OPEN` |
| executable pages are pages of that file, inside a segment the file marks executable | procd, at `LIB_EXEC`, against the program headers it parsed |
| never writable and executable; no write access to procd-mapped pages | the C library (`mmap`, `mprotect`), and the kernel (K4) behind it |
| symbols, versions, relocation types | musl's linker, in the process: a wrong relocation breaks only that process |

### Who may load what

- Any dynamically linked program may load any installed shared object. They are the
  machine's files, readable by every principal already (`store::system_file`), and code
  loaded into a process runs with that process's capabilities and no others: loading
  gives no authority.
- A program's own plug-ins are shared objects installed with it, under names of its own
  (`<program>-<plugin>.so`): that is the package's business, not a new mechanism.
- A file a program wrote, or any store file that is not installed, can be opened and
  mapped as data and never as code: an attacker who can write files and call `dlopen` in a
  program without `jit` gains nothing executable. A program with `jit = true` can make
  code of anything, as before; that is what the flag says.
- Not decided here, and asked of the owner if it is wanted: an authd question for loading
  a library (`load library:<name>` per principal), in the way `run program:<name>` is one.

### Limits of the design

- Each library is mapped once per process at an address the C library picks; there is no
  prelinking and no address randomisation beyond what the arena's search gives.
- `dlclose` is musl's: it runs nothing and unmaps nothing (a library stays for the
  life of the process), as on any musl system.
- The data of a library (its writable segments) is a private copy per process, charged
  to the process's memory pool; its text is charged to procd's.
- A linked process that dies keeps nothing: procd drops its holds on library frames.
- `LD_PRELOAD`, `LD_LIBRARY_PATH` and rpath work as far as they name `/lib`; a path
  elsewhere finds only data files. `LD_PRELOAD` is read from the environment a parent
  passes; a program started by procd itself has an empty one.

### What the SDK gains

`x86_64-prismos-cc -shared -fPIC` for libraries, dynamic linking of programs when a
shared library is named on the link line (static stays the default), `libc.so` and
`crt1.o` in the sysroot, CMake's `add_library(... SHARED)`, and `cargo xtask sdk-add` for
a shared object beside a program.

### State (built and tested, 2026-11-30)

`python tools/build_musl.py`, `cargo xtask sdk`, `python tools/build_dyn_check.py`, then
`run dyn-check` (11 steps), `run dyn-cxx-check` (5 steps) and `run sdk-dyn-cmake-check`,
on 2 and on 4 CPUs with the regression set. No kernel change.

- **A dynamically linked C program** with a shared library of its own: functions, a
  constructor, a variable, the program's C library used from the library.
- **`dlopen`, `dlsym`, `dlclose`** of a plug-in that itself needs the program's library
  (one instance, shared state); a missing symbol and a missing library are errors with
  musl's messages.
- **Thread-local storage in shared objects**: in a library linked in, and in one loaded
  later and then used from a new thread.
- **C++**: a shared library and a program; `std::runtime_error` thrown in the library
  and caught in the program, the library's own exception type caught by its base and
  found by `dynamic_cast`, the program's exception passing through a library frame whose
  destructor runs, `std::string` across, `thread_local` in the library.
- **Refused**, each a test step: a copy of the plug-in in a file the program wrote
  (`Permission denied`: its code would have to be made executable by the program); a
  writable or writable-and-executable mapping of a library's file; `mprotect` of a
  library's code to writable; a library with text relocations.
- **The frame cannot be written behind the C library's back**: the capability a process
  gets for a library's frame carries READ and MAP only, and the kernel gives a mapping
  no right its capability lacks (asked for read and write, it maps read-only). The test
  asks the kernel exactly that and looks at the page's rights.
- **SDK**: `x86_64-prismos-cc -shared`, dynamic links, `Scrt1.o` and `libc.so` in the
  sysroot, CMake's `add_library(... SHARED)`, `cargo xtask sdk-add <name>.so`
  (`docs/native-sdk.md`, "Shared libraries").

What turned out differently from the design above, or was learned on the way:

- **`libc++.so` (2026-12-04).** The C++ runtime is now also one shared object, libc++,
  libc++abi and libunwind together (1.7 MiB), linked by `tools/build_cxx.py` from the
  same archives, which hold position-independent code now that the compiler wrapper
  passes `-fPIC` on (it used to turn it into `-fPIE`, which is what the next paragraph
  ran into). A dynamically linked C++ program and a C++ shared library both link it, so a
  C program can load a C++ library: `dyn-check` loads `dyn-cxxplug.so` (a static
  constructor, `std::string`, an exception thrown and caught inside). `dyn-cxx-check`
  went from 1.5 MiB to 15 KiB. Static C++ programs are as before. `stat` and `access`
  find installed libraries under `/lib` (procd's, as `open` does).
- **Before that, the C++ runtime was in the program, not in a shared library.** The
  runtime's archives are built for executables (their thread-local storage is of the
  kind a shared object may not have), so a `libc++.so` needs them built again as
  position-independent code. Until then a dynamically linked C++ program links the whole
  runtime and exports it, and a C++ shared library takes it from there: one runtime in
  the process, which is what exceptions across the boundary need. A C++ shared library
  cannot be loaded by a C program. The size is about 1.5 MiB a C++ program.
- **`mprotect` on a loaded image** (the program, `libc.so`): musl makes relocated data
  read-only. Outside the library's own arena `mprotect` now takes access away with the
  kernel's `protect` and never adds any.
- **`libc.so`'s symbols**: the Rust half defines `memcpy` and its kin weak and hidden, and
  a hidden definition anywhere in a link hides the name; in the copy of the Rust half
  linked into `libc.so` those are local. The Rust half's own names are kept out of the
  dynamic symbol table by a version script.
- `membarrier` is ENOSYS; musl then installs a new library's thread-local storage in
  running threads its other way (a signal to each), which works here.
- A library's frame is kept by name while a process that opened it lives; a package
  update of a library in use reaches programs started after the last user ended.
- Each process still copies a library's read-only data (musl maps it as a file, and a
  private file mapping here is a copy); only the code is shared. Text is charged to
  procd's memory.
- The library-loading rule stands as the coordinator decided on 2026-11-30 (the owner may
  overrule): any program may load any installed library, with no authd question, because
  a library runs with the loading program's authority and gains nothing; what matters is
  who may install one (the machine's tags) and that procd maps it from the installed
  object. The seam for a permission is `link::LIB_OPEN` in `user/procd/src/links.rs`.

## Files: native against linuxd (measured 2026-11-30)

One C source, `tools/fsbench/fsbench.c`, plain POSIX, built twice by
`python tools/build_fsbench.py` with the same clang:

- `fsbench`, native: the SDK (musl on `user/prism-posix`, each call an IPC to casd).
- `fsbench-linux`, a static Linux program run under linuxd, with `/data` mounted on the
  store. The build PC has no Linux C library, so the script compiles musl 1.2.5 a third
  time from the source already on disk, as upstream means it for x86_64 Linux (no
  overlay, its own system call assembly), into `out/musl-linux`. Nothing was downloaded.

2,000 files of 1 KiB in one store folder; QEMU with WHPX, 2 CPUs, a fresh boot each run,
two runs (the second with the two programs in the other order). Operations a second;
the two runs differ by a few percent, the first is shown:

| Phase | native | under linuxd | native / linuxd |
|---|---|---|---|
| create, write 1 KiB, close | 1,879 | 1,167 | 1.6 |
| stat (6,000) | 139,860 | 9,299 | 15 |
| stat of a missing name | 185,082 | 9,372 | 20 |
| open, read, close | 31,690 | 3,175 | 10 |
| open, append 100 bytes, close | 2,129 | 1,313 | 1.6 |
| pwrite + pread of 64 bytes, one open file (16,000) | 178,382 | 10,123 | 18 |
| open, write, fsync, close (200) | 1,410 | 973 | 1.4 |
| rename | 26,440 | 5,433 | 4.9 |
| readdir (10,000 entries listed) | 1,072,616 | 20,821 | 52 |
| unlink | 2,107 | 1,558 | 1.4 |

What it says:

- **Where the store does little work, linuxd is most of the cost**: looking a name up,
  reading a small file, small reads and writes on an open file, listing a folder are 10
  to 50 times faster native. A native call is one IPC to casd; under linuxd it is a trap
  into the kernel, a message to linuxd, linuxd's own file layer and then the same IPC.
- **Where the store commits something, the store is the cost**: creating, appending,
  unlinking and fsync are 1.4 to 1.6 times faster native, about 0.5 ms an operation
  either way. That is casd's and the disk's time, not the caller's.
- So a program that mostly reads and stats (a runtime resolving modules, a build, a
  static file server) gains an order of magnitude on its file calls; one that mostly
  writes small files gains half again.

What it does not say: one run pair, one small file size, one folder, no concurrency, an
empty test pool; the native `readdir` figure is one list call a pass and then memory.
linuxd was given the same store; its figures were not compared with `tools/bench_io.py`'s.
(`fsbench-linux` is a workload that restarts when it ends; the harness stops it before
the next command.)

## A camera-like load under linuxd: this branch against master (2026-12-04)

Asked because Frigate on VM 136 used 0.65 cores with this branch against 0.52 on master
(and master itself drifts from 0.51 to 0.76 with uptime). Not run on the VM. In QEMU:
the stress case `camlike` (`tools/fixtures/python-stress.py`): four processes each take a
TCP stream from the build PC at 500 KiB/s through virtio-net and netd, pass it through a
pipe to a process of their own that runs zlib's CRC and SHA-256 over it; a thread in
10 ms sleeps in each; nothing saturates a CPU. The kernel's profiler over 25 s of it,
from 10 s in (`PRISM_KERNEL_PROF=1 cargo xtask build`, then `PRISM_TEST_STRESS=camlike
PRISM_TEST_PROF=10:25 python tools/test_linux_loader.py --stress`; the report is in
`out/linux-loader-serial.log`). Ten fresh boots of each build, alternating, WHPX, 2 CPUs;
master was 9a332ad in a worktree of its own, the branch 8eea742. Share of the two CPUs:

| | master, mean (range) | branch, mean (range) |
|---|---|---|
| idle | 67.7 % (63.8 to 75.5) | 65.6 % (58.8 to 74.9) |
| linuxd | 14.8 % (11.0 to 17.0) | 15.5 % (10.1 to 18.3) |
| netd | 11.7 % (9.1 to 13.3) | 12.1 % (9.0 to 14.5) |
| the Python processes | 5.1 % (3.8 to 6.2) | 6.0 % (4.8 to 7.7) |

That is 0.65 cores on master and 0.69 on the branch, a difference of 0.04 with runs of
one build 0.2 apart: **no difference shows on fresh boots**. The work done is the same:
each camera process made 9,870 to 9,990 `poll`, `recvfrom` and `write` calls in 30 s on
both, and the kernel's counts of signals, replies and resumes are within a few percent.
What moves between runs is the time per operation (a notification signal took 15 to 22
microseconds in either build), which under WHPX is the host's.

Not examined: growth with uptime. Nothing in this load opens and closes connections, and
no run was longer than a minute. One thing of this branch can grow in netd and was known:
a native program that dies without closing its epoll instance leaves its watch set (64 a
network); Frigate runs under linuxd and does not use watch sets.

On the way: the stress cases `netready` and `sockpipe` sit at their own time limits on
this PC on both builds (`netready` failed 1 run in 4 on master and 1 in 3 on the branch;
`sockpipe` 2 in 3 on master and 3 in 9 on the branch, each time by 0.51 to 0.57 s against
a limit of 0.5 s), so a single failure of either says nothing about a change.

## netd beside 1,000 sockets: found and fixed

After the work lists, netd still took 92 % of the CPU beside 500 idle connections and the
server answered a third of the requests. A profiler build put 38 % of all samples in two
64-byte stretches of code, both the spin of `STACK.lock()`: one in the poll thread, one
in `trace_stage`. The rest was spread thin over smoltcp's dispatch. Two causes:

1. **Every connected socket went round on every poll.** `continue_tcp` took a mutable
   borrow of each outgoing connection's socket to look whether its connect timeout
   should be cleared. A mutable borrow puts a socket on the stack's dispatch list; the
   dispatch (which sends nothing) reports the socket as touched; netd looks at touched
   sockets with `continue_tcp`; and so on, for as long as the connection lives. Counted
   (`netd: stack in 30 s`, new): 89 TCP sockets dispatched an egress pass on average over
   all networks, with no socket kept for having something to send. Now it looks with a
   shared borrow and takes the mutable one only to clear the timeout. After: 0 a pass.
2. **A second taking of the stack's lock per send and per receive**, in `trace_stage`,
   to see whether the connection is one being traced (ports 5000 and 5001 only). That is
   where the serve thread waited for the poll thread. Now a flag says whether any
   connection was ever traced, and the lock is not taken otherwise.

Measured (WHPX, 2 CPUs, load from the build PC, 12 s a run, one boot each,
`python tools/test_app_compat.py posix-serve --load --idle 500 --seconds 12`):

| requests/s (median latency) | 1 connection | 16 connections | 16 beside 500 idle |
|---|---|---|---|
| before | 2,686 (0.35 ms) | 9,213 (1.60 ms) | 3,004 (4.98 ms) |
| after | 2,658 (0.34 ms) | 8,930 (1.61 ms) | 8,454 (1.70 ms) |

So 1,000 idle sockets now cost about 5 % where they cost two thirds. A build with
`PRISM_NETD_CHECK=1` ran the same load and redis with no `CHECK FAILED` line (the
network stress cases of `test_linux_loader.py` were not run: they need the Python probe).

What the counters also show, and is not changed: about 11 egress passes a poll (every
network of the node is polled, twice, on each poll, whichever of them has work), and two
to three polls a request. That is the next thing to look at if netd's share at 16
connections (about 80 %) is to come down: poll only the network a call or a frame was
for.

## Regression set and measurements at f02d094 (run 2026-11-29, `out/regress`)

Every step ended with return code 0 except the Node feature script, which fails the same
three of twelve steps as the linuxd baseline (`docs/app-compat-status.md`, items 7 to 9:
`getifaddrs`, `child_process.spawn` of itself, `fs.watch`); nothing new failed.

| Step | Result |
|---|---|
| `cargo xtask build` (normal, profiler, normal again) | built |
| native checks on 2 and on 4 CPUs: `c-hello`, `c-libc-check`, `c-libc-check threads 16 20000`, `posix-check`, `posix-check io`, `posix-check threads`, `posix-check faults`, `posix-jit` | all 8 pass on both |
| `posix-check tty` | pass |
| `test_linux_loader.py --python` | pass |
| stress: netready, sockpipe, epollchurn, loopsend, notify, relay, sendrate | all OK |
| `test_linux_loader.py --share-media` | pass |
| redis, site (32 MiB download at 65.1 MiB/s), nginx, ose, bricktag, cloudreve | OK |
| node, bun, node-serve, bun-serve, posix-serve with load | pass, but for the three known Node feature steps |

Load after netd's poll follows the sockets with work (WHPX, 2 CPUs, 8 s a run, load from
the build PC; compare the tables under "The network path"):

| requests/s (median latency) | 1 connection | 16 connections | 16 beside 500 idle |
|---|---|---|---|
| native `posix-serve`, its own boot | 2,965 (0.33 ms) | 8,901 (1.62 ms) | 3,158 (4.77 ms) |
| native, in the boot with Node and bun | 2,596 (0.35 ms) | 8,752 (1.59 ms) | |
| Node.js under linuxd | 1,966 (0.49 ms) | 7,322 (1.95 ms) | |
| bun under linuxd | 162 (its one-connection stall) | 4,844 (3.42 ms) | |

So the dirty list moved the run beside 500 idle connections from 2,920 to 3,158 requests
a second (8 %), and nothing else beyond what runs differ by. The profile of the same build
(`out/regress/prof-symbols.txt`):

| CPU samples | 16 connections (8,679 requests/s) | 16 beside 500 idle (3,185) |
|---|---|---|
| netd | 80.8 % | 92.2 % |
| the server (`posix-check`) | 8.6 % | 1.1 % |
| idle | 10.4 % | 6.3 % |

Within netd beside the idle connections the named addresses are `trace_stage` 22.9 %,
`poll_thread` 11.5 %, `ipc::recv` 6.7 %, `poll_here` 5.1 %, `Nic::flush` 5.1 %, smoltcp's
`seq_to_transmit` 4.6 % and `flush_neighbor_cache` 3.5 %. (The profiler names the nearest
symbol below an address, so `trace_stage` and `poll_thread` stand for whatever is inlined
after them.) netd still takes nine tenths of the CPU with 1,000 sockets: the per-socket
walk is not gone, and finding what is left of it is step 7 of the list below.

## Third-party sources fetched on 2026-12-04

Allowed by the owner on 2026-12-04 ("Allow all the downloads": the five asked for).
Fetched with curl into `out/dl/<name>/`, unpacked into `out/src/`; nothing of it is in
the repository. Signatures were checked with gpg in a keyring of its own
(`out/dl/keys/gnupg`); the four signing keys were fetched for that (the first, second
and fourth from keyserver.ubuntu.com by full fingerprint, the third from
github.com/nodejs/release-keys) and are in `out/dl/keys`.

| What | From | SHA-256 | Checked by |
|---|---|---|---|
| GNU make 4.4.1 (source) | https://ftp.gnu.org/gnu/make/make-4.4.1.tar.gz | dd16fb1d67bfab79a72f5e8390735c49e3e8e70b4945a15ab1f81ddb78658fb3 | detached signature `.sig`: good, Paul D. Smith, key 6D4E EB02 AD83 4703 510B 1176 80CB 727A 20C7 9BB2 (subkey B250 8A90 ... DB78 137A) |
| zlib 1.3.1 | https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz | 9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23 | detached signature `.asc`: good, Mark Adler, key 5ED4 6A67 21D3 6558 7791 E2AA 783F CD8E 58BC AFBA |
| Lua 5.4.7 | https://www.lua.org/ftp/lua-5.4.7.tar.gz | 9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30 | the digest lua.org/ftp lists for the file (Lua publishes no signature) |
| Node.js 26.13.1 (source) | https://nodejs.org/dist/v26.13.1/node-v26.13.1.tar.xz | a7f6204ff63b6a2cd274d48903285abb86ed53a99070e532d4c2fd787457d9e6 | the digest in `SHASUMS256.txt.asc`, whose signature is good: Antoine du Hamel, key 5BE8 A3F6 C8A5 C01D 106C 0AD8 20B1 A390 B168 D356 (a Node release key) |
| libuv 1.52.1 | https://dist.libuv.org/dist/v1.52.1/libuv-v1.52.1.tar.gz | 66d511b9e6e334c0e62279eb234fbfb2b3110b1479c09b95b44c7afca8cff9e7 | detached signature `.sign`: good, Santiago Gimeno, key 612F 0EAD 9401 6223 79DF 4402 F28C 3C8D A33C 03BE |

Choices made: Node 26.13.1 because it is the version of the linuxd probe (same
JavaScript, so the two can be compared); libuv 1.52.1 because that is the version Node
26.13.1 carries in `deps/uv`. GNU make "for Windows" is the GNU source built on this PC
with its own `build_w32.bat` and Visual Studio's compiler (`out/src/make-4.4.1/WinRel/gnumake.exe`,
copied to `out/tools/make.exe`), not somebody's binary. The Node archive is not unpacked yet.


## Third-party sources fetched from 2026-12-19

Allowed by the owner on 2026-12-19 ("Yes to the downloads": bun's source and build set,
PostgreSQL's source, dash or busybox source, CPython's source). The rules, as the
coordinator set them: the official source only, over HTTPS; checked against a published
SHA-256 or a signature (or a hash pinned in source already checked) before it is
unpacked; each archive in a new folder of its own under `out/dl`; nothing of it in the
repository.

| What | From | Size | SHA-256 | Checked by |
|---|---|---|---|---|
| busybox 1.38.0 | https://busybox.net/downloads/busybox-1.38.0.tar.bz2 | 2,695,723 bytes | 34f9ea6ff8636f2c9241153b9114eefa9e65674a45318ae1ef95bb5f31c53bb2 | the published `busybox-1.38.0.tar.bz2.sha256` (same digest), and the detached signature `.sig`: good, Denis Vlasenko, key C9E9 416F 76E6 10DB D09D 040F 47B7 0C55 ACC9 965B (fetched by that fingerprint from keyserver.ubuntu.com into `out/dl/keys`) |
| PostgreSQL 19.0 | https://ftp.postgresql.org/pub/source/v19.0/postgresql-19.0.tar.bz2 | 23,982,241 bytes | a89fd70efbad6a08c7dbed8d4872e3af30170d9e5ca9dc7906523be95b4e692d | the published `postgresql-19.0.tar.bz2.sha256` (same digest; PostgreSQL signs no source archives). 19.0 is the newest release the server lists (no 19.1 there on 2026-12-19) |
| bun 1.4.5 source | git fetch (depth 1) of commit a7733435cf40429e3b35c36072769df2052b80f1 from https://github.com/oven-sh/bun.git, the commit the release `bun-v1.4.5` names | 412 MB with git's data | none: see below | the commit id alone, by git's own object check (`git fsck --strict` clean). Allowed for this case by the coordinator on 2026-12-19. `package.json` says 1.4.5, the version of the `bun-probe` binary held since 2026-11-29 |
| bun 1.4.5 for Windows | https://github.com/oven-sh/bun/releases/download/bun-v1.4.5/bun-windows-x64.zip | 54,437,990 bytes | 815ab45ec7f549abf87e6869584b506eab088e24225683957b7e150b47d6de30 | the release's `SHASUMS256.txt`, whose signature `.asc` is good: Robobun (Oven), key F3DC C08A 8572 C074 9B3E 1888 8EAB 4D40 A7B2 2B59 (from keys.openpgp.org by that fingerprint). Built from the commit above, so it also vouches for the release being that commit's |
| WebKit for bun, prebuilt for musl | https://github.com/oven-sh/WebKit/releases/download/autobuild-d6375c72affe0f70222cdcb45012b10f0bf3a9d5/bun-webkit-linux-amd64-musl.tar.gz | 423,672,394 bytes | 2d8065ae6f5db65c4da5aad5136e848d32a732f1df14760be2fda8c4de9cf4ab | the SHA-256 GitHub lists for the release file. bun's tree pins the WebKit commit (d6375c72, in the address), not a hash of the archive |
| Rust nightly-2026-09-15 (bun's pin): rustc, cargo and rust-std for x86_64-pc-windows-msvc, rust-std for x86_64-unknown-linux-musl, rust-src | https://static.rust-lang.org/dist/2026-09-15/ (`rustc-nightly-…`, `cargo-nightly-…`, `rust-std-nightly-…`, `rust-src-nightly`, each `.tar.xz`) | 78,119,948 + 9,848,716 + 23,743,784 + 41,497,264 + 5,927,464 bytes | fbc4b061…, 13a716fe…, 43c0cbad…, 09546070…, dee5c574… (in full in `channel-rust-nightly.toml` beside them) | each file's `xz_hash` in that day's `channel-rust-nightly.toml`, whose signature is good: Rust Language (Tag and Release Signing Key), 108F 6620 5EAE B0AA A8DD 5E1C 85AB 96E6 FA1B E5FE |
| bun's 21 pinned libraries | git fetch (depth 1) from github.com of the commit each file of bun's `scripts/build/deps/` names: oven-sh/boringssl fe703e9faa3b; google/brotli db24a98aed38; c-ares/c-ares bc91829cce98; HdrHistogram/HdrHistogram_c 18c7a324383d; google/highway 2607d3b5b011; libarchive/libarchive 27cbc7827172; ebiggers/libdeflate 92e6a0db9fa8; libjpeg-turbo/libjpeg-turbo c85e6b905bf2; randy408/libspng fb768002d428; oven-sh/libuv 8023581113b2; webmproject/libwebp 4fa219123383; oven-sh/lol-html 725ce499aa9b; litespeedtech/ls-hpack cf0f70dd10b3; litespeedtech/ls-qpack 91567706c41c; litespeedtech/lsquic f52c00172e04; oven-sh/mimalloc 92ef6587c57b; h2o/picohttpparser f4d94b48b31e; sru-systems/rust-argon2 ed81866f163f; oven-sh/tinycc 05f0fafaa3be; zlib-ng/zlib-ng 12731092979c; facebook/zstd f8745da6ff1a | 0.5 GB together with git's data (boringssl 296 MB, brotli 90 MB, the rest 25 MB or less each) | none | the commit ids in bun's tree, by git's object check (`git fsck --strict` clean for each). For c-ares and libwebp the tree names a tag object (0b88066f, b7e29b9d); the checkout is the commit the tag points at |
| Node.js 26.3.0 headers (bun's pin) | https://nodejs.org/dist/v26.3.0/node-v26.3.0-headers.tar.gz | 9,957,179 bytes | fca113c5d5add8bfb1aa31129a24acb8d49aa69ab3c22a2cc569aec88960526d | the release's `SHASUMS256.txt.asc`, signature good: Antoine du Hamel, key 5BE8 A3F6 C8A5 C01D 106C 0AD8 20B1 A390 B168 D356 (one of Node's listed release keys, held from the Node download) |
| CPython 3.15.3 (the latest stable on 2026-12-19) | https://www.python.org/ftp/python/3.15.3/Python-3.15.3.tar.xz | 26,246,652 bytes | 56662f9aa410e0477977b21dcda5f81884e5e0083c915e7259d2f4ccde4fb1a8 | the SHA-256 python.org publishes for the file (its downloads API, `sha256_sum`). The Sigstore bundle beside it was not checked: no Sigstore tool on the PC |
| The 133 crates of bun's `Cargo.lock` (fetched 2026-12-19) | crates.io (https://index.crates.io and its download host), by `cargo fetch --locked --target x86_64-unknown-linux-musl` with the pinned nightly's cargo, into `out\dl\bun-crates\cargo-home` | 12,689,270 bytes of `.crate` files (97 MiB with the index and the unpacked sources) | per crate, in bun's `Cargo.lock` | cargo checks each `.crate` against the SHA-256 its lock file entry gives before unpacking; `--locked` refuses any change to the lock file |
| WinFlexBison 2.5.26 (bison 3.8.2, flex 2.6.4; fetched 2026-12-20) | https://github.com/lexxmark/winflexbison/releases/download/v2.5.26/win_flex_bison-2.5.26.zip | 1,146,331 bytes | d6b348e63ef2a1101298ace92f70db4ce917af9ac85afd4e822bea9aa7f9e18a | the SHA-256 digest GitHub lists for the release file (its releases API, tag v2.5.26); the project publishes no signature or checksum file of its own. Unpacked to `out\tools\winflexbison`; `win_bison.exe` and `win_flex.exe` run only inside PostgreSQL's build |
| Alpine 3.23 `libstdc++-dev` 15.2.0-r2, x86_64 (fetched 2026-12-20) | https://dl-cdn.alpinelinux.org/alpine/v3.23/main/x86_64/libstdc++-dev-15.2.0-r2.apk | 4,144,993 bytes | dee79044d2efdc6229896971fc86fd481c554eb0c3cd3ad337bf3d6356c08b49 | Alpine's signature: the branch's `APKINDEX.tar.gz` (523,686 bytes, SHA-256 24fae273…6ce9b8 as fetched) verifies with openssl against Alpine's key `alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub` (from https://alpinelinux.org/keys/, SHA-256 207e4696…df733f, the same file name the index's signature names), the index's checksum for the package matches the package's control part, and the control part's `datahash` matches its data part (`out/bun-work/apkverify.py`) |
| Alpine 3.23 `libstdc++` 15.2.0-r2, x86_64 (fetched 2026-12-20) | https://dl-cdn.alpinelinux.org/alpine/v3.23/main/x86_64/libstdc++-15.2.0-r2.apk | 961,296 bytes | d4be2967a06d78b499f5e136323f4ebe51ad367b381933b3369539499c4f5752 | as the row above |
| Oven's ninja `bun-ninja-5ecd8831` for Windows x64, second copy (2026-12-20) | https://github.com/oven-sh/ninja/releases/download/bun-ninja-5ecd8831/bun-ninja-windows-x64.zip, fetched by bun's configure into `out\bun-work\cache` (`--cacheDir`) | `ninja.exe` 626,176 bytes | `ninja.exe`: 0f1b496c8fb9d2c99ba3ebb2de58ead49786f3e585c190e512a6fedaac5320f3 (the copy of 2026-12-19 in the user profile has the same) | bun's `scripts/build/ninja-release.ts` checks the archive against the SHA-256 pinned in bun's source before unpacking |

Where bun's source stands: its release commit carries an SSH signature whose key is not
among the keys its author publishes on GitHub, and the release's signed checksums cover
the built programs only. So the source rests on the commit id (SHA-1) that the release
names, fetched over HTTPS from the project's own repository.

**Fetched without being asked for (2026-12-19): Oven's ninja.** bun's configure step
(`bun scripts/build.ts --configure-only`, run with the approved Windows bun) fetches its
pinned ninja itself, before it looks at anything else:
https://github.com/oven-sh/ninja/releases/download/bun-ninja-5ecd8831/bun-ninja-windows-x64.zip,
checked by bun's script against the SHA-256 pinned in bun's source
(`scripts/build/ninja-release.ts`), unpacked to
`C:\Users\Josh\.bun\build-cache\ninja\bun-ninja-5ecd8831` (`ninja.exe` 626,176 bytes,
`COPYING`, `README.md`). That is outside the worktree and ninja was not on the approved
list. It was not run and not deleted (nothing outside the worktree is deleted without
Josh's word); configure runs stopped there. Whether it stays and may be used, or goes, is
Josh's to say. A later run should set bun's cache folder inside the worktree first.

Not used: **dash**. Its release folder (gondor.apana.org.au/~herbert/dash/files) answers
over plain HTTP only (port 443 refuses), and the tag `v0.5.13.6` in its git at
git.kernel.org is a plain tag on an unsigned commit, so there is nothing published to
check a copy against. A clone made to look at the tag was deleted unused. The shell is
busybox's `ash` instead (the same family: both come from the Almquist shell), from the
one archive above.

## The SDK's proof with other people's build systems (done 2026-12-04)

`python tools/build_sdk_proof.py` builds, each from a fresh copy of the unchanged source
and through the SDK's wrappers only:

| Program | Its build system, as run | Result |
|---|---|---|
| zlib 1.3.1 | `CC=x86_64-prismos-cc AR=... RANLIB=... CHOST=x86_64-elf ./configure --static --prefix=/usr`, `make static`, `make install DESTDIR=...` (Git's sh, GNU make 4.4.1) | `libz.a`, headers and `zlib.pc` installed; `example` and `minigzip` linked |
| zlib 1.3.1 | CMake and Ninja with `share/cmake/prismos.cmake`, build, install | `libz.a`, `libz.so.1.3.1` with its two links, headers, `zlib.pc`; its example programs linked (against the shared library) |
| Lua 5.4.7 | `make posix CC="x86_64-prismos-cc -std=gnu99" AR="x86_64-prismos-ar rcu" RANLIB=x86_64-prismos-ranlib` | `lua`, `luac`, `liblua.a` |

No source file, Makefile or CMake file was changed, and the SDK needed no change to build
them. Run in QEMU (`python tools/build_sdk_proof.py --test`, ports 5500, WHPX, 2 CPUs):

- `run zlib-example` (from the configure build) and `run zlib-cm-example` (zlib's
  `test/example.c` against the static library the CMake build installed): zlib's own
  test program, which compresses and expands in memory and through a `.gz` file in the
  store, with and without a dictionary. Both print every line through `inflate with
  dictionary: hello, hello!`.
- `run lua check.lua one two`: `tools/sdk/proof/check.lua`, written into the store by
  Lua itself in 25 console commands (a console word has no spaces and a long command
  line is cut, which is the console's limit, not Lua's). It checks sorting, number and
  string formatting, integer and float arithmetic, `string.pack`, UTF-8, coroutines,
  errors through `pcall` (longjmp), files (write, read by line, append, seek, rename,
  remove), `os.time`, `os.date`, `os.clock`, metatables, `load` and the collector. Passes.

Not run: zlib's `minigzip` (it wants a pipe on its input), `luac`, the example programs
the CMake build linked against `libz.so` (a library named `libz.so.1` cannot be staged
with `sdk-add`, which takes `<name>.so` only), and Lua's own test suite (a separate
download, not asked for).

**Found by it:** `clock()` returned -1 (Lua's `os.clock`): `CLOCK_PROCESS_CPUTIME_ID`
was EINVAL. It is now the kernel's own accounting for the calling process
(`ProcGetStats` with slot 0, the figure `ps` shows; an existing call, no kernel change).
A running thread's share is added when it leaves its CPU, so a reading can lag by a
time slice. A single thread's CPU time (`CLOCK_THREAD_CPUTIME_ID`) is still EINVAL:
the kernel has no call for it, and V8's profiler and `uv_thread_getcpuusage` will ask.

## The Node build plan (written 2026-12-04, from reading the source; nothing of it built yet)

Node 26.13.1 (V8 14.6.202, libuv 1.52.1) unpacked in `out/src/node-v26.13.1` (727 MiB).
What was read: `configure.py`, the list of `deps`, `tools/gyp`, `tools/v8_gypfiles`,
`deps/v8/src/base/platform`, `deps/v8/src/snapshot/embedded`. What follows is a plan
with its unknowns named, not a result.

### What the build is

Node's own build is `configure.py` writing `config.gypi`, GYP turning `node.gyp` and
the `deps/*.gyp` files into ninja or make files, and those building about 25 bundled
libraries, V8, and Node's C++ with its JavaScript compiled in. The build runs programs it
has just built, on the build PC:

| Tool built and run during the build | What it makes | Depends on the target? |
|---|---|---|
| `torque` | V8's builtins as C++ (`torque-generated/`) | by flags only (64-bit, no pointer compression): any 64-bit host gives the same text |
| `bytecode_builtins_list_generator`, `gen-regexp-special-case` (needs ICU) | two generated headers | no |
| `mksnapshot` | V8's start-up heap and the embedded builtins as assembly (`embedded.S`, `snapshot.cc`) | yes: it is the target's V8 that runs, generating code for the target |
| `node_js2c` | `lib/*.js` as a C++ array | no |
| `node_mksnapshot` | Node's own start-up snapshot (Node itself, run once) | yes; optional (`--without-node-snapshot`) |
| ICU's `genccode`, `icupkg`, `genrb` | ICU data | optional (`--with-intl=none`, later small-icu) |

### The two hard parts

1. **GYP knows one flavour a generation** (`tools/gyp/pylib/gyp/common.py`, `GetFlavor`):
   on Windows it writes MSVC-style rules for host and target alike, and it has no notion
   of a target that is neither Windows, Linux, macOS nor a BSD. Forcing `flavor=linux`
   gives GCC-style rules for both, and then the host tools would have to be built by a
   GCC-style compiler into Windows programs.
2. **`mksnapshot` is the target's V8.** Run on the build PC it would be a V8 with a
   Windows host and a foreign target OS, a combination V8's own builds do not exercise
   (Windows has 32-bit `long`; V8 builds cross only from Linux hosts).

### The plan

Keep GYP for what it is good at, the source lists and defines of the target, and take
the host side out of it:

1. **Target OS in GYP:** `--dest-os=linux`-like settings are wrong for us in places
   (epoll, `/proc`, glibc). Add `prismos` to `configure.py`'s `valid_os` and give the
   gyp files a `OS=="prismos"` branch where they have `OS=="linux"` ones: in
   `deps/uv/uv.gyp` (our platform file), `tools/v8_gypfiles/v8.gyp` (the platform layer
   below), `node.gyp`/`node.gypi` (no `-ldl -lrt`, static), `deps/cares`, `deps/openssl`
   (its Linux x86_64 configuration without assembly first: `--openssl-no-asm`). All of it a patch
   under `ports/node`, applied to a fresh copy as `ports/libuv` is.
2. **Generate ninja with `flavor=linux`** and the SDK's compilers as `CC_target`,
   `CXX_target`, `AR_target`, `LINK_target`. Only target-toolset objects are built from it.
3. **Host tools built apart, as Windows programs**, by small CMake lists of our own
   (source lists read out of the gyp files by a script): `torque`,
   `bytecode_builtins_list_generator`, `node_js2c`, with Visual Studio's clang-cl or MSVC.
   They are plain C++17/20 text tools. Their outputs are put where the ninja files expect them. `gen-regexp-special-case`
   needs ICU and is not needed without it (`v8_enable_i18n_support=0`).
4. **`mksnapshot` built for PrismOS and run in QEMU**, not on the build PC: it is linked
   like any other target program, started in the test VM, and writes `embedded.S` and
   `snapshot.cc` into the store, from where the build fetches them (webd serves a
   person's store folder to the build PC; to be tried). This also makes the first V8 milestone
   a real one: `mksnapshot` running to its end is V8 compiling and running its builtins
   on PrismOS. Fallback if fetching is awkward: a build with
   `v8_use_external_startup_data` and the files left in the store, where Node reads them.
5. **First configuration, as small as it goes:** `--without-intl --without-node-snapshot
   --without-node-code-cache --without-inspector --without-npm --without-amaro
   --without-lief --without-ffi --without-sqlite --openssl-no-asm --v8-disable-temporal-support --fully-static`
   (Temporal pulls in Rust crates; LIEF, FFI and SQLite are whole libraries nothing in
   the first milestones needs). Each is switched back on as its own step, ICU first.

### V8's platform layer

`deps/v8/src/base/platform/platform-posix.cc` carries most of it (mmap, mprotect,
madvise, threads, time); each system adds a short file (`platform-linux.cc`,
`platform-freebsd.cc`, ...). A `platform-prismos.cc` beside them needs:

| V8 asks for | PrismOS today |
|---|---|
| Reserve address space without committing (`PROT_NONE`, `MAP_NORESERVE`), commit and decommit ranges inside it (`mprotect`, `madvise(DONTNEED)`) | anonymous `mmap`, `mprotect`, `madvise` exist; reserving tens of GiB without backing has not been tried natively (V8's code range is 128 MiB to 2 GiB, the heap cage 4 GiB with pointer compression, which Node leaves off) |
| Code pages: written, then executable (never both at once is fine: V8 flips with `mprotect`, or keeps two mappings) | K4 (W^X) and `posix-jit` cover both ways |
| Hints for where to map (`OS::GetRandomMmapAddr`) | to be checked against our address layout |
| Thread stacks, TLS, mutexes, condition variables, semaphores | there (`c-libc-check threads`, libc-test) |
| A signal to a running thread for the CPU profiler and for stack scanning at safepoints (`SIGPROF`, `pthread_kill`) | K7; the profiler is not needed at first |
| A fault handler for WebAssembly bounds checks (`SIGSEGV` trap handler) | K3 gives faults to a handler; first build with the trap handler off (`v8_enable_webassembly` kept, explicit bounds checks) |
| `/proc/self/maps` for the profiler's library list | none; returns an empty list as other small ports do |
| A thread's CPU time (`CLOCK_THREAD_CPUTIME_ID`) | EINVAL today; a small kernel addition when the profiler or `process.threadCpuUsage` needs it |
| Time zone data (`localtime_r`, `tzname`) | UTC only, as the C library has it |

### Stages, each ending in something run in QEMU

1. libuv: done as far as its first stage (below); epoll backend and the gaps its suite shows.
2. V8's `libbase` and `libplatform` with `platform-prismos.cc`, and V8's own `cctest`-free
   smoke program for them (allocate, protect, threads): a few hundred lines of our own.
3. Host tools on Windows; V8's generated sources; all of V8 compiled for PrismOS.
4. `mksnapshot` in QEMU; then `d8 -e "print(1+1)"`, then a script with a loop hot
   enough for the optimising compilers, and `--jitless` as the comparison.
5. Node without the optional parts: `node -e "console.log(1+1)"`, then `fs`, timers, a
   TCP echo, the HTTP hello server measured against the linuxd one.
6. Feature steps in the order of `tools/fixtures/app-compat/node/features.js`, then
   ICU, the snapshot, the inspector.

### Unknowns that could change the plan

- Whether torque's and js2c's outputs are really host-independent in this version (read,
  not tried).
- How long `mksnapshot` takes in QEMU and how its 2 files come back.
- Memory: V8 reserves large ranges; whether our kernel charges a budget for reserved,
  untouched pages decides if the cage sizes need turning down.
- Size and time: `deps/v8/src` holds 1,252 `.cc` files, about 1,070 of them not for
  another CPU, plus the torque-generated ones and abseil; how long a full build takes on
  this PC is not measured.
- No further download is foreseen for the first configuration. ICU's data and tools are
  in the Node archive (`deps/icu-small`).

## libuv's suite on the epoll backend (run 2026-12-04, at 417cb63)

`ports/libuv/prismos.c` is libuv's Linux loop without io_uring: one epoll instance a
loop, level-triggered. `python tools/build_libuv.py` builds libuv 1.52.1 and its test
runner with the SDK and stages the runner twice: as the program `uv_run_tests_a` and as
the service `uv-tests` (a service has a network of its own; a plain program may connect
out but not listen, so every test that listens fails with EACCES there). The whole suite
with a network, about 35 minutes under QEMU/WHPX:

```
cargo xtask build && cargo xtask probe-boot --service redis
python tools/test_app_compat.py --before "policy allow run program:uv_run_tests_a to svc:uv-tests" --run "run uv-tests" --expect " 450 - " --timeout 2400
```

| Run | Passed | Skipped by the test | Failed |
| --- | --- | --- | --- |
| poll backend, plain program (no network) | 252 | 29 | 169 |
| epoll backend, service, first run | 272 | 30 | 148 |
| epoll backend, service, at 417cb63 | 306 | 30 | 114 |
| the same, at 68c3eb6 (2026-12-05, about 15 minutes) | 323 | 30 | 97 |

What the first service run found, fixed in `user/prism-posix` (no kernel change):

- **A port stayed taken after its program was ended.** A program ended by a signal while
  it waited in `epoll_wait` closed its epoll descriptor first; the wait still held the
  instance, so the instance kept its items and each item its socket: the listener was
  never closed at netd, and the next 28 tests that listen on the same port got
  EADDRINUSE. `Files::close_all` now closes epoll instances last (a descriptor leaves
  the instances it is in as it closes).
- **`EPOLL_CTL_ADD` of a socket that neither listens nor is connected** was EINVAL
  (`uv_poll_init_socket` adds one to try it). It is now an item that reads writable and
  hung up, as Linux shows it, and `listen`/`connect` make the instance wait on what the
  socket has become (`rebind` in `net.rs`).
- libuv's runner used `tmpfile()`'s result before checking it (a crash at address 0x8c
  where the call fails): fixed in the port's patch.

Found by the suite earlier and not specific to this line (1efc1c1, worth taking to
master on its own): procd never gave an ended program's memory back; 1,021 MiB went
where 2 MiB go now, and the suite ran the VM out of memory after 183 tests.

**A native service started in `/`, which it may not write** (the store lets a service
write only under its home, `/var/<name>`; there is no `/tmp` for it, and `tmpfile()` got
EACCES). Closed by the rule of the section "A native service's home"; the runner's
patch keeps only the check of `tmpfile()`'s result.

The 114 that fail, by what they met (each group read from the run's log, not each test
studied):

| Count | What | Kind |
| --- | --- | --- |
| 30 | ENOSYS: file events (`inotify`), `utime` family, symlinks, thread names and priorities, interface addresses | not there; answered honestly |
| 18 | ENOPROTOOPT from `setsockopt`/`getsockopt`: buffer sizes, `SO_LINGER` (reset on close), `SO_REUSEADDR`/`SO_REUSEPORT` on UDP, multicast | gaps to close in prism-posix and netd |
| 7 | `fork` | no fork (by design) |
| 8 | the seven `ipc_*` tests and `stdio_over_pipes` (abort or timeout) | descriptor passing between processes is not built; not confirmed as the cause of each |
| 4 | `uv_guess_handle` of a pipe or socket pair is not `UV_NAMED_PIPE` (`fstat`'s file type) | gap, small |
| 5 | no user database, no home (`getpwuid`, `uv_os_homedir`), `fs_copyfile` | to decide with the working-directory rule |
| 42 | one to three each: error codes that differ (ENOENT for ENOTDIR, ECONNREFUSED for ENOENT on a pipe name), bind checks netd does not make, out-of-band data, process title, `setuid`, fixtures the test expects in `test/fixtures`, three timeouts | to go through one by one |

After that run (the commit after 417cb63; the whole suite not run again): a pipe's end
shows as a FIFO to `fstat`, `getsockopt(SO_TYPE)` answers, and libuv asks for
`SO_REUSEADDR` on a UDP socket as it does on Linux (two live sockets on one port are
still refused at `bind`). `pipe_ping_pong`, `udp_open` and `poll_duplex` pass run alone
(`run uv-tests <test>`). `tools/regress_native.sh` at 417cb63: all six steps pass.

## A native service's home (built 2026-12-04; no kernel change)

A native service's first process starts **in its home**, `/var/<name>`, with `HOME` set
to it and `TMPDIR` to `<home>/tmp`, a folder that is made if missing and **emptied at
every start**. Children inherit all three as they inherit everything else (`posix_spawn`
passes the working directory and the environment; a spawn that sets its own wins).
A person's program still starts in `/` with an empty environment, and Linux workloads
are untouched (linuxd has its own file tree and environment).

How: the store, which owns the rule of where a home is (`casd/src/access.rs`, `home`),
answers a new call, `store::HOME` (49): the caller's home and whether the caller is a
service. prism-posix asks once, in a program no parent started that has the store
(`fs.rs`, `service_home`), makes the folders, empties `tmp`, and starts there
(`Files::new`, `environ`). A program without the `store` service has no files and gets
none of this. The coordinator's brief had procd tell the program its home; the store
does instead, because procd would have to repeat the store's rule, and the program
info page (shared with the kernel's root process) stays as it is.

Limits, as built:

- **Emptying is by the first process of each start.** Two instances of one service
  running at once (a service that is not `singleton`) would empty each other's `tmp`;
  no native service does that today. If one comes, the folder wants to be per instance.
- **`/tmp` is the service's `tmp` folder.** musl's `tmpfile()` and `tmpnam()` name
  `/tmp` themselves (as glibc's do), and so do many ported programs. For a service's
  processes prism-posix reads the path `/tmp`, and every path under it, as
  `<home>/tmp` (`fs.rs`, `absolute` and `service_tmp`; a process a parent started asks
  the store for its home when a path first names `/tmp`). So `getcwd` after
  `chdir("/tmp")` says `/var/<name>/tmp`. A person's program is unchanged: its `/tmp` is
  the store's folder of that name.
- `/var/<name>` must be creatable by the service: the store allows it (its own home).

Test: `run c-sock-check` (the service of `tools/regress_native.sh`) begins with ten
steps: the working directory and `HOME` are `/var/c-sock-check`; `TMPDIR` is its `tmp`;
a file left there by the last start is gone and a new one can be written; a file named
without a folder lands in the home; a file outside the home is refused (EACCES);
`tmpfile()` works; `mkstemp("/tmp/...")` makes its file in the service's `tmp` folder
and `unlink` by the `/tmp` name removes it; another service's folder
(`/var/another-service`, and a file in its `tmp`) can be neither made nor written; a
child has the same folder, `HOME` and `TMPDIR`, and sees its parent's file under
`/tmp`. Run 2026-12-04: all pass, on a first start and on a restart of the service.
(That one service cannot read another's `tmp` rests on the store's rule for homes; the
step tries a folder name no service has, not a second running service.) libuv's runner
uses plain `tmpfile()` again; `fs_file_sync` and `pipe_ping_pong` pass as the service.
libc-test, a plain program, is unchanged at 110 of 119.

## V8 on PrismOS: first run (2026-12-04)

All of V8 14.6.202 (Node 26.13.1's) compiles for PrismOS with the SDK: 1,539 ninja
steps, about 25 minutes on 16 of this PC's 32 threads. `mksnapshot`, built **for
PrismOS**, runs to its end in QEMU and writes its two files into the store:

```
python tools/build_node.py configure && python tools/build_node.py host
python tools/build_node.py ninja mksnapshot
python tools/build_node.py stage mksnapshot
cargo xtask build && cargo xtask probe-boot --service redis
python tools/test_app_compat.py --run "run mksnapshot --jitless --turbo_instruction_scheduling --turbo-always-optimize-spills --target_os=prismos --target_arch=x64 --startup_src /var/snapshot.cc --embedded_variant Default --embedded_src /var/embedded.S --concurrent-builtin-generation --concurrent-turbofan-max-threads=0 --no-native-code-counters => mksnapshot exited" --run "store ls /var => webd/" --timeout 1500
```

Result: `embedded.S` 5.5 MiB and `snapshot.cc` 929 KiB in `/var`, 29 seconds for the
boot and the run together. That is V8 making its heap, compiling its builtins with its
optimising compiler and writing them out, on PrismOS.

`python tools/node_snapshot.py` does the step for the build: it starts `mksnapshot` in
the test VM (2 seconds after the boot), signs in to the admin interface behind the gate
as tools/test_gate_upload.py does, and fetches `snapshot.cc` (952,312 bytes) and
`embedded.S` (5,749,855 bytes) into `obj/tools/v8_gypfiles/v8_snapshot.gen`, where the
ninja files expect them. With them `d8` links (`python tools/build_node.py ninja d8`,
`stage d8`) and **runs JavaScript on PrismOS**:

```
run d8 --jitless -e print(1+1)                                   -> 2
run d8 --jitless -e print([1,2,3].map(x=>x*x).join('-'),JSON.stringify({a:Math.sqrt(2)}))
                                                                 -> 1-4-9 {"a":1.4142135623730951}
```

d8 asks for its stack limit (`getrlimit`, `prlimit64`: ENOSYS, said once each on the
console) and goes on with its default.

What it took, beyond `ports/node/node.patch` as it was:

- **A C program's first thread has an 8 MiB stack** (`user/prism-crt`: `main_stack`),
  anonymous memory that costs a page when touched, with a page below it that faults.
  procd's 256 KiB stack is what a Rust program of the system needs; V8 takes 984 KiB as
  given and ran off its end (a page fault just below the stack, the thread killed).
- abseil's `config.h` says PrismOS has `mmap`, `sched_yield` and `<semaphore.h>` (its
  lists name systems one by one); `v8_libsampler` depends on abseil in `v8.gyp`;
  `mksnapshot` is built for the target as well as the host.
- `tools/build_node.py`: torque's output folders are made before it runs (it writes
  nothing and says nothing otherwise); the link step's response file is read with
  Windows quoting (`--rsp-quoting=windows`); a `stage` command.

**V8 14 wants pages that are writable and executable at once.** This proposal's W^X rule
rests on "V8 and JavaScriptCore both run this way (they flip protection around code
writes)". That was true of older V8 (`--write-protect-code-memory`); V8 14.6 no longer
has the flip: its code space is mapped read-write-execute
(`MutablePage::GetCodeModificationPermission`, `src/heap/mutable-page.h`), and what
protects it on other systems is per-thread (Apple's `pthread_jit_write_protect_np`,
Intel protection keys), never `mprotect`. Without `--jitless`, `mksnapshot` ended at its
first code page: `mprotect(RWX)` is EACCES here, and V8 checks that such a failure is
ENOMEM. With `--jitless` V8 maps code pages read-write only, runs the interpreter and
the builtins compiled into the program, and needs nothing our rule refuses.

So there were three ways on, put to Josh. He chose the second on 2026-12-05, as a grant
of its own in the manifest ("The write-execute grant" below); `--jitless` stays a choice
per workload:

| Way | What it means |
|---|---|
| **`--jitless` Node** (in progress) | W^X as it is, no kernel change. JavaScript is interpreted: correct, slower on hot code (how much is to be measured here), and no WebAssembly. The snapshot is made with `--jitless` and Node must always run with it. |
| Allow write+execute to `jit` programs | V8 as on Linux, full speed and WebAssembly; the W^X rule for native programs becomes "only `jit` programs, and they may have RWX pages" (linuxd's Linux programs are outside the rule already, by this proposal). A kernel-rule change (K4) and a security decision. |
| Protection keys | V8's `V8_HAS_PKU_JIT_WRITE_PROTECT`: pages stay RWX in the page tables and a per-thread key takes write away. Needs `pkey_alloc`/`pkey_mprotect` in the kernel and a CPU (and hypervisor) with PKU; not looked at further. |

### The write-execute grant (K9; built 2026-12-05)

A manifest says `jit = "write-execute"` where it would say `jit = true`. procd turns it
into two service words, `jit` and `jit-wx`, and a process started with both gets
`ProcFlags::JIT` and `ProcFlags::JIT_WX`. In such a process the kernel allows a mapping
that is writable and executable at once, and does not apply the across-mappings check.
The libc no longer refuses `mmap` or `mprotect` with all three protections for anonymous
memory itself: it asks, and the kernel's NoRights becomes EACCES. File mappings, a
library's code and the program's own image are as before (never both).

What it costs: W^X no longer holds inside such a process. A wrong write there (a bug in
the runtime, or in a native add-on it loads) can become running code without any further
step, which the strict rule made impossible. It is confined to that process: what the
process may reach is still only what its capabilities and its principal give it, and no
other native program is affected, `jit = true` ones included.

Who has it: nobody by default. The grant is a line of the program's manifest, so it is
part of what is installed and reviewed, not something a program can ask for at run time.
A child gets it only if its own manifest asks for it and its parent holds it, the rule of
every inherited service.

Tests (all pass in QEMU, 2026-12-05): `run posix-jit-wx` (five steps: map
read-write-execute, write and run and patch in place, read-write made
read-write-execute, a write to read-execute memory still faults, the kernel asked
directly); `run posix-jit` unchanged ("even with jit, writable and executable at once is
refused", by the libc and by the kernel); `run c-spawn-wx` (the granted program, a child
without the grant in its manifest refused with EACCES, a child whose manifest asks gets
it); `run c-spawn-check` (a child whose manifest asks is refused under a parent without
the grant). Both are in `tools/regress_native.sh`.

`mremap` (call 25) is asked once by musl's `pthread_getattr_np` on the first thread, to
measure its stack; ENOSYS ends the probe at once and V8 gets the stack's top, which is
what it uses. Left as it is.

## Node on PrismOS (2026-12-05; native, no linuxd)

`node` 26.13.1 is built for PrismOS with the SDK, linked statically against the native C
library, and runs in QEMU as a native program: V8 with its compilers on (the
write-execute grant, K9) or with `--jitless`, libuv on the epoll backend, OpenSSL
(no assembly), zlib, c-ares, llhttp, nghttp2.

```
python tools/build_node.py configure && python tools/build_node.py host
python tools/build_node.py ninja mksnapshot && python tools/build_node.py stage mksnapshot
cargo xtask build && cargo xtask probe-boot --service redis
python tools/node_snapshot.py                      # V8's snapshot, made in QEMU
python tools/build_node.py ninja node && python tools/build_node.py stage node
cargo xtask probe-boot --service redis --service node-probe --service node-serve
```

The build: 1,580 ninja steps, none failing. Configured without ICU, the inspector, npm,
Node's own start-up snapshot and code cache, SQLite, FFI, amaro and Temporal
(`CONFIGURE` in tools/build_node.py); each is a later item, not a known obstacle. The
program is 81 MiB with symbols. Two fixes beyond the V8 stage: `src/debug_utils.cc` (no
`execinfo.h` here), and `configure.py` reading the OpenSSL version with the SDK compiler
on a Windows build machine (it split the compiler's path as a Unix shell would, got
version 0, and built the wrong half of `ncrypto`). `ports/node/node.patch` is now 12
files. ninja does not know the SDK's libraries: after `cargo xtask sdk` delete
`out/node-work/out/Release/{node,d8,mksnapshot}` so they are linked again (a
`mksnapshot` linked before K9 kept the old libc and failed as before).

What was run (QEMU, WHPX, 2 CPUs; every line's output read in the serial log):

| Case | Command at the console | Result |
|---|---|---|
| first run | `run node -e console.log(1+1)`; the same with `--jitless`; `run node -p process.version+process.platform+process.arch` | `2`; `4` (2+2); `v26.13.1prismosx64` |
| files | `writeFileSync`, `appendFileSync`, `readFileSync`, `statSync`, `fs.promises.readFile` (the thread pool), `unlinkSync`, `existsSync` on `/tmp/n.txt` | `fs-sync abcdef 6`, `fs-async abcdef`, `fs-gone true` |
| timers | `setTimeout` 100 ms, `setInterval` three times, `setImmediate`, a promise | `micro`, `immediate`, `interval 3`, `timer true` |
| the rest of a first look | a loop; `typeof WebAssembly`; `os.cpus().length`; SHA-256 of `a`; `zlib.gzipSync` | `loop 89999995`; `object`; `2`; `ca978112`; `24` |
| TCP | `run node-native-echo`: a `net` server on 127.0.0.1:9000 that echoes and its client, in one service | `node-native: echo ping-over-tcp` |
| HTTP | `python tools/test_app_compat.py node-native-serve node-jitless-serve node-serve posix-serve --load` | all four answer `GET /probe` with 200 |

The service manifests are in `ports/node/manifests` (`stage node` puts them on the
volume): `jit = "write-execute"`, `kind = "service"`, `network = "dhcp"`, and the script
in `args` after `-e` (written without spaces: procd splits `args` at white space, and
there is not yet a way to install a script file beside a native program).

Notices that remain at each start: calls 302 (`prlimit64`), 97 (`getrlimit`), 157
(`prctl`) and 25 (`mremap`) answer ENOSYS, and Node goes on without them.

### Measured against Node under linuxd

The same Node version (26.13.1; the Linux one is nodejs.org's build, with ICU and its
start-up snapshot, which this build does not have), the same QEMU (WHPX, 2 CPUs), one
run each on 2026-12-05, so differences of a few percent mean nothing.

HTTP hello (`--load`: keep-alive GETs from this PC for 10 s):

| Server | 1 connection | 16 connections |
|---|---|---|
| native Node, compilers on | 2,406 requests/s, median 0.39 ms, p99 0.68 ms | 6,746 requests/s, median 2.07 ms, p99 4.53 ms |
| native Node, `--jitless` | 2,258 requests/s, median 0.41 ms, p99 0.74 ms | 4,120 requests/s, median 3.58 ms, p99 7.49 ms |
| Node under linuxd | 1,975 requests/s, median 0.49 ms, p99 0.84 ms | 7,261 requests/s, median 1.89 ms, p99 4.64 ms |
| posix-serve (native, Rust, for scale) | 2,651 requests/s, median 0.34 ms, p99 0.61 ms | 8,879 requests/s, median 1.53 ms, p99 4.40 ms |

A loop of 100 million additions in a function, timed by the script itself, and the time
from the start of the process to the script's first line:

| Runtime | loop | start to script |
|---|---|---|
| native Node, compilers on (two runs) | 98 ms, 100 ms | 64 ms, 62 ms |
| native Node, `--jitless` | 889 ms | 52 ms |
| Node under linuxd (two runs) | 128 ms, 109 ms | 67 ms, 61 ms |

Read plainly: the native Node is level with Node under linuxd on this small server (ahead
on one connection, behind on sixteen, both within what one run can show), and compiled
code runs at the same speed either way, as it should. `--jitless` costs about nine times
on a hot loop and about 40% of the requests on sixteen connections. Where the sixteen-
connection difference came from is in the next section.

Not done yet (Node's own tests are in a section below): `https`
and `fetch` have not been tried; the libuv suite was last run whole at 417cb63; a script
file beside a program; ICU.

### Why sixteen connections were slower (found and fixed 2026-12-05)

Measured with a counting build of the C library (feature `stats` of prism-posix, built
with `PRISM_POSIX_STATS=1 cargo xtask sdk`; no normal build has it): it counts every
C-library call by number and every request to netd by label with its time, and prints
them when the program calls `setpriority` (`os.setPriority` in Node; the manifest
`node-stats-serve` does so every 5 s). At sixteen connections, per request:

| What | Count per request | Time |
|---|---|---|
| `read` | 1 | |
| `writev` | 1 | |
| `epoll_pwait` | 0.07 (one wake serves about 14 requests) | |
| `clock_gettime` | about 2 | |
| netd `TCP_SEND` | 1 | about 62 us |
| netd `TCP_RECV` | 1 | about 34 us |
| whole request (1 / throughput) | | about 149 us |

So libuv was on its fast path: no `poll` fallback, no extra `fcntl` or `getsockopt`, no
thread pool, one read and one write a request, and almost no sleeping. Two thirds of a
request was the two calls to netd. `TCP_SEND` runs netd's stack in the caller's request
(`poll_here`), which is the work of sending. `TCP_RECV` woke netd's own poll thread
(`kick`) after every read, to announce the window it had opened; linuxd's reads come
through `TCP_RECV_FRAME`, whose small-read path wakes it only when the receive buffer was
at least half full. With a request of a hundred bytes in a 64 KiB buffer the wake
announces nothing, and it costs a thread switch on netd's side that competes with the
next request. `TCP_RECV` now follows the same rule (user/netd/src/main.rs).

Medians of 5 runs of 10 s each, before and after, same QEMU (WHPX, 2 CPUs), requests/s:

| Server | 1 connection, before | after | 16 connections, before | after |
|---|---|---|---|---|
| native Node | 2,428 | 2,614 | 6,678 | 8,994 |
| Node under linuxd | (not rerun) | | 7,150 | 7,084 |
| posix-serve (native, Rust) | | | 8,860 | 8,273 |

Native Node went from 7% behind Node under linuxd to 27% ahead at sixteen connections.
posix-serve's median is lower after than before; its runs spread from 8,199 to 10,914
over the ten, so that is not shown to be a change, and it has not been looked into.

A second cost showed with larger answers: one message to netd carries about 950 bytes,
so an 8 KiB answer took nine `TCP_SEND` calls, each with a pass of the stack. Reads into
more than one message's room and writes of more than four messages' worth now cross in a
64 KiB frame the program shares with netd for the call (`TCP_RECV_FRAME`,
`TCP_SEND_FRAME`, the calls linuxd uses; one frame a program, and a thread that finds it
taken uses messages, so nothing waits). Check: `run node-native-bulk` (1 MiB echoed and
compared), `run c-sock-check`.

Not done: every wake of `epoll_pwait` asks netd for its ready sockets (`TCP_WATCH_TAKE`)
even when the wake was a thread-pool completion (an eventfd), which a file server does
once a request.

## An app folder beside a native program (built 2026-12-05; no kernel change)

A Node app is a folder plus a manifest. The manifest's component names an archive:

```toml
[[component]]
name = "node-files"
binary = "node"
args = "/app/main.js work"
app = "node-files-app.tar"      # and optionally app_digest = "<blake3>"
services = ["net", "store", "spawn"]
```

`python tools/build_node_app.py pack DIR NAME` makes `out/sdk-programs/NAME-app.tar` from
a folder (regular files, sorted, times zeroed: the same folder gives the same bytes). It
is installed beside the program like any of its files.

- procd keeps the archive's name (and digest, if pinned) with the process's services, from
  the manifest only. A program asks for its archive with `link::APP_OPEN` and names
  nothing: procd looks the name up in its own table by the caller's badge, finds the file
  among the installed ones as it finds a binary, checks the digest if one is pinned, and answers with a
  read-only frame. A program whose manifest names no archive gets ENOENT.
- The C library maps the frame once, the first time a path under `/app` is named, indexes
  the tar (ustar, GNU long names, pax `path`), and answers `open`, `read`, `pread`,
  `lseek`, `stat`, `access` and directory listings from memory. No call leaves the process
  after the first. Writes fail with EROFS. Names with `.` or `..` parts in the archive are
  not shown.
- A child (`posix_spawn`) sees its own manifest's archive, or else its parent's: it runs
  as the parent's principal and the archive is read-only.

Isolation is as before: the archive is named by the manifest, never by the program; the
frame cannot be written; another program's archive cannot be asked for. Kernel: nothing.

Limits: the whole archive is read into memory at first use (an app of a few megabytes is
fine, a media library is not what this is for); regular files and folders only (no
symbolic links); no `mmap` of a file under `/app` yet. An app installed as a package is
tested (2026-12-07, below); Node itself as a package is not possible yet.

Tests: `run c-app-check` (open, read, seek, stat, list, EROFS, a missing name, and a
program without an archive having no `/app`), in tools/regress_native.sh.

### A file-heavy Node app, natively and under linuxd (measured 2026-12-05)

`python tools/build_node_app.py` makes one app both ways: `main.js`, a tree of 300 small
modules three folders deep (each requires a neighbour), and 20 public files of 8 KiB.
Natively it is `/app` from the archive and a work folder in the service's home; under
linuxd it is the same folder in node-probe's root file system and a work folder on a
store mount. The script times itself, then serves `/app/public` (one `fs.readFile` a
request). Same Node version both ways, QEMU/WHPX with 2 CPUs, 5 runs each, medians with
the range:

```
cargo xtask probe-boot --service redis --service node-probe --service node-files-linux
python tools/test_app_compat.py node-files node-files-linux node-native-serve posix-serve --load   (five times)
```

| Step | Native | Under linuxd | Native is |
|---|---|---|---|
| process start to the script's first line | 69 ms (60 to 90) | 28 ms (26 to 33) | 2.5 times slower |
| require the tree of 300 modules | 37 ms (29 to 46) | 213 ms (201 to 244) | 5.8 times faster |
| write 500 files of 1 KiB | 587 ms (308 to 1,300) | 490 ms (475 to 516) | level, and uneven |
| list the folder of 500 | 2.9 ms | 2.2 ms | level |
| stat 500 files | 7.4 ms (6.9 to 12) | 32 ms (11 to 56) | about 4 times faster |
| read 500 files | 34 ms (28 to 37) | 262 ms (250 to 285) | 7.8 times faster |
| remove 500 files | 224 ms (214 to 252) | 333 ms (328 to 357) | 1.5 times faster |
| read the 20 public files ten times | 1.9 ms | 11.5 ms | 6 times faster |
| static file server, 1 connection | 1,811 requests/s (1,790 to 2,482) | 1,077 (1,017 to 1,095; 4 runs) | 1.7 times faster |
| static file server, 16 connections | 5,499 requests/s (5,109 to 5,578) | 4,290 (4,060 to 4,480; 4 runs) | 1.3 times faster |

In the same five rounds the hello servers gave 2,614 and 8,799 requests/s for native Node
(1 and 16 connections) and 3,341 and 9,836 for posix-serve.

Read plainly:

- Reading is where the port pays: modules and files come 4 to 8 times faster, because a
  read is one call to the store (or none, under `/app`) instead of linuxd's path walk,
  open, read and close through its own file layer. This is smaller than the 10 to 50
  times of the C benchmark, since Node spends time of its own on each file (compiling a
  module, making a Buffer).
- Writing and removing are the store's commit cost either way, so they are level; the
  native write time varied four-fold between runs. (Found on 2026-12-13: not the store but
  the C library's lock, on which Node's worker threads spun; fixed. Section "Fourth
  round, continued".)
- Start-up is slower natively: this build has no start-up snapshot of Node's own
  bootstrap and no code cache (the Linux build from nodejs.org has both). 40 ms a
  process; it matters for short scripts and for tests that start many processes.
- The static server was slower natively at sixteen connections before the 64 KiB frame
  (2,696 against 4,342, one run): nine calls to netd for an answer.

One load run in twelve of the native server and one in six of the linuxd one ended with
a connection reset seen by the client (the 10 s run then counts as failed and is left out
above). It happened on both, so it is not the native path alone; not found yet.

## Node's own tests, natively (run 2026-12-05, at 68c3eb6)

The tests of Node 26.13.1's `test/parallel` and `test/sequential` for the core modules
(names `test-<module>-*`: fs, net, http, stream, timers, events and event-emitter,
buffer, crypto, zlib, child-process, worker, dns): 1,959 tests. They are an app archive
(`python tools/build_node_tests.py`: the two test folders, `test/common`, `test/fixtures`
without its web-platform and snapshot trees, and a runner); the runner starts each test
as a child Node with the flags its `// Flags:` line names, four at a time, 30 s each, as
Node's `tools/test.py` does. QEMU/WHPX, 4 CPUs, 4 GiB; a whole pass takes about 20
minutes.

```
python tools/build_node_tests.py -- 4 30
cargo xtask probe-boot --service redis --service node-probe --service node-files-linux
python tools/test_app_compat.py --smp 4 --run "run node-tests => node-tests: done" --timeout 6600
python tools/node_tests.py --failures          # counts by module, failures by cause
```

| Module | Tests | Pass | Fail | Timed out | Skipped by the test |
|---|---|---|---|---|---|
| buffer | 75 | 70 | 3 | 0 | 2 |
| child-process | 121 | 47 | 57 | 12 | 5 |
| crypto | 169 | 156 | 5 | 0 | 8 |
| dns | 32 | 31 | 1 | 0 | 0 |
| events, event-emitter | 35 | 35 | 0 | 0 | 0 |
| fs | 389 | 206 | 163 | 1 | 19 |
| http | 429 | 417 | 9 | 3 | 0 |
| net | 174 | 141 | 26 | 5 | 2 |
| stream | 232 | 227 | 5 | 0 | 0 |
| timers | 61 | 59 | 2 | 0 | 0 |
| worker | 152 | 137 | 12 | 0 | 3 |
| zlib | 90 | 75 | 15 | 0 | 0 |
| all, second pass as run | 1,959 | 1,601 | 298 | 21 | 39 |
| all, with the 52 out-of-memory failures rerun one at a time | 1,959 | 1,640 | 254 | 23 | 42 |

(The rows by module are the second pass as it ran, four at a time.)

52 of the second pass's failures were the machine running out of memory with four tests
at once (a child Node not started, `EAGAIN`, or a page that could not be backed,
SIGSEGV; procd logged "memory budget" 34 times). Run one at a time, 39 of the 52 pass, 3
skip themselves and 10 fail for a reason of their own. So: **1,640 of 1,959 pass (84%),
42 skip themselves, 277 fail or time out.**

The failures by cause (second pass; a test is counted once, under the first error it
printed, so the counts are approximate where a test has several reasons):

| Cause | About | Where | What it is |
|---|---|---|---|
| `symlink` is ENOSYS | 42 | fs | the store has no symbolic links; most of these tests make one in their set-up |
| `fs.watch` is ENOSYS | 32 | fs | no inotify natively |
| no shell and no Unix tools | 60 or so | child-process, a few fs, http, stream | `exec` and `execSync` start `/bin/sh`; other tests start `pwd`, `env`, `sed`, `cat`, `python3`. procd refused `sh` 64 times. Not a fault of the port: there is no shell on PrismOS |
| a test's folder could not be removed (ENOTDIR from `rmSync`) | 21 | fs | follows an earlier failed test in the same runner slot; the first cause is not found |
| `chmod` of a folder is EPERM | 10 | fs | |
| assertions of other kinds | 60 or so | fs 27, net 8, child-process (mostly the shell again), http 3 | not sorted further |
| timed out at 30 s | 10 to 20 | child-process 12, net 5, http 3 | not sorted further; cluster and handle-passing tests are among them |
| `utime`, an option of `setsockopt` (ENOPROTOOPT), `uv` calls that are ENOSYS | 13 | fs, net | small C-library gaps |
| no IPv6 | 3 skips, a few failures | net | |

What the first pass found and is fixed (C library and the libuv port; no kernel change),
each of which failed many tests at once:

- `listen(0)` did not learn the port netd chose, so `server.address().port` was 0.
- `os.networkInterfaces()` threw (the port answered ENOSYS, which Node turns into an
  exception): 138 tests. The port now lists the loopback interface; the program's own
  interface is still not listed (nothing asks netd for its prefix).
- `getsockopt(SO_ERROR)` on a local socket failed, and libuv read an unset value.
- `getsockname` on a socket pair's end failed, so a child Node took its standard output
  for something unknown and wrote nothing.
- A spawn sent the child every pipe the parent held, close-on-exec ones too, and four
  children at once were more than one spawn carries.

The first pass, before the second and third of these: 1,568 pass, 331 fail, 23 time out,
37 skip.

Also seen: a child Node took about a second from spawn to exit in these runs; measured
and fixed in "Starting a child process" below.

## Symbolic links (built 2026-12-05; C library only, no kernel or store change)

Node's tests failed 42 times on `symlink`, and npm, pnpm and `npm link` lay `node_modules`
out with links. The store has none: a path is an alias, looked up as written.

**Where: the C library, not the store.** The store is shared by every principal and every
kind of program, and its nodes are content-addressed, versioned and synchronised between
machines; a new kind of node there touches casd, the sync protocol, linuxd's mounts, the
console tools and the share servers, for something only POSIX programs want. In the C
library a link is small and stays inside the program that follows it:

- A link is a store file whose `posix.mode` attribute has the file type of a link
  (octal 120777) and whose content is the target, kept as written. casd already returns
  that attribute with every lookup, so `lstat` knows a link from the lookup it makes
  anyway, and nothing in the store changed.
- Every call that takes a path follows links first (`real` in user/prism-posix/src/fs.rs):
  those among the folders always, one that is the last name unless the call is about the
  link itself (`lstat`, `readlink`, `unlink`, `rename`, `symlink`, `mkdir`, `lchown`,
  `open` with O_NOFOLLOW or O_CREAT|O_EXCL, the `AT_SYMLINK_NOFOLLOW` forms). At most 40
  links a path, then ELOOP. A relative target is taken from the link's own folder.
- Cost: a path without links costs the one lookup it did. A lookup that fails costs one
  more (the folder is looked up: a real folder means no link was in the way). A link
  costs a lookup and a read each time it is passed; nothing is cached.

**What a link can reach.** A followed link is only a new path, looked up in the store
with the program's own capability, as its principal. It reaches what the program could
have named directly and nothing else: `run c-links-check` (a service) makes a link to
another service's folder and gets through it the same EACCES as for the path itself.
Links under `/app` cannot be made (EROFS), and the archive holds none.

Limits, all recorded here because they will be met:

- linuxd does not know these links: a Linux program sees a small file holding the
  target. (Its own links are in its private tree.) A native link is for native programs.
- A directory listing does not say which small files are links (the store's listing has
  no mode), so `readdir` reports files of up to 4 KiB as "type unknown" and the caller
  asks `lstat`, as POSIX allows. Listings with file types of folders of small files cost
  a lookup a file because of it. A mode in the store's listing would remove that.
- `chmod` of a link changes the file it points at; a link's own times cannot be set.
- A local socket's path, a program's name for `posix_spawn` and a shared object's path
  are not followed through links.

**Folders are made, not implied.** Found with this: the store takes any path for a new
file or folder and shows the folders on the way for as long as something is below them.
Node's recursive `mkdir` tries the whole path first, so its folders were of that kind,
and one went when it emptied: the `rmdir` that should have removed it found nothing
(ENOENT, which libc++'s `remove_all` takes for "already gone" and stops; the
ENOTDIR from `rmSync` in 21 of Node's fs tests was this). `mkdir`, `symlink` and a
file's creation now ask for the folder first and answer ENOENT without it, as POSIX has
it; one lookup more for each.

Tests: `run c-posix-check links` and `run c-links-check` (16 steps: file and folder
links, `..` and absolute targets, chains, a loop, a dangling link, O_NOFOLLOW, rename,
unlink, rmdir, the link out of a service's home, folders made and emptied), and
`run node-links` (ports/node/apps/links: a pnpm-style tree of three packages whose
dependencies are links; `require` through them, each package loaded once under its real
path, `realpath`, a `.bin` link, a listing with types, a loop, `rmSync` of the tree).

## Starting a child process: where the time went (measured and fixed 2026-12-05)

A Node that starts itself (`spawnSync(process.execPath, ...)`, five in a row, QEMU/WHPX
with 2 CPUs) took 237 to 260 ms from the spawn to the child's exit. Timed inside procd
and by the child itself:

| Part | Before | After |
|---|---|---|
| procd reads the program file from the store (68 MiB) | 148 to 162 ms | none |
| laying the image out and relocating it (12,546 pages) | 4.4 to 5.4 ms | none |
| mapping it into the new process, a page a call | 5.5 to 14 ms | under 1 ms (a run of pages a call) |
| the child: process start to the script's first line | 65 to 76 ms | 65 to 79 ms |
| the rest (the spawn's messages, pipes, exit and wait) | about 15 ms | about 10 ms |
| spawn to exit | 237 to 260 ms | 72 to 90 ms |

(The "about a second" seen in the test runs was this with four children at once on four
CPUs, the tests' own work, and five ENOSYS lines to the serial console a child.)

The fix (user/procd/src/loader.rs, no kernel change): procd keeps the image of an
installed native program once it has built it: laid out and relocated, which is the same
for every process because a position-independent program always loads at the same
address. A further process maps the pages it cannot write straight from the kept image
and gets its own copies of the ones it can (data and relocated tables), charged to its
own budget. The file is not read again.

- The key is the installed file as it is now (its store node and content digest, which
  casd keeps: two short calls a spawn), so a newly installed version gets a new image.
- Sharing is safe: a process holds no capability to the kept frames, its pages are
  mapped without WRITE, and the kernel's `protect` only takes rights away. One process
  cannot change what another runs, whatever their principals.
- Three images are kept, the most recently used; images under 1 MiB are not kept (they
  load in a few milliseconds). A kept image is charged to procd, not to the program:
  a Node process is charged about 46 MiB less than before, and procd holds up to three
  images (49 MiB for Node) while nothing runs from them. That memory is not given back
  under pressure yet.
- Programs from the ramdisk and Linux programs are loaded as before.

What is left of a child's start is Node's own bootstrap (the next section).

## Watching files (built 2026-12-05)

`fs.watch` works natively. Three layers, no kernel change, nothing through linuxd:

1. **The store tells of changes** (casd, `user/casd/src/watch.rs`; three new store
   requests, `WATCH`, `WATCH_READ`, `UNWATCH` in `prism_abi::store`). A program names a
   folder or a file it may look up and hands over one of its notifications. Every change
   at that path or to an entry of that folder is queued for it: created, removed,
   content written, attribute set, renamed from, renamed to, closed after writing, and
   whether the entry is a folder. The notification is signalled when the queue stops
   being empty; the program reads the queue. What happens deeper below is not told,
   except that an entry folder appears or goes.
2. **inotify in the C library** (`user/prism-posix/src/watch.rs`): an instance is one of
   the program's own waitable things, so `read`, `poll` and `epoll` work on it as on a
   pipe. One thread of the library sleeps on the notification and turns notices into
   `struct inotify_event`s.
3. **libuv's watcher** (`ports/libuv/prismos.c`, in place of `no-fsevents.c`): libuv's
   Linux code for inotify, with its bookkeeping kept in the platform file.

Why the store and not a watcher inside the program (as linuxd's inotify is): a program
that only sees its own changes cannot watch what a person, another program or another
process of its own writes, which is what watchers are for. `node-watch` checks that a
child process's change is seen.

Isolation. A watch is taken only on a path the caller's own lookup finds (a guest has
none). A watcher is told of a change only when its own principal made it, when it may
read the node that changed, or when it may do everything; the check is made at each
change, with the access table as it is then. So a program learns nothing of files it
cannot read, also not their names or that something happened. A program that ends
without removing its watches leaves them in casd (casd is not told when a process ends);
they are bounded: a principal holds 2,048 at most and one more ends its oldest, whose
holder, if it still runs, takes the watch again and reports an overflow. A watch keeps
64 unread notices, then drops and says so (IN_Q_OVERFLOW).

What is not built, and what a program gets:

| Asked | Answer |
|---|---|
| IN_ACCESS, IN_OPEN, IN_CLOSE_NOWRITE alone | ENOSYS (reads are not told) |
| `uv_fs_event_start` with UV_FS_EVENT_RECURSIVE | UV_ENOSYS (as on Linux, Node walks the tree itself: `fs.watch(dir, { recursive: true })` works) |
| a watch in /app or on a device file | taken; never an event (nothing changes there) |
| more than 1,024 watches in a program | ENOSPC |
| writes through a shared mapping | not seen |
| fanotify | ENOSYS, as before |

A watch follows the name, not the file: after the watched path is renamed, the watch is
on whatever has the old name. A symbolic link shows as the file it is in the store, so
making one gives IN_CREATE, IN_MODIFY and IN_ATTRIB.

Cost with no watch anywhere: one atomic load a change in casd. With watches: a lookup of
the changed node's names for every write, and a queue entry for each watcher concerned.

Checked (QEMU/WHPX, this head): `run c-posix-check watch` at the console and
`run c-watch-check` as a service, 11 steps each, pass; `run node-watch`, 8 checks, pass;
Node's own tests named `test-fs-watch*` and `test-fs-promises-watch*`: 50 tests, 46 pass,
3 skip themselves, 1 fails (`sequential/test-fs-watch`: an assertion; the test expects a
file name with the event only on the platforms it lists, and by reading it, this port
giving the name is the difference; the two values were not printed in the run).

## The cheap file gaps from Node's tests (2026-12-05)

Node's 389 fs tests on the rebased head before these (58cd581, four at a time): 286 pass,
81 fail, 2 time out, 20 skip themselves. What the failures asked for, and what was done:

| What a test met | Tests | Done |
|---|---|---|
| `utime` is ENOSYS (also inside `cp`) | 28 | libuv's own lists of systems with `utimensat` and `futimens` did not name PrismOS (`src/unix/fs.c`, four places): added. The C library had the calls. |
| `chmod` of a folder is EPERM | 15 | The store keeps no mode for a folder; every folder is and shows 0755. `chmod` to 0755 changes nothing and now succeeds (`cp` copies a folder's mode this way); any other mode is still EPERM, since it could not be kept. |
| copying a file out of /app a second time is EACCES | 4 | A file of the program's archive showed 0444 whatever the archive said, and a copy took that mode. It now shows the archive's own permission bits (it still cannot be written: `access` and `open` refuse as before). |
| `cp` of a folder is ENOSYS (`cpSyncCopyDir`) | 24 | Not `utime`: the C++ library's `copy_file` tries `copy_file_range`, then `sendfile`, and gives up on ENOSYS from the second. `sendfile` from a file into a file is now there (copied in the C library, 256 KiB a piece); into a socket or pipe it is EINVAL, which callers take as "read and write yourself". `copy_file_range` stays ENOSYS. |
| `chmod` of a copy of a folder from /app is EPERM | (among the 15) | A folder of the archive showed 0555; it shows 0755 as every folder does (still not writable). |
| ENOTDIR removing the test folder | 21 (earlier run) | "Symbolic links" above: folders are made, not implied. |

Made honest on the way: a time set on a folder (or on a descriptor that is no store file)
was dropped and answered with success. The store keeps no time for a folder, so it is now
EPERM. `touch` of a folder and `cp -p` of a tree report that instead of pretending.

The 97 tests these touch (`fs-cp*`, `fs-utimes*`, `fs-copyfile*` and three more), run again
after: 75 pass, 21 fail, 1 skips. Of the 21, 10 are EPERM for a folder's mode or time, as
meant; 11 are assertions (times of folders, sockets and special files in a tree, a
too-long file name), not looked into one by one.

Not done (no cheap answer): a folder's mode and times kept at all (the store's folder
record has no room: a format change of its own); `realpath` of a relative path inside
/app (2 tests, ENOENT, not looked into); `statfs` (1); tests that start `/bin/sh` (4).

## Node's start-up snapshot and code cache (2026-12-05)

The native build had neither (`--without-node-snapshot --without-node-code-cache`: Node's
build makes them by running `node_mksnapshot`, a program of the target, which the build PC
cannot run). They are now made the way V8's own snapshot is: `node_mksnapshot` is built
for PrismOS, run once in QEMU, and its output comes back for the link.

```
python tools/build_node.py snapshot on          # the ninja files: code cache on, libnode takes gen/node_snapshot.cc
python tools/build_node.py ninja node_mksnapshot && python tools/build_node.py stage node_mksnapshot
cargo xtask build && cargo xtask probe-boot --service redis
python tools/node_snapshot.py --node            # `run node_mksnapshot /var/node_snapshot.cc`: 1 s; 18.7 MiB of C++ back
python tools/build_node.py ninja node && python tools/build_node.py stage node
```

`configure` still says "without": it would otherwise make the build run the program on
the build PC. `snapshot on` edits the two ninja files instead (`snapshot off` puts the
stub back). The snapshot holds Node's bootstrap heap and the code cache of 442 built-in
modules; `node` grows from 68.8 to 75.2 MiB.

Measured (QEMU/WHPX, 2 CPUs; a Node that starts itself five times, three runs before and
two after, same head otherwise):

| | Before | After |
|---|---|---|
| process start to the script's first line | 53 to 67 ms (median 57) | 18 to 23 ms (median 21) |
| spawn to exit of a child Node | 60 to 103 ms (median 66) | 25 to 43 ms (median 31), the first of a run 64 to 66 |

The first child of a run is slower after as before: procd builds the kept image of the
child's program then (the service and its child are two installed programs of one file).
`node-links` and `node-watch` pass on the snapshot build. The snapshot was made with the
JIT on; `--jitless` with it was not tried.

## Results on the third round's head (2026-12-05)

Node's own tests (the same 1,959, four at a time, 60 s each; run at ee17f9e, one commit
before the head, which differs by one line for an empty path given to
`inotify_add_watch`):

| Module | Tests | Pass | Fail | Time out | Skip |
|---|---|---|---|---|---|
| child-process | 121 | 57 | 47 | 12 | 5 |
| event-emitter, events, timers | 96 | 96 | 0 | 0 | 0 |
| fs | 389 | 322 | 44 | 3 | 20 |
| net | 174 | 145 | 18 | 5 | 6 |
| http | 429 | 420 | 6 | 3 | 0 |
| stream | 232 | 227 | 5 | 0 | 0 |
| buffer | 75 | 70 | 3 | 0 | 2 |
| crypto | 169 | 158 | 3 | 0 | 8 |
| zlib | 90 | 89 | 1 | 0 | 0 |
| worker | 152 | 140 | 9 | 0 | 3 |
| dns | 32 | 31 | 1 | 0 | 0 |
| all, as run | 1,959 | 1,755 | 137 | 23 | 44 |

At 68c3eb6 the same run gave 1,601. The tests that ran out of memory with four at a time
(SIGSEGV or ENOMEM) were 52 then and are 11 now: a Node process is charged 46 MiB less
since procd shares the program's image. Those 11 alone, one at a time: 9 pass, 1 fails
(`test-buffer-tostring-rangeerror`, SIGSEGV also alone), 1 times out
(`sequential/test-net-GH-5504`). Together: **1,764 pass, 127 fail, 24 time out, 44 skip**
(was 1,640, 254, 23, 42).

What still fails, by the line that says why: 57 assertions (25 in child-process, 17 in
fs), 23 time-outs (12 in child-process), 15 EPERM (a folder's mode or time, which the
store does not keep), 18 that start `/bin/sh`, `/usr/bin/env` or `pwd`, 7 ENOENT, 6
ENOSYS, 3 ENOPROTOOPT, and ones and twos. The child-process group was not gone through
in this round.

libuv's suite (`uv-tests`, at ee17f9e): 337 pass, 31 skip, 82 fail of 450 (was 323, 30,
97). Of the areas touched: `fs_event_*` 14 pass, 1 skips (recursive), 3 fail
(`watch_invalid_path`: an empty path was taken as the working folder, fixed in the head
and not run again; `watch_dir` and `watch_file_twice`: ENOENT, not looked into);
`fs_utime`, `fs_futime`, `fs_lutime` fail on the access time, which the store does not
keep; `fs_symlink` and `fs_readlink` pass, `fs_symlink_dir` fails (a listing through a
link to a folder counts 3 entries for 2); `fs_copyfile` fails with ENOENT.

The two regression sets, in full (base: master 54ed0e4):

- `sh tools/regress_linux.sh` at e007b77: everything passes except `stress`, which stops
  at `exitbusy`, and `node-bun` (bun without `-cpu max`): the two known ones, nothing new.
  The stress cases after `exitbusy` were then run at 5700f0a (`PRISM_TEST_STRESS=...`):
  all pass, `wssource` when run alone as its note in the test asks (in the list it got
  the address .18 and failed for that). bun with `-cpu max` was not run. Between the two
  heads only the native C library and a C check changed, nothing linuxd uses.
- `sh tools/regress_native.sh` at e007b77 failed three checks, all from this round, now
  fixed (5700f0a): `tmpfile` (files are made only in folders that are there, and nothing
  made /tmp: it is now made at its first file, as /dev/shm is); `c-app-check` (it asked
  for a mode without write bits where it meant "cannot be written"); the new watch check
  on 2 CPUs (it took the order of two watches' events for granted). At 5700f0a the set
  passes in full, redis included.

An inotify reader gets the events of one watch in order; events of two watches (a file's
own and its folder's, for one write) can come in either order, since each watch has its
own queue in the store. Linux orders them all.

## Bounds on the store's watches and on kept program images (2026-12-05, security follow-up)

Two findings of the security review of the third round, fixed on the branch
`native-node-sec-followup`. Both were places where a system service paid, without a
bound that held, for what any principal asked of it.

**Change watches (casd).** A principal could hold 2,048 watches and each queued up to 64
notices of any length; nothing bounded all principals together, casd held a capability
for each watch, and its allocations ended it when they failed. Now (`user/casd/src/watch.rs`):

| bound | value | at the bound |
|---|---|---|
| watches of one principal | 1,024 | its watch read longest ago is dropped (as before) |
| watches of all principals | 8,192 | a principal with a watch gives one up; one with none is refused, ENOSPC |
| notices queued in one watch | 64, and 4 KiB | the notice is dropped, the reader is told (`IN_Q_OVERFLOW`) |
| notices queued for one principal | 256 KiB | the same |
| notices queued in all | 4 MiB | the same |

Every allocation on these paths is tried (`try_reserve`); a failure is a refused watch or
a dropped notice. The worst case is 8,192 paths of under 1 KiB (8 MiB) and the queues:
4 MiB as counted, in storage that may be half unused (it grows by doubling), so at most
8 MiB. About 16 MiB in all, and 8,192 capability slots. (The first version of this said
12 MiB and was wrong: a queue kept its storage after it was read empty, 2 KiB a watch
that nothing counted, 28 MiB at worst. The security review found it; an emptied queue
now gives its storage back.) casd's 30 s line says how many watches it holds and
how much is queued. The C library's inotify already had 1,024 watches a process; ENOSPC
from the store reaches `inotify_add_watch` unchanged.

**Kept program images (procd).** procd keeps the image of a large installed native program
for its further processes. The kept frame held every page, `.data` and `.bss` included;
an image no longer among the three kept stayed alive while a process had it mapped, still
charged to procd; and nothing was released when memory ran short. Now
(`user/procd/src/loader.rs`):

- a shared image holds only the pages with content from the file (text, read-only data,
  the initial `.data`); a process gets its own copy of the writable ones, as before, and
  fresh zeroed pages of its own budget for `.bss` (`prism_elf::Elf::file_pages`);
- an image of more than 128 MiB is not shared;
- all shared images together hold at most 192 MiB, or a sixteenth of the node's memory
  where that is less. This counts the kept ones and those no longer kept that a running
  process still has mapped (a process record holds its image until the process has
  ended). Room is made by letting kept images go that no process uses; when there is
  none, the new image is the process's own, charged to its budget, as for a program that
  was never shared;
- with less than an eighth of the node's memory free, every kept image is let go and none
  is made: procd looks at each program start and every two seconds while it keeps any
  (the kernel has no notice of memory running short, and none was added).

*Whose memory a shared image is.* It stays procd's (the node's own). The pages are one
copy that serves the processes of every principal that runs the program, so no one of
them can be charged without the others riding free, and charging each its share would
need a kernel that divides a frame's charge, which it does not do. What makes that
acceptable is the bound above (a principal can cause at most the 192 MiB, by running
installed programs, and only while they run or memory is plentiful) and that the programs
are installed ones, which the machine's owner chose. What a process may write is its own
and is charged to it, `.bss` now included.

Tests (QEMU, `python tools/test_native_limits.py <mode>`; free memory of the node from
`top` before and after, 4 GiB VM unless said):

| mode | master 7bebb54 | this branch |
|---|---|---|
| `watch-one`: one principal asks for 4,096 watches, makes 200 changes, never reads | 41 MiB gone | 1 MiB |
| `watch-many`: nine principals do the same with 70 changes | 331 MiB gone, none refused | 5 MiB; the ninth is refused with ENOSPC; casd says 8,192 held, 2,046 KiB queued |
| `images`: six programs of 40 MiB read-only data and 4 MiB `.bss`, each with a child that stays | all six images procd's (about 264 MiB by the code; master prints no figure) | shared images stop at 167 MiB of 192; the fifth and sixth are their processes' own |
| `pressure` (2 GiB VM): a kept image, then three programs take 195 MiB each | not run (nothing to release) | at 111 MiB free procd lets go its three kept images (44 MiB) |

The node's free memory in `images` is the same on both (314 MiB less): the memory is used
either way, and what changed is whose it is. Seen while testing, not changed: stopping a
workload ends its own process but not the children that process started; they stay (it
is how the image test keeps its images in use).

Run on the branch's last code, in QEMU: the four modes above (all pass), `sh
tools/regress_native.sh` (21 native checks on 2 and on 4 CPUs, Ctrl-C at the console,
`c-sock-check`, posix-serve, redis: all pass) and `python tools/test_linux_loader.py
--isolation` (passes). The first regression run failed its three dynamic-linking checks:
a segment with no bytes from the file, lying past the pages a shared image holds, made
procd's copy step fail and procd stop. `prism_elf` now passes such a segment over; the
three checks are what covers it. Not run on this branch: the Linux-side set, Node's own
tests, the libuv suite.

After the security review of that branch (`native-node-sec-followup-2`): the store keeps
a running total of what is queued for each principal (a notice no longer costs a pass
over every watch); procd counts a shared image's pages when it decides to build it, with
its lock held, so two programs starting at once cannot both take the last room under
the 192 MiB; `prism_elf` checks every sum of two values from the file (a crafted header
is refused instead of stopping procd in a build with overflow checks; `cargo test -p
prism-elf`); and the `pressure` test boots once to read the node's free memory and sizes
its hogs from that.
## Fourth round (2026-12-05): the two tests that ended a run badly

**`parallel/test-buffer-tostring-rangeerror` ending by SIGSEGV.** The test makes buffers of
half a gibibyte and fills them, about 2 GiB in all, and first asks `os.totalmem()` whether
the machine has room (Node's `common.enoughTestMem`, 1.75 GiB). `sysinfo` in the C library
answered with the node's physical memory (4 GiB in the test VM), but the test's Node runs
inside its principal's budget (a quarter of the node: 1 GiB). Anonymous memory is given a
page at a touch, so the fill ran to the end of the budget and the next touch had no page:
SIGSEGV, as the kernel says for a write no page can back. Nothing was wrong in V8 or libuv.
Changed: `sysinfo` reports the program's budget and what is left of it when that is less
than the node's memory (linuxd already answers this way, so Node under linuxd skipped the
test); and an anonymous writable mapping larger than the whole budget is refused with
ENOMEM instead of failing later at a touch (`MAP_NORESERVE` mappings are left alone: V8
reserves address space that way). A program that maps less than its budget and then
touches more than is left still ends by SIGSEGV: memory is not reserved at `mmap`, as on
Linux with overcommit, where the same program would be killed for memory. Run: the test is
now skipped ("skipped due to memory requirements"); the ten other tests that had needed a
run alone pass. The mapping refusal has no check of its own.

**`sequential/test-net-GH-5504` timing out.** A server writes 64 MiB to a client that
closes at once. The client's close found unread bytes, so netd reset the connection, as it
should. The server's `write` then never failed: netd answered a send on a connection that
can no longer send with "0 bytes taken", which the C library (and linuxd) read as a full
buffer, EAGAIN, and no readiness for writing ever followed. The server sat with its 64 MiB
until the test's time ran out. Changed in netd (`send_some`): a send on a connection that
is reset, timed out or shut down for writing answers "gone", which both libraries already
turn into EPIPE; one still connecting answers 0 as before. Run: the test passes in 0.4 s,
and a copy of it printing the socket's events shows `write` failing with EPIPE and the
server leaving 110 to 134 ms after its start. Linux reports the first such failure as
ECONNRESET and later ones as EPIPE; here both are EPIPE.

## Fourth round: the connection reset under load (2026-12-05)

The load runs (`python tools/test_app_compat.py node-files node-files-linux --load`: 10 s
of keep-alive requests from this PC on 1 and on 16 connections, through QEMU's user
network) had ended now and then with the client's `ConnectionResetError` (Windows error
10054), for the native server and the linuxd one alike.

netd got a diagnostic for it (`TRACE_RST` in `user/netd/src/main.rs`, off unless built
on): every TCP segment with RST that leaves or arrives is printed with its addresses, and
each place netd itself resets a connection says why. The trace was checked against a reset
netd is known to make (a close with unread bytes prints the reason and `RST out`).

With it on, the load run was repeated until it failed: seven boots, 28 load runs, one
failure (the linuxd server's run in the seventh boot; the native server failed none this
time). In that run netd sent no RST and received none: the only resets in the whole boot
are one that QEMU's side sends into the guest when the test's first probe connection is
closed, before the load, in every boot, passing ones too. So the reset the client saw was
not made by the guest. It was made on the host side of QEMU's user network (its
connection from this PC to the forwarded port), and nothing in the guest's log marks the
moment. Not explained further: what QEMU's user network does there has not been looked
at, and the same run has not been made over a tap or a real network, where a client would
show whether it ever happens outside this test path.

## The Python probe leaves the ramdisk (2026-12-05)

The full ramdisk was within 0.4 MiB of its slot on the boot partition (112 MiB). More
than half of it was one piece of test content: the Linux layer's Python probe and its
root file system (`python-probe`, 6.5 MiB, and `python-probe-rootfs.tar`, 52.7 MiB), which
only tests run. They are now in no ramdisk (`ramdisk::VOLUME_FILES`); the probe's
manifest stays, so `dev-probes` still counts as installed. The full ramdisk on this tree
went from 116,172,800 to 54,065,664 bytes.

Every full build writes a test volume beside the image, `out/linux-probe/boot.fat`: the
ramdisk it just built plus the two files. The tools that run `python-probe` on the plain
image boot from it (`tools/dev_volume.py`: `test_linux_loader.py` in its modes without
another volume, `test_vlan.py`, `test_net_start.py`, `test_recorder.py`'s second boot,
`bench_smp.py`). The volumes `probe-boot` makes were already built without the two files
(`native-probe` adds the natively built interpreter instead).

What this changes outside the tests: a node deployed from the full ramdisk no longer has
`python-probe` unless its store has it installed (procd looks in the store first), so a
bench or soak that types `run python-probe ...` on a deployed node needs the probe
installed there as a package. Run after the change: `python tools/test_linux_loader.py`
(35 cases, all OK, the probe started from the volume) and xtask's ramdisk plan tests.
Not run: `test_vlan.py`, `test_net_start.py`, `test_recorder.py`, `bench_smp.py`.

## Fourth round: the child-process tests and four libuv tests (2026-12-07)

Node's child-process group is 121 tests: 57 pass, 47 fail, 12 time out, 5 are skipped
(run on 2026-12-05 with the first fixes below; the counts are the third round's, since
what was fixed moved one test). Every failure was gone through by its first error line
and by what the test starts:

| why | tests | which |
|---|---|---|
| needs a shell or a Unix command (`/bin/sh` for `exec`, `execSync` and `shell: true`; `cat`, `echo`, `pwd`, `sleep`, `grep`, `wc`, `sed`, `/usr/bin/env`, `python3`) | 41 | bad-stdio, cwd, default-options, destroy, env, double-pipe, the exec-* and execfile* and execsync* tests, flush-stdio, kill, pipe-dataflow, promisified, set-blocking, spawn-args, spawn-event, spawn-shell, spawn-windows-batch-file, spawnsync, spawnsync-args, spawnsync-input, spawnsync-shell, stdin, stdio, stdio-inherit, the two stdio-…-cat tests, sequential emfile and execsync |
| passes a socket or server to a child over the IPC channel (`SCM_RIGHTS`), which the port has not got | 11 time-outs | fork-net, fork-net-server, fork-net-socket, fork-dgram, fork-getconnections, fork-closed-channel-segfault, http-socket-leak, recv-handle, send-boundsocket, send-keep-open, send-returns-boolean |
| `detached: true`, refused (ENOTSUP) by design: no child can leave its tree (section "A tree ends with its first process") | 4 | detached, fork-detached, kill-spawn-error, spawnsync-validation-errors |
| starts a copy of `node` from a path in its work folder; a program is an installed one, named, never a file a program wrote | 1 | fork-exec-path |
| 80 Node children at once inside a 1 GiB budget: `spawn ENOMEM` (the test would take EAGAIN); it also passes handles | 1 time-out | sequential pass-fd |
| **a fault of the port, fixed** | 1 | uid-gid |

The fault: `spawn` with `uid` or `gid` answered ENOTSUP where a user who may not switch
gets EPERM, and `getgroups` was not there (`process.getgroups()` threw ENOSYS). libuv's
PrismOS spawn now answers EPERM for the two options, and `getgroups` answers that there
are no further groups. `test-child-process-uid-gid` passes (run alone, 2026-12-07).

What would turn the rest: a shell and a handful of commands as installed native programs
(41 tests; a port of its own, and a decision about what a shell may start), and passing
a socket to a child after it has started (11 or 12 tests; netd has holders of a socket
across `posix_spawn` already, so the missing part is the `SCM_RIGHTS` message on the
channel and a request that adds a holder later). Neither was started.

**libuv's four.** `fs_copyfile` and `fs_event_watch_file_twice` read `test/fixtures/…`
by a path relative to where they run, and the runner's folder in the store had no such
files: a fault of how the suite was set up, not of the port. The runner now writes the
four fixture files into its folder at start (`test/runner-unix.c` in
`ports/libuv/prismos.patch`). `fs_symlink_dir` and `fs_event_watch_dir` had failed in
the full suite of the third round; run alone on 2026-12-07 all four pass. Why those two
failed in the full run and pass alone was not found before the full suite was run again
(results in the last section of this round).

## Fourth round: the areas of Node not tried before (2026-12-07)

`run node-areas` (`ports/node/apps/areas/main.js`, packed by `tools/build_node_app.py`
with Node's test keys, npm from Node's source tree and two small packages) checks one
area after another and prints a line for each. On 2026-12-07:

| area | result |
|---|---|
| worker_threads | works: four workers compute, share memory through a SharedArrayBuffer with Atomics, answer a 100 KiB message and leave with their own exit codes; a spinning worker is terminated |
| TLS, client and server | works: TLS 1.3 (TLS_AES_256_GCM_SHA384) on the loopback, the server's certificate checked against its authority; without the authority the client refuses (UNABLE_TO_VERIFY_LEAF_SIGNATURE) |
| https, client and server | works: GET, a POST of 300,000 bytes, a kept-alive connection used again |
| fetch | **failed, fixed**: see below. GET and POST to a local server; a closed port fails as it should |
| dns | works: `lookup` of localhost, of an address, of a name that does not exist (ENOTFOUND), of a real name through QEMU's resolver; `resolve4` through c-ares with the server from the lease (10.0.2.3) |
| Intl | absent: Node is configured `--without-intl` (ICU is large and was not asked for). No `Intl` object; `toLocaleString` prints the plain form, `normalize` does nothing |
| inspector | absent: configured `--without-inspector`; `require('inspector')` says ERR_INSPECTOR_NOT_AVAILABLE |
| `--jitless` on the snapshot build | works: a child Node with `--jitless` computes the same sum and hash as one without, and has no WebAssembly. The snapshot was made with the JIT on; V8 takes it either way |
| npm from a folder of tarballs, no network | works: npm 11.20.0 (`/app/npm/bin/npm-cli.js`, run by Node; the port builds Node `--without-npm`) installs two packages, one needing the other, from `file:` tarballs with `--offline` in 1.9 s, writes `package-lock.json`, and the installed module loads and answers |

**fetch.** undici sets TCP_NODELAY and keep-alive on its socket before it connects, and
libuv applies them when the socket is made. The C library took TCP_NODELAY only on a
connected socket (EINVAL otherwise) and had no SO_KEEPALIVE (ENOPROTOOPT), so every
`fetch` failed with `connect EINVAL`. Now:

- a TCP socket's options are kept with its descriptor (`fs::TcpOptions`): set before
  the connect, they go to netd when the connection is made; a listener's keep-alive is
  given to what it accepts, as on Linux;
- SO_KEEPALIVE, TCP_KEEPIDLE, TCP_KEEPINTVL and TCP_KEEPCNT are real: netd has a request
  for it (`net::TCP_KEEPALIVE`, number 56: probe after so long a silence, give the
  connection up after so long without the peer), which sets smoltcp's keep-alive and
  timeout on the caller's own connection. One difference from Linux: smoltcp has one
  interval, so probes repeat at the idle time, not at TCP_KEEPINTVL; the time after which
  a dead peer is given up is Linux's (idle + interval × count). Until a connection is up,
  the connect's own 30 s timeout stands.

No kernel change. netd's request acts only on a connection of the caller's network, as
TCP_NODELAY does. Keep-alive against a peer that goes silent was not tested (it needs a
peer that can be made to stop answering; QEMU's user network answers for the host).

## Fourth round: an app installed as a package (2026-12-07)

Until now an app's archive and manifest reached procd from the test volume. `python
tools/test_app_install.py` (QEMU) takes the path a real install takes: this PC serves a
package repository (index.txt with BLAKE3 digests and the archives, laid out as `cargo
xtask publish` does), and the node is told `pkg repo` and `pkg install hello-app`. The
package holds a service's manifest and its app archive. Result: before the install `run
hello-app` is refused (not installed); pkgd fetches, verifies and stores the package
(`installed hello-app 1.0.0 (20480 bytes, …, stored)`); `run hello-app` then starts Node
with the archive as `/app`, and its `main.js` requires a module, reads a data file and
lists `/app` from it; a write under `/app` is refused (EROFS). Nothing had to change in
pkgd, procd or the C library for this: procd finds a package's files where it finds a
binary.

(Changed on 2026-12-13: pkgd streams a package into the store and Node installs as one;
section "Fourth round, continued". The paragraph below is how it stood on 12-07.)

**Node itself cannot be a package yet.** `pkg install node` (a 75 MiB archive) answers
`response too large`: pkgd reads a package into memory whole, takes at most 16 MiB
(`MAX_BODY` in `user/pkgd/src/main.rs`), and keeps every installed package's files in
its own memory beside the copy in the store. So in the test Node still comes from the
test volume, and the test asserts the refusal so that it is noticed when it changes. To
install Node for real, pkgd has to stream an archive into the store and stop holding
the files (or Node has to ship in the ramdisk, which has no room for it). That is a
change to pkgd's memory and to how procd is handed installed files; it was not started
here. Also not covered: a second boot from the store after the install (the test's disk
is a snapshot), and removing or updating an app package while it runs.

## Fourth round, continued (2026-12-13 to 12-18)

### Small-file writes: the four-fold variance was the C library's lock, not the store

The file benchmark (`run node-files`, 500 files of 1 KiB written, then listed, read and
removed) had given 548 to 1,040 ms for the write step on four CPUs from run to run, and
this was put down to "the store's commit cost". Measured (a temporary timing print in
casd around the requests between two `list` calls, six runs in one boot; the print is
not in the tree):

- casd's own time for the 500 writes is steady: 216 to 221 ms in five runs of six (290 in
  one), about 4,000 requests. Each close of a written file is one write and one flush of
  the intent log (500 writes in 100 ms, 500 flushes in 73 ms); there is no full commit in
  the step. So the store costs about 0.44 ms a file and does not vary.
- The rest, 330 to 820 ms, was the caller waiting. On one CPU the same step took 22 to
  70 **seconds**, and 500 `stat` calls took 9 s, with casd's time unchanged.
- The kernel's profiler (`PRISM_KERNEL_PROF=1`, `top prof`) on one CPU: 99.9 % of the
  CPU in Node, in `prism_posix::with`, on four of its threads. `with` takes the lock on
  the C library's file state, and that lock was a spin lock. The main thread holds it
  while a call waits for the store; Node's worker threads, which want it for their own
  calls, spun on it. On one CPU a spinning thread uses up its time slice before the
  store's reply can be taken, so every store call cost a slice. On four CPUs the
  spinners take CPUs from casd and blkd, a different number of them in each run.

Fixed in `user/prism-posix/src/lib.rs` (f9a4bfd): the lock tries 64 times and then
sleeps on a futex until the holder lets go (`StateLock`; three states, a wake only when
a thread waits). No kernel change. The same benchmark after it, six runs each:

| | write 500 files | stat 500 | read 500 | remove 500 |
|---|---|---|---|---|
| 4 CPUs before | 548 to 1,040 ms | | | 215 to 307 ms |
| 4 CPUs after | 244 to 277 ms | 7 to 12 ms | 34 to 41 ms | 213 to 239 ms |
| 1 CPU before | 22,017 to 70,282 ms | 9,159 ms (one run) | | |
| 1 CPU after | 164 to 376 ms | 10 to 13 ms | 29 to 141 ms | 136 to 266 ms |

What is left of the write step is the store's 0.44 ms a file. Still open: a call holds
the lock for the whole of a store or network exchange, so two threads of one program do
not use the store at once; libuv's thread pool gains nothing for file work. Splitting
the lock (the descriptor table apart from the exchange) is the next step and was not
started.

### Node is installed as a package (pkgd streams; second boot tested)

pkgd took a package whole into memory, at most 16 MiB, and kept every installed
package's files in its own memory. Now (46008c4, `user/pkgd/src/stream.rs`):

- A package that is not a kernel or a service goes from the repository into the store
  as it arrives. Each piece is hashed (BLAKE3), appended to the archive's node and cut
  into the archive's files by a tar reader that works on a stream; each file is appended
  to a node of its own. pkgd holds two write buffers of 256 KiB and one tar header.
- Nothing of it can be seen before the whole archive has matched the index's digest: the
  nodes are tagged `incoming` in place of `installed`, and procd, gpud and webd find
  files by `<identity> installed`. A mismatch, a short body, a lost connection or an
  archive that is not a tar deletes the nodes. On a match the archive's node gets the
  attribute `pkg.verified`, and then the files and last the archive get `installed` and
  their aliases. At boot pkgd finishes a verified package that a restart interrupted and
  deletes every other `incoming` node (`stream::recover`).
- The limit is no longer 16 MiB: the index says the archive's size and the stream is cut
  off there (no entry may be larger than the archive), and twice that size plus 64 MiB
  must be free in the store (the archive is kept beside its files, as the rollback copy).
  The fetch's 15 s time limit is now on silence, not on the whole transfer.
- pkgd no longer reads archives back at boot or for a rollback (it counted files by
  unpacking them); `pkg list` counts a package's files from the store.
- A kernel package (written to the ESP) and a service package (handed to init to be
  started in place) are still taken whole, with the 16 MiB limit, as is everything on a
  node without a store.

`python tools/test_app_install.py` (QEMU, no test volume; the disk is a qcow2 overlay on
the image, removed afterwards) passes:

```
before: run failed: hello-app: not installed and not in the ramdisk
bad-app: pkg install: bad-app: BLAKE3 mismatch (got e8c3dd4a89e5.., index 97eaca19bc42..)
after the refusal: bad-app is not installed; `store find incoming`: 0 node(s)
pkgd: installed node 1.0.0 (77045760 bytes, 5971313d89ec.., stored)
pkgd: node: streamed in 3809 ms, 2 file(s); pkgd's memory 167020 KiB before, 167020 KiB at most, 167020 KiB after; at most 511 KiB of the package held at once
pkgd: installed hello-app 1.0.0 (20480 bytes, 3b0eddda5c0c.., stored)
hello-app: hello, PrismOS, from a package; data,lib,main.js; a write under /app: EROFS
after the restart: pkgd: restored hello-app 1.0.0 (2 files) from the store | pkgd: restored node 1.0.0 (2 files) from the store
after the restart: hello-app: hello, PrismOS, from a package; data,lib,main.js; a write under /app: EROFS
```

So Node (77 MiB) installs in under 4 s from this PC, pkgd's memory does not grow by a
page while it does, and after `svc reboot` and a second start of the machine on the same
disk the app runs again from the store with no repository. Not tested: an install
interrupted by a restart (the `recover` path is read, not run), an update or removal of
a package while its program runs, a rollback of a streamed package, and a store too
full for the package (the refusal is a comparison of two numbers; it was not provoked).
pkgd's 167 MiB "in use" is its memory budget's count before any install and was there
before this change; what it is was not looked into.

### The three unexplained failures of 12-07

- **libuv `fs_symlink_dir` (fails in the suite, passes alone): explained.**
  `fs_readdir_non_empty_dir` runs before it, fails, and leaves `test_dir` with three
  entries; `fs_symlink_dir` then counts 3 where it made 2. Shown in one boot:
  `fs_symlink_dir` passes twice, `fs_readdir_non_empty_dir` fails, `fs_symlink_dir`
  fails. `fs_readdir_non_empty_dir` fails by design: `readdir` gives a small file the
  type "unknown" (it could be a symbolic link, which this port stores as a small file,
  and finding out would cost a read per entry), and the test wants "file".
- **libuv `fs_event_watch_dir`: still open, and worse than reported.** It now times out
  when run alone on a fresh boot (it passed alone on 12-07 before the rebases). It is
  not the lock change: it fails the same with the old spinning lock built in. The test
  creates 16 files and removes them and wants exactly one event each; a Node script
  doing the same through `fs.watch` gets 16 and 16. Its main thread is busy while it
  hangs. Not found; the old tips (`native-node-2-before-rebase-4`, `-5`) are kept for a
  bisection.
- **Node `test-fs-write-buffer-large` ("Failed to allocate memory") alone: explained by
  reading, not by a run elsewhere.** The test asks for a buffer of 2 GiB and skips
  itself when V8 says "Array buffer allocation failed". Here the allocation is refused
  one layer lower (the program's memory budget) and Node reports "Failed to allocate
  memory", which the test does not expect. Linux would have promised the memory without
  having it. Not a fault of the port; a larger budget would turn it.
- **Stress `relay` failing once in the long sequence ("loopback-check-a exited"):** not
  seen again in two reruns on 12-07; see the last section for this round's rerun.

### Intl, the inspector and sqlite (built 2026-12-18; no download)

All three were configured out so far. Their sources are in the Node tarball already on
the PC (`deps/icu-small` with its data, `src/inspector`, `deps/inspector_protocol`,
`deps/sqlite`), so nothing was fetched. `tools/build_node.py` now configures
`--with-intl=small-icu` and no longer says `--without-inspector` or `--without-sqlite`.

- **The inspector** needed sqlite as well: this Node's inspector includes a web-storage
  agent that includes `sqlite3.h`. Its code generators are Python and ran as they are.
- **Intl** needed five more programs that run on the build PC: ICU's `genccode`, `icupkg`,
  `genrb` and `iculslocs` (they trim ICU's data to English and turn it into a C file) and
  V8's `gen-regexp-special-case`. They were built as Windows programs in `out/node-host`
  (how: the comment at `HOST_COPIED` in `tools/build_node.py`). ICU itself (about 500
  files) compiled for PrismOS with the SDK unchanged.
- **A fault found on the way, in the C library.** A CPU profile through the inspector
  ended Node with a fault at address -16: V8's sampler interrupts the JavaScript thread
  with a signal and reads the program counter, stack pointer and frame pointer from the
  handler's `ucontext`, and the C library gave a handler a context of zeros unless the
  signal came from a fault. Now a handler run from an interrupt gets the interrupted
  code's registers, and one run at a call's edge gets the stack and frame pointers it
  has there (`user/prism-posix/src/signal.rs`); V8's `FillRegisterState` reads them on
  PrismOS as on Linux (`ports/node/node.patch`). No kernel change.

`run node-areas` (QEMU, 2026-12-18): 12 ok, 0 FAIL, 0 absent. The new or changed lines:

```
node-areas: ok intl: ICU 78.3 (small-icu, locales en): en-US prints 1,234,567.891; de-DE prints 1,234,567.891 (English data only); noon UTC on 1 July in Berlin is 14:00 GMT+2; NFD, collation, plural rules and an IDN host name are right; process.env.TZ is undefined, the local zone is UTC
node-areas: ok inspector: listening at ws://127.0.0.1:49166/…; a session in the process took a CPU profile of a loop (7 nodes)
node-areas: ok inspector_attach: /json/list names 1 target ("/app/main.js"); Runtime.evaluate over the WebSocket gave 42
node-areas: ok sqlite: node:sqlite (SQLite 3.54.1): 200 rows written to a file in the store, read back after reopening (8192 bytes)
node-areas: ok start: a child Node from spawn to exit: first 47 ms, then 21 to 26 ms (median 25); this file is 89764496 bytes
```

| build | `node` (stripped) | a child Node, spawn to exit (median of six after the first) |
|---|---|---|
| before (no Intl, no inspector, no sqlite) | 77,035,432 bytes | 31 ms (measured 2026-12-05, an older head) |
| with the inspector and sqlite | 81,244,400 bytes | 28 and 29 ms (two runs) |
| with small-icu as well | 89,764,496 bytes | 25 ms (one run) |

So the three cost 12.7 MiB of file and nothing measurable at start-up (the runs differ
by more than the builds do; the start-up snapshot was made again for each build).

Limits, as seen:
- small-icu has English only (`de-DE` prints as English) and no break iterators at all:
  `Intl.Segmenter` ended Node with a fault in `JSSegments::Create` (a null break
  iterator). That is how small-icu is trimmed (`tools/icu/icu_small.json`, `"brkitr":
  "none"`), not this port; whether Linux's small-icu build faults the same was not
  tried. Full ICU data is in the same tarball (`deps/icu-small/source/data/in`, 34 MiB
  packed) and would need `--with-intl=full-icu`, about 30 MiB more of file; not built.
- The inspector's attach was tried from a child Node on the loopback address. A
  debugger on the build PC through the gate was not tried. A WebSocket from the
  inspected process to its own inspector ended Node with "Pure virtual function
  called"; why was not looked into (it is not something a debugger does).
- The local time zone is UTC: there is no zone setting on a node yet (`TZ` is unset).
- Node's own test suites for these areas (`test/parallel/test-inspector-*`,
  `test-intl-*`, `test/sqlite`) were not run; the test list in
  `tools/build_node_tests.py` still leaves them out.

### The child-process group as work items

| work | tests it would turn | size (a guess) | needs |
|---|---|---|---|
| A shell and basic commands as installed native programs, for `exec`, `execSync` and `shell: true` (`/bin/sh`, `cat`, `echo`, `pwd`, `sleep`, `grep`, `wc`, `sed`, `env`) | 41 | 1 to 2 weeks | a source download (dash 0.5.x for `sh`, about 250 KiB, plus the commands; or busybox, about 2.5 MiB, which has both in one program built with its own Makefiles, as the SDK proof built Lua and zlib). busybox would cover all of the 41 but the two that start `python3`. Also a decision: what a shell may start (today a program is an installed one, named), where `/bin` is, and `fork` (dash and busybox `ash` fork; the port has `posix_spawn` only, so either `vfork`-style spawn in the shell, which busybox has for no-MMU systems (`BB_MMU` off), or a `fork` of its own) |
| Passing a socket or server to a child over the IPC channel (`SCM_RIGHTS` on a local socket) | 11, and `pass-fd` | 3 to 5 days | no download. netd already keeps holders of a socket across `posix_spawn`; missing are the control message in `sendmsg`/`recvmsg` on the channel and a netd request that adds a holder after the child has started |
| Detached children (`detached: true`) | 4 | 1 to 2 days of code, after a decision | the rule "a tree ends with its first process" forbids it today, on purpose. Allowing it means a manifest grant for a program whose children may outlive it, and a place where such children are listed and stopped |
| A program started from a path in the work folder (`fork-exec-path`) | 1 | not planned | against the rule that a program is an installed one |

### Results on this round's head (run 2026-12-18 at 7e03979, on master 1a1612d)

No kernel change in this round: the kernel table is as it was.

- `sh tools/regress_native.sh`: all six parts pass (native checks on 2 and 4 CPUs,
  `c-signal-check int`, `c-sock-check`, `posix-serve`, redis).
- `python tools/test_app_install.py`: PASS (Node now 89,774,080 bytes as an archive,
  streamed in 4.4 s; pkgd grew by 0 KiB; both packages restored after the restart).
- `run node-areas`: 12 ok, 0 FAIL, 0 absent.
- **Node's tests** (four at a time, 4 CPUs): 1,959 tests, **1,774 ok, 123 FAIL, 18
  TIMEOUT, 44 skip** (12-07: 1,760, 130, 22, 47). Twelve that failed or timed out on
  12-07 pass (among them test-fs-stat-bigint, test-fs-read-stream-pos,
  test-fs-sir-writes-alot, sequential test-fs-readdir-recursive, five of the sequential
  worker tests, `test-worker-prof`, which takes a CPU profile). One is new:
  `parallel/test-zlib-zip-zip64` ended by SIGSEGV in the run and passes alone. In the
  run it fell into a stretch where several Node processes at once ran out of memory
  (faults on heap addresses, one "memory allocation of 816 bytes failed"), and the
  kernel printed, three times, `map: 0x200100100000 is mapped already … nothing
  mapped`, a line that no earlier run has. **Unexplained**: which test used the memory
  up was not found, and whether the kernel line comes with master's change to how
  mapping addresses wrap (890e20b) or is only now reached was not looked into.
- **libuv's suite** (as the `uv-tests` service): **343 pass, 31 skipped, 76 fail** of
  450 (12-07: 347, 31, 72). `metrics_pool_events` and `udp_open_connect` pass now. Six
  are new failures, all "address in use" on their listen: `tcp_try_write`,
  `tcp_unexpected_read`, `tcp_write_after_connect`, `tcp_write_in_a_row`,
  `tcp_write_ready`, `tcp_write_to_half_open_connection`. They come right after
  `tcp_rst` (which fails as before; its helper is ended by SIGTERM) and the port stays
  taken for the tests that follow. `tcp_try_write` and `tcp_write_ready` pass alone, in
  one boot, also after `tcp_reuseport`. **Unexplained**: why the port is held longer
  than on 12-07 (the tree's end and netd's release of a listener were not traced).
  `fs_event_watch_dir` still times out.
- `sh tools/regress_linux.sh`: build, both probes, redis, site, the four servers and
  Node pass. Four parts gave rc=1:
  - `stress`: stops at `exitbusy`, as before. The cases after it, run apart, all pass,
    `relay` among them (the once-failure of 12-07 did not come back), and `wssource`.
  - `node-bun`: bun without `-cpu max`, as before; Node 20 of 20.
  - `loader-python` and `isolation`: not faults. Master added a step
    (`/pid1.py`) and changed the isolation program (1a1612d), and this worktree's
    built copies of the Python probe and of `signal-isolation` were older; the script
    does not build them. After `python tools/build_linux_rust.py` and `python
    tools/build_python_probe.py` (its package cache copied from the master checkout's
    `out/`, each file checked by its SHA-256, no download) both pass in full.
- Not run: `test_admin_files`, `test_services` beyond redis and site, `test_net_start`,
  `test_recorder`, bun with `-cpu max`, the Node test folders for Intl, the inspector
  and sqlite, and the Linux-side suites on KVM.

## A native bun: the plan (written 2026-12-18; nothing downloaded, nothing built)

What is known comes from reading bun's public pages on 2026-12-18 (the release record,
CONTRIBUTING.md and the build scripts' folder on GitHub); no source or binary was
fetched. Where a fact below was not read, it says so.

### What bun is now

- The latest release is **bun v1.4.5** (2026-11-19, tag `bun-v1.4.5`, commit a7733435).
  bun's own code is now **Rust** (its CONTRIBUTING.md: "Bun is written in Rust and
  requires a specific nightly toolchain (pinned in rust-toolchain.toml)"); the Zig
  compiler does not appear in the build scripts any more (`scripts/build/` has `rust.ts`
  and no Zig file; not confirmed beyond the file list, so Zig stays on the list as "to
  check, probably not needed").
- The JavaScript engine is **JavaScriptCore from Oven's WebKit fork**, pinned at
  06e6416e. The build does not compile it: it fetches a prebuilt archive
  `bun-webkit-linux-amd64-musl.tar.gz` from the fork's release
  `autobuild-06e6416e…` and refuses one whose SHA-256 is not in the source tree
  (`scripts/build/deps/webkit.sha256`). A build from the fork's source is possible
  (`bun run build:local`; python3 and perl; "8 GB+" with build files).
- The C and C++ parts built from pinned sources: boringssl, highway, lol-html (Rust),
  ls-qpack, lsquic, sqlite, tinycc, rust-argon2, and Node's headers (the files of
  `scripts/build/deps/`; their pinned commits were not read).
- The compiler must be **LLVM 23.1.1** ("enforced by the build system"); this worktree
  has LLVM 23.1.6 built from source (`out/llvm`), so either the check is relaxed in a
  port patch or it is found to accept a later 23.1.
- **The build runs on bun**: "you will need to already have a release build of Bun
  installed" (for its bundler and code generators). The build scripts are TypeScript run
  by bun, so the build PC needs a bun for Windows.

### What carries over from the Node port

- The SDK (clang wrappers, musl with `prism-posix` behind it, libc++, compiler-rt) and
  its proof with other people's build systems; static linking; the app folder at `/app`;
  a service's home; packages streamed by pkgd (a bun of 50 to 90 MiB installs as Node does).
- The C library work Node needed: epoll and eventfd, timers, sockets through netd with
  options and keep-alive, `posix_spawn` with pipes and the process tree, signals,
  threads and futexes, file watching, symbolic links, the sleeping state lock.
- The W^X decision: JavaScriptCore's JIT writes code into executable memory as V8 does,
  so a JIT bun needs `jit = "write-execute"` (K9, decided for Node) or runs with the JIT
  off (`JSC_useJIT=0`), the counterpart of `--jitless`. No new kernel change is expected
  for this; if one turns up it goes to the kernel table first.
- boringssl is a relative of the OpenSSL that Node built with `--openssl-no-asm`; sqlite
  has a native build on another branch (`sqlite-native`).
- What does not carry over: libuv (bun has its own event loop, a uSockets fork on
  epoll) and everything V8.

### The three hard parts

1. **Rust for PrismOS.** No Rust program has been built for a native PrismOS program
   with `std` (the system's own services are `no_std`). The cheap way: Rust's
   `x86_64-unknown-linux-musl` standard library, linked not against Rust's bundled musl
   but against the SDK's (`-C target-feature=+crt-static`, `-C linker=x86_64-prismos-cc`,
   `-C link-self-contained=no`). That works only as far as `std` and the crates reach
   the system through the C library; anything that makes a Linux call with its own
   `syscall` instruction (the `rustix` crate's default back end does) would trap in the
   kernel, which has no Linux call numbers, and must be switched to its libc back end.
   The honest way is a target of its own (`x86_64-unknown-prismos`, built with
   `-Zbuild-std`), which the pinned nightly allows; it is more work and is the fallback.
2. **JavaScriptCore's demands on the system**, with a prebuilt library that was compiled
   for Linux: stopping threads for garbage collection with a signal and reading their
   registers from the handler's `ucontext`; large address-space reservations (its
   "Gigacage"; V8's 4 GiB cage worked, this is larger); `madvise`, `mprotect` flips,
   futexes through `syscall()`. Each is a C library matter here, not a kernel one, but
   which of them fail is only known by linking the library and running `1+1`.
3. **The build itself**: it is driven by bun on the build PC and wants to fetch its
   dependencies itself. Every fetch has to be made by hand, verified, and put where the
   scripts look (they refuse a WebKit archive by its digest, which helps), and the
   scripts need a `prismos` flavour or a `linux-musl` cross build with the SDK's sysroot.

### Stages, each ending in something run in QEMU

1. Rust `std` hello, threads, a TCP echo and a file round trip, natively. Decides the
   target (Linux-musl `std` on the SDK's C library, or a target of its own).
2. The C and C++ dependencies with the SDK, one at a time (boringssl first; tinycc only
   if `bun:ffi` is wanted, since it writes executable code of its own).
3. JavaScriptCore: the prebuilt musl library linked into a ten-line C++ program that
   evaluates a script; JIT off, then on under the write-execute grant.
4. bun's Rust code cross built, code generation done by bun on the PC; `bun --version`,
   then `bun run hello.js`.
5. The event loop and the network: `Bun.serve`, `fetch`, timers, child processes; the
   load comparison with native Node and with bun under linuxd.
6. `bun install` from a local folder and from a repository on the PC (needs hard links
   or its copy fallback, symbolic links, many small files: the lock fix above matters).
7. bun's own tests for the core, as Node's were run; the app folder and a package.

A guess at the size: stages 1 to 4 are the Node port's first two rounds again (about
two weeks of this kind of work) if the prebuilt JavaScriptCore can be used, and much
more if it has to be built from source.

### Downloads Josh would have to approve, by name

None of these was fetched. Sizes are as read on 2026-12-18; "not read" means the page
did not say or was not looked at.

| what | from | size | how it is verified |
|---|---|---|---|
| **bun v1.4.5 source** (tag `bun-v1.4.5`) | github.com/oven-sh/bun, the tag's tarball | not read (the repository with history is 1.9 GiB; one tag's tree is far less) | by the tag's commit a7733435cf40429e3b35c36072769df2052b80f1; the release has no signed source archive |
| **bun v1.4.5 for Windows** (`bun-windows-x64.zip`), to run the build on this PC | the same release | not read (the Linux x64 archive is 51,336,055 bytes) | the release's `SHASUMS256.txt` with its signature `SHASUMS256.txt.asc`, and the release record's SHA-256 for each file. This one is a program that runs on the PC, not only source |
| **bun-webkit-linux-amd64-musl.tar.gz**, release `autobuild-06e6416e92d96fac6597ac7f2556211ee753a17e` | github.com/oven-sh/WebKit releases | not read | its SHA-256 is pinned in bun's source (`scripts/build/deps/webkit.sha256`) |
| **The Rust nightly that bun pins**, with `rust-std` for `x86_64-unknown-linux-musl` and `rust-src` | static.rust-lang.org, through rustup | not read (a toolchain with one extra target is usually 300 to 500 MiB) | rustup checks each part against the channel manifest's SHA-256; the date is in bun's `rust-toolchain.toml`, not read yet |
| **bun's pinned dependencies**: boringssl, highway, lol-html, ls-qpack, lsquic, sqlite, tinycc, rust-argon2, Node headers | the repositories and commits named in `scripts/build/deps/*.ts` | not read | by commit; sqlite by the digest its page publishes |
| **The Rust crates in bun's `Cargo.lock`** | crates.io | not read | each crate's checksum is in the lock file |
| Only if the prebuilt library cannot be used: **Oven's WebKit source** at 06e6416e | github.com/oven-sh/WebKit | 13.2 GiB as a repository with history; a single commit much less | by commit |
| Probably not needed, to be checked in the source first: **Zig** (Oven's fork, branch `upgrade-0.15.2`) | github.com/oven-sh/zig | 364 MiB as a repository | by commit |
| For comparison only: **bun v1.4.5 Linux musl** (`bun-linux-x64-musl.zip`) under linuxd | the same release | 48,273,301 bytes | `SHASUMS256.txt` and its signature |

The first download to ask for is the source alone: with it the pinned commits, the Rust
date and the remaining sizes can be read, and the list above made exact before anything
else is fetched.

## Fifth round (2026-12-18, on aaa85c4)

No kernel change in this round: the kernel table is as it was. One line the kernel
prints was traced to a caller (below); the kernel was read there, not changed.

### "is mapped already … nothing mapped": the heap, not the kernel (ef1f84d)

The line comes from `kernel/src/mm/addrspace.rs:448` (`map_at`), which refuses a mapping
over pages that are present and, in the lines after it (455 to 460, read, not tested
apart), takes back what the call had mapped so far: the kernel leaves nothing half done.
The caller was prism-rt's heap (`user/prism-rt/src/mem.rs`, `grow` and `map_slab`). It
maps a 256 KiB block or a group of slabs in runs of frames; when the budget gave out
after some runs it returned "no memory" and left the runs it had mapped in place, at
addresses it would hand out again. The next growth at that address, once memory was
back, ran into its own pages: the kernel's line, and from then on that part of the heap
could not grow at all. It needs several allocations failing for lack of budget, which
is why it came with the stretch of 12-18 where several Node processes ran out at once.
It is not from master's 890e20b (how addresses wrap): the two loops are from 2026-11-06
and 2026-11-14.

Fixed in prism-rt: one `map_fresh` for both, which on "mapped already" steps over the
pages that are present and maps the rest. Test: `run hello --heap-partial` (in
`tools/test_linux_loader.py`), which fills the heap's free blocks, plays an empty budget
after 9 pages (`STARVE_AFTER`, a test hook that is otherwise without effect), expects
the refusal, lifts the limit and expects the same block to be given. With the fix
switched off the test prints the kernel's line and fails; with it, `heap-partial: OK`.
Not built: the case as several real processes (the console's budget is the node's
whole memory, so a small case cannot starve them at once).

The kernel's line can be made to appear by any program that maps over its own pages. It
is printed once a refusal, which a program could repeat; whether to keep, drop or limit
it is the kernel's owner's choice and nothing was changed.

### libuv's six "address in use": a killed program did not close its sockets (b8f1e3e)

netd releases a socket when the C library closes it; a socket shared by `posix_spawn`
also goes with its holders' ends (`HOLDER_GONE`), an unshared one only with its
workload's network. The C library's `end` (an exit, or a signal's default action)
closed the program's files only if their lock was free at that moment. A libuv helper
ended by SIGTERM while another of its threads was inside a call ended without closing,
and its listener on the test port stayed until the workload stopped: the six tests
after it could not listen. (On 12-07 the same helper happened to be between calls.)

`end` now waits for the lock, at most 500 ms (`StateLock::lock_within`; the holder's call
is short), and says so on the console if it still could not close. libuv's suite: 349
pass, 31 skipped, 70 fail (76 before); the six pass and nothing new fails.

Left as it is, and said here: a program that ends with the lock held for longer than
that (a fault inside the file layer) still leaves its unshared sockets to the
workload's end. The whole answer would be netd knowing each socket's process, told of
every end by procd; that is a change to netd's records for all sockets and was not
made.

libuv's runner takes `--these NAME…` to run several tests in one runner (the port's
patch), which is how the sequence was tried in short.

### fs_event_watch_dir: a created file was two events (ea262be)

`open(O_CREAT)` with a mode other than 0644 created the file in the store and then set
its `posix.mode` attribute: a watcher of the folder saw IN_CREATE and IN_ATTRIB. libuv's
test creates sixteen files with 0600 and counts events until 32; it got 48 and never
saw the count it waits for. casd's `CREATE` now takes one attribute after the name (set
before watchers are told of the creation; the right is the same as setting it on one's
own new node), the store client has `create_with`, and the C library creates the file
with its mode in one request. The store's format is untouched. The eight directory and
file watch tests run together pass.

### Node as its own debugger over a WebSocket: a race in Node, not the port (69b6714)

A program that ends by SIGABRT now prints the return addresses up its stack (frame
pointers; each word is checked to be mapped before it is read). With that the abort of
12-18 was placed: `__cxa_pure_virtual`, called from `uv__write_callbacks` on the
inspector's thread. `src/inspector_socket.cc` sends a WebSocket close frame when the
client closes and another when `inspector.close()` shuts the session down; the first
frame's write callback deletes the handler and the second's calls `OnEof` on it. The
check had closed the socket and the inspector in the same turn. With the client's close
waited for, the session works (`inspector_self` in the areas app, now 13 areas). It is
a race between two closes in Node's own code and nothing of the port's; it was not
tried on Linux, where the same order of calls would do the same.

### Installs that go wrong, an update and a rollback (632704d)

`python tools/test_pkg_faults.py` (QEMU, three starts on one disk; the package is 24 MiB
of noise, a note and, from version 2, one more file):

| case | what was seen |
|---|---|
| a package the index says is 1 TiB | refused from the size alone (`do not fit the store`), its archive never asked for |
| an update whose connection ends half way | `failed pkgtest: short body`; nothing tagged `incoming`; version 1 reads as before; segments in use as before |
| the machine killed (QEMU's process) with half of an update stored | next start: `pkgd: interrupted installs: 0 finished, 3 unverified node(s) deleted`; nothing tagged `incoming`; version 1 restored and reads as before; segments in use as before |
| the update, whole | version 2's note, noise and extra file read |
| `pkg rollback` | version 1's note and noise; version 2's extra file no longer installed; the same after a restart |

A fault was found by the last row: a file only the newer version has kept `installed`
after a rollback (and one only the older version had kept it after an update), so procd
went on finding it. `store::retire_others` takes the tag from files of the package's
other versions (the boot image's copy takes over, if there is one), after a rollback, a
streamed install and an install that `recover` finishes at boot.

What the test does not show: space is counted in the store's 32 MiB segments, so "as
before" means no segment more, not no byte more. pkgd alone ending in the middle was
not tried (nothing at the console ends a system service, and a hook for it would be
code in init or pkgd for a test). A stop between the archive's verification and the
last tag (which `recover` finishes) was not hit: the window is a few store requests.

### Descriptors passed over a socket pair (SCM_RIGHTS; e9f421d)

`sendmsg` on a socket pair takes SCM_RIGHTS control messages and `recvmsg` gives the
descriptors out as new ones. Node's `child.send(message, handle)` and `cluster` need it.

- **Inside one process** the open descriptions themselves are queued on the pipe, at
  the position of the bytes they are sent with, and come out with the `recvmsg` that
  reads those bytes. Anything open can be passed this way.
- **To another process** procd carries them (`link::PASS`, `link::TAKE`), under the rule
  of `spawn`: nothing is passed that a child could not be started with.
  - Pipe ends and socket-pair ends the sender holds (procd checks its own record of the
    pipe's holders), on a pipe whose writing end the sender holds.
  - The sender's TCP sockets, listeners and connections, for a taker **on the sender's
    network** and **of its principal**. procd tells netd who holds the socket
    (`TCP_HOLD`), neither process does; a taker on another network gets nothing for
    that descriptor.
  - The console, `/dev/null` and store files are named to the taker, which opens them
    itself with its own rights (a file's position is then each one's own, as after
    `spawn`).
  - A TCP socket that is bound but neither listens nor is connected has nothing at netd
    yet, only its address: the taker gets a socket bound the same way
    (`PASS_TCP_NEW`). Node's cluster with `SCHED_NONE` sends its workers such a socket.
    Each process then listens for itself, so a second listener on the same port gets
    EADDRINUSE where Linux would share one queue.
  - A datagram socket, a folder, an epoll instance and the like: EINVAL, and nothing of
    the message is sent.
- **On the way** a descriptor is held for the pipe: procd is a holder of the pipe ends
  and, at netd, of the socket, under an id that is no process. So the sender may close
  its own copy at once (Node does). What nobody received goes when the pipe's last
  reader does.
- A descriptor comes out no later than the bytes it was sent with: it is attached to
  the pipe's write position, and a reader asks procd only while the pipe's header says
  something is on its way (`PipeHeader::passes`).

Limits, as built: at most 8 descriptors a message; a `read` that is not a `recvmsg`
leaves them for the next `recvmsg` (Linux would discard them); as with `spawn`, a TCP
socket's handle is taken on the sender's word within its own network (one workload's);
a listener several processes hold wakes only the process that asked for its events
last (netd keeps one subscriber a socket), so one of them should do the accepting, as
Node's default cluster scheduling does.

`listen` on a TCP socket that listens already is no error now (a process that was
passed a listener calls it, as Node's `server.listen(handle)` does).

Check: `run c-sock-check`, five more steps (inside a process; a listener and a pipe end
to a child, the sender's copies closed first; the child's accepted connection passed
back and answered on by the parent; what cannot be passed; what nobody received is
closed).

Node's tests with it and with detached children (child-process, cluster and net, four
at a time, 383 tests): **293 ok, 64 FAIL, 9 TIMEOUT, 17 skip**. Of the 295 that were
also in the run of 12-18, none that passed then fails now.

| group | tests | ok | FAIL | TIMEOUT | skip | on 12-18 |
|---|---|---|---|---|---|---|
| child-process | 121 | 69 | 44 | 3 | 5 | 58 ok, 46, 12, 5 |
| net | 174 | 152 | 14 | 2 | 6 | 150 ok, 14, 4, 6 |
| cluster (not run before) | 88 | 72 | 6 | 4 | 6 | |

Turned to pass: fork-net, fork-net-server, fork-net-socket, fork-getconnections,
fork-closed-channel-segfault, recv-handle, http-socket-leak, send-returns-boolean,
detached, fork-detached, kill-spawn-error, and in net listen-handle-in-cluster-1 and
listen-shared-ports. What is left of the handle tests: fork-dgram, send-boundsocket and
the six cluster dgram tests (a datagram socket is not passed), send-keep-open (times
out, not looked into), sequential pass-fd (80 Node children, as before), and
spawnsync-validation-errors (wants ENOENT for a uid, gets EPERM). The other cluster
failures: two want a privileged port refused (there are none), two want a local
socket's file in the work folder or its mode changed.

Seen in these runs and not explained further: `sequential/test-net-GH-5504` passed,
timed out and failed in three runs; `sequential/test-net-localport` and, once,
`test-net-reconnect-error` and `test-net-server-bind` failed on the fixed port 12346,
which several sequential tests use while four run at once; and in one run two Node
processes ended by SIGSEGV in `malloc` and `memset` on heap addresses while pass-fd had
its 80 children (out of memory, as on 12-18; `test-net-listen-shared-ports` was one of
them and passes otherwise).

### Detached children (Josh's rule of 2026-12-18)

The rule as given: **a detached child still ends when its workload stops; "detached"
only means it outlives its parent process.** Nothing leaves a tree.

What that comes to in procd: a child already went on when the process that started it
ended, unless that process was the tree's first (whose end is the workload's or the
command's end, and ends everything). So the tree rule is unchanged, and a detached
child differs from a plain one in a single point: **who may signal it**. A plain child
can be signalled, ended and waited for by its parent only; when the parent is gone,
by nobody. A detached child is started to be left behind, so somebody else has to be
able to stop it: `link::KILL` and `link::SIGNAL` of a detached, running process are
open to every process **of its own tree** (so of its workload and principal; never
across workloads). Waiting for it stays its parent's.

- **procd**: `link::SPAWN_DETACHED` in the request's count word, kept as
  `Linked::detached`; `Linked::reached_by` is the one place that decides who may signal.
- **C library**: no sessions and no process groups exist, so `setsid` and
  `POSIX_SPAWN_SETSID` stay refused (ENOSYS). The mark is PrismOS's own:
  `prism_spawnattr_setdetached` in `<prism/spawn.h>` (a flag in the attributes that
  `posix_spawn` passes on).
- **libuv**: `UV_PROCESS_DETACHED` sets it (was ENOTSUP). Node's `detached: true` works
  through that.

What a program moving from Linux will notice: a detached child does **not** survive
`stop` of its workload, the end of the command that started its tree, or a restart of
the service; `process.kill(-pid)` (a process group) is still refused.

Checks: `run c-spawn-check` (a detached child goes on after its parent and takes
SIGTERM from its grandparent, a plain grandchild takes none; a new session is ENOSYS);
`python tools/test_process_tree.py` (the service's detached child is asked to leave and
is gone with the others, both runs).

### Results on the fifth round's head (run 2026-12-18 at be255be, on master 1a1612d)

No kernel change in this round. Local master moved to 4c06fc7 meanwhile and holds this
branch up to ef1f84d; the branch was not rebased (a trial merge shows no conflict), so
these runs are without master's newer commits.

- `sh tools/regress_native.sh`: all six parts pass.
- `python tools/test_app_install.py`: PASS. `python tools/test_pkg_faults.py`: PASS at
  632704d; pkgd has not changed since and it was not run again.
- `python tools/test_process_tree.py`: PASS. `run c-spawn-check`, `run c-sock-check`: OK.
- **libuv's suite**: **356 pass, 31 skipped, 63 fail** of 450 (12-18: 343, 31, 76).
  Beyond the six of the "address in use" run and `fs_event_watch_dir`, these pass now:
  `ipc_send_recv_tcp`, `ipc_send_recv_tcp_inprocess`, `ipc_send_recv_pipe_inprocess`,
  `pipe_sendmsg`, `poll_duplex`, `spawn_detached`. Nothing that passed fails.
- **Node's tests**, child-process, cluster and net: the table in "Descriptors passed
  over a socket pair". The other groups (fs, http, stream, crypto, zlib, worker and the
  rest, 1,664 tests) were not run again in this round.
- `run node-areas`: 13 areas at 69b6714; not run again on the last head.
- `sh tools/regress_linux.sh`: build, both probes, the Python loader, isolation, redis,
  site, the servers and Node pass. `stress` stops at `exitbusy` and `node-bun` fails on
  bun without `-cpu max`, both as before; the stress cases after `exitbusy` and bun with
  `-cpu max` were not run again.

## Sixth round (2026-12-18, on 9a35089)

### Out of memory: malloc gives NULL; what still faults, and the rule proposed

**What was wrong.** A native program's anonymous memory (`mmap`, and so everything
`malloc` hands out) is one kernel object mapped lazily: a page is taken from the
workload's budget when it is first touched (`user/prism-posix/src/mm.rs`, top of the
file; the kernel fills it in the page fault). When the budget has no page left, the
fault cannot be served and the program ends by SIGSEGV at the instruction that touched
the page: inside `memset`, or inside `malloc` itself when it writes its own
bookkeeping. `mmap` only refused a single mapping larger than the whole budget.
Neither musl's malloc nor prism-rt's heap handed out anything wrong; the memory was
promised by the mapping and never checked.

**The case.** `run c-oom-check` (a workload with `memory = "64M"`): four children at
once take 1 MiB blocks from `malloc` and write every byte until `malloc` returns NULL,
then small blocks, then free everything and take a block again. Before the fix: the
children end by SIGSEGV in `memset` (seen: 5 of 5 runs). After: each prints where it
got NULL (errno ENOMEM), none faults, memory comes back.

**The fix (C library only, no kernel change).**

- `mmap` with `MAP_POPULATE` makes every page present before it returns
  (`mem::touch`, the kernel call that reports an empty budget as an error instead of
  a fault); if the budget cannot pay for all of them the mapping is not made and the
  answer is ENOMEM. `madvise` takes `MADV_POPULATE_READ` and `MADV_POPULATE_WRITE`
  the same way.
- musl's malloc is compiled with `libc/musl/malloc_commit.h` in front
  (`tools/build_musl.py`): every mapping malloc makes for itself asks with
  `MAP_POPULATE`, and the pages it opens in its own tables with `mprotect` are asked
  for with `MADV_POPULATE_WRITE`. malloc's own code is unchanged; a refused mapping
  is the failure it already handles (NULL, ENOMEM).
- A fault on a page of the mapping arena with the budget used up now says so:
  `ends by SIGSEGV (exception 14 at …, address …): out of memory (the budget has N KiB
  left; …)`.

**A second fault the test found, in procd.** The children of a workload with a declared
budget did not draw on it: a child was given the principal's default budget (a quarter
of the node), a second pool beside its parent's, which also took the parent's place in
procd's table. The four children of the 64 MiB workload got NULL only after 1.6 GiB
together. A child now draws on the pool its parent's principal already has
(`spawn_local_with`); with that the four stop inside 64 MiB.

**What it costs.** Memory malloc gives is charged when given, not when written: a
program that takes a large block and writes a little of it is charged all of it (a
`calloc` of 100 MiB costs 100 MiB at once, and the time to zero it). Node's 13 areas
pass with it; Node's memory with and without was not measured.

**What still faults at first touch, and where.** Everything a program maps itself
without `MAP_POPULATE`:

| memory | who maps it | what happens when the budget is empty |
|---|---|---|
| V8's heap and code space | V8: address space reserved without access, opened in pieces with `mprotect` | SIGSEGV at the first write to a piece, instead of V8's own "heap out of memory" |
| thread stacks | musl's `pthread_create` (`mmap`, then `mprotect` past the guard), 8 MiB a thread by default in Node | SIGSEGV when the stack grows into a page not yet given |
| a program's own `mmap` | the program | SIGSEGV at the touch, as on Linux with overcommit (there: the OOM killer) |
| the C library's own state | prism-rt's heap (frames, mapped at once) | no fault: the allocation fails and the Rust half aborts the program (`memory allocation of N bytes failed`). Not fixed here: every allocation in the library's Rust half would have to be fallible |

**The rule proposed for these (not built; it is a kernel change and Josh's to
decide).** Committing at map, as malloc now does, is wrong for them: V8 and thread
stacks map far more than they touch (a Node process with ten threads would be charged
80 MiB of stacks it never uses). What fits is a **reservation counted at map time**:
the budget (the kernel's pool) keeps, beside the pages given, a count of pages
*promised*. A writable private mapping adds its pages to the promise, or is refused
with ENOMEM when promise plus given would pass the budget; a fault then always finds
its page; unmapping or `MADV_DONTNEED` gives the promise back. Address space without
access and `MAP_NORESERVE` promise nothing (V8's reservations), and `mprotect` to
writable is where V8's pieces would be counted, so V8 would see its own allocation
fail and report it. The cost is the same as Linux with overcommit off: budgets must
cover what programs map writable, not what they touch, so declared budgets for Node
workloads would have to grow (by the stacks, mostly), or stacks get their own
exemption (`MAP_STACK`, which musl would have to pass). In the kernel: one counter a
pool and two calls (promise, release), or a flag on the anonymous object's mappings;
a row for the kernel table when decided.

### Sockets: who holds them, and sharing them as on Linux (7d0768a, 29a0b3f)

The four limits the fifth round left. No kernel change; the kernel table is as it was.

**netd knows the process behind every socket.** A program says its process id in every
request that makes a socket (`TCP_LISTEN` data[4], `TCP_CONNECT` data[4], `TCP_ACCEPT`
data[1], `UDP_OPEN` data[2]); netd keeps it as the socket's first holder. procd tells
netd of every native process with a network that ends, however it ended (`HOLDER_GONE`;
before, only of processes that had shared a socket), and netd closes what that process
made and lets go of what it was handed. So a killed process's listener and datagram
socket are closed by netd about 50 ms after the kill (measured 41 to 54 ms in three
runs), and nothing waits on the dead program's own library or on the 500 ms lock wait.
The id is the program's own word. It is believed inside the caller's network only, where
any process can already close any socket by its handle (a handle is an index in the
network's table), so a false id can undo nothing a true request could not. A program
without a link to procd does not know its id and says none: its sockets go with its
workload's interface, as before.

**A listener several processes wait at wakes one of them per connection, in turn.** A
socket can now be in several watch sets at netd, one per process that waits for it with
epoll (before, the last process to register replaced the others, which then never heard
of a connection: the cluster time-outs). A connection's change wakes every waiter. A
listener's wakes one, the next in turn; the others see the change when they next take
their changes, without being woken for it. If a connection has waited a second for
`accept`, every waiter is woken (the one whose turn it was is busy or gone). This is
what Linux does with EPOLLEXCLUSIVE, made the rule, because a process woken for a
connection another has taken finds nothing. Limits: the turn is per wake, not per
accepted connection, so a waiter that takes two connections on one wake gets ahead; a
blocking `accept` or `poll` on a shared listener (no epoll) still has one subscriber at
netd, so of several processes blocked in `accept` on one listener only the last to
block is woken at once and the others by the one-second nudge only if they use epoll.
Node and libuv use epoll.

**A bound socket passed before it listens is one listener.** The socket carries a token
from the moment it is first passed (`PASS_TCP_NEW` data[1]: the sender's process id and
a counter). The first process to call `listen` makes the listener at netd with that
token; each later one gets the same listener back (`TCP_LISTEN` data[5], answer data[1]
= 1) and holds it too. Before, the second got EADDRINUSE. Port 0 works: the first
listener's port is the others'. The same holds for a bound socket a child inherits at
`posix_spawn` (added after the round's test runs: before, a child was not given such a
descriptor at all); the token is made when the socket is first passed or inherited.

**Datagram sockets are passed over SCM_RIGHTS** (`link::PASS_UDP`). netd keeps holders
for a datagram socket as for a TCP one (`TCP_HOLD` with `HOLD_UDP` in the handle word,
from procd only), each holder has its own place to be woken at, and the socket closes
with its last holder. A datagram on an empty socket wakes every holder and the first to
read gets it: no datagram is lost or delivered twice, but there is no turn among them.
A connected datagram socket keeps its peer when passed. Not passed at `posix_spawn`
(inheriting a datagram socket was not possible before either).

Found on the way, and fixed: `connect` called again after a signal interrupted it
returned EINVAL (the C library restarts it under SA_RESTART); it now waits for the
connection it began, answers EISCONN once connected and EALREADY on a non-blocking
socket. Found, and fixed after the round's test runs: a workload could not connect to
its own interface's address from inside (the request timed out after 30 s; only
127.0.0.1 reached its own listeners). netd now turns round what an interface sends to
its own address (an IPv4 packet whose source is its destination, and the ARP question
before it), as it does for 127.0.0.0/8 (`user/netd/src/loopback.rs`); nothing of it
reaches the wire.

Tests, in `run c-sock-check` (all pass, run on 29a0b3f's code): a child with a listener
and a datagram socket of its own is ended by SIGKILL and the parent takes both ports;
three processes wait at one listener and get 10, 10 and 10 of 30 connections (9, 10, 11
in an earlier run); a datagram socket is passed and answers after the sender closed its
own; a bound socket is passed to two processes that both listen and get 11 and 9 of 20;
a bound socket is inherited by two children that both listen and get 9 and 11 of 20,
ten of those connections made to the interface's own address.

### Rust programs on the native C library (d9fef83)

The Rust toolchain on the PC (stable 1.99.0) has the `rust-src` component, and rust-src
carries the crates std depends on in `library/vendor`, so nothing was downloaded.

- `ports/rust/x86_64-unknown-prismos.json`: the target. It is the `x86_64-unknown-linux-
  musl` configuration (`os = "linux"`, `env = "musl"`, so std and the `libc` crate
  compile their linux-musl code unchanged) with these differences: the linker is the
  SDK's compiler driver (`x86_64-prismos-cc`), which brings the SDK's start files and C
  library, so rustc's own musl start files and `libc.a` are not used (the three
  `*-fallback` entries are gone); no dynamic linking and no rpath (a native program is a
  static PIE); no sanitizers.
- `python tools/build_rust.py [DIR]` builds a cargo project for it with
  `-Zbuild-std=std,panic_abort -Zjson-target-spec --offline`, the crates.io source
  replaced by rust-src's vendor folder, and `RUSTC_BOOTSTRAP=1` for that build only
  (building std and a JSON target are unstable; the UEFI loader's build uses the same
  switch). PrismOS itself stays on stable without it.
- What had to change in the tree: `libprism_crt.a` keeps its Rust symbols local (its
  allocator shims, `rust_begin_unwind` and `__rust_probestack` have the very names a
  program's own std defines, and the link failed on the duplicates). Each half keeps
  its own allocator and panic handler: the library's Rust half on the prism-rt heap,
  the program's std on malloc. And `ioctl` takes FIONBIO, FIOCLEX and FIONCLEX (std
  sets pipes non-blocking with FIONBIO; it answered ENOTTY).

`run rust-std-check` (ports/rust/std-check, 1.7 MiB stripped; needs `policy allow run
program:rust-std-child to svc:rust-std-check`) passes all six steps in QEMU: threads
(eight with a mutex, a condition variable, a channel, thread-locals and names; a scoped
thread; `available_parallelism` 2), `std::fs` (create_dir_all, write, append, sync_all,
buffered lines, metadata and modified time, rename, copy, read_dir, remove_dir_all),
`std::net` (a TCP server on 127.0.0.1:0 answering three clients, read time-out, nodelay,
peer address, a closed listener refusing), `std::process::Command` (a child with
arguments, an environment variable and three pipes, exit code 7; a child killed, which
reports SIGKILL; a missing program, NotFound), time (sleep 50.5 ms of 50, a timed wait
30.0 ms of 30, the wall clock) and env (arguments, set and remove, HOME, temp_dir,
current_dir).

What std asked for that is not there, answered honestly and survived: `prctl`
(PR_SET_NAME for thread names; ENOSYS, the name is kept by std itself) and
`copy_file_range` (ENOSYS; `fs::copy` falls back to read and write). Not tried: panics
that unwind (the test aborts on panic; `libunwind.a` is in the sysroot, so
`-Zbuild-std=std,panic_unwind` should link, untested), a program with crates from
crates.io (a download each), `std::os::unix::net`, UDP, `std::env::current_exe` (reads
`/proc/self/exe`, which is not there), async runtimes (tokio's epoll use is libuv's, but
untested). One thing seen and not explained: the program's first argument is its cargo
build name (`rust_std_check-<hash>`), not the name it was installed under.

For bun: bun 1.4.5's own code is Rust, so this step is the first half of a native bun
(the plan above). That rests on two things. Read on 2026-12-18 from bun's public pages:
its CONTRIBUTING.md and the build scripts' file list. Read on this PC the same day, in
the Linux bun binary that the linuxd tests use (`out/linux/bun-probe`, 107,394,952
bytes, "Bun v1.4.5"): the string `rustc version 1.100.0-nightly (574ff7d98
2026-09-14)`, Rust source paths (`src/bundler/bundle_v2.rs`, `src/bundler/
LinkerGraph.rs`, `src/jsc/sizes.rs`) and no `.zig` path at all. (An earlier wording of
this paragraph called bun "Zig and C++": that was from memory of older releases, checked
against nothing, and wrong for 1.4.5.) Still unverified until the source is fetched: the
exact pinned nightly (`rust-toolchain.toml` was not read; the binary names the compiler
that built that release), whether any Zig is left in the build, and the crate list.
What differs from this step for bun: its pinned nightly instead of stable with
RUSTC_BOOTSTRAP, crates from its `Cargo.lock` (downloads), and JavaScriptCore as a
prebuilt musl archive linked against this C library.

### Scoping written into docs/app-compat-status.md (402a415)

"Scoping: PostgreSQL natively, fork for native programs, Docker images": what PostgreSQL
needs against what a native program has (fork, shared memory by fork, a System V
segment, signals inside a tree, `setsid`, what `fsync` promises on the store), a
proposal for fork on the kernel's existing 4 KiB copy-on-write (`AnonClone`, from the
linuxd work; expected kernel cost none to small, the work is moving a process's private
memory onto anonymous objects and a fork request to procd), and what importing a Docker
image takes (layers to one root archive, the configuration to a manifest; which
workloads stay on the Linux layer). Read from the code; nothing built.

### Results on the sixth round's head (run 2026-12-18)

Run once, on the code of d9fef83 (Node, libuv and the test volume rebuilt on it):

| Run | Result | Before |
|---|---|---|
| Node's tests, four at a time, 4 CPUs, 60 s each | 1,959 tests: **1,786 ok, 125 FAIL, 4 TIMEOUT, 44 skip** | 1,774 ok, 123 FAIL, 18 TIMEOUT, 44 skip |
| libuv's suite | 450 tests: **359 pass, 31 skip, 60 fail** | 356 / 31 / 63 |
| `tools/regress_native.sh` | all six parts pass | the same |
| `tools/regress_linux.sh` | all pass but `stress` (stops at exitbusy) and `node-bun` (bun without `-cpu max`) | the same two, known |

Node by module (ok of tests): child-process 70 of 121, fs 325 of 389, net 153 of 174,
http 424 of 429, stream 228 of 232, worker 142 of 152, crypto 158 of 169, buffer 70 of
75, zlib 89 of 90, dns 31 of 32, timers 61, event-emitter 26 and events 9 all.

libuv: newly passing `ipc_listen_after_write`, `ipc_listen_before_write`,
`ipc_tcp_connection`, `multiple_listen`; newly failing `poll_duplex` (a poll callback
got EBADF, test-poll.c line 212; it passed in round five and failed before that: not
looked into, may be a race rather than this round's change).

Faults in the Node run: six Node processes ended by SIGSEGV, five of them now with the
library's line "out of memory (the budget has 0 KiB left; memory mapped by the program
itself is given at the first touch)" (V8's own mappings, the case the table above
leaves open), one by a general-protection fault at address 0 that is not explained.

After those runs, on c054880 (netd and the C library changed again: own-address
connections and the inherited bound socket): `run c-sock-check` and
`tools/regress_native.sh` pass. Not run on c054880: Node's tests, the libuv suite,
`regress_linux.sh`; Node was not relinked on it. Not run this round at all: Node's
cluster tests (not among the 1,959; they are what the shared listener is for and were
72 of 88 in round five), `test_process_tree.py`, `test_app_install.py`,
`test_pkg_faults.py`, `run c-oom-check` on the final head (it passed on bc494ee).

## Seventh round (2026-12-18, on 50eecc1)

### What sends to its own address stays inside (c-sock-check, 8c4b2dc)

50eecc1 turns a frame for an interface's own address round inside netd. The check asked
for: a second workload (`c-sock-peer`, its own interface and address) listens on a port;
`c-sock-check` connects to that port on the loopback address and on its own address. Both
are refused (ECONNREFUSED within 2 ms) and the peer accepts nothing: the turn-round is
per interface and never looks at another interface's sockets. Reaching the peer by the
peer's address goes over the wire and through the network rules as before (not changed,
covered by `tools/test_vlan.py`).

### libuv's poll_duplex: netd called an orderly close an error (8c4b2dc)

A poll callback got EBADF (test-poll.c line 212). Cause: netd's readiness reported
`READY_ERROR` for every connection in state Closed, and a connection both sides had
finished in order (FIN each way, the last ACK seen) reaches Closed too. libuv's epoll
backend turns EPOLLERR on a polled descriptor into that error. netd now remembers that a
connection went through the closing states (`TcpConn.finished`) and reports an error only
for one that was reset or timed out. `poll_duplex` alone: failed 2 of 2 before, passed 2
of 2 after. The cause is netd's close handling, older than round six; what round six
changed was only the timing that exposed it.

The general-protection fault at address 0 in one Node process (round six's run): the
instruction is inside V8's optimizing compiler (turboshaft's `MachineOptimizationReducer`),
in a worker-thread heap-snapshot test, beside tests that ended with `std::bad_alloc` in
the same minute. Read from the log of that run only; not reproduced, not explained further.

### fork for native programs (64f1e80; no kernel change)

What Josh allowed on 2026-12-18 and the scoping in `docs/app-compat-status.md` proposed.
procd alone makes processes, as before: `fork()` is a request to it (`link::FORK`), under
the same rule as `posix_spawn` (the program needs `spawn` among its services). The child
is a new process of the same program: the parent's principal, budget and network
interface, the services a child may have. Nothing the caller says about itself is used;
what it hands over is memory and descriptors that are already its own.

Memory, in three kinds:

| What | How it reaches the child |
|---|---|
| What the program mapped (`mmap`, and so `malloc`: the C library keeps all of it in one anonymous object) | The kernel's existing copy-on-write clone of that object (`AnonClone`, 4 KiB pages), handed over at `slots::FORK_ARENA`. The child's library maps each range where the parent has it |
| The image's writable pages, the first stack, the Rust half's own heap | Copied by the parent into a snapshot object whose first pages list (address, pages). procd maps them at those addresses, read-write, never executable |
| Code and read-only data | From procd's own image of the program, as for any start. The caller cannot supply them |

So a fork costs a copy of the image's data and the library's own heap (some hundred KiB
for the C check) and nothing for the program's heap until either side writes. procd
checks the snapshot's table (ranges inside user space, page aligned, not overlapping,
writable image pages present) and refuses what does not fit.

Descriptors travel as for `posix_spawn`, in the start block, with a flag that keeps the
close-on-exec ones: pipes (procd's holder lists), TCP sockets and listeners (netd's
holder lists, told by procd), files (opened again by the child at the parent's offset),
the console. The child's first thread starts on a small static stack inside the library,
makes every module forget what named the parent's capabilities, threads and locks, sets
its thread pointer, and returns 0 from `fork` on a copy of the calling thread's stack.
Only the calling thread exists in the child, as POSIX says; `fork` from a second thread
is a step of the check.

Limits, each with its error or log line rather than a pretence:

- A dynamically linked program cannot fork (ENOSYS): its libraries are procd-mapped per
  process, and the hand-over for them is not built.
- A file's offset is copied, not shared, between parent and child (O_APPEND writes land
  in order all the same; the check appends from both sides).
- Descriptor kinds `posix_spawn` cannot hand over either (an epoll set, a UDP socket, a
  Unix listener, an eventfd, an inotify set) are absent in the child, with one log line
  each. File locks are not inherited (as POSIX says); shared file mappings are not carried.
- The program's image must be the one procd started the parent from (an update of the
  package between the parent's start and the fork refuses the fork).

### Memory shared by a tree; System V segments and semaphores (d7c281a, 45eb3ec)

`mmap(MAP_SHARED | MAP_ANONYMOUS)` is an object of its own now, not a range of the
copied arena. At a fork the parent gives each such object to procd (`link::SEG_MAKE`),
the child takes it (`link::SEG_TAKE`) and maps it at the same address, and the C
library's futex uses the kernel's frame-keyed wait there (K8), so a mutex or a counter
in it works across the two processes.

procd keeps these per tree (a workload's first process and what descends from it). A
key names a segment within its tree only: no other workload can reach one, whatever key
it asks for, and procd deletes a tree's segments when its last process has ended. At
most 256 a tree. The memory is counted in the budget of the process that made it.

On that: `shmget`, `shmat`, `shmdt`, `shmctl` (IPC_RMID, IPC_STAT), and `semget`,
`semop`, `semtimedop`, `semctl`. A semaphore set is one shared page (a lock, a change
counter, the values); `semop` does all of its operations or none and sleeps on the
counter. Not done: SEM_UNDO is accepted and ignored (a process that dies holding a
semaphore leaves it taken); `shm_nattch` does not count a forked child's inherited
attachment or a process that died attached; message queues (`msgget`) are ENOSYS.

### exec, signals within a tree, process groups and sessions (15419a6)

`execve` (`link::EXEC`): the program named by the last part of the path takes the
caller's place. procd starts it exactly as a spawned child (same rule: another program
than the caller's own needs the principal's `run` permission for it), then gives it the
caller's parent, children, process group, session and the id the parent knows, and ends
the caller. The parent's `waitpid` and `kill` go on working with the id `fork` gave it.
Carried: arguments, environment, working directory, descriptors that are not
close-on-exec. Not carried: the signal mask and ignored signals; and the new program's
own `getpid` is a new number (the kernel names a process once). A workload's first
process cannot exec (ENOSYS, with a log line): the workload's record is that process.
There is no `/bin/sh`, so `system`, `popen` and `wordexp` still fail.

Signals: any running process may be signalled or ended by any process of its own tree
(before: by its parent, or by anyone in the tree if it was a detached child). A tree is
one workload or one command, one principal and one budget; nothing outside it can be
named, since procd looks a target up among the caller's tree only.

Process groups and sessions are names procd keeps per process, within a tree
(`link::GROUP`): `getpgid`, `setpgid`, `getpgrp`, `getsid`, `setsid`, and `kill(0)`,
`kill(-group)`, `kill(-1)` reach the tree's processes in that group, or all of them.
They change nothing about who ends what: a tree still ends with its first process, and
the check leaves a child behind that called `setsid` and ignores SIGTERM, which procd
ends 2 s after the first process ("had not left 2000 ms after the process that started
its tree: ended").

The kernel table has no new row for any of this: fork uses `AnonClone` and the
frame-keyed futex that were there.

### Rust: unwinding, UDP and Unix sockets, tokio (c1ffc6a, 41dcaa9)

std is built with `panic_unwind` against the SDK's libunwind. `rust-std-check` has three
more steps: `catch_unwind` with the payload, a panicking thread as its join's error,
`resume_unwind`, destructors run on the way; `UdpSocket` unconnected and connected, with
a read timeout; `UnixStream::pair` and a `UnixListener` by path. `UnixDatagram::pair` is
"Not supported" (the C library has stream pairs only) and the step says so.

tokio 1.54.1 was in this PC's cargo cache with what it needs (mio, socket2,
pin-project-lite, bytes, libc). `python tools/build_rust.py tokio` makes a folder of
crates from rust-src's vendored ones and the cache and builds offline; a crate in
neither place ends the build. `run rust-tokio-check`: the multi-threaded runtime (four
workers), an echo server with 32 clients at once, a UDP datagram, a channel, a
semaphore, `spawn_blocking`, a timeout, a panicking task. All pass. One thing seen and
not looked into: `tokio::time::sleep(50 ms)` took 100 ms (std's `thread::sleep(50 ms)`
takes 51 ms in the other check), so a timed wait on the event loop rounds up coarsely
somewhere.

### Checks

| Check | What it covers |
|---|---|
| `run c-fork-check` (with `policy allow run program:c-sock-child to svc:c-fork-check`) expects `fork OK` | ten steps: memory on both sides and pipes; a child's child and a signal ending a child; a file appended from both; fork from a second thread; two forked workers accepting on one listener and counting in shared memory; a System V segment and semaphore, 4,000 increments from two processes; fork then exec; a child signalling its sibling and its parent; setsid and a group ended by one `kill(-group)` |
| `run libc-test` | the fork cases are built now: `fcntl`, `ipc_sem`, `ipc_shm`, `daemon-failure`, `fflush-exit`, `raise-race` pass. **115 of 125** (was 110 of 119; the same nine fail). Still left out for a shell, exec of a program that is not there, message queues or resource limits: `popen`, `vfork`, `execle-env`, `wordexp`, `spawn`, `ipc_msg`, `pthread_atfork-errno-clobber` |
| `run c-sock-check` (with `run c-sock-peer` before it) | the cross-workload step above, and a connected datagram socket that keeps its peer when passed |
| `run rust-std-check`, `run rust-tokio-check` | above |

### Results on the seventh round's head (run 2026-12-18)

Before the fork work, on 8c4b2dc with Node relinked: `tools/regress_linux.sh` in full
(all pass but `stress` and `node-bun`, the known two), `test_vlan.py` 24 of 30 (the six
Linux cases lacked their prepared file), Node's cluster tests 73 of 88,
`test_process_tree.py`, `test_app_install.py`, `test_pkg_faults.py`, `run c-oom-check`,
`run rust-std-check`: pass.

At the end, once, on the code of 2e934d1 (Node relinked; libuv, the Rust checks,
libc-test and the test volume rebuilt on it), QEMU with WHPX:

| Run | Result | Before |
|---|---|---|
| `run c-fork-check`, `run c-oom-check`, `run rust-std-check`, `run rust-tokio-check` | pass | (new, pass, pass, new) |
| `run libc-test` | **115 of 125** | 110 of 119 |
| Node's tests, groups child-process, cluster and net, four at a time, 4 CPUs | 383 tests: **294 ok, 66 FAIL, 6 TIMEOUT, 17 skip** (child-process 70 of 121, net 152 of 174, cluster 72 of 88) | 293 in round five; child-process 70, net 153 in round six; cluster 73 earlier this round |
| libuv's suite | 450 tests: **359 pass, 31 skip, 60 fail** (`poll_duplex` passes) | 359 / 31 / 60 |
| `test_process_tree.py`, `test_app_install.py`, `test_pkg_faults.py` | pass | pass |
| `test_vlan.py` (after its `prepare`) | **30 of 30** | 24 of 30 |
| `tools/regress_native.sh` | first run: `c-spawn-check` failed on two steps that asserted the old rules (fork is ENOSYS; a plain grandchild cannot be signalled) and `c-signal-check` failed once on 2 CPUs (below). After the check was brought up to the new rules (the commit after 2e934d1): **all six parts pass** | all pass |
| `tools/regress_linux.sh` | all pass but `stress` (stops after exitbusy) and `node-bun` (bun without `-cpu max`); `loader-python`, `isolation` and `stress` had to be run again on port base 5900 (below) | the same two, known |

The Node run is not the full 1,959: only the three groups that use processes and
sockets were run on the final head. The one cluster test that passed earlier in the
round and not here (`test-cluster-port-reuse-between-workers`) ended with `spawn ENOMEM`
while four tests ran at once and the workload's budget was at 0 KiB (the known kind of
failure of a four-at-a-time run); not run again alone.

Unexplained, or seen once:

- `c-signal-check`, step "a thread asleep on a semaphore, or about to be: the handler
  runs at once, 200 times": 1 of 200 late in one run on 2 CPUs. Four runs after it and
  the 4-CPU run: 0 late. Not seen in earlier rounds; nothing in this round's change is
  known to touch that path, and it was not looked into further.
- tokio's `sleep(50 ms)` took 100 ms (above).
- The general-protection fault inside V8's compiler from round six: not seen again
  (this round's Node runs had four SIGSEGV lines, all with the library's out-of-memory
  text).

Ports: this worktree's tests moved to `PRISM_TEST_PORTS=5700` in this round (another
thread's QEMU holds base 5500). At 5700 `tools/test_linux_loader.py` wants the serial
port 20355, which is that other QEMU's serial port (14855 + 5500), so its three parts
did not boot; they were run on base 5900. A base for this worktree has to be free for
both tools: 5900 is, 5700 is not while that QEMU runs.


## Eighth round (2026-12-18, on ec3b796)

Fork's limits that real programs hit, and a server in PostgreSQL's shape. No kernel
change: the kernel table is as it was. procd's link gained two requests
(`link::UNIX_JOIN`, and `link::EXEC` now answers a tree's first process) and one shared
layout (`link::SemSet`); `WHOAMI` answers a third word.

### What a forked child inherits now (the commit after ec3b796)

A forked child had files, pipes, socket pairs and TCP sockets. It now also has:

- **Datagram sockets**: handed over at netd like TCP sockets (the same holder list). A
  spawned child gets the ones that are not close-on-exec, too.
- **Named Unix listeners**: procd's listener has a list of holders. The child joins it
  (`link::UNIX_JOIN`, allowed when a running process of the caller's tree holds it);
  either process accepts; the name is free when the last holder has closed it; a
  connection waiting when one holder leaves is kept by another.
- **Eventfds, timerfds and epoll sets**: these are a process's own objects in the C
  library, so the child makes them again from its copy of the parent's memory: the
  eventfd's count, the timer's state, and for an epoll set the registrations of every
  descriptor the child also has. They are copies: a count the parent writes afterwards
  is not the child's. A program that uses an eventfd as a signal between parent and
  child across fork (rare: a pipe is the usual way) does not work; stated on the status
  page.

### exec keeps the process id; a workload's first process can exec (234eb12)

Round seven's `execve` gave the new program a new process id, and refused a tree's
first process. Both are closed:

- procd answers `WHOAMI` with the id the others know the process by (the one it had
  before any `execve`) and procd's own number for it. `getpid`, `getppid`, process
  groups and sessions use the first; the C library uses the second only towards procd
  and netd (socket holders, pipe locks, the semaphore set's lock).
- `link::EXEC` by a tree's first process starts the new program with the caller's label,
  services, principal, budget and interface, and makes it the workload's process: its
  row names the new process, its group, watchers and history move, and the old process
  goes without counting as an end of the workload (the reaper is told as for a move).
  The rule on what it may become: only a program the component's manifest names,
  `exec = "name"` (several separated by commas), and it must hold `spawn`. So a service
  keeps exactly the identity and grants its manifest gave it, and the manifest's reader
  sees every program that can run under them. Anything else is EACCES with a line in
  procd's log.
- procd records the program file each process runs, so a fork after an exec starts the
  file that is running (before, it looked the file up from the label's manifest).

### fork in a dynamically linked program (ec8c86e)

The refusal is gone. The snapshot holds the writable pages of both images procd loaded
(the program at `PROGRAM_BASE`, the shared C library at `LIBC_BASE`); the loader maps
them in the child in place of fresh copies. Further libraries need nothing new for
their data (it is mapped memory, copied on write with the rest). Their code is procd's
mapping of the installed file: procd makes the child a holder of every library its
parent has open, and the child asks for the same pages at the same addresses
(`link::LIB_EXEC`, as at load). Code still comes only from installed files.

Cost: the shared C library is loaded again for the child (about 1.5 MiB, of which the
215 KiB of fresh writable pages are not used). A kept, shared image of the library, as
statically linked programs have for themselves, would remove it; not done.

### SEM_UNDO (1fac29f)

What a process's end must give back is written in the semaphore set's own page
(`link::SemSet` in `prism-abi`: 128 records a set, ENOSPC past that), so it survives
however the process ends. procd applies the records of a process when it has ended,
frees the set's lock if the process died holding it (the lock now holds its holder's
id), and wakes the waiters. On `execve` the records become the new process's; a forked
child starts with none; `SETVAL` and `SETALL` clear them, as on Linux.

The C library says at `SEG_MAKE` that a segment is a semaphore set (`link::SEG_SEM`);
procd maps such a page once, for the segment's life, and checks its magic word before
it reads a record. A workload's other shared memory is never mapped in procd. A page
that only claims to be a set is changed within itself, by the workload that owns it:
nothing is gained by forging one.

### Several processes blocked in accept on one listener (found by this round's checks)

After the SEM_UNDO commit `c-fork-check` hung in about every second run, in the step
where two forked workers call a blocking `accept` on the listener they inherited: one
worker took all its four connections and left, the other was never woken. It looked
like procd's new look at the tree's shared pages (the hang came with that commit, and
went away for three runs when the look was made read-only), and a first write-up said
so. That was wrong: with procd not touching the page at all it hung as often (three of
six runs). The trace showed the first worker inside `accept` and never returning.

The cause is older than this round. A blocked call waits through `TCP_SUBSCRIBE`, and
a socket has one subscription at netd: the second worker's replaced the first's. The
round-six rule "a listener wakes one waiter in turn" covers watch sets (epoll), which
every Node and libuv server uses; two processes in a plain blocking `accept` were not
covered, and the step passed in round seven by the order in which the workers happened
to arrive. Round eight's changes moved that order.

Fix, in the C library only: a blocked wait on a listener makes a watch set of its own
for the call (`TCP_WATCH`, `TCP_WATCH_ADD`, closed when the call returns), so every
waiter is known to netd and one is woken in turn; if the network has no set left
(`WATCH_SETS` is 64) it falls back to the subscription. Threads of one process blocked
in `accept` on one listener had the same fault and get the same fix. Cost: three more
requests to netd for an `accept` that has to sleep.

### A pre-fork server in PostgreSQL's shape (7fc8ff1)

`run c-prefork-check` (`user/c-prefork-check/main.c`, a workload with its own
interface). Nothing of PostgreSQL's source is in it; it does what a postmaster and its
backends do:

| Step | What it does |
|---|---|
| files | a lock file made with `O_EXCL` and synced; a write-ahead file reserved with `posix_fallocate` |
| shared memory | a shared anonymous mapping holding a process-shared pthread mutex and a process-shared semaphore per backend; a System V segment by key as the interlock (a second exclusive create is refused, `shm_nattch` is 1); a System V semaphore |
| listening | TCP and a named socket; handlers for SIGCHLD, SIGTERM and SIGQUIT that wake a `poll` through a pipe |
| backends | a forked backend per connection (two over TCP, one over the named socket), each its own process with the postmaster as parent |
| writes | 60 records appended by three backends in turn under the System V semaphore (`SEM_UNDO`) and the mutex, each with `pwrite` and `fdatasync` |
| sleeping | a backend asleep on its semaphore in the shared memory is woken by another backend's `sem_post` |
| timer | a backend's `setitimer` interrupts its wait after 100 ms |
| crash | a backend takes both locks and faults. The postmaster sees SIGSEGV in `waitpid`, ends the other backends with SIGQUIT, sets the shared memory up again and goes on; a new backend appends a record (the dead one's System V semaphore came back by `SEM_UNDO`) |
| shutdown | SIGTERM sent by a child: no new connection, the backends leave, a checkpoint is written, synced, renamed into place, the folder synced; the write-ahead file holds all 61 records in order |

What failed:

- **`posix_fallocate` was ENOSYS** (call 285 was not implemented). Added: `fallocate`
  with mode 0 extends the file, the new part reading as zeros; the other modes are
  EOPNOTSUPP. The store keeps no space aside for a file, so unlike on Linux a later
  write into the reserved part can still find the store full. PostgreSQL uses
  `posix_fallocate` to avoid exactly that for its write-ahead files; on PrismOS it gets
  the size and not the promise.
- Nothing else failed in the program's 12 steps once the check's own record format was
  put right (its records were 15 bytes and a NUL where it looked for a newline).

What the check does not show, and PostgreSQL needs:

- What `fsync` promises. The calls succeed; whether the bytes and the name are durable
  at that point is the store's to state (open, with the folder mode and time question).
- A shell: `initdb` and `pg_ctl` run programs through `sh` (`popen`, `system`).
- Shared memory of PostgreSQL's size (the default `shared_buffers` is 128 MiB; the
  check's segment is one page), `O_DSYNC`, `sync_file_range`, locale and `getpwuid`.
- A backend that outlives the postmaster and notices it (PostgreSQL watches a pipe).
  On PrismOS the tree ends with its first process, so backends are asked to leave by
  SIGTERM and ended after a grace time; what a backend sees in that window was not
  tested.

### Results on the eighth round's head (run 2026-12-18)

Run once in QEMU with WHPX on the code of 7a655b2 (the SDK, the dynamic checks, Node,
the Rust checks, libc-test and Node's tests rebuilt on it), `PRISM_TEST_PORTS=5900`:

| Run | Result | Before |
|---|---|---|
| Node's tests, all groups, four at a time, 4 CPUs, 60 s each | 1,959 tests: **1,790 ok, 120 FAIL, 5 TIMEOUT, 44 skip** | 1,786 / 125 / 4 / 44 (round six) |
| `run libc-test` | **115 of 125** (the same ten cases fail as in round seven) | 115 of 125 |
| `run rust-std-check`, `run rust-tokio-check`, `run c-oom-check` | pass | pass |
| `test_process_tree.py` | pass | pass |
| `tools/regress_native.sh` | the six earlier parts pass; the new part (fork, exec, pre-fork server, dynamic fork) failed on `c-fork-check`: the hang described above | all six |
| `tools/regress_linux.sh` | all pass but `stress` (stops after exitbusy) and `node-bun` (bun without `-cpu max`) | the same two, known |
| `cargo test -p xtask` | stops at `net_loopback.rs:18` (expects `Wire`, gets `Reflect`): the test c054880 broke, fixed on the merge side in 577cd60, which this branch does not hold yet. The test files cargo runs after it were not run | |

Node by module (ok of tests): child-process 70 of 121, fs 326 of 389, net 153 of 174,
http 424 of 429, stream 228 of 232, worker 146 of 152, crypto 158 of 169, buffer 70 of
75, zlib 88 of 90, dns 31 of 32, timers 61, event-emitter 26 and events 9 all.
Fourteen of the child-process failures are `spawn /bin/sh ENOENT`: they wait on a shell.

After the fix for the blocked accept (4977223; the C library and procd changed, Node
was not relinked on it): `run c-fork-check` 6 of 6, and `tools/regress_native.sh` with all seven parts passing (the SDK and the dynamic checks
rebuilt on it).

Not run this round: the libuv suite, `test_app_install.py`, `test_pkg_faults.py`,
`test_vlan.py`, Node's cluster group (it is not among the 1,959). Not run on the last
head: Node's tests, libc-test, the Rust checks, `regress_linux.sh`. The SDK's static
checks (`sdk-cmake-check` and the like) were not rebuilt this round; the dynamic ones
were.

Not rebased: the local `master` (1df76a9) did not hold the merge of ec3b796 at any
point in the round (only the branch `gpu-detector` does), so the rebase, the
`c-sock-check` rerun on the merged netd and 577cd60 are still to do.

Unexplained, or seen once:

- Node: three of fourteen SIGSEGV lines were not the library's out-of-memory text: two
  page faults at address 0 and one general-protection fault at address 0 (the kind
  round six saw once and round seven did not). Not looked into.
- Why the blocked-accept fault never showed in round seven's runs of the same step is
  explained only as timing; it was not reproduced on the old head.

## The eighth round on the merge line (2026-12-18, branch `native-node-3`)

ec3b796 was merged as 11ad306 on the local branch `gpu-detector`, not on `master`.
`native-node-3` starts at that branch's local head 577cd60 (which holds 11ad306 and the
xtask test fix) and carries the eighth round's eight commits, picked on in order with
no conflict: netd was not touched in the eighth round, so the merge thread's wake-up
structure (0a93b29: `mark_with`, the pass's `Wakes` list) is there as merged, and the
per-accept watch set of the C library fits it unchanged (a set per waiter is what
`mark_with` counts when it wakes one in turn). `native-node-2` is as it was (b22bb2b).

### Results on e59db32 (the eight commits on 577cd60), each run once, ports 5900

Everything was rebuilt on it first: musl, the SDK, the static and dynamic SDK checks,
Node (relinked), libuv, the Rust checks, libc-test, Node's tests.

| Run | Result |
|---|---|
| `cargo test -p xtask --no-fail-fast` | pass, all 15 test files |
| `c-sock-check`, five boots | 5 of 5 |
| `c-fork-check`, five boots | 5 of 5; the two workers served 4 and 4 each time, none failed |
| `c-prefork-check`, `rust-std-check`, `rust-tokio-check`, `c-oom-check` | pass |
| `tools/regress_native.sh` | all seven parts pass |
| `tools/regress_linux.sh` | `stress` and `node-bun` fail as before. The Python loader and isolation parts failed too, at `/proc/1`: the Python probe's files in `out/` were older than the merged fixtures (a6ecd79, c6f8ba1). After `python tools/build_python_probe.py` both pass |
| `test_process_tree.py`, `test_app_install.py`, `test_pkg_faults.py` | pass |
| `test_vlan.py` after `prepare` | 30 of 30 |
| `run libc-test` | 115 of 125, the same ten |
| libuv's suite | 392 ok, 69 not ok of 461 (round seven: 409 and 60 of 469). Nine more fail, seven of them by time-out; the seven tried singly afterwards all pass (see below) |
| Node's tests | 1,959: **1,783 ok, 126 FAIL, 6 TIMEOUT, 44 skip** (1,790 / 120 / 5 on 7a655b2) |
| Node's cluster group | 88: 73 ok, 7 FAIL, 2 TIMEOUT, 6 skip |

The seven Node tests that differ from the run on 7a655b2 all sit in one stretch of the
`sequential` folder where the workload was out of memory (next section); one that
failed there before passes now. libuv: `tcp_ping_pong`, `pipe_ping_pong`,
`shutdown_eof`, `poll_unidirectional`, `fs_copyfile`, `udp_send_hang_loop` and
`fs_write_alotof_bufs_with_offset` each pass when run alone (`run uv_run_tests_a NAME`,
one boot each); in the suite the ping-pong tests were still making progress when their
time ran out (606 and 306 of 1,000 rounds). `pipe_ping_pong_vec` and
`tcp_ping_pong_vec` were not tried singly. The eight tests fewer in the suite's count
were not looked into.

### The faults at address 0 in Node processes: out of memory, in two more shapes

Seen in rounds six, seven and eight as "SIGSEGV, exception 14 at address 0" and
"exception 13 at address 0", without the C library's out-of-memory text. They are
reproduced in every run now and have a cause.

How: the C library's line for a fatal fault gained the registers, the word at the top
of the stack and the callers up the frame pointers (as an abort's line has). Twelve
tests of the stretch where the faults occurred were run four at a time and one at a
time (`build_node_tests.py --only`); both runs show both shapes, and the addresses
resolve in the Node binary:

- **Page fault writing address 0**, in `v8::internal::BasePage::BasePage` (its first
  store through `this`, with `this` null), called from `MemoryAllocator::AllocatePage`
  ← `PagedSpaceBase::TryExpand` ← … ← `Factory::CodeBuilder::BuildInternal` ←
  `BaselineCompiler::Build`, on a compiler thread. V8 builds a page's record at an
  address its allocator gave as null: an allocation that failed and was not checked.
  The same stack and registers every time (`rax 0`, error code 6).
- **Exception 13 at `v8::base::OS::Abort`+0x31**: that instruction is `int3`, V8's
  "hard abort" for a fatal error, reached from `v8::base::FatalOOM` (from
  `HandleScope::Extend` while an isolate starts, from the scavenger's worklist) and
  from `V8_Fatal` in a hash map that could not grow. The kernel's breakpoint entry is
  not open to programs, so the CPU reports a general-protection fault whose error code
  (0x1a) names that entry; the library called it SIGSEGV.

So it is none of the three suspects: not a fault of V8's compiler (the compiler thread
is only where the failed allocation is used), not a signal landing at a bad moment (no
handler runs, the registers are the plain ones of the faulting code), not memory handed
out twice (the pointer is null, the budget reads 0 to 84 KiB at that moment).

What uses the memory up: `sequential/test-child-process-pass-fd.js` starts 80 Node
child processes and times out here; when the runner ends the test after its minute the
children stay (79 of them end by SIGTERM only when the workload stops), so every test
after it runs with what is left. That is why the failures come as one stretch of the
`sequential` folder and differ from run to run.

Two changes to the C library follow (no kernel change):

- `int3` in a program ends it by SIGTRAP, as on Linux (the general-protection fault
  with error code 0x1a). Node's own tests accept SIGTRAP for an aborted process.
- A fatal fault with the budget under 256 KiB says so ("the budget has N KiB left, so
  probably out of memory"), whatever the fault is.

Opening the kernel's breakpoint entry to programs would make `int3` an exception 3
with the instruction pointer after it, as a debugger expects; that is a kernel change
and is not made.

Open, found on the way and not fixed:

- The children of a test that is killed stay alive until the workload ends (the
  pass-fd test's 79). Whether they should have seen their channel to the dead parent
  close was not looked into.
- With the budget at zero the C library's own Rust code can fail an allocation and
  panic ("memory allocation of 1 bytes failed"), which ends the process although the
  program handled `malloc`'s NULL correctly. Seen once in `c-oom-check` (one of four
  children ended by signal 9; the workload's two automatic reruns passed) and as the
  end of the Node test runner in two of the three reproduction runs. `c-oom-check`
  passed in every earlier run.
- Under the same exhaustion the kernel printed once "map: 0x200100a00000 is mapped
  already … while mapping 2 pages; nothing mapped". Not looked into.

After the two library changes (the SDK, the SDK checks, Node, libuv, the Rust checks
and libc-test rebuilt): the twelve-test reproduction shows the SIGTRAP and the new
text; `tools/regress_native.sh` passes in all seven parts; `c-prefork-check` and
`rust-std-check` pass; `c-oom-check` failed its first pass as described and passed
twice. Not rerun after them: Node's full tests and cluster group, libuv's suite,
libc-test, `regress_linux.sh`, the install, fault and VLAN tests, the xtask unit tests.

## Ninth round: three faults under memory exhaustion (2026-12-18, on 5f23d33)

### The C library's own allocations at zero budget

The library's Rust half allocates from prism-rt's heap (not the program's `malloc`,
which is musl's and has its own memory). Those allocations cannot fail in Rust's
terms: one that finds no memory panics, and the program ends although it handled
`malloc`'s NULL itself. Seen as `[user panic] memory allocation of 1 bytes failed` in
one child of `c-oom-check` and as the end of the Node test runner.

Making each allocating path fallible (descriptor table, path buffers, IPC buffers,
signal delivery) would touch most of the library. What is done instead, at the one
place every call passes:

- The library's heap keeps a **reserve of 64 KiB** free (`prism_rt::mem::heap::spare`).
  It is looked at as every call comes in and refilled while there is memory; after a
  refusal the kernel is asked again only every 10 ms.
- When the reserve cannot be kept, a call that **makes something lasting** returns
  ENOMEM without being made: `open`, `openat`, `pipe`, `pipe2`, `dup`, `dup2`, `dup3`,
  `socket`, `socketpair`, `accept`, `accept4`, `epoll_create1`, `eventfd2`,
  `timerfd_create`, `inotify_init`, `shmget`, `semget`, `fork`, `execve`, spawn,
  `mkdir`; a new thread is EAGAIN.
- Every other call (read, write, close, wait, exit, a signal's delivery) is made and
  lives on the reserve for the moment it needs.

It is a reserve, not a proof: a program that runs on for long with no memory at all can
use it up in calls that are not refused, and the allocation that then fails ends it as
before. In the runs below no panic occurred: 40 passes of
`c-oom-check` and Node's child-process group, in which the 80-process test starves the
workload (before, the runner ended by a panic in two runs of three).

### A parent that is killed: its children's pipes and socket pairs

The question was whether a child sees its channel to a killed parent close. It does,
for forked and for spawned children:

- `c-fork-check` has a new step: a parent with twenty forked children, each on a socket
  pair (the first eight on a pipe too) whose other end only the parent holds, is killed
  with SIGKILL. Every child reads end-of-file on both and gets EPIPE on a write; the
  last child had reported 35 to 46 ms after the kill, and all had ended.
- `ports/node/tests/test-child-process-killed-parent.js` (not one of Node's tests;
  copied into `test/sequential` for a run): a Node parent with twenty `fork()`ed
  children on IPC channels is killed; every child gets `disconnect` and ends. Passes in
  well under a second.
- Node's `sequential/test-child-process-pass-fd.js` with 5 children instead of its 80
  passes in 0.3 s (the handle is passed, the data read, the workers end).

So the children that stayed behind in the eighth round's runs were not missing an
end-of-file: with 80 Node processes the test uses the whole machine's memory up (the
test VM has 512 MiB), and what is left behind are processes starved in the middle of
their start. One way they hang is known (next section); whether it is the only one is
not.

Found on the way: **a fork or spawn handed over at most 16 pipes** (`link::SPAWN_PIPES`),
and a socket pair is two, so a process holding nine socket pairs could not fork (the
C library returned ENFILE). It is 64 now: a word of the request and a capability slot
of the child each.

### A thread whose stack cannot grow is killed alone (open, needs a decision)

Under exhaustion the kernel writes lines like `node:5: page fault at rip=… rsp=…
addr=…(just below rsp); thread killed`. A thread touched the next page of its stack,
there was no memory for it, and the fault could not be handed to the program's fault
handler because the handler's frame is written on that same stack
(`kernel/src/fault.rs`, `deliver`). The kernel then ends that one thread and leaves the
process. In one run the thread was inside `prism_posix::net::close`; the process (the
Node test runner) sat idle for ten minutes afterwards with its timers never firing,
and the run had to be stopped. A process with a thread gone that way holds whatever
that thread had locked.

Closed afterwards by K10 (1ab5b2a, with the C library's part in 9df699e), on the
coordinator's yes to the first of the two ways that were offered:

- The kernel cannot end a process from inside a fault the way `ProcDestroy` does (that
  call moves its caller from CPU to CPU by running the `syscall` instruction again).
  So the ending stays where it was, in the process: a program names code that needs no
  stack (`Syscall::FaultLast`), the kernel sends the thread there when the fault cannot
  be handed over, and that code calls `ProcDestroy` on its own process. In the C
  library it is nine lines of assembly (`__prism_fault_last`), named at start and again
  in a forked child.
- The kernel's line names the process, the fault and the cause: `c-posix-check:2: page
  fault at rip=… rsp=… addr=…; the fault cannot be handed to the program (out of
  memory growing a stack): the process ends`. The other causes it can name: "out of
  memory", "a fault inside its fault handler", "the handler's frame could not be
  written on the thread's stack".
- procd is told nothing by the dying process, so to its parent and to the restart and
  tree rules it ended by SIGKILL, as a process killed from outside does. Nothing is
  closed or synced by the process itself (as for a kill); procd and netd close its
  ends as for any process that is gone.
- Whom it covers: programs on the C library (everything built with the SDK: C, C++,
  Rust's std, Node), because they name the code. Not covered, and unchanged: system
  services and native programs on prism-rt alone (their handler already ends the
  process when it can be entered, and a thread of theirs that cannot enter it is
  still killed alone), and programs under linuxd, whose faults never take this path.
- A thread is sent there once: a fault in that code kills the thread as before.

Test, in `c-oom-check` (64 MiB budget): a spawned process starts a second thread on a
stack of address space only (1 GiB, `MAP_NORESERVE`) that calls itself until the next
page cannot be had. Its parent must see it end by SIGKILL, a sibling process started
before it must still answer on its pipes and end well, and 32 MiB must be there again
afterwards; in the same boot `c-prefork-check` then runs as another workload.
It passed in every one of 28 passes (14 boots), each with the kernel's line "out of
memory growing a stack".

### The kernel's line "map: … is mapped already … nothing mapped"

Not a caller that was missed in ef1f84d: it is the path ef1f84d added. `map_fresh` in
prism-rt asks the kernel to map a run over a range in which an earlier, unfinished
growth left pages; the kernel refuses (and writes the line), and `map_fresh` then looks
with `scan` and steps over what is there. The address seen, 0x200100a00000, is the
eleventh megabyte of the small-block region. It was right, but a starving process came
through it again and again. Now a process in which a growth once ended part-way looks
before it maps, so the refusal and its line do not occur; the handling of a refusal
stays for the case nobody foresaw.

### Results on the ninth round's head

On fed12f5, everything that links the C library rebuilt (SDK, the SDK's static and
dynamic checks, Node relinked, libuv, the Rust checks, libc-test, Node's tests), QEMU
with WHPX, ports 5900, each once unless said:

| Run | Result |
|---|---|
| `cargo test -p xtask --no-fail-fast` | pass, all 15 test files |
| `c-fork-check`, three boots | 3 of 3; the killed parent's twenty children all saw it, 35, 46 and 35 ms after the kill |
| `c-prefork-check`, `rust-std-check`, `rust-tokio-check` | pass |
| `c-oom-check`, twenty boots | 40 passes (the workload runs it twice a boot), no failure, no panic. Twenty more boots on the commit's code before the refill at every call was added: 40 passes as well |
| `tools/regress_native.sh` | all seven parts pass |
| Node's child-process group, four at a time | 122 tests (Node's 121 and the killed-parent test): 71 ok, 44 FAIL, 2 TIMEOUT, 5 skip. On e59db32: 69 ok, 44 FAIL, 3 TIMEOUT of 121. No test fails that passed there; `test-child-process-fork-closed-channel-segfault` passes now; the runner reached its end, with no panic and no "is mapped already" line |

In that Node run `sequential/test-child-process-pass-fd.js` still times out (80 Node
processes do not fit in the test VM), 35 of its children were still there when the
workload was stopped, and the kernel killed one thread alone once (the open point
above).

Not run on this head: Node's full tests and cluster group, libuv's suite, libc-test,
`regress_linux.sh`, `test_app_install.py`, `test_pkg_faults.py`, `test_vlan.py`,
`test_process_tree.py`; `c-sock-check` ran once, inside
`regress_native.sh`).

### Results on the head with K10

On 9df699e (the kernel change 1ab5b2a and the C library's part), with the SDK, its
checks, Node, libuv, the Rust checks, libc-test, Node's tests and the Python probe
rebuilt; QEMU with WHPX, ports 5900, each once unless said:

| Run | Result |
|---|---|
| `cargo test -p xtask --no-fail-fast` | pass, all 15 test files |
| `tools/regress_native.sh` | all seven parts pass. `c-signal-check` in it (a fault with a handler and room to deliver reaches the handler: SIGSEGV and SIGFPE handlers, `sigaltstack`) passes at 2 and 4 CPUs, and its Ctrl-C part |
| `c-oom-check`, five boots, then `c-prefork-check` in the same boot | the new step passes in all ten passes and `c-prefork-check` in all five boots. One pass of ten failed in the older step "four children use the budget up at once": the fourth child's start was refused by procd ("stack: OutOfMemory (memory budget)", EAGAIN) because the first three had the budget already |
| `c-oom-check`, five more boots after the step was changed to accept a refused start (the last commit) | ten passes of ten |
| `test_linux_loader.py --isolation` | pass |
| Node's child-process group, four at a time | 122 tests: 70 ok, 44 FAIL, 3 TIMEOUT, 5 skip. The one that differs from fed12f5 is the killed-parent test itself, which this time ran beside the 80-process test and was starved with it ("Fatal process out of memory"); alone and in the run before it passes. No panic, no thread killed alone; K10 ended one starved Node process ("out of memory growing a stack") and the runner reached its end |

The refused start was seen twice in 28 passes, both in a boot's second pass (the
workload's automatic rerun from its kept image, where the children start faster), and
never in the 80 passes of the round before, which had no stack step. It is a race of
that step's own; whether the new step before it in the previous pass shifts the timing
was not looked into.

Not run on this head: Node's full tests and cluster group, libuv's suite, libc-test,
the rest of `regress_linux.sh` (Python loader, stress, services, bun), the install,
package-fault, VLAN and process-tree tests. After the last commit (a change to the
test program only) just the five `c-oom-check` boots were run.

## Tenth round: a shell and the usual tools (2026-12-19, branch `native-apps`)

No kernel change: the kernel table is as it was. Nothing goes through linuxd.

### What is there

- **One program, `posix-tools`**: busybox 1.38.0 (source row in the table of fetched
  sources) built with the SDK by `tools/build_posix_tools.py`, static, 1.1 MiB, 49 tools:
  `sh` (busybox's ash), pwd, env, sed, cat, echo, ls, sleep, true, false, test, `[`,
  mkdir, rm, cp, mv, head, tail, grep, egrep, fgrep, sort, wc, printf, expr, basename,
  dirname, tr, cut, uniq, touch, rmdir, ln, chmod, tee, seq, yes, xargs, find, which,
  uname, mktemp, readlink, realpath, date, awk, stat. busybox's own build system needs a
  Unix host; the script reads the options and source lists out of busybox's files
  itself and makes the applet table with the SDK's preprocessor. No patch to busybox.
- **Names.** PrismOS has no `/bin` folder; a program is a manifest. Each tool is a
  manifest `bin-NAME` whose binary is `posix-tools`. procd looks for `bin-NAME` first
  when a C-library program starts `NAME`, so a tool cannot be mistaken for a service of
  the same name and the existing `posix-*` checks keep theirs. `/bin/NAME` and
  `/usr/bin/NAME` answer `stat` and `access` when the program exists (a new question of
  the link to procd, `link::PROGRAM`), which is what `which`, `command -v` and a shell's
  PATH search ask. `/bin` cannot be listed.
- **Scripts.** `posix_spawn` and `exec` of a file path that is no program read its first
  line: `#!interp [arg]` starts `interp`; a file without one is ENOEXEC (the shell then
  runs it itself, as POSIX says); one without the execute bit is EACCES.
- **system, popen, wordexp** are musl's own, on `/bin/sh`. Nothing was written for them.
- **The shell runs the tools in itself** where busybox allows (its "standalone" mode),
  so `ls | sort` in one shell starts no program for either unless it must fork.
- **Rights.** A child has the rights its own manifest lists that its parent holds. A
  tool stands between a program and what the tool starts for it (`sh -c "node x.js"`),
  so each tool's manifest lists every inheritable right (store, net, spawn, the
  write-execute grant): it then holds exactly what its caller holds, never more, and
  what it starts can have the same. Without that, a Node started through a shell by Node
  lost its JIT grant (13 of Node's tests). Starting a tool is "run program" and open by
  default like any program; a policy rule on `program:bin-sh` closes it.
- **The package.** `posix-tools` is a repository package (`pkg install posix-tools`):
  the program, its manifest and the 48 `bin-*` manifests. `tools/test_app_install.py`
  installs it beside Node and an app whose script runs a shell pipeline.
- **Also added in the C library**: `umask` (applied when a file is made; inherited by
  fork, not carried over spawn or exec), `getrlimit`/`prlimit` (fixed answers; a change
  is EPERM), `/dev` as a folder to be in, and `posix_spawn` now fails itself with ENOENT
  or ENOTDIR when the folder to start in is not there (before, the child started and
  ended with 127).

### Limits

- No help texts (`ls --help` prints nothing useful) and no line editing in an
  interactive `sh`: the tools are for scripts.
- Limits cannot be changed (`ulimit -n 64` fails), a user id other than one's own
  cannot be set, and a program file copied elsewhere cannot be run from its new path
  (programs are manifests).
- **dash was not used.** Its official site refused HTTPS and the kernel.org copy has no
  signature or published hash, so nothing could be checked. busybox's ash is the same
  family of shell.

### Results

| what | on | result |
|---|---|---|
| `run c-sh-check` (system, popen, wordexp, the language, pipelines, files and umask, a background job and trap, scripts, `/bin` questions, posix_spawn of a script, fork and exec of `/bin/sh`) | ed895b9, and again with the rights change | all steps ok. 20 times `system("true")`: 111 to 113 ms; 20 tools from one shell: 21 ms |
| Node's child-process group, 122 tests, 4 CPUs | before the shell (9df699e) | 70 ok, 44 FAIL, 3 TIMEOUT, 5 skip |
| the same | ed895b9 | 96 ok, 18 FAIL, 3 TIMEOUT, 5 skip |
| the same | with the rights change | 109 ok, 6 FAIL, 2 TIMEOUT, 5 skip |
| the same | with the start-folder and user-id fixes (the commit after ed895b9) | 110 ok, 5 FAIL, 2 TIMEOUT, 5 skip |
| libc-test with `popen`, `vfork`, `execle-env` and `spawn` put back (they were left out for the missing shell) | the same commit | 119 of 130, the four among the passes; the eleventh not passed is `wordexp`, left out again (below) |
| `tools/test_app_install.py` with the posix-tools package | ed895b9, and the commit after it | PASS both times |
| xtask unit tests | ed895b9, and the commit after it | pass (15 result lines, none failed) |
| `tools/regress_native.sh` | ed895b9 | all seven pass |
| the same | the commit after it | six parts pass. The two-CPU part failed once at c-signal-check's interval timer (60 ms where about 50 is wanted) while the PC was compiling CPython beside it; that part alone, PC idle, passes |
| `tools/regress_linux.sh` | ed895b9 | as before: stress and node-bun fail, the rest pass |

The seven that still fail, by cause: `emfile` (lowers a limit with `ulimit -n`),
`fork-exec-path` (runs a copy of node from another path), `set-blocking` (needs python3
by that name), `send-boundsocket` and `fork-dgram` (a bound UDP socket handed to a
child), `pass-fd` (80 children, each with a passed descriptor: the descriptor limit),
`bad-stdio` (not read yet). `cwd` and `spawnsync-validation-errors` pass since the two
fixes: a missing start folder is `posix_spawn`'s own error, and libuv's spawn takes one's
own user and group id (any other is still EPERM).

libc-test's `wordexp` case stays left out, now for another reason than a missing shell:
musl's wordexp hands the words to `sh -c 'eval ...' sh WORDS REDIRECT`, so `$1`, `$2` and
`$#` in the words are that shell's own arguments, and a syntax error is printed by the
outer shell; the case expects neither. Whether it passes with musl on Linux was not
checked. `run c-sh-check` covers wordexp's ordinary cases.

Not run again after the commit that follows ed895b9: `tools/regress_linux.sh` (programs
under linuxd do not link the C library that changed).

## CPython 3.15.3, natively (2026-12-19, branch `native-apps`)

No kernel change. Nothing goes through linuxd. Source row in the table of fetched sources.

### How it is built

CPython's own build is `configure` and `make`. Neither runs on the build PC: the PC's
permission check refused the configure script, and it refused a CPython for Windows
built from the same source as a build helper. `tools/build_python.py` does their work
with the SDK's compiler alone:

- **`pyconfig.h` by probes.** The 693 settings of `pyconfig.h.in` are answered by
  compile and link probes with the SDK (453 of them), by sizes the compiler writes into
  an assembly file, and by a table of fixed answers with the reason for each
  (`FIXED` in the script). Which headers, functions and members to ask about is read out
  of `configure.ac` as lists; nothing of it is executed. 439 settings end up defined.
- **Object lists** come out of `Makefile.pre.in`, the modules out of
  `Modules/Setup.bootstrap.in` and `Setup.stdlib.in`. All 79 modules are built in: a
  PrismOS program is static, so there are no shared extension modules (and no `_ctypes`).
- **zlib, SQLite and OpenSSL** are the ones in Node's source tree as Node's build for
  PrismOS compiled them (headers from the source, libraries from Node's build folder;
  OpenSSL there needs zstd and brotli beside it). Nothing more was downloaded.
- **Frozen modules.** Python's start-up code must be compiled to bytecode by the same
  interpreter version, and the source ships without it. CPython's helper for that
  (`Programs/_freeze_module.c`, the interpreter core) is built as a PrismOS program
  with the 25 sources compiled in (`ports/python/freeze_all.c`), run once in QEMU, and
  its one output file fetched through the admin interface (`tools/python_freeze.py`,
  on `tools/node_snapshot.py`'s boot-run-fetch, now a function).
- **The program** is `python` (35 MiB, static). Its library is its app folder:
  `/app/lib/python3.15` (641 files, 14 MiB, read-only). `ports/python/main.c` sets
  `sys.executable` to `/bin/python`. What a Python program starts by that name is the manifest
  `bin-python`: the same binary with no library of its own, so it gets its caller's app
  folder, and every inheritable right listed, so it holds what its caller holds.

Not built: `_ctypes`, `_bz2`, `_lzma`, `_zstd`, `_dbm`, `_gdbm`, `readline`, `_curses`,
`_uuid`, `_tkinter` (no library for them here), the test extension modules, and
`_remote_debugging`. Settings left off on purpose: `pthread_getattr_np` (musl finds the
first thread's stack with `mremap`, which the C library does not have; the answer would
be a few pages and Python would refuse to recurse), perf maps, Linux calls by number.

### What the C library lacked

- `clock_nanosleep` with `TIMER_ABSTIME` (how `time.sleep` sleeps): added.
- `mremap` (call 25) and `prctl` (call 157) are asked at start and answer ENOSYS; Python
  goes on without them.
- **`execve` left the old program's store files open for good.** procd ends a process
  the moment it accepts its exec, and the store closes a file only when asked. So each
  fork and exec cost the person one of the store's 256 open files for every store file
  the child had open at the exec (its output sent to a file, say), until no program of
  that person could open one: CPython's test runner could start no worker after some
  120. `execve` now closes the process's store files before it asks procd, and opens
  them again where they were if procd refuses (`Files::park` and `unpark`). The new
  program opens its files itself, by node, as before. `posix_spawn` never had the
  fault: there the parent lives on and closes its own. Shells had it for every
  `cmd > file`. Measured with a counter read through a temporary change (not kept):
  10 rounds of a child writing to a file left 10 open before, 0 after.
  `run python-check-handles` repeats the patterns a few hundred times. Before the fix the
  suite stopped after 120 of 561 files; after it, it runs to its end.
- **A forked child whose parent holds a file another process has removed** ended at
  start ("an inherited file could not be opened"); it now starts without that
  descriptor, which is dead in the parent too.

- **A signal sent to a program while it became another with `execve` was lost.** procd
  keeps the signals a process was sent and had not taken for the program that takes its
  place, but woke nobody, and the new program asked only when woken. A SIGTERM sent to
  `sh -c 'sleep 100'` right after its start was lost 5 times in 84 (the shell becomes
  `sleep`). Two causes, both in the C library. The thread that listens to procd now asks
  once when it starts. And a signal the old program took just as procd accepted its exec
  went with it (2 in 84 after the first fix): taking signals and asking for an exec now
  exclude each other (`TAKING`), so a signal is acted on before the exec or stays at
  procd for the new program. 0 in 84 in three runs since (`run python-check-signals`).
  Found by Node's `test-child-process-exec-abortcontroller-promisified`, which had
  passed by luck. Not carried still: a signal the old program took and kept for a
  handler of its own (POSIX keeps it pending across exec).

### What an ended program held at the store is released (2026-12-19)

Before: `kill -9` (procd ends the process), a fault the kernel ends a process for, and
a workload's stop closed nothing. What the program had open stayed counted at the store
until the machine restarted, 2 to 3 files a kill in the first check.

Now, in the shape netd has had since round six (`net::HOLDER_GONE`):

- **The opener names itself.** `store::OPEN` and `store::WATCH` carry the opening
  process's kernel pid (`prism_store`'s `holder()`, so every client of the store does
  it: the C library, native services, linuxd and its instances). A process asks the
  kernel for its own pid with a call that was there (`ProcGetInfo`); it is asked each
  time and kept nowhere, since a forked child has its parent's memory. A program without
  a link to procd is covered too, which the id procd gives would not have done.
- **procd reports every end.** `store_gone` beside each `links::gone`: a process that
  exited, was killed, went with its workload, or became another program
  (`store::HOLDER_GONE`, accepted from the system principal only).
- **casd closes.** Each handle of that process closes as `CLOSE` does (a written file's
  close is a durability point all the same; a file removed while open goes with its
  last handle); its watches end.
- **Locks** were procd's already and went with the process (`procd/src/locks.rs`).
- **fork**: the child opens its parent's files itself, by node, under its own pid.
  **exec**: the new program opens them under its pid; the old one's are closed by the
  library before the exec (above) and, should that not have happened, by this.
  **A descriptor passed over a socket** (`SCM_RIGHTS`) is a node id on its way and a
  new open by the receiver, under the receiver's pid; nothing is held in flight.
- A process naming another's pid only gets its own handles closed when that one ends.

No kernel change. Not covered: a Linux program under the node-wide linuxd (linuxd holds
its files and closes them itself, as before).

`run c-held-check` (in `tools/regress_native.sh`): a child with 50 files, an `fcntl`
lock and an `flock` lock is killed with SIGKILL; the parent counts what it may still
open (256 less what is held): all 52 are back 63 to 79 ms after the kill, and the
parent takes both locks. Then 300 children are forked and killed, at once, a little
later, while waiting, and 75 of them as they become `sleep`: nothing stays open, 5 ms
after the last. With procd's report switched off the same check fails (52 held after
the first kill, none free after the rounds).

Run on 55ccc4f after a full rebuild (2026-12-19, ports 5900), each once unless said:
V8's snapshot and Node's own made through `tools/node_snapshot.py` (both fetched, Node
relinked with them); xtask unit tests pass; `tools/regress_native.sh` all eight parts
pass (`c-held-check` among them); `run c-sh-check`; the seven Python checks;
`run node-areas` (11 areas ok); `tools/test_pkg_faults.py` PASS;
`tools/test_app_install.py` failed once where it read a console line before the line
was whole, and passed when run again. `tools/regress_linux.sh` in full: 10 of 12 parts
pass. `node-bun` fails in its two bun cases as before. `stress` stopped at `mixed`
(wake-ups waited too long, the known S2 case); run again in groups every case passes
except `exitbusy`, which failed before this work too. Not run again: Node's test
groups, libc-test, CPython's test suite.

### Open files: a limit per workload, a larger one per person (2026-12-19)

Before: 256 open store files a person, over everything that person ran. One person's
workloads starved each other (CPython's test suite with four workers came close
without any leak), and a PostgreSQL with a few dozen backends needs more by itself.

Now:

| Limit | Default | Set by | Refusal |
|---|---|---|---|
| A workload, over all its processes | 1,024 (`store::OPEN_FILES_DEFAULT`) | `open-files = N` in the manifest's `[program]`, 1 to 4,096; a manifest asking for more is refused when read | `EMFILE` |
| A person, over all workloads | 4,096 (`store::OPEN_FILES_MAX`, the node's maximum) | fixed | `ENFILE` |

- **What a workload is.** procd gives every start of a manifest an id, the same for
  all its components and for every child they fork or spawn (it travels with the
  rights a child gets from its parent, as `principal=` does). The commands typed at a
  console are one workload per session: the id is the session's badge. procd tells the
  store which process is of which workload when it starts one (`store::HOLDER`, from
  the system principal only, beside the `HOLDER_GONE` it already sends at the end).
- **casd counts, it does not search.** One number per person and one per workload,
  changed at open and close; the old check walked every open handle at each open. A
  workload's entry goes with its last process. A process the store was not told about
  (a Linux program under the node-wide linuxd, a system service) counts for its person
  only. The machine and admins have no limit, as before.
- **A program naming somebody else's process** as the opener is counted for its own
  person alone; it cannot use up another workload's limit.
- **Nothing at a limit harms casd.** A refused open allocates nothing. casd says who
  is at which limit on the console (at most every five seconds each) and, every
  30 seconds, how many files are open, with its own memory.

casd's memory (pages of its budget in use, QEMU, 2 CPUs, one 4 KiB file opened again
and again): 257 MiB with nothing open, 259 MiB with 1,024 open, 266 MiB with 4,096
open: about 2 KiB an open file, 9 MiB at one person's limit.

No kernel change. The store's format is not touched.

`run c-held-check` and `run c-held-person` (both in `tools/regress_native.sh`):

- A child holds 100 files, the program 500, and it can open exactly 424 more: the
  1,025th is refused with `EMFILE`. The kill and 300-round steps of the section above
  then count against that number.
- `c-held-person` has `open-files = 4096`: five of its processes open a thousand files
  each; the fifth is refused at its 97th with `ENFILE`, the parent is refused too, the
  store still answers, and all 4,096 are released 79 to 86 ms after the five are killed.

A forked child opened each of its parent's store files again at this point, so an
inherited file counted twice; the next section ends that. One process's own table has
1,024 places, so a single process cannot use an `open-files` above that; the larger
numbers are for workloads of several processes.

Not tested: the console session as one workload (the code path is the same count,
keyed by the session's badge), and a manifest refused for `open-files` out of range.

### A child holds its parent's open files (2026-12-19)

Before: a child (forked, spawned, or the program a process became by `exec`) got the
node, flags and position of each of its parent's store files and opened the node
itself. Three things followed: an inherited file counted once per process (a program
with more than half its limit open could not fork; a server with N forked workers
held N + 1 times its files), the position was a copy (a child's write did not move
its parent's, which `sh -c 'a; b' > file` relies on), and `exec` had to close
everything and have the new program open it again.

Now a handle at casd has a list of holders, as a socket at netd has:

- **procd's word.** The library lists the store handles in a child's start block to
  procd (`link::FILE_OFFER`, as it does the sockets). When procd has made the child's
  process it tells the store that the child holds them with its parent
  (`store::SHARE`, from the system principal only, taken only for handles the parent
  itself holds), before the parent's `fork`, `posix_spawn` or `exec` request returns:
  the parent cannot have closed one in between. The child takes the handles from its
  start block (`link::FILES_HELD` says that the store took procd's word).
- **Close.** `store::CLOSE` says who closes. The handle closes with its last holder; a
  holder that ends is taken off by `HOLDER_GONE` as before. A close from a process
  that is not a holder closes nothing; if it came from a child before procd's word
  for it arrived, that word is then not taken.
- **Counted once**, in the workload of the process that opened it, until it closes.
- **One position.** From the moment a handle is handed on, its descriptors use a
  position kept at the store (`store::POS`: read, set, or add-and-return, so a write
  or a read takes its range in one step). A file that was never handed on keeps its
  position in the library and costs no extra call. `O_APPEND` writes go to the end as
  before.
- **exec.** The new program holds the files (procd's word); the old process's hold
  ends with it. Close-on-exec files are not in the block and close with the old
  process.
- **A descriptor passed over a socket** (`SCM_RIGHTS`): the sender has the store hold
  the handle for the receiver (`store::LEND`), the receiver takes it (`store::JOIN`).
  Should the lend fail, the receiver opens the node as before. A descriptor that is
  sent and never received stays held until the sender ends.
- A process can use only handles of its own principal, as before; holding decides
  when a handle closes and where it counts, not who may use it.

No kernel change. The store's format is not touched (holders and positions are in
casd's memory).

`run c-held-check` (in `tools/regress_native.sh`), with a child holding 100 files all
the while:

- A process opens 900 files and forks ten children: 24 more can be opened, as with
  the 900 alone.
- Five children are killed, then the parent: still 24 (the other five hold the 900).
  The last five are killed: all are released within 99 ms.
- A forked child writes `bb` after its parent's `aa`; the parent's next write lands
  behind it and its position is 6.
- A file's descriptor is sent over a socket pair and closed by the sender; the
  receiver writes at the sender's position.

Not done: the same for a Linux program under linuxd (it keeps its own table of open
files and its own fork). A file unlinked while open is removed when the process that
unlinked it closes its last descriptor of it, also if a child still holds the handle
(as before this change).

Found with it, from 6c3c6c8: the lock the library's own thread holds while it asks
procd for signals was not among those a forked child releases. A fork at that moment
left it held in the child, whose `execve` then waited for ever. CPython's handles
check hung on it at its first child; a C program that forks in its first moment hit
it every time. The child releases it now; `c-held-check` starts with twenty such
forks and execs.

Run (2026-12-19, ports 5900). On b9b10b8 after everything that links the C library
was rebuilt: xtask unit tests (15 ok), `tools/test_pkg_faults.py` PASS,
`tools/regress_linux.sh`: 11 of 13 parts pass, `stress` fails at `framepipe` (a
wake-up waited 383 ms, limit 200) and `node-bun` in its two bun cases, both as before
this work. On 0dc17b2, the head, after the same rebuild: `tools/regress_native.sh` all
eight parts, `run c-sh-check`, the seven Python checks (handles with its 300 kill
rounds, signals 0 of 84 lost), `run node-areas`, `tools/test_app_install.py` PASS.
Not run on the head: the unit tests, `test_pkg_faults.py` and `regress_linux.sh` (no
Linux program links the C library that changed between the two); Node's snapshot
build and test groups, libc-test and CPython's test suite on neither.

Two things in the test tools, same day:

- `tools/test_app_install.py` read a console line as soon as its start had arrived and
  then looked in it for what had not been printed yet. Its patterns now end at the end
  of the line.
- A test ends its QEMU by killing it, and on Windows QEMU's throwaway disk overlays
  (`snapshot=on`) then stay in the user's temp folder, several hundred MiB a run. On
  2026-12-19 they had filled the PC's system disk (1,395 files, 310 GiB), and the next
  machines failed with "cannot mount the pool: i/o error". `tools/qemu_tmp.py` gives
  QEMU a temp folder under `out/qemu-tmp/<port>` that is emptied at each start;
  `test_app_compat.py`, `test_app_install.py` (and so `test_pkg_faults.py`) and
  `node_snapshot.py` use it. The other test scripts that start QEMU do not yet.

Run on this change (2026-12-19, ports 5900): xtask unit tests pass (15 ok);
`tools/regress_native.sh`: six parts passed in the chain, the limit checks and redis
failed there on the full disk and passed when run again after it was cleared;
`tools/test_app_install.py` PASS. Not run again: `tools/regress_linux.sh`,
`tools/test_pkg_faults.py`, the Python checks, Node's snapshot build and test groups,
libc-test.

### A file removed while it is open (2026-12-19)

A file unlinked while open stays readable and writable until the last holder of a handle
on it closes or ends, whichever process unlinked it; the name goes at once, the data and
its space when the last holder is gone, also after a kill.

Before, the C library kept a list per process of files it had unlinked while it had them
open, and deleted each at its own last close. That list was one process's: a file the
parent removed and a child still had open was deleted at the store when the parent
closed or ended, and a process killed before its last close left the file there for good.

Now the store does it, and the library's list is gone. The pool already kept a node
deleted while open (`NODE_ZOMBIE`: no names, removed with its last handle, or at the next
mount) but let its handles only read; they now also write and truncate it (`dirty_for`
takes a removed node; by its id alone, without a handle, it stays not there). `unlink`
removes the name and deletes the node at once when no other name has it. casd counts a
node removed while open as its owner's until the last handle closes (`removed_open`),
so the quota and `statvfs` give the space back then and not before; the last close may be
the one casd does itself when procd says a process is gone. The library asks for an open
file's size and times through its handle (`STAT` with `store::HANDLE`), since the node
has no name and no id to ask by. A write to a removed node that the journal replays after
the node is gone is skipped. No change to the store's format, the kernel or procd.

`c-held-check` step: a process writes 8 MiB to a file, forks a child that keeps it open,
removes the file and exits; the name is gone; the child then stats, reads, writes, seeks
and truncates it; the 8 MiB count while it holds it; the child is killed and `statvfs`
shows them back (8 ms in the run recorded).

### The two cases of the open-file limit that had no test (2026-12-19)

- A manifest with `open-files` out of range is refused: unit test
  `tools/xtask/tests/manifest_open_files.rs` (0, 4097, 100000, -1, text and a fraction
  refused with the message; 2048 and 4096 accepted and passed to every component; none
  given, none passed).
- The console session as one workload: the first test showed it did not hold. The serial
  console is the machine and the web terminal is for admins only, and casd exempted both
  classes from every limit, so no console there is had one. `may_open` now applies the
  workload's limit (not the person's) to a workload procd names by a console session
  also for the machine and admins. Test: `c-held-console` (kind `command`, the same
  binary as `c-held-check`): `held-console-a` holds 100 files for 40 s, `held-console-b`
  typed at the same console then opens 924 and gets `EMFILE`. Both are in
  `tools/regress_native.sh`. An ordinary person has no console to type at today, so that
  case cannot be run.

Run on 754ed8a (2026-12-19, ports 5900), after rebuilding everything that links the C
library: the xtask unit tests (`cargo test -p xtask --no-fail-fast`: 16 groups ok, none
failed), `tools/regress_native.sh` (all 8 parts, with the removed-while-open step and
the two console commands in its open-files part), `python-check`, `python-check-sqlite`
and `tools/test_app_install.py` (PASS). The pool's own tests (`cargo test -p
prism-casfs`) passed before the commit. Not run on this head: `regress_linux.sh`,
`test_pkg_faults.py`, the other Python checks, node-areas.

### bun's JavaScriptCore: the abort at shutdown (2026-12-19)

The check program (`out/bun-work/jsc1`, the prebuilt library through the C API)
evaluated its script and then aborted in `JSGlobalContextRelease`. The assertion is
`Heap::relinquishConn`'s "the caller has heap access" (Heap.cpp line 2140), reached from
`VM::~VM` -> `Heap::shutDown` -> `Heap::waitForMembershipChange`. A thread sampling the
heap's state word showed it at 0 from before the release to the abort: with the API lock
held the C API's release path has no heap access in Oven's build, whatever the system
under it. bun does not take that path: it takes heap access itself when it makes its VM
and never destroys the main VM. The check now leaves as bun does, without the release,
and passes with the interpreter and with the JIT (`jsc-check`, `jsc-check-jit`: `sum
5050, 2-4-6, object`, OK). Nothing in PrismOS was changed for it. The calls 157 (`prctl`)
and 25 (`mremap`) it makes answer ENOSYS and it goes on.

### The long suites on 97eb46d, a fork that lost a race with a close, and more calls (2026-12-19)

Run once on 97eb46d (QEMU, 4 CPUs for the two big ones):

| Run | Result | Before |
|---|---|---|
| libc-test | 119 of 129 pass | 115 of 125 |
| Node's tests, all groups | 1,960: 1,827 ok, 87 FAIL, 4 TIMEOUT, 42 skip | 1,790 / 120 / 5 / 44 of 1,959 |
| CPython's suite (`run python-tests`) | stopped after 85 of 561 files, "WORKER BUG" | ran to its end |

libc-test's ten: functional/mntent, pthread_mutex_pi, pthread_robust, socket, strptime,
utime; regression/pthread-robust-detach, raise-race, regex-backref-oob, regexec-backref.

**Why CPython's suite stopped.** Its runner starts each worker process from a thread of
its own, and those threads close pipes. `fork` (also `posix_spawn` and `exec`) listed
the descriptors the child gets and asked procd afterwards; a pipe another thread closed
in between was no longer the caller's, procd refused the start (`procd: 4 could not
fork: pipe 206: not the caller's to hand over`), `fork` answered EINVAL and the runner
gave up. The race is older than the shared file handles; they made the window longer.
Now the start holds a lock (`FORK_GATE` in `user/prism-posix`) for writing from its list
to procd's answer, and `close`, `dup2` and `dup3` hold it for reading, so a descriptor
is closed before the list is made or after the child exists. The forked child gives its
copy of the lock back.

**Calls added** (the next of the list CPython's suite gave; checked by `run
c-held-check`): `getresuid`, `getresgid` (the one id three times); `setuid`, `setgid`,
`setreuid`, `setregid`, `setresuid`, `setresgid` (the program's own id or -1 succeeds
and changes nothing, any other id is EPERM, as for any unprivileged process);
`getpriority` (the program's own: nice 0; another's: ESRCH); `copy_file_range` (between
two store files, at their positions or at given offsets; flags and other kinds of
descriptor EINVAL); `fchmodat2` (the flagged `fchmodat`: a link's own mode is
EOPNOTSUPP, as on Linux). Still ENOSYS: `mremap` (1,519 times in the suite; musl falls
back to allocate and copy), `prctl` (172), `mknod`, `execveat`, `memfd_create`,
`splice`, `clock_settime`, `sched_setaffinity`, `sethostname`, `chroot`, `setpriority`.

Run on that code after a full rebuild (2026-12-19): the xtask unit tests (16 groups ok),
`tools/regress_native.sh`: 7 of 8 parts passed; `c-sock-check` ended in its step "a
connection outlives the killed process that accepted it" without a line saying why. Run
alone five times afterwards it passed five times; the cause of the one failure is not
known. `python-check-handles` OK. CPython's suite ran to its end in 16 min 48 s: 552 of
561 files run, 40,625 tests, **316 files pass, 105 fail, 130 skipped** (315 / 106 / 130
before), and no start was refused. Not run on this code: `regress_linux.sh`,
`test_pkg_faults.py`, `test_app_install.py`, Node's tests, libc-test.

**The `c-sock-check` failure, followed up (2026-12-19).** Caught once more in a loop: the
step "a connected datagram socket keeps its peer when it is passed" — the child took the
socket, sent its four bytes and left with 0, and the parent's `recv` on the bound socket
gave -1 (the first failure's step is not known: only the restarted instance's output was
kept). Counts of whole runs of the check: with the fork gate 2 failures in 41 (the last 32
in a row passed); with the C library of 97eb46d 0 in 12, and 0 in 4 hand-over runs
before; with the gate taken out of dcfd481's code 0 in 12. That does not show the gate
to be the cause, nor clear it: a failure about once in twenty runs would be missed by 28
runs one time in four. The step now prints `recv`'s error and how long it waited, so the
next failure says whether the datagram was lost (5 s) or `recv` was refused. Open.

### Results (each run once in QEMU, ports 5900)

| check | result |
|---|---|
| `run python-check` (arithmetic, json, math, hashes, struct, decimal, re, files, threads, sleep, recursion 500 deep) | OK; `3.15.3 linux cpython` |
| `run python-check-sqlite` | OK; SQLite 3.54.1; 20,000 rows inserted in 17 to 22 ms, an indexed count in 0.5 ms; FTS5 works |
| `run python-check-tls` | OK; OpenSSL 3.5.9; a TLS 1.3 echo over loopback with a test certificate; an untrusted certificate is refused; `hashlib` on OpenSSL |
| `run python-check-web` (`http.server` in a thread, 2,000 requests on one connection) | OK; 6,650 to 6,750 requests a second with a reply sent as one write. With `http.server`'s default (header and body as two small writes, the second waiting on the first's acknowledgement) it was 93 a second |
| `run python-check-install` (pip from the wheel CPython ships, a pure-Python wheel from a local folder) | OK; pip 26.3 exits 0, and a fresh interpreter started with `sys.executable` imports the installed package |
| `run python-check-handles` (open files at the store over a few hundred children) | OK |
| `run python-check-signals` (SIGTERM to 84 children right after their start) | OK, none lost, four runs |
| CPython's own test suite (`run python-tests`: `python -m test -j4 --timeout 120`) | ran to its end in 17 min on 4 CPUs: 552 of 561 test files run, 40,239 tests; **315 files pass, 106 fail, 130 skipped** (45 by the tests' own conditions, the free-threading and gdb sets among them, 9 for resources not allowed); 343 failed tests. Details below |

What ran on the last state of the C library (the commit of this section): the full
rebuild with Node relinked, `run c-sh-check`, `run python-check`, `-handles`,
`-signals`, and `tools/regress_native.sh` (all seven parts pass). One state earlier
(before the second signal fix): the other four Python checks and Node's
child-process group, 110 ok, 5 FAIL, 2 TIMEOUT, 5 skip (`bad-stdio` fails in two runs
of four, unexplained); `posix-serve` failed once in that chain ("answered, but only
after dying and being started again"; the log was overwritten) and passed three times
alone and once more in the last chain. Two states earlier (before both signal fixes):
the xtask unit tests and the whole test suite. Not run: `tools/regress_linux.sh`
(nothing under linuxd links this C library), Node's snapshot build through the
reworked `tools/node_snapshot.py` (its `fetch` ran for CPython only).

### The test suite's failures

Run once, on the build before the signal fix above, with nothing left out
(`run python-tests`, results in the serial log). 28 worker processes ended on a signal
in tests that provoke it (13 SIGSEGV, as `test_faulthandler` and `test_capi` do on
purpose); one worker was killed for its time (`test_lazy_import`). The 106 failing
files were not read one by one. Their groups, by name and by what the log shows:

- **asyncio, concurrent.futures, multiprocessing preload** (20 files): pools of
  processes and their pipes, semaphores and passed descriptors; subprocess transports.
- **Network servers and clients** (`test_socket`, `test_ssl`, `test_httplib`,
  `test_httpservers`, `test_ftplib`, `test_imaplib`, `test_poplib`, `test_smtplib`,
  `test_xmlrpc`, `test_docxmlrpc`, `test_wsgiref`, `test_urllib2_localnet`,
  `test_robotparser`, `test_logging`): not read; the ssl and HTTP checks above pass.
- **Terminals** (`test_pty`, `test_openpty`, `test_termios`, `test_tty`, `test_ioctl`,
  `test_pyrepl`, `test_repl`, `test_pdb`): there are no pseudo-terminals.
- **Files and the process's surroundings** (`test_os`, `test_posix`, `test_shutil`,
  `test_pathlib`, `test_tempfile`, `test_stat`, `test_glob`, `test_tarfile`,
  `test_zipfile`, `test_mailbox`, `test_fcntl`, `test_mmap`, `test_resource`,
  `test_pwd`, `test_signal`, `test_subprocess`, `test_time`, `test_locale`,
  `test_strptime`): users and groups, links, device files, limits, locales, time zones.
- **How this build is laid out** (`test_getpath`, `test_site`, `test_sysconfig`,
  `test_venv`, `test_build_details`, `test_cmd_line`, `test_cmd_line_script`,
  `test_zipapp`, `test_capi`): no build tree, no shared
  library, a read-only library folder, test extension modules not built.

Calls the suite asked for that the C library does not have (each answered ENOSYS, by
musl's name): `mremap` (1,515 times, musl's `realloc` of large blocks and thread
stacks; it falls back to allocate and copy), `prctl` (172), `copy_file_range`,
`linkat`, `setreuid`, `setregid`, `setresuid`, `setresgid`, `setuid`, `setgid`,
`getresgid`, `mknod`, `fchmodat2`, `faccessat2`, `times`, `execveat`, `waitid`,
`fchdir`, `truncate`, `memfd_create`, `splice`, `clock_settime`,
`sched_setaffinity`, `sethostname`, `chroot`, `getpriority`. The six ordinary ones
were added afterwards and are checked by `run c-held-check`: `waitid` (a child that
ended; no WNOWAIT, no pidfd), `truncate`, `fchdir`, `times` (the process's own time;
its children's read 0), `linkat`, `faccessat2` (AT_EACCESS; not the link itself).
The suite was not run again after them.

## PostgreSQL 19.0, natively (2026-12-20, branch `native-apps`)

No kernel change: the kernel table is as it was. Nothing goes through linuxd. procd's
link gained two meanings of existing requests (below). Source row and WinFlexBison's row
are in the table of fetched sources.

### How it is built

PostgreSQL's own build is `configure` and `make` (or meson); none of them runs on the
build PC. `tools/build_postgres.py` does their work with the SDK's compiler, as
`tools/build_python.py` does for CPython:

- **`pg_config.h`**: 252 settings, 118 defined, 64 of them by compile and link probes;
  the rest are fixed answers with their reasons (`FIXED` in the script).
- **Object lists** are read out of the Makefiles (`OBJS`, `SUBDIRS`, their `ifeq`
  blocks). Nothing of a Makefile is executed. 1,105 objects.
- **Generated sources** are made as the Makefiles make them: PostgreSQL's own Perl
  scripts (the perl of Git for Windows, already on the PC) and bison and flex
  (WinFlexBison, which runs only here).
- **Loadable modules.** A PrismOS program is static. What a default installation loads
  at run time (`plpgsql`, `dict_snowball` and the 24 encoding conversions) is linked into
  `postgres`; the loader (`dfmgr.c`) is compiled with `dlopen`, `dlsym`, `dlclose` and
  `dlerror` named to four functions of a generated table (`prism_modules.c`, made from
  `nm`'s list of each module's symbols) that answers for those modules and refuses any
  other. The `.so` files in `/app/lib/postgresql` are empty place holders, because the
  loader looks at a file before it opens it. No other extension can be loaded.
- **Programs**: `postgres` (31 MiB, not stripped), `initdb`, `pg_ctl`, `psql`,
  `pgbench`, each also as `bin-NAME` (what a shell or another of them starts, with its
  caller's rights), and `postgres-app.tar` (share and lib, at `/app`).
- **Built without** SSL, ICU, zlib, lz4, zstd, libxml, readline, NLS and io_uring.
  Semaphores are unnamed POSIX ones in the shared area; the interlock segment is System V;
  the wait set is epoll with the self-pipe (no `signalfd`).

Two edits of PostgreSQL's source, as copies under `out/postgres-work/gen` (`PATCHES` in
the script, each with its reason):

- `miscinit.c`: the data folder's mode is not asked for, as on Windows. The store keeps
  no mode for a folder (every folder reads 0755); who may open it is decided by the
  principal it belongs to, and no other principal reaches a service's home.
- `pqcomm.c`: no `chmod` of the Unix socket's name. A name is not a file here; it is
  known among the linked processes of one principal and to no one else.

Where the folder mode question (with Josh) is answered with a stored mode, the first
edit goes.

### What PostgreSQL needed that was not there

Added to the C library and procd in this work, each with a step in `c-fork-check`
where one is named:

| What | Why PostgreSQL needs it | Done |
|---|---|---|
| Execute permission of `/bin/NAME` | `initdb` and `pg_ctl` look for `postgres` beside themselves and check `access(X_OK)` and the mode; a program in the store is a file of mode 0644 | `access` and `stat` give the execute bits to `/bin/NAME` when a program of that name can be started (`fs.rs`) |
| `/etc/passwd`, `/etc/group` | `getpwuid` for the user's name and home | made up, one line each (`user`, uid and gid 1000, the service's home, `/bin/sh`), beside `resolv.conf` and `hosts` |
| `mkdir -p` to a folder in the home | `initdb` makes every folder of the path; the ones above the home are not the service's to make | `mkdir` of a folder above the home answers EEXIST, and `stat` shows it as a folder (0555) |
| A forked child's epoll instance | The postmaster's children inherit its wait set. Each child's copy was registered at netd for every inherited socket at once, so a child that never waited on it took its turn among the listener's watchers: the postmaster was told of a connection up to 1.9 s late | The copy is registered when the child first uses the instance (`net.rs` `settle`). Step: "a listener in an epoll instance, with four forked children that closed their copies…" (longest wait 1,919 ms before, 5 to 23 ms after) |
| A named listener's readiness is exact | The postmaster calls a blocking `accept` for each report of its wait set. A named listener was reported ready from one accepted connection until an `accept` found nothing (a hint, right for servers that accept until EAGAIN), so the postmaster sat in `accept` and saw nothing else, a TCP connection included | `Listener::pending` asks procd whether a connection waits (`link::UNIX_ACCEPT` with a second word of 1: asked only, nothing taken). Step: "a named listener in an epoll instance is reported once for each connection and not again after the accept" |
| `shm_nattch` is exact | A starting postmaster reads from the interlock segment's attach count whether processes of a killed one still live, and refuses to start if they seem to. The count was kept in the segment's first page by `shmat` and `shmdt` alone, so a process that was killed while attached stayed counted | procd counts attachments by process (`link::SEG_TAKE` with a second word: 1 attaches, 2 detaches; the reply's second word is the count); a forked child is counted as its parent, and a process's count goes when it ends or becomes another program. Step: "System V: shm_nattch counts this process, a forked child, the child killed, a second attachment and none" |

Left out by the configuration, where PostgreSQL has another way: `preadv` and `pwritev`
(its own loop over `pread` and `pwrite`), `posix_fadvise`, `sync_file_range`, `syncfs`,
`ppoll`, `signalfd` (the self-pipe), `prctl`, `personality`, `setproctitle`.

Seen at run time and not done:

- `mremap` (call 25) answers ENOSYS, said once on the console for each process that asks.
  musl's `realloc` then allocates and copies. (Added 2026-12-21: "Power cuts, the
  folder's `fsync`, and four calls".)
- No time zone data: `zic` is not built or run, so only UTC and offsets work (the log
  says so once at start). (Done 2026-12-21: "Time zone data for native programs".)
- `initdb` runs the command `locale -a`, which is not there: a warning, and the cluster
  is made with the locale it was given (C).
- busybox's `sh` keeps its script on descriptor 10, which a forked child cannot be
  handed: the C library says so at each fork of the shell. Harmless (the child does not
  read the script), noisy.
- `munmap` of memory that `shmat` gave is not taken off procd's count (`shmdt` is).
- A System V segment whose key was removed stays until the workload's tree ends, as
  before: one page and its head for each start after a kill.

Not tried: parallel query (dynamic shared memory), replication, `pg_dump` and the other
client programs, extensions, more than one database cluster in a workload, a data folder
larger than the check's.

### What `fsync` on the store guarantees (as read in the code on 2026-12-20; tested by power cuts since: next section)

- `fsync` and `fdatasync` of a file are one request to the store (`store::FSYNC`,
  `Pool::fsync` in `crates/prism-casfs/src/pool.rs`), which is `Pool::durable`: everything
  written to the pool so far, by anyone, is on the device when it answers: this file's
  bytes, its name, and every other change before it (other files, renames, removals).
  It goes through the intent log when what is pending fits (4 MiB), which writes the
  log's blocks and flushes the device (`IntentLog::persist` ends in `dev.flush()`), and
  otherwise through a commit (tree pages, bitmap, then the other superblock, so a crash
  leaves the previous generation whole).
- So an `fsync` here is at least what PostgreSQL asks of one, and more: it cannot be
  cheaper than a flush of the whole pool's pending changes.
- (Until 2026-12-21; a folder's `fsync` is real now, see the next section.)
  `fsync` of a folder answers 0 without a request. A new name or a rename is durable
  with the next `fsync` of any file (PostgreSQL's `durable_rename` does one on the file
  right after the rename), a replace of an existing name at once (the store's own rule),
  and anything else at the next commit: 250 ms after the last change, or 5 s at most. A
  removal followed only by the folder's `fsync` (`durable_unlink`) can therefore come
  back after a power cut inside that time.
- Closing a written file is a durability point too (`Pool::close`).
- `O_DSYNC` and `wal_sync_method = open_datasync` were not looked at; the default on this
  build is `fdatasync`.
- What was run: `kill -9` of the postmaster and of a backend (the process dies, the
  store does not). What was not run: stopping QEMU hard between a commit and a restart.
  That is the test that would show the guarantee, and it is the next thing to add.

### Results (each run once in QEMU, ports 5900, WHPX)

| Check | Result |
|---|---|
| `run pg-check` (`ports/postgres/check/pg-check.sh`, one boot) | `pg-check: OK`: initdb; start; `psql` over the Unix socket (`PostgreSQL 19.0 on x86_64-prismos`) and over TCP 127.0.0.1:5432; a table of 1,000 rows, plpgsql, text search with the snowball dictionary, a conversion to LATIN1; `pgbench -i -s 1` and `pgbench -c 4 -j 2 -T 10`: 5,052 transactions, none failed, 506 a second, 7.9 ms average (2 CPUs, WHPX, a debug build of the system); `kill -9` of a backend: the postmaster ends the others, recovers and answers again within the first second; `kill -9` of the postmaster: `pg_ctl start` again, automatic recovery, the row committed just before the kill is there; `pg_ctl stop -m fast` |
| `run c-fork-check` with the three new steps | fork OK |
| `cargo test -p xtask --no-fail-fast` | all pass |
| `tools/regress_native.sh` | every part rc=0 |
| `tools/regress_linux.sh` | 11 of 13 parts pass; `stress` and `node-bun` fail as before |

pgbench's rate is a number from one short run on a debug build, for the order of
magnitude only; nothing was compared against it.

## Power cuts, the folder's `fsync`, and four calls (2026-12-21, branch `native-apps`)

No kernel change: the kernel table is as it was. Nothing goes through linuxd except
linuxd's own `posix_fadvise`. procd is not changed by this section.

### The power-cut test (`tools/test_power_cut.py`)

A cut is: the machine runs on a disk of its own, a program writes and says each thing on
the console when the call that makes it durable has returned, QEMU's process is killed at
a random moment (0.5 to 12 s after the first thing said), and the next start, on what the
disk holds, must show everything that was said.

Killing QEMU alone is not a power cut: what the guest wrote without a flush is in the
host's file and survives. So the disk is watched. QEMU's `blklogwrites` driver logs every
write and every flush the guest sends, and after the kill the writes that came after the
last flush are taken out of the disk again: all of them on even cuts, a random half on
odd ones (a real disk may have kept any of them). A program that was told "durable"
before the flush reached the device loses it here. Every cut starts from the same settled
disk (the image after one start and a clean restart).

Three writers:

| `test_power_cut.py …` | Writer | What it says | What must be there after the cut |
|---|---|---|---|
| `files` | `run cut-check` (`ports/cut/cut-check.c`) | `A i`: record i (512 bytes with a sum) appended, `fsync` of the file. `B i`: file r-i written and fsynced under another name, renamed, `fsync` of the file again (PostgreSQL's `durable_rename` without the folder). `C i`: r-(i-1) removed, `fsync` of the folder | records 1..A whole and good; r-B or a later one, good; no r-j with j < C |
| `folder` | `run cut-folder` (the same program) | `D i`: empty file d-i created, `fsync` of the folder. `E i`: renamed to e-i, `fsync` of the folder. No file is written, fsynced or removed | every e-1..e-E; d-D if said after that; no d- file of before E |
| `postgres` | `run pg-cut` (`pg-check.sh`, stage `cut`) | `committed i` when `insert into cut values (i, …)` has returned through `psql` | PostgreSQL starts, recovers, and has rows 1..i with none missing |

What the store does by itself, found while making the `folder` writer show anything: a
removal is durable when `unlink` returns, with everything before it (`Pool::delete` ends
in `durable`); so is a rename that replaces a name, a tag or attribute change, and the
close of a written file. A creation and a plain rename are not: they wait for the next
of those, an `fsync`, or the store's own commit (250 ms after the last change, 5 s at
most). The first `folder` writer removed a file each turn and passed on the old system
for that reason; the one above does none of those things between two `fsync`s.

Two mistakes of the test itself, corrected before any result below: writing the old
sectors back with `qemu-io -s` damaged them (on Windows it reads its pattern file as
text), which looked like a lost record twice; the disk of a cut is a raw file patched by
the tool now. And the first check of the removals allowed one file too many.

### The folder's `fsync`, `sync`, `syncfs`

`fsync` and `fdatasync` of a folder of the store now ask the store (`store::FSYNC` with
no file: `Pool::durable`, as linuxd's `fsync` of a folder has done since 2026-11-14), so
every creation, rename and removal so far is durable when they return. `sync` and
`syncfs` do the same (they were ENOSYS). A folder of the program's own archive, and a
program without a store, have nothing to make durable and answer 0 without a request.

### Results of the cuts (each cut run once, QEMU, WHPX, ports 5900)

| Run | System | Result |
|---|---|---|
| `files`, 20 cuts | before this section's change | 20 of 20: every record and renamed file said durable is there (13 cuts with an unflushed write taken out, 7 with none pending) |
| `folder`, 3 cuts | before | 0 of 3: 305, 413 and 1,099 renames that the folder's `fsync` had acknowledged are gone (the last ones before the cut; the store had last committed by itself seconds earlier) |
| `folder`, 20 cuts | after | 20 of 20: every creation and rename said durable is there (11 cuts with unflushed writes taken out) |
| `postgres`, 20 cuts | after | 20 of 20: PostgreSQL starts, recovers once and has every committed row with none missing (1,367 commits acknowledged in all, 13 to 186 a cut; 9 cuts with an unflushed write taken out) |

Not covered: a cut during the store's own commit of more than 4 MiB (these writers stay
in the intent log), a device that lies about its flush, two disks (data and metadata
apart), linuxd's programs (SQLite and redis under the Linux layer use the same store
calls; no cut was run for them), and torn sectors (a write is taken out whole or kept
whole).

### `posix_fadvise`, `mremap`, `prctl` for native programs; `posix_fadvise` under linuxd

| Call | What it does now | What it refuses |
|---|---|---|
| `posix_fadvise` (native, and linuxd's) | The six kinds of advice for an open file are accepted and change nothing: nothing here reads ahead or keeps pages on advice, and Linux may ignore each kind too | an unknown kind or a negative length: EINVAL; a pipe or socket: ESPIPE (linuxd: a pipe); no descriptor: EBADF |
| `mremap` (native) | Private anonymous memory: shrinks in place; grows in place when the addresses after it are free; otherwise, with MREMAP_MAYMOVE, moves to new addresses with the old bytes copied. The arena's pages belong to their addresses, so a move is a copy and touches every old page | shared memory, a file's mapping (the private copy of one too: growing it would show zeros where Linux shows more of the file), a library's pages, MREMAP_FIXED, MREMAP_DONTUNMAP, an old length of 0: EINVAL; addresses not mapped, or mapped with two kinds of access: EFAULT; no room and not allowed to move, or more than the budget: ENOMEM |
| `prctl` (native) | PR_SET_NAME and PR_GET_NAME: a thread's name, 15 bytes, the program's name until it sets one, a new thread starts with its maker's (`pthread_setname_np` of oneself). PR_SET_DUMPABLE and PR_GET_DUMPABLE: the word is kept; nothing here writes a core file or attaches to a process whatever it says | every other kind: EINVAL, said once on the console for each kind (PR_SET_PDEATHSIG among them: a parent's death is not signalled, so it is not accepted) |

The native calls are in the C library's layer (`user/prism-posix`: `mm.rs` `remap`,
`thread.rs` `prctl`, `fs.rs`); musl's `realloc` of a large block now uses `mremap`
instead of allocate, copy and free. Steps in `c-posix-check` (`advice_calls`): one for
each row, the refusals included, and a `realloc` of 1 MiB to 64 MiB.

Not done: naming another thread (`pthread_setname_np` of another thread
writes `/proc/self/task/<tid>/comm`, which is not there), `PR_SET_NO_NEW_PRIVS`,
`PR_SET_PDEATHSIG`, `PR_SET_TIMERSLACK`.

### Time zone data for native programs (2026-12-21)

No kernel change. procd's link gained one request, `link::ZONES_OPEN` (38): the one
installed file `zoneinfo.tar`, in a frame nobody can write, the same frame for every
asker. The request names nothing, so it gives this file and no other, to any native
program that runs under procd (the data is public and the same for all). Nothing goes
through linuxd; its programs carry their own zone files in their root archives as before.

- The data: the IANA database as PostgreSQL's source carries it
  (`src/timezone/data/tzdata.zi`, version 2026f; the tarball is the one already recorded
  and verified for PostgreSQL). Nothing new was downloaded.
- The compiler: PostgreSQL's `zic`, built with the SDK by `tools/build_postgres.py`. The
  build PC has no C compiler of its own, so `zic` runs on PrismOS: `tools/build_tzdata.py`
  starts QEMU once, `run tz-build` (`ports/tzdata/tz-build.c`) runs
  `zic -d $HOME/zoneinfo /app/tz/tzdata.zi` and prints every compiled file on the console
  as hex, each line with a sum and the whole with a count and a sum, three times over
  (other programs write on the console too: in one pass 9 of 5,953 lines were cut in two
  by them). The tool takes each line from a pass where it is whole, checks the sums and
  that every file is a TZif file, and writes `out/tzdata/zoneinfo.tar` (598 zones,
  345,682 bytes of zone files, an archive of 839,680 bytes; names sorted, no times, so
  the same input gives the same archive) and a copy in `out/sdk-programs`, from where
  `cargo xtask probe-boot` puts it on its volumes.
- Where a program sees it: `/usr/share/zoneinfo` (`link::ZONES_ROOT`), read-only, served
  by the C library from the mapped archive like a program's own `/app`
  (`user/prism-posix/src/app.rs`): `open`, `stat`, `access` and folder listings; nothing
  leaves the process after the first request. Without the file the folder is not there
  and everything is UTC, as before.
- A file of a read-only archive (this one, or `/app`) can now be mapped (`mmap`, shared
  or private, for reading; private for writing): musl's `localtime` maps a zone file
  shared, and such a mapping was ENODEV. Nobody can change the file, so both kinds are
  the program's own copy of the bytes. A shared mapping for writing is EACCES.
- Who uses it: musl (`TZ=Europe/Berlin`), CPython's `zoneinfo` (the build's `TZPATH` is
  this folder) and its `time` module, and PostgreSQL, which is now built as with
  `--with-system-tzdata=/usr/share/zoneinfo` and installs no zone files of its own.
- The package: a row `tzdata` in `crates/prism-install/src/packages.rs`, a repository
  entry like `posix-tools`. `cargo xtask publish` does not yet publish any program or
  file built outside `cargo xtask build` (`posix-tools`, Python, PostgreSQL, this), so
  on a node the file comes with a test volume only until that is done for all of them.

Limits: one version of the data for the whole machine; no leap-second files (`right/`);
`/etc/localtime` is not there, so a program without `TZ` runs in UTC; `time.strftime('%Z')`
in Python prints nothing for a local time (musl prints a zone name only from its own
table, and CPython hands it a copy; `tm_zone` and `zoneinfo` are right).

### What was run (2026-12-21, QEMU with WHPX, ports 5900)

- `run c-held-check` (the mode of `user/c-posix-check` that holds the new steps): all
  pass. `posix_fadvise`: six kinds accepted, an unknown kind and a negative length EINVAL,
  a pipe ESPIPE, no descriptor EBADF. `mremap`: grows in place, shrinks in place, ENOMEM
  with no room when it may not move, moves with its bytes when it may; shared memory, a
  file's mapping and `MREMAP_FIXED` are EINVAL, unmapped addresses EFAULT; `realloc` of
  1 MiB to 64 MiB keeps its bytes. `prctl`: a thread's name (15 bytes kept, a new thread
  starts with its maker's), the dumpable word, an unknown kind EINVAL and said once on
  the console. `fsync` and `fdatasync` of a folder, `syncfs`, `sync`. Time zones by name
  (Berlin in summer and winter, New York, Kolkata), a zone file listed, read, mapped
  shared and private, refused for writing.
- `run pg-check`: OK, with a new stage for time zones (598 names in
  `pg_timezone_names`, two conversions, a session in Asia/Tokyo). `run python-check`: OK
  with `zoneinfo` (Sydney, Berlin, Los Angeles), 598 names, `TZ=Asia/Tokyo`.
- `cargo test -p prism-install`, `-p prism-casfs`, `-p xtask --no-fail-fast`: all pass.
- `tools/regress_native.sh`: every step passes but the socket step, once: its first
  instance ended and the second stopped at "a connection outlives the killed process
  that accepted it" (log `out/r43/sockets-fail-1.txt`, the tail only). Run alone three
  times after that it passed three times. Not the datagram step. Open: not explained.
- `tools/regress_linux.sh`: passes but the two steps that failed in the runs before
  these changes too: `stress` (framepipe: one wake-up waited 541 ms, limit 200) and
  `node-bun` (bun says the CPU lacks SSE4.2 under WHPX; the Node cases pass).
- `posix_fadvise` under linuxd (`SYS_FADVISE64`, the same answers as natively): compiled
  and in the image; no program in the Linux set was refused the call. The program that
  showed the gap is the trial's redis 8 (`real-redis`), whose save is in the longer trial.

## nginx, natively (2026-12-21, branch `native-apps`)

nginx 1.30.9 as a native program on the C library: `python tools/build_nginx.py`, then
`run nginx-native` (the stock configuration in its archive) or, from a program of an app,
`nginx -c FILE` (`bin-nginx`: started with its caller's app folder and rights). Master and
worker processes, epoll, the rewrite module on PCRE2 10.50 (8-bit, no JIT), gzip on the
zlib in Node's tree, SSL on the OpenSSL in Node's tree, plus realip, gzip_static and
stub_status. Package row `nginx-native`.

Sources fetched (rule of 2026-12-19; each in its own folder under `out\dl`):

| What | From | Bytes | SHA-256 | How it was verified |
|---|---|---|---|---|
| nginx-1.30.9.tar.gz | https://nginx.org/download/nginx-1.30.9.tar.gz | 1,335,461 | ac9d2bdee6da1f98e12eedf25775048dab2ca2253a4979f54f0402eaaf414039 | its detached `.asc`: good signature of Roman Arutyunyan, key 4338 7825 DDB1 BB97 EC36 BA5D 007C 8D7C 15D8 7369, keys from https://nginx.org/keys/ |
| pcre2-10.50.tar.bz2 | https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.50/pcre2-10.50.tar.bz2 | 2,570,952 | 7fab184d17d8f24f52deb4eb3782af7484541913cbc75295c5d292b1cf9e1a1d | the digest GitHub's release API publishes for the asset. Its `.sig` could not be checked: no public key for the signing key was at hand. |

nginx's `configure` is a script that compiles and runs probes on the build machine; it
is not run. The build tool writes what it would write (`ngx_auto_config.h`,
`ngx_auto_headers.h`, `ngx_modules.c`) and refuses to build when a compiled file defines
a module the list does not have. Three places of nginx's source are changed, in copies
under `out\nginx-work` (table `PATCHES` in the tool):

- A listener on an IPv6 address is left out with a notice when the system has no IPv6
  (`listen [::]:80;` beside `listen 80;` in a site file written for Linux), instead of
  ending the start. A worker and the close at its end pass a listener with no socket.
- The master does not ask for SIGIO on its end of a worker's channel (FIOASYNC,
  F_SETOWN). nginx does nothing on SIGIO, and PrismOS sends none: left out, not answered
  with a success.

What the C layer lacked, found by this port (each with a step in `c-posix-check`):

| Call | Now |
|---|---|
| `sendfile` into a socket or a pipe | Was EINVAL (file to file only). Now read in pieces and written as `write` would: a socket that does not block takes a part; the offset, or the file's own position, moves by what went. |
| `recv(MSG_PEEK)` on a connection | Took the bytes (nginx looks at the first byte of a TLS connection: the handshake then failed with "wrong version number"). netd's `TCP_RECV` has a look-only flag (data[2]); no other netd change. |
| `recv`/`send` with MSG_DONTWAIT | Was honoured in `recvmsg`/`sendmsg` only. |
| Edge-triggered epoll | A socket emptied by a short read (or filled by a send) and ready again before the next wait was not reported: netd's view went away and came back between two takes, and "still readable" was no edge. nginx reads once, takes a short count as empty, and waits: large files and proxied answers stalled now and then. A receive that emptied the socket and a send that filled it now tell the instance. Programs that poll level-triggered (Node, Python, PostgreSQL) never used this path. |
| `/dev/urandom` across fork and spawn | The child did not have it (a TLS library keeps one open). |
| An archive file (`/app`, time zones) across fork and spawn | The child did not have it: `wc -l < /app/file` in the shell read nothing. The child now finds the file by its number in its own mapping of the archive; the position is its own from then on (not shared with the parent, unlike a store file). |

The check (`run nginx-check`, driven by `python tools/test_nginx_native.py`; QEMU, WHPX,
2 CPUs; all 9 steps pass on the tree after fc70eda):

| Step | What is asked |
|---|---|
| static files | index, a folder's index, 2 MiB compared byte for byte, a range (206), HEAD, If-Modified-Since (304), 404 |
| return and rewrite | `return 301` with Location, `return 418` with a body, a regex location with a numbered and a named capture, `rewrite ... last` |
| gzip | 262,890 bytes of text arrive as 10,483 with `Vary`, whole without the request header; a location with `gzip off` is not packed |
| proxy_pass | to a backend on 127.0.0.1: its header, Host and X-Forwarded-For passed on, 3,000,000 bytes through; a WebSocket upgrade: text and 59,904 binary bytes echoed, ping and pong, close |
| TLS | TLS 1.3 (TLS_AES_256_GCM_SHA384) with Node's test certificate; 2 MiB byte for byte |
| stub_status | the counters page |
| reload | SIGHUP to the master: the new configuration answers 0.15 s later, no request failed meanwhile, both workers replaced, a connection open across it kept its answer |
| a worker killed | SIGKILL to a worker: the master logs it and starts another, which answers 0.12 s later; the other worker answers meanwhile |
| the guests' site files | the files nginx has on the lostintime and bricktag guests load with only the root folder and the port changed (2 of 16 and 3 of 30 lines) and serve; bricktag's `/ws` location upgrades through to the backend. The files come from `..\app-compat-inputs`, are packed under `out\` only, and are not in the repository. |

Requests a second from the build PC through QEMU's forwarded port (10 s each, keep-alive,
one run; the Linux layer's nginx is Alpine's 1.26.3 serving a store file of the same
size; a run before the last C-layer change, which touches neither path):

| | 1 connection | 16 connections |
|---|---|---|
| native, 78-byte page | 900 (median 0.35 ms) | 5,195 (median 2.9 ms) |
| Linux layer, 77-byte page | 1,065 (median 0.90 ms) | 502 (median 27.9 ms) |
| native, 2 MiB file | 44 (92 MiB/s) | 55 (115 MiB/s) |

The single-connection figures are bounded by the test client and the forwarded port more
than by either server. The 2 MiB file was not measured on the Linux layer (its nginx
serves the store's `/www`, which the console can fill with text only).

Not done: IPv6 listeners (PrismOS has none), `aio`, `reuseport`, dynamic modules, the
mail and stream modules, nginx's own test suite.

## What a hostile native program can reach through this work (2026-12-22, branch `native-sec-4`)

A program here is hostile code with a manifest an owner installed: it talks to procd,
the store and netd itself, past the C library, with whatever its manifest gave it. The
rows are the pieces this work added; "check" is what bounds the piece in the code as it
is at this branch's head. The first six rows answer security review 4
(`docs/audits/2026-12-22-security-review-4.md` on branch `sec-review-4`); each has a step
in `run posix-hostile`, `posix-hostile-handles`, `posix-hostile-fork`, `posix-hostile-locks` or `posix-hostile-offer`
(`user/posix-check/src/hostile.rs`, a step of `tools/regress_native.sh`), run in QEMU.
The rest were read, not attacked.

| Piece | What a program can ask | Check that bounds it | Left open |
| --- | --- | --- | --- |
| SysV semaphore sets (procd `SEG_MAKE` with `SEG_SEM`) | procd maps the set's page and writes it at a process's end | The object must be one frame of one page (review 4, H4); anonymous memory is refused, `EINVAL`. Plain shared memory stays anonymous memory and procd never maps it. 256 segments a tree (`SEG_MAX`), 4,096 attaches a segment | The security thread's part (the pipe's kind check, the fork snapshot) is theirs and not in this branch |
| A set's lock word at a process's end (`sem_undo`) | Leave sets locked so procd waits with its locks held | 64 yields for all sets of the tree together, then the sets are taken as abandoned and procd says so (M11) | Up to 64 yields per exit remain |
| Pipes, shared mappings, descriptors in flight, named sockets (procd) | Have procd keep a capability and a mapping per request | 4,096 pipes and 4,096 mappings a process, 256 descriptors in flight a pipe, 256 named sockets a principal (M1) | The bounds are per process or per pipe: a tree at its process limit multiplies them. A budget per principal over all of these would be the full answer |
| Sockets across `exec` (`NET_OFFER` then `EXEC`) | Name any socket number and have procd tell netd the new program holds it | `exec_first` hands sockets on only from a caller with `net` or an interface, as `spawn` and `fork` did (M2). netd adds a hold and never takes a maker from a hold request; 1,024 holds a socket | A program that does have `net` on the node's address can still name another program's socket there: that is review 4's H3 (no owner check in netd), not fixed here |
| Store handles: who holds one (`OPEN`, `CLOSE`, `LEND`, `JOIN`, `WATCH`) | Name any process, or none, as the holder, so that no limit counts the handle and no process's end releases it; close or join a handle in another process's name | A process procd named for another principal is refused everywhere (`own_process`, EINVAL, a line printed eight times and then at each doubling). A process named before its first thread runs is the caller's own. `CLOSE`, `LEND`, `JOIN` and `WATCH` take the caller's own processes only. The node-wide linuxd (`linux-instance=0`), which opens a program's files as that principal with its own process as holder, is named to the store by procd for each principal it serves (`store::AGENT`). A write or truncate through a handle asks the file's rules again (`still_writable`). `run posix-hostile-handles` | **Interim, given up until the store has an endpoint of its own for requests from other nodes:** an `OPEN` naming a process this store does not know is taken and *held by nobody*. It has to be: a program opening a file on another node names its pid on its own node, and the store there cannot tell that request from a local one (fabricd delivers it with the caller's badge on the same endpoint). So a program here can again open handles that outlive it. They count against its principal's 4,096 (ENFILE past that), are in no workload's count, and only their close releases them; casd prints a limited line when it takes one and one when a principal's count reaches 3,072. A `WATCH` from another node naming its pid there is refused (it was not before this branch). A principal with a Linux program under the node-wide linuxd can name that linuxd as a holder from a native program too. |
| Write-execute memory in the shell tools (`bin-NAME`) | `run bin-sh` on its own had `net`, `store`, `spawn` and write-execute | A tool's manifest says `rights = "caller"`: it holds the inheritable rights of the program that starts it and is not started on its own (M12) | None found |
| The write-execute grant (`jit = "write-execute"`, kernel table K9) | Memory writable and executable at once, in any program whose manifest asks | Asked of the policy since the owner's decision of 2026-12-22: `service:jit-wx` is closed by default in authd, and procd refuses to start a program that asks for it for a principal no rule names (`policy allow use service:jit-wx to svc:NAME`). The machine and admins are not asked, as for every service; a child has it only from a parent that holds it. `jit = true` (strict W^X) stays the manifest's alone. `run posix-jit-wx-svc` shows the refusal and, after the rule, the start | A program run by an admin at the console is not asked |
| `fork` (procd `FORK`) | A copy of the caller: its memory, pipes, files, sockets | The child is the caller's principal with the caller's services, never more (`child_services`); the pipes handed over must be the caller's; the store shares only handles the parent holds (`SHARE` from procd) | The copy is charged to the tree's memory; the process limit is the principal's The snapshot is memory of the parent's that it can withhold or give back: procd reads none of it. The table comes once more in a frame, which procd checks and reads (`run posix-hostile-fork`) |
| `exec` (procd `EXEC`) | Become another program | A workload's first process: only the program its manifest names (`exec = "NAME"`), of an installed package. A child process: what `spawn` would start for it (a program its principal may run, the policy asked for any program but its own), with a child's rights: those its own manifest lists and the caller holds | None found |
| Signals (`KILL`, `SIGNAL`) | End or signal a process | Only processes of the caller's tree (`reached_by`, `tree_of`); a detached child stays in its workload's tree | None found |
| Store watches (casd `WATCH`) | Take watches and never read them | 1,024 a principal, 8,192 in all; a queue holds 64 notices and 4,096 bytes, a principal 256 KiB, all 4 MiB; a full queue drops and says so. The path must be one the caller may see; guests may not watch | None found (review of 2026-12-05, finding C1, has the test `posix-check watch-abuse`) |
| Open files (casd) | Hold handles | A limit per workload (`open-files`) and 4,096 a person over all workloads; an ended process's handles close | See the row on holders |
| The interface's own address (netd `to_itself`) | A workload connects to its own address | The frame is turned round inside that interface only; it reaches no other interface | None found |
| `MSG_PEEK`, a listener's turn among forked workers | Read without taking; share a listener | Both act on a socket the caller holds on its own interface | On the node's address "holds" is not checked: H3 |
| `FaultLast` (kernel, K10) | Name code the kernel sends a thread to when its fault cannot be handed over | The address must be in the program's own half of memory; a fault in that code ends the thread; the kernel jumps, it maps nothing | None found |

Open under M3 (to be recorded in the review's file when that is in master; it is not at
306455b): the store needs an endpoint that only fabricd delivers to, so that it knows a
request comes from another node, takes its handle with no local holder by rule and not by
default, and releases it when the fabric says the other side is gone. Then an unknown
holder in a local request can be refused again. A two-node QEMU test comes first; there
is none today (`tools/test_cluster_setup.py` boots one node).

What this means for use: until H3 is fixed, native PostgreSQL and other new services
belong on a workload interface (`network = "dhcp"`), which is how `pg-check`, the nginx
check and the five-app trial run. None of them listens on the node's address.

## bun's native build: where it stands (2026-12-20)

- bun's own configure (`scripts/build.ts --configure-only`, profile release, os linux,
  abi musl, cache and build folders inside the worktree) passes: 23 dependencies, 228
  generated sources, 1,192 objects. Nothing is compiled yet.
- nasm is not fetched: nasm.us publishes no hash or signature for its releases, so the
  download rule cannot be met. The one user is libjpeg-turbo's SIMD; the scratch copy of
  bun's build description leaves that out when there is no nasm (plain C is used).
- The generate step needs `bun install` of 155 npm packages named in bun's three lock
  files (43, 1 and 111; registry.npmjs.org, each with a SHA-512 in the lock file,
  `esbuild.exe` among them). Not approved yet, asked; nothing was installed.
- The configure picked the PC's installed bun 1.3.3 for those rules; before any build it
  has to be pointed at the approved bun 1.4.5 under `out\dl`.
- Alpine's libstdc++ packages are fetched and verified, not unpacked.

### The install stage (2026-12-21)

Josh's yes of 2026-12-21 covers `bun install` of the packages in bun's three lock files.

- Run by the approved bun 1.4.5 (`out\tools\bun`), with `--frozen-lockfile
  --ignore-scripts`, registry.npmjs.org, the cache in `out\bun-work\install-cache`: the
  tree's root, `packages/bun-error` and `src/node-fallbacks`, exit 0 each, 20 + 1 + 103 =
  124 packages placed (the rest of the 155 are for other platforms). No lock file names
  anything outside the npm registry and no package file of the three has an install
  script. bun checks each archive against the lock file's SHA-512.
- The build's home folder is `out\bun-work\home` (`USERPROFILE`, `HOME`): bun's
  configure looks for a bun under the user's home first, and found the PC's 1.3.3. With
  the empty home it takes the one on `PATH`, the approved one.
- Configured without LTO (`--lto=off`): the WebKit build that was verified is the plain
  musl one (`bun-webkit-linux-amd64-musl.tar.gz`), and with LTO the build asks for the
  `-lto` archive, another file. Same WebKit commit (d6375c72).
- Nothing is fetched by the build's own fetch steps: 18 libraries by `--local-deps` from
  `out\dl\bun-deps`, and lolhtml, rust-argon2 (bun's two patches applied), WebKit and
  the Node 26.3.0 headers placed from the verified copies with the mark bun's fetch
  leaves (`.ref`: SHA-256 of commit and patches, 16 hex digits; `.identity`), by
  `out\bun-work\seed.py`. The four steps then say "up to date".
- **A fetch that was not intended:** regenerating the build file runs bun's "rust plan"
  step, which ran cargo, and cargo downloaded 23 crates from crates.io (8,042,751 bytes)
  into `out\dl\bun-crates\cargo-home`. Checked afterwards: each one's SHA-256 is the
  checksum in a lock file of verified source. 17 are the Rust standard library's own
  (`library\Cargo.lock` of the toolchain's rust-src: addr2line 0.27.1, adler2 2.0.1, cc
  1.4.3, find-msvc-tools 0.1.11, getopts 0.2.24, gimli 0.34.0, hashbrown 0.17.1, libc
  0.2.189, memchr 2.8.3, miniz_oxide 0.9.1, object 0.39.1, rand 0.9.5, rand_core 0.9.5,
  rand_xorshift 0.4.0, rustc-demangle 0.1.28, rustc-literal-escaper 0.0.8, shlex 2.0.1);
  6 are in bun's `Cargo.lock`, for build scripts on Windows (winapi-util 0.1.11,
  windows-link 0.2.1, windows-sys 0.59.0 and 0.61.2, windows-targets 0.52.6,
  windows_x86_64_msvc 0.52.6). Nothing was compiled from them; reported and asked.
  `CARGO_NET_OFFLINE=true` is set for every later step (`out\bun-work\env.sh`).
- Generate, compile and link: not started.

## Where the work stands (2026-11-30, third session)

The order of work changed on 2026-11-29: what lets other programs be cross compiled to
native comes before the Node-specific work. The list, with its state:

1. **Housekeeping: done.** The regression set at f02d094 is written up above. The LLVM
   23.1.6 source (`out/llvm-src-download/llvm-project-23.1.6.src.tar.xz`) is verified:
   SHA-256 d3b86ab29cfb4445a6652e5c2642ccc75e04e38084dde3701d323320f35a31da, the digest
   the release llvmorg-23.1.6 publishes, and `gh attestation verify --repo
   llvm/llvm-project` names the release workflow at that tag. Not unpacked yet.
2. **SDK: done, the proof with third-party programs too (2026-12-04, section above).**
   As it stood on 2026-11-30: `cargo xtask sdk`,
   `docs/native-sdk.md`, `tools/prism-cc`, `tools/sdk`. Tested with the SDK's own CMake
   project and a pkg-config consumer in QEMU. Open: building zlib and lua with their own
   build systems. Neither source is on the build PC, and the PC has no GNU make (CMake
   and Ninja come with Visual Studio); the owner was asked for the three downloads.
3. **Process spawn: done** (section "Processes"). `run c-spawn-check`, 10 steps.
4. **POSIX signals: done** (section "Signals"), with one kernel addition (K7,
   `ThreadInterrupt`): handlers interrupt busy threads and threads asleep on C-library
   locks.
5. **libc-test subset: done** (section "libc-test"): 119 tests built, 110 pass; the
   other 9 are listed with their reasons, the 25 left out too.
6. **C++ runtime: done** (section "The C++ runtime"): compiler-rt builtins, libunwind,
   libc++abi, libc++; `run sdk-cxx-check` and `run sdk-rt-check`.
7. **netd with 1,000 sockets: done** (section "netd beside 1,000 sockets"): 3,004 to
   8,454 requests a second beside 500 idle connections. Open: every network is polled
   on every poll.

8. **The remaining POSIX pieces: done, sockets across `posix_spawn` included** (section
   "The remaining POSIX pieces"): file times, `statfs`, socket timeouts, file locks,
   files across spawn, shared file mappings, named semaphores, AF_UNIX names, thread
   cancellation. `run c-posix-check` and `run c-posix-solo solo`. No kernel, netd or casd
   change; procd's link gained locks, shared mappings and socket names, each by
   principal. TCP sockets across spawn: a child on its parent's interface, and holders of
   a connection at netd (`run c-sock-check`).
0. **Linux-side regression of this branch's kernel and netd changes: run on 2026-11-30**
   (`sh tools/regress_linux.sh`, results in `out/regress-linux`; `out/native-python` was
   copied from another worktree's `out`, where four copies are identical). Passed:
   `test_linux_loader.py --python` (with `signal-async`), redis, site, nginx, ose, bricktag,
   cloudreve, node-serve, the Node probes but for the three known feature steps, and
   bun and bun-serve when QEMU is given a CPU with SSE4.2 (`PRISM_TEST_QEMU_ARGS="-cpu
   max"`; without it bun refuses to start, which is bun's own check). Of
   `--stress`: framepipe, timers, mixed (its known deadline note), busytimers, netready,
   sockpipe, epollchurn, sigparked, loopsend, relay and sendrate pass; notify passed on
   its second run (the first timed out in the boot, before the case began); exitbusy
   fails (a fork of 13,299 pages took 747 ms against its limit of 100 ms), which the
   forked-memory proposal lists as failing on the base too; it was not run against a
   master build here. The cases the suite runs after exitbusy other than those four
   (steal, futexstorm, memlife and the rest) were not run.

What comes next, in the order given on 2026-11-30:

10b. **Files, native against linuxd: measured** (section "Files: native against linuxd").
9. **Dynamic linking: done** (section "Dynamic linking"): `run dyn-check`, `run
   dyn-cxx-check`, `run sdk-dyn-cmake-check`. Open: a `libc++.so`.
10. **libuv backend** for the PrismOS target, built with the SDK, against a chosen
    subset of libuv's tests. libuv's source (and Node's) are new downloads: ask first.
11. Done 2026-12-04: step 2b, the SDK's proof with zlib and Lua.


Quick regression set after a kernel, netd or procd change (about ten minutes; ports
5500, WHPX), as run for the process work (`sh tools/regress_native.sh`, results in `out/regress2`):

```
python tools/build_musl.py && python tools/build_compiler_rt.py && cargo xtask sdk
python tools/build_cxx.py && cargo xtask sdk && python tools/build_sdk_check.py
cargo xtask build && cargo xtask probe-boot --service redis
python tools/test_app_compat.py --smp 2 --run "run c-hello" --run "run c-libc-check" \
  --run "run c-libc-check threads 16 20000" --run "run posix-check" --run "run posix-check io" \
  --run "run posix-check threads" --run "run posix-check faults" --run "run posix-jit" \
  --run "run c-spawn-check" --run "run c-spawn-check loop 300" \
  --run "run c-signal-check" --run "run c-signal-check stress 8 2000" \
  --run "run sdk-cmake-check a b" --run "run sdk-pkg-check" \
  --run "run sdk-rt-check" --run "run sdk-cxx-check" --expect " OK"      (and --smp 4)
python tools/test_app_compat.py posix-serve
python tools/test_services.py --service redis
```

Last full run, on 2026-11-30 at the final code of that day (dynamic linking, sockets
across spawn, K8): 21 native checks pass on 2 and on 4 CPUs, Ctrl-C at the console,
`c-sock-check`, posix-serve and redis pass, libc-test 110 of 119; the Linux-side set
(`sh tools/regress_linux.sh` and the stress cases after exitbusy) gave what it gave
before these changes (item 0 below). In the run before that one:
**The `c-signal-check stress` hang on 4 CPUs: found and fixed (2026-12-04).** Run many
times in one process (`run c-signal-check stress 8 2000 3000`) it stuck within 3 to 14
rounds. Cause: handlers run with the thread outside the library, at a call's edge or
from an interrupt (K7), and `action_for` took the signal layer's action lock there. A
thread interrupted for another signal while it held that lock ran its handlers on top of
itself, came back to `action_for` and spun on the lock it held; every other thread then
spun behind it at its next signal (all CPUs busy, signals taken but never handled). Fix:
the lock is held as inside a call (`enter`), so an interrupt that arrives meanwhile is
put off. It dates from K7 (ff9af27), not from the later work. After the fix 4,000 stress
runs passed on each of 2, 4 and 8 CPUs (3,000 with 8 threads, 1,000 with 16). What was
ruled out on the way, each by a counter in the test or the library: a handler running
on another thread or without its thread-local storage, a sender's registers changing
under it, a pending bit set and lost. `syscall(0x1002)` prints every thread's signal
state to the kernel log; the stress prints it when it is stuck for three seconds.

**Nothing of this work's test content is in a ramdisk (2026-12-04).** The full install
manifest's ramdisk had outgrown its 112 MiB slot once this branch met others. `posix-check`
(0.9 MiB), the twelve manifests of the native test programs and workloads, and
`fsbench-linux` are now left out of every ramdisk (`ramdisk::VOLUME_PROGRAMS`,
`VOLUME_MANIFESTS`, `VOLUME_LINUX` in `tools/xtask`) and put on the test volumes by
`cargo xtask probe-boot`, as the C programs already were. They are a package of their
own, `native-tests`, which no install manifest names (left in `dev-probes` they made pkgd
report that package as failed, for want of files that are no longer there). Ramdisk sizes on this branch,
before and after: full 116,966,400 and 116,009,984 bytes; base 21,504,512 both; frigate-vm136
50,413,056 both. `libc.so` is on test volumes only as well: a ramdisk gets it when a
package of dynamically linked programs asks for it, which none does yet.

Result of that run at the process commit: all 12 native checks pass on 2 and on 4 CPUs
(100 children in 271 ms and 203 ms), posix-serve starts and answers, redis passes (basics,
165,860 pipelined SETs a second, 50 connections, SAVE and BGSAVE, restart on its data).
`test_linux_loader.py --python` was not run: `cargo xtask probe-boot` without a service
needs `out/native-python`, which is not on the build PC now, and building it downloads.

Earlier in the day (first session), still true:

- **netd's poll follows the sockets with work** (`third_party/smoltcp/PRISMOS.md`, change 2;
  `user/netd/src/main.rs`: `tcp_insert` tags, `Net::dirty`, `check_tcp`). A build with
  `PRISM_NETD_CHECK=1` ran the network stress cases (netready, sockpipe, epollchurn,
  loopsend, notify, relay, sendrate), `--share-media`, redis, site, nginx/ose/bricktag/
  cloudreve and posix-serve beside 500 idle connections with no `CHECK FAILED` line.
  `loader --python` on that build failed one case once (`targeted wake-ups`, a pipe
  reader's timing, no check line); it passed in the share-media run of the same build.
- **Step 3**: private file `mmap` and console input (`user/prism-posix/src/mm.rs`,
  `tty.rs`); `run posix-check` and `posix-check tty` pass.
- **Step 4**: W^X across two mappings (kernel; section above); `run posix-jit` passes.
- **M1**: musl 1.2.5 (https://musl.libc.org/releases/musl-1.2.5.tar.gz, SHA-256
  a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4, signature good with
  musl.pub, unpacked in `out/musl`, not in the repository) builds with
  `python tools/build_musl.py` and the overlay in `libc/musl`. `run c-libc-check` (41
  steps: stdio, numbers, malloc, files, time, pthreads, TLS) and `run c-libc-check threads
  16 20000` pass on 2 and 4 CPUs. C programs are no longer in the ramdisk (its 112 MiB
  slot was within 0.5 MiB of full): `cargo xtask probe-boot` puts them on test volumes.
