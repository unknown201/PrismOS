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

| # | For | Addition | Why it cannot be done in user space |
|---|---|---|---|
| K1 | M2 | `ThreadSetFsBase`: a native thread sets its own FS base; the scheduler saves and restores it as it already does for Linux threads. `prism-rt` finds its `ThreadBlock` through a word in the thread control block instead of `fs:[0]` when a program has taken FS | compiled C and C++ address thread-local storage through FS; only the kernel can load it per thread |
| K2 | M2 | `FutexWait(addr, expected, timeout)` and `FutexWake(addr, n)` for native threads, on the existing `kernel/src/futex.rs` | a thread must sleep and be woken on a memory word without a lost wake-up |
| K3 | M3 | Fault delivery: a process registers one handler entry and an alternate stack; a user fault that would kill the thread instead enters the handler with the registers and flags saved, and `FaultReturn` restores them | V8's stack guards and WebAssembly traps, and libc's SIGSEGV, need the faulting context |
| K4 | M3 | W^X as policy (below) | policy must be enforced where mappings are made |
| K5 | later | AVX state saved on switch (XSAVE) | only if a build needs AVX; V8 runs on SSE |
| K6 | M1 | Not a kernel change after all: random bytes are made in the libc (`user/prism-posix/src/random.rs`), as webd's TLS makes its own. A ChaCha20 stream keyed with BLAKE3 over RDSEED and RDRAND words where the CPU has them, time-stamp-counter jitter around 512 yields and system calls always, and the clocks; keyed again every 64 KiB with the old stream folded in. Never fails. On a CPU with neither instruction the seed is jitter alone | a kernel pool shared by all programs would be better on such CPUs and is left as a later item |

Not needed in the kernel: an epoll object. The event loop (M4) waits on one notification:
netd signals a bit when any subscribed socket changes, a kernel timer signals another, a
wake-up from another thread a third. The loop then asks netd which sockets are ready
(`TCP_READY`, 120 handles a call today). If that list call shows up in profiles, netd gets
a "changed since last asked" call; that is a netd change, not a kernel one.

### W^X

The specification does not state a W^X rule; the WASM proposal
(`2026-11-16-wasm.md`, lines 103 and 210) calls it "a kernel policy question worth its own
decision" and assumes JIT pages are not granted today. The kernel in fact allows a mapping
that is writable and executable at once. Proposed here, to be confirmed before M3:

- A native program never has a page writable and executable at the same time.
- Only a program whose manifest says `jit = true` (a `ProcFlags::JIT` given by procd) may
  make anonymous memory executable at all, by changing it from read-write to read-execute.
- V8 and JavaScriptCore both run this way (they flip protection around code writes).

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
| M0 | blocked: the build PC has no C compiler for ELF. LLVM 23.1.6 is downloaded and verified in `out/llvm`, but running it needs the owner's permission (asked 2026-11-29) |
| M1, bottom half | done and tested: `user/prism-posix` (about 60 calls: descriptors, files and folders in the store, console, `/dev/null`, anonymous memory, clocks, sleep). `run posix-check` passes 40 steps natively in QEMU, calling it the way musl will |
| M1, top half | waits for M0: musl compiled against it, C start-up, `c-libc-check` |

Run the test: `cargo xtask build`, `cargo xtask probe-boot --service redis` (any service
volume), then `PRISM_TEST_PORTS=5500 PRISM_TEST_ACCEL=whpx python tools/test_app_compat.py
--run "run posix-check" --expect "posix-check: OK"`.

Known limits of the bottom half so far: no console input, no file-backed `mmap`, no
executable memory (refused until K4), addresses only inside its own 1 TiB arena, one
thread, random bytes on a CPU without RDRAND or RDSEED are seeded from timing jitter alone (K6).

## Tests and rules

QEMU only, branch `native-node`, port offset 5500. Kernel changes are the table above and
nothing else without amending this document. Unimplemented calls return an error.
