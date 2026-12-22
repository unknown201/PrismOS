# Building a third-party program for PrismOS (the SDK)

A native PrismOS program is one static, position-independent ELF file, linked with the
PrismOS C library (musl on `user/prism-posix`, see
`docs/proposals/2026-11-29-native-node.md`). It talks to the kernel, the store and netd
itself; there is no Linux layer under it. The SDK lets a program's own build system
produce such a file on the build PC.

## Make the SDK

```
python tools/build_musl.py           # once, and after a change under libc/musl
python tools/build_compiler_rt.py    # the compiler's helper functions (needs out/llvm-src)
cargo xtask sdk                      # out/sdk: enough for C
python tools/build_cxx.py            # libunwind, libc++abi, libc++ (needs out/llvm-src)
cargo xtask sdk                      # again: C++ too
```

Needs the LLVM release in `out/llvm` (or `PRISM_LLVM=<its bin folder>`), musl 1.2.5
unpacked in `out/musl`, and for the two middle steps the LLVM source's runtime parts in
`out/llvm-src` (`python -I tools/unpack_llvm_src.py`, from the verified archive). CMake
and Ninja are needed for the C++ step. The result:

```
out/sdk/
  bin/x86_64-prismos-cc, -gcc          C compiler (clang)
  bin/x86_64-prismos-c++, -g++         C++ compiler (libc++; needs the C++ step above)
  bin/x86_64-prismos-ld                linker (ld.lld)
  bin/x86_64-prismos-ar, -ranlib, -nm, -strip, -objcopy, -objdump, -readelf
  bin/x86_64-prismos-pkg-config        reads only sysroot/lib/pkgconfig and share/pkgconfig
  sysroot/include                      musl's headers, prism/call.h, c++/v1
  sysroot/lib                          libc.a, libprism_crt.a, crt1.o, libclang_rt.builtins.a,
                                       libc++.a, libc++abi.a, libunwind.a; empty libm.a, libpthread.a, ...
  share/cmake/prismos.cmake            CMake toolchain file
  llvm.txt                             where clang and ld.lld are
```

All the `bin` files are one program (`tools/prism-cc`) that acts by its name. The folder
can be moved; `PRISM_SDK` overrides where the wrapper looks. `PRISM_CC_VERBOSE=1` prints
the clang or lld command a wrapper runs.

## What the wrappers do

- Compile for `x86_64-unknown-none-elf` with `-fPIE`, the sysroot's headers and
  `-D__prismos__ -D__unix__`. `__linux__` is not defined: code that asks for Linux by
  name gets its portable branch.
- Link a static PIE: `-pie --no-dynamic-linker`, the program's objects, `crt1.o`, then
  `libc.a`, `libprism_crt.a` and compiler-rt's builtins; for C++ also `libc++.a`,
  `libc++abi.a` and `libunwind.a`. C++ has exceptions, RTTI, `thread_local` and
  `std::thread`; it is compiled with `_GNU_SOURCE`. `-lm`, `-lpthread`, `-lrt`, `-ldl` are accepted (empty
  libraries: everything is in `libc.a`). `-static`, `-pie` and `-pthread` are accepted and
  change nothing.
- `-shared` (with `-fPIC`) makes a shared library. A link that names a shared library (a
  `.so` file, or a `-l` name that an `-L` folder has only as `.so`) makes a dynamically
  linked program; so do `-rdynamic` and `PRISM_CC_DYNAMIC=1`. Everything else is static,
  and static is what a build system should be told unless shared libraries are the point
  (`--disable-shared`, `-DBUILD_SHARED_LIBS=OFF`). See "Shared libraries" below.
- The program's name (`argv[0]`) is the output file's name.
- `x86_64-prismos-cc -dumpmachine` prints `x86_64-prismos`.

## Build systems

Plain make:

```
make CC=x86_64-prismos-cc AR=x86_64-prismos-ar RANLIB=x86_64-prismos-ranlib
```

A configure script (with `out/sdk/bin` on the path). The test programs it builds cannot
run on the build PC, so it must be told it is cross compiling; `x86_64-elf` is a name
every `config.sub` knows:

```
./configure --host=x86_64-elf --disable-shared --prefix=/usr \
    CC=x86_64-prismos-cc CXX=x86_64-prismos-c++ AR=x86_64-prismos-ar \
    RANLIB=x86_64-prismos-ranlib STRIP=x86_64-prismos-strip \
    PKG_CONFIG=x86_64-prismos-pkg-config
make
make install DESTDIR=<sdk>/sysroot     # a library other programs will link
```

CMake (3.16 or later), with Ninja or make:

```
cmake -G Ninja -DCMAKE_TOOLCHAIN_FILE=<sdk>/share/cmake/prismos.cmake \
      -DCMAKE_BUILD_TYPE=Release -S . -B build
cmake --build build
cmake --install build                  # into the sysroot, unless a prefix is given
```

The toolchain file names the system `PrismOS`, sets `UNIX`, builds static libraries
unless a project says `SHARED` (or `BUILD_SHARED_LIBS=ON`), and makes `find_library`, `find_path`, `find_package` and pkg-config look only inside
the sysroot (programs such as code generators are still found on the build PC).

On Windows the configure and make lines need a POSIX shell and GNU make; CMake and Ninja
need neither.

## Run it

A program runs under a manifest that names the services it may use:

```
[program]
name = "mytool"
services = ["store"]
```

For the QEMU tests, `cargo xtask sdk-add <program> [<manifest.toml>]` strips the program
into `out/sdk-programs` with that manifest (or one granting the store), and
`cargo xtask probe-boot ...` puts everything there on its test volumes (never on a
production volume). Then `run mytool args` at the console:

```
cargo xtask sdk-add build/mytool
cargo xtask build
cargo xtask probe-boot --service redis
PRISM_TEST_PORTS=5500 PRISM_TEST_ACCEL=whpx python tools/test_app_compat.py --run "run mytool" --expect "<what it prints last>"
```

Three more keys of `[program]` matter to a native program:

- `jit = true`: it may make memory of its own executable (a runtime that compiles as it
  runs), never writable and executable at once. The manifest alone grants this.
- `jit = "write-execute"`: its memory may be writable and executable at once (V8 patches
  its code in place; native Node with its JIT on). The manifest asks; a policy rule must
  also name who runs the program, or the start is refused with a line that says so:
  `policy allow use service:jit-wx to svc:mytool` (for a service; `user:NAME` for a
  person), or the same line as a `[[policy]]` entry of an install manifest. The machine
  and admins are not asked. A child process has the grant only from a parent that holds it.
- `rights = "caller"`: for a tool that stands between a program and what the tool starts
  for it (`/bin/sh`, `env`). It lists no services: started by a program it holds the
  inheritable rights (`store`, `net`, `spawn`, the two `jit` grants) of that program, and
  it cannot be started on its own.

## Shared libraries

```
x86_64-prismos-cc -O2 -fPIC -shared -o libpart.so part.c
x86_64-prismos-cc -O2 -o mytool main.c -L. -lpart
cargo xtask sdk-add libpart.so && cargo xtask sdk-add mytool
```

- A dynamically linked program's interpreter is the sysroot's `libc.so` (musl's dynamic
  linker and C library in one). `dlopen`, `dlsym`, `dlclose` and `dlerror` are musl's.
  A static program has no `dlopen`.
- On the machine a shared library is an installed object, like a program, and is found
  **by its file name**: `DT_NEEDED libpart.so` and `dlopen("libpart.so")` find the
  installed `libpart.so` (to the program it is `/lib/libpart.so`). Run paths are not
  used. A file a program wrote itself can be opened and read but never loaded as code.
- A library whose text needs relocating does not load (build with `-fPIC`).
- C++: dynamically linked C++ programs and C++ shared libraries link the shared C++
  runtime, `libc++.so` (libc++, libc++abi and libunwind in one; install it beside them),
  so exceptions and `dynamic_cast` work across the boundary and a C program can load a
  C++ library.
- CMake: `add_library(part SHARED ...)` works with the toolchain file.
- `tools/build_dyn_check.py` builds the examples in `tools/sdk/dyn` and
  `tools/sdk/dyncmake`: `run dyn-check`, `run dyn-cxx-check`, `run sdk-dyn-cmake-check`.

## Proof

`python tools/build_sdk_proof.py` builds unchanged zlib 1.3.1 (its configure script and
make, and its CMake project) and Lua 5.4.7 (its Makefile) with the lines above, and
`python tools/build_sdk_proof.py --test` runs zlib's example program and a Lua check
script in QEMU. It needs the two sources in `out/src`, GNU make (`out/tools/make.exe` or
on the path) and a POSIX shell; the proposal lists where the sources came from.

## What a program can expect

See the proposal's "State" table for what the C library does. In short: stdio, malloc,
files and folders in the store, time, pthreads and thread-local storage, TCP and UDP
sockets, `poll` and `epoll`, pipes, timers, anonymous and private file `mmap`. A call
that is not there returns `ENOSYS` (and says so once on the console); it never pretends.
A program that starts others lists `spawn` in its manifest and uses `posix_spawn`: the
child is another installed program, named by the last part of the path, with no service
its parent lacks; pipes and socket pairs go to it, files and sockets do not.
Signals work as POSIX describes; a handler reaches a busy thread within a timer tick.
Not there today: `fork` and `exec`, users and groups,
`/proc`.

Known gaps in the SDK itself:

- Without `python tools/build_compiler_rt.py` there is no builtins library: code that
  needs the compiler's helper functions (128-bit division, `long double` or complex
  arithmetic) does not link. With it, it does (`run sdk-rt-check`).
- AVX is off by default (`-mavx2` works where the CPU has it; the kernel saves the state).
- A program's own build must not expect to run what it builds on the build PC (code
  generators have to be built for the build PC separately, as in any cross build).
