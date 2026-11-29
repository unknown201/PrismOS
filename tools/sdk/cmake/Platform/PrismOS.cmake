# CMake's description of PrismOS as a target system (found through the toolchain file's
# CMAKE_MODULE_PATH). A Unix-like C library (musl), ELF, static programs only.
set(UNIX 1)
set(PRISMOS 1)
set_property(GLOBAL PROPERTY TARGET_SUPPORTS_SHARED_LIBS FALSE)
set(CMAKE_EXECUTABLE_SUFFIX "")
set(CMAKE_STATIC_LIBRARY_PREFIX "lib")
set(CMAKE_STATIC_LIBRARY_SUFFIX ".a")
set(CMAKE_FIND_LIBRARY_PREFIXES "lib")
set(CMAKE_FIND_LIBRARY_SUFFIXES ".a")
set(CMAKE_DL_LIBS "")
set(BUILD_SHARED_LIBS OFF CACHE BOOL "PrismOS has no shared libraries" FORCE)
# Where things are inside the sysroot (CMAKE_FIND_ROOT_PATH puts it in front).
set(CMAKE_SYSTEM_PREFIX_PATH "/")
set(CMAKE_SYSTEM_LIBRARY_PATH "/lib")
set(CMAKE_SYSTEM_INCLUDE_PATH "/include")
