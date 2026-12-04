# CMake toolchain file of the PrismOS SDK (docs/native-sdk.md):
#
#   cmake -G Ninja -DCMAKE_TOOLCHAIN_FILE=<sdk>/share/cmake/prismos.cmake -S . -B build
#
# The SDK is the folder two above this file's: bin/ (the compiler wrappers) and sysroot/.
# Programs are static PIEs; there are no shared libraries (Platform/PrismOS.cmake).
get_filename_component(PRISMOS_SDK "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}")

set(CMAKE_SYSTEM_NAME PrismOS)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(CMAKE_SYSTEM_VERSION 1)

if(CMAKE_HOST_WIN32)
  set(_prismos_exe ".exe")
else()
  set(_prismos_exe "")
endif()
set(_prismos_bin "${PRISMOS_SDK}/bin/x86_64-prismos-")
set(CMAKE_C_COMPILER "${_prismos_bin}cc${_prismos_exe}")
set(CMAKE_CXX_COMPILER "${_prismos_bin}c++${_prismos_exe}")
set(CMAKE_ASM_COMPILER "${_prismos_bin}cc${_prismos_exe}")
set(CMAKE_AR "${_prismos_bin}ar${_prismos_exe}" CACHE FILEPATH "")
set(CMAKE_RANLIB "${_prismos_bin}ranlib${_prismos_exe}" CACHE FILEPATH "")
set(CMAKE_NM "${_prismos_bin}nm${_prismos_exe}" CACHE FILEPATH "")
set(CMAKE_STRIP "${_prismos_bin}strip${_prismos_exe}" CACHE FILEPATH "")
set(CMAKE_OBJCOPY "${_prismos_bin}objcopy${_prismos_exe}" CACHE FILEPATH "")
set(CMAKE_LINKER "${_prismos_bin}ld${_prismos_exe}" CACHE FILEPATH "")

# Headers, libraries and packages only from the sysroot; programs (code generators and
# the like) only from the build PC.
set(CMAKE_SYSROOT "${PRISMOS_SDK}/sysroot")
set(CMAKE_FIND_ROOT_PATH "${PRISMOS_SDK}/sysroot")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
set(PKG_CONFIG_EXECUTABLE "${_prismos_bin}pkg-config${_prismos_exe}" CACHE FILEPATH "")

# What `cmake --install` fills when asked to install into the sysroot.
if(NOT DEFINED CMAKE_INSTALL_PREFIX)
  set(CMAKE_INSTALL_PREFIX "${PRISMOS_SDK}/sysroot" CACHE PATH "")
endif()
