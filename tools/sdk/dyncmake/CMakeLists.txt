# A CMake project with a shared library, for the SDK's toolchain file
# (tools/build_dyn_check.py builds it; `run sdk-dyn-cmake-check` prints `... OK`).
cmake_minimum_required(VERSION 3.16)
project(dyncmake VERSION 2.0.0 LANGUAGES C)
add_library(dyncm SHARED part.c)
set_target_properties(dyncm PROPERTIES C_VISIBILITY_PRESET hidden)
add_executable(sdk-dyn-cmake-check main.c)
target_link_libraries(sdk-dyn-cmake-check dyncm)
