// dyn-cxxplug.so: a C++ library with a C interface, loaded with dlopen by a C program
// (dyn-check). It brings the shared C++ runtime (libc++.so) with it: exceptions thrown and
// caught inside it, std::string, a static object with a constructor.
#include <stdexcept>
#include <string>
#include <vector>

namespace {
struct Started {
    int value;
    Started() : value(31) {}
};
Started started;

int risky(int x)
{
    if (x < 0) throw std::out_of_range("negative");
    std::vector<std::string> parts{"a", "bc", std::to_string(x)};
    int n = 0;
    for (const auto &p : parts) n += static_cast<int>(p.size());
    return n;
}
}

extern "C" int cxxplug_run(int x)
{
    try {
        return risky(x) + started.value;
    } catch (const std::exception &e) {
        return -static_cast<int>(std::string(e.what()).size());
    }
}
