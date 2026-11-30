// dyn-cxx-check: a C++ program and a C++ shared library: exceptions across the boundary
// in both directions, std::string across it, thread_local in the library.
#include <cstdio>
#include <stdexcept>
#include <string>
#include <thread>
#include "cxxpart.h"

static int failed;

static void step(const char *what, bool ok)
{
    std::printf("dyn-cxx-check: %s %s\n", ok ? "ok  " : "FAIL", what);
    std::fflush(stdout);
    if (!ok) failed++;
}

struct Mine {
    int v;
};

int main()
{
    bool caught = false;
    try {
        cxx_div(1, 0);
    } catch (const std::runtime_error &e) {
        caught = std::string(e.what()) == "division by zero";
    }
    step("a std::runtime_error thrown in the library is caught in the program", caught && cxx_div(9, 3) == 3);
    caught = false;
    try {
        cxx_fail(77);
    } catch (const std::exception &e) {
        auto *p = dynamic_cast<const PartError *>(&e);
        caught = p && p->code == 77 && std::string(e.what()) == "part error";
    }
    step("the library's own exception type, caught by its base and found by dynamic_cast", caught);
    caught = false;
    try {
        cxx_call([] { throw Mine{5}; });
    } catch (const Mine &m) {
        caught = m.v == 5;
    }
    step("the program's exception passes through the library's frame; its destructor runs", caught && cxx_unwound() == 1);
    step("std::string across the boundary", cxx_join("a", "b") == "a+b");
    int here = cxx_tls_bump(), there = 0;
    std::thread([&] { there = cxx_tls_bump() + cxx_tls_bump(); }).join();
    step("thread_local in the library: each thread its own", here == 11 && there == 23 && cxx_tls_bump() == 12);
    if (failed) return 1;
    std::printf("dyn-cxx-check: OK\n");
    return 0;
}
