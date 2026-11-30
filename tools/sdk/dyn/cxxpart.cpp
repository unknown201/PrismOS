#include "cxxpart.h"
#include <stdexcept>

static int unwound;
static thread_local int mine = 10;

struct Guard {
    ~Guard() { unwound++; }
};

const char *PartError::what() const noexcept { return "part error"; }

int cxx_div(int a, int b)
{
    if (b == 0) throw std::runtime_error("division by zero");
    return a / b;
}

void cxx_fail(int code) { throw PartError(code); }

int cxx_call(void (*f)())
{
    Guard g;
    f();
    return 1;
}

int cxx_unwound() { return unwound; }

std::string cxx_join(const std::string &a, const std::string &b) { return a + "+" + b; }

int cxx_tls_bump() { return ++mine; }
