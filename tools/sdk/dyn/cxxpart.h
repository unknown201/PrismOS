// libdyncxx.so: the C++ shared library of the dynamic-linking check.
#pragma once
#include <exception>
#include <string>

struct PartError : std::exception {
    int code;
    explicit PartError(int c) : code(c) {}
    const char *what() const noexcept override;
};

int cxx_div(int a, int b);                 // throws std::runtime_error for b == 0
void cxx_fail(int code);                   // throws PartError
int cxx_call(void (*f)());                 // calls f with an object alive; its destructor counts
int cxx_unwound();
std::string cxx_join(const std::string &a, const std::string &b);
int cxx_tls_bump();
