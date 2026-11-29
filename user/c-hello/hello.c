/* c-hello: the first C program that runs natively (docs/proposals/2026-11-29-native-node.md,
 * M0). No libc yet: it calls the libc's bottom half directly, the way musl will. It checks
 * what the toolchain and the start-up must get right before a libc can sit on them:
 * arguments, relocated pointers in data, zeroed bss, compiler-emitted memcpy/memset, SSE
 * arithmetic, the red zone, and calls into the Rust half. Prints `c-hello: OK`. */
#include <stddef.h>
#include <stdint.h>
#include <prism/call.h>

enum { NR_WRITE = 1, NR_MMAP = 9, NR_MUNMAP = 11, NR_CLOCK_GETTIME = 228, NR_GETRANDOM = 318 };

static size_t length(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static void say(const char *s) { __prism_call(NR_WRITE, 1, (long)s, (long)length(s), 0, 0, 0); }

static void say_number(long v) {
    char buf[24];
    char *p = buf + sizeof buf;
    unsigned long u = v < 0 ? 0ul - (unsigned long)v : (unsigned long)v;
    *--p = 0;
    do { *--p = (char)('0' + u % 10); u /= 10; } while (u);
    if (v < 0) *--p = '-';
    say(p);
}

static int failed;

static void step(const char *what, int ok) {
    say(ok ? "c-hello: ok   " : "c-hello: FAIL ");
    say(what);
    say("\n");
    if (!ok) failed++;
}

/* Pointers in initialised data: each needs a relative relocation the loader applies. */
static const char *const words[] = { "alpha", "beta", "gamma" };
static int counter = 41;
static int *const counter_at = &counter;
static int length_int(const char *s) { return (int)length(s); }
static int (*const fn_at)(const char *) = length_int;
static char zeroes[70000];

struct big { uint64_t a[40]; char text[64]; };

static struct big make(uint64_t seed) {
    struct big b = { 0 };                      /* memset by the compiler */
    for (int i = 0; i < 40; i++) b.a[i] = seed * (uint64_t)(i + 1);
    b.text[0] = 'x';
    return b;
}

/* A leaf that keeps its locals in the red zone (no stack adjustment at -O2). */
static __attribute__((noinline)) long leaf(volatile long *in) {
    volatile long t[8];
    for (int i = 0; i < 8; i++) t[i] = in[i] * 3;
    long s = 0;
    for (int i = 0; i < 8; i++) s += t[i];
    return s;
}

static __attribute__((noinline)) double mean(const volatile double *v, int n) {
    double s = 0;
    for (int i = 0; i < n; i++) s += v[i];
    return s / n;
}

int main(int argc, char **argv, char **envp) {
    say("c-hello: hello from C, argc ");
    say_number(argc);
    for (int i = 0; i < argc; i++) { say(i ? " " : ", argv: "); say(argv[i]); }
    say("\n");

    step("argv[0] is the program's name, argv ends with NULL", argc >= 1 && length(argv[0]) == 7 && argv[argc] == NULL);
    step("the environment is an empty list", envp != NULL && envp[0] == NULL);
    step("pointers in data are relocated", length(words[0]) == 5 && words[2][0] == 'g' && *counter_at == 41 && fn_at("four") == 4);
    (*counter_at)++;
    step("data is writable", counter == 42);

    int clean = 1;
    for (size_t i = 0; i < sizeof zeroes; i += 997) clean &= zeroes[i] == 0;
    zeroes[sizeof zeroes - 1] = 7;
    step("bss is zero and writable", clean && zeroes[sizeof zeroes - 1] == 7);

    struct big b = make(3), c = b;             /* memcpy by the compiler */
    step("struct copies (memcpy, memset from the runtime)", c.a[39] == 120 && c.text[0] == 'x' && c.text[63] == 0);

    volatile double v[5] = { 1.5, 2.5, 3.0, 4.0, 9.0 };
    double m = mean(v, 5);
    step("double arithmetic (SSE)", m == 4.0 && (long)(m * 1000.0 + 0.5) == 4000);

    volatile long in[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    step("a leaf function's red zone", leaf(in) == 108);

    long ts[2] = { 0, 0 }, ts2[2] = { 0, 0 };
    long r1 = __prism_call(NR_CLOCK_GETTIME, 1, (long)ts, 0, 0, 0, 0);
    long at = __prism_call(NR_MMAP, 0, 1 << 20, 3, 0x22, -1, 0);
    int mapped = at > 0;
    if (mapped) {
        unsigned char *p = (unsigned char *)at;
        for (size_t i = 0; i < (1u << 20); i += 4096) mapped &= p[i] == 0;
        p[12345] = 9;
        mapped &= p[12345] == 9 && __prism_call(NR_MUNMAP, at, 1 << 20, 0, 0, 0, 0) == 0;
    }
    step("mmap gives zeroed memory, munmap takes it back", mapped);
    long r2 = __prism_call(NR_CLOCK_GETTIME, 1, (long)ts2, 0, 0, 0, 0);
    step("the monotonic clock moves forward", r1 == 0 && r2 == 0 && (ts2[0] > ts[0] || (ts2[0] == ts[0] && ts2[1] >= ts[1])) && ts[1] < 1000000000);

    uint64_t rnd[2] = { 0, 0 };
    step("random bytes", __prism_call(NR_GETRANDOM, (long)rnd, sizeof rnd, 0, 0, 0, 0) == 16 && rnd[0] != rnd[1]);
    step("an unknown call is ENOSYS", __prism_call(511, 0, 0, 0, 0, 0, 0) == -38);

    say(failed ? "c-hello: FAILED\n" : "c-hello: OK\n");
    return failed;
}
