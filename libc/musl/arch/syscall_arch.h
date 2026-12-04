/* PrismOS: what musl asks of an operating system is a call to the libc's bottom half
 * (user/prism-posix, __prism_call), a function in the same program. The numbers are
 * musl's x86_64 ones, a private interface between the two halves; nothing traps.
 * This file is found before arch/x86_64/syscall_arch.h (tools/build_musl.py). */
#define __SYSCALL_LL_E(x) (x)
#define __SYSCALL_LL_O(x) (x)

long __prism_call(long, long, long, long, long, long, long);

static __inline long __syscall0(long n) { return __prism_call(n, 0, 0, 0, 0, 0, 0); }
static __inline long __syscall1(long n, long a1) { return __prism_call(n, a1, 0, 0, 0, 0, 0); }
static __inline long __syscall2(long n, long a1, long a2) { return __prism_call(n, a1, a2, 0, 0, 0, 0); }
static __inline long __syscall3(long n, long a1, long a2, long a3) { return __prism_call(n, a1, a2, a3, 0, 0, 0); }
static __inline long __syscall4(long n, long a1, long a2, long a3, long a4) { return __prism_call(n, a1, a2, a3, a4, 0, 0); }
static __inline long __syscall5(long n, long a1, long a2, long a3, long a4, long a5) { return __prism_call(n, a1, a2, a3, a4, a5, 0); }
static __inline long __syscall6(long n, long a1, long a2, long a3, long a4, long a5, long a6) { return __prism_call(n, a1, a2, a3, a4, a5, a6); }

/* No vDSO: the clocks are calls like the rest. */
#define IPC_64 0
