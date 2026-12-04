/* The libc's bottom half (user/prism-posix), as C sees it.
 *
 * __prism_call is what musl's __syscall becomes in a PrismOS program: a function in the
 * same program that does the work with PrismOS means. The numbers are musl's internal call
 * numbers (x86_64); they never reach the kernel. A call that is not implemented returns
 * -ENOSYS. docs/proposals/2026-11-29-native-node.md. */
#ifndef PRISM_CALL_H
#define PRISM_CALL_H

#ifdef __cplusplus
extern "C" {
#endif

long __prism_call(long n, long a, long b, long c, long d, long e, long f);

#ifdef __cplusplus
}
#endif

#endif
