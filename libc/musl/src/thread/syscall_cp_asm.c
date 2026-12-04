/* PrismOS: a call that is a cancellation point. On Linux this is assembly so that the
 * cancellation signal's handler can tell, from the interrupted address, whether the call
 * had begun. Here a call is a function of the bottom half (user/prism-posix), which is
 * told where the thread's cancellation flag is for as long as the call runs: a signal
 * that finds the flag set ends the call with EINTR, the call is not started again, and
 * __syscall_cp_c (pthread_cancel.c) acts on the request. A request that arrives between
 * the look below and the call is seen by the bottom half before it does anything.
 * Replaces src/thread/x86_64/syscall_cp.s. */
#include "pthread_impl.h"
#include "syscall.h"

hidden long __cancel();
long __prism_call_cp(volatile void *, long, long, long, long, long, long, long);

/* Linux's handler compares the interrupted address with these; nothing does here. */
hidden const char __cp_begin[1], __cp_end[1], __cp_cancel[1];

hidden long __syscall_cp_asm(volatile void *cancel, syscall_arg_t nr,
                             syscall_arg_t u, syscall_arg_t v, syscall_arg_t w,
                             syscall_arg_t x, syscall_arg_t y, syscall_arg_t z)
{
	if (*(volatile int *)cancel) return __cancel();
	return __prism_call_cp(cancel, nr, u, v, w, x, y, z);
}
