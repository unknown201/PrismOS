/* PrismOS: a call that is a cancellation point. On Linux this is assembly so that a
 * signal handler can tell, from the interrupted address, whether the call had begun;
 * there are no signals here, so a cancellation request is seen only before a call is
 * made, never during one (a thread blocked in a call is not cancelled until it returns).
 * Replaces src/thread/x86_64/syscall_cp.s. */
#include "pthread_impl.h"
#include "syscall.h"

hidden long __cancel();

/* The addresses the signal handler compares with: no code lies between them. */
hidden const char __cp_begin[1], __cp_end[1], __cp_cancel[1];

hidden long __syscall_cp_asm(volatile void *cancel, syscall_arg_t nr,
                             syscall_arg_t u, syscall_arg_t v, syscall_arg_t w,
                             syscall_arg_t x, syscall_arg_t y, syscall_arg_t z)
{
	if (*(volatile int *)cancel) return __cancel();
	return __syscall(nr, u, v, w, x, y, z);
}
