/* PrismOS: a new thread is made by the libc's bottom half (user/prism-posix/src/thread.rs),
 * which takes musl's own arguments. Replaces src/thread/x86_64/clone.s. */
#include <stdarg.h>
#include "pthread_impl.h"

long __prism_clone(int (*)(void *), void *, unsigned long, void *, pid_t *, unsigned long, pid_t *);

int __clone(int (*func)(void *), void *stack, int flags, void *arg, ...)
{
	va_list ap;
	va_start(ap, arg);
	pid_t *ptid = va_arg(ap, pid_t *);
	void *tls = va_arg(ap, void *);
	pid_t *ctid = va_arg(ap, pid_t *);
	va_end(ap);
	return __prism_clone(func, stack, (unsigned)flags, arg, ptid, (unsigned long)tls, ctid);
}
