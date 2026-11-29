/* PrismOS: the thread pointer is the FS base, set through the bottom half
 * (arch_prctl(ARCH_SET_FS)). Replaces src/thread/x86_64/__set_thread_area.s. */
#include "pthread_impl.h"
#include "syscall.h"

int __set_thread_area(void *p)
{
	return __syscall(SYS_arch_prctl, 0x1002, p);
}
