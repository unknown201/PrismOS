/* PrismOS: a detached thread frees its own stack as it ends. musl's portable version
 * does that on a small shared stack; the calls it makes are functions here (the bottom
 * half, in Rust), which need more than its 256 bytes. The caller holds the thread list
 * lock, which the kernel lets go only when the thread has left this stack for good, so
 * one stack serves. Replaces src/thread/x86_64/__unmapself.s. */
#include "pthread_impl.h"
#include "atomic.h"
#include "syscall.h"
/* cheat and reuse CRTJMP macro from dynlink code */
#include "dynlink.h"

static void *unmap_base;
static size_t unmap_size;
static char shared_stack[65536];

static void do_unmap()
{
	__syscall(SYS_munmap, unmap_base, unmap_size);
	__syscall(SYS_exit);
}

void __unmapself(void *base, size_t size)
{
	char *stack = shared_stack + sizeof shared_stack;
	stack -= (uintptr_t)stack % 16;
	unmap_base = base;
	unmap_size = size;
	CRTJMP(do_unmap, stack);
}
