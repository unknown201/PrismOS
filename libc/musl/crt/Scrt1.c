/* PrismOS: the start of a dynamically linked program, musl's crt/crt1.c with one
 * addition. The shared C library's dynamic linker jumps here with the stack as a Linux
 * kernel would have left it. A program procd started (not one a parent spawned with
 * arguments of its own) has an empty argv[0]: its name is linked into it
 * (__prism_program, libc/crt/name.c), as into a static program. */
#include <features.h>
#include "libc.h"

#define START "_start"

#include "crt_arch.h"

int main();
weak void _init();
weak void _fini();
extern weak const char __prism_program[];
int __libc_start_main(int (*)(), int, char **,
	void (*)(), void(*)(), void(*)());

void _start_c(long *p)
{
	int argc = p[0];
	char **argv = (void *)(p+1);
	if (argc > 0 && !argv[0][0] && __prism_program) argv[0] = (char *)__prism_program;
	__libc_start_main(main, argc, argv, _init, _fini, 0);
}
