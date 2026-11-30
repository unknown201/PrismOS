/* PrismOS: where the shared C library's start (user/prism-crt, the library's entry
 * point) hands over to musl's dynamic linker. `block` is what a Linux kernel leaves on a
 * new program's stack (argument count, arguments, environment, auxiliary vector), laid
 * on the stack by the start code; procd has applied this library's relative
 * relocations. _dlstart_c (ldso/dlstart.c) links the program and jumps to its _start. */
#include <stddef.h>
#include "libc.h"

hidden void _dlstart_c(size_t *sp, size_t *dynv);
extern hidden size_t _DYNAMIC[];

/* argv[0] of a program procd started is the program's to say (libc/musl/crt/Scrt1.c):
 * the library does not know whose it is. */
hidden const char __prism_program[] = "";

hidden void __prism_start_c(size_t *block)
{
	_dlstart_c(block, _DYNAMIC);
}
