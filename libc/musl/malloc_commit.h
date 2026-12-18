/* PrismOS: malloc's memory is there when malloc gives it.
 *
 * Anonymous memory is given page by page as it is first touched, and a touch the
 * workload's budget cannot pay for ends the program (SIGSEGV). For a program's own
 * mappings that is the rule, as it is Linux's with overcommit. For malloc it is not
 * acceptable: malloc must return NULL. So every mapping malloc makes for itself asks
 * for its pages at once (MAP_POPULATE; the bottom half answers ENOMEM and maps
 * nothing when the budget cannot back all of it), and the pages malloc opens in its
 * own tables with mprotect are asked for then (MADV_POPULATE_WRITE).
 *
 * tools/build_musl.py puts this file in front of every source of src/malloc/mallocng
 * (-include); nothing of musl's is changed.
 * docs/proposals/2026-11-29-native-node.md, "Out of memory". */
#ifndef PRISM_MALLOC_COMMIT_H
#define PRISM_MALLOC_COMMIT_H

#define _GNU_SOURCE
#include <sys/mman.h>
#include <errno.h>

#ifndef MADV_POPULATE_WRITE
#define MADV_POPULATE_WRITE 23
#endif

static inline void *__prism_malloc_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
	return __mmap(addr, len, prot, prot & PROT_WRITE ? flags | MAP_POPULATE : flags, fd, off);
}

static inline int __prism_malloc_mprotect(void *addr, size_t len, int prot)
{
	if (mprotect(addr, len, prot)) return -1;
	if (!(prot & PROT_WRITE) || !__madvise(addr, len, MADV_POPULATE_WRITE)) return 0;
	/* Not to be had: closed again, and malloc learns it as a failed mprotect. */
	mprotect(addr, len, PROT_NONE);
	errno = ENOMEM;
	return -1;
}

/* (glue.h turns mmap into __mmap; from here on both are the one above.) */
#define __mmap __prism_malloc_mmap
#define mprotect __prism_malloc_mprotect

#endif
