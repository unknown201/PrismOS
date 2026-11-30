#include <stdio.h>
#include <string.h>
#include "part.h"

int dynpart_counter = 40;
static int started;
static __thread int mine = 100;
static __thread char scratch[32];

__attribute__((constructor)) static void start(void)
{
	started = 1;
}

int dynpart_add(int a, int b)
{
	dynpart_counter++;
	return a + b;
}

int dynpart_started(void)
{
	return started;
}

int dynpart_count(void)
{
	return dynpart_counter;
}

int dynpart_tls_bump(void)
{
	return ++mine;
}

const char *dynpart_text(void)
{
	/* The C library from a shared object: the one the program uses. */
	snprintf(scratch, sizeof scratch, "part %d", (int)strlen("four"));
	return scratch;
}
