/* dyn-plugin.so: loaded with dlopen by dyn-check. It needs libdynpart.so itself: the
 * same one the program has, so the counter is shared. */
#include <stdlib.h>
#include "part.h"

static int loaded;
static __thread int per_thread = 7;

__attribute__((constructor)) static void start(void)
{
	loaded = 1;
}

int plugin_run(int x)
{
	char *p = malloc(64);
	int r = loaded && p ? dynpart_add(x, 1000) + per_thread : -1;
	free(p);
	return r;
}

int plugin_value = 4242;
