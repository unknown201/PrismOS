/* dyn-fork-check: fork in a dynamically linked program (docs/proposals/
 * 2026-11-29-native-node.md, eighth round). The child has the program's and the
 * libraries' variables as they were, runs the code of a library linked in and of one
 * loaded with dlopen, and can load a library itself; what it writes is its own.
 * Built by tools/build_dyn_check.py. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "part.h"

static int mine = 7;

int main(void)
{
	void *plugin = dlopen("dyn-plugin.so", RTLD_NOW);
	int (*run)(int) = plugin ? (int (*)(int))dlsym(plugin, "plugin_run") : NULL;
	int *value = plugin ? dlsym(plugin, "plugin_value") : NULL;
	if (!run || !value) {
		printf("dyn-fork-check: FAIL the plug-in did not load: %s\n", dlerror());
		return 1;
	}
	dynpart_add(1, 1);
	mine = 8;
	*value = 4300;
	int before = dynpart_count(), tls = dynpart_tls_bump(), p[2];
	if (pipe(p)) return 1;
	fflush(stdout);
	pid_t k = fork();
	if (k == 0) {
		/* The same library code, at the same addresses; the variables as they were. */
		int ok = mine == 8 && *value == 4300 && dynpart_count() == before && dynpart_tls_bump() == tls + 1;
		ok = ok && dynpart_add(2, 3) == 5 && run(5) == 1012 && dynpart_count() == before + 2;
		ok = ok && dlopen("dyn-plugin.so", RTLD_NOW) == plugin && !strcmp(dynpart_text(), "part 4");
		mine = 9;
		*value = 1;
		/* A library the parent never loaded. */
		void *more = dlopen("libdyncm.so", RTLD_NOW);
		char say[3] = { ok ? 'y' : 'n', more ? 'y' : 'n', dlclose(plugin) == 0 ? 'y' : 'n' };
		_exit(write(p[1], say, 3) == 3 ? 5 : 6);
	}
	char said[4] = "";
	int st = 0;
	close(p[1]);
	ssize_t n = k > 0 ? read(p[0], said, 3) : -1;
	pid_t w = k > 0 ? waitpid(k, &st, 0) : -1;
	/* Nothing of the child's writes is here, and the code is still the parent's to run. */
	int ok = k > 0 && n == 3 && !strcmp(said, "yyy") && w == k && WIFEXITED(st) && WEXITSTATUS(st) == 5;
	ok = ok && mine == 8 && *value == 4300 && dynpart_count() == before && run(5) == 1012 && dynpart_tls_bump() == tls + 1;
	printf("dyn-fork-check: %s fork in a dynamically linked program: the child has the variables and the code of the program, a linked library and a loaded one, loads another, and its writes are its own: fork %d, said '%s', status %#x, counter %d (was %d)\n", ok ? "ok  " : "FAIL", (int)k, said, st, dynpart_count(), before);
	puts(ok ? "dyn-fork-check: fork OK" : "dyn-fork-check: FAILED");
	return !ok;
}
