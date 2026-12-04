/* dyn-check: dynamic linking on PrismOS (docs/proposals/2026-11-29-native-node.md,
 * "Dynamic linking"): a dynamically linked C program, its shared library, dlopen, dlsym
 * and dlclose of a plug-in, thread-local storage in shared objects, and what must be
 * refused: code from a file the program wrote, write access to a library's code, a
 * library with text relocations. Built by tools/build_dyn_check.py. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "part.h"

static int failed;

static void step(const char *what, int ok, const char *format, ...)
{
	char detail[200] = "";
	va_list ap;
	va_start(ap, format);
	vsnprintf(detail, sizeof detail, format, ap);
	va_end(ap);
	printf("dyn-check: %s %s%s%s\n", ok ? "ok  " : "FAIL", what, detail[0] ? ": " : "", detail);
	fflush(stdout);
	if (!ok) failed++;
}

static void *other_thread(void *arg)
{
	int (*run)(int) = arg;
	int a = dynpart_tls_bump(), b = dynpart_tls_bump();
	return (void *)(intptr_t)(a * 1000 + b + (run ? run(0) * 1000000L : 0));
}

int main(int argc, char **argv)
{
	int ok = dynpart_started() == 1 && dynpart_add(2, 3) == 5 && dynpart_count() == 41 && dynpart_counter == 41;
	step("a function, a constructor and a variable of a shared library", ok, "argv[0] %s, %d argument(s), counter %d", argv[0], argc - 1, dynpart_counter);
	step("the library uses the program's C library", !strcmp(dynpart_text(), "part 4"), "%s", dynpart_text());
	pthread_t t;
	void *r = NULL;
	int here = dynpart_tls_bump();
	ok = pthread_create(&t, NULL, other_thread, NULL) == 0 && pthread_join(t, &r) == 0;
	step("thread-local storage in the library: each thread its own", ok && here == 101 && (intptr_t)r == 101102 && dynpart_tls_bump() == 102, "%d here, %ld there", here, (long)(intptr_t)r);

	void *plugin = dlopen("dyn-plugin.so", RTLD_NOW);
	int (*run)(int) = plugin ? (int (*)(int))dlsym(plugin, "plugin_run") : NULL;
	int *value = plugin ? dlsym(plugin, "plugin_value") : NULL;
	int before = dynpart_count();
	ok = run && value && *value == 4242 && run(5) == 1012 && dynpart_count() == before + 1;
	step("dlopen and dlsym of a plug-in; it shares the program's library", ok, "%s", plugin ? "loaded" : dlerror());
	if (run) {
		ok = pthread_create(&t, NULL, other_thread, run) == 0 && pthread_join(t, &r) == 0;
		step("thread-local storage of a library loaded later, in a new thread", ok && (intptr_t)r / 1000000 == 1007, "%ld", (long)(intptr_t)r);
	}
	ok = plugin && dlsym(plugin, "no_such_symbol") == NULL && dlerror() != NULL && dlopen("dyn-plugin.so", RTLD_NOW) == plugin && dlclose(plugin) == 0 && dlclose(plugin) == 0;
	step("a missing symbol is an error; a second dlopen is the same library; dlclose", ok, "");
	ok = dlopen("no-such-library.so", RTLD_NOW) == NULL;
	step("a library that is not installed", ok, "%s", ok ? dlerror() : "loaded?");

	/* A copy of the plug-in in a file of the program's own: data, never code. */
	static char copy[1 << 20];
	int in = open("/lib/dyn-plugin.so", O_RDONLY);
	ssize_t n = in >= 0 ? read(in, copy, sizeof copy) : -1;
	mkdir("/var", 0755);
	mkdir("/var/dyn-check", 0755);
	int out = open("/var/dyn-check/copy.so", O_WRONLY | O_CREAT | O_TRUNC, 0755);
	ok = n > 1000 && out >= 0 && write(out, copy, n) == n && close(out) == 0;
	void *mine = ok ? dlopen("/var/dyn-check/copy.so", RTLD_NOW) : NULL;
	step("a library the program wrote itself is not loaded", ok && mine == NULL, "%s", mine ? "loaded!" : ok ? dlerror() : "could not copy");

	/* The library's frame is procd's: no writable view of it, no write access to code. */
	void *w = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, in, 0);
	void *x = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE, in, 0);
	void *code = (void *)((uintptr_t)dynpart_add & ~4095UL);
	int protect = mprotect(code, 4096, PROT_READ | PROT_WRITE);
	int e = errno;
	step("no writable mapping of a library's file, no write access to its code", w == MAP_FAILED && x == MAP_FAILED && protect == -1 && e == EACCES && dynpart_add(1, 1) == 2, "errno %d", e);
	/* And not behind the C library's back: the frame procd handed out cannot be mapped
	 * writable at all (0x1001: the C library asks the kernel for exactly that). */
	long raw = syscall(0x1001, in);
	step("the kernel gives no writable page of the library's frame", raw == 0, "%ld", raw);
	close(in);

	/* A C++ library in this C program: it brings the shared C++ runtime with it. Left out
	 * where the SDK has none (the library is then not built). */
	void *cxx = dlopen("dyn-cxxplug.so", RTLD_NOW);
	if (cxx || access("/lib/dyn-cxxplug.so", F_OK) == 0) {
		int (*plug)(int) = cxx ? (int (*)(int))dlsym(cxx, "cxxplug_run") : NULL;
		int fine = plug ? plug(1234) : 0, thrown = plug ? plug(-1) : 0;
		step("a C program loads a C++ library: its constructor, std::string, an exception caught inside", plug && fine == 3 + 4 + 31 && thrown == -8, "%s, %d and %d", cxx ? "loaded" : dlerror(), fine, thrown);
	}

	void *bad = dlopen("dyn-textrel.so", RTLD_NOW);
	step("a library with text relocations is refused", bad == NULL, "%s", bad ? "loaded!" : dlerror());
	if (failed) {
		printf("dyn-check: %d step(s) FAILED\n", failed);
		return 1;
	}
	printf("dyn-check: OK\n");
	return 0;
}
