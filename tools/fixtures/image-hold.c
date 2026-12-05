/* A program with a large image, for tools/test_native_limits.py (procd's shared program
 * images, security review finding P1). Built several times under different names
 * (-DNAME), so that each is a program of its own to procd.
 *
 *   NAME            starts itself as a child (`NAME hold`) and waits for it
 *   NAME hold       says `NAME: child holding` and stays
 *   NAME hog MIB    takes MIB mebibytes, touches them, says `NAME: hog holding`, stays
 *   NAME spawn-hog MIB   starts `NAME hog MIB` as a child and waits for it
 */
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PAD_MIB
#define PAD_MIB 40
#endif
/* Read-only data that is in the file: pages every process of the program shares. */
static const char pad[PAD_MIB << 20] = { 1 };
/* And some that is not (.bss): never part of a kept image. */
static char zero[4 << 20];

extern char **environ;

int main(int argc, char **argv)
{
	volatile unsigned sum = 0;
	for (size_t i = 0; i < sizeof pad; i += 4096) sum += pad[i];
	for (size_t i = 0; i < sizeof zero; i += 4096) sum += zero[i];
	if (sum != 1) {
		printf(NAME ": its image is not what was built (%u)\n", sum);
		return 1;
	}
	if (argc > 1 && !strcmp(argv[1], "hold")) {
		puts(NAME ": child holding");
		fflush(stdout);
		for (;;) sleep(1000);
	}
	if (argc > 2 && !strcmp(argv[1], "hog")) {
		size_t n = (size_t) atoi(argv[2]) << 20;
		volatile char *p = malloc(n);
		if (!p) {
			puts(NAME ": hog: no memory");
			return 1;
		}
		for (size_t i = 0; i < n; i += 4096) p[i] = 1;
		puts(NAME ": hog holding");
		fflush(stdout);
		for (;;) sleep(1000);
	}
	/* (`NAME spawn-hog MIB`: the child is the hog.) */
	int hog = argc > 2 && !strcmp(argv[1], "spawn-hog");
	char *args[] = { NAME, hog ? "hog" : "hold", hog ? argv[2] : NULL, NULL };
	pid_t pid;
	int e = posix_spawn(&pid, NAME, NULL, NULL, args, environ);
	if (e) {
		printf(NAME ": no child: %s\n", strerror(e));
		return 1;
	}
	int status;
	waitpid(pid, &status, 0);
	return 0;
}
