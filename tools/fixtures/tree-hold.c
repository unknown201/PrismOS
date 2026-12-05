/* A service with a child and a grandchild that ignore SIGTERM, and a child that leaves
 * on it, for tools/test_process_tree.py (procd ends a tree with its first process).
 *
 *   tree-hold               starts `tree-hold stubborn` and `tree-hold polite`, stays
 *   tree-hold stubborn      ignores SIGTERM, starts `tree-hold grandchild`, stays
 *   tree-hold grandchild    ignores SIGTERM, says `tree-hold: grandchild holding`, stays
 *   tree-hold polite        says `tree-hold: polite child left on SIGTERM` when it comes
 *   tree-hold wait N        says `tree-hold: waited` after N seconds
 */
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char **environ;

static void start(const char *mode)
{
	char *args[] = { "tree-hold", (char *) mode, NULL };
	pid_t pid;
	int e = posix_spawn(&pid, "tree-hold", NULL, NULL, args, environ);
	if (e) {
		printf("tree-hold: no %s: %s\n", mode, strerror(e));
		exit(1);
	}
}

static void leave(int sig)
{
	static const char said[] = "tree-hold: polite child left on SIGTERM\n";
	(void) sig;
	write(1, said, sizeof said - 1);
	_exit(0);
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "";
	setvbuf(stdout, NULL, _IONBF, 0);
	if (!strcmp(mode, "wait")) {
		sleep(argc > 2 ? atoi(argv[2]) : 1);
		puts("tree-hold: waited");
	} else if (!strcmp(mode, "polite")) {
		signal(SIGTERM, leave);
	} else if (!strcmp(mode, "stubborn")) {
		signal(SIGTERM, SIG_IGN);
		start("grandchild");
	} else if (!strcmp(mode, "grandchild")) {
		signal(SIGTERM, SIG_IGN);
		puts("tree-hold: grandchild holding");
	} else {
		start("polite");
		start("stubborn");
	}
	for (;;) sleep(1000);
}
