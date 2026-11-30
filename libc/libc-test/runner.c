/* libc-test on PrismOS: one program holding the chosen tests of libc-test
 * (tools/build_libc_test.py renames each test's main and lists them in a table). Each
 * test runs in a process of its own, a child of this program started with posix_spawn:
 * a test that crashes, hangs or leaves the C library in a state harms nobody else.
 *
 *   run libc-test             every test; a line each, then the count
 *   run libc-test <text>      the tests whose name contains the text
 *   libc-test --one <name>    one test, in this process (what the children are)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct test {
	const char *name;
	int (*main)(int, char **);
};
extern const struct test libc_tests[];
extern const int libc_test_count;
extern char **environ;

/* Seconds a test may take before it is ended. */
#define LIMIT 30

static int one(const char *name)
{
	for (int i = 0; i < libc_test_count; i++)
		if (!strcmp(libc_tests[i].name, name)) {
			char *argv[] = { (char *)name, NULL };
			return libc_tests[i].main(1, argv);
		}
	return 126;
}

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "--one")) return one(argv[2]);
	const char *only = argc > 1 ? argv[1] : "";
	int ran = 0, passed = 0;
	char failed[4096] = "";
	for (int i = 0; i < libc_test_count; i++) {
		const char *name = libc_tests[i].name;
		if (!strstr(name, only)) continue;
		ran++;
		pid_t pid;
		char *args[] = { "libc-test", "--one", (char *)name, NULL };
		int e = posix_spawn(&pid, "libc-test", NULL, NULL, args, environ);
		if (e) {
			printf("libc-test: FAIL  %s (not started: %s)\n", name, strerror(e));
			continue;
		}
		int status = 0, waited = 0;
		pid_t got = 0;
		while (waited < LIMIT * 100 && (got = waitpid(pid, &status, WNOHANG)) == 0) {
			nanosleep(&(struct timespec){ 0, 10000000 }, NULL);
			waited++;
		}
		const char *how = "PASS ";
		char detail[64] = "";
		if (got == 0) {
			kill(pid, SIGKILL);
			waitpid(pid, &status, 0);
			how = "HANG ";
			snprintf(detail, sizeof detail, " (ended after %d s)", LIMIT);
		} else if (WIFSIGNALED(status)) {
			how = "CRASH";
			snprintf(detail, sizeof detail, " (signal %d)", WTERMSIG(status));
		} else if (WEXITSTATUS(status)) {
			how = "FAIL ";
			snprintf(detail, sizeof detail, " (status %d)", WEXITSTATUS(status));
		} else {
			passed++;
		}
		printf("libc-test: %s %s%s\n", how, name, detail);
		fflush(stdout);
		if (how[0] != 'P' && strlen(failed) + strlen(name) + 2 < sizeof failed) {
			strcat(failed, " ");
			strcat(failed, name);
		}
	}
	printf("libc-test: %d of %d passed%s%s\n", passed, ran, failed[0] ? "; not passed:" : "", failed);
	puts("libc-test: done");
	return passed != ran;
}
