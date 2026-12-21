/* `run nginx-check`: the shell runs /app/check/nginx-check.sh (tools/build_nginx.py). */
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>

extern char **environ;

int main(int argc, char **argv)
{
	char *args[] = { "sh", "/app/check/nginx-check.sh", argc > 1 ? argv[1] : "all", NULL };
	pid_t pid;
	int status = 0, e = posix_spawn(&pid, "/bin/sh", NULL, NULL, args, environ);
	if (e) {
		printf("nginx-check: FAIL sh did not start: %s\n", strerror(e));
		return 1;
	}
	waitpid(pid, &status, 0);
	return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
