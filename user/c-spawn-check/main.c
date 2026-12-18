/* c-spawn-check: processes for C programs on PrismOS (docs/proposals/2026-11-29-native-node.md,
 * "Processes"): posix_spawn with file actions, pipes to and from a child, exit codes,
 * waitpid, a child ended by its parent, 100 children in a row, and what a child may not
 * have. The program is its own child: `c-spawn-check <case> ...` are the children's
 * parts. Each step prints a line; the last is `c-spawn-check: OK`.
 * `c-spawn-check loop <n>` runs the loop of children alone. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <prism/spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;
static int failed;

static void step(const char *what, int ok, const char *format, ...)
{
	char detail[200] = "";
	va_list ap;
	va_start(ap, format);
	vsnprintf(detail, sizeof detail, format, ap);
	va_end(ap);
	printf("c-spawn-check: %s %s%s%s\n", ok ? "ok  " : "FAIL", what, detail[0] ? ": " : "", detail);
	fflush(stdout);
	if (!ok) failed++;
}

static ssize_t read_all(int fd, char *buf, size_t max)
{
	size_t got = 0;
	while (got < max) {
		ssize_t n = read(fd, buf + got, max - got);
		if (n < 0) return -1;
		if (n == 0) break;
		got += n;
	}
	return got;
}

static int write_all(int fd, const char *buf, size_t len)
{
	while (len) {
		ssize_t n = write(fd, buf, len);
		if (n <= 0) return -1;
		buf += n;
		len -= n;
	}
	return 0;
}

/* --- the children ------------------------------------------------------------------------ */

static pid_t start(posix_spawn_file_actions_t *fa, const char *program, char *const argv[], char *const envp[]);
static int finish(pid_t pid);

static int child(int argc, char **argv)
{
	const char *what = argv[1];
	if (!strcmp(what, "exit")) return atoi(argv[2]);
	if (!strcmp(what, "report")) {
		/* Arguments, environment, ids: one line on the descriptor the parent chose. */
		const char *e = getenv("SPAWN_SAYS");
		dprintf(3, "%s|%s|%d|%s|%d|%d|%d", argv[0], argv[2], argc, e ? e : "(none)", environ[1] == NULL, getppid(), getpid());
		return 0;
	}
	if (!strcmp(what, "upper")) {
		/* Standard input to standard output, in capitals, until the input ends. */
		char buf[4096];
		ssize_t n;
		while ((n = read(0, buf, sizeof buf)) > 0) {
			for (ssize_t i = 0; i < n; i++)
				if (buf[i] >= 'a' && buf[i] <= 'z') buf[i] -= 32;
			if (write_all(1, buf, n)) return 3;
		}
		/* Descriptors the parent did not hand over are not there. */
		return n == 0 && fcntl(5, F_GETFD) == -1 && fcntl(6, F_GETFD) == -1 ? 0 : 4;
	}
	if (!strcmp(what, "sleep")) {
		write_all(1, "up", 2);
		for (;;) sleep(1);
	}
	if (!strcmp(what, "hold")) {
		for (;;) sleep(1);
	}
	if (!strcmp(what, "middle")) {
		/* Starts a detached child and a plain one, says their ids and leaves. */
		posix_spawnattr_t at;
		pid_t detached = -1, plain = -1;
		char *args[] = { "c-spawn-check", "hold", NULL };
		posix_spawn_file_actions_t fa;
		posix_spawn_file_actions_init(&fa);
		posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
		posix_spawnattr_init(&at);
		prism_spawnattr_setdetached(&at, 1);
		int e = posix_spawn(&detached, "c-spawn-check", &fa, &at, args, environ);
		int e2 = posix_spawn(&plain, "c-spawn-check", &fa, NULL, args, environ);
		printf("%d %d\n", e ? -e : detached, e2 ? -e2 : plain);
		fflush(stdout);
		return 0;
	}
	if (!strcmp(what, "pair")) {
		/* An end of a socket pair at descriptor 4: answer each message. */
		char buf[64];
		ssize_t n;
		while ((n = read(4, buf, sizeof buf)) > 0) {
			buf[0] = '>';
			if (write_all(4, buf, n)) return 3;
		}
		return n == 0 ? 0 : 4;
	}
	if (!strcmp(what, "file")) {
		/* Standard output is a file the spawn's actions opened in the store. */
		printf("written by the child in %s\n", getcwd((char[64]){0}, 64));
		return 0;
	}
	if (!strcmp(what, "net")) {
		/* Started under a manifest that lists `net`, by a parent that has none. */
		int s = socket(AF_INET, SOCK_STREAM, 0);
		struct sockaddr_in { unsigned short family, port; unsigned addr; char zero[8]; } to = { AF_INET, 0x5000, 0x0100007f, {0} };
		int r = s < 0 ? -1 : connect(s, (void *)&to, sizeof to);
		/* 9: it reached the network (wrong). 0: it could not. */
		return r == 0 || (r < 0 && errno == ECONNREFUSED) ? 9 : 0;
	}
	if (!strcmp(what, "spawn")) {
		/* Started under a manifest without `spawn`: it may not start anything. */
		pid_t pid;
		char *args[] = { "c-spawn-check", "exit", "0", NULL };
		int e = posix_spawn(&pid, "c-spawn-check", NULL, NULL, args, environ);
		return e == 0 ? 9 : e == EACCES ? 0 : 8;
	}
	if (!strcmp(what, "wxno") || !strcmp(what, "wxyes")) {
		/* Memory writable and executable at once: only under a manifest that says
		 * jit = "write-execute", started by a parent that has it too. */
		void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		int refused = m == MAP_FAILED && errno == EACCES;
		return what[2] == 'n' ? (refused ? 0 : 9) : (m != MAP_FAILED ? 0 : 9);
	}
	if (!strcmp(what, "wxparent")) {
		/* `run c-spawn-wx`: this program with the grant, and what its children get. */
		void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		step("with jit = \"write-execute\" memory is mapped writable and executable at once", m != MAP_FAILED, "%d", errno);
		pid_t no = start(NULL, "c-spawn-nospawn", (char *[]){ "c-spawn-check", "wxno", NULL }, environ);
		int refused = finish(no);
		pid_t yes = start(NULL, "c-spawn-wx-child", (char *[]){ "c-spawn-check", "wxyes", NULL }, environ);
		int given = finish(yes);
		step("its child without the grant in its own manifest is refused (EACCES); one whose manifest asks gets it", no > 0 && yes > 0 && WIFEXITED(refused) && WEXITSTATUS(refused) == 0 && WIFEXITED(given) && WEXITSTATUS(given) == 0, "%#x %#x", refused, given);
		puts(failed ? "c-spawn-check: wx FAILED" : "c-spawn-check: wx OK");
		return failed != 0;
	}
	return 100;
}

/* --- the parent -------------------------------------------------------------------------- */

static pid_t start(posix_spawn_file_actions_t *fa, const char *program, char *const argv[], char *const envp[])
{
	pid_t pid = -1;
	int e = posix_spawn(&pid, program, fa, NULL, argv, envp);
	if (e) {
		errno = e;
		return -1;
	}
	return pid;
}

static int finish(pid_t pid)
{
	int status = -1;
	return waitpid(pid, &status, 0) == pid ? status : -2;
}

static void *feed(void *arg)
{
	int *a = arg;
	char *text = malloc(a[1]);
	for (int i = 0; i < a[1]; i++) text[i] = 'a' + i % 26;
	a[2] = write_all(a[0], text, a[1]);
	close(a[0]);
	free(text);
	return NULL;
}

static int loop(int count)
{
	int bad = 0;
	for (int i = 0; i < count; i++) {
		int out[2];
		char code[8], line[64] = "";
		snprintf(code, sizeof code, "%d", i % 200);
		if (pipe(out)) return -1;
		posix_spawn_file_actions_t fa;
		posix_spawn_file_actions_init(&fa);
		posix_spawn_file_actions_adddup2(&fa, out[1], 3);
		if (out[1] != 3) posix_spawn_file_actions_addclose(&fa, out[1]);
		char *env[] = { code, NULL };
		pid_t pid = start(&fa, "c-spawn-check", (char *[]){ "kid", "report", code, NULL }, env);
		posix_spawn_file_actions_destroy(&fa);
		close(out[1]);
		if (pid < 0) {
			close(out[0]);
			bad++;
			continue;
		}
		read_all(out[0], line, sizeof line - 1);
		close(out[0]);
		char expect[32];
		snprintf(expect, sizeof expect, "kid|%s|3|(none)|1|", code);
		int status = finish(pid);
		if (strncmp(line, expect, strlen(expect)) || !WIFEXITED(status) || WEXITSTATUS(status)) bad++;
	}
	return bad;
}

int main(int argc, char **argv)
{
	if (argc >= 2 && strcmp(argv[1], "loop")) return child(argc, argv);
	if (argc >= 2) {
		int n = argc > 2 ? atoi(argv[2]) : 100, bad = loop(n);
		step("children in a row, each with a pipe, arguments and an exit status", bad == 0, "%d of %d wrong", bad, n);
		puts(failed ? "c-spawn-check: FAILED" : "c-spawn-check: OK");
		return failed != 0;
	}
	char me[16];
	snprintf(me, sizeof me, "%d", getpid());

	/* Arguments, environment and ids, told through a pipe at the child's descriptor 3. */
	{
		int out[2];
		char line[200] = "", expect[200];
		pipe(out);
		posix_spawn_file_actions_t fa;
		posix_spawn_file_actions_init(&fa);
		posix_spawn_file_actions_adddup2(&fa, out[1], 3);
		char *env[] = { "SPAWN_SAYS=hello there", NULL };
		pid_t pid = start(&fa, "/bin/c-spawn-check", (char *[]){ "its-name", "report", "two words", NULL }, env);
		posix_spawn_file_actions_destroy(&fa);
		close(out[1]);
		ssize_t n = pid < 0 ? -1 : read_all(out[0], line, sizeof line - 1);
		close(out[0]);
		int status = finish(pid);
		snprintf(expect, sizeof expect, "its-name|two words|3|hello there|1|%s|%d", me, pid);
		step("a child with arguments and an environment; getpid and getppid on both sides", pid > 0 && pid != getpid() && n > 0 && !strcmp(line, expect) && WIFEXITED(status) && WEXITSTATUS(status) == 0, "%s (errno %d)", line, pid < 0 ? errno : 0);
	}

	/* Many close-on-exec pipes held (to other children, as libuv holds them): none is the
	 * child's, so none counts against what one spawn carries; the one a file action
	 * copies is, close-on-exec or not. */
	{
		int held[24][2], out[2], made = 0;
		char line[200] = "";
		for (int i = 0; i < 24; i++) made += pipe2(held[i], O_CLOEXEC) == 0;
		pipe2(out, O_CLOEXEC);
		posix_spawn_file_actions_t fa;
		posix_spawn_file_actions_init(&fa);
		posix_spawn_file_actions_adddup2(&fa, out[1], 3);
		pid_t pid = start(&fa, "c-spawn-check", (char *[]){ "c-spawn-check", "report", "x", NULL }, environ);
		posix_spawn_file_actions_destroy(&fa);
		close(out[1]);
		ssize_t n = pid < 0 ? -1 : read_all(out[0], line, sizeof line - 1);
		close(out[0]);
		int status = finish(pid);
		for (int i = 0; i < made; i++) close(held[i][0]), close(held[i][1]);
		step("a child beside 24 close-on-exec pipes it is not given", made == 24 && pid > 0 && n > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0, "%d pipes, %zd bytes, errno %d", made, n, pid < 0 ? errno : 0);
	}

	/* Exit codes. */
	{
		int ok = 1, codes[] = { 0, 1, 7, 255 };
		for (int i = 0; i < 4; i++) {
			char code[8];
			snprintf(code, sizeof code, "%d", codes[i]);
			pid_t pid = start(NULL, "c-spawn-check", (char *[]){ "c-spawn-check", "exit", code, NULL }, environ);
			int status = finish(pid);
			ok &= pid > 0 && WIFEXITED(status) && WEXITSTATUS(status) == codes[i] && !WIFSIGNALED(status);
		}
		int status;
		step("exit codes 0, 1, 7 and 255 through waitpid; then no child is left", ok && waitpid(-1, &status, 0) == -1 && errno == ECHILD, "");
	}

	/* 300,000 bytes through a child and back: its standard input and output are pipes. */
	{
		int in[2], out[2], size = 300000;
		pipe2(in, O_CLOEXEC);
		pipe2(out, O_CLOEXEC);
		int spare = dup(in[0]), spare2 = fcntl(out[1], F_DUPFD_CLOEXEC, 6);
		posix_spawn_file_actions_t fa;
		posix_spawn_file_actions_init(&fa);
		posix_spawn_file_actions_adddup2(&fa, in[0], 0);
		posix_spawn_file_actions_adddup2(&fa, out[1], 1);
		posix_spawn_file_actions_addclose(&fa, spare);
		pid_t pid = start(&fa, "c-spawn-check", (char *[]){ "c-spawn-check", "upper", NULL }, environ);
		posix_spawn_file_actions_destroy(&fa);
		close(in[0]);
		close(out[1]);
		close(spare);
		close(spare2);
		int job[3] = { in[1], size, -1 };
		pthread_t writer;
		pthread_create(&writer, NULL, feed, job);
		char *back = malloc(size + 1);
		ssize_t n = read_all(out[0], back, size + 1);
		pthread_join(writer, NULL);
		int same = n == size;
		for (int i = 0; same && i < size; i++) same = back[i] == 'A' + i % 26;
		free(back);
		close(out[0]);
		int status = finish(pid);
		step("300,000 bytes to a child's standard input and back from its output, in capitals", pid > 0 && job[2] == 0 && same && WIFEXITED(status) && WEXITSTATUS(status) == 0, "%zd bytes, status %#x", n, status);
	}

	/* A socket pair: one end here, one in the child. */
	{
		int sv[2];
		char buf[16] = "";
		socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
		posix_spawn_file_actions_t fa;
		posix_spawn_file_actions_init(&fa);
		posix_spawn_file_actions_adddup2(&fa, sv[1], 4);
		posix_spawn_file_actions_addclose(&fa, sv[0]);
		pid_t pid = start(&fa, "c-spawn-check", (char *[]){ "c-spawn-check", "pair", NULL }, environ);
		posix_spawn_file_actions_destroy(&fa);
		close(sv[1]);
		int ok = pid > 0;
		for (int i = 0; ok && i < 50; i++) {
			char msg[8];
			snprintf(msg, sizeof msg, "<%d", i);
			ok = write(sv[0], msg, strlen(msg) + 1) > 0 && read(sv[0], buf, sizeof buf) == (ssize_t)strlen(msg) + 1 && buf[0] == '>' && !strcmp(buf + 1, msg + 1);
		}
		shutdown(sv[0], SHUT_WR);
		ok = ok && read(sv[0], buf, sizeof buf) == 0;
		close(sv[0]);
		int status = finish(pid);
		step("a socket pair with a child: 50 messages each way, then its end", ok && WIFEXITED(status) && WEXITSTATUS(status) == 0, "last %s, status %#x", buf, status);
	}

	/* A child's standard output opened by the spawn on a file in the store. */
	{
		char text[100] = "";
		mkdir("/var/c-spawn-check", 0755);
		posix_spawn_file_actions_t fa;
		posix_spawn_file_actions_init(&fa);
		posix_spawn_file_actions_addchdir_np(&fa, "/var/c-spawn-check");
		posix_spawn_file_actions_addopen(&fa, 1, "out.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
		pid_t pid = start(&fa, "c-spawn-check", (char *[]){ "c-spawn-check", "file", NULL }, environ);
		posix_spawn_file_actions_destroy(&fa);
		int status = finish(pid);
		int fd = open("/var/c-spawn-check/out.txt", O_RDONLY);
		if (fd >= 0) read_all(fd, text, sizeof text - 1);
		close(fd);
		unlink("/var/c-spawn-check/out.txt");
		step("file actions: chdir, then standard output opened on a file", pid > 0 && WIFEXITED(status) && !WEXITSTATUS(status) && !strcmp(text, "written by the child in /var/c-spawn-check\n"), "%s", text);
	}

	/* A child ended by its parent. */
	{
		int out[2], status = 0;
		char buf[4];
		pipe(out);
		posix_spawn_file_actions_t fa;
		posix_spawn_file_actions_init(&fa);
		posix_spawn_file_actions_adddup2(&fa, out[1], 1);
		posix_spawn_file_actions_addclose(&fa, out[0]);
		pid_t pid = start(&fa, "c-spawn-check", (char *[]){ "c-spawn-check", "sleep", NULL }, environ);
		posix_spawn_file_actions_destroy(&fa);
		close(out[1]);
		int up = read(out[0], buf, 2) == 2;
		int running = waitpid(pid, &status, WNOHANG) == 0 && kill(pid, 0) == 0;
		int killed = kill(pid, SIGKILL) == 0;
		/* The pipe's writing end was the child's alone: it ends with the child. */
		int ended = read(out[0], buf, 2) == 0;
		close(out[0]);
		status = finish(pid);
		step("a running child is not waited for with WNOHANG; kill(SIGKILL) ends it; its pipe ends", up && running && killed && ended && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL && !WIFEXITED(status), "status %#x", status);
		step("it is gone: kill and waitpid of it fail; so does kill of a process that is not a child", kill(pid, SIGKILL) == -1 && errno == ESRCH && waitpid(pid, &status, 0) == -1 && errno == ECHILD && kill(getppid() + 100000, SIGTERM) == -1, "");
	}

	/* A detached child. */
	{
		int out[2], status = 0, d = -1, p = -1;
		char line[64] = "";
		pipe(out);
		posix_spawn_file_actions_t fa;
		posix_spawn_file_actions_init(&fa);
		posix_spawn_file_actions_adddup2(&fa, out[1], 1);
		posix_spawn_file_actions_addclose(&fa, out[0]);
		pid_t pid = start(&fa, "c-spawn-check", (char *[]){ "c-spawn-check", "middle", NULL }, environ);
		posix_spawn_file_actions_destroy(&fa);
		close(out[1]);
		/* (One line; the two that go on hold the pipe's other end too.) */
		if (read(out[0], line, sizeof line - 1) < 0) line[0] = 0;
		close(out[0]);
		status = finish(pid);
		sscanf(line, "%d %d", &d, &p);
		/* Both go on after the process that started them, and both can be reached
		 * from here, being of this tree (since 2026-12-18 any running process of a
		 * tree; before, only the detached one). */
		int there = d > 0 && kill(d, 0) == 0;
		int plain = p > 0 && kill(p, 0) == 0 && kill(p, SIGTERM) == 0;
		int sent = d > 0 && kill(d, SIGTERM) == 0, left = 0;
		for (int i = 0; i < 200 && !left; i++) {
			left = kill(d, 0) == -1 && errno == ESRCH;
			if (!left) usleep(10000);
		}
		step("a detached child goes on after its parent and takes a signal from another process of its tree; a plain grandchild can be signalled too", pid > 0 && WIFEXITED(status) && there && plain && sent && left, "ids %d %d, status %#x, there %d, plain %d, sent %d, left %d", d, p, status, there, plain, sent, left);
		/* (The plain one ends with this program: a tree ends with its first process,
		 * and so would the detached one have.) */
		posix_spawnattr_t at;
		posix_spawnattr_init(&at);
		posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSID);
		pid_t none = -1;
		int e = posix_spawn(&none, "c-spawn-check", NULL, &at, (char *[]){ "c-spawn-check", "exit", "0", NULL }, environ);
		step("there are no sessions: a child in a new one is refused (ENOSYS)", e == ENOSYS, "%d", e);
	}

	/* What a child may not be given. */
	{
		pid_t pid = start(NULL, "c-spawn-net", (char *[]){ "c-spawn-check", "net", NULL }, environ);
		int net = finish(pid);
		pid_t pid2 = start(NULL, "c-spawn-nospawn", (char *[]){ "c-spawn-check", "spawn", NULL }, environ);
		int spawn = finish(pid2);
		step("a child whose manifest lists `net` gets none from a parent without it; one without `spawn` starts nothing", pid > 0 && pid2 > 0 && WIFEXITED(net) && WEXITSTATUS(net) == 0 && WIFEXITED(spawn) && WEXITSTATUS(spawn) == 0, "%#x %#x", net, spawn);
		pid_t wx = start(NULL, "c-spawn-wx-child", (char *[]){ "c-spawn-check", "wxno", NULL }, environ);
		int refused = finish(wx);
		step("a child whose manifest asks for write-execute memory gets none from a parent without the grant", wx > 0 && WIFEXITED(refused) && WEXITSTATUS(refused) == 0, "%#x", refused);
		pid_t none = start(NULL, "no-such-program", (char *[]){ "x", NULL }, environ);
		int e = errno;
		/* (fork was ENOSYS until 2026-12-18; `run c-fork-check` is its own check.) */
		pid_t f = fork();
		if (f == 0) _exit(5);
		int fs = 0;
		pid_t fw = f > 0 ? waitpid(f, &fs, 0) : -1;
		step("a program that is not installed: ENOENT; fork: a child whose status comes back", none == -1 && e == ENOENT && f > 0 && fw == f && WIFEXITED(fs) && WEXITSTATUS(fs) == 5, "%d, fork %d status %#x", e, (int)f, fs);
	}

	/* 100 children, one after another. */
	{
		struct timespec a, b;
		clock_gettime(CLOCK_MONOTONIC, &a);
		int bad = loop(100);
		clock_gettime(CLOCK_MONOTONIC, &b);
		step("100 children in a row, each with a pipe, arguments and an exit status", bad == 0, "%d wrong, %ld ms", bad, (long)((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000));
	}

	puts(failed ? "c-spawn-check: FAILED" : "c-spawn-check: OK");
	return failed != 0;
}
