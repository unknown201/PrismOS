/* c-posix-check: the later POSIX pieces for C programs on PrismOS
 * (docs/proposals/2026-11-29-native-node.md, "The remaining POSIX pieces"): file times,
 * statfs, socket timeouts, file locks, files inherited by a child, shared file mappings,
 * named semaphores, stream sockets with names, thread cancellation. The program is its
 * own child: `c-posix-check <case> ...` are the children's parts. Each step prints a
 * line; the last is `c-posix-check: OK`.
 * Under the manifest c-posix-solo (no `spawn`: procd does not link the program) the steps
 * that need a second process are left out and the rest runs on the library's own tables. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/file.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ipc.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <sys/times.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <wordexp.h>
#include <sys/resource.h>
#include <sys/prctl.h>

#define DIR "/var/c-posix-check"
#define SOCK DIR "/sock"
#define SEM "/c-posix-check-sem"

extern char **environ;
static int failed;
static const char *self = "c-posix-check";
#define PORT 7100

static int socket_child(const char *what, const char *arg);

static void step(const char *what, int ok, const char *format, ...)
{
	char detail[200] = "";
	va_list ap;
	va_start(ap, format);
	vsnprintf(detail, sizeof detail, format, ap);
	va_end(ap);
	printf("c-posix-check: %s %s%s%s\n", ok ? "ok  " : "FAIL", what, detail[0] ? ": " : "", detail);
	fflush(stdout);
	if (!ok) failed++;
}

/* `run c-fork-check`: fork for a native program. */
static int fork_global = 7;
static void *fork_thread(void *arg)
{
	int p[2];
	if (pipe(p)) return (void *)1;
	pid_t k = fork();
	if (k == 0) {
		/* Only this thread exists here; its stack and its thread-local errno are its own. */
		errno = 0;
		char c = (char)(*(int *)arg);
		_exit(write(p[1], &c, 1) == 1 ? 9 : 1);
	}
	int st = 0;
	char c = 0;
	int ok = k > 0 && waitpid(k, &st, 0) == k && WIFEXITED(st) && WEXITSTATUS(st) == 9 && read(p[0], &c, 1) == 1 && c == 'T';
	close(p[0]);
	close(p[1]);
	return (void *)(long)!ok;
}

static volatile sig_atomic_t fork_got;
static void fork_usr(int sig) { fork_got = sig; }

static long ms_now(void);
static int finish(pid_t pid);

static void forks(void)
{
	/* Memory: the child has the parent's as it was, and each side's writes are its own. */
	int local = 11, p[2], back[2];
	char *heap = malloc(1 << 20);
	char *map = mmap(NULL, 4 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	memset(heap, 'h', 1 << 20);
	memset(map, 'm', 4 << 20);
	int piped = pipe(p) == 0 && pipe(back) == 0;
	pid_t me = getpid();
	fflush(stdout);
	pid_t kid = fork();
	if (kid == 0) {
		int ok = fork_global == 7 && local == 11 && heap[0] == 'h' && heap[(1 << 20) - 1] == 'h' && map[0] == 'm' && map[(4 << 20) - 1] == 'm';
		ok = ok && getpid() != me && getppid() == me;
		fork_global = 8;
		local = 12;
		heap[0] = 'H';
		map[(4 << 20) - 1] = 'M';
		char *more = malloc(3 << 20);
		ok = ok && more != NULL;
		if (more) memset(more, 1, 3 << 20);
		/* Wait for the parent to have written its side, then look again. */
		char go = 0;
		ok = ok && read(p[0], &go, 1) == 1 && go == 'g';
		ok = ok && fork_global == 8 && local == 12 && heap[0] == 'H' && heap[1] == 'h' && map[0] == 'm' && map[(4 << 20) - 1] == 'M';
		char answer = ok ? 'y' : 'n';
		write(back[1], &answer, 1);
		_exit(ok ? 42 : 1);
	}
	fork_global = 9;
	local = 13;
	heap[1] = 'P';
	map[0] = 'P';
	char answer = 0;
	int status = 0;
	int told = kid > 0 && piped && write(p[1], "g", 1) == 1 && read(back[0], &answer, 1) == 1;
	int waited = kid > 0 && waitpid(kid, &status, 0) == kid;
	step("fork: the child has the parent's memory, each side's writes are its own, pipes are shared, the exit status comes back", kid > 0 && told && answer == 'y' && waited && WIFEXITED(status) && WEXITSTATUS(status) == 42 && fork_global == 9 && local == 13 && heap[0] == 'h' && heap[1] == 'P' && map[0] == 'P' && map[(4 << 20) - 1] == 'm', "fork %d (errno %d), answer '%c', status %#x", (int)kid, kid < 0 ? errno : 0, answer ? answer : '?', status);

	/* A child's child, and a child that a signal ends. */
	kid = fork();
	if (kid == 0) {
		pid_t grand = fork();
		if (grand == 0) _exit(5);
		int st = 0;
		_exit(grand > 0 && waitpid(grand, &st, 0) == grand && WIFEXITED(st) && WEXITSTATUS(st) == 5 ? 6 : 1);
	}
	status = 0;
	waited = kid > 0 && waitpid(kid, &status, 0) == kid;
	pid_t slow = fork();
	if (slow == 0) {
		for (;;) pause();
	}
	int st2 = 0;
	int killed = slow > 0 && kill(slow, SIGTERM) == 0 && waitpid(slow, &st2, 0) == slow && WIFSIGNALED(st2) && WTERMSIG(st2) == SIGTERM;
	step("fork: a forked child forks and waits for its own child; a signal ends a forked child", waited && WIFEXITED(status) && WEXITSTATUS(status) == 6 && killed, "status %#x, killed %d (status %#x)", status, killed, st2);

	/* An open file and stdio: the child writes through the descriptors it was left. */
	int fd = open("fork-check.txt", O_CREAT | O_TRUNC | O_RDWR | O_APPEND, 0644);
	int wrote = fd >= 0 && write(fd, "parent\n", 7) == 7;
	kid = fork();
	if (kid == 0) {
		_exit(write(fd, "child\n", 6) == 6 ? 0 : 1);
	}
	status = 0;
	waited = kid > 0 && waitpid(kid, &status, 0) == kid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
	char text[32] = "";
	int got = fd >= 0 ? (int)pread(fd, text, sizeof text - 1, 0) : -1;
	if (fd >= 0) close(fd);
	unlink("fork-check.txt");
	step("fork: the child appends to a file the parent opened", wrote && waited && got == 13 && !memcmp(text, "parent\nchild\n", 13), "wrote %d, waited %d, read %d bytes", wrote, waited, got);

	/* From a thread that is not the first: the child is that thread alone. */
	pthread_t t;
	int letter = 'T';
	void *r = (void *)1;
	int threaded = pthread_create(&t, NULL, fork_thread, &letter) == 0 && pthread_join(t, &r) == 0 && r == NULL;
	step("fork from a second thread: the child runs on that thread's stack and ends with its status", threaded, "thread result %ld", (long)r);

	/* A server that forks its workers: a listening socket made before the fork. */
	int l = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in at = { .sin_family = AF_INET, .sin_port = htons(PORT + 20) };
	at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	int listening = bind(l, (struct sockaddr *)&at, sizeof at) == 0 && listen(l, 16) == 0;
	int *count = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	pid_t w[2] = {0, 0};
	for (int i = 0; listening && i < 2; i++) {
		w[i] = fork();
		if (w[i] == 0) {
			for (int n = 0; n < 4; n++) {
				int c = accept(l, NULL, NULL);
				if (c < 0) _exit(1);
				char id = (char)('a' + i);
				write(c, &id, 1);
				close(c);
				__sync_fetch_and_add(count, 1);
			}
			_exit(0);
		}
	}
	int served[2] = {0, 0}, bad = 0;
	for (int n = 0; listening && w[0] > 0 && w[1] > 0 && n < 8; n++) {
		int c = socket(AF_INET, SOCK_STREAM, 0);
		char id = 0;
		if (connect(c, (struct sockaddr *)&at, sizeof at) || read(c, &id, 1) != 1 || (id != 'a' && id != 'b')) bad++;
		else served[id - 'a']++;
		close(c);
	}
	int ended = 0;
	for (int i = 0; i < 2; i++) {
		int st = 0;
		ended += w[i] > 0 && waitpid(w[i], &st, 0) == w[i] && WIFEXITED(st) && WEXITSTATUS(st) == 0;
	}
	close(l);
	step("a server forks two workers that accept on its listening socket and count in shared memory", listening && bad == 0 && served[0] == 4 && served[1] == 4 && ended == 2 && count != MAP_FAILED && *count == 8, "listening %d, served %d and %d, %d failed, %d workers ended well, shared count %d", listening, served[0], served[1], bad, ended, count != MAP_FAILED ? *count : -1);

	/* A server that keeps its listening socket to itself (PostgreSQL's postmaster): the
	 * listener is in an epoll instance before the children are forked; each child closes
	 * its copies of both and stays. The parent alone must be told of every connection. */
	{
		int pl = socket(AF_INET, SOCK_STREAM, 0);
		struct sockaddr_in pa = { .sin_family = AF_INET, .sin_port = htons(PORT + 21) };
		pa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		int on = bind(pl, (struct sockaddr *)&pa, sizeof pa) == 0 && listen(pl, 16) == 0;
		int ep = epoll_create1(EPOLL_CLOEXEC);
		struct epoll_event ev = { .events = EPOLLIN, .data.fd = pl };
		on = on && ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, pl, &ev) == 0;
		int stay[2] = { -1, -1 };
		on = on && pipe(stay) == 0;
		pid_t kids[4] = {0};
		for (int i = 0; on && i < 4; i++) {
			kids[i] = fork();
			if (kids[i] == 0) {
				char b;
				close(ep);
				close(pl);
				close(stay[1]);
				read(stay[0], &b, 1);	/* until the parent is done */
				_exit(0);
			}
		}
		int told = 0, longest = 0;
		for (int n = 0; on && n < 6; n++) {
			if (n == 3) {
				/* From the fourth on, as the postmaster does it: a new instance, made
				 * after the children closed their copies of the listener. */
				usleep(50000);
				close(ep);
				ep = epoll_create1(EPOLL_CLOEXEC);
				on = ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, pl, &ev) == 0;
			}
			pid_t c = fork();
			if (c == 0) {
				int s = socket(AF_INET, SOCK_STREAM, 0);
				char b = 0;
				_exit(connect(s, (struct sockaddr *)&pa, sizeof pa) == 0 && read(s, &b, 1) == 1 && b == 'P' ? 0 : 1);
			}
			long t0 = ms_now();
			struct epoll_event got;
			int k = epoll_wait(ep, &got, 1, 5000);
			int took = (int)(ms_now() - t0);
			if (took > longest) longest = took;
			int a = k == 1 ? accept(pl, NULL, NULL) : -1;
			if (a >= 0) {
				write(a, "P", 1);
				close(a);
			} else {
				kill(c, SIGKILL);
			}
			told += a >= 0 && finish(c) == 0;
			if (a < 0) waitpid(c, NULL, 0);
		}
		close(stay[1]);
		for (int i = 0; i < 4; i++)
			if (kids[i] > 0) waitpid(kids[i], NULL, 0);
		close(stay[0]);
		close(ep);
		close(pl);
		step("a listener in an epoll instance, with four forked children that closed their copies: the parent is told of each of six connections, the last three in an instance made after the children closed theirs", on && told == 6 && longest < 900, "listening %d, told %d of 6, longest wait %d ms", on, told, longest);
	}

	/* Level-triggered and exact, for a named listener too: after the one waiting
	 * connection is accepted the instance reports nothing, so a server that calls a
	 * blocking accept for each report (PostgreSQL's postmaster) is not left sitting in
	 * one. Twice, the second with a forked child holding its copy meanwhile. */
	{
		struct sockaddr_un sa = { .sun_family = AF_UNIX, .sun_path = "/tmp/c-fork-exact.sock" };
		int ul = socket(AF_UNIX, SOCK_STREAM, 0);
		int on = ul >= 0 && bind(ul, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ul, 8) == 0;
		int ep = epoll_create1(0);
		struct epoll_event ev = { .events = EPOLLIN, .data.fd = ul }, got;
		on = on && epoll_ctl(ep, EPOLL_CTL_ADD, ul, &ev) == 0;
		int before = on ? epoll_wait(ep, &got, 1, 0) : -1, told = 0, after = 0, taken = 0;
		for (int n = 0; on && n < 2; n++) {
			pid_t c = fork();
			if (c == 0) {
				close(ep);
				close(ul);
				int s = socket(AF_UNIX, SOCK_STREAM, 0);
				char b;
				if (connect(s, (struct sockaddr *)&sa, sizeof sa) != 0) _exit(1);
				(void)!read(s, &b, 1);
				_exit(0);
			}
			if (epoll_wait(ep, &got, 1, 3000) == 1 && got.data.fd == ul) told++;
			int s = accept(ul, NULL, NULL);
			taken += s >= 0;
			after += epoll_wait(ep, &got, 1, 100);
			if (s >= 0) close(s);
			waitpid(c, NULL, 0);
			after += epoll_wait(ep, &got, 1, 0);
		}
		close(ep);
		close(ul);
		step("a named listener in an epoll instance is reported once for each connection and not again after the accept", on && before == 0 && told == 2 && taken == 2 && after == 0, "listening %d, before %d, told %d of 2, accepted %d, reports after the accepts %d", on, before, told, taken, after);
	}

	/* A killed parent: twenty children each hold one end of a socket pair and one of a
	 * pipe whose other ends only the parent has. When the parent is killed outright
	 * every child must read end-of-file on both at once, and a write to the parent
	 * must fail with EPIPE: this is how a child learns it is alone (Node's children on
	 * their channel, a shell's pipeline). */
	{
		enum { KIDS = 20 };
		int report[2] = { -1, -1 };
		int piped = pipe(report) == 0;
		pid_t mid = piped ? fork() : -1;
		if (mid == 0) {
			signal(SIGPIPE, SIG_IGN);
			close(report[0]);
			int mine[2 * KIDS], held = 0;
			for (int i = 0; i < KIDS; i++) {
				/* (Every child a socket pair, the first eight a pipe too: a fork hands
				 * over 64 pipes at most, and a socket pair is two.) */
				int sp[2], pp[2] = { -1, -1 };
				if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) || (i < 8 && pipe(pp))) _exit(40);
				pid_t k = fork();
				if (k < 0) _exit(errno == ENOMEM ? 41 : errno == EAGAIN ? 43 : 44);
				if (k == 0) {
					/* The child's ends: sp[1] and the pipe's read end. The parent's
					 * ends, its own and those of the children before it, are not its
					 * to hold: with them open nobody would ever see end-of-file. */
					close(sp[0]);
					if (pp[1] >= 0) close(pp[1]);
					for (int j = 0; j < held; j++) close(mine[j]);
					char b = 0, r = 'r';
					if (write(report[1], &r, 1) != 1) _exit(42);
					long got = read(sp[1], &b, 1);
					long got2 = pp[0] >= 0 ? read(pp[0], &b, 1) : 0;
					long put = write(sp[1], "x", 1);
					char e = got == 0 && got2 == 0 && put == -1 && errno == EPIPE ? 'e' : 'X';
					write(report[1], &e, 1);
					_exit(0);
				}
				close(sp[1]);
				mine[held++] = sp[0];
				if (pp[0] >= 0) {
					close(pp[0]);
					mine[held++] = pp[1];
				}
			}
			for (;;) pause();
		}
		close(report[1]);
		int ready = 0, eof = 0, wrong = 0;
		char b;
		struct pollfd pf = { report[0], POLLIN, 0 };
		while (mid > 0 && ready < KIDS && poll(&pf, 1, 20000) == 1 && read(report[0], &b, 1) == 1) ready += b == 'r';
		struct timespec t0, t1;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		int st = 0;
		int killed = mid > 0 && kill(mid, SIGKILL) == 0 && waitpid(mid, &st, 0) == mid && WIFSIGNALED(st);
		while (killed && eof + wrong < KIDS && poll(&pf, 1, 5000) == 1 && read(report[0], &b, 1) == 1) {
			if (b == 'e') eof++; else wrong++;
		}
		clock_gettime(CLOCK_MONOTONIC, &t1);
		long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
		/* The children were the only other holders of the report pipe: end-of-file
		 * says the last of them is gone. */
		int gone = poll(&pf, 1, 5000) == 1 && read(report[0], &b, 1) == 0;
		close(report[0]);
		step("a killed parent's twenty children read end-of-file on their socket pairs and pipes within a second and end", ready == KIDS && killed && eof == KIDS && wrong == 0 && ms < 1000 && gone,
		     "%d ready, %d saw it, %d wrong, %ld ms, all gone %d, parent's status %#x", ready, eof, wrong, ms, gone, st);
	}

	/* System V: a segment and a semaphore by key; a forked child attaches the segment
	 * and both sides take turns under the semaphore. */
	int shm = shmget(0x5eed, 8192, IPC_CREAT | IPC_EXCL | 0600), again = shmget(0x5eed, 8192, IPC_CREAT | IPC_EXCL | 0600), eexist = errno;
	int sem = semget(0x5eed, 1, IPC_CREAT | 0600);
	long *sv = shm >= 0 ? shmat(shm, NULL, 0) : (void *)-1;
	struct sembuf down = { 0, -1, 0 }, up = { 0, 1, 0 }, try = { 0, -1, IPC_NOWAIT };
	int empty = semop(sem, &try, 1) == -1 && errno == EAGAIN;
	int set1 = semctl(sem, 0, SETVAL, 1) == 0 && semctl(sem, 0, GETVAL) == 1;
	pid_t sk = (sv != (void *)-1 && sem >= 0) ? fork() : -1;
	if (sk == 0) {
		int id = shmget(0x5eed, 0, 0);
		long *mine = id >= 0 ? shmat(id, NULL, 0) : (void *)-1;
		if (mine == (void *)-1) _exit(1);
		for (int i = 0; i < 2000; i++) {
			if (semop(sem, &down, 1)) _exit(2);
			long v = mine[0];
			mine[0] = v + 1;
			if (semop(sem, &up, 1)) _exit(3);
		}
		_exit(shmdt(mine) ? 4 : 0);
	}
	for (int i = 0; sk > 0 && i < 2000; i++) {
		semop(sem, &down, 1);
		long v = sv[0];
		sv[0] = v + 1;
		semop(sem, &up, 1);
	}
	int sst = 0;
	int swaited = sk > 0 && waitpid(sk, &sst, 0) == sk && WIFEXITED(sst) && WEXITSTATUS(sst) == 0;
	struct shmid_ds ds;
	int stat = shmctl(shm, IPC_STAT, &ds) == 0 && ds.shm_segsz == 8192;
	long total = sv != (void *)-1 ? sv[0] : -1;
	/* shm_nattch is exact: this process's one attachment; one more in a forked child
	 * (which did nothing to get it); one again when that child was killed outright;
	 * none after shmdt. PostgreSQL reads from it at its start whether processes of a
	 * killed postmaster still live, and refuses to start if they seem to. */
	{
		int one = stat && ds.shm_nattch == 1, hold[2], two = 0, back = 0, none = 0;
		char b;
		if (pipe(hold)) hold[0] = hold[1] = -1;
		pid_t k = fork();
		if (k == 0) {
			(void)!write(hold[1], "k", 1);
			pause();
			_exit(0);
		}
		if (k > 0 && read(hold[0], &b, 1) == 1) two = shmctl(shm, IPC_STAT, &ds) == 0 && ds.shm_nattch == 2;
		if (k > 0) {
			kill(k, SIGKILL);
			waitpid(k, NULL, 0);
		}
		back = shmctl(shm, IPC_STAT, &ds) == 0 && ds.shm_nattch == 1;
		close(hold[0]);
		close(hold[1]);
		long *more = shmat(shm, NULL, 0);
		int twice = more != (void *)-1 && shmctl(shm, IPC_STAT, &ds) == 0 && ds.shm_nattch == 2 && shmdt(more) == 0;
		none = shmdt(sv) == 0 && shmctl(shm, IPC_STAT, &ds) == 0 && ds.shm_nattch == 0;
		step("System V: shm_nattch counts this process, a forked child, the child killed, a second attachment and none", one && two && back && twice && none, "one %d, with a forked child %d, after its kill %d, attached twice %d, after shmdt %d", one, two, back, twice, none);
	}
	int gone = shmctl(shm, IPC_RMID, NULL) == 0 && shmget(0x5eed, 0, 0) == -1 && errno == ENOENT && semctl(sem, 0, IPC_RMID) == 0;
	step("System V: a segment and a semaphore by key, shared with a forked child; 4000 increments under the semaphore; removed", shm >= 0 && again == -1 && eexist == EEXIST && sem >= 0 && empty && set1 && swaited && total == 4000 && stat && gone, "shmget %d, semget %d, child status %#x, total %ld, stat %d, removed %d", shm, sem, sst, total, stat, gone);

	/* fork, then exec: another program takes the child's place, with the arguments, the
	 * environment and the descriptors that are not close-on-exec; the parent waits for
	 * the id fork gave it. A program that is not there: ENOENT, and the child goes on. */
	int ep[2];
	pipe(ep);
	int hidden = fcntl(ep[0], F_DUPFD_CLOEXEC, 50);
	pid_t ex = fork();
	if (ex == 0) {
		char wfd[16], hfd[16], own[16];
		snprintf(own, sizeof own, "%d", (int)getpid());
		snprintf(wfd, sizeof wfd, "%d", ep[1]);
		snprintf(hfd, sizeof hfd, "%d", hidden);
		setenv("FORK_EXEC", "yes", 1);
		execl("/bin/no-such-program", "no-such-program", (char *)NULL);
		if (errno != ENOENT) _exit(98);
		execl("/bin/c-sock-child", "c-sock-child", "execd", wfd, hfd, own, (char *)NULL);
		_exit(100 + errno);
	}
	close(ep[1]);
	char said[8] = "";
	ssize_t sn = ex > 0 ? read(ep[0], said, sizeof said - 1) : -1;
	int est = 0;
	pid_t ew = ex > 0 ? waitpid(ex, &est, 0) : -1;
	close(ep[0]);
	close(hidden);
	step("fork then exec: the new program has the arguments, the environment, the open pipe and the same process id, not the close-on-exec descriptor; its exit status comes back", ex > 0 && sn == 4 && !strcmp(said, "Eycp") && ew == ex && WIFEXITED(est) && WEXITSTATUS(est) == 7, "fork %d, said '%s' (%zd), waited %d, status %#x", (int)ex, said, sn, (int)ew, est);

	/* Signals within the tree: a child signals its parent, and a child its sibling. */
	struct sigaction sa = { .sa_handler = fork_usr };
	sigaction(SIGUSR2, &sa, NULL);
	pid_t sa1 = fork();
	if (sa1 == 0) {
		sa.sa_handler = fork_usr;
		sigaction(SIGUSR1, &sa, NULL);
		for (int i = 0; i < 5000 && !fork_got; i++) usleep(1000);
		_exit(fork_got == SIGUSR1 ? 3 : 4);
	}
	pid_t sa2 = fork();
	if (sa2 == 0) {
		usleep(50000);
		int a = kill(sa1, SIGUSR1), b = kill(getppid(), SIGUSR2);
		_exit(a == 0 && b == 0 ? 0 : 5);
	}
	int sgs1 = 0, sgs2 = 0;
	while (waitpid(sa1, &sgs1, 0) == -1 && errno == EINTR);
	while (waitpid(sa2, &sgs2, 0) == -1 && errno == EINTR);
	for (int i = 0; i < 2000 && !fork_got; i++) usleep(1000);
	step("signals within the tree: a forked child signals its sibling and its parent", sa1 > 0 && sa2 > 0 && WIFEXITED(sgs1) && WEXITSTATUS(sgs1) == 3 && WIFEXITED(sgs2) && WEXITSTATUS(sgs2) == 0 && fork_got == SIGUSR2, "sibling status %#x, sender status %#x, parent got %d", sgs1, sgs2, (int)fork_got);

	/* Process groups and sessions: names within the tree. */
		int lead = getpgrp() == me && getsid(0) == me && setsid() == -1 && errno == EPERM;
	pid_t ss = fork();
	if (ss == 0) {
		pid_t mine = getpid();
		int ok = getpgrp() == me && setsid() == mine && getsid(0) == mine && getpgrp() == mine && setsid() == -1 && errno == EPERM;
		_exit(ok ? 0 : 1);
	}
	int sidst = 0;
	waitpid(ss, &sidst, 0);
	pid_t g1 = fork();
	if (g1 == 0) { for (;;) pause(); }
	pid_t g2 = fork();
	if (g2 == 0) { for (;;) pause(); }
	int grouped = setpgid(g1, g1) == 0 && setpgid(g2, g1) == 0 && getpgid(g2) == g1 && getpgid(g1) == g1;
	int nogroup = setpgid(g2, 999999) == -1 && errno == EPERM;
	int sent = kill(-g1, SIGTERM) == 0;
	int gs1 = 0, gs2 = 0;
	waitpid(g1, &gs1, 0);
	waitpid(g2, &gs2, 0);
	int none = kill(-g1, 0) == -1 && errno == ESRCH;
	step("process groups and sessions: setsid in a child, two children in one group ended by one kill(-group), which then is nobody", lead && WIFEXITED(sidst) && WEXITSTATUS(sidst) == 0 && grouped && nogroup && sent && WIFSIGNALED(gs1) && WTERMSIG(gs1) == SIGTERM && WIFSIGNALED(gs2) && WTERMSIG(gs2) == SIGTERM && none, "leader %d, setsid child %#x, grouped %d, refused %d, sent %d, statuses %#x %#x, gone %d", lead, sidst, grouped, nogroup, sent, gs1, gs2, none);

	{
	/* Descriptors that are a process's own or a service's: the child has an eventfd
	 * with the parent's count, an epoll instance watching what the parent's watched, the
	 * parent's connected datagram socket, and its named listener, on which it accepts. */
	int ev = eventfd(3, EFD_NONBLOCK), eq = epoll_create1(0), wp[2];
	pipe(wp);
	struct epoll_event ee = { .events = EPOLLIN, .data.u64 = 77 };
	int added = epoll_ctl(eq, EPOLL_CTL_ADD, wp[0], &ee) == 0;
	struct sockaddr_in da = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t dl = sizeof da;
	int dr = socket(AF_INET, SOCK_DGRAM, 0), dsend = socket(AF_INET, SOCK_DGRAM, 0);
	int dgram = bind(dr, (struct sockaddr *)&da, sizeof da) == 0 && getsockname(dr, (struct sockaddr *)&da, &dl) == 0 && connect(dsend, (struct sockaddr *)&da, sizeof da) == 0;
	struct sockaddr_un un = { .sun_family = AF_UNIX, .sun_path = "/tmp/c-fork-check.sock" };
	unlink(un.sun_path);
	int ul = socket(AF_UNIX, SOCK_STREAM, 0);
	int named = bind(ul, (struct sockaddr *)&un, sizeof un) == 0 && listen(ul, 4) == 0;
	pid_t dk = fork();
	if (dk == 0) {
		uint64_t v = 0;
		struct epoll_event got = {0};
		char in[8] = "";
		if (read(ev, &v, 8) != 8 || v != 3) _exit(1);
		if (write(wp[1], "x", 1) != 1 || epoll_wait(eq, &got, 1, 2000) != 1 || got.data.u64 != 77) _exit(2);
		if (send(dsend, "dgram", 5, 0) != 5) _exit(3);
		int c = accept(ul, NULL, NULL);
		if (c < 0 || read(c, in, 4) != 4 || memcmp(in, "unix", 4) || write(c, "ok", 2) != 2) _exit(4);
		_exit(0);
	}
	struct timeval dtv = { 5, 0 };
	setsockopt(dr, SOL_SOCKET, SO_RCVTIMEO, &dtv, sizeof dtv);
	char dg[8] = "", back[4] = "";
	ssize_t dn = recv(dr, dg, sizeof dg, 0);
	int uc = socket(AF_UNIX, SOCK_STREAM, 0);
	int conn = connect(uc, (struct sockaddr *)&un, sizeof un) == 0 && write(uc, "unix", 4) == 4 && read(uc, back, 2) == 2 && !memcmp(back, "ok", 2);
	uint64_t mine = 0;
	int own = read(ev, &mine, 8) == 8 && mine == 3;
	int dst = 0;
	waitpid(dk, &dst, 0);
	step("a forked child has the parent's eventfd count, epoll registrations, connected datagram socket and named listener", added && dgram && named && dk > 0 && dn == 5 && !memcmp(dg, "dgram", 5) && conn && own && WIFEXITED(dst) && WEXITSTATUS(dst) == 0, "set up %d %d %d, datagram %zd, unix %d, parent's eventfd %d, child status %#x", added, dgram, named, dn, conn, own, dst);
	close(ev); close(eq); close(wp[0]); close(wp[1]); close(dr); close(dsend); close(ul); close(uc);
	unlink(un.sun_path);
	}

	{
		/* SEM_UNDO: what a process took is given back when it ends, however it ends. */
		int set = semget(IPC_PRIVATE, 2, IPC_CREAT | 0600), up[2], st1 = 0, st2 = 0;
		int made = set >= 0 && semctl(set, 0, SETVAL, 1) == 0 && semctl(set, 1, SETVAL, 0) == 0 && pipe(up) == 0;
		pid_t held = fork();
		if (held == 0) {
			struct sembuf take[2] = { { 0, -1, SEM_UNDO }, { 1, 3, SEM_UNDO } };
			char c = semop(set, take, 2) == 0 ? 'h' : 'n';
			if (write(up[1], &c, 1) != 1) _exit(9);
			for (;;) pause();
		}
		char c = 0;
		int holding = held > 0 && read(up[0], &c, 1) == 1 && c == 'h';
		int taken = semctl(set, 0, GETVAL), given = semctl(set, 1, GETVAL);
		struct sembuf want = { 0, -1, IPC_NOWAIT };
		int busy = semop(set, &want, 1) == -1 && errno == EAGAIN;
		kill(held, SIGKILL);
		waitpid(held, &st1, 0);
		int back0 = semctl(set, 0, GETVAL), back1 = semctl(set, 1, GETVAL);
		/* One that gives back itself has nothing left to undo. */
		pid_t clean = fork();
		if (clean == 0) {
			struct sembuf down = { 0, -1, SEM_UNDO }, upb = { 0, 1, SEM_UNDO };
			_exit(semop(set, &down, 1) == 0 && semop(set, &upb, 1) == 0 ? 0 : 1);
		}
		waitpid(clean, &st2, 0);
		int after = semctl(set, 0, GETVAL);
		int free_now = semop(set, &want, 1) == 0;
		semctl(set, 0, IPC_RMID);
		close(up[0]);
		close(up[1]);
		step("SEM_UNDO: a killed child's semaphore is given back, and what it added is taken back; a child that released its own leaves it as it was", made && holding && taken == 0 && given == 3 && busy && WIFSIGNALED(st1) && back0 == 1 && back1 == 0 && WIFEXITED(st2) && WEXITSTATUS(st2) == 0 && after == 1 && free_now,
		     "made %d, held %d (values %d %d, busy %d), after the kill %d %d, after a clean child %d (status %#x), taken %d", made, holding, taken, given, busy, back0, back1, after, st2, free_now);
	}

	/* Left behind on purpose: a child in a session of its own that ignores SIGTERM. The
	 * tree still ends with its first process (procd's log shows it ended). */
	if (fork() == 0) {
		setsid();
		signal(SIGTERM, SIG_IGN);
		for (;;) pause();
	}
	free(heap);
	munmap(map, 4 << 20);
}

static long ms_now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Start this program as a child with `a b`; `in` and `out` (or -1) become its standard
 * input and output. */
static pid_t start(const char *a, const char *b, int in, int out)
{
	posix_spawn_file_actions_t fa;
	posix_spawn_file_actions_init(&fa);
	if (in >= 0) posix_spawn_file_actions_adddup2(&fa, in, 0);
	if (out >= 0) posix_spawn_file_actions_adddup2(&fa, out, 1);
	char *argv[] = { (char *)self, (char *)a, (char *)b, NULL };
	pid_t pid = -1;
	int e = posix_spawn(&pid, self, &fa, NULL, argv, environ);
	posix_spawn_file_actions_destroy(&fa);
	if (e) {
		errno = e;
		return -1;
	}
	return pid;
}

/* A child's exit code, or -1. */
static int finish(pid_t pid)
{
	int status = 0;
	if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return -1;
	return WEXITSTATUS(status);
}

static struct flock range(short type, off_t start, off_t len)
{
	struct flock l = { .l_type = type, .l_whence = SEEK_SET, .l_start = start, .l_len = len };
	return l;
}

/* --- the children ------------------------------------------------------------------------ */

static pid_t start(const char *a, const char *b, int in, int out);

/* Descriptors over a socket pair (SCM_RIGHTS): `text` and `n` descriptors in one message. */
static ssize_t send_fds(int over, const char *text, const int *fds, int n)
{
	char control[CMSG_SPACE(4 * sizeof(int))] = {0};
	struct iovec iov = { (void *)text, strlen(text) };
	struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = CMSG_SPACE(n * sizeof(int)) };
	struct cmsghdr *c = CMSG_FIRSTHDR(&m);
	c->cmsg_level = SOL_SOCKET;
	c->cmsg_type = SCM_RIGHTS;
	c->cmsg_len = CMSG_LEN(n * sizeof(int));
	memcpy(CMSG_DATA(c), fds, n * sizeof(int));
	return sendmsg(over, &m, 0);
}

/* The bytes of one message and the descriptors that came with it: how many, or -1. */
static int recv_fds(int over, char *text, size_t max, int *fds, int room)
{
	char control[CMSG_SPACE(4 * sizeof(int))] = {0};
	struct iovec iov = { text, max - 1 };
	struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = CMSG_SPACE(room * sizeof(int)) };
	ssize_t got = recvmsg(over, &m, 0);
	if (got < 0) return -1;
	text[got] = 0;
	/* (One control message is all that comes: the descriptors.) */
	int n = 0;
	struct cmsghdr *c = CMSG_FIRSTHDR(&m);
	if (c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
		n = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
		memcpy(fds, CMSG_DATA(c), n * sizeof(int));
	}
	return n;
}

static int connect_to(const char *ip)
{
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(PORT) };
	inet_pton(AF_INET, ip, &sa.sin_addr);
	int s = socket(AF_INET, SOCK_STREAM, 0);
	struct timeval tv = { 5, 0 };
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	return connect(s, (struct sockaddr *)&sa, sizeof sa) ? -1 : s;
}

/* The children of the socket test (`c-posix-check sockets`, the manifest c-sock-check):
 * they run under the manifest c-sock-child, on their parent's interface. */
static int socket_child(const char *what, const char *arg)
{
	char buf[64] = "", reply[80];
	if (!strcmp(what, "sockc") || !strcmp(what, "sockw")) {
		/* A client: says "hi" and reads the answer, then the end of the connection.
		 * sockw expects no answer, only the end (its server is killed). */
		int s = connect_to(arg);
		if (s < 0) return 100 + errno;
		if (write(s, "hi", 2) != 2) return 11;
		ssize_t n = read(s, buf, sizeof buf - 1);
		if (!strcmp(what, "sockw")) return n <= 0 && errno != EAGAIN ? 0 : 12;
		if (n != 5 || memcmp(buf + 2, ":hi", 3)) return 13;
		n = read(s, reply, sizeof reply);
		if (n > 0 || (n < 0 && errno == EAGAIN)) return 14;
		return buf[0]; /* which server answered: 'y', 'a' */
	}
	if (!strcmp(what, "sockserve")) {
		/* A connection its parent accepted, as standard input and output. */
		ssize_t n = read(0, buf, sizeof buf - 1);
		if (n != 2) return 20;
		if (arg[0] == 's') usleep(400000);
		snprintf(reply, sizeof reply, "yo:%s", buf);
		return write(1, reply, 5) == 5 ? 0 : 21;
	}
	if (!strcmp(what, "sockaccept")) {
		/* Its parent's listening socket, as standard input: it accepts itself. */
		int c = accept(0, NULL, NULL);
		if (c < 0) return 100 + errno;
		if (read(c, buf, sizeof buf - 1) != 2) return 31;
		snprintf(reply, sizeof reply, "ac:%s", buf);
		return write(c, reply, 5) == 5 ? 0 : 32;
	}
	if (!strcmp(what, "sockhome")) {
		/* A child is where its parent is and has its parent's HOME and TMPDIR. */
		const char *home = getenv("HOME"), *tmp = getenv("TMPDIR");
		if (!home || !tmp) return 50;
		if (!getcwd(buf, sizeof buf) || strcmp(buf, home)) return 51;
		snprintf(reply, sizeof reply, "%s/tmp", home);
		if (strcmp(tmp, reply)) return 52;
		/* And its /tmp is its parent's: the file the parent left there. */
		snprintf(reply, sizeof reply, "%s/left-by-a-run", tmp);
		return access("/tmp/left-by-a-run", F_OK) == 0 && access(reply, F_OK) == 0 ? 0 : 53;
	}
	if (!strcmp(what, "passrecv")) {
		/* A socket pair's end as standard input. One message brings a listening
		 * socket and a pipe's writing end: it says so into the pipe, accepts on the
		 * listener, and passes the connection back without a word on it. */
		int got[4] = { -1, -1, -1, -1 };
		int n = recv_fds(0, buf, sizeof buf, got, 4);
		if (n != 2 || strcmp(buf, "take these")) return 60 + (n < 0 ? 9 : n);
		if (write(got[1], "P", 1) != 1) return 71;
		close(got[1]);
		int c = accept(got[0], NULL, NULL);
		if (c < 0) return 72;
		close(got[0]);
		if (send_fds(0, "a connection", &c, 1) != 12) return 73;
		/* (Its own copy goes at once, before the parent has received it.) */
		close(c);
		return 0;
	}
	if (!strcmp(what, "udptake")) {
		/* Takes a datagram socket over the socket pair it has as input and answers
		 * the first datagram that arrives on it. */
		int u = -1;
		struct sockaddr_in from;
		socklen_t fl = sizeof from;
		struct timeval tv = { 10, 0 };
		if (recv_fds(0, buf, sizeof buf, &u, 1) != 1) return 67;
		if (write(1, "T", 1) != 1) return 68;
		setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
		if (recvfrom(u, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl) != 4 || memcmp(buf, "ping", 4)) return 69;
		return sendto(u, "pong", 4, 0, (struct sockaddr *)&from, fl) == 4 ? 0 : 70;
	}
	if (!strcmp(what, "udppeer")) {
		/* Takes a connected datagram socket: it still has its peer (getpeername, and
		 * send without an address reaches it). */
		int u = -1;
		struct sockaddr_in peer = {0};
		socklen_t pl = sizeof peer;
		if (recv_fds(0, buf, sizeof buf, &u, 1) != 1) return 67;
		if (getpeername(u, (struct sockaddr *)&peer, &pl) || peer.sin_port != htons(PORT + 13) || peer.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) return 75;
		return send(u, "peer", 4, 0) == 4 ? 0 : 76;
	}
	if (!strcmp(what, "inhacc") && listen(0, 16)) return 74;
	if (!strcmp(what, "passacc") || !strcmp(what, "epacc") || !strcmp(what, "inhacc")) {
		/* Waits at a listener with epoll, beside its siblings, and answers each
		 * connection it gets with its letter. epacc: the listener it inherited.
		 * passacc: a bound socket that comes over the socket pair it has as input,
		 * on which it listens itself, as its siblings do. inhacc: a bound socket it
		 * inherited as its input, on which it has just listened. */
		if (!strcmp(what, "passacc")) {
			int s = -1;
			if (recv_fds(0, buf, sizeof buf, &s, 1) != 1) return 71;
			if (listen(s, 16)) return 72;
			if (dup2(s, 0) != 0) return 73;
		}
		int ep = epoll_create1(0);
		struct epoll_event ev = { .events = EPOLLIN }, got;
		fcntl(0, F_SETFL, O_NONBLOCK);
		if (ep < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, 0, &ev)) return 63;
		if (write(1, "R", 1) != 1) return 64;
		for (;;) {
			if (epoll_wait(ep, &got, 1, 20000) != 1) return 65;
			int c = accept(0, NULL, NULL);
			if (c < 0) continue;
			if (write(c, arg, 1) != 1) return 66;
			close(c);
		}
	}
	if (!strcmp(what, "ownsock")) {
		/* Sockets of its own, a listener and a datagram socket on port `arg`: says so
		 * and waits to be ended, never closing them. */
		struct sockaddr_in at = { .sin_family = AF_INET, .sin_port = htons(atoi(arg)) };
		int l = socket(AF_INET, SOCK_STREAM, 0), d = socket(AF_INET, SOCK_DGRAM, 0);
		int ok = bind(l, (struct sockaddr *)&at, sizeof at) == 0 && listen(l, 4) == 0 && bind(d, (struct sockaddr *)&at, sizeof at) == 0;
		if (write(1, ok ? "L" : "x", 1) != 1) return 62;
		for (;;) sleep(60);
	}
	if (!strcmp(what, "passdrop")) {
		/* Leaves without receiving what was passed to it. */
		return read(0, buf, 1) == 1 ? 0 : 61;
	}
	if (!strcmp(what, "sockhold")) {
		/* Holds the connection it was handed and does nothing with it. */
		sleep(60);
		return 0;
	}
	if (!strcmp(what, "sockmid")) {
		/* Accepts on its parent's listener, hands the connection to a child of its
		 * own, says so, and waits to be killed. */
		int c = accept(0, NULL, NULL);
		if (c < 0) return 40;
		self = "c-sock-child";
		if (start("sockserve", "slow", c, c) < 0) return 41;
		close(c);
		if (write(1, "G", 1) != 1) return 42;
		sleep(60);
		return 0;
	}
	return 99;
}

/* Recursion that cannot be turned into a loop: each call keeps two KiB of its own. */
static volatile long deepest;
static long deeper(long n)
{
	volatile char pad[2048];
	pad[0] = (char)n;
	deepest = n;
	/* (It ends only on paper: no stack is a hundred million calls deep.) */
	return n > 100000000 ? 0 : deeper(n + 1) + pad[0];
}

static void *recurse(void *unused)
{
	(void)unused;
	return (void *)deeper(0);
}

static int child(char **argv)
{
	const char *what = argv[1], *arg = argv[2] ? argv[2] : "";
	if (!strcmp(what, "stackchild")) {
		/* A second thread on a stack of address space only (a GiB, far more than the
		 * budget) calls itself until the next page of its stack cannot be had. The
		 * fault cannot be handed to the program there (the handler's frame would go on
		 * that stack): the kernel ends the whole process (K10). Reaching the end of
		 * this function is the failure. */
		size_t size = (size_t)1 << 30;
		void *st = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
		pthread_attr_t at;
		pthread_t t;
		pthread_attr_init(&at);
		if (st == MAP_FAILED || pthread_attr_setstack(&at, st, size) || pthread_create(&t, &at, recurse, NULL)) return 3;
		pthread_join(t, NULL);
		return 4;
	}
	if (!strcmp(what, "idlechild")) {
		char b = 0;
		if (read(0, &b, 1) == 1) write(1, &b, 1);
		return 0;
	}
	if (!strcmp(what, "oomchild")) {
		/* Memory from malloc, a MiB at a time and every byte written, until malloc
		 * says there is none. What it gave must be there: a fault here ends the
		 * program by SIGSEGV, which the parent sees. */
		enum { MAX = 4096 };
		static char *got[MAX];
		int n = 0;
		while (n < MAX && (got[n] = malloc(1 << 20)) != NULL) {
			memset(got[n], 0x5a, 1 << 20);
			n++;
		}
		int e = errno;
		/* Small blocks too, until they are refused. */
		int small = 0;
		void *chain = NULL, *q;
		while (small < 1000000 && (q = malloc(4000)) != NULL) {
			memset(q, 0x5a, 4000);
			*(void **)q = chain;
			chain = q;
			small++;
		}
		while (chain) {
			q = *(void **)chain;
			free(chain);
			chain = q;
		}
		for (int i = 0; i < n; i++) free(got[i]);
		/* With it all given back there is memory again. */
		char *again = malloc(1 << 20);
		if (again) memset(again, 1, 1 << 20);
		printf("c-posix-check: oomchild %s: malloc gave NULL after %d MiB (errno %d) and %d small blocks; after free: %s\n", arg, n, e, small, again ? "memory again" : "none");
		return n < MAX && e == ENOMEM && again ? 0 : 3;
	}
	if (!strcmp(what, "locktry")) {
		/* What a second process finds of the parent's lock on bytes 0 to 99. */
		int fd = open(arg, O_RDWR);
		struct flock in = range(F_WRLCK, 50, 10), out = range(F_WRLCK, 200, 10), ask = range(F_WRLCK, 0, 0);
		int busy = fcntl(fd, F_SETLK, &in) == -1 && errno == EAGAIN;
		int free_ok = fcntl(fd, F_SETLK, &out) == 0;
		int told = fcntl(fd, F_GETLK, &ask) == 0 && ask.l_type == F_WRLCK && ask.l_start == 0 && ask.l_len == 100 && ask.l_pid == getppid();
		int shared = flock(fd, LOCK_EX | LOCK_NB) == 0;
		return (busy ? 0 : 1) | (free_ok ? 0 : 2) | (told ? 0 : 4) | (shared ? 0 : 8);
	}
	if (!strcmp(what, "lockhold")) {
		/* Takes the lock, says so, and keeps it until it ends 300 ms later. */
		int fd = open(arg, O_RDWR);
		struct flock l = range(F_WRLCK, 0, 10);
		if (fcntl(fd, F_SETLK, &l)) return 1;
		if (write(1, "L", 1) != 1) return 2;
		usleep(300000);
		return 0;
	}
	if (!strcmp(what, "cat")) {
		/* Standard input (a file its parent had open) to standard output; then a line
		 * appended through descriptor 9, the same file open for appending. */
		char buf[64];
		ssize_t n = read(0, buf, sizeof buf);
		if (n < 0 || write(1, buf, n) != n) return 1;
		return write(9, "xyz", 3) == 3 ? 0 : 2;
	}
	if (!strcmp(what, "mapinc")) {
		/* Counts in memory the parent has mapped too. */
		int fd = open(arg, O_RDWR);
		volatile unsigned *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		if (p == MAP_FAILED) return 1;
		if (p[0] != 7) return 2;
		for (int i = 0; i < 1000; i++) __sync_fetch_and_add(&p[1], 1);
		return 0;
	}
	if (!strcmp(what, "sempost")) {
		sem_t *s = sem_open(arg, 0);
		if (s == SEM_FAILED) return 1;
		usleep(50000);
		return sem_post(s) ? 2 : 0;
	}
	if (!strcmp(what, "unixc")) {
		struct sockaddr_un sa = { .sun_family = AF_UNIX };
		strcpy(sa.sun_path, arg);
		int s = socket(AF_UNIX, SOCK_STREAM, 0);
		char buf[8] = "";
		if (connect(s, (struct sockaddr *)&sa, sizeof sa)) return 1;
		if (write(s, "ping", 4) != 4) return 2;
		if (read(s, buf, sizeof buf) != 4 || memcmp(buf, "pong", 4)) return 3;
		/* The server closes: the end of the data. */
		return read(s, buf, sizeof buf) == 0 ? 0 : 4;
	}
	return socket_child(what, arg);
}

/* --- the steps --------------------------------------------------------------------------- */

static void times_and_statfs(void)
{
	const char *path = DIR "/times";
	struct stat st;
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	int ok = fd >= 0 && write(fd, "abc", 3) == 3;
	struct timespec set[2] = { { .tv_nsec = UTIME_OMIT }, { .tv_sec = 1000000000, .tv_nsec = 500000000 } };
	ok = ok && futimens(fd, set) == 0 && fstat(fd, &st) == 0 && st.st_mtim.tv_sec == 1000000000 && st.st_mtim.tv_nsec == 500000000;
	step("futimens sets a file's time, fstat reads it", ok, "%lld.%03ld (errno %d)", (long long)st.st_mtim.tv_sec, st.st_mtim.tv_nsec / 1000000, errno);
	memset(&st, 0, sizeof st);
	ok = stat(path, &st) == 0 && st.st_mtim.tv_sec == 1000000000;
	set[1].tv_sec = 1234567890;
	set[1].tv_nsec = 0;
	ok = ok && utimensat(AT_FDCWD, path, set, 0) == 0 && stat(path, &st) == 0 && st.st_mtim.tv_sec == 1234567890;
	struct timeval tv[2] = { { 5, 0 }, { 86400, 0 } };
	ok = ok && utimes(path, tv) == 0 && stat(path, &st) == 0 && st.st_mtim.tv_sec == 86400;
	step("utimensat and utimes by path, stat reads it", ok, "%lld (errno %d)", (long long)st.st_mtim.tv_sec, errno);
	time_t before = time(NULL);
	ok = utimensat(AT_FDCWD, path, NULL, 0) == 0 && stat(path, &st) == 0 && st.st_mtim.tv_sec >= before - 1 && st.st_mtim.tv_sec <= before + 5;
	step("a time of now", ok, "%lld beside %lld", (long long)st.st_mtim.tv_sec, (long long)before);
	set[1].tv_sec = 1000000000;
	ok = futimens(fd, set) == 0 && write(fd, "more", 4) == 4 && fsync(fd) == 0 && fstat(fd, &st) == 0 && st.st_mtim.tv_sec >= before - 1;
	step("a time set does not outlive a later write", ok, "%lld", (long long)st.st_mtim.tv_sec);
	ok = utimensat(AT_FDCWD, DIR "/missing", NULL, 0) == -1 && errno == ENOENT;
	step("a missing file: ENOENT", ok, "errno %d", errno);
	close(fd);

	struct statfs fs;
	struct statvfs vfs;
	ok = statfs(DIR, &fs) == 0 && fs.f_bsize == 4096 && fs.f_blocks > 0 && fs.f_bfree <= fs.f_blocks && fs.f_bavail <= fs.f_bfree && fs.f_namelen == 255;
	ok = ok && statvfs(path, &vfs) == 0 && vfs.f_blocks == fs.f_blocks && vfs.f_namemax == 255;
	fd = open(path, O_RDONLY);
	ok = ok && fstatfs(fd, &fs) == 0 && fs.f_blocks == vfs.f_blocks;
	close(fd);
	step("statfs, statvfs, fstatfs", ok, "%llu MiB, %llu MiB free", (unsigned long long)fs.f_blocks * 4096 >> 20, (unsigned long long)fs.f_bfree * 4096 >> 20);
	ok = statfs(DIR "/missing", &fs) == -1 && errno == ENOENT;
	step("statfs of a missing path: ENOENT", ok, "errno %d", errno);
}

static void timeouts(void)
{
	int sv[2];
	char c;
	struct timeval tv = { 0, 150000 }, got = { 9, 9 };
	socklen_t len = sizeof got;
	int ok = socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0;
	ok = ok && getsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &got, &len) == 0 && got.tv_sec == 0 && got.tv_usec == 150000;
	long t0 = ms_now();
	ssize_t n = ok ? read(sv[0], &c, 1) : 0;
	long took = ms_now() - t0;
	step("SO_RCVTIMEO ends a blocked read with EAGAIN", ok && n == -1 && errno == EAGAIN && took >= 140 && took < 1000, "after %ld ms (errno %d)", took, errno);
	ok = write(sv[1], "x", 1) == 1 && read(sv[0], &c, 1) == 1 && c == 'x';
	step("and not one that has data", ok, "");
	/* What libuv asks of a descriptor it was handed, to tell a pipe from a TCP connection. */
	struct sockaddr_storage name;
	socklen_t name_len = sizeof name;
	int type = 0;
	len = sizeof type;
	memset(&name, 0xff, sizeof name);
	ok = getsockname(sv[0], (struct sockaddr *)&name, &name_len) == 0 && name.ss_family == AF_UNIX && name_len == sizeof(sa_family_t);
	ok = ok && getsockopt(sv[0], SOL_SOCKET, SO_TYPE, &type, &len) == 0 && type == SOCK_STREAM;
	step("a socket pair's end is an unnamed local stream socket", ok, "family %d, length %d, type %d", (int)name.ss_family, (int)name_len, type);
	len = sizeof got;
	/* A full pipe and a send timeout. */
	tv.tv_usec = 100000;
	ok = setsockopt(sv[1], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) == 0;
	static char block[4096];
	t0 = ms_now();
	long sent = 0;
	while (ok && (n = write(sv[1], block, sizeof block)) > 0) sent += n;
	took = ms_now() - t0;
	step("SO_SNDTIMEO ends a blocked write with EAGAIN", ok && n == -1 && errno == EAGAIN && took >= 90 && took < 2000, "after %ld bytes and %ld ms (errno %d)", sent, took, errno);
	close(sv[0]);
	close(sv[1]);
}

static void locks(int linked)
{
	const char *path = DIR "/locked";
	int a = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644), b = open(path, O_RDWR);
	int ok = a >= 0 && b >= 0 && ftruncate(a, 1000) == 0;
	ok = ok && flock(a, LOCK_EX) == 0;
	int busy = flock(b, LOCK_EX | LOCK_NB) == -1 && errno == EWOULDBLOCK && flock(b, LOCK_SH | LOCK_NB) == -1;
	int d = dup(a);
	ok = ok && busy && flock(d, LOCK_SH) == 0 && flock(b, LOCK_SH | LOCK_NB) == 0 && flock(a, LOCK_EX | LOCK_NB) == -1;
	step("flock: two opens of a file exclude each other, a dup shares its lock", ok, "errno %d", errno);
	close(d);
	ok = flock(b, LOCK_UN) == 0 && flock(a, LOCK_UN) == 0 && flock(b, LOCK_EX | LOCK_NB) == 0;
	close(b);
	b = open(path, O_RDWR);
	ok = ok && flock(a, LOCK_EX | LOCK_NB) == 0 && flock(a, LOCK_UN) == 0;
	step("flock: unlocked, and dropped when the open file closes", ok, "errno %d", errno);

	/* The process's own locks never stand in its way; ranges split and join. */
	struct flock l = range(F_WRLCK, 0, 100), mid = range(F_UNLCK, 40, 20), ask = range(F_WRLCK, 0, 0);
	ok = fcntl(a, F_SETLK, &l) == 0 && fcntl(b, F_SETLK, &l) == 0 && fcntl(a, F_GETLK, &ask) == 0 && ask.l_type == F_UNLCK;
	step("fcntl locks: a process's own do not conflict", ok, "errno %d", errno);
	struct flock rd = range(F_RDLCK, 0, 10);
	int ro = open(path, O_RDONLY);
	ok = fcntl(ro, F_SETLK, &l) == -1 && errno == EBADF && fcntl(ro, F_SETLK, &rd) == 0;
	close(ro); /* drops every lock of the process on the file */
	step("a write lock needs a descriptor open for writing", ok, "errno %d", errno);
	ok = fcntl(a, F_SETLK, &l) == 0;
	if (linked) {
		int r = finish(start("locktry", path, -1, -1));
		step("another process: refused inside the range, free outside, F_GETLK names the holder, flock is apart", ok && r == 0, "child said %d", r);
		ok = fcntl(a, F_SETLK, &mid) == 0;
		l = range(F_UNLCK, 0, 0);
		ok = ok && fcntl(a, F_SETLK, &l) == 0;
		int p[2];
		char c = 0;
		ok = ok && pipe(p) == 0;
		pid_t pid = start("lockhold", path, -1, p[1]);
		close(p[1]);
		ok = ok && read(p[0], &c, 1) == 1 && c == 'L';
		l = range(F_WRLCK, 5, 1);
		int refused = fcntl(a, F_SETLK, &l) == -1 && errno == EAGAIN;
		long t0 = ms_now();
		int got = fcntl(a, F_SETLKW, &l) == 0;
		long took = ms_now() - t0;
		step("F_SETLKW waits for the holder to end", ok && refused && got && took >= 100 && took < 3000 && finish(pid) == 0, "refused %d, then granted after %ld ms", refused, took);
		close(p[0]);
	} else {
		step("unlock a part", fcntl(a, F_SETLK, &mid) == 0, "errno %d", errno);
	}
	close(a);
	close(b);
}

static void inherit(void)
{
	const char *path = DIR "/inherit";
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644), p[2];
	int ok = fd >= 0 && write(fd, "abcdef", 6) == 6 && lseek(fd, 2, SEEK_SET) == 2 && pipe(p) == 0;
	int app = open(path, O_WRONLY | O_APPEND);
	ok = ok && app >= 0 && dup2(app, 9) == 9;
	char buf[32] = "";
	int r = finish(start("cat", "", fd, p[1]));
	close(p[1]);
	ssize_t n = read(p[0], buf, sizeof buf - 1);
	ok = ok && r == 0 && n == 4 && !memcmp(buf, "cdef", 4);
	step("a child reads a file its parent had open, from the parent's position", ok, "child %d, read \"%s\"", r, buf);
	ok = pread(fd, buf, sizeof buf, 0) == 9 && !memcmp(buf, "abcdefxyz", 9);
	step("and appends through another inherited descriptor", ok, "\"%.9s\"", buf);
	close(p[0]);
	close(fd);
	close(app);
	close(9);
}

static void mappings(int linked)
{
	const char *path = DIR "/mapped";
	static char page[8192];
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	memset(page, 'a', sizeof page);
	int ok = fd >= 0 && write(fd, page, sizeof page) == sizeof page;
	char *m = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	ok = ok && m != MAP_FAILED && m[0] == 'a' && m[8191] == 'a';
	if (!ok) {
		step("a shared mapping of a file", 0, "errno %d", errno);
		return;
	}
	memcpy(m + 4090, "0123456789", 10);
	ok = msync(m, 8192, MS_SYNC) == 0 && pread(fd, page, 10, 4090) == 10 && !memcmp(page, "0123456789", 10) && pread(fd, page, 1, 0) == 1 && page[0] == 'a';
	step("MAP_SHARED: msync writes what the program changed to the file", ok, "errno %d", errno);
	m[100] = 'Z';
	ok = munmap(m, 8192) == 0 && pread(fd, page, 1, 100) == 1 && page[0] == 'Z';
	step("and so does munmap", ok, "'%c'", page[0]);
	int ro = open(path, O_RDONLY);
	char *r = mmap(NULL, 4096, PROT_READ, MAP_SHARED, ro, 4096);
	ok = r != MAP_FAILED && !memcmp(r, "6789", 4) && mprotect(r, 4096, PROT_READ | PROT_WRITE) == -1 && errno == EACCES;
	ok = ok && mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ro, 0) == MAP_FAILED && errno == EACCES;
	ok = ok && mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, ro, 0) == MAP_FAILED && errno == EACCES;
	close(ro); /* the mapping keeps the file */
	ok = ok && r[0] == '6' && munmap(r, 4096) == 0;
	step("a read-only file: mapped from an offset, never writable, never executable", ok, "errno %d", errno);
	if (linked) {
		volatile unsigned *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		ok = p != MAP_FAILED;
		if (ok) {
			p[0] = 7;
			p[1] = 0;
			int c1 = start("mapinc", path, -1, -1), c2 = start("mapinc", path, -1, -1);
			int r1 = finish(c1), r2 = finish(c2);
			unsigned counted = p[1], on_disk = 0;
			ok = r1 == 0 && r2 == 0 && counted == 2000 && munmap((void *)p, 8192) == 0 && pread(fd, &on_disk, 4, 4) == 4 && on_disk == 2000;
			step("two children and the parent share the mapping's memory", ok, "children %d %d, counted %u, in the file %u", r1, r2, counted, on_disk);
		} else {
			step("two children and the parent share the mapping's memory", 0, "errno %d", errno);
		}
	}
	close(fd);
}

static void semaphores(int linked)
{
	sem_unlink(SEM);
	sem_t *s = sem_open(SEM, O_CREAT | O_EXCL, 0600, 1), *again = sem_open(SEM, 0);
	int value = -1;
	int ok = s != SEM_FAILED && again == s && sem_getvalue(s, &value) == 0 && value == 1 && sem_trywait(s) == 0 && sem_trywait(s) == -1 && errno == EAGAIN;
	ok = ok && sem_open(SEM, O_CREAT | O_EXCL, 0600, 1) == SEM_FAILED && errno == EEXIST;
	step("sem_open: a named semaphore, found again by its name", ok, "value %d (errno %d)", value, errno);
	if (ok && linked) {
		pid_t pid = start("sempost", SEM, -1, -1);
		struct timespec until;
		clock_gettime(CLOCK_REALTIME, &until);
		until.tv_sec += 5;
		long t0 = ms_now();
		int got = sem_timedwait(s, &until) == 0;
		step("a child's sem_post ends the parent's sem_wait", got && finish(pid) == 0, "after %ld ms (errno %d)", ms_now() - t0, errno);
	}
	if (s != SEM_FAILED) {
		ok = sem_close(s) == 0 && sem_close(again) == 0 && sem_unlink(SEM) == 0 && sem_open(SEM, 0) == SEM_FAILED && errno == ENOENT;
		step("sem_close and sem_unlink", ok, "errno %d", errno);
	}
}

static void named_sockets(int linked)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	strcpy(sa.sun_path, SOCK);
	int l = socket(AF_UNIX, SOCK_STREAM, 0), other = socket(AF_UNIX, SOCK_STREAM, 0), c = socket(AF_UNIX, SOCK_STREAM, 0);
	char buf[16] = "";
	int ok = l >= 0 && connect(c, (struct sockaddr *)&sa, sizeof sa) == -1 && errno == ECONNREFUSED;
	ok = ok && bind(l, (struct sockaddr *)&sa, sizeof sa) == 0 && bind(other, (struct sockaddr *)&sa, sizeof sa) == -1 && errno == EADDRINUSE;
	ok = ok && connect(c, (struct sockaddr *)&sa, sizeof sa) == -1 && errno == ECONNREFUSED && listen(l, 8) == 0;
	step("AF_UNIX: bind and listen; a name in use and a name nobody listens at are refused", ok, "errno %d", errno);
	struct pollfd pfd = { .fd = l, .events = POLLIN };
	ok = poll(&pfd, 1, 0) == 0 && connect(c, (struct sockaddr *)&sa, sizeof sa) == 0 && poll(&pfd, 1, 1000) == 1 && (pfd.revents & POLLIN);
	int s = ok ? accept(l, NULL, NULL) : -1;
	ok = ok && s >= 0 && write(c, "hello", 5) == 5 && read(s, buf, sizeof buf) == 5 && write(s, "back", 4) == 4 && read(c, buf, sizeof buf) == 4 && !memcmp(buf, "back", 4);
	close(c);
	ok = ok && read(s, buf, sizeof buf) == 0;
	close(s);
	step("a connection inside the program: poll, accept, both ways, end of data", ok, "errno %d", errno);
	if (linked) {
		pid_t pid = start("unixc", SOCK, -1, -1);
		ok = poll(&pfd, 1, 5000) == 1;
		s = ok ? accept(l, NULL, NULL) : -1;
		ok = ok && s >= 0 && read(s, buf, sizeof buf) == 4 && !memcmp(buf, "ping", 4) && write(s, "pong", 4) == 4;
		close(s);
		int r = finish(pid);
		step("a connection from a child process", ok && r == 0, "child said %d (errno %d)", r, errno);
	}
	fcntl(l, F_SETFL, O_NONBLOCK);
	ok = accept(l, NULL, NULL) == -1 && errno == EAGAIN;
	close(l);
	/* The name is free once its listener is closed. */
	ok = ok && bind(other, (struct sockaddr *)&sa, sizeof sa) == 0;
	close(other);
	step("nothing waiting: EAGAIN; a closed listener's name is free", ok, "errno %d", errno);
}

/* --- cancellation ------------------------------------------------------------------------ */

static int cleaned;
static sem_t ready;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;

static void cleanup(void *arg)
{
	cleaned += (int)(long)arg;
}

static void *in_read(void *arg)
{
	char c;
	pthread_cleanup_push(cleanup, (void *)1L);
	sem_post(&ready);
	(void)!read(*(int *)arg, &c, 1);
	pthread_cleanup_pop(0);
	return NULL;
}

static void *in_sleep(void *arg)
{
	(void)arg;
	pthread_cleanup_push(cleanup, (void *)10L);
	sem_post(&ready);
	sleep(30);
	pthread_cleanup_pop(0);
	return NULL;
}

static void unlock(void *arg)
{
	cleaned += 100;
	pthread_mutex_unlock(arg);
}

static void *in_cond(void *arg)
{
	(void)arg;
	pthread_mutex_lock(&mutex);
	pthread_cleanup_push(unlock, &mutex);
	sem_post(&ready);
	for (;;) pthread_cond_wait(&cond, &mutex);
	pthread_cleanup_pop(0);
	return NULL;
}

static volatile unsigned long spins;

static void *busy(void *arg)
{
	(void)arg;
	pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, NULL);
	sem_post(&ready);
	for (;;) spins++;
	return NULL;
}

static void *deaf(void *arg)
{
	(void)arg;
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
	sem_post(&ready);
	/* (The request's signal ends a sleep early, as any handled signal does.) */
	for (long t0 = ms_now(); ms_now() - t0 < 200;) usleep(20000);
	cleaned += 1000;
	pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL);
	pthread_testcancel();
	cleaned += 5000;
	return NULL;
}

static int cancel_one(void *(*f)(void *), void *arg, long *took)
{
	pthread_t t;
	void *result = NULL;
	if (pthread_create(&t, NULL, f, arg)) return 0;
	sem_wait(&ready);
	usleep(20000);
	long t0 = ms_now();
	int ok = pthread_cancel(t) == 0 && pthread_join(t, &result) == 0 && result == PTHREAD_CANCELED;
	*took = ms_now() - t0;
	return ok;
}

static void cancellation(void)
{
	int p[2];
	long took = 0;
	sem_init(&ready, 0, 0);
	int ok = pipe(p) == 0 && cancel_one(in_read, &p[0], &took) && cleaned == 1 && took < 1000;
	step("pthread_cancel ends a thread blocked in read; its cleanup runs", ok, "%ld ms, cleanup %d", took, cleaned);
	ok = cancel_one(in_sleep, NULL, &took) && cleaned == 11 && took < 1000;
	step("and one in sleep", ok, "%ld ms, cleanup %d", took, cleaned);
	ok = cancel_one(in_cond, NULL, &took) && cleaned == 111 && pthread_mutex_trylock(&mutex) == 0;
	pthread_mutex_unlock(&mutex);
	step("and one in pthread_cond_wait, holding the mutex in its cleanup", ok, "%ld ms, cleanup %d", took, cleaned);
	ok = cancel_one(busy, NULL, &took) && took < 1000;
	step("asynchronous cancellation ends a thread that makes no calls", ok, "%ld ms, after %lu rounds", took, spins);
	ok = cancel_one(deaf, NULL, &took) && cleaned == 1111 && took >= 100;
	step("a thread with cancellation disabled is cancelled when it enables it", ok, "%ld ms, cleanup %d", took, cleaned);
	/* The pipe still works: nothing was left locked by the cancelled read. */
	char c = 0;
	ok = write(p[1], "k", 1) == 1 && read(p[0], &c, 1) == 1 && c == 'k';
	step("the pipe a thread was cancelled on still works", ok, "");
	close(p[0]);
	close(p[1]);
}

/* --- TCP sockets across posix_spawn (as the workload c-sock-check) ------------------------ */

/* A service's first process starts in its home, the only folder the store lets it write
 * (/var/<name>), with HOME naming it and TMPDIR a tmp folder in it that is empty at start. */
static void service_home(void)
{
	char cwd[128] = "", path[200];
	const char *home = getenv("HOME"), *tmp = getenv("TMPDIR");
	int ok = getcwd(cwd, sizeof cwd) && home && !strcmp(cwd, home) && !strcmp(home, "/var/c-sock-check");
	step("a service starts in its home", ok, "cwd %s, HOME %s", cwd, home ? home : "(none)");
	ok = tmp && !strncmp(tmp, cwd, strlen(cwd)) && !strcmp(tmp + strlen(cwd), "/tmp");
	step("TMPDIR is the tmp folder in it", ok, "%s", tmp ? tmp : "(none)");
	if (!home || !tmp) return;
	/* What an earlier run left is gone; a file is left for the next run to miss. */
	snprintf(path, sizeof path, "%s/left-by-a-run", tmp);
	int gone = access(path, F_OK) == -1 && errno == ENOENT;
	int fd = open(path, O_WRONLY | O_CREAT, 0600);
	ok = fd >= 0 && write(fd, "x", 1) == 1;
	if (fd >= 0) close(fd);
	step("the tmp folder is empty at start and can be written", gone && ok, "left over: %s, errno %d", gone ? "no" : "yes", errno);
	/* A path without a folder is in the home. */
	fd = open("home-check", O_WRONLY | O_CREAT | O_TRUNC, 0600);
	snprintf(path, sizeof path, "%s/home-check", home);
	ok = fd >= 0 && access(path, F_OK) == 0;
	if (fd >= 0) close(fd);
	unlink("home-check");
	step("a file named without a folder is made in the home", ok, "errno %d", errno);
	/* Outside the home the store refuses, as before. */
	fd = open("/outside-the-home", O_WRONLY | O_CREAT, 0600);
	step("outside its home a service may not write", fd == -1 && errno == EACCES, "fd %d errno %d", fd, errno);
	if (fd >= 0) close(fd);
	/* /tmp is that folder: what names /tmp itself works and stays the service's own. */
	FILE *f = tmpfile();
	ok = f && fputs("t", f) >= 0 && fflush(f) == 0;
	if (f) fclose(f);
	step("tmpfile() works", ok, "errno %d", errno);
	char name[] = "/tmp/c-posix-XXXXXX";
	fd = mkstemp(name);
	snprintf(path, sizeof path, "%s/%s", tmp, name + 5);
	ok = fd >= 0 && write(fd, "m", 1) == 1 && access(path, F_OK) == 0;
	if (fd >= 0) close(fd);
	step("mkstemp under /tmp makes the file in the service's tmp folder", ok, "%s is %s (errno %d)", name, path, errno);
	ok = unlink(name) == 0 && access(path, F_OK) == -1;
	step("and it is removed by its /tmp name", ok, "errno %d", errno);
	/* Another service's folders are not this one's, by any name. */
	int made = mkdir("/var/another-service", 0755), other = open("/var/another-service/tmp/x", O_WRONLY | O_CREAT, 0600);
	step("another service's tmp folder cannot be made or written", made == -1 && other == -1, "mkdir %d, open %d, errno %d", made, other, errno);
	if (other >= 0) close(other);
	self = "c-sock-child";
	int rc = finish(start("sockhome", "", -1, -1));
	step("a child has its parent's folder, HOME and TMPDIR", rc == 0, "exit %d", rc);
}

/* A look at a connection's bytes without taking them, and edge-triggered reports for a
 * socket that was emptied or filled since the last wait (what nginx relies on). */
static void edges(int l, int port)
{
	struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	int a = socket(AF_INET, SOCK_STREAM, 0), b = -1;
	if (connect(a, (struct sockaddr *)&to, sizeof to) == 0) b = accept(l, NULL, NULL);
	if (b < 0) {
		step("a process connects to its own listener", 0, "errno %d", errno);
		close(a);
		return;
	}
	char buf[256] = "";
	write(a, "hello", 5);
	ssize_t p1 = recv(b, buf, 1, MSG_PEEK), p2 = recv(b, buf + 1, 3, MSG_PEEK), all = recv(b, buf + 8, 16, 0);
	step("recv with MSG_PEEK shows a connection's bytes and leaves them for the next receive", p1 == 1 && buf[0] == 'h' && p2 == 3 && !memcmp(buf + 1, "hel", 3) && all == 5 && !memcmp(buf + 8, "hello", 5),
		"%zd, %zd, then %zd", p1, p2, all);
	errno = 0;
	ssize_t none = recv(b, buf, 16, MSG_DONTWAIT);
	int e = errno;
	step("recv with MSG_DONTWAIT on an empty connection that blocks is EAGAIN at once", none == -1 && e == EAGAIN, "%zd, errno %d", none, e);

	fcntl(b, F_SETFL, fcntl(b, F_GETFL) | O_NONBLOCK);
	int ep = epoll_create1(0);
	struct epoll_event ev = { .events = EPOLLIN | EPOLLRDHUP | EPOLLET, .data.fd = b }, got[2];
	epoll_ctl(ep, EPOLL_CTL_ADD, b, &ev);
	write(a, "0123456789", 10);
	int n1 = epoll_wait(ep, got, 2, 3000);
	ssize_t r1 = read(b, buf, 100);		/* fewer than asked for: the socket is empty */
	write(a, "more", 4);
	int n2 = epoll_wait(ep, got, 2, 3000);
	ssize_t r2 = read(b, buf, 100);
	step("edge-triggered: bytes that arrive after a short read are a new report (no wait in between, no read up to EAGAIN)",
		n1 == 1 && r1 == 10 && n2 == 1 && (got[0].events & EPOLLIN) && r2 == 4, "wait %d, read %zd, wait %d, read %zd", n1, r1, n2, r2);

	ev.events = EPOLLOUT | EPOLLET;
	epoll_ctl(ep, EPOLL_CTL_MOD, b, &ev);
	int w0 = epoll_wait(ep, got, 2, 3000);
	static char block[65536];
	memset(block, 'w', sizeof block);
	size_t sent = 0, taken = 0;
	int stuck = 0;
	for (int i = 0; i < 400 && !stuck; i++) {
		ssize_t w = write(b, block, sizeof block);
		if (w > 0) sent += (size_t)w;
		if (w < (ssize_t)sizeof block) stuck = 1;
	}
	int quiet = epoll_wait(ep, got, 2, 0);	/* full: nothing to report */
	struct timeval limit = { 5, 0 };
	setsockopt(a, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
	while (taken < sent) {
		ssize_t r = read(a, block, sizeof block);
		if (r <= 0) break;
		taken += (size_t)r;
	}
	int w1 = epoll_wait(ep, got, 2, 3000);
	step("edge-triggered: a socket that was filled and then read by its peer is reported writable again",
		w0 == 1 && stuck && quiet == 0 && taken == sent && w1 == 1 && (got[0].events & EPOLLOUT), "first %d, filled with %zu bytes (%d), then %d, peer read %zu, then %d", w0, sent, stuck, quiet, taken, w1);
	close(ep);
	close(a);
	close(b);
}

static void sockets(void)
{
	self = "c-sock-child";
	/* This interface's address: what a datagram socket would send from. */
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(9) }, mine;
	socklen_t len = sizeof mine;
	char ip[32] = "";
	int u = socket(AF_INET, SOCK_DGRAM, 0);
	inet_pton(AF_INET, "10.0.2.2", &sa.sin_addr);
	int ok = connect(u, (struct sockaddr *)&sa, sizeof sa) == 0 && getsockname(u, (struct sockaddr *)&mine, &len) == 0 && inet_ntop(AF_INET, &mine.sin_addr, ip, sizeof ip) && mine.sin_addr.s_addr != 0;
	close(u);
	struct sockaddr_in at = { .sin_family = AF_INET, .sin_port = htons(PORT) };
	int l = socket(AF_INET, SOCK_STREAM, 0);
	ok = ok && bind(l, (struct sockaddr *)&at, sizeof at) == 0 && listen(l, 8) == 0;
	step("a workload listens on its own address", ok, "%s port %d (errno %d)", ip, PORT, errno);
	if (!ok) return;
	edges(l, PORT);
	/* The clients are children too, on this interface: they reach the listener over
	 * the network's loopback address. */
	strcpy(ip, "127.0.0.1");
	/* (No step waits for ever on a client that did not come.) */
	struct timeval limit = { 5, 0 };
	setsockopt(l, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);

	/* The parent accepts and hands the connection to a child; it closes its own copy. */
	pid_t client = start("sockc", ip, -1, -1);
	if (client < 0) {
		step("a child on the workload's network is started", 0, "errno %d", errno);
		return;
	}
	int c = accept(l, NULL, NULL);
	pid_t server = c >= 0 ? start("sockserve", "", c, c) : -1;
	close(c);
	int rs = finish(server), rc = finish(client);
	step("a child serves a connection its parent accepted; it ends when the child closes it", rs == 0 && rc == 'y', "server %d, client %d", rs, rc);

	/* A child inherits the listening socket and accepts itself. */
	server = start("sockaccept", "", l, -1);
	client = start("sockc", ip, -1, -1);
	rs = finish(server);
	rc = finish(client);
	step("a child accepts on the listening socket it inherited", rs == 0 && rc == 'a', "server %d, client %d", rs, rc);

	/* A child that holds a connection is killed: the connection ends for its peer. */
	client = start("sockw", ip, -1, -1);
	c = accept(l, NULL, NULL);
	pid_t holder = c >= 0 ? start("sockhold", "", c, c) : -1;
	close(c);
	usleep(200000);
	long t0 = ms_now();
	ok = holder > 0 && kill(holder, SIGKILL) == 0;
	int status = 0;
	waitpid(holder, &status, 0);
	rc = finish(client);
	step("a killed child's hold goes: the peer sees the connection end", ok && rc == 0, "client %d, %ld ms after the kill", rc, ms_now() - t0);

	/* The process that accepted a connection is killed while its child holds it: the
	 * connection lives, and the child answers on it afterwards. */
	int p[2];
	char g = 0;
	ok = pipe(p) == 0;
	pid_t mid = start("sockmid", "", l, p[1]);
	close(p[1]);
	client = start("sockc", ip, -1, -1);
	/* No call of this step waits for ever, and a failure says everything it knows. */
	long began = ms_now();
	struct pollfd said = { .fd = p[0], .events = POLLIN };
	errno = 0;
	int ready = ok ? poll(&said, 1, 20000) : -1, e_poll = errno;
	errno = 0;
	ssize_t got_g = ready > 0 ? read(p[0], &g, 1) : -2;
	int e_read = errno;
	long at_g = ms_now() - began;
	errno = 0;
	int killed = mid > 0 ? kill(mid, SIGKILL) : -2, e_kill = errno, st_mid = 0, st_client = 0;
	pid_t w_mid = -2, w_client = -2;
	for (int i = 0; i < 100 && mid > 0 && (w_mid = waitpid(mid, &st_mid, WNOHANG)) == 0; i++) usleep(100000);
	long at_mid = ms_now() - began;
	for (int i = 0; i < 200 && client > 0 && (w_client = waitpid(client, &st_client, WNOHANG)) == 0; i++) usleep(100000);
	long at_client = ms_now() - began;
	rc = w_client == client && WIFEXITED(st_client) ? WEXITSTATUS(st_client) : -1;
	ok = ok && got_g == 1 && g == 'G' && killed == 0;
	step("a connection outlives the killed process that accepted it, held by that one's child", ok && rc == 'y', "client %d", rc);
	if (!(ok && rc == 'y')) {
		/* The client's exit: 100 + errno of connect, 11 write, 13 a wrong or no answer,
		 * 14 no end after the answer; -1 with wait 0: it never ended (killed now). */
		printf("c-posix-check: diag  outlives: me %d, mid %d, client %d; mid's word: poll %d (errno %d), read %zd (errno %d), byte %d, after %ld ms; "
		       "kill %d (errno %d); mid: wait %d, status %#x, at %ld ms; client: wait %d, status %#x (exited %d code %d, signal %d), at %ld ms\n",
			(int)getpid(), (int)mid, (int)client, ready, e_poll, got_g, e_read, g, at_g, killed, e_kill, (int)w_mid, st_mid, at_mid,
			(int)w_client, st_client, WIFEXITED(st_client), WIFEXITED(st_client) ? WEXITSTATUS(st_client) : -1, WIFSIGNALED(st_client) ? WTERMSIG(st_client) : 0, at_client);
		fflush(stdout);
		if (w_client == 0) { kill(client, SIGKILL); waitpid(client, &st_client, 0); }
		if (w_mid == 0) waitpid(mid, &st_mid, 0);
	}
	close(p[0]);

	/* The listener is still this process's: one more round. */
	client = start("sockc", ip, -1, -1);
	c = accept(l, NULL, NULL);
	char buf[8] = "";
	ok = c >= 0 && read(c, buf, sizeof buf) == 2 && write(c, "yo:hi", 5) == 5;
	close(c);
	rc = finish(client);
	step("and the listening socket is still the parent's", ok && rc == 'y', "client %d", rc);

	/* Descriptors passed over a socket pair (SCM_RIGHTS). Inside this process first:
	 * a pipe's reading end goes over a pair and comes out as a new descriptor of it. */
	int sv[2], pp[2], got[4] = { -1, -1, -1, -1 };
	char text[32] = "";
	ok = socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(pp) == 0;
	ok = ok && send_fds(sv[0], "inside", &pp[0], 1) == 6;
	int n = ok ? recv_fds(sv[1], text, sizeof text, got, 4) : -1;
	ok = ok && n == 1 && !strcmp(text, "inside") && got[0] != pp[0] && close(pp[0]) == 0 && write(pp[1], "z", 1) == 1 && read(got[0], text, 1) == 1 && text[0] == 'z';
	step("a pipe's end passed over a socket pair inside the process is read through the new descriptor", ok, "%d descriptors, errno %d", n, errno);
	close(got[0]);
	close(pp[1]);
	close(sv[0]);
	close(sv[1]);

	/* To a child: the listening socket and a pipe's writing end in one message, this
	 * process's own copies closed before the child has received them. The child
	 * accepts, and passes the connection back; this process answers the client on it. */
	ok = socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(pp) == 0;
	pid_t taker = start("passrecv", "", sv[1], -1);
	close(sv[1]);
	int both[2] = { dup(l), pp[1] };
	ok = ok && taker > 0 && send_fds(sv[0], "take these", both, 2) == 10;
	close(both[0]);
	close(pp[1]);
	client = start("sockc", ip, -1, -1);
	g = 0;
	ok = ok && read(pp[0], &g, 1) == 1 && g == 'P' && read(pp[0], &g, 1) == 0;
	step("a child writes into the pipe end that was passed to it, and the pipe ends when the child closes it", ok, "errno %d", errno);
	got[0] = -1;
	n = recv_fds(sv[0], text, sizeof text, got, 4);
	rs = finish(taker);
	memset(buf, 0, sizeof buf);
	ok = n == 1 && !strcmp(text, "a connection") && read(got[0], buf, sizeof buf) == 2 && !memcmp(buf, "hi", 2) && write(got[0], "pb:hi", 5) == 5;
	close(got[0]);
	rc = finish(client);
	step("a child accepts on the listening socket passed to it and passes the connection back; the parent answers on it", ok && rs == 0 && rc == 'p', "child %d, client %d, %d descriptors, errno %d", rs, rc, n, errno);
	close(sv[0]);
	close(pp[0]);

	/* Passed to a child that leaves without receiving: what was on its way is closed.
	 * (First what no child could be started with either: a datagram socket is not
	 * passed to another process, and nothing of that message is sent.) */
	ok = socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(pp) == 0;
	taker = start("passdrop", "", sv[1], -1);
	close(sv[1]);
	u = epoll_create1(0);
	ssize_t sent = send_fds(sv[0], "no", &u, 1);
	int e = errno, bad = 999;
	ssize_t sent2 = send_fds(sv[0], "no", &bad, 1);
	step("an epoll instance is not passed to another process (EINVAL), nor a descriptor that is not open (EBADF)", ok && sent == -1 && e == EINVAL && sent2 == -1 && errno == EBADF, "%zd %d, %zd %d", sent, e, sent2, errno);
	close(u);
	ok = ok && send_fds(sv[0], "x", &pp[1], 1) == 1;
	close(pp[1]);
	rs = finish(taker);
	struct pollfd pfd = { pp[0], POLLIN, 0 };
	ok = ok && rs == 0 && poll(&pfd, 1, 5000) == 1 && read(pp[0], &g, 1) == 0;
	step("what was passed to a child that left without receiving it is closed (the pipe ends)", ok, "child %d, errno %d", rs, errno);
	close(sv[0]);
	close(pp[0]);

	close(l);

	/* A process ended without closing anything (SIGKILL: its C library never runs
	 * again): netd is told by procd and closes the sockets it made, at once. */
	int op[2];
	struct sockaddr_in own = { .sin_family = AF_INET, .sin_port = htons(PORT + 7) };
	ok = pipe(op) == 0;
	pid_t owner = start("ownsock", "7107", -1, op[1]);
	close(op[1]);
	ok = ok && owner > 0 && read(op[0], &g, 1) == 1 && g == 'L';
	int l2 = socket(AF_INET, SOCK_STREAM, 0), d2 = socket(AF_INET, SOCK_DGRAM, 0);
	int busy = bind(l2, (struct sockaddr *)&own, sizeof own) == 0 && listen(l2, 4) == -1 && errno == EADDRINUSE;
	int busy2 = bind(d2, (struct sockaddr *)&own, sizeof own) == -1 && errno == EADDRINUSE;
	long k0 = ms_now(), took = -1;
	kill(owner, SIGKILL);
	finish(owner);
	for (int i = 0; i < 100 && took < 0; i++) {
		if (listen(l2, 4) == 0) took = ms_now() - k0;
		else usleep(10000);
	}
	int freed2 = bind(d2, (struct sockaddr *)&own, sizeof own) == 0;
	step("a killed process's own listener and datagram socket are closed by netd: their port can be taken again", ok && busy && busy2 && took >= 0 && freed2, "held before: %d %d; listening again %ld ms after the kill; datagram port free: %d (errno %d)", busy, busy2, took, freed2, errno);
	close(d2);
	close(op[0]);

	/* Three processes wait at one listener, each with its own epoll: every
	 * connection is accepted, and they take turns. (Over the loopback address: a
	 * workload does not reach its own interface's address from inside.) */
	enum { WAITERS = 3, CONNS = 30 };
	pid_t w[WAITERS];
	int rp[2], n_by[WAITERS] = {0}, lost = 0;
	char letter[2] = "a";
	ok = pipe(rp) == 0;
	struct sockaddr_in at3 = { .sin_family = AF_INET, .sin_port = htons(PORT + 8) };
	int l3 = socket(AF_INET, SOCK_STREAM, 0);
	ok = ok && bind(l3, (struct sockaddr *)&at3, sizeof at3) == 0 && listen(l3, 16) == 0;
	for (int i = 0; i < WAITERS; i++, letter[0]++) w[i] = start("epacc", letter, l3, rp[1]);
	close(rp[1]);
	for (int i = 0; i < WAITERS; i++) ok = ok && w[i] > 0 && read(rp[0], &g, 1) == 1 && g == 'R';
	long a0 = ms_now();
	for (int i = 0; i < CONNS; i++) {
		int c = socket(AF_INET, SOCK_STREAM, 0);
		struct sockaddr_in to = at3;
		to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		struct timeval tv = { 5, 0 };
		setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
		char who = 0;
		if (connect(c, (struct sockaddr *)&to, sizeof to) == 0 && read(c, &who, 1) == 1 && who >= 'a' && who < 'a' + WAITERS) n_by[who - 'a']++;
		else lost++;
		close(c);
	}
	long all = ms_now() - a0;
	for (int i = 0; i < WAITERS; i++) {
		kill(w[i], SIGKILL);
		finish(w[i]);
	}
	step("three processes wait at one listener: every connection is accepted, and each gets its share", ok && lost == 0 && n_by[0] >= 5 && n_by[1] >= 5 && n_by[2] >= 5, "%d %d %d of %d, %d lost, %ld ms", n_by[0], n_by[1], n_by[2], CONNS, lost, all);
	close(rp[0]);
	close(l2);
	close(l3);

	/* A datagram socket goes to another process over a socket pair and stays when
	 * the sender closes its own: the child answers what is sent to it. */
	struct sockaddr_in ua = { .sin_family = AF_INET, .sin_port = htons(PORT + 9), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	int us = socket(AF_INET, SOCK_DGRAM, 0), uc = socket(AF_INET, SOCK_DGRAM, 0), up[2];
	ok = socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(up) == 0 && bind(us, (struct sockaddr *)&ua, sizeof ua) == 0;
	pid_t ut = start("udptake", "", sv[1], up[1]);
	close(sv[1]);
	close(up[1]);
	ok = ok && send_fds(sv[0], "u", &us, 1) == 1 && read(up[0], &g, 1) == 1 && g == 'T';
	close(us);
	struct timeval utv = { 5, 0 };
	setsockopt(uc, SOL_SOCKET, SO_RCVTIMEO, &utv, sizeof utv);
	char pong[8] = "";
	ssize_t us_sent = sendto(uc, "ping", 4, 0, (struct sockaddr *)&ua, sizeof ua), ur = recv(uc, pong, sizeof pong, 0);
	rs = finish(ut);
	step("a datagram socket is passed to another process and stays when the sender closes its own", ok && us_sent == 4 && ur == 4 && !memcmp(pong, "pong", 4) && rs == 0, "sent %zd, answer %zd, child %d, errno %d", us_sent, ur, rs, errno);
	close(uc);
	close(sv[0]);
	close(up[0]);

	/* A connected datagram socket keeps its peer when it is passed. */
	struct sockaddr_in pa = { .sin_family = AF_INET, .sin_port = htons(PORT + 13), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	int pr = socket(AF_INET, SOCK_DGRAM, 0), pc = socket(AF_INET, SOCK_DGRAM, 0), psv[2];
	ok = socketpair(AF_UNIX, SOCK_STREAM, 0, psv) == 0 && bind(pr, (struct sockaddr *)&pa, sizeof pa) == 0 && connect(pc, (struct sockaddr *)&pa, sizeof pa) == 0;
	pid_t pt = start("udppeer", "", psv[1], -1);
	close(psv[1]);
	ok = ok && send_fds(psv[0], "u", &pc, 1) == 1;
	close(pc);
	setsockopt(pr, SOL_SOCKET, SO_RCVTIMEO, &utv, sizeof utv);
	char word[8] = "";
	long pt0 = ms_now();
	errno = 0;
	ssize_t pn = recv(pr, word, sizeof word, 0);
	int pe = errno;
	long ptook = ms_now() - pt0;
	rs = finish(pt);
	step("a connected datagram socket keeps its peer when it is passed: getpeername there, and send without an address arrives", ok && pn == 4 && !memcmp(word, "peer", 4) && rs == 0, "received %zd (%s, after %ld ms), child %d", pn, strerror(pe), ptook, rs);
	close(pr);
	close(psv[0]);

	/* A bound socket that does not listen yet goes to two processes, and each
	 * listens on it: one listener, as on Linux, and both accept. */
	struct sockaddr_in ba = { .sin_family = AF_INET, .sin_port = htons(PORT + 10) };
	int bs = socket(AF_INET, SOCK_STREAM, 0), bp[2], by[2] = {0}, blost = 0, pairs[2][2];
	pid_t bw[2];
	ok = bind(bs, (struct sockaddr *)&ba, sizeof ba) == 0 && pipe(bp) == 0;
	letter[0] = 'a';
	for (int i = 0; i < 2; i++, letter[0]++) {
		ok = ok && socketpair(AF_UNIX, SOCK_STREAM, 0, pairs[i]) == 0;
		bw[i] = start("passacc", letter, pairs[i][1], bp[1]);
		close(pairs[i][1]);
		ok = ok && send_fds(pairs[i][0], "b", &bs, 1) == 1;
	}
	close(bp[1]);
	close(bs);
	for (int i = 0; i < 2; i++) ok = ok && read(bp[0], &g, 1) == 1 && g == 'R';
	ba.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	for (int i = 0; i < 20 && ok; i++) {
		int c = socket(AF_INET, SOCK_STREAM, 0);
		struct timeval tv = { 5, 0 };
		setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
		char who = 0;
		if (connect(c, (struct sockaddr *)&ba, sizeof ba) == 0 && read(c, &who, 1) == 1 && (who == 'a' || who == 'b')) by[who - 'a']++;
		else blost++;
		close(c);
	}
	for (int i = 0; i < 2; i++) {
		kill(bw[i], SIGKILL);
		finish(bw[i]);
		close(pairs[i][0]);
	}
	step("a bound socket passed to two processes before it listens is one listener: both listen and both accept", ok && blost == 0 && by[0] >= 3 && by[1] >= 3, "%d %d of 20, %d lost, errno %d", by[0], by[1], blost, errno);
	close(bp[0]);

	/* The same for a bound socket two children inherit at their start; and the
	 * workload reaches its own listener by its interface's address as well as by
	 * the loopback address (every second connection goes that way). */
	struct sockaddr_in ia = { .sin_family = AF_INET, .sin_port = htons(PORT + 11) };
	int is = socket(AF_INET, SOCK_STREAM, 0), ip2[2], iby[2] = {0}, ilost = 0, own_ok = 0;
	pid_t iw[2];
	ok = bind(is, (struct sockaddr *)&ia, sizeof ia) == 0 && pipe(ip2) == 0;
	letter[0] = 'a';
	for (int i = 0; i < 2; i++, letter[0]++) iw[i] = start("inhacc", letter, is, ip2[1]);
	close(ip2[1]);
	close(is);
	for (int i = 0; i < 2; i++) ok = ok && iw[i] > 0 && read(ip2[0], &g, 1) == 1 && g == 'R';
	for (int i = 0; i < 20 && ok; i++) {
		int c = socket(AF_INET, SOCK_STREAM, 0);
		struct timeval tv = { 5, 0 };
		setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
		char who = 0;
		ia.sin_addr.s_addr = i & 1 ? mine.sin_addr.s_addr : htonl(INADDR_LOOPBACK);
		if (connect(c, (struct sockaddr *)&ia, sizeof ia) == 0 && read(c, &who, 1) == 1 && (who == 'a' || who == 'b')) {
			iby[who - 'a']++;
			own_ok += i & 1;
		} else {
			ilost++;
			close(c);
			break;
		}
		close(c);
	}
	for (int i = 0; i < 2; i++) {
		kill(iw[i], SIGKILL);
		finish(iw[i]);
	}
	step("a bound socket two children inherit is one listener, reached by the loopback and by the interface's own address", ok && ilost == 0 && iby[0] >= 3 && iby[1] >= 3 && own_ok == 10, "%d %d of 20, %d by its own address, %d lost, errno %d", iby[0], iby[1], own_ok, ilost, errno);
	close(ip2[0]);

	/* What this workload sends to its own address stays in its own interface: a port
	 * nobody here listens on is refused at once by both of its local addresses, also
	 * while another workload (c-sock-peer, if it runs) listens on that port. */
	int refused[2] = {0}, errs[2] = {0};
	long r0 = ms_now();
	for (int i = 0; i < 2; i++) {
		int c = socket(AF_INET, SOCK_STREAM, 0);
		struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(PORT + 12) };
		to.sin_addr.s_addr = i ? mine.sin_addr.s_addr : htonl(INADDR_LOOPBACK);
		refused[i] = connect(c, (struct sockaddr *)&to, sizeof to) == -1;
		errs[i] = errno;
		close(c);
	}
	long rt = ms_now() - r0;
	step("a port nobody in this workload listens on is refused by its loopback and its own address", refused[0] && refused[1] && errs[0] == ECONNREFUSED && errs[1] == ECONNREFUSED && rt < 3000, "loopback %d (errno %d), own address %d (errno %d), %ld ms", refused[0], errs[0], refused[1], errs[1], rt);
}

/* `run c-app-check`: the archive the manifest carries, read-only at /app
 * (docs/proposals/2026-11-29-native-node.md, "An app folder beside a native program"). */
static void app_folder(void)
{
	char buf[64] = {0};
	struct stat st = {0};
	int fd = open("/app/hello.txt", O_RDONLY);
	ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof buf - 1);
	int stated = fd >= 0 && fstat(fd, &st) == 0;
	step("a file of the archive is opened and read at /app; fstat tells its size; it cannot be written", n == 19 && !strcmp(buf, "hello from the app\n") && stated && st.st_size == 19 && S_ISREG(st.st_mode) && access("/app/hello.txt", W_OK) == -1 && open("/app/hello.txt", O_WRONLY) == -1, "%zd %s", n, buf);
	char two[3] = {0};
	off_t end = fd < 0 ? -1 : lseek(fd, 0, SEEK_END);
	step("pread at a position; lseek to the end", fd >= 0 && pread(fd, two, 2, 6) == 2 && !strcmp(two, "fr") && end == 19 && read(fd, buf, 1) == 0, "%s %ld", two, (long)end);
	if (fd >= 0) close(fd);
	struct stat dir = {0}, deep = {0};
	int a = stat("/app", &dir), b = stat("/app/dir/deeper/last.bin", &deep), c = stat("/app/dir/", &st);
	step("stat: /app and its folders are folders, a file three levels down has its size", a == 0 && S_ISDIR(dir.st_mode) && b == 0 && deep.st_size == 5000 && c == 0 && S_ISDIR(st.st_mode), "%d %d %d", a, b, c);
	int names = 0, wrong = 0;
	__auto_type d = opendir("/app"); /* (DIR is this file's folder name) */
	for (struct dirent *e; d && (e = readdir(d));) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
		if (!strcmp(e->d_name, "hello.txt") && e->d_type == DT_REG) names |= 1;
		else if (!strcmp(e->d_name, "dir") && e->d_type == DT_DIR) names |= 2;
		else wrong++;
	}
	if (d) closedir(d);
	step("its listing: hello.txt and dir, nothing else", names == 3 && wrong == 0, "%d %d", names, wrong);
	int w = open("/app/hello.txt", O_WRONLY), we = errno;
	int cr = open("/app/new.txt", O_WRONLY | O_CREAT, 0644), ce = errno;
	int miss = open("/app/none.txt", O_RDONLY), me = errno;
	step("nothing in it can be written or made (EROFS); a name it lacks is ENOENT; access says read, not write", w == -1 && we == EROFS && cr == -1 && ce == EROFS && miss == -1 && me == ENOENT && access("/app/hello.txt", R_OK) == 0 && access("/app/hello.txt", W_OK) == -1 && unlink("/app/hello.txt") == -1, "%d %d %d", we, ce, me);
}

/* Symbolic links (`run c-posix-check links`): the C library's own, over store files. */
static void put_file(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd >= 0) {
		write(fd, text, strlen(text));
		close(fd);
	}
}

static int file_is(const char *path, const char *text)
{
	char buf[64] = "";
	int fd = open(path, O_RDONLY);
	ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof buf - 1);
	if (fd >= 0) close(fd);
	return n >= 0 && !strcmp(buf, text);
}

static void links(const char *base)
{
	char buf[256];
	struct stat st, lst;
	mkdir("/var", 0755);
	mkdir(base, 0755);
	/* (What an earlier run left.) */
	const char *old[] = { "L/loop1", "L/loop2", "L/dangling", "L/made-through", "L/moved", "L/to-file", "L/to-dir", "L/abs", "L/up", "L/real/inner/up", "L/real/inner/deep.txt", "L/real/file.txt", "L/real/new.txt", "L/hard", "L/chain1", "L/chain2", "L/out", NULL };
	chdir(base);
	for (int i = 0; old[i]; i++) unlink(old[i]);
	rmdir("L/real/inner"); rmdir("L/real"); rmdir("L");
	int ok = mkdir("L", 0755) == 0 && mkdir("L/real", 0755) == 0 && mkdir("L/real/inner", 0755) == 0;
	put_file("L/real/file.txt", "the file");
	put_file("L/real/inner/deep.txt", "deep");
	step("folders and files to point at", ok && file_is("L/real/file.txt", "the file"), "%d", errno);

	/* A folder is there because it was made, not because something is below it. */
	ok = mkdir("L/none/below", 0755) == -1 && errno == ENOENT && open("L/none/file.txt", O_WRONLY | O_CREAT, 0644) == -1 && errno == ENOENT;
	ok = ok && mkdir("L/real/inner/last", 0755) == 0 && rmdir("L/real/inner/last") == 0 && stat("L/real/inner", &st) == 0 && S_ISDIR(st.st_mode);
	step("no folder or file is made below a folder that is not there (ENOENT); an emptied folder stays", ok, "%d", errno);

	/* A link to a file, relative to the link's own folder. */
	ok = symlink("real/file.txt", "L/to-file") == 0;
	ssize_t n = readlink("L/to-file", buf, sizeof buf);
	ok = ok && n == 13 && !memcmp(buf, "real/file.txt", 13);
	ok = ok && lstat("L/to-file", &lst) == 0 && S_ISLNK(lst.st_mode) && lst.st_size == 13 && stat("L/to-file", &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 8;
	step("symlink, readlink, lstat (the link) and stat (the file) of a link to a file", ok && file_is("L/to-file", "the file"), "n %zd, errno %d", n, errno);
	step("symlink where a name is: EEXIST; readlink of a file that is no link: EINVAL", symlink("x", "L/to-file") == -1 && errno == EEXIST && readlink("L/real/file.txt", buf, sizeof buf) == -1 && errno == EINVAL, "%d", errno);

	/* A link to a folder, used in the middle of paths. */
	ok = symlink("real", "L/to-dir") == 0 && file_is("L/to-dir/file.txt", "the file") && file_is("L/to-dir/inner/deep.txt", "deep");
	ok = ok && stat("L/to-dir", &st) == 0 && S_ISDIR(st.st_mode) && lstat("L/to-dir", &lst) == 0 && S_ISLNK(lst.st_mode) && access("L/to-dir/inner/deep.txt", R_OK) == 0;
	step("a link to a folder: files below it open, stat and access through it", ok, "%d", errno);
	put_file("L/to-dir/new.txt", "made through");
	int names = 0;
	__auto_type d = opendir("L/to-dir");
	for (struct dirent *e; d && (e = readdir(d));) names += !strcmp(e->d_name, "new.txt") || !strcmp(e->d_name, "file.txt") || !strcmp(e->d_name, "inner");
	if (d) closedir(d);
	step("a file made through the link is in the real folder; the link lists as the folder", file_is("L/real/new.txt", "made through") && names == 3, "%d names", names);
	ok = chdir("L/to-dir/inner") == 0 && getcwd(buf, sizeof buf) && strstr(buf, "/L/real/inner") && !strstr(buf, "to-dir") && file_is("../file.txt", "the file");
	chdir(base);
	step("chdir through a link: the working directory is the real path, and .. is its parent", ok, "%s", buf);

	/* `..` in a target, an absolute target, a chain. */
	char abs[300];
	snprintf(abs, sizeof abs, "%s/L/real/inner", base);
	ok = symlink("../file.txt", "L/real/inner/up") == 0 && file_is("L/real/inner/up", "the file") && file_is("L/to-dir/inner/up", "the file");
	ok = ok && symlink(abs, "L/abs") == 0 && file_is("L/abs/deep.txt", "deep");
	ok = ok && symlink("to-dir", "L/chain1") == 0 && symlink("chain1/inner/up", "L/chain2") == 0 && file_is("L/chain2", "the file");
	step("a target with .., an absolute target, and a link to a link to a link", ok, "%d", errno);

	/* Loops and dangling links. */
	ok = symlink("loop2", "L/loop1") == 0 && symlink("loop1", "L/loop2") == 0;
	int o = open("L/loop1", O_RDONLY), oe = errno, s = stat("L/loop1/x", &st), se = errno;
	step("a loop of links: ELOOP, for the link and for a path through it; lstat still shows it", ok && o == -1 && oe == ELOOP && s == -1 && se == ELOOP && lstat("L/loop1", &lst) == 0 && S_ISLNK(lst.st_mode), "%d %d", oe, se);
	ok = symlink("real/none.txt", "L/dangling") == 0 && stat("L/dangling", &st) == -1 && errno == ENOENT && lstat("L/dangling", &lst) == 0 && S_ISLNK(lst.st_mode);
	put_file("L/dangling", "now there");
	step("a dangling link: stat is ENOENT, lstat is not; creating through it makes the target", ok && file_is("L/real/none.txt", "now there"), "%d", errno);
	unlink("L/real/none.txt");
	step("O_NOFOLLOW on a link: ELOOP; O_CREAT|O_EXCL on a link: EEXIST", open("L/to-file", O_RDONLY | O_NOFOLLOW) == -1 && errno == ELOOP && open("L/to-file", O_WRONLY | O_CREAT | O_EXCL, 0644) == -1 && errno == EEXIST, "%d", errno);

	/* Rename and unlink act on the link. */
	ok = rename("L/to-file", "L/moved") == 0 && lstat("L/moved", &lst) == 0 && S_ISLNK(lst.st_mode) && file_is("L/moved", "the file") && lstat("L/to-file", &lst) == -1;
	ok = ok && unlink("L/moved") == 0 && lstat("L/moved", &lst) == -1 && file_is("L/real/file.txt", "the file");
	step("rename moves the link, unlink removes it; the file stays", ok, "%d", errno);
	ok = rmdir("L/to-dir") == -1 && errno == ENOTDIR && unlink("L/to-dir") == 0 && stat("L/real/inner/deep.txt", &st) == 0;
	step("rmdir of a link to a folder: ENOTDIR; unlink removes the link, the folder stays", ok, "%d", errno);

	/* A link cannot reach what the program cannot name: another service's folder. */
	ok = symlink("/var/another-service", "L/out") == 0;
	int reach = open("L/out/secret.txt", O_WRONLY | O_CREAT, 0600), re = errno, direct = open("/var/another-service/secret.txt", O_WRONLY | O_CREAT, 0600), de = errno;
	step("a link out of the program's own folders gives what the path itself gives, no more", ok && (reach < 0) == (direct < 0) && (reach >= 0 || re == de), "through the link %s (errno %d), directly %s (errno %d)", reach < 0 ? "refused" : "allowed", re, direct < 0 ? "refused" : "allowed", de);
	if (reach >= 0) unlink("/var/another-service/secret.txt");
	if (reach >= 0) close(reach);
	if (direct >= 0) close(direct);
	for (int i = 0; old[i]; i++) unlink(old[i]);
	rmdir("L/real/inner"); rmdir("L/real");
	step("everything removed again", rmdir("L") == 0, "%d", errno);
}

/* inotify (`run c-posix-check watch`): the C library's, on the store's change notices. */
static char seen_name[256];
static unsigned seen_mask, seen_cookie;
static int seen_wd;
static char pending[4096];
static size_t pending_at, pending_len;

/* The next event of `fd` within a second: 1, or 0 when none came. */
static int event(int fd)
{
	if (pending_at >= pending_len) {
		struct pollfd p = { .fd = fd, .events = POLLIN };
		if (poll(&p, 1, 1000) <= 0) return 0;
		ssize_t n = read(fd, pending, sizeof pending);
		if (n <= 0) return 0;
		pending_at = 0, pending_len = (size_t)n;
	}
	const struct inotify_event *e = (const void *)(pending + pending_at);
	seen_wd = e->wd, seen_mask = e->mask, seen_cookie = e->cookie;
	snprintf(seen_name, sizeof seen_name, "%s", e->len ? e->name : "");
	pending_at += sizeof *e + e->len;
	return 1;
}

/* The next event is `mask` for `name` on `wd`. */
static int is_event(int fd, int wd, unsigned mask, const char *name)
{
	return event(fd) && seen_wd == wd && seen_mask == mask && !strcmp(seen_name, name);
}

static void watch(const char *base)
{
	char buf[64];
	mkdir("/var", 0755);
	mkdir(base, 0755);
	chdir(base);
	const char *old[] = { "W/a", "W/b", "W/d/x", "W/f", "W/link", NULL };
	for (int i = 0; old[i]; i++) unlink(old[i]);
	rmdir("W/d"); rmdir("W");
	int ok = mkdir("W", 0755) == 0;
	int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	int wd = inotify_add_watch(fd, "W", IN_ALL_EVENTS);
	ssize_t n = read(fd, buf, sizeof buf);
	step("an instance, a watch on a folder, and nothing to read yet (EAGAIN)", ok && fd >= 0 && wd > 0 && n == -1 && errno == EAGAIN, "%d %d %d", fd, wd, errno);

	int f = open("W/a", O_WRONLY | O_CREAT, 0644);
	ok = is_event(fd, wd, IN_CREATE, "a");
	write(f, "one", 3);
	ok = ok && is_event(fd, wd, IN_MODIFY, "a");
	close(f);
	ok = ok && is_event(fd, wd, IN_CLOSE_WRITE, "a");
	step("a file made, written and closed: IN_CREATE, IN_MODIFY, IN_CLOSE_WRITE with its name", ok, "%x %s", seen_mask, seen_name);

	chmod("W/a", 0600);
	step("chmod: IN_ATTRIB", is_event(fd, wd, IN_ATTRIB, "a"), "%x %s", seen_mask, seen_name);

	rename("W/a", "W/b");
	ok = is_event(fd, wd, IN_MOVED_FROM, "a");
	unsigned cookie = seen_cookie;
	ok = ok && is_event(fd, wd, IN_MOVED_TO, "b") && cookie != 0 && seen_cookie == cookie;
	step("rename: IN_MOVED_FROM and IN_MOVED_TO with one cookie", ok, "%x %s %u %u", seen_mask, seen_name, cookie, seen_cookie);

	mkdir("W/d", 0755);
	ok = is_event(fd, wd, IN_CREATE | IN_ISDIR, "d");
	put_file("W/d/x", "below");
	unlink("W/d/x");
	rmdir("W/d");
	ok = ok && is_event(fd, wd, IN_DELETE | IN_ISDIR, "d");
	step("a folder made and removed: IN_CREATE and IN_DELETE with IN_ISDIR; what happens inside it is not this folder's", ok, "%x %s", seen_mask, seen_name);

	symlink("b", "W/link");
	ok = is_event(fd, wd, IN_CREATE, "link");
	/* (A link is a file with a mode: its making is also a write and an attribute.) */
	while (event(fd) && !strcmp(seen_name, "link")) ;
	pending_at = pending_len;
	unlink("W/link");
	ok = ok && is_event(fd, wd, IN_DELETE, "link");
	unlink("W/b");
	ok = ok && is_event(fd, wd, IN_DELETE, "b");
	step("a link made and removed, a file removed: IN_CREATE, IN_DELETE", ok, "%x %s", seen_mask, seen_name);

	put_file("W/f", "file");
	while (event(fd)) ;
	int wf = inotify_add_watch(fd, "W/f", IN_MODIFY | IN_DELETE_SELF);
	int again = inotify_add_watch(fd, "W/f", IN_MODIFY | IN_DELETE_SELF);
	f = open("W/f", O_WRONLY | O_APPEND);
	write(f, "more", 4);
	close(f);
	ok = wf > 0 && wf != wd && again == wf;
	int both = 0;
	/* The file's own watch and the folder's both tell of the write (in either order:
	 * each watch has its own queue; the folder's also tells of the close). */
	for (int i = 0; i < 4 && both != 3 && event(fd); i++)
		both |= (seen_wd == wd && seen_mask == IN_CLOSE_WRITE) ? 0 : (seen_wd == wf && seen_mask == IN_MODIFY && !seen_name[0]) ? 1 : (seen_wd == wd && seen_mask == IN_MODIFY && !strcmp(seen_name, "f")) ? 2 : 4;
	step("a watch on a file: IN_MODIFY without a name, beside the folder's with it; the same path again is the same watch", ok && both == 3, "%d %d %d", wf, again, both);
	while (event(fd)) ;
	unlink("W/f");
	int self = 0, ignored = 0, in_folder = 0;
	while (event(fd)) {
		if (seen_wd == wf && seen_mask == IN_DELETE_SELF) self++;
		if (seen_wd == wf && seen_mask == IN_IGNORED) ignored++;
		if (seen_wd == wd && seen_mask == IN_DELETE) in_folder++;
	}
	step("the watched file removed: IN_DELETE_SELF, then IN_IGNORED; the folder's IN_DELETE", self == 1 && ignored == 1 && in_folder == 1, "%d %d %d", self, ignored, in_folder);

	int e1 = inotify_add_watch(fd, "W", IN_ACCESS | IN_OPEN) == -1 ? errno : 0;
	int e2 = inotify_add_watch(fd, "W/missing", IN_CREATE) == -1 ? errno : 0;
	put_file("W/f", "file");
	int e3 = inotify_add_watch(fd, "W/f", IN_CREATE | IN_ONLYDIR) == -1 ? errno : 0;
	int e4 = inotify_add_watch(0, "W", IN_CREATE) == -1 ? errno : 0;
	step("refused: only the reading events (ENOSYS, not built), a path that is not there (ENOENT), IN_ONLYDIR on a file (ENOTDIR), not an instance (EINVAL)",
	     e1 == ENOSYS && e2 == ENOENT && e3 == ENOTDIR && e4 == EINVAL, "%d %d %d %d", e1, e2, e3, e4);
	int out = inotify_add_watch(fd, "/var/c-links-check", IN_CREATE);
	int oe = errno, direct = access("/var/c-links-check", F_OK), de = errno;
	step("a folder this program may not see is not watched either (as its lookup)", (out == -1) == (direct == -1), "%d %d, %d %d", out, oe, direct, de);
	if (out > 0) inotify_rm_watch(fd, out);

	while (event(fd)) ;
	int r = inotify_rm_watch(fd, wd);
	ok = r == 0 && is_event(fd, wd, IN_IGNORED, "");
	unlink("W/f");
	ok = ok && !event(fd) && inotify_rm_watch(fd, wd) == -1 && errno == EINVAL;
	step("a watch removed: IN_IGNORED, no more events, and removing it again is EINVAL", ok, "%d %x", r, seen_mask);
	close(fd);
	rmdir("W");
}

/* What a shell command writes, and the status pclose gives. */
static int sh_out(const char *cmd, char *out, size_t cap)
{
	FILE *f = popen(cmd, "r");
	out[0] = 0;
	if (!f) return -1;
	size_t n = fread(out, 1, cap - 1, f);
	out[n] = 0;
	return pclose(f);
}

/* `/bin/sh` and the tools (the package posix-tools): system, popen, wordexp, and the
 * shell's language with the tools in it. */
static void shell(void)
{
	/* A service starts in its home, the one folder it may write; the shells start there too. */
	char out[512], home[200] = "", want[300];
	getcwd(home, sizeof home);
	int st = system(NULL);
	step("system(NULL) says there is a shell", st != 0, "%d", st);
	if (!st) return;
	st = system("exit 3");
	step("system gives the shell's exit status", WIFEXITED(st) && WEXITSTATUS(st) == 3, "%#x", st);
	st = system("kill -TERM $$");
	step("a shell that kills itself is seen killed by SIGTERM", WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM, "%#x", st);
	setenv("FROM_C", "carried", 1);
	st = sh_out("echo \"$FROM_C\"; echo aside >&2; printf '%s-%s\\n' a b", out, sizeof out);
	step("popen reads what a shell writes; the environment is carried; stderr stays apart", st == 0 && !strcmp(out, "carried\na-b\n"), "%#x \"%s\"", st, out);
	FILE *f = popen("cat > sh-in.txt", "w");
	if (f) fputs("line one\nline two\n", f);
	st = f ? pclose(f) : -1;
	int st2 = sh_out("wc -l < sh-in.txt", out, sizeof out);
	step("popen writes to a shell (cat into a file), and wc counts its lines", st == 0 && st2 == 0 && atoi(out) == 2, "%#x %#x \"%s\"", st, st2, out);
	st = sh_out("printf 'b\\na\\nc\\n' | sort | head -n 2 | tr '\\n' ' '", out, sizeof out);
	step("a pipeline of four tools", st == 0 && !strcmp(out, "a b "), "%#x \"%s\"", st, out);
	st = sh_out("echo 'key=value' | sed 's/=/ /' | awk '{print $2}'; echo abc | grep -c b; echo x:y:z | cut -d: -f2; expr 6 \\* 7; basename /a/b.txt .txt; seq 3 | xargs echo", out, sizeof out);
	step("sed, awk, grep, cut, expr, basename, seq, xargs", st == 0 && !strcmp(out, "value\n1\ny\n42\nb\n1 2 3\n"), "%#x \"%s\"", st, out);
	st = sh_out("f() { echo \"f $1\"; }; n=0; for i in 1 2 3; do n=$((n+i)); done; f $n; case abc in a*) echo case;; esac; cat <<EOF\nhere $(echo sub)\nEOF\n(exit 4); echo $?; x=`echo back`; echo ${x%ck} ${#x}", out, sizeof out);
	step("the language: a function, a loop, arithmetic, case, a here-document, substitutions, a subshell", st == 0 && !strcmp(out, "f 6\ncase\nhere sub\n4\nba 4\n"), "%#x \"%s\"", st, out);
	st = sh_out("d=shd; rm -rf $d; umask 027; mkdir -p $d/sub && cd $d && echo data > a.txt && cp a.txt b.txt && mv b.txt sub/c.txt && ls && ls sub && test -f sub/c.txt && find . -name '*.txt' | sort && rm -r sub && ls && pwd && stat -c %a a.txt", out, sizeof out);
	snprintf(want, sizeof want, "a.txt\nsub\nc.txt\n./a.txt\n./sub/c.txt\na.txt\n%s/shd\n640\n", home);
	step("files: mkdir -p, cd, a redirection, cp, mv, ls, test, find, rm -r, pwd, and umask 027 on a new file", st == 0 && !strcmp(out, want), "%#x \"%s\"", st, out);
	st = sh_out("sleep 0.2 & p=$!; wait $p; echo waited $?; false || echo or; true && echo and; sh -c 'exit 5'; echo $?; trap 'echo trapped' USR1; kill -USR1 $$; echo end", out, sizeof out);
	step("a background job and wait, || and &&, a shell in a shell, a trap", st == 0 && !strcmp(out, "waited 0\nor\nand\n5\ntrapped\nend\n"), "%#x \"%s\"", st, out);
	f = fopen("shd/run.sh", "w");
	if (f) {
		fputs("#!/bin/sh\nset -e\necho \"script $1 $#\"\nwhile read line; do echo \"got $line\"; done < \"$(dirname \"$0\")/a.txt\"\nexit 6\n", f);
		fclose(f);
	}
	st = sh_out("sh shd/run.sh arg", out, sizeof out);
	step("a script file run by sh, reading a file line by line", WIFEXITED(st) && WEXITSTATUS(st) == 6 && !strcmp(out, "script arg 1\ngot data\n"), "%#x \"%s\"", st, out);
	/* The programs are there to look at as /bin/NAME: a shell finds them by its PATH. */
	struct stat sb = {0};
	int s1 = stat("/bin/sh", &sb), x = access("/usr/bin/env", X_OK), w1 = access("/bin/sh", W_OK);
	struct stat none;
	int s2 = stat("/bin/no-such-tool", &none), e2 = errno;
	step("/bin/sh and /usr/bin/env are there to stat and to run, not to write; a name that is no program is not there", s1 == 0 && S_ISREG(sb.st_mode) && (sb.st_mode & 0111) && x == 0 && w1 == -1 && s2 == -1 && e2 == ENOENT,
	     "%d mode %o, %d, %d, %d errno %d", s1, (unsigned)sb.st_mode, x, w1, s2, e2);
	/* Scripts: a `#!` line names the interpreter; a file without one is the shell's to read. */
	chmod("shd/run.sh", 0755);
	st = sh_out("shd/run.sh direct; echo $?; printf 'echo plain $1\\n' > shd/plain; chmod +x shd/plain; ./shd/plain text; echo q | c-posix-check idlechild; echo; no-such-tool 2>/dev/null; echo $?", out, sizeof out);
	step("from a shell: a #! script by its path, a script without the line, a program that is no tool (by PATH), a name that is nothing (127)", st == 0 && !strcmp(out, "script direct 1\ngot data\n6\nplain text\nq\n127\n"), "%#x \"%s\"", st, out);
	pid_t sp = -1;
	char *sv[] = { "run.sh", "spawned", NULL };
	int e1 = posix_spawn(&sp, "shd/run.sh", NULL, NULL, sv, environ);
	st = -1;
	if (e1 == 0) waitpid(sp, &st, 0);
	int e3 = posix_spawn(&sp, "shd/plain", NULL, NULL, sv, environ);
	chmod("shd/run.sh", 0644);
	int e4 = posix_spawn(&sp, "shd/run.sh", NULL, NULL, sv, environ);
	step("posix_spawn of a #! script runs its interpreter; without the line ENOEXEC; without the execute bit EACCES", e1 == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 6 && e3 == ENOEXEC && e4 == EACCES, "%d %#x, %d, %d", e1, st, e3, e4);
	struct rlimit rl = {0};
	int g = getrlimit(RLIMIT_NOFILE, &rl), d1 = chdir("/dev"), d2 = d1 == 0 ? open("null", O_WRONLY) : -1, d3 = chdir(home);
	step("getrlimit says 1024 descriptors; /dev is a folder to be in", g == 0 && rl.rlim_cur == 1024 && d1 == 0 && d2 >= 0 && d3 == 0, "%d %lu, %d %d %d", g, (unsigned long)rl.rlim_cur, d1, d2, d3);
	if (d2 >= 0) close(d2);
	wordexp_t w = {0};
	int r = wordexp("one $FROM_C $(echo three) shd/*.txt", &w, 0);
	step("wordexp: a variable, a command and a pattern", r == 0 && w.we_wordc == 4 && !strcmp(w.we_wordv[1], "carried") && !strcmp(w.we_wordv[2], "three") && !strcmp(w.we_wordv[3], "shd/a.txt"),
	     "%d, %d words, last \"%s\"", r, (int)w.we_wordc, r == 0 && w.we_wordc ? w.we_wordv[w.we_wordc - 1] : "");
	if (r == 0) wordfree(&w);
	/* A tool started by its name alone is the POSIX one, not the console's command. */
	int fd[2];
	pid_t pid = -1;
	posix_spawn_file_actions_t fa;
	posix_spawn_file_actions_init(&fa);
	r = pipe(fd);
	posix_spawn_file_actions_adddup2(&fa, fd[1], 1);
	posix_spawn_file_actions_addclose(&fa, fd[0]);
	char *lsv[] = { "ls", "-1", "shd", NULL };
	int e = r == 0 ? posix_spawnp(&pid, "ls", &fa, NULL, lsv, environ) : errno;
	close(fd[1]);
	size_t got = 0;
	for (ssize_t n; e == 0 && got < sizeof out - 1 && (n = read(fd[0], out + got, sizeof out - 1 - got)) > 0;) got += n;
	out[got] = 0;
	close(fd[0]);
	st = -1;
	if (e == 0) waitpid(pid, &st, 0);
	step("posix_spawnp(\"ls\") is the POSIX ls", e == 0 && st == 0 && !strcmp(out, "a.txt\nplain\nrun.sh\n"), "errno %d, %#x \"%s\"", e, st, out);
	pid = fork();
	if (pid == 0) {
		execl("/bin/sh", "sh", "-c", "exit 9", (char *)NULL);
		_exit(100);
	}
	st = -1;
	if (pid > 0) waitpid(pid, &st, 0);
	step("fork, then execl(\"/bin/sh\")", WIFEXITED(st) && WEXITSTATUS(st) == 9, "%#x", st);
	struct timespec a, b;
	clock_gettime(CLOCK_MONOTONIC, &a);
	for (int i = 0; i < 20; i++) st = system("true");
	clock_gettime(CLOCK_MONOTONIC, &b);
	long ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
	clock_gettime(CLOCK_MONOTONIC, &a);
	st2 = system("i=0; while [ $i -lt 20 ]; do cat /dev/null; i=$((i+1)); done");
	clock_gettime(CLOCK_MONOTONIC, &b);
	printf("c-posix-check: 20 times system(\"true\"): %ld ms; 20 times a tool from one shell: %ld ms\n", ms, (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000);
	step("twenty shells one after another, and twenty tools from one shell", st == 0 && st2 == 0, "%#x %#x", st, st2);
}

/* Six ordinary calls CPython's test suite found missing (2026-12-19). */
static void six_calls(void)
{
	struct stat st;
	char cwd[200] = "", was[200] = "";
	int fd = open("six-a", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	write(fd, "0123456789", 10);
	close(fd);
	int r1 = truncate("six-a", 4), s1 = stat("six-a", &st) == 0 ? (int)st.st_size : -1;
	int r2 = truncate("six-a", 8), s2 = stat("six-a", &st) == 0 ? (int)st.st_size : -1;
	int r3 = truncate("six-none", 1), e3 = errno;
	step("truncate cuts and grows a file by its name", r1 == 0 && s1 == 4 && r2 == 0 && s2 == 8 && r3 == -1 && e3 == ENOENT, "%d %d, %d %d, %d %s", r1, s1, r2, s2, r3, strerror(e3));
	getcwd(was, sizeof was);
	mkdir("six-d", 0755);
	fd = open("six-d", O_RDONLY | O_DIRECTORY);
	r1 = fchdir(fd);
	getcwd(cwd, sizeof cwd);
	r2 = fchdir(1);
	e3 = errno;
	chdir(was);
	close(fd);
	size_t n = strlen(cwd);
	step("fchdir goes to the folder a descriptor is open on", r1 == 0 && n > 6 && !strcmp(cwd + n - 6, "/six-d") && r2 == -1 && e3 == ENOTDIR, "%d \"%s\", on the console %d %s", r1, cwd, r2, strerror(e3));
	unlink("six-b");
	r1 = linkat(AT_FDCWD, "six-a", AT_FDCWD, "six-b", 0);
	ino_t first = stat("six-a", &st) == 0 ? st.st_ino : 0;
	r2 = stat("six-b", &st);
	r3 = linkat(AT_FDCWD, "six-a", AT_FDCWD, "six-b", 0);
	e3 = errno;
	step("linkat gives a file a second name", r1 == 0 && r2 == 0 && st.st_ino == first && st.st_size == 8 && r3 == -1 && e3 == EEXIST, "%d %d, again %d %s", r1, r2, r3, strerror(e3));
	r1 = faccessat(AT_FDCWD, "six-b", R_OK | W_OK, AT_EACCESS);
	r2 = faccessat(AT_FDCWD, "six-none", F_OK, AT_EACCESS);
	e3 = errno;
	step("faccessat with a flag (faccessat2)", r1 == 0 && r2 == -1 && e3 == ENOENT, "%d, missing %d %s", r1, r2, strerror(e3));
	unlink("six-a");
	unlink("six-b");
	rmdir("six-d");
	struct tms tm;
	volatile unsigned long spin = 0;
	for (unsigned long i = 0; i < 60000000ul; i++) spin += i;
	clock_t now = times(&tm);
	step("times: ticks since the start, and this process's own", now != (clock_t)-1 && now > 0 && tm.tms_utime > 0 && tm.tms_utime <= now, "%ld ticks, %ld its own", (long)now, (long)tm.tms_utime);
	siginfo_t si;
	pid_t child = fork();
	if (child == 0) _exit(7);
	memset(&si, 0, sizeof si);
	r1 = waitid(P_PID, child, &si, WEXITED);
	int exited = r1 == 0 && si.si_pid == child && si.si_signo == SIGCHLD && si.si_code == CLD_EXITED && si.si_status == 7;
	child = fork();
	if (child == 0) for (;;) pause();
	kill(child, SIGTERM);
	memset(&si, 0, sizeof si);
	r2 = waitid(P_ALL, 0, &si, WEXITED);
	int killed = r2 == 0 && si.si_pid == child && si.si_code == CLD_KILLED && si.si_status == SIGTERM;
	r3 = waitid(P_ALL, 0, &si, WEXITED | WNOHANG);
	e3 = errno;
	step("waitid: a child that exited, one ended by a signal, none left", exited && killed && r3 == -1 && e3 == ECHILD, "exited %d, killed %d (code %d status %d), then %d %s", exited, killed, si.si_code, si.si_status, r3, strerror(e3));
}
/* The next calls CPython's test suite asked for (2026-12-19). */
static void *thread_name(void *arg)
{
	prctl(PR_GET_NAME, arg);
	prctl(PR_SET_NAME, "second");
	return NULL;
}

/* posix_fadvise, mremap, prctl, sync and the fsync of a folder. */
static void advice_calls(void)
{
	int fd = open("advice", O_RDWR | O_CREAT | O_TRUNC, 0644), p[2] = { -1, -1 }, kinds = 0;
	char block[8192];
	memset(block, 'a', sizeof block);
	write(fd, block, sizeof block);
	pipe(p);
	int all[] = { POSIX_FADV_NORMAL, POSIX_FADV_RANDOM, POSIX_FADV_SEQUENTIAL, POSIX_FADV_WILLNEED, POSIX_FADV_DONTNEED, POSIX_FADV_NOREUSE };
	for (int i = 0; i < 6; i++) kinds += posix_fadvise(fd, 0, 0, all[i]) == 0;
	int f1 = posix_fadvise(fd, 0, 4096, 9), f2 = posix_fadvise(p[0], 0, 0, POSIX_FADV_NORMAL), f3 = posix_fadvise(987, 0, 0, POSIX_FADV_NORMAL), f4 = posix_fadvise(fd, 0, -1, POSIX_FADV_NORMAL);
	char after[8] = "";
	pread(fd, after, 4, 4096);
	step("posix_fadvise accepts the six kinds for a file and changes nothing; an unknown kind and a negative length are EINVAL, a pipe ESPIPE, no descriptor EBADF",
		kinds == 6 && f1 == EINVAL && f2 == ESPIPE && f3 == EBADF && f4 == EINVAL && !memcmp(after, "aaaa", 4), "%d kinds, %d %d %d %d", kinds, f1, f2, f3, f4);
	close(p[0]);
	close(p[1]);

	long page = 4096;
	unsigned char *m = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	for (int i = 0; i < 2 * page; i++) m[i] = (unsigned char)(i * 7);
	unsigned char *g = mremap(m, 2 * page, 8 * page, MREMAP_MAYMOVE);
	int kept = g != MAP_FAILED, zero = kept;
	for (int i = 0; kept && i < 2 * page; i++) kept = g[i] == (unsigned char)(i * 7);
	for (int i = 2 * page; zero && i < 8 * page; i++) zero = g[i] == 0;
	if (g != MAP_FAILED) g[8 * page - 1] = 9;
	step("mremap grows private memory: the old bytes are there, the new pages read zero and can be written", kept && zero, "%p to %p", (void *)m, (void *)g);
	unsigned char *s = g == MAP_FAILED ? g : mremap(g, 8 * page, page, 0);
	void *again = s == MAP_FAILED ? s : mmap(s + page, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	step("mremap shrinks in place and the pages cut off are free addresses again", s == g && s != MAP_FAILED && again == s + page && s[1] == 7, "%p, then %p", (void *)s, again);
	/* The addresses after the page are taken now: no room to grow in place. */
	errno = 0;
	void *stay = s == MAP_FAILED ? s : mremap(s, page, 4 * page, 0);
	int e_stay = errno;
	unsigned char *moved = s == MAP_FAILED ? s : mremap(s, page, 4 * page, MREMAP_MAYMOVE);
	void *old = moved == MAP_FAILED ? moved : mmap(s, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	step("mremap with no room after it: ENOMEM when it may not move; moved with its bytes when it may, and the old addresses are free",
		stay == MAP_FAILED && e_stay == ENOMEM && moved != MAP_FAILED && moved != s && moved[1] == 7 && moved[4 * page - 1] == 0 && old == s, "%s; %p to %p, then %p", strerror(e_stay), (void *)s, (void *)moved, old);
	void *shared = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0), *of_file = mmap(NULL, page, PROT_READ, MAP_PRIVATE, fd, 0);
	errno = 0;
	void *r1 = mremap(shared, page, 2 * page, MREMAP_MAYMOVE);
	int e1 = errno;
	errno = 0;
	void *r2 = mremap(of_file, page, 2 * page, MREMAP_MAYMOVE);
	int e2 = errno;
	errno = 0;
	void *r3 = mremap(moved, 4 * page, page, MREMAP_MAYMOVE | MREMAP_FIXED, (char *)moved + 64 * page);
	int e3 = errno;
	errno = 0;
	void *r4 = mremap((void *)0x10000, page, 2 * page, MREMAP_MAYMOVE);
	int e4 = errno;
	step("mremap refuses what it does not do: shared memory, a file's mapping and MREMAP_FIXED are EINVAL, addresses with nothing mapped EFAULT",
		r1 == MAP_FAILED && e1 == EINVAL && r2 == MAP_FAILED && e2 == EINVAL && r3 == MAP_FAILED && e3 == EINVAL && r4 == MAP_FAILED && e4 == EFAULT && ((char *)of_file)[0] == 'a',
		"%s, %s, %s, %s", strerror(e1), strerror(e2), strerror(e3), strerror(e4));
	munmap(shared, page);
	munmap(of_file, page);
	size_t big = 1 << 20;
	unsigned char *heap = malloc(big);
	for (size_t i = 0; i < big; i += 4096) heap[i] = (unsigned char)(i >> 12);
	unsigned char *more = realloc(heap, 64 << 20);
	int same = more != NULL;
	for (size_t i = 0; same && i < big; i += 4096) same = more[i] == (unsigned char)(i >> 12);
	if (more) more[(64 << 20) - 1] = 1;
	step("realloc of 1 MiB to 64 MiB keeps the bytes", same, "%p", (void *)more);
	free(more);

	char name[32] = "", first[32] = "", long_name[32] = "", in_thread[32] = "", after_thread[32] = "";
	int n0 = prctl(PR_GET_NAME, first), n1 = prctl(PR_SET_NAME, "a-name-longer-than-fifteen"), n2 = prctl(PR_GET_NAME, long_name);
	int n3 = pthread_setname_np(pthread_self(), "worker"), n4 = pthread_getname_np(pthread_self(), name, sizeof name);
	pthread_t t;
	pthread_create(&t, NULL, thread_name, in_thread);
	pthread_join(t, NULL);
	prctl(PR_GET_NAME, after_thread);
	step("prctl: a thread's name is the program's until it sets one (15 bytes kept); a new thread starts with its maker's and changes only its own",
		!n0 && first[0] && !n1 && !n2 && !strcmp(long_name, "a-name-longer-t") && !n3 && !strcmp(in_thread, "worker") && !strcmp(after_thread, "worker"),
		"\"%s\", \"%s\", setname %d getname %d \"%s\", in a thread \"%s\", after it \"%s\"", first, long_name, n3, n4, name, in_thread, after_thread);
	int d0 = prctl(PR_GET_DUMPABLE), d1 = prctl(PR_SET_DUMPABLE, 0), d2 = prctl(PR_GET_DUMPABLE), d3 = prctl(PR_SET_DUMPABLE, 1), d4 = prctl(PR_SET_DUMPABLE, 7), e_d = errno;
	errno = 0;
	int u = prctl(PR_SET_PDEATHSIG, SIGTERM), e_u = errno;
	step("prctl: the dumpable word is kept; a kind that is not implemented is EINVAL, not success", d0 == 1 && !d1 && d2 == 0 && !d3 && d4 == -1 && e_d == EINVAL && u == -1 && e_u == EINVAL, "%d %d %d %d %d, %d %s", d0, d1, d2, d3, d4, u, strerror(e_u));

	int folder = open(".", O_RDONLY | O_DIRECTORY), made = open("advice-new", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	write(made, "x", 1);
	close(made);
	int s1 = rename("advice-new", "advice-kept"), s2 = fsync(folder), s3 = unlink("advice-kept"), s4 = fdatasync(folder), s5 = syncfs(folder), e_s = errno;
	sync();
	errno = 0;
	int s6 = syncfs(987), e6 = errno;
	step("fsync and fdatasync of a folder, syncfs and sync return when the store has everything", !s1 && !s2 && !s3 && !s4 && !s5 && s6 == -1 && e6 == EBADF, "%d %d %d %d %d %s, %d %s", s1, s2, s3, s4, s5, strerror(e_s), s6, strerror(e6));
	close(folder);
	close(fd);
	unlink("advice");
}

/* The time zone data (the `tzdata` package: tools/build_tzdata.py), when it is installed. */
/* sendfile into a socket and a pipe (a web server's way to send a file). */
static void sendfile_calls(void)
{
	enum { SIZE = 300000 };
	static unsigned char data[SIZE], back[SIZE];
	for (int i = 0; i < SIZE; i++) data[i] = (unsigned char)(i * 31 + (i >> 8));
	int fd = open("sendfile", O_RDWR | O_CREAT | O_TRUNC, 0644), sv[2] = { -1, -1 }, p[2] = { -1, -1 };
	write(fd, data, SIZE);
	socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
	/* With an offset: the file's own position stays, the offset moves by what was sent. */
	lseek(fd, 7, SEEK_SET);
	off_t at = 1000;
	ssize_t n = sendfile(sv[0], fd, &at, 5000);
	ssize_t got = n > 0 ? recv(sv[1], back, sizeof back, MSG_DONTWAIT) : -1;
	step("sendfile into a socket pair from an offset: the bytes arrive, the offset moves, the file's own position stays",
		n == 5000 && got == 5000 && at == 6000 && !memcmp(back, data + 1000, 5000) && lseek(fd, 0, SEEK_CUR) == 7, "sent %zd, received %zd, offset %lld", n, got, (long long)at);
	/* Without one: from the file's position, which moves. */
	n = sendfile(sv[0], fd, NULL, 100);
	got = n > 0 ? recv(sv[1], back, sizeof back, MSG_DONTWAIT) : -1;
	step("sendfile with no offset reads at the file's position and moves it", n == 100 && got == 100 && !memcmp(back, data + 7, 100) && lseek(fd, 0, SEEK_CUR) == 107, "sent %zd, received %zd, position %lld", n, got, (long long)lseek(fd, 0, SEEK_CUR));
	/* A socket that does not block takes what fits; the rest goes after it is read, and
	   nothing is lost or sent twice. */
	fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_NONBLOCK);
	at = 0;
	size_t total = 0;
	int calls = 0, full = 0, bad = 0;
	while (total < SIZE && calls < 10000) {
		n = sendfile(sv[0], fd, &at, SIZE - (size_t)at);
		calls++;
		if (n < 0 && errno != EAGAIN) { bad = errno; break; }
		if (n < 0) full++;
		for (;;) {
			got = recv(sv[1], back + total, SIZE - total, MSG_DONTWAIT);
			if (got <= 0) break;
			total += (size_t)got;
		}
	}
	step("sendfile into a socket that does not block: it takes a part, says EAGAIN when full, and the whole file arrives in order",
		!bad && total == SIZE && at == SIZE && !memcmp(back, data, SIZE) && calls > 1, "%zu of %d bytes in %d calls, %d of them EAGAIN, errno %d", total, SIZE, calls, full, bad);
	pipe(p);
	at = 250000;
	n = sendfile(p[1], fd, &at, 100000);
	got = n > 0 ? read(p[0], back, sizeof back) : -1;
	step("sendfile into a pipe stops at the file's end", n == 50000 && got == 50000 && at == SIZE && !memcmp(back, data + 250000, 50000), "sent %zd, read %zd", n, got);
	errno = 0;
	n = sendfile(sv[0], sv[1], NULL, 10);
	step("sendfile from a socket is EINVAL", n == -1 && errno == EINVAL, "%zd, errno %d", n, errno);
	close(sv[0]); close(sv[1]); close(p[0]); close(p[1]); close(fd);
	unlink("sendfile");
}

static void zones(void)
{
	struct stat st;
	if (stat("/usr/share/zoneinfo/UTC", &st)) {
		printf("c-posix-check: note time zones: /usr/share/zoneinfo is not installed here (%s), nothing checked\n", strerror(errno));
		return;
	}
	time_t summer = 1782907200, winter = 1767268800; /* 2026-07-01 and 2026-01-01, 12:00 UTC */
	struct tm a, b, c, d, e;
	char za[16], zb[16], zc[16], zd[16];
	setenv("TZ", "Europe/Berlin", 1);
	tzset();
	localtime_r(&summer, &a);
	localtime_r(&winter, &b);
	strftime(za, sizeof za, "%Z", &a);
	strftime(zb, sizeof zb, "%Z", &b);
	setenv("TZ", "America/New_York", 1);
	tzset();
	localtime_r(&summer, &c);
	strftime(zc, sizeof zc, "%Z", &c);
	setenv("TZ", "Asia/Kolkata", 1);
	tzset();
	localtime_r(&summer, &d);
	strftime(zd, sizeof zd, "%Z", &d);
	setenv("TZ", "Nowhere/Place", 1);
	tzset();
	localtime_r(&summer, &e);
	unsetenv("TZ");
	tzset();
	step("time zones by name: Berlin in summer and winter, New York, Kolkata; a name that is no zone is UTC",
		a.tm_hour == 14 && a.tm_isdst == 1 && !strcmp(za, "CEST") && b.tm_hour == 13 && b.tm_isdst == 0 && !strcmp(zb, "CET")
		&& c.tm_hour == 8 && !strcmp(zc, "EDT") && d.tm_hour == 17 && d.tm_min == 30 && !strcmp(zd, "IST") && e.tm_hour == 12,
		"%d %s, %d %s, %d %s, %d:%d %s, %d", a.tm_hour, za, b.tm_hour, zb, c.tm_hour, zc, d.tm_hour, d.tm_min, zd, e.tm_hour);
	int berlin = 0, count = 0, fd = open("/usr/share/zoneinfo/Europe/Berlin", O_RDWR), e_open = errno;
	char magic[5] = "";
	int ro = open("/usr/share/zoneinfo/Europe/Berlin", O_RDONLY);
	read(ro, magic, 4);
	close(ro);
	__auto_type dir = opendir("/usr/share/zoneinfo/Europe"); /* (DIR is this file's folder name) */
	for (struct dirent *x; dir && (x = readdir(dir));) {
		count++;
		berlin |= !strcmp(x->d_name, "Berlin");
	}
	if (dir) closedir(dir);
	/* Mapped, as the C library reads a zone: shared and private read the same; a shared
	 * mapping for writing is refused. */
	ro = open("/usr/share/zoneinfo/Europe/Berlin", O_RDONLY);
	char *shared = mmap(NULL, 4096, PROT_READ, MAP_SHARED, ro, 0), *own = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, ro, 0);
	errno = 0;
	void *w = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ro, 0);
	int e_w = errno, mapped = shared != MAP_FAILED && own != MAP_FAILED && !memcmp(shared, "TZif", 4) && !memcmp(own, "TZif", 4);
	if (own != MAP_FAILED) own[0] = 'x';
	mapped = mapped && shared[0] == 'T';
	close(ro);
	step("the zone files: a folder lists them, a file reads as TZif, maps shared and private, and cannot be opened or mapped for writing",
		berlin && count > 40 && !strcmp(magic, "TZif") && fd == -1 && e_open == EROFS && S_ISREG(st.st_mode) && mapped && w == MAP_FAILED && e_w == EACCES,
		"%d entries, \"%s\", open for writing %d %s, mapped %d, shared for writing %s", count, magic, fd, strerror(e_open), mapped, strerror(e_w));
	if (shared != MAP_FAILED) munmap(shared, 4096);
	if (own != MAP_FAILED) munmap(own, 4096);
	/* An archive file open at a fork: the child has it too (a shell's `wc < /app/file`). */
	int zf = open("/usr/share/zoneinfo/UTC", O_RDONLY), zst = -1;
	char zmagic[4] = "";
	pid_t kid = fork();
	if (kid == 0) _exit(read(zf, zmagic, 4) == 4 && !memcmp(zmagic, "TZif", 4) ? 0 : 1);
	waitpid(kid, &zst, 0);
	step("a forked child reads a time zone file its parent opened", zf >= 0 && WIFEXITED(zst) && WEXITSTATUS(zst) == 0, "descriptor %d, status %d", zf, zst);
	close(zf);
}

static void more_calls(void)
{
	uid_t r = 0, e = 0, s = 0;
	gid_t gr = 0, ge = 0, gs = 0;
	int a = getresuid(&r, &e, &s), b = getresgid(&gr, &ge, &gs);
	step("getresuid and getresgid give the one id three times", a == 0 && b == 0 && r == getuid() && e == r && s == r && gr == getgid() && ge == gr && gs == gr, "%d: %d %d %d, %d: %d %d %d", a, (int)r, (int)e, (int)s, b, (int)gr, (int)ge, (int)gs);
	int s1 = setuid(getuid()), s2 = setgid(getgid()), s3 = setreuid(-1, getuid()), s4 = setresgid(getgid(), -1, -1);
	int s5 = setuid(0), e5 = errno, s6 = setresuid(-1, 0, -1), e6 = errno, s7 = setregid(0, -1), e7 = errno;
	step("the set-id calls accept the program's own id and refuse any other", !s1 && !s2 && !s3 && !s4 && s5 == -1 && e5 == EPERM && s6 == -1 && e6 == EPERM && s7 == -1 && e7 == EPERM && getuid() == r, "%d %d %d %d, %d %s, %d %s, %d %s", s1, s2, s3, s4, s5, strerror(e5), s6, strerror(e6), s7, strerror(e7));
	errno = 0;
	int p1 = getpriority(PRIO_PROCESS, 0), e1 = errno, p2 = getpriority(PRIO_PROCESS, getpid());
	errno = 0;
	int p3 = getpriority(PRIO_PROCESS, 1), e3 = errno;
	step("getpriority: the program's own is 0, another process's is not told", p1 == 0 && e1 == 0 && p2 == 0 && p3 == -1 && e3 == ESRCH, "%d %s, %d, %d %s", p1, strerror(e1), p2, p3, strerror(e3));
	int in = open("more-in", O_RDWR | O_CREAT | O_TRUNC, 0644), out = open("more-out", O_RDWR | O_CREAT | O_TRUNC, 0644);
	char got[16] = "";
	write(in, "0123456789", 10);
	lseek(in, 2, SEEK_SET);
	off_t from = 6, to = 1;
	ssize_t c1 = copy_file_range(in, NULL, out, NULL, 3, 0);            /* "234" at 0 */
	ssize_t c2 = copy_file_range(in, &from, out, &to, 100, 0);          /* "6789" at 1 */
	off_t pin = lseek(in, 0, SEEK_CUR), pout = lseek(out, 0, SEEK_CUR);
	ssize_t n = pread(out, got, sizeof got - 1, 0);
	ssize_t c3 = copy_file_range(in, NULL, 1, NULL, 1, 0);
	int e33 = errno;
	step("copy_file_range copies at the files' positions and at given offsets", c1 == 3 && c2 == 4 && from == 10 && to == 5 && pin == 5 && pout == 3 && n == 5 && !memcmp(got, "26789", 5) && c3 == -1 && e33 == EINVAL, "%zd %zd, offsets %lld %lld, positions %lld %lld, '%s', to the console %zd %s", c1, c2, (long long)from, (long long)to, (long long)pin, (long long)pout, got, c3, strerror(e33));
	close(in);
	close(out);
	struct stat st;
	symlink("more-in", "more-link");
	int m1 = fchmodat(AT_FDCWD, "more-in", 0600, AT_SYMLINK_NOFOLLOW), mode1 = stat("more-in", &st) == 0 ? st.st_mode & 0777 : -1;
	int m2 = fchmodat(AT_FDCWD, "more-link", 0640, AT_SYMLINK_NOFOLLOW), e2 = errno, mode2 = stat("more-in", &st) == 0 ? st.st_mode & 0777 : -1;
	step("fchmodat with a flag: a file's mode is set, a link's own is refused", m1 == 0 && mode1 == 0600 && m2 == -1 && e2 == EOPNOTSUPP && mode2 == 0600, "%d %o, %d %s %o", m1, mode1, m2, strerror(e2), mode2);
	unlink("more-link");
	unlink("more-in");
	unlink("more-out");
}

static long ms_since(const struct timespec *a)
{
	struct timespec b;
	clock_gettime(CLOCK_MONOTONIC, &b);
	return (b.tv_sec - a->tv_sec) * 1000 + (b.tv_nsec - a->tv_nsec) / 1000000;
}

/* The store allows a workload 1024 open files at once (its manifest may say another
 * number). A process's own table has 1024 places, three of them taken, so one process
 * never reaches the workload's limit: a child holds BALLAST files for the whole check
 * and this program HELD while it counts (not across a fork: a forked child opens each
 * of its parent's store files again, so they would count twice). What it can open on top
 * is then exactly 1024 - BALLAST - HELD less what other children hold. */
#define HELD 500
#define BALLAST 100
static int held_fds[HELD];

/* How many more store files this workload may open now: one file opened until the store
 * refuses with EMFILE. -1: something else stopped it. */
static int free_files(void)
{
	static int fds[600];   /* (fewer than the process's own table has left) */
	int n = 0;
	for (int i = 0; i < HELD; i++) held_fds[i] = open("held-probe", O_RDONLY | O_CREAT, 0644);
	while (n < 600 && (fds[n] = open("held-probe", O_RDONLY | O_CREAT, 0644)) >= 0) n++;
	int limit = n < 600 && errno == EMFILE;
	if (!limit) printf("c-posix-check: free_files: %d opened, then %s\n", n, n < 600 ? strerror(errno) : "no refusal");
	for (int i = 0; i < n; i++) close(fds[i]);
	for (int i = 0; i < HELD; i++) close(held_fds[i]);
	return limit ? n : -1;
}

/* How many store files this program can open now, up to 600: -1 if nothing refused. */
static int more_files(void)
{
	static int fds[600];
	int n = 0;
	while (n < 600 && (fds[n] = open("held-probe", O_RDONLY)) >= 0) n++;
	int e = errno;
	for (int i = 0; i < n; i++) close(fds[i]);
	return n < 600 && e == EMFILE ? n : -1;
}

/* A child has its parent's open files, not opens of its own: they count once, they stay
 * open until the last process that has them is gone, and they have one position. (The
 * child that holds BALLAST files is still there.) */
static void shared_files(void)
{
	int up[2];
	pipe(up);
	pid_t p = fork();
	if (p == 0) {
		close(up[0]);
		int ok = 1;
		pid_t kids[10];
		for (int i = 0; i < 900; i++) ok &= open("held-probe", O_RDONLY) >= 0;
		for (int k = 0; k < 10; k++) {
			kids[k] = fork();
			if (kids[k] == 0) for (;;) pause();
			ok &= kids[k] > 0;
		}
		write(up[1], ok ? "y" : "n", 1);
		write(up[1], kids, sizeof kids);
		for (;;) pause();
	}
	close(up[1]);
	char said = 0;
	pid_t kids[10] = { 0 };
	read(up[0], &said, 1);
	read(up[0], kids, sizeof kids);
	close(up[0]);
	int left = 1024 - BALLAST - 900, with = more_files();
	step("a process with 900 files open forks ten children: the 900 count once", said == 'y' && with == left, "said %c, %d more can be opened (%d expected)", said ? said : '-', with, left);
	for (int k = 0; k < 5; k++) kill(kids[k], SIGKILL);
	usleep(300000);
	int five = more_files();
	kill(p, SIGKILL);
	waitpid(p, NULL, 0);
	usleep(300000);
	int orphans = more_files();
	step("five of the children killed, then the parent: the other five still hold the 900", five == left && orphans == left, "%d, then %d more can be opened", five, orphans);
	struct timespec a;
	clock_gettime(CLOCK_MONOTONIC, &a);
	for (int k = 5; k < 10; k++) kill(kids[k], SIGKILL);
	int after = -1;
	long took = -1;
	for (int i = 0; i < 100 && took < 0; i++) {
		after = free_files();
		if (after == 1024 - BALLAST - HELD) took = ms_since(&a);
		else usleep(20000);
	}
	step("the last five killed: nothing of the 900 stays open", took >= 0 && took < 1500, "%d free of %d after %ld ms", after, 1024 - BALLAST - HELD, took);

	/* One open file, one position. */
	char text[16] = { 0 };
	int fd = open("shared-pos", O_RDWR | O_CREAT | O_TRUNC, 0644), st = 0;
	write(fd, "aa", 2);
	pid_t c = fork();
	if (c == 0) {
		_exit(write(fd, "bb", 2) == 2 && lseek(fd, 0, SEEK_CUR) == 4 ? 0 : 1);
	}
	waitpid(c, &st, 0);
	int wrote = write(fd, "cc", 2);
	off_t at = lseek(fd, 0, SEEK_CUR);
	pread(fd, text, sizeof text - 1, 0);
	close(fd);
	step("a forked child's write moves its parent's position", st == 0 && wrote == 2 && at == 6 && !strcmp(text, "aabbcc"), "child %#x, the file \"%s\", the parent at %ld", st, text, (long)at);

	/* A descriptor passed over a socket: the receiver has the sender's open file, at the
	 * sender's position, and it stays open when the sender closes its own. */
	int sv[2];
	socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
	c = fork();
	if (c == 0) {
		close(sv[0]);
		char word[8] = { 0 };
		int got[1] = { -1 };
		int n = recv_fds(sv[1], word, sizeof word, got, 1);
		usleep(200000);   /* (the sender has closed its own by now) */
		_exit(n == 1 && write(got[0], "x", 1) == 1 && lseek(got[0], 0, SEEK_CUR) == 3 ? 0 : 1);
	}
	close(sv[1]);
	fd = open("passed-pos", O_RDWR | O_CREAT | O_TRUNC, 0644);
	write(fd, "ab", 2);
	int sent = send_fds(sv[0], "f", &fd, 1);
	close(fd);
	st = -1;
	waitpid(c, &st, 0);
	close(sv[0]);
	memset(text, 0, sizeof text);
	fd = open("passed-pos", O_RDONLY);
	read(fd, text, sizeof text - 1);
	close(fd);
	unlink("shared-pos");
	unlink("passed-pos");
	step("a descriptor passed over a socket is the sender's open file: its position, and open after the sender closed its own", sent >= 0 && st == 0 && !strcmp(text, "abx"), "sent %d, receiver %#x, the file \"%s\"", sent, st, text);
	/* A file removed while open: its name goes at once; the file stays, to read and to
	 * write, for whoever still has it open, whichever process removed it; its space is
	 * given back when the last of them is gone, also when that one is killed. */
	struct statvfs before, held, later;
	statvfs(".", &before);
	int down[2];
	pipe(up);
	pipe(down);
	p = fork();
	if (p == 0) {
		static unsigned char block[65536];
		unsigned x = 12345;
		fd = open("gone-open", O_RDWR | O_CREAT | O_TRUNC, 0644);
		write(fd, "HEAD", 4);
		for (int i = 0; i < 128; i++) {
			for (unsigned j = 0; j < sizeof block; j++) block[j] = (x = x * 1103515245 + 12345) >> 16;
			write(fd, block, sizeof block);
		}
		c = fork();
		if (c == 0) {
			char go, head[4] = { 0 };
			struct stat s;
			close(down[1]);
			read(down[0], &go, 1);   /* (its parent has removed the file and is gone) */
			int ok = 1, part;
#define PART(what, test) do { errno = 0; part = (test); if (!part) dprintf(2, "c-posix-check: removed while open: %s: %s\n", what, strerror(errno)); ok &= part; } while (0)
			PART("fstat", fstat(fd, &s) == 0 && s.st_size == 4 + (8 << 20));
			PART("read", pread(fd, head, 4, 0) == 4 && !memcmp(head, "HEAD", 4));
			PART("write", pwrite(fd, "tail", 4, 4 + (8 << 20)) == 4);
			PART("seek to the end", lseek(fd, 0, SEEK_END) == 8 + (8 << 20));
			PART("read back", pread(fd, head, 4, 4 + (8 << 20)) == 4 && !memcmp(head, "tail", 4));
			PART("truncate", ftruncate(fd, 4) == 0 && lseek(fd, 0, SEEK_END) == 4);
#undef PART
			write(up[1], ok ? "y" : "n", 1);
			for (;;) pause();
		}
		int gone = unlink("gone-open");
		write(up[1], &c, sizeof c);
		_exit(gone != 0);
	}
	close(up[1]);
	close(down[0]);
	c = -1;
	st = -1;
	read(up[0], &c, sizeof c);
	waitpid(p, &st, 0);
	int named = access("gone-open", F_OK), named_errno = errno;
	statvfs(".", &held);
	said = 0;
	write(down[1], "g", 1);
	read(up[0], &said, 1);
	long long room0 = (long long)before.f_bavail * before.f_bsize, room1 = (long long)held.f_bavail * held.f_bsize, room2 = 0;
	step("a file removed by a process that then ended: the name is gone, a child that has it open reads and writes it", st == 0 && named == -1 && named_errno == ENOENT && said == 'y', "remover %#x, the name: %s, the child said %c", st, named ? strerror(named_errno) : "still there", said ? said : '-');
	clock_gettime(CLOCK_MONOTONIC, &a);
	kill(c, SIGKILL);
	took = -1;
	for (int i = 0; i < 100 && took < 0; i++) {
		statvfs(".", &later);
		room2 = (long long)later.f_bavail * later.f_bsize;
		if (room2 >= room0 - (256 << 10)) took = ms_since(&a);
		else usleep(20000);
	}
	close(up[0]);
	close(down[1]);
	step("its 8 MiB count while the child has it open, and are given back when the child is killed", room0 - room1 >= (7 << 20) && took >= 0, "free: %lld KiB before, %lld KiB while open, %lld KiB %ld ms after the kill", room0 >> 10, room1 >> 10, room2 >> 10, took);
	int end = free_files();
	step("and nothing of that stays open", end == 1024 - BALLAST - HELD, "%d free of %d", end, 1024 - BALLAST - HELD);
}

/* `run c-held-person` (its manifest allows the workload 4096 files, which is also what
 * one person may have open over all workloads): five children open a thousand files
 * each. The fifth is refused at the person's limit with ENFILE; the store goes on. */
static void person(void)
{
	int total = 0, last = 0, last_errno = 0, pipes[5][2];
	pid_t kids[5];
	for (int k = 0; k < 5; k++) {
		pipe(pipes[k]);
		kids[k] = fork();
		if (kids[k] == 0) {
			int n = 0, report[2];
			while (n < 1000 && open("held-probe", O_RDONLY | O_CREAT, 0644) >= 0) n++;
			report[0] = n;
			report[1] = n < 1000 ? errno : 0;
			write(pipes[k][1], report, sizeof report);
			for (;;) pause();
		}
		int report[2] = { -1, -1 };
		read(pipes[k][0], report, sizeof report);
		total += report[0] > 0 ? report[0] : 0;
		last = report[0];
		last_errno = report[1];
		if (k < 4 && report[0] != 1000) break;
	}
	step("five processes of one workload open a thousand files each: the person's limit of 4096 stops the fifth with ENFILE", total == 4096 && last == 96 && last_errno == ENFILE, "%d open in all, the last opened %d, then %s", total, last, strerror(last_errno));
	int fd = open("held-probe", O_RDONLY), e = errno;
	step("the parent is refused too, and the store still answers", fd == -1 && e == ENFILE && access("held-probe", R_OK) == 0, "%d %s", fd, strerror(e));
	struct timespec a;
	clock_gettime(CLOCK_MONOTONIC, &a);
	for (int k = 0; k < 5; k++) if (kids[k] > 0) kill(kids[k], SIGKILL);
	for (int k = 0; k < 5; k++) if (kids[k] > 0) waitpid(kids[k], NULL, 0);
	int n = 0;
	static int fds[1000];
	while (n < 1000 && (fds[n] = open("held-probe", O_RDONLY)) >= 0) n++;
	long ms = ms_since(&a);
	for (int i = 0; i < n; i++) close(fds[i]);
	step("the five killed, their 4096 files are released", n == 1000, "%d opened here %ld ms after the kill", n, ms);
}

/* `run c-held-check`: what a program held at the store is released when it ends, however
 * it ends. A killed program closes nothing itself: procd tells the store, which closes
 * its files (2026-12-19: before, they stayed open until the machine restarted). */
static void held(void)
{
	/* (Its files are in the folder it starts in, its own.) */
	int ballast_ready[2];
	char up = 0;
	pipe(ballast_ready);
	pid_t ballast = fork();
	if (ballast == 0) {
		int ok = 1;
		for (int i = 0; i < BALLAST; i++) ok &= open("held-probe", O_RDONLY | O_CREAT, 0644) >= 0;
		write(ballast_ready[1], ok ? "y" : "n", 1);
		for (;;) pause();
	}
	close(ballast_ready[1]);
	read(ballast_ready[0], &up, 1);
	close(ballast_ready[0]);
	int free0 = free_files();
	step("a workload may have 1024 store files open over its processes, and is refused the next with EMFILE", up == 'y' && free0 == 1024 - BALLAST - HELD, "a child holds %d, this program %d, and it can open %d more", BALLAST, HELD, free0);
	if (free0 <= 100) { kill(ballast, SIGKILL); return; }

	/* A child with 50 files and two locks, killed. */
	int ready[2];
	char name[80];
	struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 10 };
	pipe(ready);
	pid_t child = fork();
	if (child == 0) {
		close(ready[0]);
		int ok = 1;
		for (int i = 0; i < 50; i++) {
			snprintf(name, sizeof name, "held-%d", i);
			int fd = open(name, O_RDWR | O_CREAT, 0644);
			ok &= fd >= 0 && write(fd, "x", 1) == 1;
		}
		int l = open("held-lock", O_RDWR | O_CREAT, 0644), f = open("held-flock", O_RDWR | O_CREAT, 0644);
		ok &= fcntl(l, F_SETLK, &lock) == 0 && flock(f, LOCK_EX | LOCK_NB) == 0;
		write(ready[1], ok ? "y" : "n", 1);
		for (;;) pause();
	}
	close(ready[1]);
	char said = 0;
	read(ready[0], &said, 1);
	close(ready[0]);
	int l = open("held-lock", O_RDWR | O_CREAT, 0644), f = open("held-flock", O_RDWR | O_CREAT, 0644);
	int refused = fcntl(l, F_SETLK, &lock) != 0 && flock(f, LOCK_EX | LOCK_NB) != 0;
	close(l);
	close(f);
	int during = free_files();
	step("a child holds 50 files and two locks", child > 0 && said == 'y' && refused && during == free0 - 52, "said %c, locks refused here %d, %d free of %d", said ? said : '-', refused, during, free0);
	struct timespec a;
	clock_gettime(CLOCK_MONOTONIC, &a);
	int st = 0, after = -2;
	long took = -1;
	kill(child, SIGKILL);
	waitpid(child, &st, 0);
	for (int i = 0; i < 100 && took < 0; i++) {
		after = free_files();
		if (after == free0) took = ms_since(&a);
		else usleep(20000);
	}
	step("killed with SIGKILL, its files are released within a second", WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL && took >= 0 && took < 1000, "%#x, %d free of %d after %ld ms", st, after, free0, took);
	l = open("held-lock", O_RDWR), f = open("held-flock", O_RDWR);
	int got = fcntl(l, F_SETLK, &lock) == 0, got2 = flock(f, LOCK_EX | LOCK_NB) == 0;
	step("and another process takes its locks", got && got2, "fcntl %d flock %d after %ld ms", got, got2, ms_since(&a));
	close(l);
	close(f);

	/* (The rounds without the files held for counting: each child would open them all.) */
	/* 300 children, each with files of its own and one as its output, killed at once, a
	 * little later, while waiting, or after becoming another program. */
	int bad = 0, execs = 0;
	clock_gettime(CLOCK_MONOTONIC, &a);
	for (int i = 0; i < 300; i++) {
		int how = i % 4;
		pipe(ready);
		child = fork();
		if (child == 0) {
			close(ready[0]);
			snprintf(name, sizeof name, "held-%d", i % 50);
			int one = open(name, O_RDWR | O_CREAT, 0644), two = open("held-out", O_WRONLY | O_CREAT | O_APPEND, 0644);
			if (one < 0 || two < 0) _exit(3);
			dup2(two, 1);
			if (how == 0) write(ready[1], "y", 1);
			if (how == 3) execl("/bin/sleep", "sleep", "100", (char *)NULL);
			for (;;) pause();
		}
		close(ready[1]);
		if (child < 0) { bad++; close(ready[0]); continue; }
		if (how == 0) read(ready[0], &said, 1);            /* it has its files and waits */
		if (how == 1) usleep(500 * (i % 7));               /* somewhere in its start */
		if (how == 3) { usleep(3000 * (i % 5)); execs++; } /* before, in or after its exec */
		close(ready[0]);
		kill(child, SIGKILL);
		st = 0;
		if (waitpid(child, &st, 0) != child || !WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL) bad++;
	}
	long rounds = ms_since(&a);
	took = -1;
	for (int i = 0; i < 100 && took < 0; i++) {
		after = free_files();
		if (after == free0) took = ms_since(&a) - rounds;
		else usleep(20000);
	}
	step("300 children forked and killed (75 of them as they became another program): nothing stays open", bad == 0 && took >= 0 && took < 1000, "%d not as expected, %d free of %d, %ld ms after the last; the rounds took %ld ms", bad, after, free0, took, rounds);
	(void)execs;
	shared_files();
	kill(ballast, SIGKILL);
	waitpid(ballast, NULL, 0);
}

int main(int argc, char **argv)
{
	/* `c-held-console held-console-a`, then `c-held-console held-console-b`, typed at one
	 * console: the commands of one console session are one workload at the store. The
	 * first holds 100 files for a while; the second can open 1024 less those. */
	if (argc > 1 && !strcmp(argv[1], "held-console-a")) {
		int ok = 1;
		for (int i = 0; i < BALLAST; i++) ok &= open("/tmp/held-console-probe", O_RDONLY | O_CREAT, 0644) >= 0;
		printf("c-posix-check: held-console-a %s (holds %d files for 40 s%s%s)\n", ok ? "OK" : "FAILED", BALLAST, ok ? "" : ": ", ok ? "" : strerror(errno));
		fflush(stdout);
		sleep(40);
		return !ok;
	}
	if (argc > 1 && !strcmp(argv[1], "held-console-b")) {
		static int fds[990];
		int n = 0;
		while (n < 990 && (fds[n] = open("/tmp/held-console-probe", O_RDONLY | O_CREAT, 0644)) >= 0) n++;
		int e = errno, expected = 1024 - BALLAST;
		printf("c-posix-check: held-console-b %s (%d opened, then %s; %d expected while the first command holds %d)\n", n == expected && e == EMFILE ? "OK" : "FAILED", n, n < 990 ? strerror(e) : "no refusal", expected, BALLAST);
		return !(n == expected && e == EMFILE);
	}
	if (argc > 1 && !strcmp(argv[1], "held-person")) {
		person();
		puts(failed ? "c-posix-check: held-person FAILED" : "c-posix-check: held-person OK");
		return failed != 0;
	}
	if (argc > 1 && !strcmp(argv[1], "held")) {
		/* First, with no time passed since this program's start: a forked child becomes
		 * another program while it has a file of its parent's (kept, close-on-exec, or
		 * closed first), as Python's subprocess does it. (A fork in the moment the
		 * library's own thread asked procd for signals left a lock held in the child,
		 * and its execve waited for ever: 2026-12-19.) */
		int became = 0;
		for (int variant = 0; variant < 4; variant++) {
			int fd = open("exec-kept", O_WRONLY | O_CREAT | (variant & 1 ? O_CLOEXEC : 0), 0644);
			for (int i = 0; i < 5; i++) {
				int ep[2], st = -1;
				char c;
				pipe2(ep, O_CLOEXEC);
				pid_t pid = fork();
				if (pid == 0) {
					close(ep[0]);
					if (variant & 2) close(fd);
					execl("/bin/sleep", "sleep", "0", (char *)0);
					_exit(127);
				}
				close(ep[1]);
				long n = read(ep[0], &c, 1);
				close(ep[0]);
				waitpid(pid, &st, 0);
				became += n == 0 && st == 0;
			}
			close(fd);
		}
		unlink("exec-kept");
		step("a forked child with a file of its parent's becomes another program (20 times, from this program's first moment)", became == 20, "%d of 20", became);
		held();
		six_calls();
		more_calls();
		advice_calls();
		sendfile_calls();
		zones();
		puts(failed ? "c-posix-check: held FAILED" : "c-posix-check: held OK");
		return failed != 0;
	}
	if (argc > 1 && !strcmp(argv[1], "sh")) {
		shell();
		puts(failed ? "c-posix-check: sh FAILED" : "c-posix-check: sh OK");
		return failed != 0;
	}
	if (argc > 1 && !strcmp(argv[1], "watch")) {
		watch(argc > 2 ? argv[2] : DIR);
		puts(failed ? "c-posix-check: watch FAILED" : "c-posix-check: watch OK");
		return failed != 0;
	}
	if (argc > 1 && !strcmp(argv[1], "links")) {
		links(argc > 2 ? argv[2] : DIR);
		puts(failed ? "c-posix-check: links FAILED" : "c-posix-check: links OK");
		return failed != 0;
	}
	if (argc > 1 && !strcmp(argv[1], "app")) {
		app_folder();
		puts(failed ? "c-posix-check: app FAILED" : "c-posix-check: app OK");
		return failed != 0;
	}
	if (argc > 1 && !strcmp(argv[1], "oom")) {
		/* Four children at once, in this workload's budget. */
		pid_t kids[4];
		int ok = 1, status[4] = {0};
		char name[2] = "a";
		/* (A child whose start is refused for want of memory is as right as one that
		 * gets NULL from malloc: the ones before it may have the budget already. It
		 * happens about once in twenty runs, when the first is quick. The first two
		 * must start.) */
		int unstarted = 0, refused = 0;
		for (int i = 0; i < 4; i++, name[0]++) {
			kids[i] = start("oomchild", name, -1, -1);
			if (kids[i] <= 0) {
				if (!unstarted) unstarted = errno;
				refused += i >= 2 && (errno == EAGAIN || errno == ENOMEM);
			}
		}
		for (int i = 0; i < 4; i++) {
			if (kids[i] <= 0) continue;
			int waited = waitpid(kids[i], &status[i], 0) == kids[i];
			ok = ok && waited && WIFEXITED(status[i]) && WEXITSTATUS(status[i]) == 0;
		}
		ok = ok && kids[0] > 0 && kids[1] > 0 && (kids[2] > 0) + (kids[3] > 0) + refused == 2;
		step("four children use the budget up at once: malloc gives each NULL (or its start is refused), none faults, and memory comes back", ok, "status %#x %#x %#x %#x, %d refused at the start (errno %d)", status[0], status[1], status[2], status[3], refused, unstarted);
		/* A thread whose stack cannot grow: its whole process ends, and nothing else. */
		{
			int in[2], out[2], st = 0, ist = 0;
			int piped = pipe(in) == 0 && pipe(out) == 0;
			pid_t idle = piped ? start("idlechild", "", in[0], out[1]) : -1;
			pid_t deep = start("stackchild", "", -1, -1);
			int waited = deep > 0 && waitpid(deep, &st, 0) == deep;
			char b = 0;
			int answered = idle > 0 && write(in[1], "x", 1) == 1 && read(out[0], &b, 1) == 1 && b == 'x';
			int idled = idle > 0 && waitpid(idle, &ist, 0) == idle && WIFEXITED(ist) && WEXITSTATUS(ist) == 0;
			char *again = malloc(32 << 20);
			if (again) memset(again, 1, 32 << 20);
			step("a thread whose stack cannot grow for want of memory ends its whole process, by SIGKILL to its parent; a sibling process goes on and the memory comes back",
			     waited && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL && answered && idled && again != NULL, "status %#x, sibling answered %d and ended well %d, 32 MiB again %d", st, answered, idled, again != NULL);
			free(again);
		}
		/* A mapping that asks for its memory at once is refused whole, not half given. */
		void *m = mmap(NULL, 256 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
		int e = errno;
		void *l = mmap(NULL, 256 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
		void *s = mmap(NULL, 8 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
		step("MAP_POPULATE beyond the budget is ENOMEM; within it, given; address space without memory (MAP_NORESERVE) is not counted", m == MAP_FAILED && e == ENOMEM && l != MAP_FAILED && s != MAP_FAILED, "%p errno %d, %p, %p", m, e, l, s);
		puts(failed ? "c-posix-check: oom FAILED" : "c-posix-check: oom OK");
		return failed != 0;
	}
	if (argc > 4 && !strcmp(argv[1], "execd")) {
		/* What a forked child of c-fork-check became (execl): says what it finds. */
		const char *env = getenv("FORK_EXEC");
		char say[4] = { 'E', env && !strcmp(env, "yes") ? 'y' : 'n', fcntl(atoi(argv[3]), F_GETFD) == -1 && errno == EBADF ? 'c' : 'o', getpid() == atoi(argv[4]) ? 'p' : 'q' };
		return write(atoi(argv[2]), say, 4) == 4 ? 7 : 8;
	}
	if (argc > 1 && !strcmp(argv[1], "execfirst")) {
		/* `run c-exec-check`: the workload's first process listens, then becomes this
		 * program again with other arguments (the one its manifest allows). */
		struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(PORT + 20) };
		int l = socket(AF_INET, SOCK_STREAM, 0);
		int up = bind(l, (struct sockaddr *)&a, sizeof a) == 0 && listen(l, 4) == 0;
		char pid[16], fd[16];
		snprintf(pid, sizeof pid, "%d", (int)getpid());
		snprintf(fd, sizeof fd, "%d", l);
		setenv("EXEC_FIRST", "kept", 1);
		errno = 0;
		execl("/bin/c-hello", "c-hello", (char *)NULL);
		int refused = errno;
		step("a workload's first process may only become a program its manifest names (EACCES for another)", up && refused == EACCES, "listening %d, errno %d", up, refused);
		execl("/bin/c-posix-check", "c-posix-check", "execfirst2", pid, fd, (char *)NULL);
		step("execve by the workload's first process", 0, "errno %d", errno);
		puts("c-posix-check: exec FAILED");
		return 1;
	}
	if (argc > 3 && !strcmp(argv[1], "execfirst2")) {
		int l = atoi(argv[3]);
		const char *env = getenv("EXEC_FIRST");
		struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(PORT + 20), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
		/* The listener it had still listens: a forked child connects to it. */
		pid_t k = fork();
		if (k == 0) {
			int c = socket(AF_INET, SOCK_STREAM, 0);
			char b = 0;
			_exit(connect(c, (struct sockaddr *)&a, sizeof a) == 0 && read(c, &b, 1) == 1 && b == 'L' && getppid() == atoi(argv[2]) ? 0 : 1);
		}
		int c = accept(l, NULL, NULL), st = 0;
		int said = c >= 0 && write(c, "L", 1) == 1;
		close(c);
		waitpid(k, &st, 0);
		step("after execve the workload's first process has its id, its environment and its listening socket, and its tree goes on (a forked child connects and sees it as its parent)", getpid() == atoi(argv[2]) && env && !strcmp(env, "kept") && said && WIFEXITED(st) && WEXITSTATUS(st) == 0, "pid %d was %s, env %s, accepted %d, child status %#x", (int)getpid(), argv[2], env ? env : "(none)", said, st);
		puts(failed ? "c-posix-check: exec FAILED" : "c-posix-check: exec OK");
		/* (Stays, so that the log shows the workload was not started again.) */
		sleep(4);
		return failed != 0;
	}
	if (argc > 1 && !strcmp(argv[1], "fork")) {
		forks();
		puts(failed ? "c-posix-check: fork FAILED" : "c-posix-check: fork OK");
		return failed != 0;
	}
	if (argc > 1 && !strcmp(argv[1], "peer")) {
		/* `run c-sock-peer`: another workload's listener, for c-sock-check's step. */
		struct sockaddr_in at = { .sin_family = AF_INET, .sin_port = htons(PORT + 12) };
		int l = socket(AF_INET, SOCK_STREAM, 0);
		if (bind(l, (struct sockaddr *)&at, sizeof at) || listen(l, 8)) {
			printf("c-posix-check: peer FAILED to listen (errno %d)\n", errno);
			return 1;
		}
		printf("c-posix-check: peer listening on port %d\n", PORT + 12);
		fflush(stdout);
		for (;;) {
			int c = accept(l, NULL, NULL);
			if (c < 0) continue;
			printf("c-posix-check: peer ACCEPTED a connection\n");
			fflush(stdout);
			close(c);
		}
	}
	if (argc > 1 && !strcmp(argv[1], "sockets")) {
		service_home();
		sockets();
		if (failed) {
			printf("c-posix-check: %d step(s) FAILED\n", failed);
			return 1;
		}
		printf("c-posix-check: sockets OK\n");
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "solo")) return child(argv);
	int linked = argc == 1;
	mkdir("/var", 0755);
	mkdir(DIR, 0755);
	times_and_statfs();
	timeouts();
	locks(linked);
	if (linked) inherit();
	mappings(linked);
	semaphores(linked);
	named_sockets(linked);
	cancellation();
	step("a program whose manifest carries no archive has no /app", open("/app/hello.txt", O_RDONLY) == -1 && errno == ENOENT, "%d", errno);
	if (failed) {
		printf("c-posix-check: %d step(s) FAILED\n", failed);
		return 1;
	}
	printf("c-posix-check: %s OK\n", linked ? "all" : "solo");
	return 0;
}
