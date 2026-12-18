/* c-prefork-check: a server in PostgreSQL's shape, without its source
 * (docs/proposals/2026-11-29-native-node.md, eighth round). `run c-prefork-check`
 * prints `c-prefork-check: OK`, or what failed.
 *
 * A postmaster listens on TCP and on a named Unix socket and forks a backend for each
 * connection. The backends share an anonymous shared mapping (a process-shared pthread
 * mutex, a process-shared semaphore each to sleep on, counters), a System V segment by
 * key (the interlock) and a System V semaphore taken with SEM_UNDO. A backend appends
 * records to a write-ahead file (pwrite, fdatasync) under the locks. The postmaster
 * sleeps in poll on its sockets and a pipe its signal handlers write (SIGCHLD, SIGTERM,
 * SIGQUIT); a backend that dies of a signal is a crash: the others are ended with
 * SIGQUIT, the shared memory is set up again, and the server goes on. SIGTERM ends it
 * in order: no new connections, the backends leave, a checkpoint file is written,
 * synced and renamed into place. A forked client drives it. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <time.h>
#include <unistd.h>

#define PORT 5433
#define SOCK "/tmp/c-prefork-check.sock"
#define DIR "/var/c-prefork-check"
#define SLOTS 8
#define RECORD 16

struct shared {
	pthread_mutex_t lock;
	sem_t wake[SLOTS];
	int records, generation;
	long wal_end;
};

static struct shared *sh;
static int failed, wal = -1, semid = -1, tcp = -1, local = -1, wakeup[2];
static volatile sig_atomic_t got_child, got_term, got_quit, got_alarm;

static void step(const char *what, int ok, const char *format, ...)
{
	char detail[240] = "";
	va_list ap;
	va_start(ap, format);
	vsnprintf(detail, sizeof detail, format, ap);
	va_end(ap);
	printf("c-prefork-check: %s %s%s%s\n", ok ? "ok  " : "FAIL", what, detail[0] ? ": " : "", detail);
	fflush(stdout);
	if (!ok) failed++;
}

static long now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void on_signal(int sig)
{
	int e = errno;
	if (sig == SIGCHLD) got_child = 1;
	if (sig == SIGTERM) got_term = 1;
	if (sig == SIGQUIT) got_quit = 1;
	if (sig == SIGALRM) got_alarm = 1;
	if (wakeup[1] > 0 && sig != SIGALRM && write(wakeup[1], "s", 1) < 0) { }
	errno = e;
}

static void handle(int sig, void (*f)(int))
{
	struct sigaction sa = { .sa_handler = f };
	sigemptyset(&sa.sa_mask);
	sigaction(sig, &sa, NULL);
}

static int shared_setup(void)
{
	pthread_mutexattr_t ma;
	int r = pthread_mutexattr_init(&ma) || pthread_mutexattr_setpshared(&ma, PTHREAD_PROCESS_SHARED) || pthread_mutex_init(&sh->lock, &ma);
	for (int i = 0; i < SLOTS; i++) r |= sem_init(&sh->wake[i], 1, 0);
	return r;
}

/* One line (to '\n'), with a limit on the wait; the length, 0 at the end of the
 * connection, -1 for an error or no answer in time. */
static int line(int c, char *buf, int size, int wait_ms)
{
	int n = 0;
	while (n < size - 1) {
		if (wait_ms) {
			struct pollfd p = { .fd = c, .events = POLLIN };
			int r = poll(&p, 1, wait_ms);
			if (r == 0) return -1;
			if (r < 0) return -1;
		}
		ssize_t r = read(c, buf + n, 1);
		if (r == 0) return 0;
		if (r < 0) return -1;
		if (buf[n++] == '\n') break;
	}
	buf[n] = 0;
	return n;
}

static void say(int c, const char *format, ...)
{
	char out[80];
	va_list ap;
	va_start(ap, format);
	int n = vsnprintf(out, sizeof out, format, ap);
	va_end(ap);
	if (write(c, out, n) != n) { }
}

/* --- a backend: one connection ------------------------------------------------------ */

static void backend_quit(int sig)
{
	(void)sig;
	_exit(2);
}

static void backend(int c, int slot)
{
	char buf[80];
	handle(SIGTERM, on_signal);
	handle(SIGQUIT, backend_quit);
	handle(SIGALRM, on_signal);
	signal(SIGCHLD, SIG_DFL);
	close(tcp);
	close(local);
	close(wakeup[0]);
	close(wakeup[1]);
	wakeup[1] = -1;
	for (;;) {
		int n = line(c, buf, sizeof buf, 0);
		if (got_term || n <= 0) _exit(got_term ? 0 : n < 0 ? 3 : 0);
		if (!strncmp(buf, "pid", 3)) {
			say(c, "pid %d ppid %d slot %d\n", (int)getpid(), (int)getppid(), slot);
		} else if (!strncmp(buf, "put", 3)) {
			struct sembuf down = { 0, -1, SEM_UNDO }, up = { 0, 1, SEM_UNDO };
			char rec[RECORD + 1];
			int ok = semop(semid, &down, 1) == 0 && pthread_mutex_lock(&sh->lock) == 0;
			snprintf(rec, sizeof rec, "%07d %07d\n", sh->records, (int)getpid() % 10000000);
			ok = ok && pwrite(wal, rec, RECORD, sh->wal_end) == RECORD && fdatasync(wal) == 0;
			if (ok) {
				sh->wal_end += RECORD;
				sh->records++;
			}
			int count = sh->records;
			ok = pthread_mutex_unlock(&sh->lock) == 0 && semop(semid, &up, 1) == 0 && ok;
			say(c, "%s %d\n", ok ? "ok" : "failed", count);
		} else if (!strncmp(buf, "get", 3)) {
			say(c, "n %d g %d\n", sh->records, sh->generation);
		} else if (!strncmp(buf, "wait", 4)) {
			say(c, "slot %d\n", slot);
			int r;
			while ((r = sem_wait(&sh->wake[slot])) != 0 && errno == EINTR && !got_term) { }
			say(c, r == 0 ? "woken\n" : "not woken\n");
		} else if (!strncmp(buf, "wake", 4)) {
			int to = atoi(buf + 4);
			say(c, to >= 0 && to < SLOTS && sem_post(&sh->wake[to]) == 0 ? "ok\n" : "failed\n");
		} else if (!strncmp(buf, "alarm", 5)) {
			struct itimerval it = { .it_value = { .tv_usec = 100000 } };
			long t0 = now_ms();
			got_alarm = 0;
			setitimer(ITIMER_REAL, &it, NULL);
			int r = poll(NULL, 0, 5000), e = errno;
			say(c, "alarm %d %d %ld\n", r == -1 && e == EINTR, (int)got_alarm, now_ms() - t0);
		} else if (!strncmp(buf, "crash", 5)) {
			/* Dies holding the System V semaphore and the mutex. */
			struct sembuf down = { 0, -1, SEM_UNDO };
			semop(semid, &down, 1);
			pthread_mutex_lock(&sh->lock);
			*(volatile int *)8 = 1;
		} else if (!strncmp(buf, "sleep", 5)) {
			say(c, "sleeping\n");
			while (!got_term) poll(NULL, 0, 30000);
			_exit(0);
		} else {
			say(c, "what?\n");
		}
	}
}

/* --- the client: a forked child that drives the server ------------------------------- */

static int session(int unix_socket)
{
	int c;
	if (unix_socket) {
		struct sockaddr_un un = { .sun_family = AF_UNIX, .sun_path = SOCK };
		c = socket(AF_UNIX, SOCK_STREAM, 0);
		if (connect(c, (struct sockaddr *)&un, sizeof un)) { close(c); return -1; }
	} else {
		struct sockaddr_in in = { .sin_family = AF_INET, .sin_port = htons(PORT), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
		c = socket(AF_INET, SOCK_STREAM, 0);
		if (connect(c, (struct sockaddr *)&in, sizeof in)) { close(c); return -1; }
	}
	return c;
}

/* Send a command, read the one-line answer into `answer`; its length (see `line`). */
static int ask(int c, const char *command, char *answer)
{
	answer[0] = 0;
	if (write(c, command, strlen(command)) < 0) return -1;
	return line(c, answer, 80, 10000);
}

static int client(pid_t postmaster)
{
	char a[80], b[80], d[80];
	int s[3] = { session(0), session(0), session(1) }, pids[3] = {0, 0, 0}, parents = 0, slots[3] = {-1, -1, -1};
	for (int i = 0; i < 3; i++) {
		int ppid = 0;
		if (s[i] >= 0 && ask(s[i], "pid\n", a) > 0) sscanf(a, "pid %d ppid %d slot %d", &pids[i], &ppid, &slots[i]);
		parents += ppid == (int)postmaster;
	}
	step("a backend is forked for each connection (two over TCP, one over the named socket); each is its own process, the postmaster's child", s[0] >= 0 && s[1] >= 0 && s[2] >= 0 && pids[0] > 0 && pids[1] > 0 && pids[2] > 0 && pids[0] != pids[1] && pids[1] != pids[2] && pids[0] != pids[2] && parents == 3,
	     "pids %d %d %d, %d know the postmaster (%d) as parent", pids[0], pids[1], pids[2], parents, (int)postmaster);

	int puts_ok = 0, last = 0;
	for (int n = 0; n < 60; n++) {
		if (ask(s[n % 3], "put\n", a) > 0 && !strncmp(a, "ok ", 3)) {
			puts_ok++;
			last = atoi(a + 3);
		}
	}
	int count = -1, generation = -1;
	if (ask(s[2], "get\n", a) > 0) sscanf(a, "n %d g %d", &count, &generation);
	step("60 records appended by three backends under a System V semaphore and a process-shared mutex, each write synced (fdatasync)", puts_ok == 60 && last == 60 && count == 60 && generation == 0, "%d answered ok, last count %d, shared count %d", puts_ok, last, count);

	/* One backend sleeps on its semaphore in the shared memory; another posts it. */
	int waiting = ask(s[0], "wait\n", a) > 0 && atoi(a + 5) == slots[0];
	snprintf(d, sizeof d, "wake %d\n", slots[0]);
	int posted = ask(s[1], d, b) > 0 && !strcmp(b, "ok\n");
	int woken = line(s[0], a, sizeof a, 10000) > 0 && !strcmp(a, "woken\n");
	step("a backend sleeping on a process-shared semaphore is woken by another backend", waiting && posted && woken, "waiting %d, posted %d, woken %d", waiting, posted, woken);

	int interrupted = 0, flagged = 0;
	long took = -1;
	if (ask(s[2], "alarm\n", a) > 0) sscanf(a, "alarm %d %d %ld", &interrupted, &flagged, &took);
	step("a backend's interval timer (SIGALRM) interrupts its wait", interrupted && flagged && took >= 80 && took < 2000, "EINTR %d, handler ran %d, after %ld ms", interrupted, flagged, took);

	/* A backend dies of a fault, holding the locks: the postmaster ends the others. */
	int gone = ask(s[1], "crash\n", a) <= 0;
	int others = line(s[0], a, sizeof a, 10000) == 0 && line(s[2], b, sizeof b, 10000) == 0;
	for (int i = 0; i < 3; i++) close(s[i]);
	step("a backend that faults is gone, and the postmaster ends the other backends (their connections close)", gone && others, "crashed one gone %d, the others closed %d", gone, others);

	/* (The postmaster takes connections again when it has set the shared memory up.) */
	int again = session(0), fresh = -1;
	count = generation = -1;
	if (again >= 0 && ask(again, "get\n", a) > 0) sscanf(a, "n %d g %d", &count, &generation);
	if (again >= 0 && ask(again, "put\n", a) > 0 && !strncmp(a, "ok ", 3)) fresh = atoi(a + 3);
	step("after the crash the server goes on: the shared memory is set up again, the dead backend's System V semaphore was given back (SEM_UNDO), and a record is appended", again >= 0 && generation == 1 && count == 60 && fresh == 61, "generation %d, count %d, then %d", generation, count, fresh);

	/* An orderly end, asked for by a child of the postmaster. */
	int idle = session(1);
	int asleep = idle >= 0 && ask(idle, "sleep\n", a) > 0 && !strcmp(a, "sleeping\n");
	int sent = kill(postmaster, SIGTERM) == 0;
	int closed = line(idle, a, sizeof a, 10000) == 0 && line(again, b, sizeof b, 10000) == 0;
	int late = session(0);
	step("SIGTERM to the postmaster: the backends leave (a sleeping one too), and no new connection is taken", asleep && sent && closed && late < 0, "asleep %d, sent %d, connections closed %d, a later connection %s", asleep, sent, closed, late < 0 ? "refused" : "taken");
	return failed;
}

/* --- the postmaster ------------------------------------------------------------------- */

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	mkdir("/var", 0755);
	mkdir(DIR, 0755);
	mkdir("/tmp", 0777);
	/* The lock file and the write-ahead file. */
	unlink(DIR "/postmaster.pid");
	int pidfile = open(DIR "/postmaster.pid", O_WRONLY | O_CREAT | O_EXCL, 0600);
	char text[32];
	int n = snprintf(text, sizeof text, "%d\n", (int)getpid());
	int locked = pidfile >= 0 && write(pidfile, text, n) == n && fsync(pidfile) == 0 && close(pidfile) == 0;
	int twice = open(DIR "/postmaster.pid", O_WRONLY | O_CREAT | O_EXCL, 0600) == -1 && errno == EEXIST;
	wal = open(DIR "/wal", O_RDWR | O_CREAT | O_TRUNC, 0600);
	int reserved = wal >= 0 ? posix_fallocate(wal, 0, 65536) : -1;
	struct stat ws;
	int sized = wal >= 0 && fstat(wal, &ws) == 0 && ws.st_size == 65536;
	step("the lock file (O_EXCL, fsync) and the write-ahead file, reserved ahead with posix_fallocate", locked && twice && wal >= 0 && reserved == 0 && sized, "lock file %d, second create refused %d, posix_fallocate %d, size %ld", locked, twice, reserved, wal >= 0 ? (long)ws.st_size : -1L);

	/* Shared memory: an anonymous shared mapping, a System V segment by key as the
	 * interlock (nobody else has it), a System V semaphore. */
	sh = mmap(NULL, sizeof *sh, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	int set_up = sh != MAP_FAILED && shared_setup() == 0;
	int key = shmget(0x50524546, 4096, IPC_CREAT | IPC_EXCL | 0600), again = shmget(0x50524546, 4096, IPC_CREAT | IPC_EXCL | 0600), e = errno;
	void *interlock = key >= 0 ? shmat(key, NULL, 0) : (void *)-1;
	struct shmid_ds ds = {0};
	int stat = key >= 0 && shmctl(key, IPC_STAT, &ds) == 0;
	semid = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
	int sem = semid >= 0 && semctl(semid, 0, SETVAL, 1) == 0;
	step("shared memory: a shared mapping with a process-shared mutex and semaphores, a System V segment by key (a second exclusive create is refused), a System V semaphore", set_up && key >= 0 && again == -1 && e == EEXIST && interlock != (void *)-1 && stat && ds.shm_nattch == 1 && sem,
	     "set up %d, shmget %d then %d (errno %d), attached %d, shm_nattch %d, semaphore %d", set_up, key, again, e, interlock != (void *)-1, stat ? (int)ds.shm_nattch : -1, sem);

	struct sockaddr_in in = { .sin_family = AF_INET, .sin_port = htons(PORT), .sin_addr.s_addr = htonl(INADDR_ANY) };
	struct sockaddr_un un = { .sun_family = AF_UNIX, .sun_path = SOCK };
	int one = 1;
	tcp = socket(AF_INET, SOCK_STREAM, 0);
	setsockopt(tcp, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	local = socket(AF_UNIX, SOCK_STREAM, 0);
	unlink(SOCK);
	int listening = bind(tcp, (struct sockaddr *)&in, sizeof in) == 0 && listen(tcp, 16) == 0 && bind(local, (struct sockaddr *)&un, sizeof un) == 0 && listen(local, 16) == 0;
	int piped = pipe(wakeup) == 0 && fcntl(wakeup[0], F_SETFL, O_NONBLOCK) == 0 && fcntl(wakeup[1], F_SETFL, O_NONBLOCK) == 0;
	handle(SIGCHLD, on_signal);
	handle(SIGTERM, on_signal);
	handle(SIGQUIT, on_signal);
	signal(SIGPIPE, SIG_IGN);
	step("listening on TCP and on a named socket; handlers for SIGCHLD, SIGTERM and SIGQUIT wake the postmaster through a pipe", listening && piped, "listening %d, pipe %d", listening, piped);
	if (failed) {
		puts("c-prefork-check: FAILED (set-up)");
		return 1;
	}

	pid_t me = getpid(), driver = fork();
	if (driver == 0) {
		close(tcp);
		close(local);
		_exit(client(me) > 100 ? 100 : failed);
	}

	pid_t backends[SLOTS] = {0};
	int forked = 0, crashes = 0, crash_signal = 0, quit_sent = 0, left_well = 0, left_badly = 0, driver_status = -1, driver_done = 0, stopping = 0, interrupted = 0;
	long started = now_ms();
	while (!(stopping && driver_done) && now_ms() - started < 60000) {
		int live = 0;
		for (int i = 0; i < SLOTS; i++) live += backends[i] != 0;
		if (stopping && live == 0 && driver_done) break;
		struct pollfd p[3] = { { .fd = wakeup[0], .events = POLLIN }, { .fd = stopping ? -1 : tcp, .events = POLLIN }, { .fd = stopping ? -1 : local, .events = POLLIN } };
		int r = poll(p, 3, 1000);
		if (r < 0 && errno == EINTR) interrupted++;
		char drain[16];
		while (read(wakeup[0], drain, sizeof drain) > 0) { }
		if (got_child) {
			got_child = 0;
			int st;
			pid_t k;
			while ((k = waitpid(-1, &st, WNOHANG)) > 0) {
				if (k == driver) {
					driver_done = 1;
					driver_status = st;
					continue;
				}
				for (int i = 0; i < SLOTS; i++) if (backends[i] == k) backends[i] = 0;
				if (WIFSIGNALED(st)) {
					/* A crash: nothing in the shared memory can be trusted. The others
					 * are ended at once, and it is set up again. */
					crashes++;
					crash_signal = WTERMSIG(st);
					for (int i = 0; i < SLOTS; i++) {
						if (!backends[i]) continue;
						kill(backends[i], SIGQUIT);
						int qs = 0;
						quit_sent += waitpid(backends[i], &qs, 0) == backends[i] && WIFEXITED(qs) && WEXITSTATUS(qs) == 2;
						backends[i] = 0;
					}
					int records = sh->records;
					long end = sh->wal_end;
					memset(sh, 0, sizeof *sh);
					shared_setup();
					sh->records = records;
					sh->wal_end = end;
					sh->generation++;
				} else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
					left_well++;
				} else {
					left_badly++;
				}
			}
		}
		if (got_term && !stopping) {
			stopping = 1;
			close(tcp);
			close(local);
			unlink(SOCK);
			for (int i = 0; i < SLOTS; i++) if (backends[i]) kill(backends[i], SIGTERM);
		}
		for (int i = 1; i < 3 && !stopping && r > 0; i++) {
			if (!(p[i].revents & POLLIN)) continue;
			int c = accept(p[i].fd, NULL, NULL), slot = 0;
			if (c < 0) continue;
			while (slot < SLOTS && backends[slot]) slot++;
			if (slot == SLOTS) { close(c); continue; }
			pid_t k = fork();
			if (k == 0) backend(c, slot);
			if (k > 0) {
				backends[slot] = k;
				forked++;
			}
			close(c);
		}
	}
	if (!driver_done) {
		kill(driver, SIGKILL);
		waitpid(driver, &driver_status, 0);
	}
	step("the postmaster forked a backend per connection and saw each end (SIGCHLD, waitpid): the crash as a signal, the others it ended with SIGQUIT, the rest leaving on SIGTERM", forked == 5 && crashes == 1 && crash_signal == SIGSEGV && quit_sent == 2 && left_well == 2 && left_badly == 0 && got_term && !got_quit,
	     "%d forked, %d crash (signal %d), %d ended by SIGQUIT, %d left well, %d badly, poll interrupted %d time(s)", forked, crashes, crash_signal, quit_sent, left_well, left_badly, interrupted);
	step("the client's checks", driver_done && WIFEXITED(driver_status) && WEXITSTATUS(driver_status) == 0, "status %#x%s", driver_status, driver_done ? "" : " (did not end in time)");

	/* The checkpoint: the records counted from the file, written beside, synced, renamed
	 * into place, and the folder synced. */
	char rec[RECORD + 1] = "";
	int records = 0;
	while (pread(wal, rec, RECORD, (off_t)records * RECORD) == RECORD && rec[RECORD - 1] == '\n' && atoi(rec) == records) records++;
	int out = open(DIR "/checkpoint.tmp", O_WRONLY | O_CREAT | O_TRUNC, 0600);
	n = snprintf(text, sizeof text, "%d records\n", records);
	int written = out >= 0 && write(out, text, n) == n && fsync(out) == 0 && close(out) == 0 && fsync(wal) == 0;
	int renamed = rename(DIR "/checkpoint.tmp", DIR "/checkpoint") == 0;
	int dir = open(DIR, O_RDONLY | O_DIRECTORY), synced = dir >= 0 && fsync(dir) == 0;
	char back[32] = "";
	int in_fd = open(DIR "/checkpoint", O_RDONLY);
	int read_back = in_fd >= 0 && read(in_fd, back, sizeof back - 1) == n && !strcmp(back, text);
	step("the write-ahead file holds every record in order; the checkpoint is written, synced, renamed into place and the folder synced", records == 61 && sh->records == 61 && written && renamed && synced && read_back, "%d records in the file, %d counted, written %d, renamed %d, folder synced %d (errno %d), read back %d", records, sh->records, written, renamed, synced, synced ? 0 : errno, read_back);
	shmdt(interlock);
	shmctl(key, IPC_RMID, NULL);
	semctl(semid, 0, IPC_RMID);
	unlink(DIR "/postmaster.pid");
	printf(failed ? "c-prefork-check: FAILED (%d)\n" : "c-prefork-check: OK\n", failed);
	return failed != 0;
}
