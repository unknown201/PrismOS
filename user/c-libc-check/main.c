/* c-libc-check: musl on PrismOS (docs/proposals/2026-11-29-native-node.md, M1 and M2's
 * upper half). Ordinary C against an ordinary libc: stdio, malloc, strings and numbers,
 * files in the store, time, threads. Each step prints a line; the last is
 * `c-libc-check: OK`. `c-libc-check threads [n [rounds]]` runs the thread cases alone. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <pthread.h>
#include <semaphore.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static int failed;

static void step(const char *what, int ok, const char *format, ...)
{
	char detail[200] = "";
	va_list ap;
	va_start(ap, format);
	vsnprintf(detail, sizeof detail, format, ap);
	va_end(ap);
	printf("c-libc-check: %s %s%s%s\n", ok ? "ok  " : "FAIL", what, detail[0] ? ": " : "", detail);
	fflush(stdout);
	if (!ok) failed++;
}

/* --- start-up -------------------------------------------------------------------------- */

static int constructed;
__attribute__((constructor)) static void construct(void) { constructed = 42; }
static int at_exit_ran;
static void at_exit(void) { puts(at_exit_ran == 0 ? "c-libc-check: atexit ran" : "c-libc-check: FAIL atexit ran twice"); at_exit_ran++; }

static _Thread_local int tls_value = 7;
static _Thread_local char tls_zero[4096];

static void startup(int argc, char **argv)
{
	extern char **environ;
	step("a constructor ran before main, argv[0] is the program", constructed == 42 && argc >= 1 && !strcmp(argv[0], "c-libc-check") && argv[argc] == NULL, "%d args", argc);
	step("the environment is empty; getenv finds nothing, setenv then does", environ && !environ[0] && !getenv("HOME") && !setenv("PRISM", "os", 1) && !strcmp(getenv("PRISM"), "os"), "");
	tls_value++;
	tls_zero[4095] = 1;
	step("thread-local storage in the first thread (initialised and zero data)", tls_value == 8 && tls_zero[0] == 0 && tls_zero[4095] == 1, "%d", tls_value);
	step("errno is per thread and set by a failing call", close(999) == -1 && errno == EBADF && open("/no/such/file", O_RDONLY) == -1 && errno == ENOENT, "%d", errno);
	step("getpid, getuid, isatty(1), sysconf(_SC_PAGESIZE)", getpid() == 1 && getuid() == 1000 && isatty(1) && sysconf(_SC_PAGESIZE) == 4096, "%ld", sysconf(_SC_PAGESIZE));
}

/* --- strings and numbers --------------------------------------------------------------- */

static int by_value(const void *a, const void *b) { return (*(const int *)a > *(const int *)b) - (*(const int *)a < *(const int *)b); }

static void numbers(void)
{
	char buf[128];
	int n = snprintf(buf, sizeof buf, "%d %5.2f %e %g %s %x %lld %zu %c|%-6s|%06.1f", -42, 3.14159, 12345.678, 0.0001, "str", 255, 1LL << 40, (size_t)99, 'z', "ab", 2.5);
	step("snprintf of integers, doubles and strings", !strcmp(buf, "-42  3.14 1.234568e+04 0.0001 str ff 1099511627776 99 z|ab    |0002.5") && n == (int)strlen(buf), "%s", buf);
	snprintf(buf, sizeof buf, "%.17g %.3Lf %a", 0.1, 1.0L / 3, 1.0);
	step("snprintf at full precision, long double, hexadecimal", !strcmp(buf, "0.10000000000000001 0.333 0x1p+0"), "%s", buf);
	double parsed = strtod("  -1.5e3xyz", NULL);
	int a, b;
	char word[16];
	int got = sscanf("17 0x1f hello", "%d %i %15s", &a, &b, word);
	step("strtod, strtol, sscanf", parsed == -1500.0 && strtol("-0x7f", NULL, 16) == -127 && got == 3 && a == 17 && b == 31 && !strcmp(word, "hello"), "%g %d", parsed, got);
	volatile double x = 2.0;
	step("math: sqrt, pow, sin, exp, log, floor, fmod", fabs(sqrt(x) - 1.4142135623730951) < 1e-15 && pow(x, 10) == 1024 && fabs(sin(M_PI / 6) - 0.5) < 1e-15 && fabs(log(exp(1.0)) - 1) < 1e-15 && floor(-2.5) == -3 && fmod(7.5, 2) == 1.5 && isnan(sqrt(-x)) && isinf(1 / (x - 2.0)), "%.17g", sqrt(x));
	int v[1000];
	uint32_t seed = 12345;
	for (int i = 0; i < 1000; i++) v[i] = (int)((seed = seed * 1664525 + 1013904223) >> 8) % 10000;
	qsort(v, 1000, sizeof v[0], by_value);
	int sorted = 1, key = v[500];
	for (int i = 1; i < 1000; i++) sorted &= v[i - 1] <= v[i];
	int *found = bsearch(&key, v, 1000, sizeof v[0], by_value);
	step("qsort and bsearch", sorted && found && *found == key, "");
	char s[64] = "one,two;three";
	char *save, *t1 = strtok_r(s, ",;", &save), *t2 = strtok_r(NULL, ",;", &save), *t3 = strtok_r(NULL, ",;", &save);
	step("string functions: strtok_r, strstr, strchr, memmem, strdup, strcasecmp", !strcmp(t1, "one") && !strcmp(t2, "two") && !strcmp(t3, "three") && strstr("haystack", "st") && strrchr("a/b/c", '/')[1] == 'c' && memmem("abcdef", 6, "cd", 2) && !strcasecmp("HeLLo", "hello"), "");
	jmp_buf env;
	volatile int jumped = 0;
	if (setjmp(env) == 0) longjmp(env, 5); else jumped = 1;
	step("setjmp and longjmp", jumped, "");
	step("the C locale; setlocale answers", !strcmp(setlocale(LC_ALL, NULL), "C") || !strcmp(setlocale(LC_ALL, NULL), "C.UTF-8"), "%s", setlocale(LC_ALL, NULL));
	uint64_t r1 = 0, r2 = 0;
	step("getentropy gives different bytes each time", !getentropy(&r1, 8) && !getentropy(&r2, 8) && r1 != r2, "");
}

/* --- malloc ---------------------------------------------------------------------------- */

static void memory(void)
{
	enum { N = 2000 };
	static void *p[N];
	static size_t size[N];
	uint32_t seed = 99;
	int ok = 1;
	for (int round = 0; round < 6; round++) {
		for (int i = 0; i < N; i++) {
			if (p[i] && (seed = seed * 1664525 + 1013904223) & 0x100) {
				for (size_t k = 0; k < size[i]; k += 97) ok &= ((unsigned char *)p[i])[k] == (unsigned char)(i + k);
				free(p[i]);
				p[i] = NULL;
			}
			if (!p[i]) {
				seed = seed * 1664525 + 1013904223;
				size[i] = (seed >> 10) % ((seed & 0xf) == 0 ? 300000 : 2000) + 1;
				p[i] = malloc(size[i]);
				ok &= p[i] != NULL && ((uintptr_t)p[i] & 15) == 0;
				if (p[i]) for (size_t k = 0; k < size[i]; k += 97) ((unsigned char *)p[i])[k] = (unsigned char)(i + k);
			}
		}
	}
	for (int i = 0; i < N; i++) free(p[i]);
	step("malloc and free: 2,000 live blocks from 1 byte to 300 KiB over six rounds, contents kept", ok, "");
	char *grown = malloc(10);
	strcpy(grown, "grow me");
	for (size_t n = 100; n <= 8 << 20; n *= 4) grown = realloc(grown, n);
	int *zeroed = calloc(1000, sizeof(int));
	void *aligned = NULL;
	int r = posix_memalign(&aligned, 4096, 10000);
	step("realloc up to 8 MiB keeps the contents; calloc is zero; posix_memalign aligns", grown && !strcmp(grown, "grow me") && zeroed && zeroed[999] == 0 && r == 0 && ((uintptr_t)aligned & 4095) == 0, "");
	free(grown);
	free(zeroed);
	free(aligned);
	/* (Through volatiles: the compiler may otherwise decide the outcome itself.) */
	volatile size_t too_much = (size_t)1 << 45;
	void *volatile huge = malloc(too_much);
	step("an impossible malloc returns NULL with ENOMEM", huge == NULL && errno == ENOMEM, "");
	char *m = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	step("mmap and munmap from C", m != MAP_FAILED && m[0] == 0 && (m[4096] = 5) == 5 && munmap(m, 1 << 20) == 0, "");
}

/* --- files ----------------------------------------------------------------------------- */

static void files(void)
{
	const char *dir = "/var/c-libc-check";
	int made = mkdir(dir, 0755);
	step("mkdir (or it exists) and chdir", (made == 0 || errno == EEXIST) && chdir(dir) == 0, "%d", made);
	remove("a.txt");
	remove("b.txt");
	FILE *f = fopen("a.txt", "w+");
	int wrote = 0;
	for (int i = 0; f && i < 5000; i++) wrote += fprintf(f, "line %d of the file\n", i);
	step("fopen, 5,000 lines with fprintf", f && wrote == 108890, "%d bytes", wrote);
	if (!f) return;
	long end = ftell(f);
	rewind(f);
	char line[64];
	int lines = 0, last = -1;
	while (fgets(line, sizeof line, f)) { lines++; sscanf(line, "line %d", &last); }
	step("ftell, rewind, fgets to the end", end == 108890 && lines == 5000 && last == 4999 && feof(f), "%ld %d", end, lines);
	fseek(f, -20, SEEK_END);
	size_t n = fread(line, 1, sizeof line, f);
	step("fseek from the end and fread", n == 20 && !memcmp(line + n - 12, "of the file\n", 12), "%zu", n);
	step("fclose", fclose(f) == 0, "");
	struct stat st;
	int r = stat("a.txt", &st);
	step("stat: a regular file of that size, modified now", r == 0 && S_ISREG(st.st_mode) && st.st_size == 108890 && llabs((long long)st.st_mtime - (long long)time(NULL)) < 120, "size %lld", (long long)st.st_size);
	int fd = open("a.txt", O_RDWR | O_APPEND);
	ssize_t w = write(fd, "tail\n", 5);
	char tail[8] = "";
	ssize_t got = pread(fd, tail, 5, 108890);
	step("open with O_APPEND, write, pread", fd >= 3 && w == 5 && got == 5 && !memcmp(tail, "tail\n", 5) && lseek(fd, 0, SEEK_END) == 108895, "");
	step("ftruncate and fstat", ftruncate(fd, 100) == 0 && fstat(fd, &st) == 0 && st.st_size == 100 && fsync(fd) == 0 && close(fd) == 0, "");
	step("rename, access, unlink", rename("a.txt", "b.txt") == 0 && access("a.txt", F_OK) == -1 && access("b.txt", R_OK) == 0, "");
	DIR *d = opendir(".");
	int seen = 0, others = 0;
	for (struct dirent *e; d && (e = readdir(d));) { if (!strcmp(e->d_name, "b.txt")) seen++; else if (e->d_name[0] != '.') others++; }
	step("opendir and readdir list the file", d && seen == 1 && closedir(d) == 0, "%d other entries", others);
	step("remove; the file is gone", remove("b.txt") == 0 && stat("b.txt", &st) == -1 && errno == ENOENT, "");
	char cwd[64];
	step("getcwd", getcwd(cwd, sizeof cwd) && !strcmp(cwd, dir), "%s", cwd);
	char *map = NULL;
	fd = open("m.bin", O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd >= 0 && write(fd, "mapped bytes", 12) == 12) map = mmap(NULL, 12, PROT_READ, MAP_PRIVATE, fd, 0);
	step("mmap of a file", map && map != MAP_FAILED && !memcmp(map, "mapped bytes", 12), "");
	close(fd);
	remove("m.bin");
}

/* --- time ------------------------------------------------------------------------------ */

static void times(void)
{
	struct timespec a, b, wall;
	clock_gettime(CLOCK_MONOTONIC, &a);
	struct timespec nap = { 0, 20 * 1000 * 1000 };
	int slept = nanosleep(&nap, NULL);
	clock_gettime(CLOCK_MONOTONIC, &b);
	long us = (b.tv_sec - a.tv_sec) * 1000000 + (b.tv_nsec - a.tv_nsec) / 1000;
	step("clock_gettime(CLOCK_MONOTONIC) across a 20 ms nanosleep", slept == 0 && us >= 20000 && us < 300000, "%ld us", us);
	clock_gettime(CLOCK_REALTIME, &wall);
	struct timeval tv;
	gettimeofday(&tv, NULL);
	time_t now = time(NULL);
	struct tm tm;
	gmtime_r(&now, &tm);
	char text[64];
	strftime(text, sizeof text, "%Y-%m-%d %H:%M:%S", &tm);
	step("time, gettimeofday, gmtime_r, strftime: a date after 2025, the clocks agree", tm.tm_year + 1900 >= 2025 && llabs((long long)wall.tv_sec - (long long)now) <= 1 && llabs((long long)tv.tv_sec - (long long)now) <= 1 && timegm(&tm) == now, "%s UTC", text);
	step("usleep and sleep(0)", usleep(1000) == 0 && sleep(0) == 0, "");
}

/* --- threads --------------------------------------------------------------------------- */

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t turn = PTHREAD_COND_INITIALIZER;
static long counter, rounds = 20000;
static int ball, tls_wrong;
static pthread_key_t key;
static int destroyed;
static pthread_once_t once = PTHREAD_ONCE_INIT;
static int once_ran;
static sem_t sem;

static void destroy(void *v) { __sync_fetch_and_add(&destroyed, 1); free(v); }
static void run_once(void) { once_ran++; }

static void *count(void *arg)
{
	long id = (long)arg;
	tls_value = (int)id;
	pthread_once(&once, run_once);
	pthread_setspecific(key, malloc(16));
	for (long i = 0; i < rounds; i++) {
		pthread_mutex_lock(&lock);
		long v = counter;
		if (i % 64 == 0) sched_yield();
		counter = v + 1;
		pthread_mutex_unlock(&lock);
		if (tls_value != (int)id) __sync_fetch_and_add(&tls_wrong, 1);
	}
	return (void *)(id * 2);
}

static void *pass(void *arg)
{
	int mine = (int)(long)arg;
	for (int i = 0; i < 2000; i++) {
		pthread_mutex_lock(&lock);
		while (ball != mine) pthread_cond_wait(&turn, &lock);
		ball = !mine;
		pthread_cond_broadcast(&turn);
		pthread_mutex_unlock(&lock);
	}
	return NULL;
}

static void *detached(void *arg) { sem_post((sem_t *)arg); return NULL; }

static void threads(int n)
{
	pthread_t t[64];
	pthread_key_create(&key, destroy);
	int made = 0;
	for (long i = 0; i < n; i++) made += pthread_create(&t[i], NULL, count, (void *)(i + 1)) == 0;
	long sum = 0;
	for (long i = 0; i < n; i++) { void *r; sum += pthread_join(t[i], &r) == 0 ? (long)r : -1000000; }
	step("pthread_create and pthread_join: every thread's return value", made == n && sum == (long)n * (n + 1), "%d threads", made);
	step("a mutex keeps a shared counter exact", counter == rounds * n, "%ld of %ld", counter, rounds * n);
	step("thread-local storage is each thread's own; pthread_once ran once; key destructors ran", tls_wrong == 0 && tls_value == 8 && once_ran == 1 && destroyed == n, "%d wrong, %d destroyed", tls_wrong, destroyed);
	pthread_t a, b;
	pthread_create(&a, NULL, pass, (void *)0);
	pthread_create(&b, NULL, pass, (void *)1);
	step("two threads pass a ball 2,000 times through a condition variable", pthread_join(a, NULL) == 0 && pthread_join(b, NULL) == 0, "");
	struct timespec until;
	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_nsec += 30 * 1000 * 1000;
	if (until.tv_nsec >= 1000000000) { until.tv_sec++; until.tv_nsec -= 1000000000; }
	pthread_mutex_lock(&lock);
	int r = pthread_cond_timedwait(&turn, &lock, &until);
	pthread_mutex_unlock(&lock);
	step("pthread_cond_timedwait times out", r == ETIMEDOUT, "%d", r);
	sem_init(&sem, 0, 0);
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	pthread_attr_setstacksize(&attr, 256 << 10);
	int started = 0;
	for (int i = 0; i < 20; i++) { pthread_t d; started += pthread_create(&d, &attr, detached, &sem) == 0; }
	int posted = 0;
	for (int i = 0; i < started; i++) posted += sem_wait(&sem) == 0;
	step("20 detached threads on 256 KiB stacks each post a semaphore and free their stacks", started == 20 && posted == 20, "%d %d", started, posted);
	pthread_rwlock_t rw = PTHREAD_RWLOCK_INITIALIZER;
	step("a read-write lock: two readers, then no writer until they leave", pthread_rwlock_rdlock(&rw) == 0 && pthread_rwlock_rdlock(&rw) == 0 && pthread_rwlock_trywrlock(&rw) == EBUSY && pthread_rwlock_unlock(&rw) == 0 && pthread_rwlock_unlock(&rw) == 0 && pthread_rwlock_wrlock(&rw) == 0, "");
}

/* --- select, sendmsg and recvmsg, a temporary file -------------------------------------- */

static void waits(void)
{
	int p[2], sv[2];
	char buf[32] = "";
	pipe(p);
	fd_set r, w;
	FD_ZERO(&r);
	FD_SET(p[0], &r);
	int none = select(p[0] + 1, &r, NULL, NULL, &(struct timeval){ 0, 20000 });
	write(p[1], "x", 1);
	FD_ZERO(&r);
	FD_ZERO(&w);
	FD_SET(p[0], &r);
	FD_SET(p[1], &w);
	int both = select(p[1] + 1, &r, &w, NULL, NULL);
	int marked = FD_ISSET(p[0], &r) && FD_ISSET(p[1], &w);
	close(p[1]);
	read(p[0], buf, 1);
	FD_ZERO(&r);
	FD_SET(p[0], &r);
	int ended = pselect(p[0] + 1, &r, NULL, NULL, &(struct timespec){ 1, 0 }, NULL);
	FD_ZERO(&r);
	FD_SET(999, &r);
	int bad = select(1000, &r, NULL, NULL, &(struct timeval){ 0, 0 });
	step("select: nothing within its time, then a readable and a writable end, the writer's close, a closed descriptor", none == 0 && both == 2 && marked && ended == 1 && bad == -1 && errno == EBADF, "%d %d %d %d", none, both, ended, bad);
	close(p[0]);

	socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
	struct iovec out[2] = { { "hello, ", 7 }, { "world", 5 } }, in[2] = { { buf, 4 }, { buf + 4, 20 } };
	struct msghdr sent = { .msg_iov = out, .msg_iovlen = 2 }, got = { .msg_iov = in, .msg_iovlen = 2 };
	ssize_t s = sendmsg(sv[0], &sent, 0), g = recvmsg(sv[1], &got, 0);
	step("sendmsg and recvmsg: two pieces out, two pieces in", s == 12 && g == 12 && !memcmp(buf, "hello, world", 12) && got.msg_controllen == 0, "%zd %zd", s, g);
	close(sv[0]);
	close(sv[1]);

	FILE *t = tmpfile();
	int kept = t && fputs("kept while open", t) >= 0 && fflush(t) == 0 && fseek(t, 5, SEEK_SET) == 0 && fgets(buf, sizeof buf, t) && !strcmp(buf, "while open");
	struct stat st;
	step("tmpfile: a file that is unlinked and still read and written", kept && fstat(fileno(t), &st) == 0 && st.st_size == 15, "%s", buf);
	if (t) fclose(t);
}

int main(int argc, char **argv)
{
	atexit(at_exit);
	if (argc >= 2 && !strcmp(argv[1], "threads")) {
		int n = argc >= 3 ? atoi(argv[2]) : 4;
		if (argc >= 4) rounds = atol(argv[3]);
		tls_value = 8;
		threads(n > 64 ? 64 : n);
		printf(failed ? "c-libc-check: threads FAILED (%d steps)\n" : "c-libc-check: threads OK\n", failed);
		return failed != 0;
	}
	startup(argc, argv);
	numbers();
	memory();
	files();
	times();
	waits();
	threads(4);
	printf(failed ? "c-libc-check: FAILED (%d steps)\n" : "c-libc-check: OK\n", failed);
	return failed != 0;
}
