/* c-signal-check: POSIX signals for C programs on PrismOS
 * (docs/proposals/2026-11-29-native-node.md, "Signals"): sigaction, masks and pending
 * sets per thread, raise, kill and pthread_kill, handlers on an alternate stack,
 * sigsuspend and sigwait, faults as SIGSEGV, SIGFPE and SIGILL with the registers in the
 * handler's context, SIGPIPE, SIGCHLD, signals between a program and its children,
 * blocked calls ended by a handler (EINTR, SA_RESTART), SIGALRM and the interval timer.
 * `c-signal-check int`, typed at the console, waits for Ctrl-C (SIGINT).
 * `c-signal-check <case>` are the children's parts. Each step prints a line; the last is
 * `c-signal-check: OK`. `c-signal-check stress [threads [rounds]]` is the stress alone. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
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
	printf("c-signal-check: %s %s%s%s\n", ok ? "ok  " : "FAIL", what, detail[0] ? ": " : "", detail);
	fflush(stdout);
	if (!ok) failed++;
}

static void nap(int ms)
{
	nanosleep(&(struct timespec){ ms / 1000, ms % 1000 * 1000000L }, NULL);
}

static void after(int ms);
static atomic_int got[65], last_code;
static atomic_long last_thread;

static void count(int sig) { got[sig]++; }

static void info_handler(int sig, siginfo_t *info, void *context)
{
	(void)context;
	got[sig]++;
	last_code = info->si_code;
	last_thread = (long)pthread_self();
}

static void install(int sig, void (*handler)(int), int flags)
{
	struct sigaction sa = { .sa_flags = flags };
	sa.sa_handler = handler;
	sigemptyset(&sa.sa_mask);
	sigaction(sig, &sa, NULL);
}

/* --- handlers, masks, pending ------------------------------------------------------------ */

static atomic_int nested_seen, inner_blocked;

static void nesting(int sig)
{
	sigset_t now;
	sigprocmask(SIG_BLOCK, NULL, &now);
	if (sig == SIGUSR1) {
		/* SIGUSR2 is in this action's mask: raised here, it waits for the return. */
		inner_blocked = sigismember(&now, SIGUSR2) && sigismember(&now, SIGUSR1);
		raise(SIGUSR2);
		nested_seen = got[SIGUSR2];
	}
	got[sig]++;
}

static void basics(void)
{
	struct sigaction old;
	install(SIGUSR1, count, 0);
	int before = got[SIGUSR1];
	int r = raise(SIGUSR1);
	step("sigaction and raise: the handler has run when raise returns", r == 0 && got[SIGUSR1] == before + 1, "%d", got[SIGUSR1]);

	struct sigaction sa = { .sa_flags = SA_SIGINFO };
	sa.sa_sigaction = info_handler;
	sigaction(SIGUSR2, &sa, &old);
	kill(getpid(), SIGUSR2);
	step("kill of itself with SA_SIGINFO; the old action comes back from sigaction", got[SIGUSR2] == 1 && old.sa_handler == SIG_DFL && sigaction(SIGKILL, &sa, NULL) == -1 && errno == EINVAL, "%d", got[SIGUSR2]);

	sigset_t block, pending, none;
	sigemptyset(&block);
	sigaddset(&block, SIGUSR1);
	sigprocmask(SIG_BLOCK, &block, NULL);
	before = got[SIGUSR1];
	raise(SIGUSR1);
	raise(SIGUSR1);
	sigpending(&pending);
	int held = got[SIGUSR1] == before && sigismember(&pending, SIGUSR1) && !sigismember(&pending, SIGUSR2);
	sigprocmask(SIG_UNBLOCK, &block, NULL);
	sigpending(&pending);
	step("a blocked signal stays pending (once, however often it was sent) and runs when unblocked", held && got[SIGUSR1] == before + 1 && !sigismember(&pending, SIGUSR1), "%d", got[SIGUSR1] - before);

	struct sigaction nest = { 0 };
	nest.sa_handler = nesting;
	sigemptyset(&nest.sa_mask);
	sigaddset(&nest.sa_mask, SIGUSR2);
	sigaction(SIGUSR1, &nest, NULL);
	install(SIGUSR2, nesting, 0);
	got[SIGUSR1] = got[SIGUSR2] = 0;
	raise(SIGUSR1);
	sigprocmask(SIG_BLOCK, NULL, &none);
	step("in a handler its own signal and its action's mask are blocked; the mask is back afterwards", inner_blocked && nested_seen == 0 && got[SIGUSR1] == 1 && got[SIGUSR2] == 1 && !sigismember(&none, SIGUSR1) && !sigismember(&none, SIGUSR2), "%d %d", nested_seen, got[SIGUSR2]);

	install(SIGUSR1, count, SA_RESETHAND);
	raise(SIGUSR1);
	sigaction(SIGUSR1, NULL, &old);
	install(SIGUSR1, SIG_IGN, 0);
	before = got[SIGUSR1];
	raise(SIGUSR1);
	step("SA_RESETHAND puts the default back after one delivery; SIG_IGN drops the signal", old.sa_handler == SIG_DFL && got[SIGUSR1] == before, "");
	/* A signal whose default is to be ignored does nothing. */
	signal(SIGCHLD, SIG_DFL);
	raise(SIGCHLD);
	raise(SIGWINCH);
	raise(SIGURG);
	step("SIGCHLD, SIGWINCH and SIGURG do nothing by default", 1, "");
}

/* --- the alternate stack ----------------------------------------------------------------- */

static char alt[64 << 10];
static atomic_int on_alt, said_on_alt;

static void where(int sig)
{
	char here;
	stack_t now;
	(void)sig;
	sigaltstack(NULL, &now);
	on_alt = &here >= alt && &here < alt + sizeof alt;
	said_on_alt = now.ss_flags == SS_ONSTACK;
}

static void alternate(void)
{
	stack_t ss = { .ss_sp = alt, .ss_size = sizeof alt }, old;
	int set = sigaltstack(&ss, &old);
	install(SIGUSR1, where, SA_ONSTACK);
	raise(SIGUSR1);
	int there = on_alt && said_on_alt;
	install(SIGUSR1, where, 0);
	raise(SIGUSR1);
	stack_t now;
	sigaltstack(NULL, &now);
	step("SA_ONSTACK runs the handler on the alternate stack, and only then", set == 0 && (old.ss_flags & SS_DISABLE) && there && !on_alt && now.ss_flags == 0 && now.ss_sp == alt, "");
}

/* --- threads ----------------------------------------------------------------------------- */

static atomic_int ready, stop;

static void *waiter(void *arg)
{
	(void)arg;
	ready++;
	while (!stop) nap(1);
	return NULL;
}

static void *blocker(void *arg)
{
	sigset_t set;
	(void)arg;
	sigemptyset(&set);
	sigaddset(&set, SIGUSR2);
	pthread_sigmask(SIG_BLOCK, &set, NULL);
	ready++;
	while (!stop) nap(1);
	return NULL;
}

static void *sender(void *arg)
{
	/* (Not for this thread: a signal for the process goes to any thread that lets it in.) */
	sigset_t all;
	sigfillset(&all);
	pthread_sigmask(SIG_BLOCK, &all, NULL);
	nap(30);
	kill(getpid(), *(int *)arg);
	return NULL;
}

static void threads(void)
{
	pthread_t a, b, s;
	struct sigaction sa = { .sa_flags = SA_SIGINFO };
	sa.sa_sigaction = info_handler;
	sigaction(SIGUSR1, &sa, NULL);
	sigaction(SIGUSR2, &sa, NULL);
	ready = stop = 0;
	pthread_create(&a, NULL, waiter, NULL);
	pthread_create(&b, NULL, blocker, NULL);
	while (ready < 2) nap(1);
	got[SIGUSR1] = 0;
	pthread_kill(a, SIGUSR1);
	for (int i = 0; i < 500 && !got[SIGUSR1]; i++) nap(1);
	int to_a = got[SIGUSR1] == 1 && last_thread == (long)a;
	/* For the process, with this thread and one other blocking it: the third takes it. */
	sigset_t set, old;
	sigemptyset(&set);
	sigaddset(&set, SIGUSR2);
	pthread_sigmask(SIG_BLOCK, &set, &old);
	got[SIGUSR2] = 0;
	kill(getpid(), SIGUSR2);
	for (int i = 0; i < 500 && !got[SIGUSR2]; i++) nap(1);
	int to_open = got[SIGUSR2] == 1 && last_thread == (long)a;
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	step("pthread_kill reaches that thread; a signal for the process goes to a thread that does not block it", to_a && to_open, "%d %d", to_a, to_open);

	/* sigsuspend: blocked, then let in for the wait alone. */
	int sig = SIGUSR1;
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	pthread_sigmask(SIG_BLOCK, &set, &old);
	pthread_sigmask(SIG_BLOCK, &set, NULL);
	got[SIGUSR1] = 0;
	pthread_kill(a, 0);
	stop = 1;
	pthread_join(a, NULL);
	pthread_join(b, NULL);
	pthread_create(&s, NULL, sender, &sig);
	int r = sigsuspend(&old), e = errno;
	sigset_t now;
	pthread_sigmask(SIG_BLOCK, NULL, &now);
	pthread_join(s, NULL);
	step("sigsuspend sleeps until the handler has run, returns EINTR, and the mask is as before", r == -1 && e == EINTR && got[SIGUSR1] == 1 && sigismember(&now, SIGUSR1), "%d", got[SIGUSR1]);

	/* sigwait takes a blocked signal without its handler; sigtimedwait gives up in time. */
	got[SIGUSR1] = 0;
	pthread_create(&s, NULL, sender, &sig);
	int which = 0, w = sigwait(&set, &which);
	pthread_join(s, NULL);
	struct timespec a0, a1;
	clock_gettime(CLOCK_MONOTONIC, &a0);
	int t = sigtimedwait(&set, NULL, &(struct timespec){ 0, 50000000 });
	e = errno;
	clock_gettime(CLOCK_MONOTONIC, &a1);
	long ms = (a1.tv_sec - a0.tv_sec) * 1000 + (a1.tv_nsec - a0.tv_nsec) / 1000000;
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	step("sigwait takes a blocked signal without its handler; sigtimedwait gives up after its time", w == 0 && which == SIGUSR1 && got[SIGUSR1] == 0 && t == -1 && e == EAGAIN && ms >= 45 && ms < 1000, "%ld ms", ms);
}

/* --- faults ------------------------------------------------------------------------------ */

static sigjmp_buf back;
static atomic_int fault_sig;
static void *fault_addr;
static char *page;

static void leave(int sig, siginfo_t *info, void *context)
{
	(void)context;
	fault_sig = sig;
	fault_addr = info->si_addr;
	last_code = info->si_code;
	siglongjmp(back, 1);
}

static void repair(int sig, siginfo_t *info, void *context)
{
	ucontext_t *uc = context;
	volatile double sum = 0;
	(void)sig;
	/* The handler uses the SSE registers freely; the interrupted code must not notice. */
	for (int i = 1; i < 50; i++) sum += 1.0 / i;
	fault_addr = info->si_addr;
	got[SIGSEGV] += uc->uc_mcontext.gregs[REG_RIP] != 0 && sum > 4;
	mprotect(page, 4096, PROT_READ | PROT_WRITE);
}

static void skip(int sig, siginfo_t *info, void *context)
{
	ucontext_t *uc = context;
	(void)info;
	got[sig]++;
	/* Past the two-byte `ud2`. */
	uc->uc_mcontext.gregs[REG_RIP] += 2;
	uc->uc_mcontext.gregs[REG_RAX] = 77;
}

static void faults(void)
{
	struct sigaction sa = { .sa_flags = SA_SIGINFO };
	sa.sa_sigaction = leave;
	sigaction(SIGSEGV, &sa, NULL);
	sigaction(SIGFPE, &sa, NULL);
	sigaction(SIGILL, &sa, NULL);
	volatile int *null = (int *)16;
	volatile int zero = 0, tries = 0;
	if (!sigsetjmp(back, 1)) *null = 1;
	int segv = fault_sig == SIGSEGV && fault_addr == (void *)16 && last_code == SEGV_MAPERR;
	fault_sig = 0;
	if (!sigsetjmp(back, 1)) tries = 10 / zero;
	int fpe = fault_sig == SIGFPE && last_code == FPE_INTDIV && tries == 0;
	fault_sig = 0;
	if (!sigsetjmp(back, 1)) __asm__ volatile("ud2");
	int ill = fault_sig == SIGILL;
	sigset_t now;
	sigprocmask(SIG_BLOCK, NULL, &now);
	step("a wild write is SIGSEGV with its address, a division by zero SIGFPE, a bad instruction SIGILL; siglongjmp leaves each", segv && fpe && ill && !sigismember(&now, SIGSEGV), "%d %d %d", segv, fpe, ill);

	/* A handler that mends the fault and returns: the write is run again. */
	page = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	sa.sa_sigaction = repair;
	sigaction(SIGSEGV, &sa, NULL);
	got[SIGSEGV] = 0;
	volatile double kept = 1.5;
	register double in_register = kept * 3;
	page[100] = 42;
	in_register += kept;
	step("a handler makes the page writable and returns: the write happens; the interrupted SSE registers are intact", got[SIGSEGV] == 1 && page[100] == 42 && fault_addr == page + 100 && in_register == 6.0, "%g", in_register);

	/* A handler that changes the interrupted registers. */
	sa.sa_sigaction = skip;
	sigaction(SIGILL, &sa, NULL);
	got[SIGILL] = 0;
	long rax = 0;
	__asm__ volatile("ud2" : "=a"(rax) : "a"(rax));
	step("a handler changes rip and rax in the context: the code goes on from there", got[SIGILL] == 1 && rax == 77, "%ld", rax);

	/* On the alternate stack, twice in a row (the first leaves by siglongjmp). */
	sa.sa_sigaction = leave;
	sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
	sigaction(SIGSEGV, &sa, NULL);
	int twice = 0;
	for (int i = 0; i < 2; i++) {
		fault_sig = 0;
		if (!sigsetjmp(back, 1)) *null = 1;
		twice += fault_sig == SIGSEGV;
	}
	step("a fault handler on the alternate stack, left by siglongjmp, works again", twice == 2, "%d", twice);
	signal(SIGSEGV, SIG_DFL);
	signal(SIGFPE, SIG_DFL);
	signal(SIGILL, SIG_DFL);
}

/* --- pipes and children -------------------------------------------------------------------- */

static void term(int sig) { (void)sig; _exit(42); }

static int child(int argc, char **argv)
{
	const char *what = argv[1];
	(void)argc;
	if (!strcmp(what, "handles")) {
		install(SIGTERM, term, 0);
		write(1, "up", 2);
		for (;;) nap(5);
	}
	if (!strcmp(what, "sleeps")) {
		write(1, "up", 2);
		for (;;) nap(5);
	}
	if (!strcmp(what, "spins")) {
		write(1, "up", 2);
		for (volatile unsigned long i = 0;; i++);
	}
	if (!strcmp(what, "alarm")) {
		after(30);
		for (volatile unsigned long i = 0;; i++);
	}
	if (!strcmp(what, "int")) {
		/* Typed at the console: Ctrl-C is SIGINT for the program that reads it. */
		char buf[16];
		install(SIGINT, count, 0);
		puts("c-signal-check: type Ctrl-C");
		ssize_t n = read(0, buf, sizeof buf);
		int e = errno;
		step("Ctrl-C at the console: SIGINT's handler runs and the read ends with EINTR", n == -1 && e == EINTR && got[SIGINT] == 1, "%zd %d", n, e);
		puts(failed ? "c-signal-check: FAILED" : "c-signal-check: int OK");
		return failed != 0;
	}
	if (!strcmp(what, "segv")) *(volatile int *)8 = 1;
	if (!strcmp(what, "abort")) abort();
	if (!strcmp(what, "pipe")) {
		/* Its standard output's reader is gone: the write ends it with SIGPIPE. */
		nap(50);
		write(1, "x", 1);
		return 5;
	}
	return 100;
}

static pid_t start(const char *what, int *from)
{
	int out[2];
	pid_t pid = -1;
	pipe(out);
	posix_spawn_file_actions_t fa;
	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_adddup2(&fa, out[1], 1);
	posix_spawn_file_actions_addclose(&fa, out[0]);
	char *args[] = { "c-signal-check", (char *)what, NULL };
	int e = posix_spawn(&pid, "c-signal-check", &fa, NULL, args, environ);
	posix_spawn_file_actions_destroy(&fa);
	close(out[1]);
	if (e) pid = -1;
	if (from) *from = out[0];
	else close(out[0]);
	return pid;
}

static int ended(pid_t pid)
{
	int status = -1;
	return waitpid(pid, &status, 0) == pid ? status : -2;
}

static void up(int fd)
{
	char buf[2];
	read(fd, buf, 2);
	close(fd);
}

static void pipes_and_children(void)
{
	int p[2];
	pipe(p);
	close(p[0]);
	install(SIGPIPE, count, 0);
	got[SIGPIPE] = 0;
	int r = write(p[1], "x", 1), e = errno;
	signal(SIGPIPE, SIG_IGN);
	int r2 = write(p[1], "x", 1), e2 = errno;
	close(p[1]);
	signal(SIGPIPE, SIG_DFL);
	step("a write to a pipe nobody reads: SIGPIPE's handler runs and the write is EPIPE; ignored, EPIPE alone", r == -1 && e == EPIPE && got[SIGPIPE] == 1 && r2 == -1 && e2 == EPIPE, "%d", got[SIGPIPE]);

	struct sigaction sa = { .sa_flags = SA_SIGINFO };
	sa.sa_sigaction = info_handler;
	sigaction(SIGCHLD, &sa, NULL);
	got[SIGCHLD] = 0;
	int fd;
	pid_t pid = start("handles", &fd);
	up(fd);
	int sent = kill(pid, SIGTERM);
	int handled = ended(pid);
	pid = start("sleeps", &fd);
	up(fd);
	kill(pid, SIGUSR1);
	int sleeping = ended(pid);
	pid = start("spins", &fd);
	up(fd);
	kill(pid, SIGTERM);
	int spinning = ended(pid);
	step("SIGTERM to a child: its handler runs (exit 42); without one it ends by the signal, asleep or busy", sent == 0 && WIFEXITED(handled) && WEXITSTATUS(handled) == 42 && WIFSIGNALED(sleeping) && WTERMSIG(sleeping) == SIGUSR1 && WIFSIGNALED(spinning) && WTERMSIG(spinning) == SIGTERM, "%#x %#x %#x", handled, sleeping, spinning);

	int segv = ended(start("segv", NULL)), aborted = ended(start("abort", NULL)), piped = ended(start("pipe", NULL));
	step("a child's wild write, abort() and write to a closed pipe are SIGSEGV, SIGABRT and SIGPIPE to waitpid", WIFSIGNALED(segv) && WTERMSIG(segv) == SIGSEGV && WIFSIGNALED(aborted) && WTERMSIG(aborted) == SIGABRT && WIFSIGNALED(piped) && WTERMSIG(piped) == SIGPIPE, "%#x %#x %#x", segv, aborted, piped);
	nap(20);
	step("SIGCHLD's handler ran for the children that ended", got[SIGCHLD] >= 1 && got[SIGCHLD] <= 6, "%d times for 6 children", got[SIGCHLD]);
	signal(SIGCHLD, SIG_DFL);
}

/* --- blocked calls, timers ------------------------------------------------------------------ */

static void after(int ms)
{
	setitimer(ITIMER_REAL, &(struct itimerval){ { 0, 0 }, { ms / 1000, ms % 1000 * 1000 } }, NULL);
}

static void *late_writer(void *arg)
{
	sigset_t all;
	sigfillset(&all);
	pthread_sigmask(SIG_BLOCK, &all, NULL);
	nap(150);
	write(*(int *)arg, "late", 4);
	return NULL;
}

static void *poker(void *arg)
{
	sigset_t all;
	sigfillset(&all);
	pthread_sigmask(SIG_BLOCK, &all, NULL);
	nap(40);
	pthread_kill(*(pthread_t *)arg, SIGUSR1);
	return NULL;
}

static void interrupts(void)
{
	int p[2];
	char buf[8];
	pthread_t helper, self = pthread_self();
	pipe(p);
	install(SIGALRM, count, 0);
	got[SIGALRM] = 0;
	after(40);
	ssize_t n = read(p[0], buf, sizeof buf);
	int e = errno;
	install(SIGUSR1, count, 0);
	got[SIGUSR1] = 0;
	pthread_create(&helper, NULL, poker, &self);
	ssize_t n2 = read(p[0], buf, sizeof buf);
	int e2 = errno;
	pthread_join(helper, NULL);
	step("a handler ends a blocked read with EINTR: SIGALRM from the timer, and pthread_kill from a thread", n == -1 && e == EINTR && got[SIGALRM] == 1 && n2 == -1 && e2 == EINTR && got[SIGUSR1] == 1, "%zd %d, %zd %d", n, e, n2, e2);

	install(SIGALRM, count, SA_RESTART);
	pthread_create(&helper, NULL, late_writer, &p[1]);
	after(40);
	n = read(p[0], buf, sizeof buf);
	pthread_join(helper, NULL);
	step("with SA_RESTART the read goes on after the handler and gets what is written later", n == 4 && !memcmp(buf, "late", 4) && got[SIGALRM] == 2, "%zd, %d handlers", n, got[SIGALRM]);

	install(SIGALRM, count, 0);
	struct timespec rem = { 9, 9 };
	after(30);
	int r = nanosleep(&(struct timespec){ 1, 0 }, &rem);
	e = errno;
	struct pollfd pf = { p[0], POLLIN, 0 };
	after(30);
	int r2 = poll(&pf, 1, 2000);
	e2 = errno;
	step("nanosleep ends early with EINTR and the time left; poll ends with EINTR", r == -1 && e == EINTR && rem.tv_sec == 0 && rem.tv_nsec > 500000000 && r2 == -1 && e2 == EINTR, "%ld ns left", rem.tv_nsec);

	/* The interval timer. */
	struct itimerval every = { { 0, 10000 }, { 0, 10000 } }, now, stopped = { { 0, 0 }, { 0, 0 } };
	struct timespec a, b;
	got[SIGALRM] = 0;
	clock_gettime(CLOCK_MONOTONIC, &a);
	setitimer(ITIMER_REAL, &every, NULL);
	while (got[SIGALRM] < 5) pause();
	clock_gettime(CLOCK_MONOTONIC, &b);
	getitimer(ITIMER_REAL, &now);
	setitimer(ITIMER_REAL, &stopped, NULL);
	int ticks = got[SIGALRM];
	nap(40);
	long ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
	step("an interval timer: 5 SIGALRMs through pause() in about 50 ms; getitimer shows it; stopped, none follow", ticks == 5 && got[SIGALRM] == 5 && ms >= 45 && ms < 500 && now.it_interval.tv_usec == 10000 && now.it_value.tv_usec > 0, "%ld ms", ms);

	/* waitpid, and a busy child with nobody to handle its alarm. */
	int fd, status = 0;
	pid_t pid = start("sleeps", &fd);
	up(fd);
	after(30);
	r = waitpid(pid, &status, 0);
	e = errno;
	kill(pid, SIGKILL);
	ended(pid);
	int alarmed = ended(start("alarm", NULL));
	step("waitpid ends with EINTR; a busy child whose alarm nobody handles ends by SIGALRM", r == -1 && e == EINTR && WIFSIGNALED(alarmed) && WTERMSIG(alarmed) == SIGALRM, "%#x", alarmed);
	close(p[0]);
	close(p[1]);
	signal(SIGALRM, SIG_DFL);
	signal(SIGUSR1, SIG_DFL);
}

/* --- busy threads, threads asleep on locks -------------------------------------------------- */

static long since(const struct timespec *a)
{
	struct timespec b;
	clock_gettime(CLOCK_MONOTONIC, &b);
	return (b.tv_sec - a->tv_sec) * 1000 + (b.tv_nsec - a->tv_nsec) / 1000000;
}

static void *spinner(void *arg)
{
	(void)arg;
	ready++;
	/* No call into the C library: only an interrupt gets a handler in here. */
	while (!got[SIGUSR1]);
	return (void *)(long)(last_thread == (long)pthread_self());
}

/* Work whose result shows a register, a flag or an SSE register that came back wrong:
 * carries from one addition into the next, and sums of doubles, in a loop without calls. */
__attribute__((noinline)) static unsigned long churn(unsigned long seed, long rounds, double *sum_out)
{
	unsigned __int128 wide = seed;
	unsigned long a = seed, b = ~seed, c = 12345;
	double x = 1.0, y = 0.5, sum = 0;
	for (long i = 0; i < rounds; i++) {
		wide = wide * 6364136223846793005ULL + 1442695040888963407ULL + (wide >> 64);
		a += (unsigned long)(wide >> 64) + (a < b);
		b ^= a + (c > a);
		c = c * 31 + (b >> 7);
		x = x * 1.0000001 + y;
		y = y * 0.9999999 + 1e-9;
		sum += x - y;
	}
	*sum_out = sum;
	return a ^ b ^ c ^ (unsigned long)wide;
}

static atomic_long ticks;

__attribute__((noinline)) static double scribble(double v)
{
	/* The handler uses registers and SSE freely. */
	volatile double q = v * 3.5 + 1.25;
	volatile unsigned long r = (unsigned long)q * 0x9e3779b97f4a7c15UL;
	return q / (double)(r | 1);
}

static void tick(int sig)
{
	(void)sig;
	ticks++;
	scribble((double)ticks);
}

struct churner {
	pthread_t thread;
	unsigned long want, got;
	double want_sum, got_sum;
	long rounds;
	int passes, wrong;
};

static void *churning(void *arg)
{
	struct churner *c = arg;
	for (int i = 0; i < c->passes; i++) {
		/* The reference was made before the timer ran (below). */
		c->got = churn(42, c->rounds, &c->got_sum);
		if (c->got != c->want || c->got_sum != c->want_sum) c->wrong++;
	}
	return NULL;
}

static atomic_int sem_rounds, sem_back;
static sem_t the_sem;

static void *sem_sleeper(void *arg)
{
	int rounds = *(int *)arg;
	for (int i = 0; i < rounds; i++) {
		sem_rounds++;
		/* Ends with EINTR if the signal finds it asleep (or going to sleep); if the
		 * handler ran just before, it sleeps until the main thread posts. */
		sem_wait(&the_sem);
		sem_back++;
	}
	return NULL;
}

static pthread_mutex_t held = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t never = PTHREAD_COND_INITIALIZER;
static atomic_int release;

static void *cond_sleeper(void *arg)
{
	(void)arg;
	pthread_mutex_lock(&held);
	ready++;
	while (!release) pthread_cond_wait(&never, &held);
	pthread_mutex_unlock(&held);
	return (void *)(long)got[SIGUSR1];
}

static void busy_threads(void)
{
	struct timespec a;
	/* A handler for a thread that is busy in its own code and makes no calls. */
	install(SIGALRM, count, 0);
	got[SIGALRM] = 0;
	clock_gettime(CLOCK_MONOTONIC, &a);
	after(30);
	volatile unsigned long spins = 0;
	while (!got[SIGALRM]) spins++;
	long alarm_ms = since(&a);
	struct sigaction sa = { .sa_flags = SA_SIGINFO };
	sa.sa_sigaction = info_handler;
	sigaction(SIGUSR1, &sa, NULL);
	got[SIGUSR1] = 0;
	ready = 0;
	pthread_t t;
	void *on_it = NULL;
	pthread_create(&t, NULL, spinner, NULL);
	while (!ready) nap(1);
	nap(5);
	clock_gettime(CLOCK_MONOTONIC, &a);
	pthread_kill(t, SIGUSR1);
	pthread_join(t, &on_it);
	long kill_ms = since(&a);
	step("a handler interrupts a busy loop that makes no calls: SIGALRM in this thread, pthread_kill in another", alarm_ms >= 25 && alarm_ms < 500 && kill_ms < 500 && on_it, "after %ld ms (%lu spins) and %ld ms", alarm_ms, spins, kill_ms);

	/* Threads computing while a timer interrupts them every millisecond: the results
	 * must be what they are without the timer. */
	enum { N = 4 };
	struct churner c[N] = { 0 };
	long rounds = 1600000;
	double want_sum;
	unsigned long want = churn(42, rounds, &want_sum);
	install(SIGALRM, tick, SA_RESTART);
	ticks = 0;
	clock_gettime(CLOCK_MONOTONIC, &a);
	for (int i = 0; i < N; i++) {
		c[i] = (struct churner){ .want = want, .want_sum = want_sum, .rounds = rounds, .passes = 300 };
		pthread_create(&c[i].thread, NULL, churning, &c[i]);
	}
	/* The timer's signals are for the computing threads, not for this one. */
	sigset_t alarm, old;
	sigemptyset(&alarm);
	sigaddset(&alarm, SIGALRM);
	pthread_sigmask(SIG_BLOCK, &alarm, &old);
	setitimer(ITIMER_REAL, &(struct itimerval){ { 0, 1000 }, { 0, 1000 } }, NULL);
	int wrong = 0;
	for (int i = 0; i < N; i++) {
		pthread_join(c[i].thread, NULL);
		wrong += c[i].wrong;
	}
	setitimer(ITIMER_REAL, &(struct itimerval){ { 0, 0 }, { 0, 0 } }, NULL);
	signal(SIGALRM, SIG_IGN);
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	long ms = since(&a);
	step("4 threads computing under a 1 ms timer: every result as without it (registers, flags, SSE intact)", wrong == 0 && ticks >= 20, "%ld handler runs in %ld ms, %d results wrong", (long)ticks, ms, wrong);
	signal(SIGALRM, SIG_DFL);

	/* A thread asleep on a semaphore, or just going to sleep: the handler runs at once. */
	int rounds_sem = 200, late = 0, ended = 0;
	sem_init(&the_sem, 0, 0);
	install(SIGUSR1, count, 0);
	sem_rounds = sem_back = 0;
	pthread_create(&t, NULL, sem_sleeper, &rounds_sem);
	for (int i = 0; i < rounds_sem; i++) {
		while (sem_rounds <= i) sched_yield();
		/* Sometimes before it sleeps, sometimes after. */
		for (volatile int k = 0; k < (i % 7) * 300; k++);
		if (i % 3 == 0) nap(1);
		int before = got[SIGUSR1];
		clock_gettime(CLOCK_MONOTONIC, &a);
		pthread_kill(t, SIGUSR1);
		while (got[SIGUSR1] == before && since(&a) < 2000) sched_yield();
		if (got[SIGUSR1] == before) late++;
		/* Back by itself (EINTR)? Otherwise it sleeps on, rightly, and is let go. */
		for (int k = 0; k < 2000 && sem_back <= i; k++) sched_yield();
		if (sem_back > i) ended++;
		else sem_post(&the_sem);
		while (sem_back <= i) sched_yield();
	}
	pthread_join(t, NULL);
	step("a thread asleep on a semaphore, or about to be: the handler runs at once, 200 times", late == 0, "%d late; %d of the waits ended with EINTR", late, ended);

	/* A thread asleep on a condition variable: the handler runs, the wait goes on. */
	got[SIGUSR1] = 0;
	ready = release = 0;
	void *seen = NULL;
	pthread_create(&t, NULL, cond_sleeper, NULL);
	while (!ready) nap(1);
	pthread_mutex_lock(&held);
	pthread_mutex_unlock(&held);
	nap(5);
	clock_gettime(CLOCK_MONOTONIC, &a);
	pthread_kill(t, SIGUSR1);
	while (!got[SIGUSR1] && since(&a) < 2000) sched_yield();
	long cond_ms = since(&a);
	int still = pthread_tryjoin_np(t, NULL) == EBUSY;
	pthread_mutex_lock(&held);
	release = 1;
	pthread_cond_broadcast(&never);
	pthread_mutex_unlock(&held);
	pthread_join(t, &seen);
	step("a thread asleep on a condition variable: its handler runs at once and the wait goes on", got[SIGUSR1] == 1 && cond_ms < 500 && still && seen, "%ld ms", cond_ms);
	signal(SIGUSR1, SIG_DFL);
}

/* --- stress: signals against threads ------------------------------------------------------- */

static atomic_long raised, handled, crossed, acked[64];
static atomic_flag busy[64];
static _Thread_local int slot = -1;

static void tally(int sig)
{
	(void)sig;
	handled++;
}

static void ack(int sig)
{
	(void)sig;
	if (slot >= 0) acked[slot]++;
}

struct worker {
	pthread_t thread;
	int index, count, rounds;
	struct worker *all;
};

static void *work(void *arg)
{
	struct worker *w = arg;
	slot = w->index;
	ready++;
	while (ready < w->count) sched_yield();
	for (int i = 0; i < w->rounds; i++) {
		/* To itself: exact. */
		raise(SIGUSR1);
		raised++;
		/* To a neighbour, one sender at a time, and wait until it has taken it: signals
		 * do not queue, so two sent before one is taken would be one. */
		struct worker *to = &w->all[(w->index + 1 + i % (w->count - 1)) % w->count];
		while (atomic_flag_test_and_set(&busy[to->index])) sched_yield();
		long before = acked[to->index];
		if (pthread_kill(to->thread, SIGUSR2) == 0) {
			crossed++;
			while (acked[to->index] == before && !stop) sched_yield();
		}
		atomic_flag_clear(&busy[to->index]);
		/* Blocked for a moment: what arrives meanwhile waits. */
		if (i % 16 == 0) {
			sigset_t set, old;
			sigfillset(&set);
			pthread_sigmask(SIG_BLOCK, &set, &old);
			sched_yield();
			pthread_sigmask(SIG_SETMASK, &old, NULL);
		}
	}
	/* Others may still be waiting for this thread's answer. */
	while (!stop) sched_yield();
	return NULL;
}

static void stress(int count, int rounds)
{
	struct worker *w = calloc(count, sizeof *w);
	install(SIGUSR1, tally, 0);
	install(SIGUSR2, ack, 0);
	ready = stop = 0;
	raised = handled = crossed = 0;
	struct timespec a, b;
	clock_gettime(CLOCK_MONOTONIC, &a);
	for (int i = 0; i < count; i++) acked[i] = 0;
	for (int i = 0; i < count; i++) {
		w[i] = (struct worker){ .index = i, .count = count, .rounds = rounds, .all = w };
		pthread_create(&w[i].thread, NULL, work, &w[i]);
	}
	long want = (long)count * rounds;
	/* (Stuck for three seconds: say where, with the library's view of every thread, and
	 * give up.) */
	long last = -1, since = 0;
	for (int i = 0; i < 60000 && crossed < want; i++) {
		nap(1);
		since = crossed == last ? since + 1 : 0;
		last = crossed;
		if (since == 3000) {
			printf("c-signal-check: stuck at %ld of %ld sent across (%ld raised, %ld handled)\n", (long)crossed, want, (long)raised, (long)handled);
			fflush(stdout);
			syscall(0x1002);
			break;
		}
	}
	stop = 1;
	for (int i = 0; i < count; i++) pthread_join(w[i].thread, NULL);
	clock_gettime(CLOCK_MONOTONIC, &b);
	long total = 0;
	for (int i = 0; i < count; i++) total += acked[i];
	step("signals against threads: every raise handled once, every pthread_kill answered", raised == want && handled == want && crossed == want && total == want, "%d threads, %ld raised, %ld handled, %ld sent across, %ld answered, %ld ms", count, (long)raised, (long)handled, (long)crossed, total, (long)((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000));
	free(w);
}

int main(int argc, char **argv)
{
	if (argc >= 2 && strcmp(argv[1], "stress")) return child(argc, argv);
	if (argc >= 2) {
		/* (A fourth word: so many times over, new threads each time.) */
		for (int times = argc > 4 ? atoi(argv[4]) : 1; times > 0 && !failed; times--) stress(argc > 2 ? atoi(argv[2]) : 8, argc > 3 ? atoi(argv[3]) : 2000);
	} else {
		basics();
		alternate();
		threads();
		faults();
		pipes_and_children();
		interrupts();
		busy_threads();
		stress(4, 500);
	}
	puts(failed ? "c-signal-check: FAILED" : "c-signal-check: OK");
	return failed != 0;
}
