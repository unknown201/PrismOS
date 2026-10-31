/* fork-linux: the Milestone 4e/4f test for threads, processes and signals under linuxd.
 * Threads share a counter under a mutex; forked children exit, exec, get killed and are
 * collected; signals interrupt syscalls (with and without SA_RESTART), run on an alternate
 * stack, land in a spinning thread, are blocked and taken by sigsuspend and sigtimedwait,
 * and catch a fault; pipes, process groups and timerfd round it off. Every line that says
 * "expect" is a check; the final line counts failures. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static long counter;
static int failures;
static volatile sig_atomic_t got_chld, got_alrm, got_usr1, got_usr2, alt_ok, got_segv, usr1_pid;
static volatile int spin_stop;
static sigjmp_buf segv_jmp;
static char altstack[16384];

#define CHECK(cond, ...) do { printf(__VA_ARGS__); if (cond) printf("  ok\n"); else { printf("  FAIL\n"); failures++; } } while (0)

static void on_chld(int s) { (void)s; got_chld++; }
static void on_alrm(int s) { (void)s; got_alrm++; }
static void on_usr1(int s, siginfo_t *si, void *uc) {
    (void)s; (void)uc;
    got_usr1++;
    usr1_pid = si->si_pid;
    spin_stop = 1;
    /* Scribble over the SSE registers: the interrupted code must not notice. */
    volatile double d = 3.141592653589793;
    for (int i = 0; i < 64; i++) d = d * 1.0000001 + 0.5;
}
static void on_usr2(int s) {
    (void)s;
    char c;
    uintptr_t sp = (uintptr_t)&c;
    alt_ok = sp >= (uintptr_t)altstack && sp < (uintptr_t)altstack + sizeof altstack;
    got_usr2++;
}
static void on_segv(int s, siginfo_t *si, void *uc) {
    (void)s; (void)uc;
    got_segv = si->si_addr == (void *)0x10 ? 2 : 1;
    siglongjmp(segv_jmp, 1);
}

static void *worker(void *arg) {
    long id = (long)arg;
    for (int i = 0; i < 100000; i++) {
        pthread_mutex_lock(&lock);
        counter++;
        pthread_mutex_unlock(&lock);
    }
    return (void *)(id * 10);
}

/* Keeps a floating-point sum live while a signal lands asynchronously; the sum is checked
 * against the iteration count afterwards, so a clobbered register shows. */
static void *spinner(void *arg) {
    double *out = arg;
    double acc = 0;
    long i = 0;
    while (!spin_stop && i < 200000000L) {
        acc += (double)(i % 1000);
        i++;
    }
    out[0] = acc;
    out[1] = (double)i;
    return NULL;
}

static double expected_sum(long n) {
    long full = n / 1000, rest = n % 1000;
    return (double)full * 499500.0 + (double)(rest * (rest - 1) / 2);
}

static void install(int sig, void (*h)(int), int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = h;
    sa.sa_flags = flags;
    sigaction(sig, &sa, NULL);
}

static void install_info(int sig, void (*h)(int, siginfo_t *, void *), int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = h;
    sa.sa_flags = flags | SA_SIGINFO;
    sigaction(sig, &sa, NULL);
}

static void msleep(int ms) {
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "child") == 0) {
        printf("exec child: pid=%d ppid=%d argv[2]=%s\n", (int)getpid(), (int)getppid(), argc > 2 ? argv[2] : "(none)");
        return 5;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("fork-linux: pid %d\n", (int)getpid());

    /* 1. threads */
    pthread_t th[4];
    for (long i = 0; i < 4; i++)
        if (pthread_create(&th[i], NULL, worker, (void *)i)) { perror("pthread_create"); return 1; }
    long sum = 0;
    for (int i = 0; i < 4; i++) { void *r; pthread_join(th[i], &r); sum += (long)r; }
    CHECK(counter == 400000 && sum == 60, "threads: counter=%ld join sum=%ld (expect 400000, 60)", counter, sum);

    /* 2. fork, exit status, SIGCHLD */
    install(SIGCHLD, on_chld, 0);
    pid_t p = fork();
    if (p < 0) { perror("fork"); return 1; }
    if (p == 0) { counter = -1; _exit(42); }
    int st = 0;
    pid_t w = waitpid(p, &st, 0);
    CHECK(w == p && WIFEXITED(st) && WEXITSTATUS(st) == 42 && got_chld == 1 && counter == 400000,
          "fork: waited %d status=%d SIGCHLD=%d counter=%ld (expect %d, 42, 1, 400000)", (int)w, WEXITSTATUS(st), (int)got_chld, counter, (int)p);

    /* 3. execve of /proc/self/exe */
    p = fork();
    if (p == 0) { char *args[] = {"fork-linux", "child", "via-execve", NULL}; execv("/proc/self/exe", args); _exit(99); }
    w = waitpid(p, &st, 0);
    CHECK(w == p && WIFEXITED(st) && WEXITSTATUS(st) == 5, "execve: child status=%d (expect 5)", WEXITSTATUS(st));

    /* 4. alarm interrupts a blocking read (no SA_RESTART) */
    int pfd[2];
    if (pipe(pfd)) { perror("pipe"); return 1; }
    install(SIGALRM, on_alrm, 0);
    alarm(1);
    char buf[64];
    errno = 0;
    ssize_t n = read(pfd[0], buf, 1);
    CHECK(n == -1 && errno == EINTR && got_alrm == 1, "alarm: read=%zd errno=%d handler=%d (expect -1, %d, 1)", n, errno, (int)got_alrm, EINTR);

    /* 5. SA_RESTART: the read resumes after the handler and gets the child's byte */
    install(SIGALRM, on_alrm, SA_RESTART);
    struct itimerval it = { {0, 0}, {0, 100000} };
    setitimer(ITIMER_REAL, &it, NULL);
    p = fork();
    if (p == 0) { msleep(300); write(pfd[1], "x", 1); _exit(0); }
    n = read(pfd[0], buf, 1);
    waitpid(p, &st, 0);
    CHECK(n == 1 && buf[0] == 'x' && got_alrm == 2, "SA_RESTART: read=%zd byte=%c handler=%d (expect 1, x, 2)", n, n == 1 ? buf[0] : '?', (int)got_alrm);

    /* 6. handler on an alternate stack */
    stack_t ss = { .ss_sp = altstack, .ss_size = sizeof altstack, .ss_flags = 0 };
    sigaltstack(&ss, NULL);
    install(SIGUSR2, on_usr2, SA_ONSTACK);
    raise(SIGUSR2);
    CHECK(got_usr2 == 1 && alt_ok, "sigaltstack: handler ran=%d on the alternate stack=%d (expect 1, 1)", (int)got_usr2, (int)alt_ok);

    /* 7. a signal lands in a spinning thread; its floating-point state survives */
    install_info(SIGUSR1, on_usr1, 0);
    double out[2] = {0, 0};
    pthread_t sp;
    pthread_create(&sp, NULL, spinner, out);
    msleep(50);
    pthread_kill(sp, SIGUSR1);
    pthread_join(sp, NULL);
    CHECK(got_usr1 == 1 && out[1] < 200000000.0 && out[0] == expected_sum((long)out[1]),
          "async signal: handler=%d iterations=%.0f sum=%.0f (expect 1, <2e8, %.0f)", (int)got_usr1, out[1], out[0], expected_sum((long)out[1]));

    /* 8. blocked, pending, taken by sigsuspend */
    sigset_t set, old, pend;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, &old);
    raise(SIGUSR1);
    sigpending(&pend);
    int was_pending = sigismember(&pend, SIGUSR1), before = got_usr1;
    sigset_t none;
    sigemptyset(&none);
    int r = sigsuspend(&none);
    sigprocmask(SIG_SETMASK, &old, NULL);
    CHECK(was_pending && before == 1 && r == -1 && errno == EINTR && got_usr1 == 2,
          "sigsuspend: pending=%d handler before=%d after=%d r=%d (expect 1, 1, 2, -1)", was_pending, before, (int)got_usr1, r);

    /* 9. sigtimedwait takes a blocked signal as its result */
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    sigprocmask(SIG_BLOCK, &set, &old);
    kill(getpid(), SIGUSR2);
    siginfo_t si;
    struct timespec to = {1, 0};
    r = sigtimedwait(&set, &si, &to);
    sigprocmask(SIG_SETMASK, &old, NULL);
    CHECK(r == SIGUSR2 && si.si_pid == getpid() && got_usr2 == 1, "sigtimedwait: got %d from pid %d, handler still %d (expect %d, %d, 1)", r, (int)si.si_pid, (int)got_usr2, SIGUSR2, (int)getpid());

    /* 10. a fault becomes SIGSEGV for the handler */
    install_info(SIGSEGV, on_segv, 0);
    if (sigsetjmp(segv_jmp, 1) == 0) *(volatile int *)0x10 = 1;
    CHECK(got_segv == 2, "SIGSEGV: handler saw si_addr 0x10=%d (expect 2)", (int)got_segv);

    /* 11. pipes between processes, EPIPE and SIGPIPE */
    int q[2];
    pipe(q);
    p = fork();
    if (p == 0) { close(q[0]); write(q[1], "hello through a pipe", 20); _exit(0); }
    close(q[1]);
    n = read(q[0], buf, sizeof buf);
    ssize_t eof = read(q[0], buf + 20, 1);
    waitpid(p, &st, 0);
    close(q[0]);
    CHECK(n == 20 && memcmp(buf, "hello through a pipe", 20) == 0 && eof == 0, "pipe: read %zd bytes then eof=%zd (expect 20, 0)", n, eof);
    pipe(q);
    close(q[0]);
    signal(SIGPIPE, SIG_IGN);
    errno = 0;
    n = write(q[1], "x", 1);
    int epipe = errno;
    signal(SIGPIPE, SIG_DFL);
    p = fork();
    if (p == 0) { write(q[1], "y", 1); _exit(0); }
    waitpid(p, &st, 0);
    close(q[1]);
    CHECK(n == -1 && epipe == EPIPE && WIFSIGNALED(st) && WTERMSIG(st) == SIGPIPE, "SIGPIPE: ignored write errno=%d, child killed by %d (expect %d, %d)", epipe, WTERMSIG(st), EPIPE, SIGPIPE);

    /* 12. process groups: two children in one group, killed together */
    pid_t a = fork();
    if (a == 0) { setpgid(0, 0); for (;;) pause(); }
    msleep(20);
    pid_t b = fork();
    if (b == 0) { setpgid(0, a); for (;;) pause(); }
    msleep(20);
    int pg_ok = getpgid(a) == a && getpgid(b) == a;
    kill(-a, SIGTERM);
    int s1, s2;
    pid_t w1 = waitpid(-a, &s1, 0), w2 = waitpid(-a, &s2, 0);
    CHECK(pg_ok && w1 > 0 && w2 > 0 && w1 != w2 && WTERMSIG(s1) == SIGTERM && WTERMSIG(s2) == SIGTERM,
          "process group: pgid ok=%d, kill(-pgid) ended %d and %d with signal %d/%d (expect 1, two pids, 15/15)", pg_ok, (int)w1, (int)w2, WTERMSIG(s1), WTERMSIG(s2));

    /* 13. a child's handler wakes it from pause */
    int before_usr1 = got_usr1;
    p = fork();
    if (p == 0) { pause(); _exit(got_usr1 == before_usr1 + 1 && usr1_pid == getppid() ? 3 : 4); }
    msleep(50);
    kill(p, SIGUSR1);
    waitpid(p, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 3, "kill child: handler ran after pause, status=%d (expect 3)", WEXITSTATUS(st));

    /* 14. timerfd */
    int tfd = timerfd_create(CLOCK_MONOTONIC, 0);
    struct itimerspec its = { {0, 50000000}, {0, 50000000} };
    timerfd_settime(tfd, 0, &its, NULL);
    struct pollfd pfd1 = { tfd, POLLIN, 0 };
    int pr = poll(&pfd1, 1, 1000);
    uint64_t exp1 = 0, exp2 = 0;
    read(tfd, &exp1, 8);
    msleep(120);
    read(tfd, &exp2, 8);
    close(tfd);
    CHECK(pr == 1 && exp1 >= 1 && exp2 >= 2, "timerfd: poll=%d expirations %llu then %llu (expect 1, >=1, >=2)", pr, (unsigned long long)exp1, (unsigned long long)exp2);

    /* 15. a paused child killed by SIGTERM, 16. no more children */
    p = fork();
    if (p == 0) { pause(); _exit(0); }
    msleep(50);
    kill(p, SIGTERM);
    w = waitpid(p, &st, 0);
    CHECK(w == p && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM, "SIGTERM: child %d signaled with %d (expect %d, 15)", (int)w, WTERMSIG(st), (int)p);
    r = waitpid(-1, &st, 0);
    CHECK(r == -1 && errno == ECHILD, "no more children: waitpid=%d errno=%d (expect -1, %d)", r, errno, ECHILD);

    printf("fork-linux: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
