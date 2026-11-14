/* Quick stress cases for linuxd that Python cannot show (its interpreter lock serialises
 * a process's threads): `run stress-linux <case> <seconds>`, one line per case,
 * "stress-linux: <case> OK ..." or "stress-linux: <case> FAILED ...".
 *
 * busy       8 threads calling getpid() back to back (no lock between them, so the task's
 *            lock in linuxd is almost always taken, as Frigate's busy processes kept theirs
 *            for 1-2 s on piper) beside 4 threads in 10 ms nanosleep and 4 in 10 ms poll:
 *            no oversleep over 200 ms.
 * slowstore  One thread writing and fsyncing a 32 MiB file on the store (/data) over and
 *            over, beside a thread reading a pipe a child process writes every 10 ms: no
 *            gap over 300 ms. linuxd held a process's lock across store calls, so the
 *            reader's wake-up waited for the whole store call (a Reolink's ffmpeg in a
 *            segment write did not read its camera).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile int stop;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* ---- busy ------------------------------------------------------------------------------ */

static void *hammer(void *arg) {
    (void)arg;
    while (!stop)
        getpid();
    return 0;
}

static double worst_over[8];

static void *sleeper(void *arg) {
    long i = (long)arg;
    int p[2];
    if (pipe(p) != 0)
        return 0;
    while (!stop) {
        double t = now();
        if (i % 2) {
            struct timespec d = {0, 10 * 1000 * 1000};
            nanosleep(&d, 0);
        } else {
            struct pollfd f = {p[0], POLLIN, 0};
            poll(&f, 1, 10);
        }
        double over = now() - t - 0.010;
        if (over > worst_over[i])
            worst_over[i] = over;
    }
    return 0;
}

static int busy(int seconds) {
    pthread_t h[8], s[8];
    for (long i = 0; i < 8; i++)
        pthread_create(&h[i], 0, hammer, 0);
    for (long i = 0; i < 8; i++)
        pthread_create(&s[i], 0, sleeper, (void *)i);
    sleep(seconds);
    stop = 1;
    for (int i = 0; i < 8; i++) {
        pthread_join(h[i], 0);
        pthread_join(s[i], 0);
    }
    double w = 0;
    for (int i = 0; i < 8; i++)
        if (worst_over[i] > w)
            w = worst_over[i];
    int ok = w <= 0.200;
    printf("stress-linux: busy %s (8 threads in 10 ms sleeps and polls beside 8 calling back to back, worst oversleep %.3f s)\n",
           ok ? "OK" : "FAILED", w);
    return ok ? 0 : 1;
}

/* ---- slowstore ------------------------------------------------------------------------- */

static double store_worst;
static long store_rounds;

static void *store_writer(void *arg) {
    (void)arg;
    size_t len = 32 << 20;
    char *buf = malloc(len);
    if (!buf)
        return 0;
    memset(buf, 's', len);
    while (!stop) {
        double t = now();
        int fd = open("/data/stress-big", O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) {
            printf("stress-linux: slowstore cannot open /data/stress-big: %s\n", strerror(errno));
            break;
        }
        size_t off = 0;
        while (off < len) {
            ssize_t n = write(fd, buf + off, len - off);
            if (n <= 0)
                break;
            off += n;
        }
        fsync(fd);
        close(fd);
        double took = now() - t;
        if (took > store_worst)
            store_worst = took;
        store_rounds++;
    }
    free(buf);
    return 0;
}

static int slowstore(int seconds) {
    int p[2];
    if (pipe(p) != 0)
        return 1;
    pid_t child = fork();
    if (child == 0) {
        close(p[0]);
        double end = now() + seconds + 2;
        while (now() < end) {
            if (write(p[1], "t", 1) != 1)
                break;
            struct timespec d = {0, 10 * 1000 * 1000};
            nanosleep(&d, 0);
        }
        _exit(0);
    }
    close(p[1]);
    pthread_t w;
    pthread_create(&w, 0, store_writer, 0);
    double end = now() + seconds, last = 0, worst = 0;
    long gaps = 0;
    char c;
    while (now() < end) {
        if (read(p[0], &c, 1) != 1)
            break;
        double t = now();
        if (last) {
            double gap = t - last;
            if (gap > worst)
                worst = gap;
            if (gap > 0.300)
                gaps++;
        }
        last = t;
    }
    stop = 1;
    pthread_join(w, 0);
    close(p[0]);
    kill(child, SIGKILL);
    waitpid(child, 0, 0);
    unlink("/data/stress-big");
    int ok = gaps == 0 && store_rounds > 0;
    printf("stress-linux: slowstore %s (%ld store writes of 32 MiB, the longest %.2f s; pipe reader beside it: %ld gaps over 0.3 s, worst %.2f s)\n",
           ok ? "OK" : "FAILED", store_rounds, store_worst, gaps, worst);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *c = argc > 1 ? argv[1] : "busy";
    int seconds = argc > 2 ? atoi(argv[2]) : 20;
    if (!strcmp(c, "busy"))
        return busy(seconds);
    if (!strcmp(c, "slowstore"))
        return slowstore(seconds);
    printf("stress-linux: unknown case %s\n", c);
    return 2;
}
