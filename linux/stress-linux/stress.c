/* Quick stress cases for linuxd that Python cannot show (its interpreter lock serialises
 * a process's threads): `run stress-linux <case> <seconds>`, one line per case,
 * "stress-linux: <case> OK ..." or "stress-linux: <case> FAILED ...".
 *
 * vfork      vfork and posix_spawn as Linux has them (the child on the parent's memory until
 *            it execs or ends): the child's writes, even a new mapping, are the parent's; the
 *            parent's calling thread waits until the child's exec or end, its other threads
 *            run on meanwhile, and a signal for it is taken after it returns; vfork + _exit,
 *            vfork + execve, posix_spawn (clone on a stack of its own), a child killed
 *            before it execs; exit statuses and pids through waitpid. A child blocked 1.5 s
 *            in a pipe read holds nothing of the parent (its other thread's getpid stays
 *            under 50 ms) and the bytes it reads land in the parent's memory.
 * statload   Store metadata calls with the store kept busy (a thread writing and fsyncing
 *            32 MiB in 1 MiB writes): one thread stats, seeks to the end of, creates
 *            and unlinks files on the store in a loop while another thread of the same
 *            process times getpid every 2 ms: no getpid over 50 ms. linuxd made those
 *            store calls with the process locked, so its other threads (Frigate's API)
 *            waited 270-530 ms behind each stat while casd was busy.
 * childend   Every child's end reaches its parent: the parent, kept busy by a thread making
 *            store calls (so ends go to its mailbox), reaps only with waitpid(WNOHANG)
 *            between non-blocking reads; children that exit by themselves, vfork+exec
 *            children killed by a third process, forked children killed by it while the
 *            parent is mid-call. A child not reaped within 1 s of its end fails (soak 89:
 *            a camera process polled wait4 for ever for a child linuxd had ended).
 * storeraces What the store calls made with the process unlocked make possible, with the
 *            store kept busy (statload's writer) so every call's window is wide: fstat of a
 *            descriptor closed and reopened under it; lseek from the end racing writes on
 *            one open file description shared across fork (the size must be every byte
 *            written); unlink racing open-and-create of the same name; rename racing stat;
 *            a process killed while its stats are in flight (linuxd must go on answering).
 *            Every answer is a success or the errno Linux gives (EBADF, ENOENT).
 * execnomem  An exec with too little memory for its image fails with ENOMEM before the old
 *            image goes, the program carrying on: a child takes memory until /proc/meminfo
 *            shows about 24 MB free, the parent vforks and execs itself 10 times (each
 *            either runs and exits 7 or fails ENOMEM in the child, never a kill), then the
 *            memory is given back and a spawn must work again. A camera's ffmpeg that
 *            linuxd killed past exec's point of no return left it at 0 fps for good.
 * busy       8 threads calling getpid() back to back (no lock between them, so the task's
 *            lock in linuxd is almost always taken, as Frigate's busy processes kept theirs
 *            for 1-2 s on piper) beside 4 threads in 10 ms nanosleep and 4 in 10 ms poll:
 *            no oversleep over 200 ms.
 * slowstore  One thread writing and fsyncing a 32 MiB file on the store (/data) over and
 *            over, beside a thread reading a pipe a child process writes every 10 ms: no
 *            gap over 300 ms. linuxd held a process's lock across store calls, so the
 *            reader's wake-up waited for the whole store call (a Reolink's ffmpeg in a
 *            segment write did not read its camera).
 * storerace  What becomes possible once a store call runs with the process unlocked, each
 *            checked byte for byte: two threads appending (O_APPEND), two threads writing
 *            through one descriptor (positions move once per call), a sibling closing the
 *            descriptor mid-write and opening another file in its number, a fork and a
 *            process exiting during a write.
 * storecalls Every store call linuxd defers (read, write, pread64, pwrite64, writev, fsync,
 *            fdatasync, open, close) answers as Linux does, on success and on failure:
 *            results, errno, file positions and contents; fsync of a read-only file and of
 *            a directory succeeds, of a pipe fails with EINVAL. (fsync once returned 4095.)
 * sigwrite   A signal to a thread in a long store write must run its handler (and the
 *            write return its full count). Fails on today's linuxd, with or without the
 *            store calls unlocked: the signal is queued and never delivered.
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
#include <sys/mman.h>
#include <sys/stat.h>
#include <spawn.h>
#include <sys/uio.h>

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

/* ---- storerace ------------------------------------------------------------------------- */

#define BLK 4096
static int race_fd;
static int bad;

static void fail(const char *what) {
    printf("stress-linux: storerace FAILED: %s\n", what);
    bad = 1;
}

static void *appender(void *arg) {
    long id = (long)arg;
    char b[BLK];
    for (int i = 0; i < 100; i++) {
        memset(b, 'a' + id * 10 + i % 10, BLK);
        if (write(race_fd, b, BLK) != BLK)
            fail("short append");
    }
    return 0;
}

/* Every block whole (one byte value throughout); `want` blocks in all. */
static void check_blocks(const char *path, long want, const char *what) {
    int fd = open(path, O_RDONLY);
    char b[BLK];
    long n = 0;
    ssize_t k;
    while ((k = read(fd, b, BLK)) == BLK) {
        for (int i = 1; i < BLK; i++)
            if (b[i] != b[0]) {
                char m[160];
                snprintf(m, sizeof m, "%s: block %ld torn at byte %d", what, n, i);
                fail(m);
                close(fd);
                return;
            }
        n++;
    }
    close(fd);
    if (k != 0 || n != want) {
        char m[160];
        snprintf(m, sizeof m, "%s: %ld whole blocks and %zd bytes over, want %ld", what, n, k, want);
        fail(m);
    }
}

static volatile int got_signal;
static void on_usr1(int s) { (void)s; got_signal++; }

static size_t big_len = 32 << 20;
static char *big;
static ssize_t big_result;

static void *big_writer(void *arg) {
    (void)arg;
    big_result = write(race_fd, big, big_len);
    return 0;
}

static int storerace(int seconds) {
    (void)seconds;
    pthread_t a, b;
    big = malloc(big_len);
    memset(big, 'B', big_len);

    /* Two threads appending. */
    race_fd = open("/data/append", O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0600);
    pthread_create(&a, 0, appender, (void *)0);
    pthread_create(&b, 0, appender, (void *)1);
    pthread_join(a, 0);
    pthread_join(b, 0);
    close(race_fd);
    check_blocks("/data/append", 200, "append2");

    /* Two threads through one descriptor. */
    race_fd = open("/data/shared", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    pthread_create(&a, 0, appender, (void *)2);
    pthread_create(&b, 0, appender, (void *)3);
    pthread_join(a, 0);
    pthread_join(b, 0);
    close(race_fd);
    check_blocks("/data/shared", 200, "sharedfd");

    /* Closed mid-write, the number taken by another file. */
    race_fd = open("/data/closing", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    int old = race_fd;
    pthread_create(&a, 0, big_writer, 0);
    usleep(50 * 1000);
    close(old);
    int other = open("/data/other", O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (write(other, "other", 5) != 5)
        fail("closewhile: write to the other file");
    pthread_join(a, 0);
    if (big_result != (ssize_t)big_len && big_result != -1)
        fail("closewhile: the in-flight write returned a short count");
    char o[16] = {0};
    if (lseek(other, 0, SEEK_SET) != 0 || read(other, o, sizeof o) != 5 || memcmp(o, "other", 5) != 0)
        fail("closewhile: the file that took the number was disturbed");
    off_t at = lseek(other, 0, SEEK_CUR);
    if (at != 5)
        fail("closewhile: the new descriptor's position moved");
    close(other);

    /* A fork during a write. */
    race_fd = open("/data/forking", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    pthread_create(&a, 0, big_writer, 0);
    usleep(20 * 1000);
    pid_t c = fork();
    if (c == 0) {
        _exit(lseek(race_fd, 0, SEEK_CUR) < 0 ? 3 : 0);
    }
    int st = 0;
    waitpid(c, &st, 0);
    pthread_join(a, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        fail("forkwhile: the child's descriptor");
    if (big_result != (ssize_t)big_len)
        fail("forkwhile: short write");
    if (lseek(race_fd, 0, SEEK_CUR) != (off_t)big_len)
        fail("forkwhile: position after the write");
    close(race_fd);

    /* A process exiting while one of its threads writes. */
    c = fork();
    if (c == 0) {
        race_fd = open("/data/exiting", O_WRONLY | O_CREAT | O_TRUNC, 0600);
        pthread_create(&a, 0, big_writer, 0);
        usleep(20 * 1000);
        _exit(7);
    }
    waitpid(c, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 7)
        fail("exitwhile: the child's exit status");
    int probe = open("/data/after", O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (probe < 0 || write(probe, "ok", 2) != 2)
        fail("exitwhile: the store after the exit");
    close(probe);

    const char *names[] = {"append", "shared", "closing", "other", "forking", "signalled", "exiting", "after"};
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
        char path[64];
        snprintf(path, sizeof path, "/data/%s", names[i]);
        unlink(path);
    }
    if (!bad)
        printf("stress-linux: storerace OK (append2, sharedfd, closewhile, forkwhile, sigwhile, exitwhile)\n");
    return bad;
}

static int sigwrite(int seconds) {
    (void)seconds;
    pthread_t a;
    big = malloc(big_len);
    memset(big, 'B', big_len);
    /* A signal to the writing thread. */
    signal(SIGUSR1, on_usr1);
    race_fd = open("/data/signalled", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    pthread_create(&a, 0, big_writer, 0);
    usleep(20 * 1000);
    int krc = pthread_kill(a, SIGUSR1);
    if (krc) {
        char m[96];
        snprintf(m, sizeof m, "sigwrite: pthread_kill answered %d", krc);
        fail(m);
    }
    pthread_join(a, 0);
    if (big_result != (ssize_t)big_len)
        fail("sigwrite: the write did not return its full count");
    usleep(100 * 1000);
    if (!got_signal)
        fail("sigwrite: the handler never ran");
    close(race_fd);

    unlink("/data/signalled");
    if (!bad)
        printf("stress-linux: sigwrite OK (a signal to a thread in a long store write ran its handler; the write returned its full count)\n");
    return bad;
}

/* ---- storecalls ------------------------------------------------------------------------ */

static int sc_bad;

/* `got` must equal `want`, and when `want` is -1, errno must be `err`. */
static void expect(const char *what, long got, long want, int err) {
    int e = errno;
    if (got != want || (want == -1 && e != err)) {
        printf("stress-linux: storecalls FAILED: %s answered %ld (errno %d), want %ld (errno %d)\n", what, got, got == -1 ? e : 0, want, want == -1 ? err : 0);
        sc_bad = 1;
    }
}

static int storecalls(int seconds) {
    (void)seconds;
    char buf[256], back[256];
    for (int i = 0; i < 256; i++)
        buf[i] = (char)i;
    unlink("/data/calls");
    int fd = open("/data/calls", O_RDWR | O_CREAT | O_EXCL, 0600);
    expect("open O_CREAT|O_EXCL", fd >= 0 ? 0 : -1, 0, 0);
    errno = 0;
    expect("open O_CREAT|O_EXCL again", open("/data/calls", O_RDWR | O_CREAT | O_EXCL, 0600), -1, EEXIST);
    expect("open of a missing file", open("/data/no-such-file", O_RDONLY), -1, ENOENT);
    expect("write", write(fd, buf, 100), 100, 0);
    expect("position after write", lseek(fd, 0, SEEK_CUR), 100, 0);
    expect("pwrite", pwrite(fd, buf + 100, 10, 200), 10, 0);
    expect("position after pwrite", lseek(fd, 0, SEEK_CUR), 100, 0);
    struct iovec iov[2] = {{buf + 100, 8}, {buf + 108, 12}};
    expect("writev", writev(fd, iov, 2), 20, 0);
    expect("position after writev", lseek(fd, 0, SEEK_CUR), 120, 0);
    expect("fsync", fsync(fd), 0, 0);
    expect("fdatasync", fdatasync(fd), 0, 0);
    expect("lseek to 0", lseek(fd, 0, SEEK_SET), 0, 0);
    memset(back, 0, sizeof back);
    expect("read", read(fd, back, 120), 120, 0);
    if (memcmp(back, buf, 120) != 0) {
        printf("stress-linux: storecalls FAILED: read back other bytes than written\n");
        sc_bad = 1;
    }
    expect("position after read", lseek(fd, 0, SEEK_CUR), 120, 0);
    memset(back, 0, sizeof back);
    expect("pread", pread(fd, back, 10, 200), 10, 0);
    if (memcmp(back, buf + 100, 10) != 0) {
        printf("stress-linux: storecalls FAILED: pread read other bytes than pwrite wrote\n");
        sc_bad = 1;
    }
    expect("position after pread", lseek(fd, 0, SEEK_CUR), 120, 0);
    expect("lseek to the end", lseek(fd, 0, SEEK_END), 210, 0);
    expect("read at the end", read(fd, back, 10), 0, 0);
    expect("close", close(fd), 0, 0);
    expect("read of a closed descriptor", read(fd, back, 1), -1, EBADF);
    expect("fsync of a closed descriptor", fsync(fd), -1, EBADF);

    int ro = open("/data/calls", O_RDONLY);
    expect("open read-only", ro >= 0 ? 0 : -1, 0, 0);
    expect("fsync of a read-only file", fsync(ro), 0, 0);
    expect("write to a read-only descriptor", write(ro, buf, 1), -1, EBADF);
    close(ro);
    int wo = open("/data/calls", O_WRONLY);
    expect("read of a write-only descriptor", read(wo, back, 1), -1, EBADF);
    close(wo);
    int dir = open("/data", O_RDONLY | O_DIRECTORY);
    expect("open a directory", dir >= 0 ? 0 : -1, 0, 0);
    expect("fsync of a directory", fsync(dir), 0, 0);
    close(dir);
    int p[2];
    if (pipe(p) == 0) {
        expect("fsync of a pipe", fsync(p[0]), -1, EINVAL);
        close(p[0]);
        close(p[1]);
    }
    expect("unlink", unlink("/data/calls"), 0, 0);
    if (!sc_bad)
        printf("stress-linux: storecalls OK (read, write, pread, pwrite, writev, fsync, fdatasync, open, close: results, errno, positions, contents)\n");
    return sc_bad;
}

/* ---- statload ------------------------------------------------------------------------- */

static long sl_calls;
static int sl_bad;

static void *sl_meta(void *arg) {
    (void)arg;
    char name[64];
    struct stat st;
    long i = 0;
    while (!stop) {
        snprintf(name, sizeof name, "/data/statload-%ld", i++ % 8);
        int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) {
            sl_bad = 1;
            break;
        }
        if (write(fd, "statload", 8) != 8 || lseek(fd, 0, SEEK_END) != 8 || lseek(fd, 2, SEEK_SET) != 2)
            sl_bad = 2;
        if (fstat(fd, &st) != 0 || st.st_size != 8)
            sl_bad = 3;
        close(fd);
        if (stat(name, &st) != 0 || st.st_size != 8)
            sl_bad = 4;
        if (unlink(name) != 0 || stat(name, &st) == 0)
            sl_bad = 5;
        sl_calls += 6;
    }
    return 0;
}

/* The store kept busy in 1 MiB writes, an fsync every 32 MiB: casd commits while the
 * metadata calls queue behind, and no single write copies much under the task's lock. */
static void *sl_writer(void *arg) {
    (void)arg;
    size_t chunk = 1 << 20;
    char *buf = malloc(chunk);
    if (!buf)
        return 0;
    memset(buf, 'w', chunk);
    while (!stop) {
        int fd = open("/data/statload-big", O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0)
            break;
        for (int i = 0; i < 32 && !stop; i++)
            if (write(fd, buf, chunk) != (ssize_t)chunk)
                break;
        fsync(fd);
        close(fd);
        store_rounds++;
    }
    free(buf);
    return 0;
}

static int statload(int seconds) {
    pthread_t writer, meta;
    pthread_create(&writer, 0, sl_writer, 0);
    pthread_create(&meta, 0, sl_meta, 0);
    double end = now() + seconds, worst = 0;
    while (now() < end) {
        double t = now();
        getpid();
        double d = now() - t;
        if (d > worst)
            worst = d;
        struct timespec p = {0, 2 * 1000 * 1000};
        nanosleep(&p, 0);
    }
    stop = 1;
    pthread_join(meta, 0);
    pthread_join(writer, 0);
    int ok = worst <= 0.05 && !sl_bad && sl_calls > 0;
    printf("stress-linux: statload %s (%ld store metadata calls, %ld 32 MiB store writes, worst getpid of another thread %.0f ms%s)\n",
           ok ? "OK" : "FAILED", sl_calls, store_rounds, worst * 1000, sl_bad ? ", a metadata call answered wrongly" : "");
    return !ok;
}

/* ---- childend -------------------------------------------------------------------------- */

static void *ce_busy(void *arg) {
    (void)arg;
    struct stat st;
    while (!stop)
        stat("/data/childend", &st);
    return 0;
}

static int childend(int seconds) {
    (void)seconds;
    int fd = open("/data/childend", O_WRONLY | O_CREAT, 0600);
    if (fd >= 0)
        close(fd);
    pthread_t busy;
    pthread_create(&busy, 0, ce_busy, 0);
    /* The killer: a third process that SIGKILLs the pids it is sent, 50 ms later. */
    int kp[2];
    if (pipe(kp) != 0)
        return 1;
    pid_t killer = fork();
    if (killer == 0) {
        close(kp[1]);
        pid_t victim;
        while (read(kp[0], &victim, sizeof victim) == sizeof victim) {
            struct timespec d = {0, 50 * 1000 * 1000};
            nanosleep(&d, 0);
            kill(victim, SIGKILL);
        }
        _exit(0);
    }
    close(kp[0]);
    int idle[2];
    if (pipe(idle) != 0)
        return 1;
    fcntl(idle[0], F_SETFL, O_NONBLOCK);
    int rounds = 0, late = 0, wrong = 0;
    double worst = 0;
    for (int i = 0; i < 30; i++) {
        int kind = i % 3;
        pid_t c;
        double ends;
        if (kind == 0) {
            c = fork();
            if (c == 0) {
                struct timespec d = {0, 50 * 1000 * 1000};
                nanosleep(&d, 0);
                _exit(3);
            }
            ends = now() + 0.05;
        } else if (kind == 1) {
            c = vfork();
            if (c == 0) {
                char *args[] = {"/proc/self/exe", "sleepms", "2000", 0};
                execve("/proc/self/exe", args, 0);
                _exit(99);
            }
            if (write(kp[1], &c, sizeof c) != sizeof c)
                return 1;
            ends = now() + 0.05;
        } else {
            c = fork();
            if (c == 0) {
                for (;;) {
                    struct timespec d = {0, 10 * 1000 * 1000};
                    nanosleep(&d, 0);
                }
            }
            if (write(kp[1], &c, sizeof c) != sizeof c)
                return 1;
            ends = now() + 0.05;
        }
        /* Reap with WNOHANG only, a non-blocking read between polls. */
        int st = 0;
        pid_t got = 0;
        char b;
        while ((got = waitpid(c, &st, WNOHANG)) == 0 && now() < ends + 1.0) {
            if (read(idle[0], &b, 1) < 0 && errno != EAGAIN)
                wrong++;
        }
        double took = now() - ends;
        if (took > worst)
            worst = took;
        if (got != c) {
            late++;
            printf("stress-linux: childend: child %d (kind %d) not reaped 1 s after its end\n", (int)c, kind);
            waitpid(c, &st, 0);
        } else if (kind == 0 ? !(WIFEXITED(st) && WEXITSTATUS(st) == 3) : !(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL)) {
            wrong++;
        }
        rounds++;
    }
    close(kp[1]);
    waitpid(killer, 0, 0);
    stop = 1;
    pthread_join(busy, 0);
    int ok = late == 0 && wrong == 0;
    printf("stress-linux: childend %s (%d children: exits, vfork+exec killed by a third process, killed mid-call; %d not reaped within 1 s, %d wrong statuses, slowest reap %.0f ms after the end)\n",
           ok ? "OK" : "FAILED", rounds, late, wrong, worst * 1000);
    return !ok;
}

/* ---- storeraces ------------------------------------------------------------------------ */

static int sr_bad;
static char sr_what[160];

static void sr_fail(const char *what, int e) {
    if (!sr_bad)
        snprintf(sr_what, sizeof sr_what, "%s (errno %d)", what, e);
    sr_bad = 1;
}

static volatile int sr_fd = -1;

static void *sr_reopener(void *arg) {
    (void)arg;
    while (!stop) {
        int fd = sr_fd;
        sr_fd = -1;
        if (fd >= 0)
            close(fd);
        sr_fd = open("/data/race-a", O_RDWR | O_CREAT, 0600);
    }
    return 0;
}

static void *sr_unlinker(void *arg) {
    (void)arg;
    while (!stop)
        if (unlink("/data/race-u") != 0 && errno != ENOENT)
            sr_fail("unlink racing open", errno);
    return 0;
}

static void *sr_renamer(void *arg) {
    (void)arg;
    while (!stop) {
        if (rename("/data/race-r1", "/data/race-r2") != 0 && errno != ENOENT)
            sr_fail("rename r1 to r2", errno);
        if (rename("/data/race-r2", "/data/race-r1") != 0 && errno != ENOENT)
            sr_fail("rename r2 to r1", errno);
    }
    return 0;
}

static int storeraces(int seconds) {
    pthread_t writer, reopener, unlinker, renamer;
    int fd = open("/data/race-r1", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0)
        close(fd);
    pthread_create(&writer, 0, sl_writer, 0);
    pthread_create(&reopener, 0, sr_reopener, 0);
    pthread_create(&unlinker, 0, sr_unlinker, 0);
    pthread_create(&renamer, 0, sr_renamer, 0);

    /* lseek from the end racing writes, one open file description shared across fork. */
    int shared = open("/data/race-seek", O_RDWR | O_CREAT | O_TRUNC, 0600);
    pid_t writer_child = fork();
    if (writer_child == 0) {
        for (int i = 0; i < 200; i++)
            if (write(shared, "c", 1) != 1)
                _exit(1);
        _exit(0);
    }
    long mine = 0, fstats = 0, opens = 0, stats = 0;
    double end = now() + seconds;
    while (now() < end) {
        struct stat st;
        /* fstat of a descriptor that may be closed and reopened meanwhile. */
        int f = sr_fd;
        if (f >= 0 && fstat(f, &st) != 0 && errno != EBADF)
            sr_fail("fstat racing close", errno);
        fstats++;
        /* open and create racing unlink of the same name. */
        int u = open("/data/race-u", O_WRONLY | O_CREAT, 0600);
        if (u < 0)
            sr_fail("open racing unlink", errno);
        else
            close(u);
        opens++;
        /* stat racing rename. */
        if (stat("/data/race-r1", &st) != 0 && errno != ENOENT)
            sr_fail("stat racing rename", errno);
        stats++;
        /* lseek from the end and write on the shared description. */
        if (mine < 200) {
            if (lseek(shared, 0, SEEK_END) < 0)
                sr_fail("lseek SEEK_END on a shared description", errno);
            if (write(shared, "p", 1) != 1)
                sr_fail("write on a shared description", errno);
            mine++;
        }
    }
    int st = 0;
    waitpid(writer_child, &st, 0);
    /* The position belongs to the open file description, shared across fork: every byte
     * lands. */
    struct stat s;
    long shared_size = fstat(shared, &s) == 0 ? (long)s.st_size : -1;
    if (shared_size != mine + 200) {
        char why[96];
        snprintf(why, sizeof why, "%ld of %ld bytes written through one description landed", shared_size, mine + 200);
        sr_fail(why, 0);
    }
    /* dup shares the position and the status flags; close-on-exec is each descriptor's. */
    int d2 = dup(shared);
    if (d2 < 0 || lseek(shared, 5, SEEK_SET) != 5 || lseek(d2, 0, SEEK_CUR) != 5)
        sr_fail("a dup'd descriptor does not share the position", errno);
    if (d2 >= 0) {
        fcntl(shared, F_SETFL, fcntl(shared, F_GETFL) | O_NONBLOCK);
        if (!(fcntl(d2, F_GETFL) & O_NONBLOCK))
            sr_fail("O_NONBLOCK set through one descriptor is not the other's", 0);
        fcntl(d2, F_SETFD, FD_CLOEXEC);
        if (fcntl(shared, F_GETFD) & FD_CLOEXEC)
            sr_fail("close-on-exec set on a dup reached the original", 0);
        close(d2);
    }
    close(shared);

    /* A process killed while its stats, or its writes, are in flight (the call's result is
     * dropped with the task, nothing of it touched after). */
    for (int i = 0; i < 10; i++) {
        pid_t k = fork();
        if (k == 0) {
            if (i % 2) {
                static char wbuf[1 << 20];
                int wf = open("/data/race-w", O_WRONLY | O_CREAT | O_TRUNC, 0600);
                for (;;)
                    if (write(wf, wbuf, sizeof wbuf) < 0)
                        lseek(wf, 0, SEEK_SET);
            }
            struct stat ks;
            for (;;)
                stat("/data/race-r1", &ks);
        }
        struct timespec d = {0, 30 * 1000 * 1000};
        nanosleep(&d, 0);
        kill(k, SIGKILL);
        int ks = 0;
        waitpid(k, &ks, 0);
        if (!WIFSIGNALED(ks))
            sr_fail("a stat loop killed mid-call did not end by the signal", 0);
    }
    if (getpid() <= 0)
        sr_fail("getpid after the kills", 0);

    stop = 1;
    pthread_join(writer, 0);
    pthread_join(reopener, 0);
    pthread_join(unlinker, 0);
    pthread_join(renamer, 0);
    printf("stress-linux: storeraces %s (%ld fstats, %ld opens, %ld stats racing; lseek+write %ld here and 200 in a child: %ld of %ld bytes landed; dup sharing; 10 kills mid-stat or mid-write%s%s)\n",
           sr_bad ? "FAILED" : "OK", fstats, opens, stats, mine, shared_size, mine + 200, sr_bad ? "; " : "", sr_bad ? sr_what : "");
    return sr_bad;
}

/* ---- execnomem ------------------------------------------------------------------------ */

static long meminfo_free_kb(void) {
    char buf[512];
    int fd = open("/proc/meminfo", O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    char *p = strstr(buf, "MemFree:");
    return p ? atol(p + 8) : -1;
}

static int execnomem(int seconds) {
    (void)seconds;
    int ready[2], release[2];
    if (pipe(ready) != 0 || pipe(release) != 0)
        return 1;
    pid_t hog = fork();
    if (hog == 0) {
        /* Take memory 4 MiB at a time until about 24 MB is left. */
        long chunks = 0;
        for (;;) {
            long free_kb = meminfo_free_kb();
            if (free_kb < 0 || free_kb < 24 * 1024)
                break;
            char *m = mmap(0, 4 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m == MAP_FAILED)
                break;
            for (long i = 0; i < (4 << 20); i += 4096)
                m[i] = 1;
            chunks++;
        }
        char c = 1;
        if (write(ready[1], &c, 1) != 1)
            _exit(1);
        if (read(release[0], &c, 1) < 0)
            _exit(1);
        _exit(0);
    }
    char c;
    if (read(ready[0], &c, 1) != 1)
        return 1;
    long low = meminfo_free_kb();
    int ran = 0, refused = 0, killed = 0, other = 0;
    for (int i = 0; i < 10; i++) {
        pid_t p = vfork();
        if (p == 0) {
            char *args[] = {"/proc/self/exe", "exit7", 0};
            execve("/proc/self/exe", args, 0);
            _exit(errno == ENOMEM ? 12 : 99);
        }
        int st = 0;
        waitpid(p, &st, 0);
        if (WIFEXITED(st) && WEXITSTATUS(st) == 7)
            ran++;
        else if (WIFEXITED(st) && WEXITSTATUS(st) == 12)
            refused++;
        else if (WIFSIGNALED(st))
            killed++;
        else
            other++;
    }
    if (write(release[1], &c, 1) != 1)
        return 1;
    waitpid(hog, 0, 0);
    /* With the memory back, a spawn works. */
    pid_t p = vfork();
    if (p == 0) {
        char *args[] = {"/proc/self/exe", "exit7", 0};
        execve("/proc/self/exe", args, 0);
        _exit(99);
    }
    int st = 0;
    waitpid(p, &st, 0);
    int after = WIFEXITED(st) && WEXITSTATUS(st) == 7;
    int ok = killed == 0 && other == 0 && refused > 0 && after;
    printf("stress-linux: execnomem %s (%ld KB free while held: %d ran, %d refused with ENOMEM, %d killed, %d other; a spawn after release %s)\n",
           ok ? "OK" : "FAILED", low, ran, refused, killed, other, after ? "worked" : "failed");
    return !ok;
}

/* ---- vfork ----------------------------------------------------------------------------- */

static int vf_bad;
static volatile long vf_shared;
static volatile long vf_ticks;
static volatile double vf_signal_at;
static char *vf_self;

static void vf_fail(const char *what) {
    if (!vf_bad)
        printf("stress-linux: vfork FAILED: %s\n", what);
    vf_bad = 1;
}

static void *vf_ticker(void *arg) {
    (void)arg;
    while (!stop) {
        vf_ticks++;
        struct timespec d = {0, 1000 * 1000};
        nanosleep(&d, 0);
    }
    return 0;
}

static void vf_on_usr1(int sig) {
    (void)sig;
    vf_signal_at = now();
}

static pthread_t vf_main;
static int vf_pipe[2];
static volatile char vf_buf[8];
static volatile double vf_getpid_worst;
static volatile int vf_probing;

static void *vf_pipe_writer(void *arg) {
    (void)arg;
    double end = now() + 1.5; /* past linuxd's once-a-second pass over every task */
    vf_probing = 1;
    while (now() < end) {
        double t = now();
        getpid();
        double d = now() - t;
        if (d > vf_getpid_worst)
            vf_getpid_worst = d;
        struct timespec p = {0, 2 * 1000 * 1000};
        nanosleep(&p, 0);
    }
    vf_probing = 0;
    if (write(vf_pipe[1], "ok", 2) != 2)
        return 0;
    return 0;
}

static void *vf_signaller(void *arg) {
    (void)arg;
    struct timespec d = {0, 50 * 1000 * 1000};
    nanosleep(&d, 0);
    pthread_kill(vf_main, SIGUSR1);
    return 0;
}

static int vf_status(pid_t pid) {
    int st = 0;
    if (waitpid(pid, &st, 0) != pid)
        return -1;
    return st;
}

static int vforkcase(int seconds) {
    (void)seconds;
    vf_main = pthread_self();
    pthread_t ticker;
    pthread_create(&ticker, 0, vf_ticker, 0);

    /* 1. vfork + _exit on the parent's stack: the child's write is the parent's. */
    vf_shared = 0;
    pid_t p = vfork();
    if (p == 0) {
        vf_shared = 42;
        _exit(3);
    }
    if (p < 0)
        vf_fail("vfork");
    if (vf_shared != 42)
        vf_fail("the child's write is not the parent's (memory not shared)");
    int st = vf_status(p);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 3)
        vf_fail("vfork + _exit status");

    /* 2. A mapping the child makes is the parent's. */
    static volatile char *vf_page;
    vf_page = 0;
    p = vfork();
    if (p == 0) {
        char *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m != MAP_FAILED) {
            m[0] = 'v';
            vf_page = m;
        }
        _exit(0);
    }
    vf_status(p);
    if (!vf_page || vf_page[0] != 'v')
        vf_fail("a mapping the child made is not the parent's");

    /* 3. The parent's other threads run while the calling thread waits; a signal for the
     *    waiting thread is taken after vfork returns. */
    signal(SIGUSR1, vf_on_usr1);
    vf_signal_at = 0;
    pthread_t signaller;
    pthread_create(&signaller, 0, vf_signaller, 0);
    long ticks0 = vf_ticks;
    double t0 = now();
    p = vfork();
    if (p == 0) {
        struct timespec d = {0, 300 * 1000 * 1000};
        nanosleep(&d, 0);
        _exit(5);
    }
    double released = now();
    long ticks = vf_ticks - ticks0;
    pthread_join(signaller, 0);
    if (released - t0 < 0.25)
        vf_fail("vfork returned before the child ended");
    if (ticks < 20)
        vf_fail("the parent's other thread did not run while vfork waited");
    struct timespec d = {0, 20 * 1000 * 1000};
    nanosleep(&d, 0);
    if (vf_signal_at == 0)
        vf_fail("the signal for the waiting thread was lost");
    else if (vf_signal_at < released - 0.001)
        vf_fail("the signal ran while vfork waited");
    st = vf_status(p);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 5)
        vf_fail("vfork + sleep + _exit status");

    /* 4. vfork + execve of this program (it exits 7). */
    p = vfork();
    if (p == 0) {
        char *args[] = {vf_self, "exit7", 0};
        execve(vf_self, args, 0);
        _exit(99);
    }
    st = vf_status(p);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 7)
        vf_fail("vfork + execve status");

    /* 5. posix_spawn: clone(CLONE_VM | CLONE_VFORK) on a stack of its own. */
    for (int i = 0; i < 20; i++) {
        char *args[] = {vf_self, "exit7", 0};
        pid_t sp;
        if (posix_spawn(&sp, vf_self, 0, 0, args, 0) != 0) {
            vf_fail("posix_spawn");
            break;
        }
        st = vf_status(sp);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 7) {
            vf_fail("posix_spawn status");
            break;
        }
    }

    /* 6. A child killed before it execs releases the parent. */
    p = vfork();
    if (p == 0) {
        kill(getpid(), SIGKILL);
        _exit(98);
    }
    st = vf_status(p);
    if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL)
        vf_fail("a child killed before exec");

    /* 7. A child blocked in a read before exec: the parent's other thread runs its calls
     *    meanwhile, and the bytes read are the parent's. */
    if (pipe(vf_pipe) != 0)
        vf_fail("pipe");
    vf_buf[0] = 0;
    vf_getpid_worst = 0;
    pthread_t writer;
    pthread_create(&writer, 0, vf_pipe_writer, 0);
    p = vfork();
    if (p == 0) {
        ssize_t n = read(vf_pipe[0], (char *)vf_buf, 2);
        _exit(n == 2 ? 4 : 1);
    }
    pthread_join(writer, 0);
    st = vf_status(p);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 4)
        vf_fail("a child's blocking read before exit");
    else if (vf_buf[0] != 'o' || vf_buf[1] != 'k')
        vf_fail("the bytes a vfork child read are not in the parent's memory");
    if (vf_getpid_worst > 0.05) {
        char why[96];
        snprintf(why, sizeof why, "getpid of the parent's other thread took %.0f ms while the child read", vf_getpid_worst * 1000);
        vf_fail(why);
    }

    stop = 1;
    pthread_join(ticker, 0);
    if (!vf_bad)
        printf("stress-linux: vfork OK (shared memory and mappings, other threads ran %ld ticks while waiting, signal after release, execve, 20 posix_spawns, kill, a blocking read with getpid beside it at worst %.1f ms)\n", ticks, vf_getpid_worst * 1000);
    return vf_bad;
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    vf_self = "/proc/self/exe";
    (void)argv;
    const char *c = argc > 1 ? argv[1] : "busy";
    if (!strcmp(c, "exit7"))
        return 7;
    if (!strcmp(c, "sleepms") && argc > 2) {
        struct timespec d = {atoi(argv[2]) / 1000, (atoi(argv[2]) % 1000) * 1000 * 1000};
        nanosleep(&d, 0);
        return 0;
    }
    if (!strcmp(c, "vfork"))
        return vforkcase(argc > 2 ? atoi(argv[2]) : 10);
    int seconds = argc > 2 ? atoi(argv[2]) : 20;
    if (!strcmp(c, "statload"))
        return statload(seconds);
    if (!strcmp(c, "execnomem"))
        return execnomem(seconds);
    if (!strcmp(c, "storeraces"))
        return storeraces(seconds);
    if (!strcmp(c, "childend"))
        return childend(seconds);
    if (!strcmp(c, "busy"))
        return busy(seconds);
    if (!strcmp(c, "slowstore"))
        return slowstore(seconds);
    if (!strcmp(c, "storerace"))
        return storerace(seconds);
    if (!strcmp(c, "storecalls"))
        return storecalls(seconds);
    if (!strcmp(c, "sigwrite"))
        return sigwrite(seconds);
    printf("stress-linux: unknown case %s\n", c);
    return 2;
}
