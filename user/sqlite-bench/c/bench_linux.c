/* The Linux twin of user/sqlite-bench: the same bench.c and SQLite, on SQLite's own unix
 * VFS, run by linuxd as a static binary (the POSIX version).
 *
 *   sqlite-bench <dir> <seconds> [cases|all] [exclusive] [page]
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef unsigned long long u64;

int bench_run(const char *dir, int seconds, const char *cases, int exclusive, int page);

u64 bench_now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000000ull + (u64)ts.tv_nsec / 1000;
}

void bench_print(const char *line) {
    fputs(line, stdout);
    fflush(stdout);
}

/* linuxd's /proc/prism-io: bytes programs wrote, then casd's IO_STATS lines. */
int bench_counters(char *buf, int cap) {
    int fd = open("/proc/prism-io", O_RDONLY);
    if (fd < 0) return 0;
    int n = 0;
    for (;;) {
        ssize_t r = read(fd, buf + n, (size_t)(cap - n));
        if (r <= 0) break;
        n += (int)r;
        if (n >= cap) break;
    }
    close(fd);
    return n;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fputs("usage: sqlite-bench <dir> <seconds> [cases|all] [exclusive] [page]\n", stderr);
        return 2;
    }
    const char *cases = argc > 3 && strcmp(argv[3], "all") ? argv[3] : "";
    int exclusive = argc > 4 && !strcmp(argv[4], "exclusive");
    int page = argc > 5 ? atoi(argv[5]) : 0;
    return bench_run(argv[1], atoi(argv[2]), cases, exclusive, page);
}
