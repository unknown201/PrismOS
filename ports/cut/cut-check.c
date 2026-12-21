/* `run cut-check`: what the store keeps when the power is cut (tools/test_power_cut.py).
 *
 * In its home folder, on the first start, it does three things in turn for i = 1, 2, ...
 * and says each on the console when the call that makes it durable has returned:
 *   A i   record i (512 bytes with a checksum) appended to log.dat, fsync of the file
 *   B i   file r-i written and fsynced under a temporary name, renamed to r-i, fsync of
 *         the file again (PostgreSQL's durable_rename without the folder's fsync)
 *   C i   r-(i-1) removed, fsync of the folder
 * `run cut-folder` (the same program with the argument `folder`) asks only the folder:
 *   D i   file d-i created, empty; fsync of the folder
 *   E i   d-i renamed to e-i, fsync of the folder
 * Nothing else makes a creation or a rename durable in time (no file is written,
 * fsynced or removed, the writer never rests for long, and the store commits by itself
 * only every few seconds), so D and E hold after a cut only if the folder's fsync is
 * real. (A removal is durable when unlink returns, with all before it: C above.)
 * The test kills QEMU at some moment. On the next start the program finds its folder,
 * says what is there ("have ..."), and the test holds that against what was said:
 * every record up to the last A, the file of the last B (or a later one), and no file
 * older than the last C allows.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define REC 512

static void fill(unsigned char *r, uint64_t i)
{
	uint64_t x = i * 0x9e3779b97f4a7c15ull + 1, sum = 0;
	memcpy(r, &i, 8);
	for (int k = 16; k < REC; k += 8) {
		x ^= x << 13; x ^= x >> 7; x ^= x << 17;
		memcpy(r + k, &x, 8);
		sum += x;
	}
	memcpy(r + 8, &sum, 8);
}

static int good(const unsigned char *r, uint64_t i)
{
	unsigned char want[REC];
	fill(want, i);
	return memcmp(r, want, REC) == 0;
}

static void die(const char *what)
{
	printf("cut: FAIL %s: %s\n", what, strerror(errno));
	exit(1);
}

static int verify(void)
{
	unsigned char r[REC];
	uint64_t n = 0, bad = 0;
	int fd = open("log.dat", O_RDONLY);
	if (fd >= 0) {
		ssize_t got;
		while ((got = read(fd, r, REC)) == REC) {
			if (good(r, n + 1)) n++;
			else { bad = n + 1; break; }
		}
		struct stat st;
		fstat(fd, &st);
		printf("cut: have A %llu (file %lld bytes, first bad record %llu)\n", (unsigned long long)n, (long long)st.st_size, (unsigned long long)bad);
		close(fd);
	} else
		printf("cut: have A 0 (no log.dat)\n");
	DIR *d = opendir(".");
	struct dirent *e;
	printf("cut: have files");
	while (d && (e = readdir(d))) {
		if (!strchr("rde", e->d_name[0]) || e->d_name[1] != '-') continue;
		uint64_t i = strtoull(e->d_name + 2, NULL, 10);
		int f = open(e->d_name, O_RDONLY), ok = f >= 0 && read(f, r, REC) == REC && good(r, i);
		if (f >= 0) close(f);
		/* (A d- or e- file's bytes were never fsynced: only that it is there is asked.) */
		if (e->d_name[0] == 'r') printf(" %llu:%s", (unsigned long long)i, ok ? "good" : "bad");
		else printf(" %c%llu", e->d_name[0], (unsigned long long)i);
	}
	printf(" .\ncut: verify done\n");
	fflush(stdout);
	return 0;
}

static void folders(int folder)
{

	for (uint64_t i = 1;; i++) {
		char d[64], e[64];
		snprintf(d, sizeof d, "d-%llu", (unsigned long long)i);
		snprintf(e, sizeof e, "e-%llu", (unsigned long long)i);
		/* (Empty, and closed at once: the close of a written file is a durability point.) */
		int f = open(d, O_WRONLY | O_CREAT | O_EXCL, 0644);
		if (f < 0 || close(f) || fsync(folder)) die("create");
		printf("cut: D %llu\n", (unsigned long long)i);
		if (rename(d, e) || fsync(folder)) die("rename");
		printf("cut: E %llu\n", (unsigned long long)i);
		/* (A few hundred turns a second at the most, with or without a real fsync.) */
		usleep(3000);
	}
}

int main(int argc, char **argv)
{
	char dir[512];
	unsigned char r[REC];
	setvbuf(stdout, NULL, _IOLBF, 0);
	snprintf(dir, sizeof dir, "%s/cut", getenv("HOME") ? getenv("HOME") : "");
	if (chdir(dir) == 0) {
		verify();
		for (;;) pause();
	}
	if (mkdir(dir, 0755) || chdir(dir)) die("mkdir");
	int log = open("log.dat", O_WRONLY | O_CREAT | O_APPEND, 0644), folder = open(".", O_RDONLY | O_DIRECTORY);
	if (log < 0 || folder < 0) die("open");
	if (argc > 1 && !strcmp(argv[1], "folder")) folders(folder);
	for (uint64_t i = 1;; i++) {
		char tmp[64], name[64], old[64];
		fill(r, i);
		if (write(log, r, REC) != REC || fsync(log)) die("record");
		printf("cut: A %llu\n", (unsigned long long)i);

		snprintf(tmp, sizeof tmp, "tmp-%llu", (unsigned long long)i);
		snprintf(name, sizeof name, "r-%llu", (unsigned long long)i);
		int f = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (f < 0 || write(f, r, REC) != REC || fsync(f)) die("file");
		if (rename(tmp, name) || fsync(f) || close(f)) die("rename");
		printf("cut: B %llu\n", (unsigned long long)i);

		if (i > 1) {
			snprintf(old, sizeof old, "r-%llu", (unsigned long long)(i - 1));
			if (unlink(old) || fsync(folder)) die("unlink");
			printf("cut: C %llu\n", (unsigned long long)i);
		}
	}
}
