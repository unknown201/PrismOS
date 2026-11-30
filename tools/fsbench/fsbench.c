/* fsbench: many small file operations on the store, in plain POSIX C. The same source is
 * built twice by tools/build_fsbench.py: as a native PrismOS program (the SDK: musl on
 * user/prism-posix, straight to casd) and as a static Linux program run under linuxd
 * (upstream musl making Linux system calls, which linuxd turns into store calls). The
 * figures side by side are what linuxd costs a file-heavy program
 * (docs/proposals/2026-11-29-native-node.md, "Files: native against linuxd").
 *
 *     fsbench <folder> [files]      (default 2000 files of 1 KiB)
 *
 * Each phase prints its time and operations a second; the last line is `fsbench: done`. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const char *dir;
static int files;
static char block[1024];

static double now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static const char *name(int i, const char *suffix)
{
	static char path[256];
	snprintf(path, sizeof path, "%s/f%05d%s", dir, i, suffix);
	return path;
}

static void fail(const char *what, int i)
{
	printf("fsbench: FAILED: %s of file %d: %s\n", what, i, strerror(errno));
	exit(1);
}

static void report(const char *phase, double start, long ops)
{
	double took = now() - start;
	printf("fsbench: %-28s %7ld ops in %8.1f ms: %9.0f ops/s\n", phase, ops, took * 1000, ops / (took > 0 ? took : 1e-9));
	fflush(stdout);
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		printf("usage: fsbench <folder> [files]\n");
		return 2;
	}
	dir = argv[1];
	files = argc > 2 ? atoi(argv[2]) : 2000;
	mkdir(dir, 0755);
	memset(block, 'x', sizeof block);
	char buf[2048];
	struct stat st;
	double t;

	t = now();
	for (int i = 0; i < files; i++) {
		int fd = open(name(i, ""), O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (fd < 0 || write(fd, block, sizeof block) != sizeof block || close(fd)) fail("create", i);
	}
	report("create, write 1 KiB, close", t, files);

	t = now();
	for (int round = 0; round < 3; round++)
		for (int i = 0; i < files; i++)
			if (stat(name(i, ""), &st) || st.st_size != sizeof block) fail("stat", i);
	report("stat", t, 3L * files);

	t = now();
	for (int i = 0; i < files; i++)
		if (stat(name(i, ".missing"), &st) == 0 || errno != ENOENT) fail("stat of a missing name", i);
	report("stat of a missing name", t, files);

	t = now();
	for (int i = 0; i < files; i++) {
		int fd = open(name(i, ""), O_RDONLY);
		if (fd < 0 || read(fd, buf, sizeof buf) != sizeof block || close(fd)) fail("read", i);
	}
	report("open, read, close", t, files);

	t = now();
	for (int i = 0; i < files; i++) {
		int fd = open(name(i, ""), O_WRONLY | O_APPEND);
		if (fd < 0 || write(fd, block, 100) != 100 || close(fd)) fail("append", i);
	}
	report("open, append 100 bytes, close", t, files);

	/* One file, many small writes and reads at a position, as a database does. */
	t = now();
	int fd = open(name(0, ""), O_RDWR);
	for (int i = 0; i < 4 * files; i++) {
		off_t at = (i * 37) % 1000;
		if (pwrite(fd, block, 64, at) != 64 || pread(fd, buf, 64, at) != 64) fail("pwrite and pread", i);
	}
	close(fd);
	report("pwrite + pread of 64 bytes", t, 8L * files);

	t = now();
	int synced = files / 10;
	for (int i = 0; i < synced; i++) {
		fd = open(name(i, ""), O_WRONLY);
		if (fd < 0 || write(fd, block, 512) != 512 || fsync(fd) || close(fd)) fail("write and fsync", i);
	}
	report("open, write, fsync, close", t, synced);

	t = now();
	for (int i = 0; i < files; i++) {
		char to[256];
		snprintf(to, sizeof to, "%s/g%05d", dir, i);
		if (rename(name(i, ""), to)) fail("rename", i);
	}
	report("rename", t, files);

	t = now();
	long seen = 0;
	for (int round = 0; round < 5; round++) {
		DIR *d = opendir(dir);
		if (!d) fail("opendir", round);
		for (struct dirent *e; (e = readdir(d));) seen += e->d_name[0] == 'g';
		closedir(d);
	}
	if (seen != 5L * files) fail("readdir (entries missing)", (int)seen);
	report("readdir (entries listed)", t, seen);

	t = now();
	for (int i = 0; i < files; i++) {
		char path[256];
		snprintf(path, sizeof path, "%s/g%05d", dir, i);
		if (unlink(path)) fail("unlink", i);
	}
	report("unlink", t, files);
	printf("fsbench: done\n");
	return 0;
}
