/* `run tz-build` (tools/build_tzdata.py): compiles the time zone data on PrismOS and
 * hands the result to the build PC over the console.
 *
 * PostgreSQL's source carries the IANA data as one text file (src/timezone/data/tzdata.zi)
 * and the compiler for it (zic). The build PC has no C compiler of its own, so zic is
 * built with the SDK and run here: `zic -d $HOME/zoneinfo /app/tz/tzdata.zi`. Then every
 * file under that folder goes out as
 *     TZ <n> <hex> <sum>      120 hex digits a line, n counted from 0; the sum is the
 *                             fnv-1a 32 of the line's bytes
 *     TZ end <lines> <bytes> <fnv-1a 64 of all the bytes>
 * three times over: other programs write on the console too, and a line that one of
 * them cut in two is taken from another pass. The bytes are, file after file in sorted order: the path, a 0 byte, the length
 * as 4 bytes (little end first), the file's bytes. The tool checks the count and the sum.
 */
#include <dirent.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static unsigned char *all;
static size_t total, room;

static void put(const void *data, size_t n)
{
	if (total + n > room) {
		room = (total + n) * 2 + 65536;
		all = realloc(all, room);
		if (!all) exit(2);
	}
	memcpy(all + total, data, n);
	total += n;
}

/* The whole of it as lines; returns how many. */
static unsigned long long print_all(void)
{
	static const char hex[] = "0123456789abcdef";
	unsigned long long lines = 0;
	for (size_t at = 0; at < total; at += 60, lines++) {
		size_t n = total - at < 60 ? total - at : 60;
		char text[121];
		uint32_t sum = 0x811c9dc5;
		for (size_t i = 0; i < n; i++) {
			text[2 * i] = hex[all[at + i] >> 4];
			text[2 * i + 1] = hex[all[at + i] & 15];
			sum = (sum ^ all[at + i]) * 0x01000193;
		}
		text[2 * n] = 0;
		printf("TZ %llu %s %08x\n", lines, text, (unsigned)sum);
	}
	return lines;
}

static int by_name(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

/* Every file under `dir` (`rel` is its path from the top, "" for the top). */
static int walk(const char *dir, const char *rel)
{
	char *names[4096];
	int count = 0, files = 0;
	DIR *d = opendir(dir);
	struct dirent *e;
	if (!d) return -1;
	while ((e = readdir(d)) && count < 4096)
		if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) names[count++] = strdup(e->d_name);
	closedir(d);
	qsort(names, count, sizeof *names, by_name);
	for (int i = 0; i < count; i++) {
		char path[1024], inner[1024];
		struct stat st;
		snprintf(path, sizeof path, "%s/%s", dir, names[i]);
		snprintf(inner, sizeof inner, "%s%s%s", rel, *rel ? "/" : "", names[i]);
		if (stat(path, &st)) return -1;
		if (S_ISDIR(st.st_mode)) {
			int n = walk(path, inner);
			if (n < 0) return -1;
			files += n;
		} else {
			unsigned char *bytes = malloc(st.st_size + 1), len[4] = { st.st_size, st.st_size >> 8, st.st_size >> 16, st.st_size >> 24 };
			int fd = open(path, O_RDONLY);
			if (fd < 0 || read(fd, bytes, st.st_size) != st.st_size) return -1;
			close(fd);
			put(inner, strlen(inner) + 1);
			put(len, 4);
			put(bytes, st.st_size);
			free(bytes);
			files++;
		}
		free(names[i]);
	}
	return files;
}

int main(void)
{
	char out[512];
	int status = 0;
	pid_t pid;
	setvbuf(stdout, NULL, _IOFBF, 1 << 16);
	snprintf(out, sizeof out, "%s/zoneinfo", getenv("HOME") ? getenv("HOME") : "");
	char *args[] = { "zic", "-d", out, "/app/tz/tzdata.zi", NULL };
	int e = posix_spawn(&pid, "/bin/zic", NULL, NULL, args, environ);
	if (e) {
		printf("tz-build: FAIL zic did not start: %s\n", strerror(e));
		return 1;
	}
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status)) {
		printf("tz-build: FAIL zic ended with %d\n", status);
		return 1;
	}
	int files = walk(out, "");
	if (files <= 0) {
		printf("tz-build: FAIL reading %s\n", out);
		return 1;
	}
	uint64_t sum = 0xcbf29ce484222325ull;
	for (size_t i = 0; i < total; i++) sum = (sum ^ all[i]) * 0x100000001b3ull;
	for (int pass = 0; pass < 3; pass++) {
		unsigned long long lines = print_all();
		printf("TZ end %llu %llu %016llx\n", lines, (unsigned long long)total, (unsigned long long)sum);
		fflush(stdout);
	}
	printf("tz-build: OK %d files\n", files);
	fflush(stdout);
	return 0;
}
