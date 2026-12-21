/* The backend behind nginx in `run nginx-check` (/bin/nginx-backend): HTTP on
 * 127.0.0.1:9090, a process for each connection.
 *
 *   /healthz, /api/status      small answers
 *   /api/headers               the request's own head, as the body (what nginx passed on)
 *   /api/big?N                 N bytes of a pattern
 *   /ws                        a WebSocket: text and binary frames come back, a ping is
 *                              answered, a close is answered
 *   /control/reload            next.conf becomes nginx.conf and nginx's master gets SIGHUP
 *   /control/kill?PID          SIGKILL to that process (a worker, named by nginx's $pid)
 *
 * The control calls are how the test on the build PC reaches into the workload. */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static uint32_t rol(uint32_t v, int n) { return v << n | v >> (32 - n); }

static void sha1(const unsigned char *data, size_t len, unsigned char out[20])
{
	uint32_t h[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
	unsigned char block[128];
	size_t rest = len % 64, tail = rest < 56 ? 64 : 128;
	for (size_t at = 0; at + 64 <= len + tail - rest; at += 64) {
		uint32_t w[80];
		const unsigned char *p = data + at;
		if (at + 64 > len) {
			if (at <= len) {
				memset(block, 0, sizeof block);
				memcpy(block, data + len - rest, rest);
				block[rest] = 0x80;
				for (int i = 0; i < 8; i++) block[tail - 1 - i] = (unsigned char)((uint64_t)len * 8 >> (8 * i));
			}
			p = block + (at - (len - rest));
		}
		for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4 * i] << 24 | p[4 * i + 1] << 16 | p[4 * i + 2] << 8 | p[4 * i + 3];
		for (int i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
		uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
		for (int i = 0; i < 80; i++) {
			uint32_t f = i < 20 ? (b & c) | (~b & d) : i < 40 ? b ^ c ^ d : i < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
			uint32_t k = i < 20 ? 0x5A827999 : i < 40 ? 0x6ED9EBA1 : i < 60 ? 0x8F1BBCDC : 0xCA62C1D6;
			uint32_t t = rol(a, 5) + f + e + k + w[i];
			e = d; d = c; c = rol(b, 30); b = a; a = t;
		}
		h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
	}
	for (int i = 0; i < 20; i++) out[i] = (unsigned char)(h[i / 4] >> (24 - 8 * (i % 4)));
}

static void base64(const unsigned char *in, size_t n, char *out)
{
	static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	size_t o = 0;
	for (size_t i = 0; i < n; i += 3) {
		uint32_t v = in[i] << 16 | (i + 1 < n ? in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
		out[o++] = t[v >> 18]; out[o++] = t[v >> 12 & 63];
		out[o++] = i + 1 < n ? t[v >> 6 & 63] : '=';
		out[o++] = i + 2 < n ? t[v & 63] : '=';
	}
	out[o] = 0;
}

static int all(int fd, const void *data, size_t n)
{
	const char *p = data;
	while (n) {
		ssize_t w = write(fd, p, n);
		if (w <= 0) return -1;
		p += w; n -= (size_t)w;
	}
	return 0;
}

static int exactly(int fd, void *data, size_t n)
{
	char *p = data;
	while (n) {
		ssize_t r = read(fd, p, n);
		if (r <= 0) return -1;
		p += r; n -= (size_t)r;
	}
	return 0;
}

static void answer(int c, const char *status, const char *type, const char *body, size_t n)
{
	char head[256];
	int h = snprintf(head, sizeof head, "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\nX-Backend: nginx-check\r\n\r\n", status, type, n);
	all(c, head, (size_t)h);
	all(c, body, n);
}

/* The header's value in the request head, or NULL (names compared without case). */
static const char *header(const char *head, const char *name, char *value, size_t room)
{
	size_t n = strlen(name);
	for (const char *line = strstr(head, "\r\n"); line; line = strstr(line + 2, "\r\n")) {
		if (!strncasecmp(line + 2, name, n) && line[2 + n] == ':') {
			const char *v = line + 3 + n;
			while (*v == ' ') v++;
			size_t len = strcspn(v, "\r\n");
			if (len >= room) len = room - 1;
			memcpy(value, v, len);
			value[len] = 0;
			return value;
		}
	}
	return NULL;
}

static void websocket(int c, const char *head)
{
	char key[128], accept[64], text[256];
	unsigned char digest[20];
	if (!header(head, "Sec-WebSocket-Key", key, sizeof key - 40)) {
		answer(c, "400 Bad Request", "text/plain", "no key\n", 7);
		return;
	}
	strcat(key, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
	sha1((unsigned char *)key, strlen(key), digest);
	base64(digest, 20, accept);
	int n = snprintf(text, sizeof text, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept);
	all(c, text, (size_t)n);
	static unsigned char payload[70000];
	for (;;) {
		unsigned char h[2], ext[8], mask[4] = { 0 };
		if (exactly(c, h, 2)) return;
		uint64_t len = h[1] & 127;
		if (len == 126) { if (exactly(c, ext, 2)) return; len = ext[0] << 8 | ext[1]; }
		else if (len == 127) { if (exactly(c, ext, 8)) return; len = 0; for (int i = 0; i < 8; i++) len = len << 8 | ext[i]; }
		if (len > sizeof payload) return;
		if ((h[1] & 128) && exactly(c, mask, 4)) return;
		if (exactly(c, payload, len)) return;
		for (uint64_t i = 0; i < len; i++) payload[i] ^= mask[i % 4];
		int op = h[0] & 15;
		unsigned char out[4] = { (unsigned char)(0x80 | (op == 9 ? 10 : op)), 0, 0, 0 };
		size_t hn = 2;
		if (len < 126) out[1] = (unsigned char)len;
		else { out[1] = 126; out[2] = (unsigned char)(len >> 8); out[3] = (unsigned char)len; hn = 4; }
		if (all(c, out, hn) || all(c, payload, len) || op == 8) return;
	}
}

static long served;

static void serve(int c)
{
	static char head[8192], body[8192];
	size_t have = 0;
	while (have < sizeof head - 1 && !strstr(head, "\r\n\r\n")) {
		ssize_t r = read(c, head + have, sizeof head - 1 - have);
		if (r <= 0) return;
		have += (size_t)r;
		head[have] = 0;
	}
	char path[512] = "";
	sscanf(head, "%*s %511s", path);
	char *query = strchr(path, '?');
	if (query) *query++ = 0;
	if (!strcmp(path, "/healthz")) answer(c, "200 OK", "text/plain", "ok\n", 3);
	else if (!strcmp(path, "/api/status")) {
		int n = snprintf(body, sizeof body, "{\"backend\":\"nginx-check\",\"pid\":%d,\"served\":%ld}\n", (int)getppid(), served);
		answer(c, "200 OK", "application/json", body, (size_t)n);
	} else if (!strcmp(path, "/api/headers")) answer(c, "200 OK", "text/plain", head, strlen(head));
	else if (!strcmp(path, "/api/big")) {
		size_t n = query ? strtoul(query, NULL, 10) : 0;
		char line[128];
		int h = snprintf(line, sizeof line, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", n);
		all(c, line, (size_t)h);
		for (size_t i = 0; i < sizeof body; i++) body[i] = "0123456789abcdef"[(i * 7 + i / 16) % 16];
		for (size_t at = 0; at < n; at += sizeof body) if (all(c, body, n - at < sizeof body ? n - at : sizeof body)) break;
	} else if (!strcmp(path, "/ws")) websocket(c, head);
	else if (!strcmp(path, "/control/reload")) {
		FILE *f = fopen("nginx.pid", "r");
		int master = 0, moved = rename("next.conf", "nginx.conf"), e = errno;
		if (f) { if (fscanf(f, "%d", &master) != 1) master = 0; fclose(f); }
		int sent = master > 0 ? kill(master, SIGHUP) : -1;
		int n = snprintf(body, sizeof body, "rename %d (errno %d), master %d, kill %d\n", moved, moved ? e : 0, master, sent);
		answer(c, moved == 0 && sent == 0 ? "200 OK" : "500 Failed", "text/plain", body, (size_t)n);
	} else if (!strcmp(path, "/control/kill")) {
		int pid = query ? atoi(query) : 0, sent = pid > 1 ? kill(pid, SIGKILL) : -1;
		int n = snprintf(body, sizeof body, "kill %d: %d (errno %d)\n", pid, sent, sent ? errno : 0);
		answer(c, sent == 0 ? "200 OK" : "500 Failed", "text/plain", body, (size_t)n);
	} else answer(c, "404 Not Found", "text/plain", "nothing here\n", 13);
}

int main(void)
{
	struct sockaddr_in at = { .sin_family = AF_INET, .sin_port = htons(9090), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	int l = socket(AF_INET, SOCK_STREAM, 0), one = 1;
	setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	if (bind(l, (struct sockaddr *)&at, sizeof at) || listen(l, 64)) {
		printf("nginx-backend: FAIL listen on 127.0.0.1:9090: %s\n", strerror(errno));
		return 1;
	}
	signal(SIGPIPE, SIG_IGN);
	printf("nginx-backend: listening on 127.0.0.1:9090\n");
	fflush(stdout);
	for (;;) {
		int c = accept(l, NULL, NULL);
		while (waitpid(-1, NULL, WNOHANG) > 0) { }
		if (c < 0) continue;
		served++;
		pid_t kid = fork();
		if (kid == 0) {
			close(l);
			serve(c);
			_exit(0);
		}
		close(c);
	}
}
