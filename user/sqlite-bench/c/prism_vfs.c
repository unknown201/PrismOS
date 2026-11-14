/* SQLite's OS layer on PrismOS (SQLITE_OS_OTHER): a VFS straight on the store (casd), no
 * linuxd, no libc. The store calls, the clock and the heap are Rust (user/sqlite-bench
 * src/main.rs, the prism_* functions below); this file is the VFS SQLite sees and the few
 * C library functions the amalgamation calls.
 *
 * One process uses a database: locks are no-ops and there is no shared-memory index
 * (io methods version 1), so WAL needs `PRAGMA locking_mode=EXCLUSIVE` (SQLite then keeps
 * the WAL index in its own heap). Several processes sharing a WAL database would need
 * xShmMap on shared frames and real locks; see docs/sqlite-native.md.
 */
#include "sqlite3.h"

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned long size_t;

/* Rust side (main.rs). Results < 0 are -errno. */
extern i64 prism_file_open(const char *path, int create, u64 *handle, u64 *size);
extern i64 prism_file_read(u64 handle, u64 off, void *buf, u64 n);
extern i64 prism_file_write(u64 handle, u64 off, const void *buf, u64 n);
extern i64 prism_file_truncate(u64 handle, u64 size);
extern i64 prism_file_sync(u64 handle);
extern i64 prism_file_close(u64 handle);
extern i64 prism_file_delete(const char *path);
extern int prism_file_exists(const char *path);
extern u64 prism_now_us(void);
extern u64 prism_unix_ms(void);
/* 0: xSync is a no-op, as linuxd's fsync of a store file is today (casd makes the data
 * durable on its own schedule); the VFS is then named prism-store-nosync. */
extern int prism_sync_enabled(void);

/* ------------------------------------------------------------------------------------ */

typedef struct PrismFile {
    sqlite3_file base;
    u64 handle;
    i64 size;
    char *delete_path; /* SQLITE_OPEN_DELETEONCLOSE */
} PrismFile;

static int pClose(sqlite3_file *f) {
    PrismFile *p = (PrismFile *)f;
    prism_file_close(p->handle);
    if (p->delete_path) {
        prism_file_delete(p->delete_path);
        sqlite3_free(p->delete_path);
        p->delete_path = 0;
    }
    return SQLITE_OK;
}

static int pRead(sqlite3_file *f, void *buf, int n, sqlite3_int64 off) {
    PrismFile *p = (PrismFile *)f;
    i64 got = 0;
    if (off < p->size) {
        got = prism_file_read(p->handle, (u64)off, buf, (u64)n);
        if (got < 0) return SQLITE_IOERR_READ;
    }
    if (got < n) {
        for (int i = (int)got; i < n; i++) ((char *)buf)[i] = 0;
        return SQLITE_IOERR_SHORT_READ;
    }
    return SQLITE_OK;
}

static int pWrite(sqlite3_file *f, const void *buf, int n, sqlite3_int64 off) {
    PrismFile *p = (PrismFile *)f;
    i64 size = prism_file_write(p->handle, (u64)off, buf, (u64)n);
    if (size < 0) return SQLITE_IOERR_WRITE;
    p->size = size;
    return SQLITE_OK;
}

static int pTruncate(sqlite3_file *f, sqlite3_int64 size) {
    PrismFile *p = (PrismFile *)f;
    if (prism_file_truncate(p->handle, (u64)size) < 0) return SQLITE_IOERR_TRUNCATE;
    p->size = size;
    return SQLITE_OK;
}

static int pSync(sqlite3_file *f, int flags) {
    (void)flags;
    if (!prism_sync_enabled()) return SQLITE_OK;
    return prism_file_sync(((PrismFile *)f)->handle) < 0 ? SQLITE_IOERR_FSYNC : SQLITE_OK;
}

static int pSize(sqlite3_file *f, sqlite3_int64 *size) {
    *size = ((PrismFile *)f)->size;
    return SQLITE_OK;
}

static int pLock(sqlite3_file *f, int level) { (void)f; (void)level; return SQLITE_OK; }
static int pUnlock(sqlite3_file *f, int level) { (void)f; (void)level; return SQLITE_OK; }
static int pCheck(sqlite3_file *f, int *out) { (void)f; *out = 0; return SQLITE_OK; }
static int pCtl(sqlite3_file *f, int op, void *arg) { (void)f; (void)op; (void)arg; return SQLITE_NOTFOUND; }
static int pSector(sqlite3_file *f) { (void)f; return 4096; }
/* What SQLite's unix VFS reports on Linux by default (powersafe overwrite). */
static int pDev(sqlite3_file *f) { (void)f; return SQLITE_IOCAP_POWERSAFE_OVERWRITE; }

static const sqlite3_io_methods prism_io = {1, pClose, pRead, pWrite, pTruncate, pSync, pSize, pLock, pUnlock, pCheck, pCtl, pSector, pDev};

static int pOpen(sqlite3_vfs *v, const char *name, sqlite3_file *f, int flags, int *out) {
    (void)v;
    PrismFile *p = (PrismFile *)f;
    p->base.pMethods = 0;
    p->delete_path = 0;
    if (!name) return SQLITE_CANTOPEN; /* temp files live in memory (SQLITE_TEMP_STORE=3) */
    u64 h = 0, size = 0;
    if (prism_file_open(name, (flags & SQLITE_OPEN_CREATE) != 0, &h, &size) < 0) return SQLITE_CANTOPEN;
    p->handle = h;
    p->size = (i64)size;
    if (flags & SQLITE_OPEN_DELETEONCLOSE) p->delete_path = sqlite3_mprintf("%s", name);
    p->base.pMethods = &prism_io;
    if (out) *out = flags;
    return SQLITE_OK;
}

static int pDelete(sqlite3_vfs *v, const char *name, int sync) {
    (void)v; (void)sync;
    i64 r = prism_file_delete(name);
    if (r == -2) return SQLITE_IOERR_DELETE_NOENT;
    return r < 0 ? SQLITE_IOERR_DELETE : SQLITE_OK;
}

static int pAccess(sqlite3_vfs *v, const char *name, int flags, int *out) {
    (void)v; (void)flags;
    *out = prism_file_exists(name);
    return SQLITE_OK;
}

static int pFull(sqlite3_vfs *v, const char *name, int n, char *out) {
    (void)v;
    sqlite3_snprintf(n, out, "%s", name);
    return SQLITE_OK;
}

static u64 seed;
static int pRandom(sqlite3_vfs *v, int n, char *out) {
    (void)v;
    if (!seed) seed = prism_now_us() | 1;
    for (int i = 0; i < n; i++) {
        seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
        out[i] = (char)seed;
    }
    return n;
}

static int pSleep(sqlite3_vfs *v, int us) {
    (void)v;
    u64 until = prism_now_us() + (u64)us;
    while (prism_now_us() < until) {}
    return us;
}

/* Julian day in milliseconds. */
static int pTime64(sqlite3_vfs *v, sqlite3_int64 *t) {
    (void)v;
    *t = (sqlite3_int64)prism_unix_ms() + 210866760000000ll;
    return SQLITE_OK;
}

static int pTime(sqlite3_vfs *v, double *t) {
    sqlite3_int64 ms;
    pTime64(v, &ms);
    *t = ms / 86400000.0;
    return SQLITE_OK;
}

static int pErr(sqlite3_vfs *v, int n, char *out) { (void)v; (void)n; (void)out; return 0; }

static sqlite3_vfs prism_vfs = {
    2, sizeof(PrismFile), 512, 0, "prism-store", 0,
    pOpen, pDelete, pAccess, pFull, 0, 0, 0, 0, pRandom, pSleep, pTime, pErr, pTime64,
};

int sqlite3_os_init(void) {
    if (!prism_sync_enabled()) prism_vfs.zName = "prism-store-nosync";
    return sqlite3_vfs_register(&prism_vfs, 1);
}
int sqlite3_os_end(void) { return SQLITE_OK; }

/* ------------------------------------------------------------------------------------ */
/* The C library functions the amalgamation calls that the Rust runtime does not export
 * (compiler_builtins gives memcpy, memmove, memset, memcmp and bcmp; main.rs gives malloc,
 * free and realloc). This C is built with SSE (the kernel saves x87/SSE state for every
 * user thread) while the Rust side is soft-float, so no float crosses between them. */

size_t strlen(const char *s) {
    const char *p = s;
    while (*p) p++;
    return (size_t)(p - s);
}

int strcmp(const char *a, const char *b) {
    while (*a && *a == *b) a++, b++;
    return (unsigned char)*a - (unsigned char)*b;
}

int strncmp(const char *a, const char *b, size_t n) {
    for (; n; n--, a++, b++) {
        if (*a != *b) return (unsigned char)*a - (unsigned char)*b;
        if (!*a) return 0;
    }
    return 0;
}

size_t strcspn(const char *s, const char *reject) {
    size_t n = 0;
    for (; s[n]; n++)
        for (const char *r = reject; *r; r++)
            if (s[n] == *r) return n;
    return n;
}

char *strrchr(const char *s, int c) {
    const char *last = 0;
    for (;; s++) {
        if (*s == (char)c) last = s;
        if (!*s) return (char *)last;
    }
}

char *strchr(const char *s, int c) {
    for (;; s++) {
        if (*s == (char)c) return (char *)s;
        if (!*s) return 0;
    }
}

size_t strspn(const char *s, const char *accept) {
    size_t n = 0;
    for (; s[n]; n++) {
        const char *a = accept;
        while (*a && *a != s[n]) a++;
        if (!*a) return n;
    }
    return n;
}

double fabs(double x) { return x < 0 ? -x : x; }

void *memchr(const void *s, int c, size_t n) {
    const unsigned char *p = s;
    for (; n; n--, p++)
        if (*p == (unsigned char)c) return (void *)p;
    return 0;
}
