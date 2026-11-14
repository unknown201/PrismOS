/* SQLite benchmark shared by the native PrismOS program (user/sqlite-bench, VFS on the
 * store) and its Linux twin (a static binary run by linuxd). The same SQLite 3.46 source and
 * this same file are built for both, so the only difference is the layer under SQLite.
 *
 *   bench_run(dir, seconds, cases, exclusive)
 *
 * Each case prints `sqlite-bench: case <name> start` / `end` and one line
 * `sqlite-bench: {json}` with throughput, latency percentiles and write amplification:
 * the bytes SQLite asked its VFS to write (a counting shim over whichever VFS is the
 * default) against what casd and its devices wrote in the same window (host hook
 * bench_counters, which is linuxd's /proc/prism-io or casd's IO_STATS natively).
 *
 * Hooks the host provides: bench_now_us, bench_print, bench_counters.
 */
#include "sqlite3.h"

typedef unsigned long long u64;
typedef long long i64;

extern u64 bench_now_us(void);
extern void bench_print(const char *line);
/* casd's counters as "key value\n" lines into buf; returns the length (0 when unknown). */
extern int bench_counters(char *buf, int cap);

/* ------------------------------------------------------------------------------------ */
/* Counting shim: forwards to the real default VFS, counts bytes written/read and syncs. */

static struct {
    u64 wrote, read, syncs, writes, reads;
} io;

typedef struct CountFile {
    sqlite3_file base;
    sqlite3_file *real; /* follows this struct in the same allocation */
} CountFile;

#define REAL(f) (((CountFile *)(f))->real)

static int cClose(sqlite3_file *f) {
    int rc = REAL(f)->pMethods ? REAL(f)->pMethods->xClose(REAL(f)) : SQLITE_OK;
    return rc;
}
static int cRead(sqlite3_file *f, void *b, int n, sqlite3_int64 off) {
    io.read += n; io.reads++;
    return REAL(f)->pMethods->xRead(REAL(f), b, n, off);
}
static int cWrite(sqlite3_file *f, const void *b, int n, sqlite3_int64 off) {
    io.wrote += n; io.writes++;
    return REAL(f)->pMethods->xWrite(REAL(f), b, n, off);
}
static int cTruncate(sqlite3_file *f, sqlite3_int64 s) { return REAL(f)->pMethods->xTruncate(REAL(f), s); }
static int cSync(sqlite3_file *f, int fl) { io.syncs++; return REAL(f)->pMethods->xSync(REAL(f), fl); }
static int cSize(sqlite3_file *f, sqlite3_int64 *s) { return REAL(f)->pMethods->xFileSize(REAL(f), s); }
static int cLock(sqlite3_file *f, int l) { return REAL(f)->pMethods->xLock(REAL(f), l); }
static int cUnlock(sqlite3_file *f, int l) { return REAL(f)->pMethods->xUnlock(REAL(f), l); }
static int cCheck(sqlite3_file *f, int *o) { return REAL(f)->pMethods->xCheckReservedLock(REAL(f), o); }
static int cCtl(sqlite3_file *f, int op, void *a) { return REAL(f)->pMethods->xFileControl(REAL(f), op, a); }
static int cSector(sqlite3_file *f) { return REAL(f)->pMethods->xSectorSize(REAL(f)); }
static int cDev(sqlite3_file *f) { return REAL(f)->pMethods->xDeviceCharacteristics(REAL(f)); }
static int cShmMap(sqlite3_file *f, int pg, int sz, int ext, void volatile **pp) { return REAL(f)->pMethods->xShmMap(REAL(f), pg, sz, ext, pp); }
static int cShmLock(sqlite3_file *f, int o, int n, int fl) { return REAL(f)->pMethods->xShmLock(REAL(f), o, n, fl); }
static void cShmBarrier(sqlite3_file *f) { REAL(f)->pMethods->xShmBarrier(REAL(f)); }
static int cShmUnmap(sqlite3_file *f, int d) { return REAL(f)->pMethods->xShmUnmap(REAL(f), d); }
static int cFetch(sqlite3_file *f, sqlite3_int64 off, int n, void **pp) { return REAL(f)->pMethods->xFetch(REAL(f), off, n, pp); }
static int cUnfetch(sqlite3_file *f, sqlite3_int64 off, void *p) { return REAL(f)->pMethods->xUnfetch(REAL(f), off, p); }

static const sqlite3_io_methods count_v1 = {1, cClose, cRead, cWrite, cTruncate, cSync, cSize, cLock, cUnlock, cCheck, cCtl, cSector, cDev};
static const sqlite3_io_methods count_v2 = {2, cClose, cRead, cWrite, cTruncate, cSync, cSize, cLock, cUnlock, cCheck, cCtl, cSector, cDev,
                                            cShmMap, cShmLock, cShmBarrier, cShmUnmap};
static const sqlite3_io_methods count_v3 = {3, cClose, cRead, cWrite, cTruncate, cSync, cSize, cLock, cUnlock, cCheck, cCtl, cSector, cDev,
                                            cShmMap, cShmLock, cShmBarrier, cShmUnmap, cFetch, cUnfetch};

static sqlite3_vfs *real_vfs;
static sqlite3_vfs count_vfs;

static int cOpen(sqlite3_vfs *v, const char *name, sqlite3_file *f, int flags, int *out) {
    CountFile *c = (CountFile *)f;
    c->real = (sqlite3_file *)&c[1];
    int rc = real_vfs->xOpen(real_vfs, name, c->real, flags, out);
    if (rc != SQLITE_OK || !c->real->pMethods) {
        f->pMethods = 0;
        return rc;
    }
    int ver = c->real->pMethods->iVersion;
    f->pMethods = ver >= 3 ? &count_v3 : ver == 2 ? &count_v2 : &count_v1;
    return rc;
}
static int cDelete(sqlite3_vfs *v, const char *n, int s) { return real_vfs->xDelete(real_vfs, n, s); }
static int cAccess(sqlite3_vfs *v, const char *n, int fl, int *o) { return real_vfs->xAccess(real_vfs, n, fl, o); }
static int cFull(sqlite3_vfs *v, const char *n, int k, char *o) { return real_vfs->xFullPathname(real_vfs, n, k, o); }
static int cRandom(sqlite3_vfs *v, int n, char *o) { return real_vfs->xRandomness(real_vfs, n, o); }
static int cSleep(sqlite3_vfs *v, int us) { return real_vfs->xSleep(real_vfs, us); }
static int cTime(sqlite3_vfs *v, double *t) { return real_vfs->xCurrentTime(real_vfs, t); }
static int cErr(sqlite3_vfs *v, int n, char *o) { return real_vfs->xGetLastError ? real_vfs->xGetLastError(real_vfs, n, o) : 0; }
static int cTime64(sqlite3_vfs *v, sqlite3_int64 *t) { return real_vfs->xCurrentTimeInt64(real_vfs, t); }

static void count_install(void) {
    real_vfs = sqlite3_vfs_find(0);
    count_vfs.iVersion = 2;
    count_vfs.szOsFile = (int)sizeof(CountFile) + real_vfs->szOsFile;
    count_vfs.mxPathname = real_vfs->mxPathname;
    count_vfs.zName = "count";
    count_vfs.xOpen = cOpen;
    count_vfs.xDelete = cDelete;
    count_vfs.xAccess = cAccess;
    count_vfs.xFullPathname = cFull;
    count_vfs.xRandomness = cRandom;
    count_vfs.xSleep = cSleep;
    count_vfs.xCurrentTime = cTime;
    count_vfs.xGetLastError = cErr;
    count_vfs.xCurrentTimeInt64 = cTime64;
    sqlite3_vfs_register(&count_vfs, 1);
}

/* ------------------------------------------------------------------------------------ */
/* casd counters */

typedef struct Counters {
    u64 casd_wrote, casd_read, dev_wrote, dev_read, meta_wrote, chunks_new, prog_store;
} Counters;

static int starts(const char *s, const char *p) {
    while (*p) if (*s++ != *p++) return 0;
    return 1;
}

static u64 num(const char *s) {
    u64 v = 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + (u64)(*s++ - '0');
    return v;
}

static char counter_text[4096];

static void counters(Counters *c) {
    int n = bench_counters(counter_text, (int)sizeof(counter_text) - 1);
    counter_text[n < 0 ? 0 : n] = 0;
    *c = (Counters){0};
    for (const char *l = counter_text; *l;) {
        const char *v = l;
        while (*v && *v != ' ' && *v != '\n') v++;
        if (*v == ' ') {
            u64 x = num(v + 1);
            if (starts(l, "casd_clients_wrote ")) c->casd_wrote = x;
            else if (starts(l, "casd_clients_read ")) c->casd_read = x;
            else if (starts(l, "data_dev_wrote ")) c->dev_wrote = x;
            else if (starts(l, "data_dev_read ")) c->dev_read = x;
            else if (starts(l, "meta_dev_wrote ")) c->meta_wrote = x;
            else if (starts(l, "casd_chunks_new ")) c->chunks_new = x;
            else if (starts(l, "programs_wrote_store ")) c->prog_store = x;
        }
        while (*l && *l != '\n') l++;
        if (*l) l++;
    }
}

/* ------------------------------------------------------------------------------------ */
/* Latency samples (microseconds) and their percentiles */

#define MAX_SAMPLES (1 << 20)
static unsigned *lat;
static int nlat;

static void sample(u64 us) {
    if (nlat < MAX_SAMPLES) lat[nlat++] = us > 0xffffffffu ? 0xffffffffu : (unsigned)us;
}

static void sift(unsigned *a, int start, int end) {
    int root = start;
    while (2 * root + 1 <= end) {
        int child = 2 * root + 1, sw = root;
        if (a[sw] < a[child]) sw = child;
        if (child + 1 <= end && a[sw] < a[child + 1]) sw = child + 1;
        if (sw == root) return;
        unsigned t = a[root]; a[root] = a[sw]; a[sw] = t;
        root = sw;
    }
}

static void sort_samples(void) {
    for (int s = (nlat - 2) / 2; s >= 0; s--) sift(lat, s, nlat - 1);
    for (int e = nlat - 1; e > 0; e--) {
        unsigned t = lat[0]; lat[0] = lat[e]; lat[e] = t;
        sift(lat, 0, e - 1);
    }
}

static double pct(int p) {
    if (!nlat) return 0;
    int i = (int)((i64)nlat * p / 100);
    if (i >= nlat) i = nlat - 1;
    return lat[i] / 1000.0;
}

/* ------------------------------------------------------------------------------------ */

static sqlite3 *db;
static const char *dir;
static int seconds;
static int exclusive;
static int page_size = 4096;
static u64 rng = 0x9e3779b97f4a7c15ull;
static i64 rows; /* rows in t */

static u64 rnd(void) {
    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
    return rng;
}

#define PAYLOAD 200
static unsigned char payload[PAYLOAD];

static void fill_payload(void) {
    for (int i = 0; i < PAYLOAD; i += 8) {
        u64 r = rnd();
        for (int k = 0; k < 8 && i + k < PAYLOAD; k++) payload[i + k] = (unsigned char)(r >> (8 * k));
    }
}

static void say(const char *s) { bench_print(s); }

static int exec(const char *sql) {
    char *err = 0;
    int rc = sqlite3_exec(db, sql, 0, 0, &err);
    if (rc != SQLITE_OK) {
        char *m = sqlite3_mprintf("sqlite-bench: error %d in \"%s\": %s\n", rc, sql, err ? err : sqlite3_errmsg(db));
        say(m);
        sqlite3_free(m);
        sqlite3_free(err);
    }
    return rc;
}

static i64 one_int(const char *sql) {
    sqlite3_stmt *st;
    i64 v = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, 0) != SQLITE_OK) return -1;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

static char path[512];
static char journal_mode[16] = "wal";
static char sync_mode[16] = "full";

static int open_db(const char *journal, const char *sync, int cache_kib) {
    if (db) sqlite3_close(db);
    db = 0;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, "count") != SQLITE_OK) {
        say("sqlite-bench: cannot open the database\n");
        return -1;
    }
    /* Locking mode first: a VFS without shared memory (the native one) can open a WAL
     * database only when exclusive locking is set before SQLite first reads it. */
    char *s = sqlite3_mprintf("%sPRAGMA page_size=%d; PRAGMA cache_size=-%d; PRAGMA journal_mode=%s; PRAGMA synchronous=%s;",
                              exclusive ? "PRAGMA locking_mode=EXCLUSIVE; " : "", page_size, cache_kib, journal, sync);
    int rc = exec(s);
    sqlite3_free(s);
    sqlite3_snprintf(sizeof journal_mode, journal_mode, "%s", journal);
    sqlite3_snprintf(sizeof sync_mode, sync_mode, "%s", sync);
    return rc;
}

/* One case's window: counters at its start and its report at its end. */
static struct {
    const char *name;
    u64 t0;
    Counters c0;
    u64 wrote0, read0, syncs0, writes0, reads0;
} cur;

static void begin(const char *name) {
    cur.name = name;
    nlat = 0;
    char *m = sqlite3_mprintf("sqlite-bench: case %s start\n", name);
    say(m);
    sqlite3_free(m);
    counters(&cur.c0);
    cur.wrote0 = io.wrote; cur.read0 = io.read; cur.syncs0 = io.syncs; cur.writes0 = io.writes; cur.reads0 = io.reads;
    cur.t0 = bench_now_us();
}

/* ops: operations timed in lat[]; nbytes: logical bytes the case moved (rows' bytes). */
static void end(i64 ops, i64 nbytes, double extra_ms, const char *extra_name) {
    u64 t1 = bench_now_us();
    Counters c1;
    counters(&c1);
    double secs = (t1 - cur.t0) / 1e6;
    u64 vw = io.wrote - cur.wrote0, vr = io.read - cur.read0;
    u64 dw = (c1.dev_wrote - cur.c0.dev_wrote) + (c1.meta_wrote - cur.c0.meta_wrote);
    u64 cw = c1.casd_wrote - cur.c0.casd_wrote;
    u64 dr = c1.dev_read - cur.c0.dev_read;
    u64 cr = c1.casd_read - cur.c0.casd_read;
    sort_samples();
    char *m = sqlite3_mprintf(
        "sqlite-bench: {\"case\": \"%s\", \"journal\": \"%s\", \"sync\": \"%s\", \"exclusive\": %d, \"page\": %d, "
        "\"ops\": %lld, \"secs\": %.3f, \"ops/s\": %.1f, \"MB/s\": %.2f, "
        "\"p50_ms\": %.3f, \"p95_ms\": %.3f, \"p99_ms\": %.3f, \"max_ms\": %.3f, "
        "\"vfs_wrote\": %llu, \"vfs_writes\": %llu, \"vfs_read\": %llu, \"vfs_reads\": %llu, \"syncs\": %llu, "
        "\"casd_wrote\": %llu, \"casd_read\": %llu, \"dev_wrote\": %llu, \"dev_read\": %llu, \"chunks_new\": %llu, "
        "\"wr_amp\": %.2f, \"casd_amp\": %.2f%s%s%s%.3f}\n",
        cur.name, journal_mode, sync_mode, exclusive, page_size,
        ops, secs, secs > 0 ? ops / secs : 0.0, secs > 0 ? nbytes / secs / 1e6 : 0.0,
        pct(50), pct(95), pct(99), nlat ? lat[nlat - 1] / 1000.0 : 0.0,
        vw, io.writes - cur.writes0, vr, io.reads - cur.reads0, io.syncs - cur.syncs0,
        cw, cr, dw, dr, c1.chunks_new - cur.c0.chunks_new,
        vw ? (double)dw / vw : 0.0, vw ? (double)cw / vw : 0.0,
        extra_name ? ", \"" : "", extra_name ? extra_name : "", extra_name ? "\": " : ", \"x\": ", extra_ms);
    say(m);
    sqlite3_free(m);
    m = sqlite3_mprintf("sqlite-bench: case %s end\n", cur.name);
    say(m);
    sqlite3_free(m);
}

static int timeout(u64 t0) { return bench_now_us() - t0 > (u64)seconds * 1000000ull; }

/* insert: rows in transactions of 1000 (a bulk load); latency per transaction. */
static void case_insert(void) {
    begin("insert");
    sqlite3_stmt *st;
    sqlite3_prepare_v2(db, "INSERT INTO t(camera, ts, payload) VALUES (?, ?, ?)", -1, &st, 0);
    i64 n = 0;
    while (n < 100000 && !timeout(cur.t0)) {
        u64 a = bench_now_us();
        exec("BEGIN");
        for (int i = 0; i < 1000; i++) {
            fill_payload();
            sqlite3_bind_text(st, 1, "front_door", -1, SQLITE_STATIC);
            sqlite3_bind_int64(st, 2, (i64)(rows + n));
            sqlite3_bind_blob(st, 3, payload, PAYLOAD, SQLITE_STATIC);
            sqlite3_step(st);
            sqlite3_reset(st);
            n++;
        }
        exec("COMMIT");
        sample(bench_now_us() - a);
    }
    sqlite3_finalize(st);
    rows += n;
    end(n, n * (PAYLOAD + 24), 0, 0);
}

/* scan: the whole table read through a small cache (reads reach the VFS). */
static void case_scan(void) {
    open_db(journal_mode, sync_mode, 2048);
    i64 bytes = one_int("PRAGMA page_count") * page_size;
    begin("scan");
    i64 passes = 0;
    while (passes < 3 && !(passes && timeout(cur.t0))) {
        u64 a = bench_now_us();
        one_int("SELECT sum(length(payload)) FROM t");
        sample(bench_now_us() - a);
        passes++;
    }
    end(passes, passes * bytes, 0, 0);
}

/* pointread: lookups by key at random places, 2 MiB cache over a larger file. */
static void case_pointread(void) {
    open_db(journal_mode, sync_mode, 2048);
    begin("pointread");
    sqlite3_stmt *st;
    sqlite3_prepare_v2(db, "SELECT payload FROM t WHERE id = ?", -1, &st, 0);
    i64 n = 0;
    while (n < 200000 && !timeout(cur.t0)) {
        u64 a = bench_now_us();
        sqlite3_bind_int64(st, 1, (i64)(rnd() % (u64)rows) + 1);
        sqlite3_step(st);
        sqlite3_reset(st);
        sample(bench_now_us() - a);
        n++;
    }
    sqlite3_finalize(st);
    end(n, n * PAYLOAD, 0, 0);
}

/* update: small random writes, rows at random places, 50 per transaction, then the
 * checkpoint that moves them from the WAL into the database file (in the window). */
static void case_update(void) {
    open_db("wal", "full", 2048);
    begin("update");
    sqlite3_stmt *st;
    sqlite3_prepare_v2(db, "UPDATE t SET payload = ? WHERE id = ?", -1, &st, 0);
    i64 n = 0;
    while (n < 200000 && !timeout(cur.t0)) {
        u64 a = bench_now_us();
        exec("BEGIN");
        for (int i = 0; i < 50; i++) {
            fill_payload();
            sqlite3_bind_blob(st, 1, payload, PAYLOAD, SQLITE_STATIC);
            sqlite3_bind_int64(st, 2, (i64)(rnd() % (u64)rows) + 1);
            sqlite3_step(st);
            sqlite3_reset(st);
            n++;
        }
        exec("COMMIT");
        sample(bench_now_us() - a);
    }
    sqlite3_finalize(st);
    u64 c = bench_now_us();
    exec("PRAGMA wal_checkpoint(TRUNCATE)");
    double ckpt = (bench_now_us() - c) / 1000.0;
    end(n, n * PAYLOAD, ckpt, "checkpoint_ms");
}

/* commit: one small row per transaction under the given journal and synchronous modes
 * (fsync-heavy with full; Frigate runs wal + normal). */
static void case_commit(const char *name, const char *journal, const char *sync) {
    open_db(journal, sync, 2048);
    begin(name);
    sqlite3_stmt *st;
    sqlite3_prepare_v2(db, "INSERT INTO t(camera, ts, payload) VALUES (?, ?, ?)", -1, &st, 0);
    i64 n = 0;
    while (n < 20000 && !timeout(cur.t0)) {
        u64 a = bench_now_us();
        fill_payload();
        sqlite3_bind_text(st, 1, "front_door", -1, SQLITE_STATIC);
        sqlite3_bind_int64(st, 2, (i64)(rows + n));
        sqlite3_bind_blob(st, 3, payload, PAYLOAD, SQLITE_STATIC);
        sqlite3_step(st);
        sqlite3_reset(st);
        sample(bench_now_us() - a);
        n++;
    }
    sqlite3_finalize(st);
    rows += n;
    u64 c = bench_now_us();
    if (journal[0] == 'w') exec("PRAGMA wal_checkpoint(TRUNCATE)");
    double ckpt = (bench_now_us() - c) / 1000.0;
    end(n, n * (PAYLOAD + 24), ckpt, "checkpoint_ms");
}

static int has(const char *cases, const char *name) {
    if (!cases || !*cases) return 1;
    for (const char *p = cases; *p;) {
        const char *q = name;
        const char *s = p;
        while (*q && *s == *q) s++, q++;
        if (!*q && (*s == ',' || !*s)) return 1;
        while (*p && *p != ',') p++;
        if (*p) p++;
    }
    return 0;
}

static void remove_files(void) {
    static const char *suffix[] = {"", "-wal", "-shm", "-journal"};
    char p[600];
    for (int i = 0; i < 4; i++) {
        sqlite3_snprintf(sizeof p, p, "%s%s", path, suffix[i]);
        int there = 0;
        real_vfs->xAccess(real_vfs, p, SQLITE_ACCESS_EXISTS, &there);
        if (there) real_vfs->xDelete(real_vfs, p, 0);
    }
}

int bench_run(const char *d, int secs, const char *cases, int excl, int page) {
    dir = d;
    seconds = secs > 0 ? secs : 10;
    exclusive = excl;
    if (page) page_size = page;
    lat = sqlite3_malloc(MAX_SAMPLES * (int)sizeof(unsigned));
    if (sqlite3_initialize() != SQLITE_OK || !lat) {
        say("sqlite-bench: cannot initialize SQLite\n");
        return 1;
    }
    count_install();
    sqlite3_snprintf(sizeof path, path, "%s/bench.db", dir);
    char *m = sqlite3_mprintf("sqlite-bench: SQLite %s on VFS %s, %s, %d s per case, page %d%s\n", sqlite3_libversion(), real_vfs->zName, path,
                              seconds, page_size, exclusive ? ", exclusive locking" : "");
    say(m);
    sqlite3_free(m);
    remove_files();
    if (open_db("wal", "full", 2048)) return 1;
    exec("CREATE TABLE t(id INTEGER PRIMARY KEY, camera TEXT, ts INTEGER, payload BLOB)");
    rows = 0;
    case_insert(); /* always: the read and update cases need its rows */
    exec("PRAGMA wal_checkpoint(TRUNCATE)");
    if (has(cases, "scan")) case_scan();
    if (has(cases, "pointread")) case_pointread();
    if (has(cases, "update")) case_update();
    if (has(cases, "commit_wal")) case_commit("commit_wal", "wal", "full");
    if (has(cases, "commit_wal_normal")) case_commit("commit_wal_normal", "wal", "normal");
    if (has(cases, "commit_delete")) case_commit("commit_delete", "delete", "full");
    sqlite3_close(db);
    db = 0;
    remove_files();
    say("sqlite-bench: done\n");
    return 0;
}
