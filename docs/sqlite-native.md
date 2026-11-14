# Native SQLite on PrismOS

SQLite 3.46.0 runs natively: the amalgamation is linked into a Rust no_std program on
prism-rt, and its VFS goes straight to the store (casd). There is no linuxd and no libc
underneath. The same benchmark source runs as a static Linux binary under linuxd, so the
comparison measures only the layer under SQLite.

## Pieces

- `user/sqlite-bench/c/prism_vfs.c`: SQLite's OS layer (`SQLITE_OS_OTHER`). xRead, xWrite,
  xTruncate, xSync and xClose map onto store handles, and xDelete removes the alias and then
  the node. Locks are no-ops (one process). It has io methods version 1, so there is no
  shared-memory index. WAL therefore needs `PRAGMA locking_mode=EXCLUSIVE`, set before
  SQLite first reads the file; SQLite then keeps the WAL index in its own heap. It also
  holds the few libc functions the amalgamation needs (strlen, strcmp, strcspn, strspn,
  strchr, strrchr, memchr, fabs).
- `user/sqlite-bench/src/main.rs`: the store calls, the clock, and malloc, free and realloc
  on the Rust heap. Rust and C exchange only integers and pointers: Rust is soft-float, and
  the C is built with SSE, which works because the scheduler fxsave64s every user thread.
- `user/sqlite-bench/c/bench.c`: the workload, shared by both sides. A counting shim over
  the default VFS records the bytes SQLite writes, its writes and its syncs. casd's
  IO_STATS counters supply the device side (linuxd's /proc/prism-io under Linux).
- `tools/build_sqlite.py`: the build PC has no C compiler, so this builds with Debian gcc
  in the package build container (piper, container 127). It produces
  `out/sqlite/libsqlite-native.a` and the static Linux twin `out/sqlite/sqlite-bench`, with
  the same SQLite options for both (THREADSAFE=0, TEMP_STORE=3, no extensions).
- `tools/bench_sqlite.py`: boots local QEMU (WHPX) through
  `test_linux_loader.py --sqlite-bench` and prints the table.

```
python tools/build_sqlite.py
python tools/build_python_probe.py --sqlite-bench
cargo xtask build --release
python tools/bench_sqlite.py --seconds 10      # out/sqlite-bench/<commit>-local.json
```

## Cases

The page size is 4096. Rows are about 224 bytes, with a random 200-byte blob. The cache is
2 MiB over a 25 MB database. Each case stops at its time limit or its operation cap.

| case | what |
|---|---|
| insert | 100,000 rows in transactions of 1,000 (WAL, synchronous=FULL); latency per transaction |
| scan | `sum(length(payload))` over the table, three passes through a 2 MiB cache |
| pointread | primary-key lookups at random |
| update | small random writes: 50 random rows per transaction (WAL, FULL), then a TRUNCATE checkpoint |
| commit_wal | one row per transaction, WAL, FULL (one fsync per commit) |
| commit_wal_normal | the same with synchronous=NORMAL (Frigate's setting; fsync only at checkpoints) |
| commit_delete | one row per transaction, rollback journal, FULL (two or more fsyncs per commit) |

## Results (b06df95, local QEMU/WHPX, 10 s per case)

Write amplification (wr_amp) is device bytes written, data plus metadata, divided by the
bytes SQLite asked its VFS to write. The four sides are:

- **native**: the store VFS, with fsync calling casd's FSYNC.
- **native-nosync**: the store VFS with fsync a no-op.
- **linuxd**: the Linux twin with exclusive locking.
- **linuxd-normal**: the Linux twin with normal locking (what Frigate runs).

| case | native | native-nosync | linuxd | linuxd-normal |
|---|---|---|---|---|
| insert, rows/s | 131,000 | 151,000 | 38,200 | 37,300 |
| insert, ms per 1,000-row txn (p50 / p99) | 2.8 / 87 | 1.5 / 73 | 12.9 / 289 | 12.7 / 223 |
| insert, wr_amp | 2.00 | 1.13 | 1.04 | 1.13 |
| scan, MB/s | 286 | 284 | 38 | 37 |
| pointread, lookups/s | 79,200 | 77,000 | 4,950 | 4,700 |
| pointread, ms (p50 / p99) | 0.012 / 0.039 | 0.012 / 0.036 | 0.196 / 0.36 | 0.208 / 0.37 |
| update, rows/s | 3,760 | 4,480 | 1,440 | 1,410 |
| update, ms per 50-row txn (p50 / p99) | 3.0 / 150 | 1.6 / 151 | 15.8 / 361 | 16.4 / 237 |
| update, wr_amp | 4.12 | 3.24 | 3.24 | 3.15 |
| commit_wal, commits/s | 1,910 | 7,560 | 2,050 | 2,060 |
| commit_wal, ms (p50 / p99) | 0.46 / 0.75 | 0.03 / 0.74 | 0.35 / 1.6 | 0.37 / 1.5 |
| commit_wal, wr_amp | 3.24 | 0.82 | 0.85 | 0.78 |
| commit_wal_normal, commits/s | 12,980 | 7,820 | 2,660 | 2,400 |
| commit_delete, commits/s | 529 | 11,640 | 848 | 259 |
| commit_delete, wr_amp | 3.12 | 0.30 | 0.27 | 2.20 |

Reads are warm, because they hit casd's chunk cache (device reads are about 0). An
amplification below 1 means the WAL's frames were rewritten in place between two casd
commits, so only the last version reached the device.

The full rows, including vfs and casd bytes and checkpoint times, are in
`out/sqlite-bench/b06df95-local.json` in the sqlite-native worktree.

### Before 16 KiB pages (b06df95^ casfs)

| case | side | wr_amp before | wr_amp after |
|---|---|---|---|
| update | native | 4.08 | 4.12 |
| update | linuxd | 3.04 | 3.24 |
| commit_wal | linuxd | 0.88 | 0.85 |

These are the same within noise. SQLite's random writes do not reach the 32x of bench_io's
randwrite, because WAL turns them into appends plus checkpoints. A checkpoint writes up to
1,000 pages (4 MB) at once and touches most of the 25 MB file's content-defined chunks in
one commit. That also means the file probably never meets b06df95's "at most 64 KiB changed
per commit" rule for moving to pages. This is inferred from the unchanged amplification; I
did not check the node's chunk_avg.

## What the numbers say

1. **linuxd's fsync does not make anything durable.** `SYS_FSYNC` and `SYS_FDATASYNC` on a
   store file only flush mapped-file overlays (`filemap::flush_inode`). They never send
   casd FSYNC, so a committed SQLite transaction becomes durable when casd next commits on
   its own: after 250 ms quiet, at 5 s age, or under 32 MB pressure. casd commits whole
   generations atomically, so a crash loses the last few seconds but never tears the
   database. The effect is like `synchronous=OFF` on a filesystem that keeps write order.
   native-nosync reproduces this behaviour, and its amplification matches linuxd's in
   every case. The native side's higher amplification therefore comes entirely from real
   fsyncs: each one persists the intent log, so the data is written twice (log, then
   chunks).
2. **The layer under SQLite costs about 15x per page access.** For page reads served from
   casd's cache, a native lookup takes 12 µs and a lookup under linuxd takes 196 µs. Both
   sides read a 4 KiB page with one frame request to casd. The difference is the Linux
   syscall's trip through linuxd (trap, request to linuxd, deferred store operation, copy
   into the Linux process), which costs about 180 µs under WHPX. IPIs and wakeups cost
   more under WHPX than under KVM, so the ratio on hardware is probably smaller. Writes
   show the same overhead: a 1,000-row transaction takes 2.8 ms natively and 12.9 ms under
   linuxd.
3. **With equal durability, native wins everywhere.** Commits are 3.5x faster (7,560 vs
   2,050 per second) and inserts 4x. With real fsync, a native WAL commit (0.46 ms) is
   about as fast as linuxd's fake one (0.35 ms).

## Would it pay off for Frigate?

Not as a replacement for Frigate's own SQLite, at least not now:

- Frigate's database load is small: a few event and recording rows per second for five
  cameras, plus API reads. linuxd already sustains about 2,000 commits/s and 5,000 random
  lookups/s, two to three orders of magnitude more. The database is not where Frigate's
  CPU goes; linuxd's 1.6 CPUs in the Docker comparison are video and IPC.
- Frigate calls SQLite in-process, from Python's `sqlite3` module through peewee, across
  several processes in WAL mode. A native SQLite could reach it only through a native
  database service with a shim libsqlite3.so that forwards calls. Every query would then
  be an IPC round trip from the Linux process, which is the cost the native version
  avoids. Multi-process WAL natively would also need xShmMap on shared frames and real
  locks.

Where it would plug in and pay off:

- **PrismOS's own services.** Anything native that wants a query engine on the store
  (casd's own indexes excepted) could link `libsqlite-native.a` and get 15x cheaper page
  access than a Linux program. Examples are procd history, webd, the UI's event views, and
  a native Frigate-like recorder index.
- **For Frigate itself, linuxd changes help directly:**
  - Make fsync real, or deliberately document it as relaxed. This is a durability and
    correctness decision for Josh. With `synchronous=NORMAL`, Frigate fsyncs only at
    checkpoints, so a real fsync would cost little.
  - Shorten the store pread/pwrite path for small calls.
  - Let SQLite read through `PRAGMA mmap_size`, because linuxd already maps store files.

## Limits of this run

- Local QEMU only, one session, 10 s per case. Numbers drift between sessions, so compare
  within this table.
- Native runs a single process with exclusive locking. The linuxd-normal column is the
  only one with Frigate's multi-process locking.
- Reads are warm in casd's chunk cache. A cold-cache comparison would need a reboot
  between populating and reading.
