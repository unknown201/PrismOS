# Native read-write ZFS (`prism-zfs`)

Status: 2026-11-21. Written as the plan before any of the write path existed; most of it
is now built and judged by real OpenZFS on test pools (Section 11 says what, what
OpenZFS taught us on the way, and what is still missing). Where the plan and Section 11
differ, Section 11 is what the code does. Nothing has been written to a real pool.

## Goal and limits

PrismOS reads **and writes** an existing OpenZFS pool in place, with its own code (as
`prism-smb` speaks SMB with its own code), and the pool stays a pool that Linux/OpenZFS
imports, scrubs and writes afterwards with nothing to repair.

The target is the host's `cloud-store`, and its shape sets the scope:

| Fact (read from the host, 2026-11-21) | Consequence |
|---|---|
| Two single-disk top-level vdevs, ashift 12, no mirror/raidz/log/cache/special | One allocator per vdev; a DVA is an offset on one disk |
| OpenZFS 2.3.4, pool version 5000, file system version 5 | System attributes, feature flags |
| lz4, recordsize 128K, checksum on (fletcher4), copies 1, `redundant_metadata=all` | lz4 compressor; 1 copy of data, 2 of dataset metadata, 3 of pool metadata |
| No encryption, no dedup, `dnodesize=legacy`, no snapshots, no checkpoint | 512-byte dnodes; frees take effect at once; anything else is refused |
| `xattr=on`, `acltype=posix`, case sensitive, no normalization | Trivial ACLs from the mode; plain ZAP hashing |
| 47.3 T, 6 % full, 27 % fragmented | Metaslabs are loaded one at a time, never all |

The rule of the reader carries over: **a pool outside the scope is refused with a reason,
never guessed at.** For a writer the refusal happens before the first byte is written.

### Safety gates (not negotiable in this work)

1. `cloud-store` is the only copy of the data. Development and tests write only to
   file-backed pools made by real OpenZFS. Reading the real pool (over ssh) is allowed.
2. The write path needs a transport that can write (`DisksMut`). The mount service gets a
   `Disks` (read only) and cannot construct a writer. blkd keeps its rule (it writes only
   PrismOS and blank disks) until Josh lifts it for a named disk.
3. The first write to the real pool needs Josh's typed approval, after the verification
   record of Section 8 is complete and the data concerned has a second copy.

## 1. What a write is in ZFS

Nothing is overwritten. A change makes new blocks in free space, and then the pointers to
them, up to the root: data block → indirect blocks → the file's dnode (in a dnode block of
the dataset's meta dnode) → the dataset's object-set block → the dataset record in the
pool's meta object set (MOS) → the MOS's own blocks → the MOS object-set block → the
**uberblock**. Until the uberblock is written the pool is exactly the old pool: everything
new sits in space the old tree calls free. Writing the uberblock is the commit.

A commit is a **transaction group** (txg), numbered. Our writer has one open txg at a time:

```
open txg N   changes collect in memory (dirty blocks, pending allocations and frees)
commit N     1. write every dirty data block (may already have happened, see below)
             2. write dataset metadata bottom-up, then update the MOS in memory
             3. log N's allocations and frees to the space maps (this changes the MOS;
                repeat until nothing changes, Section 3)
             4. write the MOS bottom-up; flush the disks
             5. write uberblock N to labels 0 and 2 of every disk; flush
             6. write uberblock N to labels 1 and 3; flush
```

File data blocks can go to disk as soon as they are full (they are unreferenced until
step 5), so a commit holds only metadata in memory. `fsync` is "commit the open txg".
A crash before step 5 leaves txg N-1; during 5 or 6 leaves N-1 or N (an uberblock has its
own checksum, a torn one is ignored by every reader); after 6, N.

## 2. Blocks: checksums, compression, pointers

* **Checksum**: fletcher4 of the stored (physical) bytes for every block we write, as the
  pool's `checksum=on` means. Labels and uberblocks use SHA-256 with the checksum embedded
  in the block's tail (`zio_eck_t`), salted with the block's offset on the disk. We verify
  SHA-256-checksummed blocks on read too (a dataset could have `checksum=sha256`).
* **Compression**: an lz4 compressor (raw block, 4-byte big-endian length prefix, as ZFS
  stores it). A block is stored compressed only if that saves at least one 4K sector
  (OpenZFS wants 12.5 %; either is valid, the pointer says what was done); all-zero blocks
  become holes. Any decompressor reads any valid lz4 stream, so ours need not match
  OpenZFS's byte for byte.
* **Block pointer** encoder: DVAs (vdev, offset, allocated size), sizes, compression,
  checksum kind, object type, level, birth txg (physical = logical), fill count, checksum.
  Holes carry a birth txg (`hole_birth` is active) so incremental send still works.
  Embedded pointers (`embedded_data`) are read; writing them is optional and comes last.
* **Copies** (ditto blocks): 3 for the MOS, 2 for dataset metadata, 1 for file data,
  on different vdevs where there are two. On a stripe with no redundancy this is the only
  protection metadata has; we keep it.
* **Gang blocks** (a block split because no free run is long enough) are read (to do in
  the reader) and never written: with 94 % free we fail the allocation instead.

## 3. Free space: metaslabs and space maps

Each vdev's space is cut into metaslabs (`1 << ms_shift` bytes). The MOS holds, per vdev,
an array of space-map object numbers (one per metaslab; 0 = never used). A space map is a
log of ALLOC and FREE runs; replaying it gives the metaslab's free ranges.

Read side (needed before any write):

* space map entries, one-word and two-word (`spacemap_v2` is active), debug entries skipped;
* the header in the bonus (`length`, `alloc`, and the 32-bucket histogram, since
  `spacemap_histogram` is active);
* **`log_spacemap` is active**: recent changes of *all* metaslabs sit in per-txg log space
  maps (MOS directory `com.delphix:log_spacemap_zap`), and each metaslab records the txg
  up to which its own map is complete (`ms_unflushed_txg`, in the vdev's top-level ZAP).
  A metaslab's true state = its map + the log entries newer than its unflushed txg.

Write side:

* An in-memory range set per loaded metaslab; first-fit inside a metaslab, metaslabs taken
  in order of most free space among those already in use (we do not spread thin over the
  untouched ones; that also keeps fragmentation from growing).
* Space freed in txg N is not allocated again before N+2 (OpenZFS's deferral, which keeps
  the last uberblocks usable for a rewind import).
* At commit, each metaslab touched gets N's runs appended to its own space map, its header
  and histogram updated, and its unflushed txg set to N: in OpenZFS's terms we *flush*
  every metaslab we touch, so we never write a log space map. Before a metaslab's first
  use we fold in the outstanding log entries for it (that is what a flush is). Old log
  maps are left for OpenZFS to retire. A metaslab with no map gets a new map object.
* The loop in step 3: appending to space maps dirties MOS blocks, whose new copies need
  allocations, which must be logged too. Nothing is on disk yet, so we iterate in memory:
  a MOS block written twice in one txg keeps its place if its stored size is unchanged;
  after a few rounds MOS blocks are stored uncompressed (sizes stop moving), which is
  also how OpenZFS makes its sync passes converge.
* Frees must respect: **block cloning** (`block_cloning` is active: a block with a
  reference count in the block reference table is un-referenced, not freed), snapshots
  (a block born before the newest snapshot goes to the dataset's deadlist, not to free
  space; `cloud-store` has none, v1 refuses to free such a block), and dedup (refused).

## 4. Objects: dnodes, ZAP, the POSIX layer

**Dnodes.** Allocate a free 512-byte slot in the dataset's meta dnode (new dnode blocks
are 16K, zero-filled); maintain `maxblkid`, levels (the tree grows a level when a file
outgrows it), `used` bytes, the block size rule (a file of at most one record has one
block of its size rounded up to 512; larger files use 128K blocks), and fill counts.
Freeing an object frees its blocks and zeroes its slot.

**ZAP** (directories and every table in the MOS):

* micro ZAP: add, remove, grow the block up to 128K, then convert to a fat ZAP;
* fat ZAP: ZFS's hash (CRC-64 with the object's salt, 28 bits used), leaf lookup, insert,
  remove, leaf split, growth of the pointer table (embedded, then in blocks);
* the reader gets hashed lookup at the same time (today it scans).

**POSIX layer** (file system version 5, system attributes):

* create/write/truncate/unlink for files; mkdir/rmdir; rename; symlink (later);
* attributes in the bonus area using a layout the dataset already registered (new layouts
  are registered when none fits); size, times, generation = txg, links, parent;
* the trivial ACL that OpenZFS derives from the mode, byte for byte (checked against
  files made by OpenZFS, Section 8);
* a directory's size (entries + 2) and link count; the parent's times;
* removal frees the object in the same txg (the unlinked set is only read: a non-empty
  one left by Linux is left for Linux).
* Extended attributes stored in directories are read later, not written in v1.

**Accounting**, all of it, or `zfs list`/quotas lie and debug builds of OpenZFS assert:

* dnode `used`; dataset `referenced`, `compressed`, `uncompressed`, `unique`;
* every parent dataset directory's `used` (and its breakdown), up to the root;
* MOS blocks to the `$MOS` directory;
* per-user, per-group and per-project space and object counts
  (`userobj_accounting`, `project_quota` are active), in the dataset's three accounting
  objects;
* quotas and reservations are honoured: a write that would exceed one is refused.

## 5. Intent log (ZIL)

OpenZFS logs synchronous writes per dataset in a chain of blocks and replays it at mount
after a crash. Those blocks are in space the space maps may call free.

* v1: **a pool whose datasets have un-replayed log blocks is refused for writing** (it can
  still be read). A pool that Linux exported cleanly has none.
* We never write a ZIL. Our `fsync` commits the txg; the header stays empty, which is
  valid.
* Later: claim the chain at open (so its blocks are not allocated) and replay the common
  records (create, write, truncate, remove, rename, setattr), as OpenZFS's mount does.

## 6. Uberblock and labels

Each disk has four labels (two at the start, two at the end), each with a ring of
uberblock slots (32 of 4K at ashift 12). Uberblock N goes to slot `N mod 32` of all four
labels of every disk: the previous uberblock with a new txg, timestamp and root pointer,
its SHA-256 in the slot's tail.

The label's name/value list (pool config, state, host name) changes only when the
configuration or the import state does. Phase 1 does not rewrite it: the pool stays
"exported" on disk while PrismOS has it, so Linux imports it without `-f` whatever
happened. That is acceptable only because one machine owns the disks; marking the pool
active with our host id while open, and exported on close (which needs the XDR encoder
and the same label write order as OpenZFS), is a later phase, before both systems could
ever see the disks at once. Until then **we open for writing only a pool whose labels say
exported** (not one Linux crashed with, or has imported).

## 7. Feature flags

Read from `cloud-store`'s MOS (`features_for_read`, `features_for_write`, with reference
counts). A feature that is *active* (count > 0) must be understood; *enabled* ones need
nothing as long as we never activate them. We never enable or activate a feature.

| Active on `cloud-store` | What the writer must do |
|---|---|
| `lz4_compress`, `embedded_data`, `hole_birth`, `extensible_dataset`, `vdev_zaps_v2`, `enabled_txg` | Formats, handled in Sections 2 to 4; no counts change |
| `spacemap_histogram`, `spacemap_v2` | Maintain histograms; two-word entries (Section 3) |
| `log_spacemap` | Read logs, flush what we touch, write none (Section 3) |
| `block_cloning` | Consult the reference table on every free (Section 3) |
| `userobj_accounting`, `project_quota` | Maintain the accounting objects (Section 4) |
| `empty_bpobj` | Only when we touch block-pointer lists (deadlists); v1 does not |
| `zilsaxattr` | A ZIL record kind; nothing while we refuse pools with logs |
| `head_errlog` | Error-log format; we do not write the error log |

Enabled but not active (stay untouched): `async_destroy`, `bookmarks`, `large_blocks`,
`large_dnode`, `encryption`, `device_removal`, `zpool_checkpoint`, `allocation_classes`,
`zstd_compress`, `livelist`, `raidz_expansion`, `fast_dedup`, `longname`,
`large_microzap`, the checksum features, and the rest.

Opening for write fails, naming the cause, when: a feature we do not know is active for
write; a vdev is not a single disk (or is being removed); a checkpoint exists; a scrub or
resilver is in progress; a dataset is encrypted; the labels do not say exported; any
dataset has log blocks to replay. Per dataset, a write is refused where it would need what
v1 lacks (a snapshot holds the block, dedup, a block size above 128K, a large dnode).

## 8. Tests and the verification record

Everything is sans-I/O, so all of it runs on the build machine against image files.

1. **Unit tests** per codec: lz4 round trips (and our output through a second
   decompressor), block pointers, space-map entries, ZAP hash against known values, the
   uberblock checksum, the ACL from a mode.
2. **Our own checker** (`check`, a small `zdb -b`): walk every block from the uberblock,
   verify checksums, and compare the set of referenced blocks with the space maps (nothing
   leaked, nothing allocated twice, nothing referenced in free space), plus the
   accounting sums. It runs after every commit in every test, and it is a deliverable of
   its own: it can run read-only against the real pool.
3. **Real OpenZFS as the judge.** A small Linux VM (QEMU on the build PC, Alpine with the
   ZFS module) creates pools as image files with `cloud-store`'s exact properties and
   feature set (two vdevs, ashift 12, lz4, posix ACLs), fills them, exports them. For each
   scenario: our writer changes the image; the VM then runs `zpool import`,
   `zpool scrub` (0 errors), `zdb -bcc` (no leaks, checksums good), `zdb -dddd` on what we
   touched, compares every file's SHA-256 and `stat` with what we meant to write, then
   **writes to the pool itself** (so OpenZFS extends our space maps, directories and
   accounting) and scrubs again. Then our reader and checker read OpenZFS's result back.
4. **Differential tests**: the same operation by OpenZFS and by us on copies of one
   image; the logical results (attributes, ACL bytes, directory entries, `zfs list`
   numbers, user accounting) must be equal.
5. **Crash tests**: a transport that stops after the k-th write (and one that tears the
   last write), for every k of a commit; the image must import at the old or the new txg
   and pass 2 and 3.
6. **Soak**: long random sequences of operations alternating between our writer and
   OpenZFS, checked at every hand-over; pools near full; fragmented pools; metaslabs with
   outstanding log space maps (an image taken from a Linux that was killed, not exported).
7. **The real pool, read-only**: our open-for-write checks, metaslab loading and the
   checker run against `cloud-store` with a transport that cannot write; a commit is
   planned in memory and thrown away. This must pass before gate 3 is even asked.

The verification record for gate 3 is the log of 3 to 7 on the final code, kept in the
repo.

## 9. Order of work (milestones)

1. This document.
2. **Read path complete** for writing: SHA-256 verification, space maps and log space
   maps, feature tables, ZIL headers, hashed ZAP lookup, gang blocks, the checker (read
   half).
3. **Allocator**: metaslab loading, allocation, the space-map writer; checked by the
   checker and by `zdb -m`/`zdb -b` after a commit that changes nothing else.
4. **TXG commit**: dirty-block tree for the MOS, the convergence loop, uberblock write
   order; first image changed by us and imported by OpenZFS (an "empty" txg).
5. **File create and write**: dnode allocation, block trees, attributes, ACL, accounting,
   micro-ZAP insert.
6. **Directory operations**: mkdir, unlink, rmdir, rename, truncate, fat ZAP.
7. **Import-verified by OpenZFS**: scenarios 3 to 6 green; then 7.
8. Later, each with its own go: label state (active/exported), ZIL claim and replay,
   deadlists (datasets with snapshots), the PrismOS mount service using the writer.

## 10. State on 2026-11-21 (branch `zfs-rw`)

### Built, and how it is judged

`crates/prism-zfs` now has, beside the reader: `txg` (objects changed in memory and
written copy-on-write, object sets, the commit), `allocator`, `spacemap`/`space`,
`fatzap`, `zpl` (the file layer), `zil` (only: is a log empty), `check` (the checker).

| Piece | State |
|---|---|
| Commit (new blocks in free space, 3/2/1 copies, lz4, fletcher4, uberblock to both label pairs with flushes between) | built |
| Space: allocation, deferred reuse, log space maps written and tended | built |
| Files: create, write, overwrite, sparse writes, truncate, remove, rename | built |
| Symbolic links, hard links; mode, owner, group and times (`set_attributes`) | built |
| Extended attributes kept with the system attributes (`xattr=sa`): in the dnode while they fit, in a spill block otherwise | built |
| New attribute layouts (the first file, folder or link of a dataset; the first extended attribute) | built |
| Folders: mkdir, rmdir, micro ZAP growth, conversion to a fat ZAP, fat insert/remove with leaf splits | built |
| Accounting: per object, dataset, dataset directory (with parents), user, group, project | built, exact |
| Readiness report (`pool ... ready`): every reason a pool or dataset would be refused | built |
| A pool whose machine stopped (`Writer::open_crashed`): the intent logs are read and replayed (create, mkdir, symlink, remove, rmdir, link, rename, write, truncate, setattr), then emptied | built |
| Blocks shared by reflink copies: counted by the checker, let go of correctly | built |
| File contents written as they arrive (bounded memory for large files) | built |
| The labels say who has the pool: ours (host id 50726973, "prismos") from `Writer::open` on, exported by `Writer::export`; OpenZFS refuses a pool we hold unless forced | built |

Three judges, all runnable by one command each:

* **OpenZFS itself** (`python tools/test_zfs_rw.py`; an Alpine VM made by
  `tools/zfs_vm.py`, with OpenZFS 2.4.4 or, `PRISM_ZFS_VM=2.3`, 2.3.9: the closest
  packaged release to the host's 2.3.4). Two pools to start from, both created with
  exactly `cloud-store`'s features: a small fresh one, and (`--base aged`) one that
  OpenZFS 2.3 has used: forty rounds of files made, overwritten, cut and removed, and
  667 blocks shared by reflink copies, some three ways. Thirteen scenarios; the ten short
  ones pass on both pools under both versions. `held` leaves a pool marked as ours and
  requires `zpool import` to refuse it as in use by another system. `replay` takes a pool
  stopped dead with some 300 records only in its intent log (`zfs-crashed.sh`), has us
  replay it, has OpenZFS replay a copy, and requires the two results to be the same in
  every name, kind, size, mode, owner, link count, file content and link target. For each, `zdb -bcc` before import (no leaks, no reference-count mismatch),
  import, the expected files by SHA-256 and attributes, the untouched files' hashes,
  per-user object counts against the files that exist, scrub, then OpenZFS writes on top
  (new files, folders, removals), scrubs again, exports, and `zdb -bcc` once more. One
  scenario is the pool left by 3000 random operations, every file checked by hash.
  (`zdb -bcc` itself crashes about one run in eight on a pool with shared blocks that
  only OpenZFS ever wrote, in both versions; the harness repeats a run that dies.)
* **Our checker** (`check`, also `pool ... check data`): every block reachable from the
  uberblock against the space maps and log space maps; every checksum; and the space
  each dnode, dataset record, dataset directory and accounting table claims, recomputed
  from the blocks and files. On the pool OpenZFS made, every one of these numbers
  agrees, which is what makes them rules we can hold our own pools to.
* **Host tests** (`cargo test -p prism-zfs`; writes go to memory over the OpenZFS-made
  images): a commit cut at each of its 79 writes, under four models of what the write
  cache kept (all, nothing, every other write, the failing write half done), always
  leaves the old pool or the new one, sound, and writable again; 400 random operations
  (every kind built, extended attributes and changes of owner included) with the checker
  and a comparison of every file and its extended attributes after every commit; 150
  commits keep the number of log space maps bounded; a 150 MiB file written in one
  transaction group never holds more than 24 MiB in memory. `PRISM_ZFS_BASE=aged` runs
  them all on the aged pool.

### What OpenZFS taught us (where the plan above was wrong or silent)

* **Log space maps cannot be avoided** (Section 3 planned to). OpenZFS requires a log
  for every transaction group that a metaslab names as the one its own map is complete
  up to; a pool without it does not import. So we do what OpenZFS does: each commit
  writes one log space map with the group's allocations and frees, folds the logs'
  entries for the longest-waiting metaslab into that metaslab's own map, and removes the
  logs older than every metaslab's mark. A cleanly exported pool still has one log.
* Every space map object counts in feature `spacemap_histogram`'s reference count.
* A dataset's intent log header usually still names one allocated block after a clean
  unmount, under a fresh salt so that it does not verify: the log is empty. (Section 5's
  "a hole" would have refused every pool.) We read that block to tell.
* Every dataset descends from the pool's origin snapshot (transaction group 1): "has a
  previous snapshot" is the normal case; what matters is whether a block is older than
  the newest real snapshot.
* Holes carry no byte-order mark; pointers that embed their data must be written back
  bit for bit (folders and tiny files have them everywhere).
* A file of one block that is not a full record must end within that block: OpenZFS
  panics on reading past it. Extending a file grows the block.
* Accounting rules: "uncompressed" counts metadata at its stored size and embedded
  data at its logical size; each object charges its owner 512 bytes for its dnode on
  top of its blocks (and both move with the owner); the intent log's block is charged
  to nobody.
* Extended attributes are one attribute: a packed name/value list of byte arrays. Ours
  is byte for byte OpenZFS's. Beyond the dnode's room it goes alone into a spill block,
  under a layout of its own, and the dnode's room shrinks by the spill pointer.
* New files made by OpenZFS get an ACL derived from the mode *before* the umask;
  ours get the one `chmod` to the final mode would give (also a state OpenZFS produces).
* Fat ZAP blocks of folders are 16K; a micro ZAP grows by 512 bytes up to 128K first.
* A label's configuration is the same XDR name/value list as everywhere, with a SHA-256
  in the tail of its 112K, salted with its place on the disk. What `zpool import`
  refuses on is the labels' state and host id; the host *name* it prints comes from the
  pool's configuration object, which we do not rewrite (so it names the last OpenZFS
  host next to our id: cosmetic).
* The intent log holds what was fsync'ed, not what was done: a change to a file nobody
  synced is simply absent, and OpenZFS's own replay gives a new file the mode its
  record has (before the umask: 666), not the mode it had while the machine ran. We
  give what OpenZFS's replay gives. A log's blocks may or may not be allocated in the
  space maps (they were allocated in transaction groups that may never have reached the
  disk): replay keeps the free ones from being handed out and frees the others at the
  end. A setattr record's mask uses Linux's attribute bits (zdb prints it with other
  names).
* Blocks shared by reflink copies (`cp` makes them by default on OpenZFS 2.3): the
  per-vdev table maps a block's offset to its references *beyond the first*; its totals
  count shared blocks (not references), their bytes, and the bytes saved (a block's
  bytes per extra reference). Letting go of a shared block takes one reference off;
  only a block without an entry is freed. The entry's value is stored as eight single
  bytes, in the writing machine's byte order.

### Not built yet (each is refused with its reason, not approximated)

* Intent log records of the rarer kinds (access lists, extended attributes, reflink
  copies, exchanges, case-insensitive names, freeing a range inside a file), logs of
  volumes, and a log that an interrupted OpenZFS import had begun to claim: any of
  these fails the whole replay and the pool is left as it is, for OpenZFS. A pool that
  was not exported is opened only on the caller's word that no other system has it
  (`open_crashed`); `open` still refuses it.
* Freeing a block that a snapshot holds (deadlists). Letting go of the *last* shared
  block of a vdev (OpenZFS then removes that vdev's table). Making reflink copies.
* Modes that need deny ACL entries; access lists set by hand, and POSIX ACLs (they are
  extended attributes that must follow the mode, so changing the mode of a file that has
  extended attributes is refused); extended attributes kept as files in a hidden folder
  (the older `xattr=dir` form: neither read nor written; a file that has them is not
  given new ones); other attributes than extended ones in a spill block; owners from
  another identity domain; device nodes, fifos and sockets; project inheritance.
* Growing a fat ZAP's pointer table (folders beyond roughly a hundred thousand entries),
  gang blocks, quotas and reservations (datasets with either are refused), zvols.
* Pools without `log_spacemap` (the direct path exists in code, with no test pool yet).
* Bounded memory for a transaction group of very many small changes (file contents are
  written as they arrive; changed metadata blocks stay in memory until the commit, so
  callers commit every so often).
* The mount service for writing, and blkd writing to a foreign disk: neither is started,
  on purpose (gates 2 and 3).

### What `cloud-store`'s files are made of (read-only survey, 2026-11-28)

`pool ... survey skydrive <first object> <count>` over five stretches of the dataset's
2.98 million object numbers (about 4,700 live objects; reading only): every file and
folder uses the one plain attribute layout (with a project id of 0); none has extended
attributes of either form, a spill block, an access list other than the plain one, a
mode that needs deny entries, several names, or blocks above 128K; no symbolic links, no
gang blocks; checksums are fletcher4 and blocks are lz4 or stored as they are; the
largest folder seen has 430 entries. A sample, not a census, but it says that what the
writer still refuses is not what this pool is made of.

On the build machine (release build, image files) the writer puts a 400 MiB file on the
aged pool in 1.3 s and 20,000 small files in 0.4 s; both pools check sound afterwards.

### What a first real write would need, in order

1. The record of Section 8's item 7: `pool ... ready` and `check` against `cloud-store`
   exported (today the report says: not exported; `skydrive` has an intent log to
   replay; both are what a pool imported by Linux looks like).
2. A current second copy of the data concerned (the copy to sdb).
3. Done: every scenario on a pool aged by OpenZFS 2.3.9 (shared blocks,
   fragmentation), judged by 2.3.9 and 2.4.4 in the VM; and, with Josh's yes of
   2026-11-28, by the Proxmox host's own OpenZFS **2.3.4-pve1**
   (`PRISM_ZFS_HOST="ssh ..." python tools/test_zfs_rw.py`: the images are copied to
   `/root/prism-zfs-test`, attached as loop devices, imported from them alone under an
   alternate root in that folder, judged, exported, and everything is removed): the
   twelve short scenarios on the fresh pool and four on the aged one pass. The real
   pool's geometry, 2026-11-29: `PRISM_ZFS_BASE=big` is the base fixture on two sparse
   1.8 TiB images (`tools/sparse_image.py`; 116 metaslabs of 16 GiB a disk, as
   `cloud-store`), and the eleven short scenarios that start from a clean pool pass on
   it under OpenZFS 2.4.4 (the host soak test does not run there: it holds the images
   in memory). Not done: the real pool's fill (3 TB in millions of files, allocations
   far into the disks), which no test image here has.
4. Josh's typed approval, for a named dataset and operation.

## 11. The writer in the mount service (built on branch `zfs-rw-mount`, test pools only)

**State, 2026-11-29.** With Josh's yes of 2026-11-28 to the rule below, this section is
built on branch `zfs-rw-mount` (`zfs-rw` joined with the mount service's `zfs-mount-5`
and with master as of 2026-11-28; not merged to master, deployed nowhere, never run
against a real disk):

- The block service has a write list, empty by default. Init alone adds to it
  (`blk::FOREIGN_ALLOW`), from the pool GUIDs the host names in fw_cfg
  `opt/prism/zfs-writable`; the block service reads the disk's label itself and lists
  the disk only if its checksum holds and it names that pool. `FOREIGN_WRITE_FRAME` and
  `FOREIGN_FLUSH` are refused for any disk not listed and for any caller without
  `PART_FOREIGN_WRITE`, which init gives the share service only when something was
  listed. A real machine has no way to set the list yet (fw_cfg is a VM's word); that
  is deliberate until a first real write is approved.
- The share service opens a listed pool with `txg::Writer` when the share is declared
  `rw`, and falls back to the read-only mount (saying why) when the writer refuses the
  pool. Create, write, truncate, remove, mkdir, rmdir and rename are served. Changes
  are committed as OpenZFS commits its transaction groups: within five seconds (a timer
  thread's `share::TICK`), at once on a FLUSH (fsync), and every 64 MiB written. (A
  commit per file made and closed was 140 ms a file: 3000 small files took 7 minutes,
  now 22 s.) What is younger than five seconds and was not flushed can be lost to a
  power cut, never the pool's consistency. STATFS's figures are taken again at each
  commit.
- One dataset of a pool is written at a time; its other datasets can be mounted beside
  it for reading (nothing a writer does to one dataset frees a block of another).
- Before the machine restarts or turns off (console or power button), init sends
  `share::QUIESCE`: the share service commits and exports every pool it writes, and
  OpenZFS then imports it without being forced.
- `tools/test_zfs_mount_rw.py [cut] [off] [load]`: a PrismOS VM with copies of the test
  pool as USB disks copies, renames, cuts and removes files from a Linux program
  through the share, reads them back, sees the free space follow, and reads (and is
  refused a write to) the pool's second dataset. `cut`: the VM is stopped dead; OpenZFS
  2.4.4 refuses the pool as in use by another system, imports it when forced, finds
  every file with the right contents, owner and mode, scrubs clean, writes on top, and
  `zdb -bcc` finds no leak. `off`: `svc poweroff`; OpenZFS imports the pool unforced,
  and the same. `load`: a folder of 3000 files copied, 120 MiB that cannot be
  compressed, and the VM stopped dead in the middle of another such write; the same
  judgement, with the copied folder identical to its source.
  `tools/test_zfs_mount.py` (no word from the host) still sees writes refused and the
  disks byte-identical.
- Found on the way: the share service read a request's words after asking the block
  service for blocks, when the message buffer already held the block service's answer
  (an open could fail as "not a directory", a listing could start at the wrong entry;
  the read-only mount had the same fault on a cold lookup). Fixed here.
- The write list on a real machine. As a guest (today's VMs, and the single-guest
  setup while Proxmox is under it) the owner's word is the VM's own configuration:
  `args: -fw_cfg name=opt/prism/zfs-writable,string=<pool GUID>`, the way the pool key
  and the share credentials arrive. On bare metal init has no host to ask (`fw_cfg_file`
  answers nothing there), for this setting as for those two: where a machine's own
  settings live on the metal is the roadmap's to decide, and the write list follows it
  (it is one name read through the same function).
- Not built: more than one writable dataset of a pool at once (the writer can hold
  several; the mount service gives each mount its own); a commit that is still running
  when the power button is pressed is waited for, with no time limit.

The proposal as written before it was built:

The read-only mount exists on branch `zfs-mount-5` (`user/sharefsd/src/zfs.rs`): a
declared share `zfs/<pool>:<dataset>` is read with `prism-zfs` through the block
service's foreign-disk requests. It is read-only by construction: the block service has
**no request that writes a foreign disk**. That is the rule of gate 2, in code.

### What the crate offers a mount today

Everything a writable mount needs from `prism-zfs` is there and tested on the build
machine: `Writer::open` / `open_crashed` + `replay_logs` / `export`; the file and
folder operations; and reads of the state *as changed so far* (`Writer::lookup`,
`stat`, `read_dir`, `read_file`, `read_link`), since a mount must show its own
uncommitted changes (the soak test compares them with its model before every commit).

### How sharefsd would use it

* One `Writer` per pool, owned by sharefsd, for as long as a writable share of the pool
  is mounted; the read-only `Mount` stays what it is for shares declared read-only.
* A share is writable only if declared so (`share define ... writable`) **and** the
  pool's disks are on the block service's write list (below). Otherwise it mounts
  read-only, saying why.
* Requests map one to one: create, write, truncate, remove, rename, mkdir, rmdir,
  symlink, link, setattr, xattr. What the writer refuses (Section 10's list) answers
  ENOTSUP or EROFS with the reason in the log, never an approximation.
* Commit: on fsync and close of a written file, every 5 seconds while anything is
  open, and when 64 MiB of metadata changes are held. File contents go to disk as they
  arrive (free space), so a commit is small.
* sharefsd's folder and attribute caches are bypassed for a writable mount (the pool
  changes under it); the writer's own block cache is the cache.
* Unmount and shutdown call `export`. After a stop without it the labels say "in use
  by prismos": our next open takes the pool back; Linux needs `zpool import -f`.
* A pool that Linux left without exporting is opened with `open_crashed` only on an
  explicit request of the machine's owner (it is his word that no other system has it).

### What has to be decided before any of that is built: the block service's rule

blkd serves a disk for writing only if it is PrismOS's own or blank. A ZFS pool's disks
are neither. Proposal for lifting the rule, for Josh to accept, change or refuse:

1. A new request, `blk::FOREIGN_WRITE_FRAME` (and a flush), handled only for a disk on
   a **write list** kept in the machine's configuration: entries name a disk by its
   serial number or partition GUID *and* the pool GUID its label must carry. Empty by
   default; only the machine's owner adds to it (console or admin page, with the same
   confirmation as destroying a disk).
2. The capability to send it is granted to sharefsd alone, and only when the list is
   not empty.
3. First used in a VM against image files (a QEMU test like `test_zfs_mount.py`, with
   OpenZFS in the other VM as the judge afterwards), then against a spare real disk,
   and only then, with gate 3's conditions met, `cloud-store`.

Until Josh decides, nothing in blkd changes and sharefsd gains no write path.

## 12. What stays out

Creating pools, datasets, snapshots or clones; send/receive; scrub and repair; mirror,
raidz and dRAID; encryption; dedup; zvols (the `photos` volume is empty and is not
written); special/log/cache devices; TRIM. Each is refused, not approximated.

## 13. The first write to `cloud-store` (2026-11-29)

Asked for and approved by Josh in the thread that day ("Write to cloud-store"; "Yes
now." to the plan below; "Yes" to stopping VM 150 as well). The record:

1. **No-write rehearsal** (`crates/prism-zfs/examples/rehearse.rs`): the writer read the
   live pool's disks over ssh and kept its writes in memory. It opened the pool (two
   26 TB disks, ashift 12, 1513 metaslabs of 16 GiB a disk), found no obstacle but
   "not exported", replayed no intent log record, and wrote 1.9 MiB in 49 runs.
2. **Dry run on the host**: a throwaway pool on two sparse 3 TiB files (sector numbers
   past 32 bits), written by PrismOS in a plain kvm process (`tools/first-write/vm.sh`:
   system disk a snapshot, the pool's devices as uncached USB storage, the pool's GUID
   as `opt/prism/zfs-writable`), driven by `tools/zfs_first_write.py`. The host's
   OpenZFS 2.3.4 imported it unforced, found the file right and every other file as
   before, scrubbed clean, and `zdb -b` found no leak.
3. **The outage**, 17:45:39 to 18:12:45 UTC (`down.sh`, `up.sh`; log in
   `/root/prism-zfs-first/outage.log` on the host): storage `skydrive` disabled (Proxmox
   imports the pool of an enabled zfspool storage by itself), containers 105, 108, 109,
   125, smbd, nmbd, nfs-server and VM 150 (virtiofs of skydrive/nvr and
   skydrive/config) stopped, `zpool export cloud-store` (never forced; the first attempt
   at 15:50 was refused because of VM 150 and everything was put back within a minute).
4. **Dress rehearsal on the real pool's own blocks**: device-mapper snapshots of the two
   partitions with the copy-on-write store in files (`snap.sh`); PrismOS wrote
   `skydrive/prismos-write-test/random.bin` (64 KiB) to the snapshots and handed the pool
   back. The host imported the snapshots read-only and unforced, the file's checksum
   was the one PrismOS read back, and `zdb -e -b` walked the whole pool (30,072,680
   block pointers, 43,195 of them cloned, 25 minutes): "No leaks (block sum matches
   space maps exactly)". The snapshots were removed; the disks still carried the
   host's export (label txg 5516564).
5. **The real write**: the same VM on the two partitions. Mounted at txg 5516564, the
   folder and the file written, `svc poweroff`: committed and handed back (18 seconds
   from start to off). `zpool import cloud-store` on the host, unforced; the file's
   checksum matches; `zpool status`: no known data errors. Everything was started again
   and a scrub was started at 18:13 UTC.

Before the write, the first and last 4 MiB of each partition (the labels and uberblock
rings) were saved on the host (`/root/prism-zfs-first/labels`) and on the development
PC. What this does not show: sustained writing to the real pool, or PrismOS as the
pool's only system; both wait for the second copy of the remaining 2.2 TB.


The scrub ended on 2026-11-30 at 05:12 UTC, after 10 h 59 min: nothing repaired, 0 errors.

## 14. On a machine shaped like the metal (2026-12-04, test pools only)

`python tools/test_zfs_mount_rw.py metal` runs the writable mount on a machine with
nothing a hypervisor gives: the system on a SATA disk (AHCI), an Intel network card, one
pool disk on a USB root port and the other behind a hub (as the pool's two enclosures sit
today), and no word from outside about the pool. It passes, and OpenZFS 2.4.4 judges the
result as it does the other modes'. What it goes through:

1. **The owner's word at the console.** Nothing is on the write list at first start.
   `svc host set zfs-writable <pool GUID>` puts it in the host record on the boot
   partition; after `svc reboot` the block service lists the pool and the share mounts
   writable. (The key of PrismOS's own store still comes from outside in this test: the
   machine unlocking itself is the roadmap thread's work.)
2. **A reset with the pool in use.** Nothing hands the pool back. Its labels still say
   "in use by prismos", and PrismOS takes its own pool again (as OpenZFS takes a pool
   that carries its own host id), finds every file it had committed and writes on.
3. **A pool disk that drops off the bus.** The disk on the root port is unplugged while
   24 MiB are being written and plugged in again nine seconds later. The block service
   waits for it, takes it only as the same disk, gives the interrupted command again;
   the file is whole. While it waits the block service serves nothing else (it has one
   thread): on the metal a pool enclosure that resets stalls the system disk for as
   long. That is the block service's to change, not the mount's.
4. **A restart.** `svc reboot` commits and hands the pool back (exported); the machine
   comes up and takes it again. (init now leaves its last lines a moment to go out by
   the serial port before a restart, as it did before a power-off.)
5. **Turned off.** `svc poweroff`: handed back; OpenZFS imports the pool unforced, finds
   every file as PrismOS read it back, scrubs clean, writes on top, and `zdb -bcc`
   finds no leak.

Not covered, and open: a pool left in use by another system that is gone (the host
formatted without `zpool export`) stays read-only here, since nothing on disk says the
other system is gone; taking it over would be the owner's explicit word, and replays that
system's intent logs (`Writer::open_crashed`, `replay_logs`: built and tested in the
crate, not offered by the mount service). UAS; two enclosures on real hardware.

### Pools nobody vouches for (security review 3, M1 to M4, L6, L8)

A pool on a USB disk is input from outside. Closed in the crate, with unit tests for
the first three: a label pair of an impossible length (length zero was read forever) is
refused, lists are capped at 4096 pairs, and the mount service parses a label only when
its checksum holds (`Label::parse_checked`); gang headers are followed at most 16 deep
and a piece cannot be larger than what is left of its block; a dnode with block size 0
or above 16 MiB, or more than 9 levels, is refused where it is read, and block and
object arithmetic cannot overflow; a table object claiming more than 2^20 blocks is
refused, not walked; the fat ZAP's chains are bounded and their chunk numbers checked
when a leaf is changed. The gang fixture (403 files) still reads equal to OpenZFS's
sums. Left to the security thread: H3 and L7 (the share service's handles). Still open
here: L10 (every PrismOS machine writes the same host id) and L11 (membership by pool
GUID; the same-disk check after a USB disk returns).

## 15. The second write to `cloud-store`: sustained (2026-12-04)

On the owner's word of 2026-12-04 20:22 UTC ("You can continue to write to cloud store";
typed again in the thread at 21:37 for stopping a download client of his that held the
pool). The host's procedure was Section 13's; the workload is `tools/zfs_real_write.py`,
all of it inside `skydrive/prismos-write-test`.

1. **Rehearsed without the pool**: `python tools/test_zfs_real_write.py` on the test pool
   of real size (two sparse 1.8 TiB images), judged by OpenZFS 2.4.4; then the same on a
   throwaway pool on the host (two sparse 3 TiB files), judged by the host's 2.3.4:
   2,051 files right, scrub clean, no leaks.
2. **The outage**, 21:38:15 to 22:44:03 UTC (66 minutes; 40 had been announced).
   Container 125's shutdown hung and it was stopped outright; the export, unforced,
   succeeded at 21:49.
3. **On copy-on-write snapshots of the two disks**: mounted at txg 5601669. A 2 GiB file
   of random bytes in 40 to 46 seconds; 512 MiB cut to 100 MB; 256 MiB of zeros. The
   2,048 small files were not finished: after some 1,070 of them every new file took 22
   seconds of the share service (below). The run was stopped by turning the VM off (the
   pool was handed back), started again on the same snapshots with 8 small files,
   and that passed. The host's OpenZFS imported the snapshots unforced and read-only,
   found the 11 files with the checksums PrismOS had read and no others, and `zdb -e -b`
   walked 35,678,285 block pointers in 28 minutes: no leaks.
4. **The real write**: the same on the two partitions, 209 seconds from the first file to
   the last checksum (2 GiB in 70 s with the disks to itself no longer), handed back at
   txg 5601715. `zpool import cloud-store` unforced; the 11 files match and are the only
   ones in the folder (the first write's `random.bin` was removed by PrismOS); no known
   data errors; everything started again; a scrub started at 22:45 UTC.

What the rehearsal on the snapshots found, and what was done about it:

- **A new file's object number was looked for from the dataset's first object after
  every commit.** `skydrive` has some 2.7 million objects; once the free numbers low in
  the table were used (about 1,070 of them), each new file read through every dnode: 22
  seconds. Not seen on test pools (3,000 objects). Fixed after the write: the place the
  search had come to is kept across commits, and runs of the object table that its
  indirect blocks say are full (32,768 numbers each) are passed at once. Judged on a
  test pool with 70,000 files made by OpenZFS: freed numbers are taken first, then new
  ones, across commits; zdb finds no leak. Not yet repeated on the real pool.
- **`rm -r` of a large folder on a share left files behind** (found in the first
  rehearsal, before the host): linuxd listed the folder anew at every getdents and took
  the position as an index into the new listing. Fixed in linuxd (the open folder keeps
  the listing taken when reading began).

## 16. The third write, and a machine's own name (2026-12-07)

**The third write.** The scrub after the second write ended on 2026-12-05 with no error and
nothing repaired. Timing 1,400 file creations against the live pool with nothing written
(`examples/rehearse.rs`, its `files` argument) showed a second slow stretch that the
70,000-file test pool had not: after the freed low object numbers were used up, the search
for a free number read every block of the object table up to object 462,429. Only whole
indirect blocks were passed by their fill count; a dataset with a free number somewhere in
every one of them was still read block by block. A full block of the table is now passed
by its own pointer's fill count as well (8 minutes for one batch of 64 files over ssh
became 14 seconds).

The outage was from 06:31 to 07:16 UTC. On snapshots of the two disks PrismOS wrote the
whole workload of Section 15 (2 GiB file, cut file, zeros, 2,048 small files made, copied,
removed and renamed: 2,051 files) in 166 seconds; the host's OpenZFS imported them
unforced, found every file as PrismOS read it and no other, and `zdb -b` found no leak
over 41,000,011 block pointers. The real write took 257 seconds (label txg 5640002), was
imported unforced and checked the same way; a scrub was started at 07:17 UTC. The first
`zpool export` was refused for a few seconds by a status check's `find` over the Frigate
recordings; nothing was stopped, and the second unforced export went through.

**A machine's own name (review 3, L10).** Every PrismOS machine wrote the same host id and
the name "prismos" into a pool's labels, and took a pool marked in use under that id for
its own unfinished business. Two PrismOS machines would each have opened the other's pool
as its own: the one protection OpenZFS has against a pool being written from two systems
did not hold between them. A machine now holds a pool in its node's name, with an id made
from that name (`txg::Host::of_node`; 32 bits, never zero); only a label with both its id
and its name is its own. The tools and tests of the crate keep the fixed pair. A pool left
in use by a build from before this change (id 0x50726973, "prismos") is not opened for
writing by a newer one: it is mounted read-only, saying so, until another system imports
and exports it; no real pool is in that state.

**A pool disk that goes away keeps nobody else waiting.** The block service has one
thread, and a USB disk that stopped answering was waited for inside the command that met
it, for up to a minute: every other disk's requests, the machine's own store among them,
waited too. For a request on a foreign disk the block service now looks for the disk once
per request and answers `blk::AWAY` while it is not back (the disk's minute still ends in
a failure); the ZFS mount asks again every quarter of a second, since a request changes
nothing until it is done. Requests for PrismOS's own disk on USB wait as before: there is
nothing else to do without it. The share service itself still waits (its other shares
with it) while a pool's disk is away. `tools/test_zfs_mount_rw.py metal` writes a rule to
the store while the pool's disk is gone from the bus.

**The name has to reach the share service (a correction, the same day).** The first form
of the change above did nothing in a running machine: the share service is started by
init before the node has a name, its program information says none, and `Host::of_node`
of an empty name is the fixed pair. The tests of that day did not look at which id was on
the disk. The node's name now comes from procd with every share grant (a sixth field of
`share::GRANT`'s text; a pool is first opened after a grant), the share service says in
whose name it holds a pool, and the power-cut test checks that the id OpenZFS names when
it refuses the pool is the one made from the node's name and not the fixed one. The name
is "prism-" and two bytes of the machine's network address: two machines in 65,536 share
it, and with it the id. The id tells machines apart; it keeps nobody out.

**Which disk, which pool (review 3, L11).** A USB disk that comes back after it stopped
answering is taken for the same disk when its ids, model and size are the same, which the
other disk of a pool of two alike is too (two disks in one enclosure put back the other
way round). The command that met the gap was then given again, to whatever was there. For
a foreign disk the command is no longer given again inside the block service: the one who
asked asks again, and before a disk on the write list is read or written after it came
back, its label is read (the first, or the second when the first is torn): unless it names
the pool and the disk that were listed, the disk is off the write list and the request
fails. `tools/test_zfs_mount_rw.py swap` puts the pool's other disk as it once was in
place of a pool disk in the middle of a write: the write fails, and not one byte of the
disk that took its place changes. The share service takes a pool's members by the pool's
GUID: disks of another pool of the same name are not counted with them; of several pools
of a name the whole one is mounted, and two whole ones are not chosen between.

## 17. A pool left in use by a host that is gone (2026-12-17, test pools only)

A pool whose labels say "in use" under another host's id is mounted read-only, listed for
writing or not: nothing on its disks can tell whether that host still has it imported,
and a pool written from two systems is lost. When the host is gone for good (a machine
that died, a system that was reinstalled), only another OpenZFS could free the pool
(`zpool import -f`, export). The machine's owner can now say so to PrismOS itself: the
setting `zfs-takeover` (pool GUIDs, as `zfs-writable`; at the console `svc host set
zfs-takeover <guid>`, in effect at the next start). init tells the share service
(`share::TAKEOVER`) and removes the word from the host record in the same start: it counts
once. When the pool is next mounted for writing and is refused only for not being
exported, the share service opens it as a crashed pool in this machine's name, replays
its intent logs (what the gone host promised durable), commits, and the pool is this
machine's. A log record of a kind the replay does not handle fails the takeover; the
labels then name this machine, the logs are untouched, and the mount is read-only: OpenZFS
replays them at a forced import. From a hypervisor's `opt/prism/zfs-takeover` the word is
said at every start until it is taken away there, and init says so.

`tools/test_zfs_mount_rw.py takeover`: a pool our own writer left open on the host under
another id is mounted read-only and a write refused; after the owner's word and a restart
it is taken over, the word is gone from the host record, the usual files are written, and
after a power-off OpenZFS imports the pool unforced and finds it right.
