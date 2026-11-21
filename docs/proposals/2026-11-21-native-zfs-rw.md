# Native read-write ZFS (`prism-zfs`)

Status: proposal, 2026-11-21. The read-only reader exists (`crates/prism-zfs`, branch
`prism-zfs`); nothing of the write path is built yet. This document is the plan for it.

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

## 10. What stays out

Creating pools, datasets, snapshots or clones; send/receive; scrub and repair; mirror,
raidz and dRAID; encryption; dedup; zvols (the `photos` volume is empty and is not
written); special/log/cache devices; TRIM. Each is refused, not approximated.
