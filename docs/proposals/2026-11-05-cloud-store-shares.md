# The cloud store: reaching the host's shares from PrismOS workloads

Status: draft, revision 1, 2026-11-05, for Josh's review (Section 7 lists the decisions).
Written against the V6 specification (Sections 4.2 and 5.5), the Frigate port
(`docs/frigate.md`), the one-machine proposal (workload mounts, W2) and the gateway
proposal (service principals, G1/G2).

## 1. What exists today

The Proxmox node `host` (10.20.25.5) owns the "cloud store": a ZFS pool `cloud-store`
(two 24 TB members, 47 TB usable, 2.9 TB used) and an LVM volume group of the same name
with ext4 thin volumes (`nvr` 1 TB, `photos` 870 GB, `backup` 350 GB, `faa` 200 GB on
the NVMe and SATA members). Everything the containers use lives in the ZFS dataset
`cloud-store/skydrive`:

| Path on `host` | Served as | Used by |
| --- | --- | --- |
| `/cloud-store/skydrive` | Samba share `skydrive` (SMB 3.1.1, `guest ok`, `valid users = root`) | Windows `Z:`, every machine on the LAN |
| `/cloud-store/skydrive/config` | virtiofs mapping `config` of VM 150 (docker) | `/mnt/config`: Frigate's `/config`, jellyseerr, photoprism, chrome |
| `/cloud-store/skydrive/nvr` | virtiofs mapping `nvr` of VM 150 | `/mnt/nvr`: Frigate's `/media/frigate` (recordings until 2026-10-31) |
| `/cloud-store/skydrive/{photos,backup,faa,code,torrent,images}` | the share | photoprism, backups, the FAA data, code |

The docker VM's compose files mount the share's directories with CIFS 3.0 (the older
`mount-drive.sh`) or virtiofs (the current VM configuration). The containers read and
write those directories directly; the file names and layout are the applications' own.

Josh's requirement (2026-11-05): keep that arrangement when the containers move to
PrismOS: either compatibility with the drive partitions, or an SMB2/3 translation layer.
**Until further notice nothing on the cloud store is modified by PrismOS.**

## 2. What "compatibility with the partition" would mean

The data sits on ZFS. A ZFS reader (even read-only) is a large, long project and the pool
cannot be handed to a VM while the host keeps serving it. The ext4 thin volumes are
readable with a modest driver, but they hold the older `/mnt/nvr` and `/mnt/photos`
trees, not the `skydrive` tree the containers use, and they too would have to leave the
host's control. So partition-level access buys little and costs the host its storage.

What the containers actually consume is **a directory tree on the host**, reached through
a file protocol. Two protocols already serve that tree, and both can be spoken by a
PrismOS service:

- **SMB2/3** from any node on the LAN, through `netd`, to the share the host already
  exports. Nothing changes on the host. Windows reaches the same tree the same way.
- **virtio-fs** (FUSE over a virtio queue) from a VM on `host` only, through a Proxmox
  directory mapping (`nvr` and `config` exist already). Fast (shared memory, no network
  stack), but the mapping is per VM and per node, and piper cannot use it.

## 3. Proposal: a share service with the store's file interface

A new service, `sharefsd`, mounts remote directory trees and serves them to Linux
workloads and to the native tools through a narrow file interface. Workloads see a share
as an ordinary mount in their manifest:

```toml
mounts = ["/media/frigate=share:skydrive/nvr", "/mnt/photos=share:skydrive/photos ro"]
```

`share:<name>/<path>` names a configured share and a directory inside it. Shares are
cluster configuration records in the store (machine tags, `backup`): server, share name,
protocol, credentials (a secret record, machine-owned, never shown), and the default
mode. The default and the only implemented mode in the first stage is **read-only**; a
`rw` mount is refused until Section 5's write stage is built and Josh lifts the freeze.

### 3.1 The interface

`prism_abi::share` is deliberately small and path-based (the share is someone else's
tree; the store's node/tag model does not apply to it): `OPEN(path, flags) -> handle`,
`READ(handle, offset, len, frame)`, `STAT(path|handle)`, `READDIR(handle, cursor)`,
`CLOSE(handle)`, and, in the write stage, `WRITE`, `TRUNCATE`, `MKDIR`, `UNLINK`,
`RENAME`, `SETATTR`. Bulk data moves through frames, as `net::TCP_RECV_FRAME` and
`store::READ_FRAME` do today. Every request carries the caller's badge; `sharefsd`
decides by the same access table casd uses (service principal `svc:frigate` may read
`skydrive/nvr` because its manifest mounts it and the policy allows
`use share:skydrive/nvr`).

linuxd gets a third mount kind beside its rootfs and store mounts: `FdKind::Share`,
with `read`, `pread`, `fstat`, `getdents`, `mmap` (private, read-only; shared mappings
copy through the same cache as mounted store files), `access`, `readlink` (none: shares
are followed on the server) and, later, the write calls. `/proc/<pid>/mounts` lists the
mount as `share <path> cifs ro 0 0` so Frigate's `psutil.disk_partitions` works.

### 3.2 Back ends

**SMB2/3 client (stage R1).** Dialects 2.1 and 3.0.2 (3.1.1 when negotiation
contexts are added), over `netd` TCP to port 445: NEGOTIATE, SESSION_SETUP (anonymous or
NTLMv2 with a stored credential; the host's `map to guest = bad user` makes an unknown
user a guest), TREE_CONNECT, CREATE, READ, QUERY_DIRECTORY, QUERY_INFO, CLOSE, with
credit accounting and 1 MiB reads. Signing is implemented (HMAC-SHA256 for 2.1, AES-CMAC
for 3.x) and used when the server requires it; encryption (AES-128-GCM) is stage R3. The
share's directory listing and attributes are cached for one second per directory, so a
Frigate recordings scan does not round-trip per file. Reconnect with the same session on
a lost connection; open handles are reopened by path (durable handles are stage R3).

**virtio-fs client (stage R4, optional).** A FUSE protocol client over a virtio device
(`prism-virtio`), for VMs on `host`: `FUSE_INIT`, `LOOKUP`, `GETATTR`, `OPEN`, `READ`,
`READDIRPLUS`, `RELEASE`. It serves the same interface, so a manifest does not change
when the workload lands on a node with a mapping; procd prefers that node when the
share's record names it (`fast_on = ["prism-5fb6"]`).

## 4. How Frigate uses it

Frigate's configuration, SQLite database and model cache are hot, small and lock-heavy;
upstream advises against network storage for `/config`, and SQLite over SMB is unsafe.
So `/config` stays on the node's own store (`/var/frigate/config`), seeded once from
`skydrive/config/frigate` (configuration and model, never the database). Recordings,
clips and exports (`/media/frigate`) are the large, sequential, append-only data: they
belong on the cloud store, exactly as `/mnt/nvr` does today.

Until the write freeze ends, Frigate records to the node's store and the cloud store is
mounted read-only at `/media/frigate/archive`, so the old recordings are visible in the
Frigate UI (its recordings browser walks the directory tree) without a byte written to
the share. When writing is allowed, `/media/frigate=share:skydrive/nvr rw` replaces
that, and the node-local directory becomes the cache only.

## 5. Stages

| Stage | Delivers | Verification |
| --- | --- | --- |
| R1 | `sharefsd` with the SMB2 read-only client; `share add|ls|rm`; linuxd `FdKind::Share` read path; manifests `share:` mounts; `/proc` mount lines | QEMU: a Samba container in the build container (127) serving a fixture tree; host tests for the SMB2 message codec and the directory cache. LAN: `ls -R` of `skydrive/nvr/recordings` from a workload, Frigate's recordings browser showing the archive |
| R2 | Write path (`WRITE`, `SET_INFO`, `CREATE` with delete-on-close, `RENAME`), `rw` mounts gated by policy and by the share record's `writable = true` | Frigate recording to the share for an hour; recordings play back from the UI; nothing else on the share changed (a before/after tree hash) |
| R3 | SMB 3.1.1 negotiation contexts, encryption, durable handles, credential records with rotation | signed and sealed sessions against the host's Samba |
| R4 | virtio-fs back end and `fast_on` placement | the docker VM's mappings reused by VM 126 |

R1 is the only stage needed for "do not modify the files"; R2 waits for Josh's word.

## 6. What this does not do

- No ZFS or ext4 driver; the host keeps its disks and its Samba/virtiofs exports.
- No SMB server: PrismOS does not re-export the cloud store (Windows keeps `Z:`).
- No change to how the store (casd) works; shares are not nodes, carry no tags and are
  not replicated or backed up by PrismOS.

## 7. Decisions for Josh

1. SMB2/3 first (works from both nodes, no host changes), virtio-fs as the later fast
   path: agreed?
2. Credentials: connect as guest (the share allows it) or add a dedicated Samba user for
   PrismOS so the host's audit shows who read what? A user is recommended.
3. Frigate's layout under PrismOS: `/config` on the node, recordings on the share once R2
   is allowed (Section 4): agreed?
4. The read-only archive mount at `/media/frigate/archive` in the meantime: wanted, or
   skip until R2?

## 8. Status (2026-11-06)

Josh's decisions: an SMB2/3 client that reads anywhere and writes only inside one
scratch directory of the share (`prismos-scratch/`), virtio-fs later.

Built (uncommitted on master):

- `crates/prism-smb`: the SMB2/3 client codec and session state, sans I/O (NEGOTIATE
  2.0.2–3.0.2, SESSION_SETUP with raw NTLMSSP, TREE_CONNECT, CREATE, CLOSE, READ, WRITE,
  FLUSH, QUERY_DIRECTORY, SET_INFO for truncate, delete-on-close and rename, ECHO, LOGOFF),
  credits and multi-credit reads, interim `STATUS_PENDING` replies. `ntlm.rs` has MD4,
  MD5, HMAC-MD5 and NTLMv2 responses, checked against the [MS-NLMP] 4.2.4 vectors.
  Unsigned and unencrypted (stage R3). Host tests: `cargo test -p prism-smb`.
- `user/sharefsd`: the share service. One TCP connection per (server, share) through
  `netd`, remade after a transport error; anonymous first, then an unknown user the
  server may map to guest, or `user:password@` from the mount spec. Directory listings
  cached for a second. Every write path (open for writing, create, truncate, unlink,
  mkdir, rename) is refused with `EROFS` outside `prismos-scratch/`.
- `prism_abi::share`: the service protocol (inline reads and writes up to a message,
  frames for bulk).
- `linuxd`: a mount whose target is `share://[user[:password]@]server/share[/path]` is
  routed by `remote` to the share service (`user/linuxd/src/share.rs`): open, read,
  pread, write, stat, fstat, getdents, mkdir, unlink, rmdir, rename, truncate, fsync.
  `/proc/<pid>/mounts` lists it as `cifs`. `mmap` of share files is not supported yet.
- `linux/share-check`: a Python fixture (`tools/fixtures/python-share.py`) that lists the
  share, reads a file, checks that a write outside the scratch directory is refused, and
  writes, reads back, truncates, renames and deletes inside it;
  `python tools/test_linux_loader.py --python --share --only share` runs it in QEMU
  against the real cloud store (`\10.20.25.5\skydrive`).

Verified against the host's Samba (4.22, `map to guest = Bad User`): the connection,
NEGOTIATE (3.0.2), the anonymous SESSION_SETUP and TREE_CONNECT behave exactly as
Samba's own `smbclient -N` does: the session is accepted and the tree connect is refused
with `ACCESS_DENIED`, because `[skydrive]` has `valid users = root`. Reading and the
scratch writes therefore wait for a credential (`share://root:...@10.20.25.5/skydrive`
would work but puts the password in a manifest; a Samba user for PrismOS, or a store
secret record read by `sharefsd`, is the right shape) or for `valid users` to admit the
guest account. Nothing on the share was modified.

Open after this: credential records (never in manifests), signing/encryption (R3),
`mmap` of share files, a Samba fixture in the build container for CI, Frigate's
`/media/frigate/archive` read-only mount once the share answers.

## 9. Status (2026-11-14): test server, benchmark, fewer round trips, host credentials

**Test server.** `tools/smb_server.py` is a small SMB2/3.0.2 server (Python, no
dependencies) serving one host directory as one share, with exactly the commands the
client sends, related compounds, and an optional named user whose NTLMv2 response it
checks (an anonymous session is then refused at TREE_CONNECT, as Samba does with `valid
users`). It replaces the Samba-in-the-build-container plan for CI:
`cargo test -p prism-smb --test fixture` runs the codec against it (list, read, 3 MiB
multi-credit writes, flush, truncate, rename, delete on close, compounds, a named user
accepted and a wrong password refused). The guest reaches it through QEMU's user network
as `share://10.0.2.2:14450/bench`: mounts now take `server:port`.

**Benchmark.** `python tools/test_linux_loader.py --share-bench [--share-user]` (with
`PRISM_TEST_PORTS=300 PRISM_TEST_ACCEL=whpx` on the shared build PC) starts the server
and a plain-TCP baseline on the host, runs `share-local-check` (`python-share.py`
against the server) and `share-bench` (`tools/fixtures/python-share-bench.py`, only
inside `prismos-scratch/`, so it runs unchanged against the cloud store), and writes
`out/share-bench.json`. A Linux program's view, QEMU WHPX, 2 vCPUs, other QEMUs running:

| Measure | Before | After |
| --- | --- | --- |
| Plain TCP from a Linux program, same host (the ceiling) | read 17–32, write 9.5 MiB/s, RTT 0.46–0.49 ms | (same path) |
| Sequential read, 1 MiB calls | 30.7 MiB/s | 31.3 MiB/s |
| Sequential read, 64 KiB calls | 27.1 MiB/s | 28.7–30.8 MiB/s |
| Sequential read, 4 KiB calls | 6.3 MiB/s | 14.9 MiB/s |
| Python `open().read(8192)` loop | 9.6 MiB/s | 19.2 MiB/s |
| Sequential write, 1 MiB / 64 KiB / 4 KiB calls | 9.1 / 8.9 / 2.6 MiB/s | 12.4 / 11.6 / 5.1 MiB/s |
| `stat` (p50) | 1.21 ms | 0.75–0.81 ms |
| `open` + `close` (p50) | 2.32 ms | 1.95–2.03 ms |
| Open, read and close a 4 KiB file (p50) | 6.58 ms | 2.94–3.23 ms |
| Create a 4 KiB file (p50) | 4.19 ms | 3.0–3.2 ms |
| `unlink` (p50) | 1.45 ms | 0.92–0.97 ms |
| Random 4 KiB `pread` / `pwrite` (p50) | 0.79 / 1.00 ms | 0.73 / 0.81 ms |
| First listing (connect, negotiate, session, tree, list) | 116–124 ms | 9–12 ms (*) |

(*) Not a client change: the benchmark now opens its plain-TCP baseline first, which
warms the guest's path to the host; the share connection itself is about 4 round trips.

Bulk transfers run at the QEMU user network's ceiling (the share path reads at or above
what a plain Linux socket gets, because sharefsd talks to netd directly), so under QEMU
the measure that matters is round trips per call, at about 0.7 ms each. What changed:

- sharefsd: sequential reads smaller than 1 MiB are served from a per-open read-ahead
  window that doubles from 64 KiB to 1 MiB (random reads fetch only what they ask for);
  the end of file is remembered, so the last empty read costs nothing.
- sharefsd: `fstat` answers from the open (attributes from CREATE, kept current by this
  client's writes and truncates) instead of opening the file again; `stat` answers from
  a directory listing fetched in the last second (the existing listing cache), absent
  names included; stat, mkdir and unlink send CREATE and CLOSE as one related compound
  (`Session::create_close_request`, one round trip instead of two).
- sharefsd: requests larger than a message (WRITE) go to netd through a frame
  (`TCP_SEND_FRAME`, a MiB per call instead of under a KiB), and the connection asks
  netd for 1 MiB send and receive buffers (`TCP_CONNECT` data[2], data[3]; default 8 and
  128 KiB, which on the LAN would cap writes at 8 KiB per round trip).

**Credentials out of manifests.** The host passes `server/share user password` lines
through fw_cfg (`-fw_cfg name=opt/prism/share-credentials,file=...`, the same path as the
pool key); init hands them to sharefsd once (`share::CREDENTIALS`, refused after the
first), and a mount that names no user connects with the matching line. Workloads never
see them. `--share-user` tests this end to end (the server takes only `prismos`, with a
random password written to `out/`); `PRISM_SHARE_CREDENTIALS=<file>` passes a file to
any harness run, e.g. `--share` against the cloud store once it has a user for PrismOS.

**Still open.** The cloud store refuses the anonymous tree connect (`valid users = root`):
real-LAN numbers wait for a Samba user for PrismOS (Josh), given to the node through the
fw_cfg file above (VM 135 would need the `args: -fw_cfg ...` line). `mmap` of share files
(linuxd's mapped files hold a store handle; a share needs a handle sharefsd can keep after
the fd closes); nothing on Frigate's path maps share files. Signing and encryption (R3).
A write-behind buffer for small writes (4 KiB writes are one round trip each) was left
out: it would move write errors to close and hold data on the node while a file stays
open. Frigate's `/media/frigate/archive` read-only mount waits for the share to answer.

**Cloud store (2026-11-14, later).** Samba user `prismos` on the host (10.20.25.5),
added to `[skydrive]`'s `valid users` (`/etc/samba/smb.conf.before-prismos` is the
previous file); its password is in `D:\Projects\secrets\prismos-smb.txt` on the build
PC, outside the repository. `PRISM_SHARE_CREDENTIALS=D:\Projects\secrets\prismos-smb.txt
python tools/test_linux_loader.py --share --share-bench-lan --only share` passes
share-check (listing, `config/frigate/config.yaml`, the refused write outside the scratch
directory, scratch writes) and benchmarks the share (QEMU WHPX on the build PC, over the LAN):
sequential reads 37 / 29 / 14 MiB/s with 1 MiB / 64 KiB / 4 KiB calls (Python's 8 KiB
loop 21.5 MiB/s), sequential writes 15 / 13.6 / 3.8 MiB/s, stat 0.90 ms, open+close
2.4 ms, open-read-close of a 4 KiB file 3.0 ms, create 3.7 ms, unlink 1.0 ms, a listing
of 200 files 11 ms. The guest's network (QEMU's user network) is still the limit there.

The first run found what the test server had let through: Samba refuses a
QUERY_DIRECTORY whose 1 MiB reply buffer is charged one credit (INVALID_PARAMETER); the
client now charges a credit per 64 KiB, and the test server refuses an undercharged
READ, WRITE or QUERY_DIRECTORY as Samba does.

## 10. Status (2026-11-15): Frigate's recordings, clips and exports on the cloud store

**Layout.** `linux/frigate/frigate.manifest.toml` keeps `/media/frigate` on the store (the
native recorder's spool, `/media/frigate/spool`, and the recordings made before this
change) and nests three share mounts inside it (linuxd takes the longest matching mount):
`/media/frigate/{recordings,clips,exports}` =
`share://10.20.25.5/skydrive/prismos-frigate/{recordings,clips,exports}`. No user in the
URL: the credentials come from the host's fw_cfg file (section 9). `/config` (frigate.db),
`/tmp/cache` and `/dev/shm` are unchanged. The folder `prismos-frigate` (with the three
under it) was made on the cloud store by the `prismos` account; nothing else there changed.

**What changed.**
- Writable directories: sharefsd refused every write outside `prismos-scratch/`; it now
  takes a list, `share::WRITABLE` = `prismos-scratch`, `prismos-frigate`.
- statfs: a share mount answered with the node's store pool (8 GiB on VM 135), and
  Frigate's storage maintainer, which deletes recordings when less than about an hour of
  them would fit, would have deleted continuously. prism-smb asks the server
  (QUERY_INFO, FileFsFullSizeInformation), `share::STATFS` carries it (by path or by open
  handle, cached 2 s per share), and linuxd's statfs/fstatfs on a share path or fd answer
  with the server's volume (f_type CIFS). Store and memory mounts are as before. The test
  server answers from the disk its root is on.
- Moves between the store and a share: a rename answered ENOENT (the store path did not
  parse as a share path); it is EXDEV now, as across Linux mounts. The recorder patch
  (`prism_keep_segment` in `tools/build_frigate_runtime.py`) renames a spool segment and,
  on EXDEV, copies it to `<name>.prism-partial` in the target folder, renames that (atomic
  on the share) and deletes the spool file. Upstream's own path (FFmpeg remuxing from
  `/tmp/cache` straight into the recordings) needs no change.
- Mount folders: linuxd makes a share mount's folder and its missing parents at program
  start where they may be written (Frigate's `os.makedirs(RECORD_DIR)` needs the parent).
- nginx: `sendfile` from a share file to a TCP socket answered EINVAL (the store's frame
  path); share files now go through the buffered copy. A shared mapping of a share file
  answers ENODEV (unsupported, as before, but no longer reaches the store with a share
  inode); nothing on Frigate's path maps share files.
- Outages: every sharefsd request now has one 20 s budget however many exchanges it takes
  (a reconnect stacked two waits: 40 s), and for 3 s after a share fails its requests fail
  at once with the same errno, so a stalled or absent server costs one wait, not one per
  call; the next request after that reconnects.

**Tests** (QEMU WHPX on the build PC, `PRISM_TEST_PORTS=1300`):
`cargo test -p prism-smb` green (11 unit tests with `fs_full_size_round_trip`, fixture tests with `volume_size`).
`python tools/test_linux_loader.py --share-media --share-user --only share-media`
(tools/fixtures/python-share-media.py, a store mount with nested share mounts as Frigate's):
share-media-check: recordings/YYYY-MM-DD/HH/camera folders, a 3 MiB segment moved
spool -> share by copy after EXDEV with the same SHA-256, a rename between two share
mounts, statvfs equal to the server disk's `shutil.disk_usage` (3726 GiB / 420.9 GiB, not
the 7.6 GiB store), sendfile to TCP with the same SHA-256, mmap ENODEV. share-media-write:
five writers of 1 MiB chunks for 30 s, 17.0 MiB/s together (3.4 each; five cameras need
3-5.5 MB/s); QEMU's user network is the ceiling here. share-media-outage: the server
stalls -> ETIMEDOUT after 20.0 s; it is gone for 30 s -> 18 errors, none slower than
20 s; back -> works again without a restart. `--share-bench --share-user` unchanged
(1 MiB writes 16.6 MiB/s, reads 45.9 MiB/s, stat 0.75 ms).
Against the cloud store (`PRISM_SHARE_CREDENTIALS=D:\Projects\secrets\prismos-smb.txt
... --share-media-lan --only lan`): made `prismos-frigate/{recordings,clips,exports}`, a
4 MiB probe file written (0.17 s), read back (SHA-256 equal) and deleted; statfs 47250.8
GiB total, 44310.5 GiB free; the top level of `skydrive` before and after differs only by
`prismos-frigate`.

**Before VM 135 runs this manifest.** The node needs the share credentials: the
`-fw_cfg name=opt/prism/share-credentials,file=<host file>` argument beside the pool key in
`qm set 135 --args` (a file on piper holding the `prismos` line, readable by root only).
Without it the share refuses the node and Frigate cannot make or write its recordings
folder: do not deploy this manifest to a node without the credentials. The recordings,
clips and exports made before the change stay in the store under `/var/frigate/media`
but are hidden behind the new mounts: Frigate's database still lists them and their
playback fails until they age out of retention (or are copied to the share); their store
space comes back only when that folder is removed.

**A node without the credentials** (`--share-no-credentials`: the test server takes only
a named user, the node gets none; share-media-nocreds, with an old `recordings` folder in
the store underneath, as on VM 135): stat, listdir, mkdir, makedirs, open-for-write,
statvfs and disk_usage under `/media/frigate/recordings` all answer EACCES, the first in
tens of milliseconds (the refused login) and then in under 3 ms; nothing hangs, and nothing is
written to or shown from the store folder underneath (its old recordings are unchanged).
sharefsd logs one line per share, e.g. `sharefsd: \\10.20.25.5\skydrive refuses this
node: no credentials from the host for this share (fw_cfg opt/prism/share-credentials ...);
its mounts answer EACCES`, and then answers EACCES at once for 30 s before it tries again.
Before this, every call logged three lines and logged in twice, and a directory open
answered ENOENT (linuxd replaced the share's error).


## 11. Status (2026-11-19): declared shares

Sharing is now declared and enforced, never implied by a mount string (the security and
architecture audit's share findings; branch `sec-shares`).

**Who asks.** Every program and linuxd held the bare sharefsd endpoint, so tree ids and
open handles were integers anyone could name. procd now gives each program a sharefsd
capability badged with its principal (the node-wide linuxd mints one per owner, as for the
store); sharefsd keeps a tree id per badge and an open handle for the badge that opened it
(another badge: EBADF). `share` is a gated service (`use service:share`).

**Records.** An admin defines a share once per machine; the password stays on the host:

```text
share define frigate-media //10.20.25.5/skydrive folder prismos-frigate rw
share shares
policy allow use share:frigate-media to svc:prism-frigate
```

The record (`/etc/shares/<name>`, machine-written, tags `share-record share-record:<name> backup`; never `share:<name>`, which casd reads as "shared with <name>") holds
the target, the folders programs may see, ro or rw, and optionally which line of the host's
credential file to use (`credential <line>`; the file may now name lines, `<line> user
password`, besides `server/share user password`).

**Manifests.** A component declares what it uses and mounts paths inside it:

```toml
mounts = ["/media/frigate/recordings=share:frigate-media/prismos-frigate/recordings"]

[[component.share]]
name = "frigate-media"
mode = "rw"
```

procd refuses to start it unless the record exists, allows the mode, every `share:` mount
is declared and lies in the record's folders, and the principal may `use share:<name>`
(closed by default; refusals are in `user audit`). On the node it starts on, procd tells
sharefsd what that badge may use (`share::GRANT`); sharefsd holds every path to the
record's folders (EACCES) and every write to its mode (EROFS). A native component names
its paths the same way (`mounts = ["spool=share:frigate-media/..."]`) and asks sharefsd for
them by label (`share::MOUNT`): the native recorder's spool comes from there, no longer from
the file the Frigate launcher writes (whose `spool` line now only switches it on).
`share::WRITABLE` is gone from prism-abi.

**Legacy mounts.** `share://server/share/path` mounts work only while the node allows them
(`shares-legacy`: on unless built with `PRISM_SHARES_LEGACY=0` or the host's fw_cfg
`opt/prism/shares-legacy` says `0`; on in this branch), with a warning per mount at each
start; off, procd refuses the program and sharefsd refuses legacy connections. Both Frigate
manifests use the declared form; the test fixtures that predate it still use legacy mounts.

**Before a node runs the converted Frigate manifests** the two commands above (and
`policy allow use share:frigate-media to svc:frigate` for the `frigate` workload) must have
been run once: without them the workload does not start.

**Tests.** `python tools/test_linux_loader.py --share-media` (two principals and one
handle; records; refused without the policy, then held to folder and mode; rw asked of a ro
record and a mount outside the folders refused at start; Frigate's media layout through a
declared share), `--shares-strict` (legacy refused, declared works) and
`python tools/test_recorder.py --share` (the recorder's segments on a declared share, read
back from the test server's folder).
