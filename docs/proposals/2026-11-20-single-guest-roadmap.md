# One guest: PrismOS as the only VM on the Proxmox host

Status: roadmap, revision 1, 2026-11-20, for Josh's review. Written against master ecfba60,
the Proxmox inventory of 2026-11-20 (35 guests on `host` 10.20.25.5 and `piper`
10.20.25.4, read only) and the proposals it builds on: container workloads (11-05), cloud
store shares (11-05), linuxd per program (11-14), forked memory (11-16), minimal base
(11-16), cluster join (11-03), VLAN networks (11-13) and `docs/frigate-gpu.md`.
Section 9 lists what only Josh can decide. Section 8 is what the first trial (Redis) found
and fixed.

## 1. The goal and what it means

Josh, 2026-11-20: keep improving PrismOS's performance, and work toward PrismOS being the
only VM or container needed on the Proxmox host.

Read literally that has three ends, in rising cost:

1. **Every service the guests provide runs as a PrismOS workload.** The other guests are
   stopped one at a time and kept as a fallback until their replacement has run for a while.
2. **The one PrismOS VM owns the host's hardware**: all the memory and cores that the other
   guests held, the GPU (as VM 136 holds it today), and the disks or a file protocol to
   them.
3. **Proxmox itself goes** and PrismOS boots on the metal. This is optional. PrismOS has
   virtio drivers only (block, net) plus its own NVIDIA driver; under a hypervisor that is
   all it needs.

This roadmap takes ends 1 and 2 as the goal and treats 3 as a separate decision (Section 9).

Not every guest is a service. The inventory rates hassos, truenas, Windows 11, kali, the
NAS, tailscale, netboot, prod-prox, mail, code and prism-pkg as not candidates: they are
whole operating systems or appliances, not Linux programs. "Only VM on the host" is
reachable only if each of them is moved to `piper`, retired, replaced by something
PrismOS does natively, or run inside PrismOS by a hypervisor service that does not exist.
That choice is Josh's, per guest (Section 9).

## 2. Where PrismOS stands

| Area | Today (master) | Missing for this goal |
| --- | --- | --- |
| Linux programs | `linuxd`: static and dynamic ELF (glibc and musl), threads, fork, exec, signals, epoll, pipes, Unix sockets, shared memory, SQLite on store mounts, CPython with native extensions, nginx, go2rtc, FFmpeg, the whole Frigate application | .NET (Jellyfin, the *arr family), MariaDB/PostgreSQL, Node.js, Go services beyond go2rtc: each untried. `inotify`, `io_uring`, `fallocate`, `fadvise64`, `/proc/self/smaps` and friends return errors today |
| Isolation | One linuxd per program exists behind a switch (`linux-instance`), node-wide linuxd is the default until S4.4 | S4.4 (file locks and shared file mappings across instances), then the switch becomes the default. With 20 services on one node this is not optional |
| Memory | Per-principal budgets (`user limit <name> memory`), copy-on-write fork behind `PRISM_ANON_MEM=1` | Budgets that fit real services, the switch on by default, a per-workload figure in `ps`/`top` an operator can plan with |
| Network | A DHCP or static address per workload, VLANs, internal network, gateway routes | A listen backlog (fixed here, Section 8), 32 sockets per person (`SOCKETS_PER_PERSON`), per-request cost on many connections (Section 8), stable addresses and names when a guest's IP moves to its PrismOS replacement |
| Storage | CasFS store on virtio-blk, SMB2/3 client (`sharefsd`, declared shares) | SMB signing/encryption, an SMB *server* or another answer for Windows `Z:`, a store sized for media, redundancy (Section 6) |
| GPU | `gpud` owns the RTX 2060; native detector and decode paths for Frigate; `llm` | Several clients at once with VRAM budgets; no CUDA for Linux programs (Section 5) |
| Packaging | Ramdisk slot of 112 MiB, packages from the prism-pkg container, Frigate's runtime through the store | A general "image to package" path: the ramdisk cannot hold services (Redis alone overflowed it), and the package container's disk is 99% full |
| Cluster | Two VMs as one machine, live moves, shared pool key | Node certificates and join from anywhere (cluster-join proposal, unbuilt) |

## 3. Method: every service is the same five steps

The container-workloads proposal already says this; the Redis trial followed it and it held:

1. **Assemble** the unmodified program from pinned upstream packages on the build machine
   (no Linux host, no Docker): `tools/build_redis_probe.py` is 80 lines for an Alpine
   package set. The per-service part should shrink to a profile file.
2. **Manifest**: address, mounts, principal.
3. **Boot it in QEMU** on a volume of its own (`cargo xtask probe-boot --service <name>`),
   never in the base ramdisk.
4. **A host-side check that speaks the service's protocol** and loads it for seconds
   (`tools/test_services.py`): basics, a burst of connections, a pipelined load, the
   service's own persistence, a restart. Under a minute with `PRISM_TEST_ACCEL=whpx`.
5. **Fix what it exposes in linuxd/netd/casd**, each on a small branch with the check as
   its test.

Nothing in these steps touches a Proxmox guest. Moving a real guest is a separate, later
step that needs Josh each time: copy its data (never in place), start the PrismOS
workload on a new address, compare, switch the address or the gateway route, keep the old
guest stopped but intact for a rollback period.

## 4. Stages

Each stage lists what PrismOS must gain, how to test it quickly in QEMU, and its exit
criterion. Stages 1 to 3 need no decision to start. Later ones do.

### Stage 0: foundations every later stage leans on

| Gain | Why | Quick test |
| --- | --- | --- |
| Per-program linuxd by default (S4.4) | One service's crash, leak or fd table must not be another's | `test_linux_loader.py --isolation` and `--stress` with `PRISM_LINUX_INSTANCE=1`; `test_services.py` passes that way already |
| Copy-on-write fork on by default (`PRISM_ANON_MEM`) | Redis BGSAVE, PostgreSQL, anything that forks a large process | The Redis check's BGSAVE under write load; `--stress` |
| Services ship through the store, not the ramdisk | Redis (17 MiB) overflowed the 112 MiB ramdisk slot; .NET and MariaDB are 100+ MiB | `pkg install` of a service from a local HTTP repository in QEMU; the repository must not be container 127 as it is (99% full) |
| An assembler driven by a profile per service | Today each runtime is a Python script | The Redis and Frigate assemblers reduced to profiles producing the same archives (digest equal) |
| Memory budget per workload in its manifest, shown by `ps` | Section 7 | A workload over its budget gets ENOMEM and nothing else notices (the forked-memory tests) |
| Manifest args longer than 128 bytes, or an error | Found by the GPU thread: silently cut today | A manifest with 300 bytes of args refused or passed whole |

### Stage 1: small services with their own state (no GPU, no share)

Guests: redis 114, lostintime 119 (nginx plus Python), cardorama 116, cloudreve 130,
bricktag 131, ose 120.

- Redis: **runs today on the branches of Section 8.**
- lostintime: nginx and CPython both run already. Expected gaps: whatever its WSGI/ASGI
  server asks for (uvicorn runs inside Frigate), its database driver, static files on a
  store mount.
- cloudreve: one Go binary with SQLite. Go's runtime is proven by go2rtc. Expected gaps:
  large uploads to the store, `fallocate`, `sendfile`, `inotify`.
- cardorama, bricktag, ose: I have not seen what they run beyond the inventory's rating.
  Each needs a read-only look at its unit files or compose file before it can be assembled.

PrismOS gains: `fadvise64` and `fallocate` (accept; the store grows files on write),
`/proc/self/smaps` (Redis asks at start, tolerates its absence), `inotify` (ENOSYS first,
then real change notices from casd), a socket limit that fits services (a pool of 50
client connections is above `SOCKETS_PER_PERSON` = 32 for anything that runs as a person),
a stable address per workload (static, or a DHCP reservation by its fixed MAC) and a
gateway route per web UI.

Quick test: one `test_services.py` case per service, each under a minute.

Exit: all six pass in QEMU with per-program linuxd, then one of them (Redis is the least
risky: its data is a file) replaces its guest for a week with the guest kept stopped.

### Stage 2: media applications on the cloud store

Guests: jellyseerr, jellyfin 108, photoprism 125, sonarr, radarr, prowlarr, transmission.
Order as the container-workloads proposal has it: Jellyseerr (Node.js, SQLite), Jellyfin
(.NET 8, FFmpeg), PhotoPrism (Go, TensorFlow, MariaDB), then the *arr family (.NET) and
transmission (C, many peer connections).

PrismOS gains:
- **.NET runtime**: large reservations with later commits, `membarrier`,
  `sched_getaffinity`, `/proc/self/maps`, `mincore`, signals for GC suspension, `inotify`.
- **MariaDB**: `fallocate`, `O_DIRECT` accepted, `io_uring` refused cleanly, `fsync` cost
  on the store (the fsync-real and db-pages branches).
- **Node.js**: libuv's thread pool, `epoll` with many timers, TLS client traffic.
- **Shares with permissions**: the SMB client is anonymous or guest, unsigned, dialect up to
  3.0.2. The media guests write (downloads, metadata), so named users with signing, and a
  rule for which workload may write where (declared shares do the second part).
- **Many connections**: transmission and the *arr indexers hold hundreds of sockets. This
  needs the per-request network cost of Section 8 brought down, not only the limit raised.

Quick test: each runtime first as a 20-line program (a .NET "hello" that allocates, forks
threads and watches a folder; a MariaDB that creates a table and survives `kill -9`), then
the application against `tools/smb_server.py` with a seeded library of a few files.

Exit: direct play of a file from the test share through Jellyfin in a browser, a PhotoPrism
index of a folder, a Sonarr that talks to a transmission, all in QEMU.

### Stage 3: one GPU, several workloads

Guests: frigate (VM 136 today), then jellyfin's transcodes, ollama 123, immich 118,
openwebui 141. See Section 5: this stage is mostly a decision about CUDA.

### Stage 4: storage

See Section 6. Until it is decided, every stage above uses the SMB share the host exports
today and nothing on the cloud store changes hands.

### Stage 5: the appliances

hassos, truenas, Windows 11, kali, mail and the rest of the "not candidates" list. No
PrismOS work is proposed here until Josh says, per guest, which of move, retire, replace
or virtualize applies (Section 9). A hypervisor service (`vmd`: VT-x, EPT, virtio devices
served by PrismOS processes) would cover all of them at once and is the largest single item
this roadmap could contain; it is listed so the alternative is visible, not recommended.

### Stage 6: taking over the host

1. **Grow the VM.** As guests retire, their memory and cores go to the PrismOS VM. SMP is
   measured to 24 vCPUs (`bench_smp.py`); nothing has run above 16 GiB. Quick test: QEMU
   with `-m 28G -smp 16` running the Stage 1 and 2 checks at once.
2. **Join, do not reinstall.** With the cluster-join proposal built (node certificates,
   the data secret delivered after admission), a second PrismOS node can be started on the
   host beside the first, workloads moved live (W3, already built), and the first retired.
   This is also how the host's own hardware would be taken over if Proxmox goes: boot the
   live media on the metal, join, move. Quick test: `test_cluster_setup.py` extended to a
   join by certificate and a workload move between two QEMU nodes.
3. **Bare metal (optional).** Needs NVMe and AHCI drivers, the host's NIC (Intel, not
   virtio), USB input, ACPI power and reset, microcode and firmware handling, and a
   recovery path that today is "the Proxmox console". Staying a guest of a thin Proxmox
   costs a few percent and keeps snapshots, a console and a rollback.

## 5. GPU sharing

One RTX 2060 (6 GiB). `gpud` is a native driver that owns the card; Linux programs reach
it through a buffer broker and service-authorized permits, not through `/dev/nvidia*`.
Frigate's detector and decoder are native PrismOS paths for that reason.

What several workloads need:

- **Scheduling**: a channel per client with time slices, so a long LLM generation does
  not starve Frigate's detector. Today's measure is "the wait for the card" under load in
  `docs/frigate-gpu.md`.
- **VRAM budgets** per workload in its manifest, enforced by gpud, with a clear refusal.
  6 GiB does not hold a detector, a decoder, a transcode and a 7B model at once.
- **Cleanup on death**: DMA lifetime across a client's crash (gate 1 of the remaining GPU
  gates).

The hard part is not sharing but **what the applications call**. ollama, immich's machine
learning and PhotoPrism's TensorFlow call CUDA; Jellyfin's FFmpeg calls NVENC/NVDEC. PrismOS
has no CUDA driver API and `docs/frigate-gpu.md` says plainly that copying libraries is not
enough. The options:

| Option | Covers | Cost |
| --- | --- | --- |
| Native replacements per job | LLM (`llm` exists), detection (built), decode (in progress), encode (unbuilt) | Each application needs an adapter; immich and PhotoPrism ML stay on the CPU |
| Implement the CUDA driver contract for Linux programs | Everything, unmodified | Very large and open-ended; tracks NVIDIA's releases |
| Keep one small Linux VM that owns the GPU for CUDA applications | Everything, today | It is a second VM: the goal is not met, and the card cannot be in both |

Quick tests exist only for the first row: two native clients (detector and `llm`) at once
on the card with budgets; that needs VM 136's hardware and therefore the GPU thread.

## 6. Storage

Facts from the inventory: the 47 TB pool holding skydrive and Frigate's recordings is
striped with no redundancy, `/mnt/photos` is 89% full, and four stopped VMs point at a
storage that no longer exists. Today the host serves the pool over Samba and virtiofs.

| Option | What PrismOS must gain | Risk |
| --- | --- | --- |
| A. Host keeps ZFS and Samba; PrismOS is an SMB client | Signing, named users, reconnect under load (most exists) | None to the data. Proxmox stays a file server, which is fine while it stays a hypervisor |
| B. The truenas guest's job moves into PrismOS: an SMB server over the store | An SMB2/3 server (`prism-smb` is a client codec), users mapped to PrismOS accounts, the store on large disks with redundancy (CasFS has replicas between nodes, not RAID within one) | The data has to be copied onto disks PrismOS formats. There is no second copy of 47 TB today |
| C. PrismOS reads ZFS | A ZFS implementation | Rejected in the cloud-store proposal; still right |

Recommendation: A through Stage 3. B only after a backup target exists, as its own
project, with the copy rehearsed in QEMU on small disks (`-drive` images, kill a disk,
check the store).

## 7. Memory

The host has 32 GiB; 27 were in use and it was swapping while VM 150 ran. VM 136 pins
12 GiB. Retiring the Docker Frigate VM 150 frees 12 GiB and is the first easy win.

A VM per service pays for a kernel, a page cache and a fixed allocation each. One PrismOS
node pays once. For that to become real numbers:

- every workload's manifest states a budget, and `ps` shows resident memory against it;
- the budget is enforced per linuxd instance (Stage 0), so "over budget" is that
  workload's ENOMEM;
- shared program images are counted once (forked-memory step 4 does this within a
  program; across programs it is the image-cache item parked in the per-program proposal).

### 7.1 The host's own memory (hypervisor side)

One large guest changes what the host must leave alone. Seen by the GPU thread on
2026-11-20 (a correlation, not a controlled test): hours after a start VM 136 slows down
(Frigate at 3 to 4 of 5 frames, 2.75 host cores) with only TrueNAS beside it. The host's
ZFS cache (ARC) grows toward its limit of 31 of 32 GiB, Proxmox's `ksmtuned` then turns on
KSM page merging, and `ksmd` burns about 17% of a CPU to merge 129 MB.

A plan for 32 GiB with one PrismOS VM, to be set by Josh on the host (nothing here was
changed):

| Consumer | Today | Proposed |
| --- | --- | --- |
| PrismOS VM | 12 GiB pinned (GPU passthrough pins all of it) | Grows as guests retire; pinned memory cannot be ballooned or merged, so it is a hard reservation |
| ZFS ARC | Limit 31 GiB | `zfs_arc_max` at a fixed figure (8 GiB while the host still serves the pool, less once it does not) |
| KSM | On when the host runs low | Off for the PrismOS VM (`qm set <id> --allow-ksm 0`) or `ksmtuned` stopped: one guest has nothing to merge with |
| Host and other guests | The rest | 2 to 3 GiB for Proxmox itself; every remaining guest's allocation counted against the total, no overcommit |

The rule: pinned VM memory + ARC limit + other guests + 3 GiB must stay under 32 GiB, or
the host swaps (as it did with VM 150 running). A PrismOS test for its side: the Frigate
serve check for an hour in QEMU with host memory pressure simulated is not meaningful;
this one is measured on the host, by the GPU thread, before and after the change.

Measured here: Redis with 450,000 small keys, 68 MiB of its own; a linuxd instance costs
about 5 MiB of stacks. A planning table per guest (configured memory in Proxmox, expected
budget on PrismOS) belongs here once each Stage 1 service has run; the full per-guest
inventory table is in the project files, not in this repository.

## 8. First trial: Redis (2026-11-20, QEMU only)

Unmodified Redis 7.2.9 from Alpine 3.20 (dynamic musl, OpenSSL), assembled by
`tools/build_redis_probe.py`, run by `linux/redis/redis.manifest.toml`, checked by
`tools/test_services.py`: strings, counters, lists, hashes, expiry, a 4 MiB value, a
pipelined load, 50 connections at once, SAVE, BGSAVE under writes, and a restart that reads
`dump.rdb` back from the store. It passes with the node-wide linuxd and with
`PRISM_LINUX_INSTANCE=1`, on 2 and 4 CPUs.

What it took:

| Found | Fix | Branch |
| --- | --- | --- |
| `dir /data` failed: `chdir` into a store mount was refused (EACCES) | The folder gets a placeholder in the private tree; relative paths resolve through the mount; `fchdir` on a store folder too | `linuxd-chdir-mount` |
| 50 clients connecting at once: all but the first 8 were reset. smoltcp has no SYN queue and linuxd capped the backlog at 8 sockets | netd looks at queued connection requests before smoltcp does: each claims a listening socket, more are made up to the listener's backlog (64 at most), requests beyond it are dropped so the peer retries; linuxd passes the program's real backlog | `netd-listen-backlog` |
| In-guest `redis-benchmark -c 50`: 1,000 to 1,400 requests/s, p50 16 to 25 ms. Every `epoll_wait`, and every wake-up of one, made a call to netd per connection (330,000 calls in 30 s carrying 4 bytes each) | `net::TCP_READY`: the readiness of a whole epoll or poll set in one call per network. 2,700 requests/s, p50 9.7 ms | `linuxd-epoll-ready` |
| The ramdisk outgrew its slot with Redis in it | Services are optional programs on a probe volume (`probe-boot --service`) | `service-trials` |

Figures (WHPX on the development PC, 2 vCPUs; comparisons within one machine only):
pipelined SET from the host 126,000 to 153,000/s; 50 host connections 5,000 to 7,000
commands/s through QEMU's user network; in-guest benchmark as above.

**Still slow, and the main performance item this trial leaves:** 2,700 requests/s for
small requests on 50 connections is one to two orders of magnitude below Linux on the same
hardware. A request still costs about six calls between linuxd and netd and two
notification wake-ups. Next steps, in order of expected gain: readiness kept in memory
shared between netd and linuxd so a wait makes no call at all; received bytes handed over
with the wake-up instead of fetched after it; netd's single lock (`STACK`) split per
network. Frigate's detect FFmpegs make about 85% of VM 136's Linux syscalls (GPU thread),
so the same work pays there. Measure on KVM before and after: WHPX makes cross-CPU
wake-ups look worse than they are.

Seen and left: `fadvise64` (syscall 221) unsupported, `/proc/self/smaps` missing (Redis
continues), `LASTSAVE`-style one-second clocks are fine.

### 8.1 Second round (2026-11-20): where a small request goes, and the update site

Profiled with the kernel's profiler (`PRISM_KERNEL_PROF=1`, `PRISM_TEST_PROF=1
tools/test_services.py --bench`). In the in-guest benchmark netd used 59% of the CPU:

| Found | Fix (branch `netd-request-cost`) |
| --- | --- |
| 26.8 million `Uptime` system calls in 25 s: the RTSP stall watch read the clock for every connection at every poll | The clock is read only for a watched connection |
| 6.5 notification signals per request: every send woke the poll thread (a signal, a wake-up on another CPU, its wait for the lock) | The serve thread polls itself after a send (`poll_here`); the poll thread is woken only for a sooner timer |
| A frame mapped and unmapped for every read (127,000 of each) | A read of up to 920 bytes comes back in the reply; no poll follows it unless the buffer was half full |

In-guest `redis-benchmark -c 50`: 2,700 requests/s before; 4,300 to 5,600 after on
2 CPUs (p50 3.9 to 4.9 ms), **9,100 on 1 CPU**, 3,700 on 4. The stress cases gained too
(`relay` 0.6 to 2.6 MiB/s, `loopsend` 1,652 to 2,312 responses, `notify` 406 to 2,264
tasks in the same time).

**More CPUs are slower than one.** What remains is calls and wake-ups that cross CPUs: a
Linux thread on one CPU calls netd's one serve thread on another, and each direction is an
inter-processor interrupt (5.8 per request). Under WHPX those are very expensive; on KVM
less so, but the shape is the kernel's: a caller visits the endpoint's CPU and goes home.
The fix is not in netd: either netd (and casd) serve on every CPU as linuxd does, or a call
to a waiting server runs it on the caller's CPU. That is a scheduler decision in the SMP
proposal's territory and I did not change the kernel unattended. It is the next
performance item, and it should be measured on KVM first.

**TCP_NODELAY** was accepted and ignored (every `setsockopt` was). It now reaches netd
(`net::TCP_NODELAY`, branch `tcp-nodelay`), for a connection and for the connections a
listener accepts. Redis, nginx and hiredis all set it. Its effect is not visible in these
tests (see the packet-rate note below); it is there because a server that writes header
and body apart otherwise waits for the client's delayed acknowledgement.

**The update site (guest 119, lostintime)** is nginx serving static files and large
downloads in front of a Python standard-library service with SQLite. `tools/
build_alpine_service.py site` assembles unmodified nginx 1.26 and Python 3.12 from 20
Alpine packages (dependencies resolved from Alpine's index, each file pinned by SHA-256
in a lock file): the profile-driven assembler of Stage 0, one profile so far. The
application is a stand-in of the same shape (`tools/fixtures/site-app.py`), started with
nginx by a Python first process. `tools/test_services.py --service site` checks static
files, gzip, a 404, the proxied service (rows in SQLite on the store mount, WAL), a 32 MiB
download whole and by range against its digest, 48 keep-alive clients on each kind of
request, and a restart. **It passed on master as it was**: no linuxd or netd change was
needed. 13 to 15 MiB/s for the download, 1,100 static requests/s, 500 to 600 proxied.

Those request rates are the test host's, not the guest's: QEMU's user network on this PC
moves about 12,000 packets a second whatever is on the other end (Redis from the host
tops out at the same packet rate). Rates through the host are good for "does it work under
load", not for comparing builds; the in-guest benchmark is the figure to compare.

Seen and left: nginx's `io_setup` (Linux AIO, syscall 206) is unsupported and nginx goes on
without it; `/proc/self/fd` is missing, so Python's `subprocess` closes descriptors one
by one; the guest's uploads arrive by `scp` (an sshd), which this trial does not cover:
PrismOS's own upload path or a share would replace it. The test also found that QEMU's
forwarded port resets connections made faster than it accepts them, on the host: the
check connects its clients one after the other.

## 9. What only Josh can decide

1. **Which end** of Section 1: all services on PrismOS with Proxmox kept as a thin layer
   (recommended), or bare metal as well.
2. **The appliances**, per guest: hassos, truenas, Windows 11, kali, mail, tailscale,
   netboot, code, prod-prox, the NAS. Move to piper, retire, replace, or accept that the
   host keeps more than one guest. And prism-pkg: the package host itself has to live
   somewhere that is not PrismOS, or PrismOS needs a way to build Linux programs.
3. **CUDA** (Section 5): native replacements only, with immich/PhotoPrism ML on the CPU and
   ollama replaced by `llm`; or a long CUDA project; or a GPU VM kept.
4. **Storage** (Section 6): A now is assumed. Whether B ever happens, and what the backup
   target is for a 47 TB stripe with no redundancy, regardless of PrismOS.
5. **The first real cutover**: which guest, when, and how long the old one is kept. Every
   cutover stops a guest and so needs Josh's go each time.
6. **Host memory settings** (Section 7.1): the ARC limit, KSM off for the PrismOS VM.
   Host changes are Josh's.
7. **Housekeeping the inventory found** (not PrismOS work): the four stopped VMs pointing at
   the missing `frigate` storage, VM 150's retirement, `/mnt/photos` at 89%, container 127's
   disk at 99%.
8. **Addresses**: does a replaced service keep its guest's IP (clients unchanged, needs
   the guest off), or get a name through the gateway and clients are repointed?
