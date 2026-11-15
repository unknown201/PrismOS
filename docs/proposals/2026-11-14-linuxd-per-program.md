# linuxd: one instance per program (S4), design and stage order

Status: design note, revision 2, 2026-11-14 (answers to the bring-up thread's review in Section 4). Nothing here is implemented. Written against
master b06df95 (after 2b3a152 and 5.6 of the waiting-core proposal). It is stage S4 of
`2026-11-13-linuxd-waiting-core.md` (ADR-018 steps 2 and 3, roadmap 4g) and does not restate
Section 4.2 *Isolation model* or ADR-018; it says how today's code gets there and in what
order.

Note: the *Isolation model* paragraph of Section 4.2, ADR-018 and the 4g row are in the
main checkout's working tree (`docs/PrismOS-Specification-V6.md`, uncommitted), not yet on
master.

## 1. Where the code is today

| Piece | Today | What makes it node-wide |
|---|---|---|
| Start | `init` starts one `linuxd` service (`user/init/src/main.rs`) with netd's endpoint at ARG1, the store and fabric endpoints at ARG2/ARG3 **with DERIVE**, sharefsd at ARG4 | One supervisor, machine authority |
| Identity | `remote::act_as(badge)` sets the serving thread's owner before each task's call; `remote::caps_for` mints store and fabric copies per owner (cached, 64 at most) | Ambient identity per thread, DERIVE |
| Spawn | `procd::spawn_linux` creates the FOREIGN_ABI root process, sets **linuxd's** endpoint as its supervisor, sends `linux::EXEC` with the process, console, ELF, rootfs, net/gpu/detect caps and the owner badge | procd tracks the root Linux process, not a supervisor |
| Budget | `spawn_linux` ignores the principal's pool: every frame linuxd maps into a Linux process comes from linuxd's (the machine's) pool | Budgets do not apply |
| Namespaces | `/dev/shm`, memory mounts, Unix names keyed by principal (`shm::drop_owner`, `unix::has_names`); `/proc` filters by principal; pids, pipes, file locks, the 94-slot table, the vfork route table, the image cache are one per linuxd | Separation by bookkeeping |
| Lists, moves | `ps` asks `linux::LIST` of the one linuxd; `EXPORT`/`IMPORT` for migration go to it | One address |

Everything else (serve threads per CPU, mailboxes, store workers, the event thread, the
mirror, open file descriptions, vfork) is per linuxd already and works unchanged per
instance (5.6).

## 2. Design

**The instance is a native process of the program's principal.** procd loads the linuxd
ELF (store `program:linuxd`, else the ramdisk) with `loader::spawn`, as for any native
program, charged to `pool_for(badge)`, and grants it:

| Slot | Capability | Rights |
|---|---|---|
| MEMORY_POOL | the principal's pool | as native programs |
| ARG0 | a fresh endpoint, the instance's own (procd keeps a SEND copy) | RECV, SEND, GRANT |
| ARG1 | the program's network endpoint (its vif, else `outbound_cap(badge)`); never netd's main endpoint | SEND, GRANT |
| ARG2 | store, minted with the badge | SEND, GRANT, no DERIVE |
| ARG3 | fabric, minted with the badge | SEND, GRANT, no DERIVE |
| ARG4 | sharefsd, only when a mount names `share://` | SEND, GRANT |
| ARG5 | console | SEND, GRANT |
| ARG6, ARG7 | gpud (gpu-buffer), detectd (gpu-detect), only when granted | SEND, GRANT |

Then procd sends `linux::EXEC` to ARG0 with what it sends today minus the process
capability; `NETWORKS` (several networks) goes first, as today. The instance creates the
root FOREIGN_ABI process itself, as fork already does (`process.rs`), points it at its own
per-CPU endpoints, and starts it. procd's `Proc.cap` is the **instance's** process
capability: `ps`, `kill`, `stop`, exit tracking, the process limit and migration address
the instance.

**Identity is the instance's.** `act_as`, `caps_for`, the `CAPS` table and every
`principal_of(t.owner)` key go: the store, fabric and share calls use the fixed slots.
`Task.owner` stays only as the badge the instance was started with (gpu permits, logs).

**Budget.** The instance's frames, and so every frame it maps into its Linux processes,
come from the principal's pool. An instance over its budget fails its own `mmap`, `fork`
or exec with ENOMEM (the 28a5bce path) and nothing else on the node notices.

**Life.** The instance ends (ThreadExit of its threads, so its kernel exit notification
fires) when the last task of its program has ended and been reaped; procd sees the
program end as for a native one. procd kills a program by destroying the instance.

**The kernel takes the program down with its instance.** Today destroying linuxd would
drop its process capabilities, but the Linux processes' threads hold their process alive
and stay blocked on a supervisor endpoint nobody receives on. New: a process created with
`ProcFlags::FOREIGN_ABI` records its creator (a `Weak<Process>`); when the creator is
destroyed (`ProcDestroy`) or its last thread dies, the kernel destroys the foreign
processes it created. This is what makes `kill` of an instance, and a crashed instance,
end the program, with no orphaned threads or frames. Native processes are unaffected.

**Threads per instance.** Each instance starts the event thread, the store workers, the
fallback serve thread and one serve thread per CPU (64 at most). On a 16-CPU node that is
about 20 threads per program, each with a 256 KiB stack allocated up front
(`USER_STACK_SIZE`, `thread::spawn`): about 5 MiB of stacks per instance, charged to the
program. First version keeps per-CPU serving (it is what S0-S3 are measured with); if
instance start-up or memory says so, a small program starts with fewer serve threads and
grows on demand.

**What becomes the instance's by construction.** Pids and the 94-slot table, the vfork
route table, pipes, socket pairs, Unix socket names, `/dev/shm` and memory mounts, file
locks, `/proc`. The 2b3a152 rule (names die with the instance) holds with no code: the
instance's death is the namespace's. `shm::drop_owner`, the principal keys of `shm` and
`unix`, and the `/proc` principal filter are deleted.

**What is lost, and what is kept.**

- *The image cache across programs* (5.3). Per instance, Frigate's ffmpegs still share one
  copy (one program); nginx and Frigate share nothing anyway. Two programs running the same
  large binary each hold a copy. Kept for later: read-only image frames from a common
  holder (casd's frames or a page-cache service), keyed by the bytes as now. Measured in the
  acceptance: free frames at Frigate's steady state before and after.
- *linuxd's own text per instance* (about 0.6 MiB: `loader::spawn` copies the image). Shared
  read-only text frames are a loader change for every program, later.
- *SCM_RIGHTS and shared memory between programs*: gone (ADR-018 says so).
- *Store metadata*: linuxd caches none, so nothing to invalidate. A future stat or
  negative-lookup cache must follow casd change notices (5.6).

**Migration.** `EXPORT` goes to the instance's endpoint. On the target, procd spawns an
empty instance for the principal (same grants), then sends `IMPORT` to it. The blob format
is unchanged; the `owner` it carries must equal the instance's.

**The full pass.** S4's table deletes it. It is load-bearing until S2 (deadlines off the
event thread), which is parked with the bring-up thread. S4 keeps it as is; deletion
waits for S2.

## 3. Stage order

Each stage keeps green: the regression, fork-churn, the wake-up fixture and `--stress`
(with today's known `timers` and `mixed` failures), and is measured with
`test_linux_loader.py --bench-io` (`tools/bench_io.py local`) against the same build in the
other mode where both exist.

| Stage | Content | Check |
|---|---|---|
| **S4.0** | linuxd runs in two modes from one binary: `service` (today, from init) and `instance` (one program, fixed identity, creates its root process, exits with its program). The identity code goes behind one function so both modes share every call path | Regression in service mode unchanged |
| **S4.1** | Kernel: foreign processes die with their creator (destroy and last thread). Kernel test: destroy a supervisor, its foreign children's threads are gone and their frames refunded | New kernel case; regression |
| **S4.2** | procd spawns an instance per Linux program (grants of Section 2, pool, EXEC to the instance), tracks the instance; `ps` asks each instance's `LIST`; `kill` destroys it. A `linux-shared` service word keeps a program on the node-wide linuxd for A/B runs | Regression, stress and bench-io in both modes on one build |
| **S4.3** | Migration through instances (EXPORT from the instance, IMPORT into a fresh one) | The two-node move case |
| **S4.4** | **Gate: store file locks and shared store-file mappings work across instances first** (4.8, 4.9.2). The node-wide linuxd leaves `init`; `act_as`, `caps_for`, DERIVE on store and fabric, the principal keys of shm/unix/procfs and the `linux-shared` word are deleted | Regression, stress, bench-io |
| **S4.5** | Roadmap 4g acceptance: two Linux workloads of different principals cannot signal each other or see each other's pids; one over its memory budget fails alone; killing one instance leaves the other serving | New QEMU cases |

Not in S4: the full pass's deletion (after S2), the cross-program image cache, dual-homed
workloads and Frigate behind the gate (S5).

## 4. Answers to the bring-up thread's review (2026-11-14)

**4.1 Cost per instance.** Measured in S4.2, estimated here for a 16-CPU node:

| Item | Today's code | Per small instance |
|---|---|---|
| Serve threads | one per CPU plus the fallback, 256 KiB stack each, mapped up front | 17 x 256 KiB = 4.25 MiB |
| Event thread, store workers | 3 threads | 0.75 MiB |
| linuxd image | `loader::spawn` copies it | ~0.6 MiB |
| Small-block heap | 64 KiB slabs mapped on demand, never returned (`prism-rt/small.rs`); Frigate's linuxd reaches tens of MiB, a quiet program a few slabs per size class | ~0.6-1 MiB |
| Task table | 94 `Option` slots; the 1 TiB mirror windows are address space, not frames | negligible |

About 6-7 MiB per quiet program, so twenty small programs would cost ~130 MiB, which is too
much. So S4.2 does not start a serve thread per CPU. An instance starts with the fallback
endpoint alone (the kernel's `supervisor` serves every CPU without its own endpoint) and
attaches a CPU's endpoint and thread only once that CPU has carried more than a threshold
of the program's calls in a second (S0-S3's per-CPU serving for busy programs like
Frigate, ~1.5 MiB for a quiet one). Start-up (`run` to the program's first syscall) is
measured in both modes. The 94-process table stays per instance: a program needing more is
a mirror-layout change, not an S4 one.

**4.2 What crossed programs and what it does now.** Today one table serves every Linux
program on the node:

| Thing | Before (node-wide linuxd) | After (instance) |
|---|---|---|
| Signals | `kill(pid)` reaches any Linux pid on the node, any owner; `kill(-1)` signals every other Linux process on the node (`process.rs::kill`) | Only the instance's own processes; another program's pid is `ESRCH` |
| Pid numbering | One counter for the node (`state::next_pid`) | One counter per instance, same starting value; two programs may show the same pid |
| /proc | Processes of the same principal (`procfs.rs` filter) | The instance's processes only |
| Unix socket names | Per principal: two programs of one principal could connect | Per instance; a second program gets `ECONNREFUSED`/`ENOENT` |
| SCM_RIGHTS | Within a principal, through those sockets | Within the instance |
| /dev/shm, memory mounts | Per principal; dropped when the principal's last process ends, and at a new instance if none is left (2b3a152) | Per instance; die with the instance (4.4 below) |
| Pipes, socket pairs, eventfds | Only inherited, so never across programs | Unchanged |
| File locks (flock, fcntl) on store files | One table per node: two programs locking one store file exclude each other | Per instance: two programs no longer exclude each other on a shared store file. Needs locks in casd to come back; noted, not in S4 |
| Image cache | Shared by every program | Per instance (Section 2) |

**4.3 vfork children and the kill path.** A vfork child's thread lives in the parent's
kernel process and its own kernel process is empty until exec. Both were created by the
instance, so both carry its creator link. Destroying the instance destroys every process
it created, including the parent that hosts the child's thread. Nothing of the program is
left to wait for a child end. Inside a living instance S4.1 changes nothing: a vfork child
killed before exec, `childend`, `vfork` and `exitbusy` take today's paths, and they run in
both modes. The instance's "my program has ended" test counts vfork children that have not
exec'd and unreaped zombies, not only root tasks, so it cannot exit under a vfork child.

**4.4 Shared memory and memory mounts.** Agreed: in instance mode the rule becomes "dies
with the instance", and the principal keys (`shm::drop_owner`, `has_names`, the principal
argument of `shm::open` and `unix::*`) go in S4.4. That touches the memory-mount code, so I
will ask first with the diff in hand. S4.2 leaves it as is: within one instance there is
only one principal, so the keyed code is correct, just redundant.

**4.5 Failure isolation test** (S4.5): program A (`stress-linux` load) and program B (a
counter loop writing to its store folder) under different principals; `kill` A's instance
under load. A's processes are gone and its frames are back in its pool. B's counters
(syscalls, bytes written, wake-up latency in linuxd's summary) do not move outside their
noise.

**4.6 Numbers.** bench_io before (master, this build) and after (S4.2 per instance against
`linux-shared`), locally. One VM 135 soak at the end needs Josh's written go in this
thread first, so I will ask then.

**4.7 Boundaries.** I will ask before changing storeop, memory mounts, casd or blkd. The
`linux-shared` switch stays in the regression, stress and test_vlan until S4.4.

**4.8 Gate on S4.4: file locks across instances.** Per-instance lock tables mean two
programs no longer exclude each other on one store file. For SQLite opened from two
programs, that is silent corruption. S4.0-S4.3 may ship that way because `linux-shared`
still exists, but S4.4 does not land until one of these is true:
(a) casd holds store file locks (flock and fcntl ranges, keyed by node and released when
the holder's handle or instance goes), the bring-up thread's lane, which I ask for through
the coordinator when S4.2 lands (two stages before S4.4); or (b) linuxd refuses, with an
honest error (`EAGAIN` on the lock, logged with both programs), a lock on a store file
that another instance has open with locks held. A QEMU case covers it: two programs, one
SQLite file, concurrent writers, `PRAGMA integrity_check` clean.

**4.9 Second review (bring-up thread's PC session).**

1. *Memory budget.* An instance and every frame it maps come from the principal's pool,
   so Frigate's working set (image cache ~780 MiB, `/tmp/cache` 1 GiB, `/dev/shm` 2 GiB,
   copy-on-write workers, slabs: 6-7 GiB on VM 135) must fit its limit, or start-up fails
   with ENOMEM. S4.2 gives Frigate's principal an explicit limit (authd `LIMITS`, the
   manifest's memory plus the mounts' sizes plus 1 GiB) and the `frigate-live-check` case
   asserts the limit is not hit. The rootfs archive frame (1.8 GB for Frigate) stays
   charged where it is made, to procd's (the machine's) pool: it is read-only, mapped by
   the instance, and is the node's copy of a package, not the program's working memory.
   The image cache (5.3) then counts against the program (point 8).
2. *Store-file mmap coherence.* MAP_SHARED of a store file is per linuxd: two programs
   mapping SQLite's `-shm` would get two page sets. This is now part of the 4.8 gate: S4.4
   needs either shared store-file frames across instances (casd hands out one frame set
   per node) or a refusal (`EBUSY`, logged) of a shared writable mapping of a store file
   another instance maps. The two-program SQLite case in 4.8 runs in WAL mode.
3. *Control path.* In an instance, ARG0 is the control endpoint only (EXEC, LIST, EXPORT,
   EXPORT_END, IMPORT, NETWORKS) with its own thread. Linux processes get a separate
   fallback syscall endpoint as their supervisor, plus the per-CPU endpoints once busy. A
   program with every serve thread in a call still answers `ps`, `stop` and moves.
4. *casd fairness.* Two store workers per instance means up to 2N calls queued at
   single-threaded casd. S4.5 measures a quiet program's store latency (stat, small read)
   beside a busy Frigate (bench_io `meta` and `enoent` cases in the quiet program).
5. *Instance end and the graveyard.* The instance ends only when the table is empty and
   the graveyard is empty (`state::end_instance_if_done`, called after `bury_the_dead`).
   Every task's own teardown (unmaps, process destroyed, child ends delivered) is done by
   linuxd first, in today's order. The kernel's creator rule only ever destroys processes
   when the instance is killed from outside, and then the whole program goes at once.
6. *Partly attached instances.* framepipe (200 ms bounds) also runs on an instance with
   only the fallback endpoint and on one with per-CPU endpoints, on 2 CPUs.
7. *Size limits and statfs* of memory mounts and `/dev/shm` move with the namespaces. In
   an instance they are the instance's; nothing in `shm.rs` or `sys.rs` changes before
   S4.4 (one principal per instance), and the S4.4 diff comes to the bring-up thread first.
8. *Image cache in the budget.* See point 1. `/proc/meminfo`'s image-cache line is the
   program's.

**4.10 Store file locks: the client interface linuxd will call** (casd builds it; agreed
2026-11-14). Today linuxd keeps POSIX record locks (fcntl F_SETLK, F_SETLKW, F_GETLK) in one
table per linuxd, owned by the Linux pid, and `flock` is accepted and does nothing. With
casd's locks, every lock on a *store* file goes to casd and linuxd's table keeps only
private (rootfs) and `/dev/shm` files.

Requests on the store endpoint, on an open handle (the instance's one handle per node,
`remote::Pin`):

| Request | Words | Reply |
|---|---|---|
| `LOCK` | handle, owner, start, end (u64::MAX = to end of file, open-ended as `l_len = 0`), kind (0 read, 1 write, 2 unlock), flags (`WAIT` 1, `TEST` 2) | 0: granted (`TEST`: no conflict). `EAGAIN`: conflict, with kind, start, end of one conflicting lock and `same_client` (1 when it is the caller's own handle, then also its owner). `PENDING` (only with `WAIT`): ticket |
| `LOCK_POLL` | ticket | 0 granted, `PENDING`, or `ECANCELED` |
| `LOCK_CANCEL` | ticket | 0 (the waiter left: a signal, a timeout, its exit) |
| `LOCK_NOTIFY` | cap = a notification, word = bit | 0. casd signals it when any of this client's tickets resolves; linuxd then polls its tickets |
| `LOCK_RELEASE` | handle, owner | 0. Every lock of `owner` on that handle (POSIX: any close of the file by that process, or its exit) |

- Owners are the client's: casd keys a lock by (handle, owner), so owners never collide
  across instances. linuxd uses the Linux pid for POSIX locks. For `flock` and OFD locks,
  which come later, it uses an open file description's id with the top bit set.
- Within one owner, POSIX rules apply: a new lock replaces, merges with or splits that
  owner's overlapping ranges, and unlock may split a range. Different owners conflict when
  their ranges overlap and either is a write lock.
- All of a handle's locks go when the handle closes, and all of a client's when the client
  dies. Pending tickets of a dead client are dropped. casd answers `EDEADLK` for a `WAIT`
  that would close a cycle it can see, or never does (Linux may miss cycles too).
- A conflict's owner pid goes back to the program only when `same_client`; otherwise
  `l_pid` is 0, since another program's pid means nothing here.

**Shared writable mappings across instances (4.9.2), on the same interface.** When an
instance maps a store file `MAP_SHARED` and writable, it first takes a `LOCK` write lock
at a reserved offset (the last byte, `u64::MAX - 1`, owner = an instance-wide token, no
`WAIT`). It holds that lock while any of its processes maps the file that way. A second
instance's attempt conflicts. Its `mmap` then fails with `EBUSY`, and linuxd logs it once
per program, naming the file. Within one program nothing changes. This needs no extra casd
request, and it lands with the locks, before S4.4.

## 5. Numbers to take

- **Reads and writes** (`--bench-io`, every case, casd counters beside): master before
  S4.2, then S4.2 per-instance against `linux-shared` on the same build. The store path is
  the same badged capability either way, so the expectation is no change; a difference
  points at serve-thread or pool effects.
- **Start-up**: `run` to first syscall, per program, both modes.
- **Memory**: an idle instance's frames (`top`), and free frames with the Frigate probe
  volume up, both modes.

## 6. Measured (local QEMU under WHPX, 2026-11-14)

- **A quiet instance** (hello-linux, 4 CPUs): 6 threads, 4.6 MiB mapped in linuxd itself
  (this includes the mirror of the program's own pages), the program's first instruction 32
  ms after the instance started. Twenty quiet programs cost about 90 MiB.
- **Reads and writes** (bench-io, one build, `linux-shared` vs instance; three alternating
  runs of the small-call cases, 8 s each): meta 529-594 vs 545-591 ops/s, randread 8.0-9.6k vs
  8.6-9.0k, randwrite 0.98-1.10k vs 0.80-1.08k, warmread 3.4-4.0k vs 3.5-3.7k. There is no
  difference beyond run-to-run noise. The single full runs' -18 to -24% were noise, and
  lowering the busy threshold to 200 calls/s changed nothing. Sequential writes are faster in
  an instance in every run (151-175 vs 291-430 ops/s of 1 MiB, p99 16-68 ms vs 17-19 ms),
  and so are the frigate case (+22 to +77%) and mixed (+26 to +41%). The cause is not
  established. My guess is that the program's store calls no longer share serve threads and
  store workers with the rest of the node's Linux work.
- **Suites in instance mode:** the `--python` regression (31 cases), the stress suite (`mixed`
  shows only its known S2 deadline failure; one-off misses of `mixed` and `steal` passed on
  rerun) and `--isolation`.

## 7. The default until S4.4

The node-wide linuxd stays the default until S4.4 and until each principal's memory limit
fits its program. Frigate on VM 135 needs `user limit svc:frigate memory` (about 8000
MiB) first, because the default for a service principal is a quarter of the node. A node
runs every Linux program in its own instance when the host sets `opt/prism/linux-instance`
(fw_cfg; `PRISM_LINUX_INSTANCE=1` for test_linux_loader, test_vlan and bench_io). A single
program does so when its manifest says `linux_instance = true`, as the isolation cases'
manifests do. The service word `linux-shared` still forces the node-wide linuxd.
