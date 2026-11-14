# linuxd: a waiting core that wakes the waiter, and one instance per program

Status: proposal, revision 1, 2026-11-13. Nothing here is implemented. Written against the
code as of commit 9443010. It is the "rebuild the waiting and locking core" step agreed on
2026-11-13, done together with the per-program `linuxd` of Section 4.2 (*Isolation
model*), ADR-018 and roadmap stage 4g, which this proposal does not restate.

## 1. Why

Frigate on PrismOS lost its Reolink recordings: netd's receive buffer for a camera stream
stayed full for 10-73 s at a time (soaks 67 and 68, `netd: rtsp ... receive buffer full`).
The camera was sending; ffmpeg was not reading, because it sat in `write()` on the pipe
that carries raw frames to Frigate's capture process, and that process was not woken when
ffmpeg wrote. The same bytes, read the same way from the PC, arrive intact (the external
stream test); the network path is not at fault.

The quick stress case `framepipe` (`test_linux_loader.py --stress`) reproduces it in 40 s:
133-164 of about 1100 frames arrive more than 0.5 s late, the worst after 1.5 s, and
linuxd's summary shows why: **kicks waited up to 2.2 s for the event thread**. Nothing is
lost. A change to a pipe names the tasks waiting on it, and one thread, linuxd's event
thread, then re-runs their parked calls. When every CPU is busy that thread waits its turn
like any other, and every wake-up in the node waits with it.

The rest of the soak findings have the same root:

- **One thread re-runs every waiting call.** Every wake-up of every Linux program passes
  through it; its latency is every program's latency, and its cost grew with the number of
  parked threads (8-12 s of each 30 s for Frigate's main process before targeted wake-ups).
- **Wake-ups name tasks, not threads, and registration is ambient.** A waiter list holds a
  task id taken from "the task this linuxd thread is handling"; checking another task's
  thread (a signal's check, from the sender's call) registered the wrong task (84848d9). A
  wake-up re-checks the task's threads that may be concerned, by key.
- **A safety net that is load-bearing.** The once-a-second full pass catches what a
  wake-up missed, so a missed wake-up costs up to a second instead of failing loudly. Three
  missing notification sources hid behind it (e433919, 84848d9 and the event thread's
  latency here).
- **One lock per process, held across calls to other services.** A store read or a netd
  call under the task lock holds every other thread of the process; the event thread then
  skips the busy task and comes back.

## 2. The waiting model

**Waiters belong to objects.** Every object a Linux call can wait for owns a wait queue:
pipe, socket pair, Unix socket, eventfd, timerfd, TCP and UDP socket, epoll instance,
signalfd, child exit (per process), signal arrival (per thread). A waiter is

    Waiter { thread: ThreadRef, interest: bits, wait: WaitId }

`ThreadRef` names the thread by its tid and its LThread generation (not the kernel thread
index, which is reused since 44410af). `WaitId` is the thread's current wait, a counter
bumped each time the thread parks.

**Register under the object's lock.** A call that finds an object not ready adds its waiter
in the same critical section, under the object's lock, in which it found it not ready.
There is no window in which the object can change between the check and the registration,
and the identity is the waiter's own, not an ambient "current task".

**The waker wakes the thread.** A state change, under the object's lock, takes the waiters
whose interest it satisfies. After dropping the object lock, the waking thread (a serve
thread handling the writer's call, netd's event drain, a timer) **re-runs each woken
thread's call itself**, on its own CPU, if it can take that thread's state; if the thread's
process is busy in another call, it leaves the wake on the process's *pending wakes*, and
the thread that holds the process releases it only after running them. No central thread
sits on the path, and nothing waits for a scheduler slot of a thread that has nothing to do
with the change.

**A wait that ends deregisters everywhere.** poll, select and epoll_wait register one
waiter per object. When the call completes (ready, timeout, signal, exit), it removes its
waiters from every queue, each under that object's lock, and bumps its WaitId; a wake that
arrives with a stale WaitId is dropped. A thread is never woken for a wait it has left.

**Deadlines** live in one timer queue per instance (a heap of (deadline, ThreadRef,
WaitId)), armed on the kernel timer; expiry is a wake like any other.

**The full pass becomes an assertion.** It runs once a second in debug builds, re-checks
nothing it does not have to, and counts any thread it would wake: the count must stay 0
and any non-zero entry names the object. It is removed in S4.

### 2.1 Signals and exit on a waiting thread

- A signal for a thread (or a process signal routed to a thread) is a wake on the
  thread's own signal queue: it ends the thread's wait like any other wake, the thread
  deregisters from every queue, and the call returns `EINTR` or restarts (`SA_RESTART`,
  `ERESTARTSYS` rules as today) before the handler frame is built.
- A thread or process that exits while waiting deregisters from every queue first (it is
  ended through the same "wait ends" path), then its LThread is freed. A wake that still
  names it carries a ThreadRef whose generation no longer exists and is dropped; the
  kernel's reuse of its thread index for a new thread cannot misdirect it, because a
  ThreadRef is not an index.
- A signal sent from another thread or process is delivered on the receiver's side: the
  sender queues it and wakes the receiver's signal queue; the receiver's own check (never
  the sender's call) decides, under the receiver's state, what completes. This removes the
  cross-task checks of `signal::poke`.

### 2.2 Futex waits

Futex waits are already the kernel's (the SMP proposal, S6): a thread blocked in `futex`
is parked in the kernel on the word's key and woken by `FUTEX_WAKE` without linuxd. They
stay there. linuxd only sees a futex call that the kernel bounces (an unsupported
operation, a timeout it must convert), and a signal for a thread blocked in a kernel futex
wait, which interrupts that wait through the kernel (`futex_cancel` today) and then follows
2.1. Futex words shared between processes of one program (shared mappings) are keyed by
the kernel on the frame, so they keep working within an instance; nothing in linuxd's
queues is involved.

### 2.3 Epoll

An epoll instance is itself an object with a wait queue and a **ready list**. Each item
subscribes to its object's queue with a persistent *item waiter* (not a thread): a state
change on the object puts the item on the instance's ready list (if not already there)
and wakes the instance's thread waiters, as Linux's `ep_poll_callback` does.

- `epoll_wait` collects from the ready list, re-checking each item's current readiness:
  level-triggered items that are still ready stay on the list; `EPOLLET` items leave it
  once reported, until the next edge; `EPOLLONESHOT` items are disarmed until
  `EPOLL_CTL_MOD`. It parks only on an empty list, registered on the instance.
- The item belongs to the open file description, as on Linux: `dup` and `fork` share it,
  closing the last descriptor of the description removes it from every epoll set.
- Nested epoll: an epoll item that is itself an epoll instance subscribes to that
  instance's queue like any other object.
- poll and select use the same queues with thread waiters (2), so a descriptor is waited
  on the same way whatever call waits on it.

### 2.4 Sockets: netd readiness reaches the waiter

Today netd raises one network bit for all sockets and linuxd re-checks every task parked
on the network. Instead each subscription names its socket: netd appends
`(handle, readiness bits)` to a small ring in a frame shared with the subscriber (one per
instance) and signals one notification; the instance's network thread drains the ring and
wakes the socket object's queue. The bits are cached on the socket object, but a call
always confirms with netd (or the data it brings back): a stale cache can cause a retry,
never a missed wake. A full ring falls back to "every socket of this subscriber changed".

## 3. Locks

The per-process `TaskCell` lock splits into:

| Lock | Holds | Held across IPC |
|---|---|---|
| process table (per instance) | pid map, process groups, sessions | never |
| fd table (per process, read-mostly) | descriptor → open file description | never |
| open file description / object (per object) | offset, flags, queue, buffers | never |
| memory map (per process) | linuxd's record of the mappings | never |
| signal state (per process and per thread) | dispositions, masks, queues | never |
| thread state (per thread) | registers, wait, WaitId | never |

**Order:** process table → fd table → object → wait queue; a thread's own state is taken
alone (a waker takes a woken thread's state after dropping the object lock). **No lock is
held across a call to netd, casd, gpud, procd or the kernel's IPC.** A call takes what it
needs (the object reference, the arguments), drops its locks, makes the IPC, then retakes
and revalidates through the open file description's generation (a descriptor closed or
replaced meanwhile gives `EBADF` or the call's documented race result, as on Linux).

**The heap is a lock too.** prism-rt's global allocator was one spin-locked first-fit list
shared by every thread of a service. Under five cameras on VM 135 (soak 80, 2026-11-13) a
quarter of all CPU samples were in it: every serve thread allocated on every poll and read
(FFmpeg makes about 4,500 of each a second per stream), and getpid averaged 6 ms because
serve threads waited for the heap, not for work. Taking the allocations off the socket path
(198bb3b, 9a1901a) took linuxd from 42% to 19% of the machine. The longer-term answer is an
allocator that does not serialise threads: size classes with a free list each (behind its
own lock or per thread), refilled in slabs, with only large blocks on a shared list, and no
allocation on a per-call hot path of the serve threads (fixed buffers on the stack or per
object, allocated once).

## 4. One instance per program (ADR-018 steps 2-3)

The instance is the only process that holds the program's Linux state, so the tables of
Section 3 that are global today (pipes, socket pairs, eventfds, Unix socket names,
`/dev/shm`, file locks, pids) become the instance's. procd starts the instance as the
program's principal from its pool, with only: store, fabric and share capabilities badged
for the principal without `DERIVE`; the workload's network endpoint(s); GPU-buffer if
granted. `act_as` and the per-task owner go.

### 4.1 What is shared, and with whom

Nothing crosses instances.

- **One program** (a workload's `exec` and everything it forks or execs: Frigate's Python
  processes, its ffmpegs, go2rtc and nginx when Frigate's start script starts them) is one
  instance. Inherited descriptors, pipes, socket pairs, Unix sockets, `/dev/shm` segments,
  file locks and shared mappings work across its processes as on Linux.
- **Two programs of one workload** started separately by procd (two entries of a manifest,
  or a person's second `run`) are two instances: nothing is inherited between them, each has
  its own `/dev/shm` and Unix socket namespace, and they talk over the internal network
  (Section 5.7) or the store, like two hosts. A program that needs its helpers to share
  memory or Unix sockets starts them itself, inside its instance.
- **Two workloads** are two principals and two instances; the kernel keeps them apart
  (Section 4.2 *Isolation model*).

## 5. Staging

Each stage keeps green: the regression (31 cases), fork-churn, the wake-up fixture, the
stress suite (`--stress`) and the conformance suite once it exists. A stage that needs the
stress suite red to start says which case it turns green.

| Stage | Content | Turns green |
|---|---|---|
| **S0** | Per-thread waiters registered under the object lock, for pipes, socket pairs and eventfds; the waker re-runs the woken thread's call (pending wakes on a busy process); the event thread keeps deadlines, the network and the assertion pass | `framepipe` |
| **S1** | Epoll ready lists; poll/select on the same queues; WaitId deregistration; signals as wakes (2.1) | epoll churn, signals-to-parked stress cases |
| **S2** | netd's per-socket readiness ring; sockets on the same queues; the event thread is gone | socket-behind-pipe stress case |
| **S3** | The lock split of Section 3; no lock across IPC | slow-store stress case |
| **S4** | ADR-018 steps 2 and 3: badged capabilities, an instance per program, per-instance tables; the node-wide linuxd leaves `init`; the full pass is deleted | the isolation acceptance of roadmap 4g |
| **S5** | ADR-018 step 4: dual-homed workloads, Frigate behind the gate | Frigate end to end |

**S0 first** because it is the smallest change that removes the central thread from the
path that broke recordings: the pipe, socket-pair and eventfd objects already have waiter
lists (`wake::Waiters`), which become per-thread waiter queues, and the woken thread's
call is re-run by the waker instead of being queued for the event thread. Sockets, epoll
and the deadlines keep today's path until S1 and S2.

## 5.1 vfork that shares the parent's memory

Measured on VM 135 (soak 83, linuxd's map/unmap counters by site, per 30 s): fork 46-54k
calls, teardown 23-27k, munmap 25-31k, out of 50-63k maps and 50-60k unmaps in all. Frigate
starts its FFmpegs and helpers through `subprocess` (CPython's `_posixsubprocess`:
`clone(CLONE_VM | CLONE_VFORK)` on a stack of its own) and glibc's `posix_spawn` (the
same); linuxd treats both as a full fork, copies every mapping of a large Python process,
and tears the copy down at the child's exec a few milliseconds later. vfork 0.48 s and
exec 0.5-1.2 s on average on that VM.

**Semantics** (Linux's): the child shares the parent's address space until it execs or
ends; it has its own pid, a copy of the descriptor table (shared with CLONE_FILES), a copy
of the signal dispositions and its own pending set and mask. Only the calling thread of the
parent waits, until the child execs or ends (or is killed); the parent's other threads run
on. A signal for the waiting thread is held until it is released. Plain `vfork` runs the
child on the parent's stack, which is why the parent thread must not run meanwhile; the
`clone` form gives the child a stack of its own. True `fork` is unchanged.

**Design.**

- At vfork, linuxd creates the child's kernel process at once, **empty** (no mappings),
  and gives the child task that process's kernel pid, as any task has. The child's
  thread, however, is created in the **parent's** kernel process, with the child's
  registers (its own stack for `clone`, the parent's for `vfork`), so it runs on the
  parent's page tables.
- **Routing.** The kernel badges a foreign thread's calls by its kernel process, so the
  child's calls arrive under the parent's kernel pid with an unknown thread index. A
  route table `(parent kpid, thread index) -> child kpid`, consulted first in
  `handle_syscall_in`, `handle_fault_in` and `handle_interrupt_in`, sends them to the
  child's task.
- **The child's memory record** is a borrowed view of the parent's (`Mm::borrowed`):
  reads and writes of the program's memory (paths, argv, `write_bytes`) go through the
  parent's mirror; nothing is unmapped when the view goes. A child call that would
  change the address space (mmap, munmap, mprotect, brk) is rare after vfork and not
  done by `_posixsubprocess` or `posix_spawn`: it **promotes** the child to a real fork
  first (the copy made then, its thread moved into its own process), so behaviour stays
  Linux's either way.
- **The parent's calling thread** parks in `Wait::Vfork { child }`; signals for it wait
  (as `Wait::Store`). It is released, with the child's pid as the result, when the
  child's thread leaves the parent's process: at execve, at exit or exit_group, or when
  the child is killed.
- **execve in the child** loads the new image into the child's own (still empty) kernel
  process, creates its main thread there, destroys the thread in the parent's process,
  drops the route and releases the parent. Nothing of the parent is copied or unmapped.
- **exit before exec** destroys the thread in the parent's process, finishes the child
  task as any other (its empty process destroyed, the borrowed view dropped without
  unmapping), and releases the parent.

**Tests** (QEMU, conformance and stress): `posix_spawn` and `subprocess.run` results,
exit statuses and descriptors (CLOEXEC, dup2 in the child); plain `vfork` + `_exit`
and `vfork` + `execve` on the parent's stack; the parent's other threads running while
one waits; a signal to the waiting thread delivered after release; the child killed
before it execs; a child that mmaps before exec (promotion); fork-churn and the
subprocess-heavy Python case. Measured by the map/unmap counters per 30 s before and
after.

## 5.2 casd answers while it commits

With the task locks out of the way (S3), the store's own queue is the wait: casd serves
one request at a time, and a commit runs inside one. On VM 135 with five cameras
recording, commits fire every few seconds (the policy: 250 ms quiet, 5 s age or 32 MiB
dirty; an fsync, delete or tag past the intent log's 4 MiB) and each spends about 1.2 s in
**materialize**: for every dirty file, re-read its new data, cut it into content-defined
chunks, hash and encrypt each chunk and write it to the data device. A stat, a lookup or a
directory listing arriving meanwhile waits for all of it (287 ms on average for
newfstatat in soak 84, with casd 86-91% busy). blkd serves one request at a time below
that (queue depth 1), so every device write of a commit is a round trip on its own.

**First step (under a day): materialize ahead, in bounded steps.** `Pool::materialize_ahead
(budget)` materializes dirty files a few MiB at a time on casd's tick while anything is
dirty, and casd serves its queue between steps. Materialize already keeps a file's
chunks before its first change, so a recording that keeps growing is chunked as it grows
instead of all at once, and the commit itself is left with the last few chunks, the tree,
the bitmap and the superblock. A metadata request then waits for one step at most, not a
commit. Nothing changes for durability: chunks written ahead are reachable only from the
next commit's tree, as today's are; a crash before it leaves them for the cleaner. Host
test: the recording pattern of `crates/prism-casfs/tests/recording.rs` with the commit's
materialize time and the longest step measured.

**Later, in order of cost:** commit as a resumable job (its tree, bitmap and flushes as
steps too, client requests that need durability answered when it completes); blkd with
several requests in flight and casd's writes made as one batch per step; a second casd
thread for read-only metadata over the last committed tree (a snapshot by generation),
which is what makes lookups independent of writes altogether.

## 5.3 One copy of each program image

An exec of a binary from a program's root file system (Frigate's ffmpeg, python) copies
the whole image into fresh memory: about 150 MB for each ffmpeg, a dozen of them on VM
135, while free memory at Frigate's steady state is 0.3-1.1 GiB. An exec that could not
get its copy failed past its point of no return and the program was killed (soak 89: the
door camera at 0 fps for good). Files on the store are already mapped from shared frames
(`SharedFrame`, private file mappings); root-file-system images are not.

**Design.** linuxd keeps an image cache keyed by the image's content (its BLAKE3, which
the archive index already has or computes once): one `SharedFrame` per image holding its
file bytes, filled on first exec. The loader maps each load segment privately from it
(`map_private_file`, as for store files): text and read-only data are shared frames for
every process of that binary, writable data and RELRO pages are copied on first write
(the existing copy-on-write of private file mappings), bss stays anonymous and lazy. The
interpreter (ld-linux) gets the same treatment. fork shares the frames as any private file
mapping; a vfork child execs into its own process with the cache's frames. **Lifetime:**
an entry lives while any process maps it; with none, it stays until memory is short (the
exec check of 5.1's ENOMEM path, or the pool under a quarter free) and is then dropped,
oldest first. **Checks:** two processes of one binary map the same physical frames for
text (`MemQuery`); a write to .data in one is not seen in the other; exec/exit churn
leaves the cache's frame count bounded by its entries; mprotect and mmap over image
ranges behave as before; free frames at Frigate's steady state before and after.
**Who may map an entry:** only a process whose exec or mmap resolved, through its own
file system, to a file holding those very bytes (the cache is keyed by them, not by a
name); the cache gives no process frames of a file it could not open and read itself.
Built as 61a5e26 (keyed by the bytes' identity in the shared root-file-system cache).

## 5.4 Open file descriptions shared, as on Linux

linuxd keeps a file's position and status flags in each descriptor, and copies them
into a forked child's descriptors and into dup's. On Linux both belong to the open file
description, shared by every descriptor that came from one open (dup, fork, SCM_RIGHTS):
a parent and child writing one log file through it never overwrite each other, and
O_NONBLOCK set by one is seen by the other. `storeraces` shows the loss: of 400 bytes
written through one description by a parent (lseek to the end, write) and its child,
358-360 land.

**Design.** An `OpenFile { file: FdKind, flags: AtomicU32, pos: Mutex<u64> }` behind an
`Arc`; a descriptor is (`Arc<OpenFile>`, its own close-on-exec flag). open makes a new
one; dup, fcntl(F_DUPFD), fork and SCM_RIGHTS clone the Arc. read, write and lseek take
the position lock for the call (as Linux's f_pos lock), a store call deferred unlocked
(S3) reserves its range under it and settles under it; fcntl(F_SETFL) changes the shared
flags. The file (pin, socket, pipe end) is released when the last Arc goes. **Checks:**
storeraces fails on a lost byte; dup'd descriptors share position and O_NONBLOCK; fork
children share both; close-on-exec stays per descriptor.

## 5.5 Where the written bytes go: short-lived data off the device

Soak 97 on VM 135 (8 vCPUs, 12 GiB; commits 5033a8f, fdaba33), 30 s averages while
five cameras record. linuxd: programs wrote 70 MiB to the store and 91 MiB to /tmp/cache,
now a memory mount (`memory:cache`, Docker's tmpfs; until 5033a8f it was on the store, and
those 91 MiB were written, read back by the recording maintainer and written again).
casd: clients wrote 80 MiB; new chunks 155 MiB, references to stored ones 57 MiB, freed
151 MiB; the cleaner moved 23 MiB; the data device wrote 179 MiB and read 444 MiB, the
metadata device wrote 10 MiB. The device writes 2.6 bytes for each byte programs write to
the store.

Most of it is data that dies within seconds. Frigate copies each kept segment from the
cache with `ffmpeg -c copy -movflags +faststart`: ffmpeg writes the file, reads it back
and writes it again shifted, with the index first. casd chunks the first version (ahead
of the commit, 5.3, or at a commit while ffmpeg writes) and puts it on the device; the
rewrite starts at offset 0, so materialize re-chunks the whole file, and the first
version's chunks are freed. New chunks are twice what clients wrote, and freed bytes
match new ones. The cleaner is not the cost (23 MiB moved in 30 s).

**Design.** Keep short-lived data off the device, and apart from long-lived data when it
gets there:

1. A file open for writing is not materialized before its close, unless its dirty bytes
   pass a cap (16 MiB) or it has been open and dirty for 30 s. Closed files are
   materialized as now. A program that rewrites a file before closing it (faststart,
   SQLite's journal) writes one version to the device, not two. Durability is unchanged:
   until a commit, written data is not durable either way, and close stays a durability
   point (the intent log).
2. Chunks written for files still open, or changed in the last minute, go to segments of
   their own (hot), and chunks of closed, settled files to others (cold), as log-structured
   file systems segregate data by expected lifetime. Hot segments die whole, and the
   cleaner empties them without moving live data; cold segments stay nearly full.

**Checks.** On the soak: chunks new / clients wrote near 1; freed bytes a small share of
new; device writes / program store writes near 1 plus metadata; cleaner moves per freed
byte down. A casfs test: a file written, rewritten from offset 0 and closed writes its
content to the data device once.

**Open.** The data device reads 444 MiB in 30 s, more than with the cache on the store.
The next counters split client reads (Frigate's API, ffmpeg's faststart read-back) from
casd's own (materialize re-reading a file's stored chunks to re-chunk it). The depth probe
(blkd) read 16 MiB one at a time in 690 ms and eight at once in 236 ms at idle, but 269 ms
against 277 ms while recording. That is one pair each, and the second reused places the
first had read. Repeated probes at fresh places decide whether several reads in flight
(READ_VEC) are worth doing.

## 5.5.1 Database files in fixed pages

bench_io randwrite (4 KiB writes at random offsets, the way SQLite updates pages) writes
31-32 times the bytes the program wrote, locally and on VM 135 (17.8 s worst write there).
Ranged re-chunking (9828583) removed the whole-file cost of many writes in one commit, but
a commit holding a few writes still rewrites each content-defined chunk a write touches:
the pool's profile is 128 KiB minimum, 512 KiB average, so about 130 KiB per 4 KiB page.
Content-defined boundaries buy nothing for a file updated in place.

**Design.** Such a file moves to fixed pages: a chunk profile with min = average = max
(`cdc::cut` then cuts every chunk at exactly that size), kept in the node's `chunk_avg`
with a `PAGED` flag bit. Every page boundary is then an old boundary, so the ranged
re-chunk rewrites exactly the pages a write touched and resynchronises at the next one.

- *Detection.* A file of 1 MiB or more whose commits change at most 64 KiB inside it
  without changing its size, three commits in a row, is switched (or at create, by a
  `PAGED` chunk_avg from the client: a later hint for *.db / *.sqlite created by linuxd).
  WAL and rollback journals grow and are truncated (size changes): never classified, and
  dbappend's appends keep their path and fsync cost.
- *Conversion and flapping.* At the switch the file is re-chunked once into pages (old
  boundaries belong to another profile and are not resynchronised on). From then on it
  stays paged: nothing switches it back, so it cannot flap.
- *Page size.* Each stored chunk carries a 32-byte header and a 16-byte tag, in 4 KiB
  blocks, and about 120 bytes of metadata (its record, digest index entry, list entry):

  | page | device bytes per 4 KiB write | metadata per GiB of file |
  |---|---|---|
  | 4 KiB | 8 KiB (header and tag spill into a second block) | ~30 MiB |
  | 16 KiB | 20 KiB | ~7.5 MiB |
  | 64 KiB | 68 KiB | ~1.9 MiB |
  | content-defined, today | ~130 KiB | - |

  16 KiB: about 6x less than today per page write, a quarter of 4 KiB's metadata.
- *Dedup and history.* Pages are chunks: identical pages dedup by hash as before, and
  history versions keep their own chunk lists.
- *Hot data.* Paged database files are the hottest data in the store: the first candidates
  for 5.5's hot segments.

**Checks.** tests/rechunk.rs extended to paged files (after random writes the list equals a
fresh paged chunking of the content; every chunk but the last is exactly one page);
switching only on in-place overwrites (an appending file never switches); the crash tests;
bench_io randwrite, dbappend and the --sqlite regression before and after, locally and on
VM 135.

## 5.6 The state of linuxd for the per-program instance (S4)

Written 2026-11-14, when one instance per Linux program (ADR-018, section 4) passed to its own
thread. What one node-wide linuxd does today, and what changes with many instances:

- **Waiting and wake-ups (S0-S3).** Per-CPU serve threads take calls; a busy task's
  wake-ups go to its mailbox, run by its next call or after faults and interrupts (S0);
  ends of children go to an exit mailbox; store calls (open, read, write, fsync, the stat
  family, getdents, mmap fills) run unlocked on two store workers (S3) and finish under the
  task lock. Deadlines are still the event thread's (S2 open: `timers` and `mixed` are known
  stress failures). All of it is per linuxd and works unchanged per instance.
- **The process table.** 94 fixed slots per linuxd (`mm::MAX_TASKS`): one 1 TiB mirror
  window each between 33 TiB and the program-info pages. Frigate needs more than 64 with a
  recording backlog. Per program this is per instance; the address-space layout, not the
  table, is the limit, and a program needing more needs smaller mirror windows.
- **vfork.** A child borrows its parent's memory through a route table (`state::route`)
  until it execs or ends; the parent's calling thread waits (`Wait::Vfork`). Per instance.
- **The image cache.** One copy of each program image and library per linuxd (5.3, keyed
  by the store's bytes). With one instance per program, ffmpeg's text is shared by that
  program's processes only: Frigate's ffmpegs still share, but two programs running ffmpeg
  each hold a copy. Sharing across programs needs the cache in a common service (casd's
  frames, or a page-cache service handing read-only frames to every instance).
- **Open file descriptions** are shared across fork, dup and SCM_RIGHTS within a linuxd
  (5.4). Passing a descriptor between programs (SCM_RIGHTS across instances) needs the
  description to travel with a store handle; today it cannot.
- **Shared memory and memory mounts** (/dev/shm, `memory:<ns>` with its size limit) are
  linuxd's frames, per owner principal. Their lifetime is the program instance's: the
  names go when the principal's last process ends, and a program that starts with no
  process of its principal left drops whatever names remain (a restart must not inherit
  an earlier instance's full cache or old frames, as Frigate did on 2026-11-14). One gap:
  procd starting a new instance before linuxd has ended the old one's last process. With
  one linuxd per program instance the namespace is the instance's by construction, which
  closes it; keep the rule (names die with the instance). A POSIX name shared by two
  programs would need a broker.
- **Store metadata.** linuxd caches nothing of the store's metadata yet (every stat and
  lookup is a casd call; a missing name costs a call each time). A stat or negative-lookup
  cache, once added, must be invalidated across instances: by casd change notices, since
  another instance (or another node) may create, rename or unlink.
- **Counters and /proc.** /proc is per instance (each sees its own processes); the store's
  byte counters (/proc/prism-io) are casd's, the same for all.

## 6. Out of scope

Widening linuxd for Chromium or MariaDB (the MicroVM tier, Section 4.3), and performance
work for its own sake: a stage is judged by the suites turning green, not by throughput.
