# Sharing memory between forked processes at 4 KiB (page-granular copy-on-write)

Status: steps 0 to 4 implemented on branch `anon-mem` behind the build-time switch
`PRISM_ANON_MEM=1` (default off), tested in QEMU only, not deployed: see Section 8.
Revision 1 of the design was written 2026-11-16 against master 10cb14f (D:\Projects\PrismOS). Josh asked for it on
2026-11-16: "use a new thread for the forked process shared memory design.. is this a
kernel feature or linuxd feature?"

## 0. The answer in one paragraph

**It is mainly a kernel feature, with a linuxd change to use it.** The memory gap comes
from linuxd handling private memory in 64 KiB pieces, and it uses 64 KiB pieces because
every piece costs a kernel frame object, a capability, two to six map/unmap calls, a TLB
shootdown on linuxd's mirror and a round trip from the faulting thread to linuxd. Doing
the same at 4 KiB in linuxd alone multiplies all of that by 16 (the 16 KiB experiment
already showed the CPU cost as recording gaps). Only the kernel can make a 4 KiB fault
cheap, because only the kernel owns the page tables and the fault: it can fill or copy
one page in a few microseconds without leaving the faulting CPU. So the kernel gains one
new kind of memory object (page-granular, lazily filled, copy-on-write clonable) and
handles zero-fill and copy-on-write faults on it itself. linuxd keeps everything that is
Linux semantics (VMAs, `mmap`/`mprotect`/`munmap`/`madvise`, `fork`, `/proc`, accounting)
and stops being on the fault path for private memory.

## 1. What happens today

From `user/linuxd/src/mm.rs` and `kernel/src/mm/addrspace.rs`, `kernel/src/obj.rs`:

- **The kernel knows only contiguous frame objects.** `FrameObj` is a physically
  contiguous run with one reference count for the whole run. `AddressSpace::map` maps
  pages of it eagerly and keeps an `Arc<FrameObj>` per mapping record. The kernel has no
  page fault handling of its own for user memory: a foreign thread's fault is a message to
  linuxd (`foreign::on_fault`), and the thread waits for linuxd's answer.
- **Private anonymous memory is populated by linuxd in 64 KiB chunks** (`LAZY_CHUNK`).
  Each first touch of a chunk: fault message to linuxd, `alloc_frames` (a new frame object
  and capability slot), map into linuxd's mirror, map into the process, split the VMA so
  the chunk is a VMA of its own, reply. Mappings under 128 KiB, `MAP_SHARED` anonymous
  memory and `MAP_POPULATE` get frames up front, in runs of up to 2 MiB (`ANON_CHUNK`).
- **`fork` shares private frames copy-on-write**: the parent's writable mappings are
  downgraded to read-only (one shootdown), the child maps the same frames read-only, and
  both sides' VMAs are marked `cow`.
- **A write to a copy-on-write VMA copies 64 KiB** (`COW_CHUNK`, halved only when memory
  is fragmented): new frame and capability, temporary map, copy, unmap; unmap the
  process's read-only pages, map the copy; unmap and remap the mirror (a shootdown on every
  CPU running linuxd). The "last holder" shortcut (no copy when `Arc::strong_count == 1`)
  works per frame object, so it is missed whenever the frame is still referenced by another
  piece of a split VMA in the same process.
- **Libraries** are one whole-file image per content (`vfs::IMAGES`), mapped private and
  copy-on-write; ld.so's relocation writes into `.data`/GOT copy 64 KiB per touched chunk.
- **Freeing is per frame object.** A partial `munmap` or `mprotect` splits the kernel's
  mapping record but the whole `FrameObj` stays alive while any piece is mapped. 
  `MADV_DONTNEED` frees nothing (noted in the compatibility verdict as a silent stub).

What this costs compared with Linux, which works at 4 KiB:

| Situation | Linux | PrismOS today |
| --- | --- | --- |
| First touch of private memory | 4 KiB zeroed | 64 KiB zeroed (whole mapping if under 128 KiB) |
| Write after fork | 4 KiB copied | 64 KiB copied |
| Parent writes a page the child already copied | no copy (page is the parent's alone) | often a second copy (frame still referenced by split pieces) |
| `madvise(DONTNEED)` / partial `munmap` | pages freed | nothing freed until the whole frame goes |
| Cost of one fault | ~1 to 3 µs in the kernel | IPC round trip to linuxd plus 4 to 7 kernel calls plus mirror shootdown |

The last row is why smaller chunks lost: halving the chunk doubles the number of these
expensive faults.

## 2. Why not linuxd alone

A linuxd-only design is possible: allocate a 2 MiB frame per process as a page arena, hand
out 4 KiB pages by offset (`map_into` takes a page offset), and keep a per-page table in
each VMA instead of splitting VMAs. It saves the memory, but:

- every 4 KiB fault still goes to linuxd and costs the same map/unmap calls and mirror
  shootdown as a 64 KiB one, so dense write patterns (Python touching refcounts across its
  heap after a fork) cost up to 16 times today's fault CPU. This is the 16 KiB experiment
  again, four times worse;
- an arena frees nothing until every page in it is free, so long-lived processes fragment
  and keep arenas alive;
- linuxd's VMA and mirror bookkeeping grows with the number of pages.

So the linuxd-only route trades the memory gap for a CPU gap. Moving the fault into the
kernel removes the expensive part instead of multiplying it.

## 3. Design

### 3.1 Kernel: anonymous memory objects (`AnonMem`)

A new kernel object and capability type, beside `FrameObj`:

```
AnonMem {
    pages: radix tree, page index -> PageEntry   // sparse, 4 bytes per present page
    pool: Arc<MemoryPool>                        // the program's budget (ADR-018)
    mappings: small list of (address space, vaddr base, first page, count, rights)
    lock: per-object spin lock
}
PageEntry = PFN (28 bits used) | flags (present, shared-cow)
```

- **Page share counts.** A global table of `u16` counts indexed by physical frame number
  (`kernel/src/mm/frame.rs` already has per-frame bitmaps). About 6 MiB on a 12 GiB node.
  A page with count 1 belongs to one object; higher means shared copy-on-write.
- **Lazy mapping.** `MemMap` of an `AnonMem` range creates the mapping record and fills no
  page table entries. Present pages are filled in by faults.
- **Fault handling in the kernel** (`idt.rs` calls it before `foreign::on_fault`, and for
  native processes too, which is how linuxd's mirror works):
  1. Find the mapping record for the address (`AddressSpace::mappings` is a `BTreeMap`;
     one lookup). Not an `AnonMem` mapping, or the access exceeds its rights: forward to
     the supervisor exactly as today (linuxd turns it into `SIGSEGV`).
  2. Not present: charge one page to the pool, take a zeroed frame (per-CPU frame cache),
     install it. Pool empty: forward to the supervisor as an out-of-memory fault.
  3. Write to a present shared page: count is 1, make the entry writable (no copy);
     otherwise take a frame, copy 4 KiB, swap the entry, drop one count on the old frame.
     Then clear the old entry in the object's **other** mappings that have it present
     (normally only linuxd's mirror) and shoot down only those address spaces.
- **`AnonClone(obj) -> obj`**: the fork snapshot. Copies the radix tree (4 bytes per
  present page), raises every page's count, and write-protects the source's present
  entries in all its mappings, with one shootdown per address space (as `fork` does now).
- **`AnonDecommit(obj, page, count)`**: drops pages (refunds the pool, lowers counts,
  clears their entries in all mappings, one shootdown). This is `MADV_DONTNEED`, partial
  `munmap` and `brk` shrinking, all at 4 KiB.
- **`AnonAttach(obj, page, frame cap, frame page, count)`**: places pages of an existing
  frame object (a library image) into the object as shared copy-on-write pages, holding a
  reference to that frame object. A write then copies only the 4 KiB written.
- **`AnonStats(obj)`**: present, shared and private pages; and `MemScan(process, vaddr,
  count)` returns the accessed/dirty bits of the page table entries (used in step 0).

Pages stay 4 KiB frames from the existing allocator. No contiguous runs are needed for
private memory any more, so fragmentation stops mattering for it.

### 3.2 linuxd: one object per process, VMAs without frames

- Each Linux process gets **one `AnonMem` indexed by virtual page** (page index =
  address / 4 KiB, below linuxd's 4 TiB user limit). A private anonymous VMA maps the same
  range of that object with its protection; `mmap` is one `MemMap` call and no frames.
  `mprotect` changes the mapping's rights. VMAs stop splitting per populated chunk, so a
  process has a Linux-like number of them (hundreds, not thousands).
- **The mirror** maps each process's object once, read-write, lazily. linuxd touching a
  process buffer faults in the kernel like the process would (zero fill, or a copy-on-write
  copy when linuxd writes into it), so `break_cow_range` and `populate` go away. Because
  mirror entries exist only for pages linuxd actually touched, most copy-on-write faults by
  the process have no mirror entry to clear and need no shootdown on linuxd's CPUs.
- **`fork`** becomes `AnonClone` of the parent's object, map the clone into the child
  for each private VMA and into the child's mirror slot. Shared VMAs (`MAP_SHARED`,
  `/dev/shm`, mapped store files) are unchanged: they keep their `FrameObj`s and are mapped
  in both, as today.
- **Private file mappings** (libraries) use `AnonAttach` of the image's pages into the
  process's object; relocation writes copy 4 KiB.
- **`madvise(MADV_DONTNEED)`**, partial `munmap` and `brk` shrinking call `AnonDecommit`.
- **Accounting** (`/proc/*/status`, `statm`, `smaps_rollup`, linuxd's 30 s summary) comes
  from `AnonStats`: private pages are Rss-anon and the process's own, shared-cow pages are
  split between holders as Linux's PSS does.
- **Migration** (`migrate.rs`) reads present pages through the mirror and recreates them
  with the same calls; unpopulated pages move as nothing, as now.

This fits ADR-018: the object is charged to the program's own pool, and each per-program
linuxd holds only its own processes' objects.

## 4. Expected savings

These are estimates from the code and from the numbers in `docs/frigate-gpu.md`; step 0
replaces them with a measurement on the same workload.

**Memory.** Frigate's own and shared memory is about 2.45 GiB on VM 136 (Docker 1.4 GiB
for everything). Where 4 KiB granularity helps:

| Source | Estimate | Reasoning |
| --- | --- | --- |
| Copy-on-write after fork in Python children | 0.3 to 0.6 GiB | About 15 forked Python processes inherit roughly 50 to 80 MiB each. If a child writes 30 to 50% of the inherited pages (refcounts, gc), 64 KiB chunks copy close to all of it (a 16-page chunk with even one written page is copied), 4 KiB copies only the written part. |
| First touch beyond what is used | 0.05 to 0.15 GiB | Several hundred thread stacks, malloc arena tails and sparse heaps, each rounded up to 64 KiB per touched spot. |
| Second copies and frames kept alive by split pieces; `MADV_DONTNEED` that frees nothing | 0.05 to 0.15 GiB | Grows with uptime; Python and glibc return memory with `madvise` and partial `munmap`. |
| Library `.data`/GOT copies in exec'd processes (FFmpeg per segment, nginx, go2rtc) | 0.02 to 0.05 GiB | About 100 libraries per FFmpeg, 64 KiB copied where 4 to 8 KiB are written. |
| **Total** | **0.4 to 0.9 GiB; measured ~0.75 GiB on VM 136 (Section 4.1)** | Frigate from about 2.45 GiB to about 1.6 to 2.0 GiB. |

What this does not close: library images are held whole (`vfs::IMAGES`: every byte of
every mapped `.so`, where Linux keeps only the touched pages in its page cache). That is
probably the next largest item after this one; the same object (filled from the store on
fault instead of zero-filled) is the natural way to do it later, and it is listed as a
follow-up, not part of this proposal.

**CPU.** A kernel fault on a 4 KiB page should cost about 1 to 3 µs (alloc from the
per-CPU cache, zero or copy 4 KiB, one entry). Today's 64 KiB fault is an IPC round trip
plus 4 to 7 kernel calls plus a shootdown on every CPU running linuxd, so tens of
microseconds or more. Even with up to 16 times as many faults on dense patterns, fault CPU
should go down, and linuxd's mirror shootdowns mostly disappear. The steady-state effect on
Frigate is probably a few hundredths of a core (FFmpeg processes are started per recording
segment, each faulting its libraries in), larger at start-up. linuxd's existing per-site
counters (`populate`, `cow`, `fork` in its 30 s summary) give the before figure.

### 4.1 Step 0 result (2026-11-16, QEMU)

`MemScan` (branch `anon-mem-measure`, linuxd built with `PRISM_MEMSCAN=1`) on the Frigate
serve check in QEMU (`test_linux_loader --serve --only frigate-serve-check`: the full
service with no cameras, so no detector or per-camera processes), 5 minutes after start,
12 processes:

| Bucket | Held | Written (dirty) | Read only |
| --- | --- | --- | --- |
| Fresh private memory | 222.5 MiB | 131.4 MiB | 13.0 MiB |
| Copy-on-write copies | 201.3 MiB | 46.6 MiB | 13.4 MiB |
| Still shared copy-on-write | 825.7 MiB | (not a saving) | 188.5 MiB read |

**4 KiB would save about 246 MiB of 424 MiB private memory (58%).** Copies after fork are
the largest part: Frigate's main Python process (pid 116) holds 87.8 MiB of copies and
wrote 25.7; its four forked Python children hold 21.7 to 32.0 MiB of copies each and
wrote 16 to 20% of them (all five: 151.7 MiB saved of 195.7 held). go2rtc holds 18.8 MiB
of fresh memory and wrote 2.0 (16.8 saved). The check's own launcher process (fresh 96.8,
dirty 81.9) and FFmpeg (21.8 / 17.7) gain little. With cameras (VM 136: about 15 forked Python processes
and FFmpeg per camera) the copy part should scale with the number of forked processes,
so the 0.3 to 0.6 GiB estimate above for copies after fork looks right. A scan of all 12
processes took 141 ms of linuxd's event thread.

**On VM 136 with the cameras on** (the live Frigate deployment, about 10 minutes after
start, 40 processes; MEMSCAN lines in the deploy worktree's `out/vm136-serial-history.log`,
last scan 184 ms):

| Bucket | Held | Written (dirty) | Read only |
| --- | --- | --- | --- |
| Fresh private memory | 528.7 MiB | 268.1 MiB | 34.2 MiB |
| Copy-on-write copies | 691.5 MiB | 179.6 MiB | 67.0 MiB |
| Still shared copy-on-write | 887.3 MiB | (not a saving) | 35.7 MiB read |

**4 KiB would save about 772.5 MiB (0.75 GiB).** That is above the middle of the 0.4 to
0.9 GiB estimate in Section 4, towards its upper end. Copies after fork are about
512 MiB of it (691.5 held, 179.6 written) and fresh private memory about 261 MiB. The
largest single process is a forked Frigate Python process (frigate-check pid 254, about
63.9 MiB: 133.6 MiB of copies of which 78.2 written). The scans over the 10 minutes
moved little (767.3, 770.9, 772.5 MiB).

Caveat: the dirty bit counts a page written by linuxd through the mirror as well (it is
what Linux would have allocated too); an `mprotect` after a copy relabels the VMA, moving
its pages from "copies" to "fresh" (the total is unchanged).

## 5. Risks

1. **Kernel fault path complexity.** Two CPUs faulting the same page, a fault racing
   `AnonDecommit` or `AnonClone`: the per-object lock serialises these, and the page table
   update happens under it. A conformance and stress suite in QEMU (step tests below) is
   the guard. A bug here is a memory-safety bug for every Linux program, so it gets the
   most tests.
2. **Shootdowns.** Copy-on-write in a multi-threaded process must shoot down the CPUs
   running that process (Linux does the same). linuxd's mirror is the risk: if linuxd
   touches most pages, the saving above disappears. Lazy mirror entries make that unlikely;
   step 2 counts mirror shootdowns to confirm. A later option is to drop the mirror for
   kernel copy calls (`MemRead`/`MemWrite`, like `process_vm_readv`).
3. **Kernel heap and table memory.** Radix tree about 4 bytes per present page plus nodes
   (about 3 MiB for 2.45 GiB), share counts about 6 MiB per 12 GiB. Small next to the
   saving.
4. **Interrupts-off time.** A fault zeroes or copies 4 KiB (well under a microsecond);
   `AnonClone` of a large process walks every present page with the lock held, so it works
   in batches and answers flush requests between them (as `FrameObj::alloc` zeroes in
   steps).
5. **DMA and GPU buffers.** Pages a device can reach must not be swapped by copy-on-write
   or freed by decommit. GPU buffers are shared mappings today and stay `FrameObj`s; any
   future pinning of private memory must mark pages pinned.
6. **Recording gaps like the 16 KiB attempt.** That came from more linuxd fault work. This
   design takes linuxd out of the fault path instead, but the change still goes behind a
   switch (below) and gets the quick QEMU stress run before any VM.

## 6. Steps

Each step is small, has its own quick QEMU tests, and sits behind `PRISM_ANON_MEM=1`
(off by default until step 2 passes) so a node rolls back with a restart, as with
`PRISM_ROOTFS_IN_STORE`.

| Step | Kernel | linuxd | Done when | Size |
| --- | --- | --- | --- | --- |
| 0. Measure the prize | `MemScan` (accessed/dirty bits for a range) | 30 s summary adds, per process: populated pages vs pages touched; copy-on-write pages copied vs pages written since | Frigate check run in QEMU (or on the GPU node by its owner) reports what 4 KiB would save | 1 day |
| 1. Zero-fill at 4 KiB | `AnonMem`, share counts, `MemMap` of it, zero-fill faults in the kernel, `AnonStats` | Lazy private anonymous VMAs (`map_lazy`, brk, stacks) use the process's object; mirror maps it lazily | `test_linux_loader --python --sqlite --stress` green; populate faults no longer reach linuxd | 3 to 4 days |
| 2. Copy-on-write at 4 KiB | `AnonClone`, write faults with copy or upgrade, other-mapping invalidation | `fork` uses `AnonClone`; `break_cow`/`COW_CHUNK` unused for anonymous memory | fork tests below green; forkstorm memory and time compared with step 1 | 3 to 5 days |
| 3. Give memory back | `AnonDecommit` | `madvise(DONTNEED)`, partial `munmap`, brk shrink | free memory returns to baseline after a Python fork/exit loop | 1 to 2 days |
| 4. Libraries and the rest | `AnonAttach` | private file mappings and eager anonymous mappings move over; `LAZY_CHUNK`, `COW_CHUNK`, per-chunk `FrameRef` removed | all Linux tests green with the switch on; switch becomes the default | 2 to 3 days |
| 5. Optional | `MemRead`/`MemWrite` | the mirror goes | only if step 2 shows mirror shootdowns matter | later |

Tests, all short QEMU runs (Josh's preference for quick stress tests over soaks):

- **Isolation at page boundaries:** parent and child each write every other 4 KiB page of
  a shared range, then check both sides see only their own writes.
- **Concurrency:** child threads on several CPUs write the same copy-on-write page at once
  while the parent writes it too; linuxd reads the child's buffer right after the child
  writes it (mirror coherence); fork while another thread is writing.
- **Forkstorm** (the saved `--forkstorm` patch): 90 processes from one Python parent,
  memory and fork time per step.
- **Release:** pool remaining returns to its starting value after the processes exit;
  `MADV_DONTNEED` reads back zeros.
- The LTP `mmap*`, `fork*`, `madvise*`, `mprotect*` tests from the conformance suite.

The Frigate check on the GPU node is for the owner of that node, after step 2 and again
after step 4; nothing here touches VM 136.

## 7. Questions for Josh

1. Is the kernel object above acceptable as a new kernel primitive? It is the one place
   this design grows the microkernel: page faults for private memory are handled in the
   kernel instead of by the supervisor. (The alternative, linuxd alone, is in Section 2.)
2. Step 0 first (one day, tells exactly how much 4 KiB saves on Frigate), or go straight
   to steps 1 and 2? The recommendation is step 0 first.

## 8. Status (2026-11-20, branch `anon-mem`)

All of it is behind `PRISM_ANON_MEM=1` (build time, like `PRISM_MEMSCAN`); with the
switch off linuxd behaves as before (the kernel object and calls exist but nothing uses
them). Tested in QEMU only (`test_linux_loader`, ports moved by 1700); nothing deployed.

| Step | Implemented |
| --- | --- |
| 0 | `MemScan` (present/accessed/dirty bits, read only); linuxd's `PRISM_MEMSCAN=1` report (Section 4.1). |
| 1 | `AnonMem` (3-level page tree, per-object lock, pool charged per page), per-frame `u16` share counts, `AnonCreate`/`AnonStats`, lazy `MemMap` records, zero-fill faults in the kernel for foreign and native processes (linuxd's mirror). linuxd: one object per process indexed by address; lazy private memory, brk, stacks and PROT_NONE reservations are ranges of it. |
| 2 | `AnonClone` (fork snapshot: tree copied, counts raised, the source's entries cleared, one shootdown per space), copy-on-write write faults at 4 KiB (one copy when CPUs race; the old frame is cleared from the object's other mappings, one shootdown each), `FAULT_NO_MEMORY` to the supervisor (linuxd: SIGBUS). linuxd's fork clones the object. |
| 3 | `AnonDecommit` (unmapped ranges, batched after munmap/brk shrink/exec) and its mapped form for `MADV_DONTNEED`/`MADV_FREE` (entries cleared everywhere, frames freed after the shootdowns; a shared page loses one hold). linuxd's madvise does what it says: hints accepted, unsupported advice EINVAL. RLIMIT_DATA gives the next program's object a budget of its own. |
| 4 | `AnonAttach`: private file mappings (executables, libraries) put the image's pages into the object shared copy-on-write (the image holds a base count per page). Eager private anonymous mappings (`map_anon`) use the object too; MAP_SHARED, shm and file mappings stay frame objects. With the switch on linuxd's populate/break_cow/COW_CHUNK paths are not reached (no populate or cow calls in the per-site counters). |

Frigate serve check in QEMU (no cameras), 12 processes, linuxd's memory summary (own +
held with relatives since a fork + shared; "shared memory objects" is a separate figure
and not in the total):

| | Step 0 (before) | Step 1 (eager fork copy) | Step 2 (copy-on-write) | Step 4 (all private memory) |
| --- | --- | --- | --- | --- |
| Total | 2000 MiB | 2381 MiB | 1776 MiB | 1651 MiB |
| Own | 431 | 1024 | 419 | 472 |
| Held with relatives since a fork | 1042 | 830 | 830 | 0 |
| Shared (images, shared memory) | 527 | 527 | 527 | 1179 |
| Faults reaching linuxd | 16,407 | 1,169 | 1,163 | 0 |
| nginx forks | 135–159 ms | 393–1266 ms | 165–189 ms | 100–105 ms |
| Frigate forks | 128–346 ms | 121–271 ms | 118–132 ms | under 100 ms (not logged) |

Each frame counts once over all processes. Program images are held whole in linuxd's
image cache, untouched pages included, and count whole: in steps 0 to 2 under "held with
relatives" (their frames were mapped copy-on-write), in step 4 under "shared" (attached).
A page a process copied counts in its own memory; anonymous pages shared since a fork
count as 1/(share count) in each holder.

Deviations from Section 3:

- A clone clears the source's entries instead of write-protecting them: write-protected
  mirror entries made each later copy-on-write shoot down linuxd's space on every CPU.
- No shared-cow flag in tree entries: the share count decides (writable only at 1). An
  image page carries a flag so an object never frees or refunds it.
- Decommit came with step 1 (an object indexed by address must read zero where a range
  is mapped again); a step-1 fork copied eagerly until step 2.
- Fills make the page tables above them read-write-user (the leaf holds the rights): a
  read-only first entry in a 2 MiB region otherwise left its tables read-only and later
  writable entries faulted for ever.
- `AddressSpace::translate` fills an untouched anonymous page (futex words linuxd wrote
  through the mirror); `translate_fill` remains as another name for it.
- Mapping records note the process whose tables hold them (`AddressSpace::owner`, set
  in `Process::new` with `Arc::new_cyclic`).

Tests (QEMU, 2026-11-19/20):

- `hello --anon` (first case of every run): zero-fill races of three threads through two
  mappings, decommit, copy, clone with alternate writes through program and mirror,
  three threads and the parent racing on one shared page, attached images; pool back to
  its start each time. Passes on 2 and 4 CPUs.
- Switch on: `--python --sqlite` all pass, with `madvise-check` and `oom-check` (exec'd
  under RLIMIT_DATA 48 MiB, touching 128 MiB: SIGBUS within 0.2 s, three times, MemFree
  level); `--forkstorm 300` 19 s; `--stress` as the base (one `shmframes` timeout that
  did not come back in sequence or alone; `framepipe` 2 of 3).
- Switch off: `--python --sqlite` all 53 pass (`hello --anon`, `madvise-check`);
  `--forkstorm 300` 19 s; `--stress` as the base.
- Host unit tests for the page tree and share counts: `tools/xtask/tests/anon_mem.rs`.

Out of memory: a program's own fault is `FAULT_NO_MEMORY` to linuxd (SIGBUS). The
kernel's reads and writes of a syscall buffer make it present first (`MemTouch` /
`prepare_user`): an object out of memory is that call's `OutOfMemory`, an unmapped buffer
`Fault`, never a fault in the kernel. linuxd touches a budgeted (RLIMIT_DATA) program's
memory the same way before it copies into or out of it, and answers EFAULT when the
budget is used up; memory without a budget draws on linuxd's own pool and is not checked
call by call (when that is empty linuxd itself is out of memory). `oom-check` and
`hello --anon` test both.

Known open points:

- `framepipe` (mailbox latency, 200 ms limit) is noisy under TCG with the switch on and
  off; `exitbusy`, `steal` and the second `memlife` fail on the base too.
- An anonymous object is not migrated (`ProcExport` refuses; linuxd says so).
- The Frigate serve check's "HTTP API OK" marker never comes (the fixture's check waits
  in the launcher process); Frigate itself runs.
- Not run on a real node yet (VM 136 belongs to another thread).

Merging into master (as of 2026-11-20, master had 19 commits not on `anon-mem`;
`git merge-tree` conflicts in two files only):

- `kernel/src/futex.rs`: take master's (the security thread's helper; its reads go
  through `translate`, which fills, and `translate_fill` exists for its other calls).
- `kernel/src/obj.rs`: master's `Process::with_cap_slots` builds the process; build it
  with `Arc::new_cyclic` and set `space.owner` as `anon-mem`'s `Process::new` does.
