# Kernel memory a program causes is charged to its budget; creating processes needs a capability

Status: design note for the 2026-11-21 security review's D4 (K6); work on branch
`sec2-kernel-charge`.

## Why

A program's own memory (its frames, its anonymous memory) comes from its budget, a
`MemoryPool`. The kernel memory it makes the kernel spend does not: a process, its
threads' kernel stacks, the page tables of its address space, the objects behind its
capabilities (endpoints, notifications), its capability table as it grows and the radix
trees of its anonymous memory all come from the global frame allocator or the kernel
heap, which is fixed at boot (1/32 of RAM, at most 512 MiB) and whose exhaustion is a
panic. And `ProcCreate` needs no capability at all, so any program can make processes
(each with its own L4 table, cap table and threads) without limit. One program can take
the node down; no limit an admin sets (`user limit <name> memory`) stops it.

## What changes

1. **Every process has a kernel budget**: the pool it was created with. `ProcCreate`
   takes it (the creator's `MEMORY_POOL`, or a pool capability it names); the root
   process's is the root budget. It is kept with the process and with every kernel object
   charged to it, so a refund goes back where the charge came from.
2. **What is charged, in frames, refunded when freed:**
   - a process: its L4 table and its `Process` (2 frames);
   - a thread: its kernel stack (8 frames, allocated from the budget) and its `Thread`
     (1 frame);
   - page tables: every table frame of its address space (the frame allocator of
     `AddressSpace` charges the process's budget; a table freed refunds it);
   - its capability table: each 4 KiB of table storage as it grows;
   - endpoints and notifications it creates: 256 bytes each, counted in the budget's
     byte remainder (a frame is taken every 16 objects, given back as they go);
   - its anonymous memory's radix trees: each table node, from the AnonMem object's pool
     (which already pays for its pages), clones included.
   Timers need nothing more: at most 16 per notification on a CPU since K6.
3. **Creating processes needs a capability**: `ProcFlags::SPAWN`, passed on like
   `DIAGNOSTICS` (only a creator that has it gives it). The kernel gives it to init; init
   to procd, pkgd and the node-wide linuxd; procd to linuxd instances (a Linux program's
   fork is a process its instance makes) and to the console's and the system's programs.
   A workload or a native program of another principal creates no process.
4. **At the limit**: the call that would exceed a budget fails (`OutOfMemory`), the
   program sees it and nothing else does; the kernel heap stays bounded by what budgets
   allow.

## Tests

A test program (hello `--kernel-budget`) creates, in turn, processes, threads, endpoints
and notifications, sparse mappings (page tables), capability copies (table growth) and
a sparse anonymous object and clones of it, and checks its budget drops for each class
and comes back when they go. Run as a workload with a small budget, it creates until a
call fails, and the node and other programs carry on. A workload without SPAWN cannot
create a process. Then `--python --sqlite`, `--isolation` in both modes and the recorder
tests, as for D2.
