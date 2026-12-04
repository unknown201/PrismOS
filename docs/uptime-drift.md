# Uptime CPU drift: what the mmap-cursor bug does and does not explain (2026-12-04)

Question: is the CPU growth seen with uptime on VM 136 the linuxd placement-cursor bug
fixed in e5f4e79 (page tables growing over the walked range)?

Method (QEMU, WHPX, 2 CPUs, ports 6500; nothing deployed): the `drift` stress case, 240 s:
the camera-like steady load, each working process mapping and unmapping a buffer for every
piece it reads, 16 to 128 MiB of addresses a time (about 9 GiB of addresses a second per
process, so the whole placement range is walked within the run). Kernel profiler windows
at 12 to 37 s and 205 to 230 s. Built at cf5909f (fixed) and at cf5909f with e5f4e79's
`user/linuxd/src/mm.rs` change reverted (unfixed).

    PRISM_KERNEL_PROF=1 cargo xtask build
    PRISM_TEST_STRESS=drift PRISM_DRIFT_SECONDS=240 PRISM_TEST_PROF=12:25,205:25 python tools/test_linux_loader.py --stress

| Build | linuxd early | linuxd late | idle early / late | MemMap early / late | mmap refused |
|---|---|---|---|---|---|
| fixed | 46.7 % | 46.8 % | 46.5 / 46.4 % | 30.2 / 30.6 us | never |
| unfixed | 44.6 % | 44.6 % | 45.4 / 45.8 % | 37.8 / 30.2 us | in all four processes, 144 to 173 s in (ENOMEM) |

Smaller strides (1 to 8 MiB, 4 to 32 MiB) gave the same flat picture on both builds; the
unfixed one had then not yet used its range up. The cameras held 498 KiB/s throughout.

Findings:

- The unfixed build fails as the fix's message says: mmap is refused once the cursor has
  walked the range. That reproduces here in under three minutes.
- Neither build's CPU grows with the range walked. The cost of a map or unmap call does
  not rise either. The cursor bug is therefore not confirmed as the cause of a CPU drift;
  what it explains is the refusals (and whatever a program does once its mmap fails,
  which this load does not imitate: Frigate's retries and restarts after the failure
  could cost CPU on the VM, which was not measured here).
- Page tables of unmapped ranges (read in `kernel/src/mm/addrspace.rs`, `prune_tables`,
  called from `kernel/src/syscall.rs` after the shootdown): level-1 tables that map
  nothing and level-2 tables they leave empty are detached and freed; level-3 tables are
  kept. With placements confined to 510 GiB that is at most two level-3 tables per
  process, so no fix is needed. Measured on the fixed build (`top`'s `frames:` line after each
  window): page tables 6 MiB at 40 s and 5 MiB at 233 s, with linuxd at 44.5 % and
  44.3 %. Free memory in the same lines fell from 405 to 345 MiB of 897 MiB; where those
  60 MiB went was not looked into (not page tables).

Not done: a run on the real VM, and a load that imitates what Frigate does after a
refused mmap.
