# A linuxd instance for every Linux program, and a node-wide linuxd without DERIVE

Status: design note for the 2026-11-21 security review's D2 and N8; work on branch
`sec2-linuxd-instances`.

## Why

The node-wide `linuxd` serves every Linux program of every principal from one process. To
act as each program's owner it holds the store, fabric and sharefsd capabilities **with
DERIVE** and mints a badged copy per owner (`remote::caps_for`, `share::sharefs`; `act_as`
picks which). DERIVE on an endpoint is its unbadged capability (the kernel's CapMint sets
any badge, review K9), so a bug a hostile Linux program can drive in the shared linuxd is
the machine's store, the fabric's name registry (N8) and the host's share credentials
(N3). A per-program instance (ADR-018, built and tested) holds only capabilities procd
minted for its one principal, without DERIVE.

## What changes

1. **Instances by default.** procd starts every Linux program in an instance of its own
   unless the host's fw_cfg `opt/prism/linux-instance` is `0` (procd's `linux-instance=0`,
   the fallback VM 136 runs today). The manifest's `linux_instance = true` stays (and is
   then the default); a manifest's `linux-shared` is no longer honoured (a program does not
   choose a weaker boundary).
2. **The node-wide linuxd only on request.** init starts it only with
   `linux-instance=0`. Without it nothing else depends on it: instances are separate
   processes started from the same binary.
3. **Default budget.** Unchanged in kind: an instance draws on its principal's budget
   (`pool_for`): the manifest's `memory` when it declares one (the manifest value wins,
   checked against the principal's limit and the node's free memory); else the admin's
   limit for the principal (`user limit <name> memory`); else a quarter of the node's
   memory, at least 1 MiB. The console's and the system's programs draw on the machine's
   budget. A quarter of the node is what a principal with no limit could already take with
   the node-wide linuxd (its programs charged nothing at all there); with instances it is
   a cap per principal, so one principal's programs cannot use the whole node.
4. **No DERIVE in the node-wide linuxd (when it runs).** procd sends each program's
   badged store, fabric and (with `share://` or declared share mounts) sharefsd
   capabilities in EXEC and IMPORT, SEND|GRANT only, as it already does for the detect and
   GPU capabilities. linuxd keeps them per owner while that owner has a task, and
   `caps_for`/`sharefs` only look them up: an owner it was given nothing for gets nothing
   (never the machine's). init gives the node-wide linuxd no store, fabric or sharefsd
   capability at all; `act_as` then only selects among capabilities procd made.
5. **N8: fabric names.** init gives each service that registers a name a fabric capability
   badged `fabric::registrant(<service>)`; fabricd records which badge registered each
   name and lets only that badge (or init, badge 0) register it again. A restarted service
   keeps its capability, so it re-registers; another holder cannot take the name over.
   With (4) no Linux-facing process holds DERIVE on the fabric any more (webd still does,
   D3).

## What stays

- prism-frigate's path: it already asks for an instance; two networks, recorderd beside
  it, declared shares, the gpu-detect and GPU buffer permits, the store rootfs pinned by
  digest and `memory = "7G"` go through the same code. With `linux-instance=0` it runs
  under the node-wide linuxd as today, but with procd's capabilities instead of minted
  ones.
- Commands run from the console (the console's budget, the machine's principal).

## Tests

`--python --sqlite`, `--isolation`, `test_vlan.py`, `test_net_start.py`,
`--share-media`, `test_recorder.py --share` and `--decode`, in the new default and with
`linux-instance=0`; a check that the node-wide linuxd holds no DERIVE capability.
