# Linux programs get only the network and store access their manifest declares (N12)

Status: design note for branch `sec2-linux-declared` (2026-11-28). Finding N12 of
docs/audits/2026-11-21-security-review.md.

## What a Linux program gets today

| | Default: an instance of its own | Fallback: the node-wide linuxd (`linux-instance=0`) |
|---|---|---|
| Its workload's networks (`[[network]]`, `vif=`) | its own interfaces, as declared and granted | the same |
| No `[[network]]` | **the node's address for connecting out** (netd `BADGE_OUTBOUND` for its principal), declared or not | the same, through the node-wide linuxd |
| `services = ["net"]` | the same outbound endpoint (what `net` means for a native program) | the same |
| The store | **always**: the instance gets store and fabric capabilities badged as the program (no DERIVE) | **always**: procd sends linuxd store and fabric capabilities for the owner (`linux::OWNER`) |
| Shares (`[[component.share]]`, `share:` mounts) | sharefsd only when a mount names a share | the same |

Since D2 the store and fabric capabilities are the program's own principal's, never the
machine's: what a program can reach there is what its principal may (casd's access table).
So N12 is no longer "a Linux program acts as the machine"; it is "a Linux program reaches
the network and its principal's store without saying so".

What needs the store in linuxd: store mounts (`mounts = ["/config=/var/... "]`, tag
queries), a root file system read from the store (`EXEC_ROOTFS_STORE`, the
`PRISM_ROOTFS_IN_STORE` install), and nothing else (memory mounts and shares do not; the
root file system from the ramdisk comes as a frame from procd). Fabric is used only for
other nodes' stores, with the store.

## What it will get (existing fields only)

- **Network**: its workload's declared networks, or the outbound endpoint only when the
  component lists `net` in `services` (as a native component does). Nothing otherwise:
  `socket()` works (loopback, Unix sockets), connecting out does not.
- **Store and fabric**: only when the component declares store use: a mount whose source
  is the store (not `memory:` and not `share:`), a root file system from the store, or
  `store` in `services` (as a native component does). Otherwise the instance gets neither,
  and in the fallback procd tells linuxd the owner has none (`linux::OWNER` without them).

No new manifest field, and no field changes meaning for a manifest that already declares
what it uses. But today every Linux manifest without `[[network]]` gets outbound
implicitly, and none listed `net`: programs that connect out without declaring it would
stop working. So the enforcement came as a host switch, off at first; the owner chose to
add the lines (step 7a, below) and then turn it on.

**Since step 7b (branch `sec2-declared-default`) declared-only is the default.**

- fw_cfg `opt/prism/linux-declared` = `0` is the fallback: every Linux program has the
  outbound network and its principal's store, as before (init says so at boot).
- Anything else (unset, `1`): enforced. init passes `linux-declared=1` to procd.
- A program refused is easy to find: procd says at its start
  `procd: <binary>: no network declared (no `net`, no [[network]]): it gets no outbound network; <store>`
  (what it is given, not a refusal: a program that never connects out, like skycopy, says only this),
  and linuxd says the first time it tries to connect out
  `linuxd: <program>: outbound refused: its manifest declares no network (add "net" to its services)`.
  Store use that is not declared has no path to fail on (a program sees only the mounts it
  declares), so there is no runtime store refusal to name; procd's line says what of the
  store it got.

## Which manifests need which line (with the switch on)

Re-surveyed 2026-11-28 (step 7a, branch `sec2-declared-manifests`): every Linux component
in the tree without a `[[network]]`, its program read for what it connects to. These say
`services = ["net"]` now (the existing field):

| Manifest | Why | Run with the switch on in QEMU |
|---|---|---|
| python-probe | the external TCP stream case connects to the host | yes (--python, --share-media, both modes) |
| share-media-check, share-media-declared | fetch a clip from the host | yes (--share-media, both modes) |
| net-check | DNS and HTTPS to the internet | read only (bench_cameras) |
| rtsp-check | RTSP to a camera | read only (no test mode) |
| frigate-rec-check, frigate-rec-bench, frigate-ffrec-bench | Frigate reads the cameras (RTSP) | read only (needs the Frigate check volume) |
| share-bench, share-bench-lan | connect to the benchmark server | read only (benchmarks) |

Read and left alone, because they do not connect out: ffmpeg-check and ffmpeg-trace
(`ffmpeg -version`), frigate-check (config validation), frigate-serve-check (no cameras,
its API on loopback), redis-bench (redis on loopback), site (SQLite, loopback), skycopy
(copies between its share and store mounts), busybox, nginx and ws-proxy-check (loopback),
the isolation, loopback, shared-memory, signal, GPU and decode probes. Unknown: py-check
runs a script from the store (`/var/py-check/run.py`); no line added. No program needed
`store` without a store mount. Production manifests (prism-frigate and the rest) are not
touched: their networks and store mounts are declared.

With the switch on, in both linuxd modes and with every failure noted (`PRISM_SURVEY=1`):
test_linux_loader --python --sqlite, --share-media, --isolation, --declared;
test_recorder --share and --decode; test_vlan; test_net_start on and off: all pass.
The survey found one fault of the fallback, fixed on this branch: the node-wide linuxd keeps
store capabilities per owner, so a console program that read only its root file system
left the console with a reader's store and the next one with a store mount could not reach
it; a later program that declares store use now replaces it.

## Tests

- With the switch on: a Linux program without `net` and without `[[network]]` cannot
  connect out (EACCES/ENETUNREACH from `connect`); the same program with `net` can. A
  program without store use cannot reach the store (its instance has no store
  capability); one with a store mount reads it.
- test_linux_loader --declared: enforced by default (declared-none refused, with both
  log lines; declared-net connects; declared-store reads and writes its mount); with
  PRISM_LINUX_DECLARED=0 every one connects out and holds the store, as before.
- The regression set in both linuxd modes with the new default.
