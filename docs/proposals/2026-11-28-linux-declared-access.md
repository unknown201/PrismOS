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
implicitly, and none lists `net`: programs that connect out without declaring it would
stop working. So the enforcement is a host switch, **off by default**:

- fw_cfg `opt/prism/linux-declared` = `1` (init passes `linux-declared=1` to procd).
- Off: as today. On: as above.

## Which manifests need which line (with the switch on)

Measured with the switch on (`PRISM_LINUX_DECLARED=1 PRISM_SURVEY=1`,
test_linux_loader --python --sqlite and --share-media: every case run, failures noted):

- `linux/python-probe/python-probe.manifest.toml`: `services = ["net"]` (the external TCP
  stream case, `/stream.py`, connects to the host).
- `linux/share-media-check`, `linux/share-media-declared`: `services = ["net"]` (they
  fetch a clip from the host).
- Everything else those modes run passed unchanged (isolation, loopback, Unix sockets,
  shared memory, SQLite on store mounts, shares, memory mounts, GPU probes).

Not run in QEMU, by reading their manifests (no `[[network]]`, and they connect out):
`net-check`, `rtsp-check`, `ffmpeg-check`, `ffmpeg-trace`, `frigate-check`,
`frigate-rec-check`, `frigate-rec-bench`, `frigate-ffrec-bench`, `frigate-serve-check`,
`py-check`, `skycopy`, `redis-bench`, `site`: each would need `services = ["net"]`.

- Production Frigate (`prism-frigate`): nothing. Its networks are declared
  (`[[network]]` lan and cameras) and its store mounts (`/config`, `/media/frigate`) are
  store use. The production `frigate` and `frigate-gpu-check`/`frigate-live-check` manifests
  likewise.
- No program read the store without a store mount (`store` would be its line).
- A root file system in the store with nothing else declared: read through a store
  capability badged `auth::P_READER` (casd's guest: system files and `public`), no
  fabric. Narrower than the program's principal: it cannot read or write its principal's
  own data or create anything.

## Tests

- With the switch on: a Linux program without `net` and without `[[network]]` cannot
  connect out (EACCES/ENETUNREACH from `connect`); the same program with `net` can. A
  program without store use cannot reach the store (its instance has no store
  capability); one with a store mount reads it.
- With the switch off (the default): the regression set unchanged, in both modes.
