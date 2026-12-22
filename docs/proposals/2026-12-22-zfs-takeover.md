# Taking over a ZFS pool: the owner's word from the web interface, once (2026-12-22)

Security review 4, M4. The owner chose option 1 of the four put to him on 2026-12-22: a
one-shot action in the web interface.

## What is there today (003e447)

A pool whose labels say it is in use by another host is mounted read-only: nothing on the
disks says whether that host still has it, and a pool written from two systems is lost.
The owner vouches that the host is gone by naming the pool's GUID in the machine's setting
`zfs-takeover` (`svc host set zfs-takeover <guid>` at the console, or QEMU's
`opt/prism/zfs-takeover`). init tells the share service at the next start and removes the
word from the host record; the share service opens the pool as crashed in this machine's
name, replays its intent logs and commits.

What review 4 found wrong with that (M4):

1. The word is a GUID and nothing else. It does not say which host the owner believes is
   gone, or how old the pool's last write was when he looked. A word written for a host
   that was replaced takes the pool from its successor.
2. It is armed for as long as the share service runs, for whichever mount of that pool
   comes first, however much later.
3. It is taken from the host record on the boot partition, a file anyone who can write the
   ESP (another operating system, the installer) can put a line into. `zfs-takeover` is not
   among the settings that only the hypervisor may give (`host::WEAKENING`).
4. Nothing checks that the pool is quiet. A pool whose newest uberblock moves while we look
   is being written by somebody.
5. A headless machine has no console to type the word at.

## What it becomes

### The owner's view

*Storage* in the web interface lists the ZFS pools found on the machine's disks that are
not PrismOS's own: name, GUID, the host name in the label, when the pool was last written
(its newest uberblock's time and transaction group), and its state: exported, in use by
this machine, or **in use by another host**. For the last, an admin has a *Take over*
button. It asks once more, showing the same four facts and the sentence "If that host
still has this pool, taking it over destroys it", and sends the request on *Yes*.

The answer is shown where the button was: taken over, or refused and why (the label
changed since the page was loaded; the pool is being written; files of it are open; not
an admin).

### The request

```
browser --(/ws: zfs-takeover <guid> <txg> <host name>)--> webd
webd    --(svc::ZFS_TAKEOVER, the session's capability)--> init
init    --(share::TAKEOVER, badge 0)--> sharefsd
```

- **webd** forwards the three values through the capability of the browser's session
  (2026-11-21-webd-session-badges): its badge is the person's. Nothing in the request
  says who asks.
- **init** takes the person from the badge and asks authd whether that badge may `admin`
  `zfs takeover <pool>` (`auth::require`: every decision on `admin`, allowed or refused,
  goes to the audit trail with who and when). It then writes one audit note with what the
  label said (pool name, GUID, host name, transaction group) and the outcome. A workload,
  a person who is not an admin and a service are refused here; the console's own shell is
  allowed, as it is for `svc host`.
- **sharefsd** takes `TAKEOVER` from init only (badge 0), as before. The request now
  carries what the admin saw: GUID, transaction group, host name.

`svc::ZFS_POOLS` is the list behind the page, by the same path (admin only: disk labels
name other machines).

### The checks, however the word arrives

The share service, for a takeover of pool G as seen at (host H, transaction group T):

1. Reads the pool's labels and newest uberblock again, from the disks, not from what it
   has cached.
2. Refuses if the pool is not there, is exported (nothing to take: it mounts writable by
   itself), or is held in this machine's own name.
3. Refuses if the label's host name is not H or the newest transaction group is not T:
   the pool is not as the admin saw it.
4. Waits six seconds and reads the newest uberblock again. Refuses if its transaction
   group or time moved: another host is writing. (OpenZFS writes an uberblock at least
   every `zfs_txg_timeout`, five seconds, only when something changed; with multihost on,
   every second regardless. An idle importer without multihost is not seen by this, nor by
   anything else on the disks: that is what the admin's word is for.)
5. Refuses a pool this machine has mounted for writing, and one with files open through
   the share service.
6. Then, as today: opens the pool as crashed in this machine's name, replays the intent
   logs, commits.

The word is for one attempt, and it is never written to a disk.

- **The admin's word** is acted on at once and answered: taken over, or refused and why.
  Nothing of it is kept. On success the pool is handed back whole (its labels say
  "exported", in this machine's name) and the mounts this machine has of it, read-only
  until then, are opened again by the ordinary path: the one that was declared writable
  is writable from the next request on. Nothing new is needed of a mount for that, and a
  pool that was never mounted here is simply free to mount.
- **The hypervisor's word** (below) arrives at start, before any mount: it is kept in the
  share service's memory for that pool's next mount, for at most thirty minutes, and that
  mount makes the attempt with the same checks. Used, refused or too old, it is gone; a
  restart of the share service or of the machine forgets it.

The share service answers one request at a time: while it watches the pool (check 4) the
other shares wait six seconds, and so does the web interface. It is an admin's rare act.

"Refuses a pool currently mounted by this node" means check 5: mounted for writing here,
or with files open (confirmed on 2026-12-22). A pool mounted read-only here because
another host left it in use is exactly the case the button is for: the share service has
no unmount, and such a pool is mounted read-only as soon as a workload asks for its
share. The Storage page shows that state in a column of its own (*Mounted here*: not
mounted, read-only (another host left it in use), writable) beside the host in the
labels, and the confirm step repeats it.

### The stored word

- `zfs-takeover` in the host record on the boot partition is **no longer honoured**
  (`host::weakens` is true of any value of it, as of the settings that turn a security
  default off). init says so in one line when it meets one at start, with what to do
  instead (the web interface, Storage, *Take over*) and how to remove the line.
  `svc host set zfs-takeover <value>` is refused with the same sentence; without a value
  it still removes an old line. The name stays in `host::NAMES` so that `svc host show`
  says what became of it.
- QEMU's `opt/prism/zfs-takeover` is **kept**, for the test VMs (`tools/test_zfs_mount_rw.py
  takeover` uses it now instead of the console): only who controls the hypervisor can give
  it. Its form becomes `<guid>@<host name>/<txg>`, it is told to the share service as a
  one-shot word for the pool's next mount, and the same checks apply. A bare GUID is not
  used, with a line that says what to write.

## What is touched

| File | Change | Whose |
|---|---|---|
| `crates/prism-abi` | `svc::ZFS_POOLS`, `svc::ZFS_TAKEOVER`; `share::POOLS`; `share::TAKEOVER`'s words; `host::weakens` true of `zfs-takeover` | shared |
| `user/init` | the two `svc` requests; the fw_cfg word's new form; the host record's word ignored | security |
| `user/webd`, `ui/src/lib.rs` | the two operations; the Storage pane and the confirm step | web |
| `user/sharefsd/src/main.rs` | `TAKEOVER` with what was seen; `POOLS`; the mounts opened again after a takeover | shares |
| `user/sharefsd/src/zfs.rs` | in `Mount::open`: the takeover arm calls the new `take` (was ten lines in place), two fields (`guid`, `asked_rw`), `close`. Added at the end of the file, apart from the mount code: `Seen`, `found`, `pools`, `take`, `take_over` | **the ZFS thread's** |
| `crates/prism-zfs` | nothing | the ZFS thread's |
| `tools/test_zfs_takeover.py` (new), `tools/test_zfs_mount_rw.py` (takeover mode: the word from fw_cfg) | tests | |

## Tests (copies of the base test pool only)

`tools/test_zfs_takeover.py`, in QEMU with two copies of `out/zfs-vm/base{0,1}.img` left
in use by another host (`rw.exe ... leave-open`). A workload's refusal is in
`hello --share-steal` (the `--share-media` run of `tools/test_linux_loader.py`): a workload
holds no capability to init's requests at all, and the share service refuses it
`TAKEOVER` and `POOLS`. That the host record's word is not taken at start is
`host::weakens`'s unit test (the record cannot be written with it any more to try it in a
machine).

1. The list shows the pool as in use by the other host, with its GUID, host and txg.
2. A workload, and a signed-in person who is not an admin, ask for the takeover: refused,
   and the pool stays read-only.
3. `zfs-takeover` in the host record: ignored at start, said so; refused by `svc host set`.
4. The admin confirms with a transaction group that is not the pool's: refused.
5. The image copies are written from the host between the view and the confirm (a second
   writer): refused, the label is not as seen.
6. The image copies are written from the host during the five-second wait: refused, the
   pool is being written.
7. The admin confirms what the page shows: taken over, the mount is writable, a file is
   written. The same request again: refused (the pool is this machine's).
8. The audit trail has the admin's name, the pool and what the label said.
