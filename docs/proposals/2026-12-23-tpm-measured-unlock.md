# The TPM unlocks only the kernel and boot image it sealed to (2026-12-23)

Security review 4, M5, option C. The owner's decision of 2026-12-23: an edited kernel on
the boot partition must stop the TPM from unlocking the disks; a person unlocks once after
tampering, and after an OS update the machine cannot foresee.

Status: design, with the coordinator's answers of 2026-12-23 worked in (the stub behind a
build switch that is off; a person unlocks once to move a TPM-unlocking machine over; the
counter moves on at the new kernel's first start).

## What holds today

- The secret of the store is sealed to PCRs 0 (firmware), 4 (the boot loader as the
  firmware measured it) and 7 (secure boot state). `user/init/src/tpm.rs`, `PCRS`.
- The boot loader is `efi/boot/bootx64.efi`: the rust-osdev `bootloader` 0.11.17, built
  from crates.io by `tools/xtask/src/image.rs`. It is not our code. It reads
  `kernel-x86_64` and `ramdisk` from the boot partition and starts the kernel. It measures
  nothing.
- So the kernel and the ramdisk (which holds init and every service that runs before the
  store is open) are in no PCR. Someone with the machine and a few minutes edits either on
  the boot partition, and the TPM still gives the secret to what starts.
- Since a1bfa4c: init closes the unseal after its one use (it extends PCR 0), and
  `unlock = person` is remembered in the store.

## What is measured, into which PCR, by whom

| What | PCR | Who measures | Why it can be believed |
|---|---|---|---|
| firmware, its settings | 0, 7 | the firmware | as today |
| `bootx64.efi` (new: our stub, below) | 4 | the firmware | as today: the firmware measures what it starts |
| the rust-osdev loader (`loader.efi`, beside the kernel) | 9 | the stub | the stub is in PCR 4 |
| `kernel-x86_64` (the whole 4 MiB slot) | 9 | the stub | |
| `ramdisk` | 9 | the stub | |
| `boot.json` (the loader's optional settings), or a fixed word when there is none | 9 | the stub | |

Not measured: the `host` and `unlock` records. They change in normal use (the slot itself
is in `host`), and a value there that turns a protection off is already ignored unless it
comes from the hypervisor (`host::WEAKENING`).

Programs installed as packages are not on the boot partition: they are in the store,
which is encrypted with the secret. What runs before the store opens (init, blkd, casd,
netd, the console) comes from the ramdisk, which is measured. That is the whole chain:
firmware, stub, loader, kernel and ramdisk, then the unseal, then the store.

**Why a stub and not the kernel.** The kernel cannot vouch for itself: an edited kernel
would extend the PCR with the expected value. Whoever measures the kernel must itself be
measured by something earlier. The firmware measures only `bootx64.efi`. So the measuring
has to happen in the boot loader stage. Changing the rust-osdev loader means carrying a
fork of a third-party crate; a stub in front of it does not.

**The stub** (`boot/prism-boot`, new, about 200 lines, target `x86_64-unknown-uefi`,
which the toolchain already has): it is `efi/boot/bootx64.efi`. It reads the four files
from the volume it was started from, measures each with the firmware's TCG2 protocol
(`HashLogExtendEvent` into PCR 9, in the order above, one event each), then starts
`loader.efi` with `LoadImage` and `StartImage`, from the bytes it measured. The loader reads the same files
again a moment later; nothing can change them in between. With no TPM (no TCG2 protocol)
it measures nothing and starts the loader. If it cannot read a file it says so on the
screen and the serial line and starts the loader anyway: a missing measurement can only
make the TPM refuse, never give.

PCR 9 after the stub is `extend(extend(extend(extend(0, H(loader)), H(kernel)), H(ramdisk)),
H(boot.json or the word))` with SHA-256: a value init can compute from four files.

## The stub is behind a build switch, off

Until it is verified on a TPM and on metal, the image builder places the stub only when
`PRISM_BOOT_STUB=1` is set for `cargo xtask build`. Without it the image is laid out as
today, byte for byte: the rust-osdev loader is `efi/boot/bootx64.efi`, there is no
`loader.efi`, nothing extends PCR 9.

How init tells the two apart, and why that cannot be turned against a machine:

- **Measured** means: PCR 9 as the TPM reports it equals what init computes from the four
  files on the boot partition. Nothing else counts: not a file's presence, not a line in
  the host record. An all-zero PCR 9, or one that does not match, is "not measured".
- **Unsealing** needs no such test. A slot's policy is inside the sealed object; no text
  beside it can make the TPM honour a weaker one.
- **Sealing** is where a downgrade could happen: someone takes the stub off the boot
  partition, waits for a person to unlock, and init, seeing no measurement, seals a slot
  of the old kind (PCRs 0, 4, 7), which an edited kernel then opens. So the first time
  init seals a measured slot it leaves a note inside the store (a machine-owned node
  tagged `unlock-measured`, like `unlock-person`). From then on init seals measured slots
  only: with that note and no measurement it seals nothing, says "the boot partition has
  no measuring first stage any more: a person unlocks at every start until the image is
  put right", and the machine waits for a person each time. Putting the stub image back
  and unlocking once heals it. Going back on purpose is the owner's word at the console
  of the unlocked machine (`svc host set unlock tpm-unmeasured`, which removes the note).
- A machine that never sealed a measured slot has no note: without a measurement it seals
  as today (PCRs 0, 4, 7, and the close after the unseal).

## What the slot is sealed to

PCRs 0, 4, 7 and 9, and a counter in the TPM (next section). The slot's text keeps its
PCR set (it already does) and gains the counter's value.

init's close after the unseal (review 4, M5 A) extends PCR 9 for a new slot, not PCR 0:
PCRs 0, 4 and 7 then keep their boot values for the whole start and can be read when a
slot is sealed ahead for an update. For a slot of the old kind it extends as today.

## An update does not lock the owner out

There are three ways the measured files change.

1. **A kernel package** (`pkg update`, the machine running and unlocked: pkgd writes the
   new kernel into its slot on the boot partition, `user/pkgd/src/main.rs:73`). Before it
   writes, pkgd tells init the new kernel's digest. init computes the PCR 9 the next start
   will have (new kernel, the other three files as they are), reads PCRs 0, 4 and 7, and
   seals the secret to those values: a second slot, `tpm-slot-next`, beside the first.
   The policy for values other than the current ones is computed in init, not by the TPM
   (`prism-tpm`: the policy digest is a SHA-256 over the PCR selection and the digest of
   the PCR values; a unit test compares it with what a TPM computes for the current
   values). At the next start init tries each slot it has; the one that opens is kept,
   sealed afresh under what the TPM now reports, and the others are dropped. If the
   kernel write fails the first slot is still good.
   Nobody has to unlock.
2. **A new boot image written from outside** (a deploy that flashes the head of the disk:
   partition table and the whole boot partition). The machine cannot foresee it and is
   usually off. The image carries a `host` file of zeros (`tools/xtask/src/image.rs`),
   so the slot is gone after such a flash already today; the deploy thread confirmed on
   2026-12-23 that both VM deploys write the whole image over the boot disk. **A person
   unlocks once.** The deploy is not to copy the old host record across: that would
   carry a slot forward that nothing measured.
3. **A change of the stub or the loader** (rare: a new `bootloader` release, a fix to the
   stub). PCR 4 changes, and PCR 4 after a change cannot be computed from the file alone
   (the firmware mixes in its own events). **A person unlocks once.** It can be avoided
   later by replaying the firmware's event log; not in this work.

"A person unlocks" is the unlock page of the web interface, reached over the network, as
it is today for a node that waits.

## A replayed old slot is refused: a counter in the TPM

Found while building E: someone who copied the boot partition earlier puts the copy back,
slot included, and the TPM honours it. The same replay would undo this work: put back the
old kernel and its old slot.

A TPM has counters that only count up and survive everything but a TPM clear. init
defines one (an NV index of the counter kind; reading and incrementing need no secret,
defining needs the TPM owner's authorization, which is empty on a TPM nobody has taken
ownership of). Every slot's policy says "PCRs are these **and** the counter reads N".

- A fresh seal (after a person unlocked, or the re-seal at the start after an update):
  seal to N+1, write the slot, increment. Every older slot is dead from then on.
- `tpm-slot-next` (case 1 above) is sealed to the current N: it must open at the next
  start, before anything is incremented. That start then seals afresh and increments.
  Until then the old kernel with the old slot still opens: one update back, for one
  start. **A known window, accepted 2026-12-23.** The alternative is to increment before
  the restart; then a power cut between the increment and the restart, or a kernel write
  that failed after it, costs one unlock by a person.
- `unlock = person`: the slot is removed and the counter incremented.
- A power cut between "write the slot" and "increment" leaves either the old slot valid
  or the new one; between "increment" and nothing leaves none: a person unlocks once.
- Deleting the counter and making a new one does not help an attacker: a TPM starts a new
  counter at the highest value any counter on it ever had.
- A TPM whose owner authorization is set (the counter cannot be defined): the slot is
  sealed without the counter and init says once that an older slot would still be
  honoured.

## What the owner sees when the TPM refuses

Never a hang: every TPM command has a time limit already (2 s to be ready, 60 s for an
answer), and a refusal ends in the unlock page.

- On the console and the serial line, one line that says which it is:
  - "the kernel or boot image is not the one this machine sealed its secret to (an update
    from outside, or a change on the boot partition): a person unlocks once" (PCR 9
    differs: init compares what it computes from the files with what the slot was sealed
    to, so it can say this and not only "policy failure");
  - "the firmware or boot loader changed" (as today);
  - "this slot is older than the newest one this TPM was given: the boot partition was
    put back from a copy" (the counter is ahead);
  - "another TPM, or it was cleared" (as today).
- On the unlock page: the same sentence above the unlock form. (webd's setup page shows
  a state today; a reason line is new.)
- In the audit trail once the store is open: that the TPM refused, and why.

After the person unlocks, init seals a new slot (unless `unlock = person`), and the next
start needs nobody.

## Machines that exist today

- **No TPM slot** (VMs 136 and 137: the key comes from the host): init does nothing new.
  Their image has no stub while the build switch is off. With it on, the stub in front
  of the loader measures nothing without a TPM and starts the loader; it gets a QEMU
  start test of its own, and the regression set runs with and without it.
- **A machine that unlocks by TPM today** (slot sealed to 0, 4, 7). The update that
  brings the stub changes `bootx64.efi`, so PCR 4 changes, and the old slot is refused at
  the next start whatever else is done: that is case 3. Two ways to move such a machine:
  - (a) **A person unlocks once** after that update; init then seals a slot of the new
    kind. Nothing weaker than today exists at any moment.
  - (b) **A bridge slot.** Before the restart, the running (new) init seals the secret to
    PCRs 0 and 7, the predicted PCR 9 and the counter, without PCR 4, for one start; that
    start seals the full slot and increments the counter, which kills the bridge. The
    machine comes back by itself. For the time between the update and that start, a
    different boot loader that extends PCR 9 with the expected values would get the
    secret: weaker than today for that window.
  Decided: (a). (b) is not built.
- **A machine set to `unlock = person`**: no slot, nothing changes.

## Whose code

| Part | Where | Owner |
|---|---|---|
| the stub | `boot/prism-boot` (new) | written here (security thread); tested on swtpm and on metal by the roadmap thread |
| the loader | rust-osdev `bootloader`, unchanged, now at `loader.efi` | third party |
| the image: stub as `bootx64.efi`, loader beside it | `tools/xtask/src/image.rs` | written here; the merge owner and the deploy thread should look at it, since every image changes |
| policy digest in software, PCR read, the counter (define, read, increment, PolicyNV) | `crates/prism-tpm` | here |
| slots, re-seal, messages | `user/init/src/tpm.rs`, `main.rs` | here |
| "a kernel is about to be written" | `user/pkgd/src/main.rs`, one request to init | here |
| the reason on the unlock page | `user/webd` setup page | here |
| swtpm scenario | `tools/fixtures/tpm-unlock.sh` | the roadmap thread runs it; the steps are written here |

## Tests

Here (no TPM on this PC):
- unit tests: PCR 9 from four files; the policy digest for given PCR values and a counter
  value against vectors (and against a TPM's own answer in the swtpm example);
  the slot's text with a counter; which slot is tried and what is said for each refusal,
  with a simulated transport.
- QEMU: every image starts through the stub; the regression set in both linuxd modes;
  no TPM line and no change for a machine without a slot.

For the roadmap thread, added to `tools/fixtures/tpm-unlock.sh`:
1. unchanged image: unlocks by itself;
2. one byte of `kernel-x86_64` changed on the boot partition: no unlock, the "kernel or
   boot image" line, the unlock page; a person unlocks, the next start unlocks by itself;
3. the same for `ramdisk`;
4. a kernel package installed, restart: unlocks by itself, one slot left;
5. the boot partition put back from a copy taken before step 4: no unlock, the "older
   slot" line;
6. the second unseal in one start is still refused (the existing hook).

## Decided (coordinator, 2026-12-23)

1. A machine that unlocks by TPM today moves over by a person unlocking it once after the
   update that brings the stub. No bridge slot.
2. The counter moves on at the new kernel's first start, not before the restart (the
   window above).
3. The stub is placed only with `PRISM_BOOT_STUB=1`; the regression set runs with and
   without it.
