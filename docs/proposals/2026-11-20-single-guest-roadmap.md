# From one guest to no hypervisor: PrismOS in place of Proxmox on the host

Status: roadmap, revision 5, 2026-11-20 (the end state is bare metal: Josh's answer of
that day, Section 1; the host's hardware as read from it that day, read-only, with his
permission: Stage 6 and Section 6; his answers of that evening on the disks, the GPU and
the console: Sections 5, 6 and 6.1 and Stage 6 step 5). Written against master ecfba60 and updated at 3902091,
the Proxmox inventory of 2026-11-20 (35 guests on `host` 10.20.25.5 and `piper`
10.20.25.4, read only) and the proposals it builds on: container workloads (11-05), cloud
store shares (11-05), linuxd per program (11-14), forked memory (11-16), minimal base
(11-16), cluster join (11-03), VLAN networks (11-13) and `docs/frigate-gpu.md`.
Section 6.2 (2026-11-28) says where a machine's own settings live when no hypervisor
hands them over. Section 1.1 orders the work by what blocks wiping Proxmox. Section 9 lists what only Josh
can decide. Section 8 is what the trials found and fixed.

## 1. The goal and what it means

Josh, 2026-11-20: keep improving PrismOS's performance, and work toward PrismOS being the
only VM or container needed on the Proxmox host. And, the same day, on which end that is:

> eventually we will format the machine and run our os in place of proxmox, however until
> we have all functionality moved over we cannot do that

So the end state is **PrismOS on the metal of `host`, Proxmox gone**. One PrismOS VM that
has absorbed the other guests is the last stop before it, not the destination. Three things
follow that revision 1 treated as optional:

- **Nothing may be left that needs Proxmox.** Revision 1 let appliances stay as guests or
  move aside. With no hypervisor, every guest on `host` either runs as a PrismOS workload,
  is replaced by something PrismOS does itself, moves to another machine, or is retired.
  There is no "keep it as a VM" unless PrismOS itself can run VMs.
- **The host stops serving storage.** Today Proxmox owns the ZFS pool and exports it over
  Samba. Wiping Proxmox removes the server every plan so far leaned on (Section 6).
- **PrismOS needs drivers for real hardware** and a way to be installed, recovered and
  rolled back without a hypervisor's console and snapshots (Stage 6).

### 1.1 What blocks wiping Proxmox, in the order to remove it

Each blocker is something that must be true before the format. They are ordered so that
each one is useful on its own while Proxmox is still there, and so that the ones needing
Josh's decisions or hardware come as late as they can.

| # | Blocker | Done when | Where | Needs Josh |
| --- | --- | --- | --- | --- |
| B1 | The Linux services run on PrismOS | Every service guest's check passes in QEMU and it has replaced its guest for its rollback period | Stages 0 to 2 | A go per cutover |
| B2 | One node carries them all | Per-program isolation and budgets on by default; the PrismOS VM holds the retired guests' memory and cores; calls no longer slow down with more CPUs (Section 8.1) | Stage 0, Stage 6 step 1 | Host memory settings |
| B3 | The GPU's users run without a Linux GPU stack | Each of Frigate, transcoding, LLM, photo ML has a decided answer and the chosen ones run at once on the card | Stage 3, Section 5 | The CUDA decision |
| B4 | The data lives where PrismOS can serve it | The pool's contents are on storage PrismOS reads and writes natively, with a second copy, and Windows still reaches its `Z:` | Stage 4, Section 6 | The storage decision and a backup target |
| B5 | No appliance is left behind | Each non-service guest on `host` is moved, replaced or retired | Stage 5 | A decision per guest |
| B6 | PrismOS boots and is operable on the host's hardware | The bare-metal profile passes in QEMU, then the live media boots on the real machine without touching its disks, then install | Stage 6 steps 2 to 5 | Hands on the machine; the format itself |

B1 and B2 are engineering with no decision in the way and are where the work is now (two
of six Stage 1 services run). B6's first half (drivers, tested in QEMU) can run in parallel
with them from today, because it depends on nothing else. B3, B4 and B5 each wait on a
decision. B4 has no second copy today, but it is 3.2 TB of data, not the pool's 47 TB,
and the disks already in the machine are enough for it (Section 6).

Not every guest is a service. The inventory rates hassos, truenas, Windows 11, kali, the
NAS, tailscale, netboot, prod-prox, mail, code and prism-pkg as not candidates: they are
whole operating systems or appliances, not Linux programs. Some of them live on `piper`
(prod-prox, lostintime, prism-pkg), which this goal does not wipe; the ones on `host` are
blocker B5.

## 2. Where PrismOS stands

| Area | Today (master) | Missing for this goal |
| --- | --- | --- |
| Linux programs | `linuxd`: static and dynamic ELF (glibc and musl), threads, fork, exec, signals, epoll, pipes, Unix sockets, shared memory, SQLite on store mounts, CPython with native extensions, nginx, go2rtc, FFmpeg, the whole Frigate application | .NET (Jellyfin, the *arr family), MariaDB/PostgreSQL, Node.js, Go services beyond go2rtc: each untried. `inotify`, `io_uring`, `fallocate`, `fadvise64`, `/proc/self/smaps` and friends return errors today |
| Isolation | One linuxd per program exists behind a switch (`linux-instance`), node-wide linuxd is the default until S4.4 | S4.4 (file locks and shared file mappings across instances), then the switch becomes the default. With 20 services on one node this is not optional |
| Memory | Per-principal budgets (`user limit <name> memory`), copy-on-write fork behind `PRISM_ANON_MEM=1` | Budgets that fit real services, the switch on by default, a per-workload figure in `ps`/`top` an operator can plan with |
| Network | A DHCP or static address per workload, VLANs, internal network, gateway routes | A listen backlog (fixed here, Section 8), 32 sockets per person (`SOCKETS_PER_PERSON`), per-request cost on many connections (Section 8), stable addresses and names when a guest's IP moves to its PrismOS replacement |
| Storage | CasFS store on virtio-blk, SMB2/3 client (`sharefsd`, declared shares) | SMB signing/encryption, an SMB *server* or another answer for Windows `Z:`, a store sized for media, redundancy (Section 6) |
| GPU | `gpud` owns the RTX 2060; native detector and decode paths for Frigate; `llm` | Several clients at once with VRAM budgets; no CUDA for Linux programs (Section 5) |
| Packaging | Ramdisk slot of 112 MiB, packages from the prism-pkg container, Frigate's runtime through the store | A general "image to package" path: the ramdisk cannot hold services (Redis alone overflowed it), and the package container's disk is 99% full |
| Cluster | Two VMs as one machine, live moves, shared pool key | Node certificates and join from anywhere (cluster-join proposal, unbuilt) |

## 3. Method: every service is the same five steps

The container-workloads proposal already says this; the Redis trial followed it and it held:

1. **Assemble** the unmodified program from pinned upstream packages on the build machine
   (no Linux host, no Docker): `tools/build_redis_probe.py` is 80 lines for an Alpine
   package set. The per-service part should shrink to a profile file.
2. **Manifest**: address, mounts, principal.
3. **Boot it in QEMU** on a volume of its own (`cargo xtask probe-boot --service <name>`),
   never in the base ramdisk.
4. **A host-side check that speaks the service's protocol** and loads it for seconds
   (`tools/test_services.py`): basics, a burst of connections, a pipelined load, the
   service's own persistence, a restart. Under a minute with `PRISM_TEST_ACCEL=whpx`.
5. **Fix what it exposes in linuxd/netd/casd**, each on a small branch with the check as
   its test.

Nothing in these steps touches a Proxmox guest. Moving a real guest is a separate, later
step that needs Josh each time: copy its data (never in place), start the PrismOS
workload on a new address, compare, switch the address or the gateway route, keep the old
guest stopped but intact for a rollback period.

## 4. Stages

Each stage lists what PrismOS must gain, how to test it quickly in QEMU, and its exit
criterion. Stages 1 to 3 need no decision to start. Later ones do.

### Stage 0: foundations every later stage leans on

| Gain | Why | Quick test |
| --- | --- | --- |
| Per-program linuxd by default (S4.4) | One service's crash, leak or fd table must not be another's | `test_linux_loader.py --isolation` and `--stress` with `PRISM_LINUX_INSTANCE=1`; `test_services.py` passes that way already |
| Copy-on-write fork on by default (`PRISM_ANON_MEM`) | Redis BGSAVE, PostgreSQL, anything that forks a large process | The Redis check's BGSAVE under write load; `--stress` |
| Services ship through the store, not the ramdisk | Redis (17 MiB) overflowed the 112 MiB ramdisk slot; .NET and MariaDB are 100+ MiB | `pkg install` of a service from a local HTTP repository in QEMU; the repository must not be container 127 as it is (99% full) |
| An assembler driven by a profile per service | Today each runtime is a Python script | The Redis and Frigate assemblers reduced to profiles producing the same archives (digest equal) |
| Memory budget per workload in its manifest, shown by `ps` | Section 7 | A workload over its budget gets ENOMEM and nothing else notices (the forked-memory tests) |
| Manifest args longer than 128 bytes, or an error | Found by the GPU thread: silently cut today | A manifest with 300 bytes of args refused or passed whole |

### Stage 1: small services with their own state (no GPU, no share)

Guests: redis 114, lostintime 119 (nginx plus Python), cardorama 116, cloudreve 130,
bricktag 131, ose 120.

- Redis: **runs** (Section 8, on master).
- lostintime: **its stack runs** (Section 8.1, on master): nginx in front of a Python
  standard-library service with SQLite, with a stand-in application. Left: the real
  application and its data, and uploads, which arrive by `scp` today.
- cloudreve: one Go binary with SQLite. Go's runtime is proven by go2rtc. Expected gaps:
  large uploads to the store, `fallocate`, `sendfile`, `inotify`.
- cardorama, bricktag, ose: I have not seen what they run beyond the inventory's rating.
  Each needs a read-only look at its unit files or compose file before it can be assembled.

PrismOS gains: `fadvise64` and `fallocate` (accept; the store grows files on write),
`/proc/self/smaps` (Redis asks at start, tolerates its absence), `inotify` (ENOSYS first,
then real change notices from casd), a socket limit that fits services (a pool of 50
client connections is above `SOCKETS_PER_PERSON` = 32 for anything that runs as a person),
a stable address per workload (static, or a DHCP reservation by its fixed MAC) and a
gateway route per web UI.

Quick test: one `test_services.py` case per service, each under a minute.

Exit: all six pass in QEMU with per-program linuxd, then one of them (Redis is the least
risky: its data is a file) replaces its guest for a week with the guest kept stopped.

### Stage 2: media applications on the cloud store

Guests: jellyseerr, jellyfin 108, photoprism 125, sonarr, radarr, prowlarr, transmission.
Order as the container-workloads proposal has it: Jellyseerr (Node.js, SQLite), Jellyfin
(.NET 8, FFmpeg), PhotoPrism (Go, TensorFlow, MariaDB), then the *arr family (.NET) and
transmission (C, many peer connections).

PrismOS gains:
- **.NET runtime**: large reservations with later commits, `membarrier`,
  `sched_getaffinity`, `/proc/self/maps`, `mincore`, signals for GC suspension, `inotify`.
- **MariaDB**: `fallocate`, `O_DIRECT` accepted, `io_uring` refused cleanly, `fsync` cost
  on the store (the fsync-real and db-pages branches).
- **Node.js**: libuv's thread pool, `epoll` with many timers, TLS client traffic.
- **Shares with permissions**: the SMB client is anonymous or guest, unsigned, dialect up to
  3.0.2. The media guests write (downloads, metadata), so named users with signing, and a
  rule for which workload may write where (declared shares do the second part).
- **Many connections**: transmission and the *arr indexers hold hundreds of sockets. This
  needs the per-request network cost of Section 8 brought down, not only the limit raised.

Quick test: each runtime first as a 20-line program (a .NET "hello" that allocates, forks
threads and watches a folder; a MariaDB that creates a table and survives `kill -9`), then
the application against `tools/smb_server.py` with a seeded library of a few files.

Exit: direct play of a file from the test share through Jellyfin in a browser, a PhotoPrism
index of a folder, a Sonarr that talks to a transmission, all in QEMU.

### Stage 3: one GPU, several workloads

Guests: frigate (VM 136 today), then jellyfin's transcodes, ollama 123, immich 118,
openwebui 141. See Section 5: this stage is mostly a decision about CUDA.

### Stage 4: storage (blocker B4)

See Section 6. While Proxmox is there, every stage above uses the SMB share the host
exports and nothing on the cloud store changes hands. Before the format, the data must be
on storage PrismOS serves itself, because the server goes with Proxmox. This has the
longest lead time of any blocker and should start as soon as the decision is made.

### Stage 5: the appliances (blocker B5)

hassos, truenas, Windows 11, kali, mail and the rest of the "not candidates" list, as far
as they run on `host`. With bare metal as the end state each needs one of these answers:

| Answer | Fits | Cost |
| --- | --- | --- |
| Move to `piper` (stays Proxmox) or another box | Anything small that only needs the LAN: hassos, tailscale, netboot, mail, kali | `piper`'s memory and disk; USB devices (Zigbee sticks) move with hassos |
| Replace with a PrismOS workload | Home Assistant Core is a Python application and could run under linuxd without its appliance OS; tailscale is a Go binary (but wants a TUN device) | A trial each, as Stage 1; add-ons and supervisor features are lost |
| Replace with PrismOS itself | truenas (Section 6), netboot (PrismOS already serves iPXE for its own install) | Storage work; small |
| Retire | Whatever is not used | A decision |
| A hypervisor service in PrismOS (`vmd`: VT-x, EPT, virtio devices served by PrismOS processes) | Windows 11 and anything that cannot be the above | The largest single item this roadmap could contain |

Windows 11 with the GPU passed through is the hard one: it is not a Linux program, it
cannot share the card with PrismOS's own driver, and nothing replaces it. It moves to
other hardware, goes, or waits for `vmd`.

### Stage 6: taking over the host (blockers B2 and B6)

1. **Grow the VM.** As guests retire, their memory and cores go to the PrismOS VM. SMP is
   measured to 24 vCPUs (`bench_smp.py`); nothing has run above 16 GiB, and more CPUs
   currently make syscall-heavy Linux programs slower (Section 8.1), which has to be fixed
   before one node carries everything. Quick test: QEMU with `-m 28G -smp 16` running the
   Stage 1 and 2 checks at once.

2. **Drivers for the metal, tested in QEMU first.** PrismOS drives virtio block and net,
   COM1, a PS/2 keyboard, the UEFI framebuffer and the NVIDIA card. The host has none of
   the virtio devices. What it has (read from the host on 2026-11-20): an ASUS ROG
   Maximus XI Hero (Z390), an i9-9900KF (8 cores, 16 threads, **no integrated graphics**),
   32 GiB without ECC, six SATA ports of which two are used, two M.2 sockets of which one
   is used, five free PCIe slots, a PS/2 port, no serial port that answers, and

   | Device on `host` | What it holds | Driver | State | QEMU stand-in |
   | --- | --- | --- | --- | --- |
   | Intel SATA controller in RAID mode [8086:2822], which Linux drives as plain AHCI | **Proxmox's own 447 GB SSD (`sda`)** and a 3.6 TB WD Red (`sdb`) that holds nothing | AHCI in `blkd`: found by the RAID class (01:04) as well as the AHCI one (01:06), several ports and so several disks, 48-bit LBA, 512-byte logical sectors on 4 KiB physical ones | **Started** (after NVMe). The machine boots from SATA, and the one unused disk is SATA | q35's built-in `ich9-ahci` |
   | Samsung 970 EVO NVMe [144d:a808], 931 GB | Part of the `cloud-store` LVM group | NVMe in `blkd` | **Runs in QEMU** (branch `blkd-nvme`): boots from it, the service checks pass. Untried on the real drive | `-device nvme` |
   | Intel I219-V Ethernet [8086:15bc], the only wired port | The LAN, with VLANs | An e1000e-family driver in netd beside virtio-net (`user/netd/src/e1000.rs`, chosen in `card.rs` when no virtio card is there) | **Runs in QEMU** on the 82574L (branch `netd-e1000e`): the Redis, website and VLAN checks pass over it at virtio's rates, and its transmit watchdog was proven by forcing 500 restarts under load. It takes the I219's ids and leaves that chip's PHY as the firmware set it; untried on the real port. See the note below: the hard part is not in QEMU | `-device e1000e` (an 82574L) |
   | Intel xHCI [8086:a36d] | **The 47 TB pool**: its two 23.6 TB disks are external USB drives (Seagate Expansion, USB 3), and so is the 3.6 TB disk of the LVM group (on a USB 2 hub). Also a USB keyboard, though the board has a PS/2 port, which PrismOS already drives | xHCI with hubs, and mass storage both ways Linux uses here (UAS and bulk-only) | Not started. Needed for the bulk of the data unless the disks move to SATA (below) | `-device qemu-xhci -device usb-storage` and `-device usb-uas` |
   | RTX 2060 [10de:1f08] and its audio, USB and UCSI functions | Compute, and **the only display** | `gpud` (exists; it has driven this card through passthrough) | Runs as a guest. On the metal it also has to leave the console alive, see below | none |
   | Power, reset | | ACPI beyond table parsing: `_S5` shutdown, the reset register, the power button | **Runs in QEMU** (branch `acpi-power`): `svc poweroff` and the power button turn the machine off (`tools/test_power.py`). Since 2026-12-23 (branch `orderly-shutdown`, `tools/test_shutdown.py`) a restart, a power-off and the power button first end every program (`procd::SHUTDOWN`: nothing is started on the node from then on, and what is to run is not changed, so the workloads run again after the start), then let the shares hand their pools back, then have the store commit and the disk flush, each step with its time limit. **Still abrupt for the programs themselves**: procd ends a program by destroying its process, so a Linux program gets no SIGTERM and no time to finish; asking linuxd to deliver one and waiting a grace period is the next step. Untried on the real board | QEMU's ACPI; `system_powerdown` |
   | Microcode, firmware variables | | Microcode load at boot, UEFI variables for the boot entry | Not started | OVMF |
   | Disk health | | SMART and NVMe health in `blkd`, with a console and web alert | Not started | QEMU's NVMe reports health |
   | Wi-Fi (CNVi), audio, the management engine, SMBus, SPI | | None: not needed. SMBus would give temperatures later | | |

   Three things the listing changes:

   - **AHCI comes first.** I had assumed an NVMe system disk. The system disk is a SATA
     SSD, the NVMe drive is in use as data, and the only disk that holds nothing (`sdb`,
     an LVM member with all of its space free) is SATA too: it is the natural place to
     install PrismOS beside Proxmox, once Josh has taken it out of the volume group.
   - **The data is on USB, and stays there** (Josh, 2026-11-20). The pool is two external
     USB drives, so PrismOS needs a USB storage stack good enough to run its store through
     (xHCI, hubs, bulk-only and UAS, recovery when an enclosure resets). Section 6.1.
   - **The I219-V is not the card QEMU emulates.** `-device e1000e` is an 82574L: the same
     family's descriptor rings, interrupts and registers, which is most of the driver's
     code. The I219 is a MAC in the chipset with a separate PHY shared with the management
     engine, and its bring-up (waking the PHY from low power, the link-speed workarounds
     Linux's `ich8lan.c` carries) exists only on the real chip. This port also has a
     history on this host: under sustained transmit it hung until offloads were turned off
     (the "Detected Hardware Unit Hang" of Linux's e1000e, an earlier note of Josh's).
     PrismOS's stack does no segmentation offload, which is the configuration that fixed
     it, but the driver needs a transmit watchdog that resets the port, and this is the
     device most likely to need several sessions on the machine itself. A second,
     better-behaved network card in a PCIe slot (an Intel I210, whose driver is also
     simpler) would be cheap insurance and is worth a thought.
   - **The console and the GPU are the same device.** The CPU is an F model with no
     graphics of its own, so the firmware's framebuffer, which is PrismOS's console, is on
     the RTX 2060, and the screen goes dark when `gpud` takes the card. The board answers
     on no serial port and has no remote management. Step 5 below works out why that is
     acceptable and what replaces a console.

   The acceptance stays a **bare-metal profile** in QEMU: the existing checks
   (`cargo xtask test`, `test_services.py`) on a machine with no virtio device at all
   (AHCI system and data disks, an NVMe drive, e1000e, an xHCI keyboard), one device at a
   time: `PRISM_TEST_DISK=nvme` exists. It is quick, needs nobody, and proves the drivers
   exist, not that they are finished: QEMU's devices are forgiving where real ones are not.

3. **The real machine, without touching it.** `cargo xtask media` already builds a live
   USB that runs from memory. Booted on `host` (which means the guests are down for that
   hour, so it is Josh's to schedule and do), it writes nothing and prints a hardware
   report: every PCI device and whether a driver bound, disks seen with sizes and health,
   link state, the GPU's ROM and firmware load, memory map, CPU count. Repeated until the
   report is clean. The live system must refuse every write to a disk it did not format:
   all five SATA disks and the NVMe drive hold live data.

4. **The VM's disk is the machine's disk.** No second node and no copy at the switch:
   `sdb` (3.6 TB, SATA, verified to hold nothing on 2026-11-20: no allocated extents, not
   mounted, SMART passes; it has 61,000 power-on hours, so it is a system disk on
   probation, not an archive) is taken out of the LVM group and wiped by Josh, then handed
   whole to the PrismOS VM as a raw disk. PrismOS installs itself there (a blank disk is
   one of the two kinds it will write to) and from then on lives on a real disk while
   still a guest. The day the drivers are ready, the same disk is chosen in the firmware's
   boot menu and PrismOS comes up on the metal with its store, its workloads and its
   cluster identity as they were: its AHCI driver finds a disk with PrismOS's partitions,
   which is the other kind it will write to. Proxmox's SSD is untouched and one boot-menu
   choice away until Josh ends the rollback period; only then is it formatted.
   Quick test in QEMU: install on a blank disk attached as virtio, shut down, boot the
   same image attached as SATA with no virtio device (`PRISM_TEST_DISK=ahci` does the
   second half today).

5. **Operating without a console.** Josh asked whether a console is needed at all. The
   answer worked out below is no, not as a place to work, and nothing should be bought
   for one.

   What a console is for, and what does it instead:

   | Need | Today | Without a console |
   | --- | --- | --- |
   | Setup, configuration, daily administration | The web interface over HTTPS with passkeys; a web terminal; setup mode on a fresh or locked node serves the setup page on its own address | Already headless. This is how the VMs are run now |
   | Unlocking the store after a reboot | A passkey from a browser (`cluster slots`) | Already headless. Unattended unlock after a power cut is decision 8 |
   | Seeing why a boot failed before the network came up | The framebuffer and the serial log | **The gap.** See below |
   | Recovering from a bad update | `svc reboot` into a kernel package; the previous one is kept | Needs to happen by itself: nobody is there to choose |
   | A hang | Proxmox's console and reset button | A hardware watchdog |

   The pieces to build, in order of worth:

   1. **A boot that repairs itself.** A counter on the boot partition: the loader counts an
      attempt, the system clears it once it is up and its admin interface answers. After
      two uncleared attempts the loader starts the previous kernel and ramdisk. A bad
      update then costs two reboots and no visit.
   2. **The chipset's watchdog** (the TCO timer every Intel PCH has): the kernel feeds it;
      a hang becomes a reset, and a reset goes through 1.
   3. **The log leaves the machine.** Kernel and service messages go to the store when
      there is one and, from the moment netd has a link, as datagrams to another node or
      any syslog listener (a netconsole). The last boot's log is readable from the web
      interface and from the other node. This covers everything after the network driver.
   4. **A rescue mode that needs only the network.** Setup mode already comes up with no
      store. It gains a "this node did not start properly" page: the saved log, the choice
      of kernel, a shell. With 1 it is where a twice-failed boot lands.
   5. **The screen, for what is left.** A failure before the network driver works (a
      kernel panic at start, the I219 not coming up) can only be seen locally. The
      firmware's framebuffer is on the RTX 2060 and stays valid until `gpud` resets the
      card, so the early boot is on the monitor exactly as long as it can matter: `gpud`
      is the last service started, and a rescue boot does not start it. The dark screen
      afterwards is then not a problem to solve. No serial card, no second graphics card.

   What cannot be had on this board: out-of-band access. It has no management controller
   and its Intel ME is the consumer kind, so a machine that is powered off, or whose
   firmware settings need changing, needs a person. That was true under Proxmox too.

`piper` stays a Proxmox node in this plan. Removing `host` from the two-node Proxmox
cluster changes `piper`'s quorum; that is a host change for Josh at cutover time.

## 5. GPU sharing

One RTX 2060 (6 GiB). `gpud` is a native driver that owns the card; Linux programs reach
it through a buffer broker and service-authorized permits, not through `/dev/nvidia*`.
Frigate's detector and decoder are native PrismOS paths for that reason.

### 5.1 Why only one process at a time? (Josh's challenge)

It should not be one, and the card is not the reason. Three different limits were hiding
behind "the GPU is taken":

| Limit | Real? | What it is |
| --- | --- | --- |
| The card runs one program at a time | **No.** | A Turing card holds many channels, each with its own address space, and its firmware time-slices them on a runlist. That is how every desktop runs a game, a browser and a video at once. `gpud` already builds this: a private address space and compute/copy channel per client context, 64 at most, each client's buffers invisible to the others (`docs/frigate-gpu.md`, private buffer channels) |
| One *driver* owns the card | Yes | Windows in a VM, a Linux VM with NVIDIA's driver, and `gpud` cannot share it: passthrough hands the whole device to one of them. This is the limit Proxmox has today (VM 136 or VM 121 or VM 150), and it goes away when everything that wants the GPU is a PrismOS workload |
| `gpud` does one thing at a time | Yes, and it is ours to fix | `gpud` is a single loop. A request is submitted and `gpud` then waits for the card, looking at a semaphore on one CPU, with no interrupt from the card; nothing else is accepted meanwhile. A 10 ms detection behind a 3 s model upload waits 3 s. The channels exist; the service in front of them is serial |

So the work is in `gpud`, and it is ordinary driver work:

1. **Completion by interrupt.** The card raises one when a channel's work finishes; `gpud`
   polls instead (a frame occupies a CPU for its ten milliseconds). With the interrupt,
   `gpud` submits and returns to its queue.
2. **Submission without waiting.** Each client's request goes to its own channel at once;
   replies are sent as completions arrive. Two clients then overlap on the card, sliced
   by the firmware, instead of queueing in `gpud`.
3. **Priorities as timeslices.** The runlist takes a timeslice per channel: interactive
   work (a detector frame, a decode) gets short turns often, a batch job (an LLM
   generation, photo indexing) long ones rarely. A workload's `latency_class` already
   says which it is.
4. **VRAM budgets** per workload in its manifest, enforced by `gpud` with a clear refusal:
   6 GiB does not hold a detector, a decoder, a transcode and a 7B model at once, and
   that is a planning question (which model, which quantization), not a sharing one.
5. **Cleanup on death and recovery**: memory lifetime across a client's crash and across
   a channel fault (gates 1 and 4 of the remaining GPU gates), so one client's error is
   that client's.
6. **Clients' own kernels.** Today clients ask `gpud` for named operations (detect,
   decode, the `llm` kernels). Letting a client submit its own compute kernels to its own
   channel is what general sharing means; the address spaces for it exist, the
   qualification does not (same gates).

Recommendation: do 1 and 2 first. They are the difference between "one at a time" and
"several at once", they need no decision, and they make Frigate's own detector and
decoder stop waiting for each other. Quick test: two native clients at once (`detect
check` in a loop while `llm run` generates) with each one's latency compared to running
alone; that needs the card, so it is the GPU thread's to run.

What several workloads need beyond that is **what they call**, below.

The hard part is not sharing but **what the applications call**. ollama, immich's machine
learning and PhotoPrism's TensorFlow call CUDA; Jellyfin's FFmpeg calls NVENC/NVDEC. PrismOS
has no CUDA driver API and `docs/frigate-gpu.md` says plainly that copying libraries is not
enough. The options:

| Option | Covers | Cost |
| --- | --- | --- |
| Native replacements per job | LLM (`llm` exists), detection (built), decode (in progress), encode (unbuilt) | Each application needs an adapter; immich and PhotoPrism ML stay on the CPU |
| Implement the CUDA driver contract for Linux programs | Everything, unmodified | Very large and open-ended; tracks NVIDIA's releases |
| Keep one small Linux VM that owns the GPU for CUDA applications | Everything, today | Only while Proxmox exists. With bare metal as the end state it needs PrismOS's own hypervisor, and the card still cannot be in both |

Quick tests exist only for the first row: two native clients (detector and `llm`) at once
on the card with budgets; that needs VM 136's hardware and therefore the GPU thread.

## 6. Storage

What is on the machine (read from the host on 2026-11-20):

| Disk | Bus | Size | Holds | In use |
| --- | --- | --- | --- | --- |
| `sda` Intel SSD | SATA | 447 GB | Proxmox itself and the guests' disks (LVM `pve`, thin) | About 170 GB of guest disks |
| `sdc`, `sdd` Seagate Expansion | **USB 3** | 23.6 TB each | The ZFS pool `cloud-store`: a stripe of the two, no redundancy, last scrub clean (2026-11-08). `skydrive` and a 1 TB volume (`photos`, `zd0`) | 3.2 TB of files and the 1 TB volume, of 47 TB |
| `sde` Toshiba external and the Samsung 970 EVO | **USB 2** and NVMe | 3.6 TB and 931 GB | The LVM group `cloud-store` (same name as the pool, a different thing): four ext4 volumes that each span devices | nvr 481 GB, photos 726 GB (89% of its volume), backup 173 GB, faa 121 GB: 1.5 TB |
| `sdb` WD Red | SATA | 3.6 TB | A member of that LVM group with all of its space free | Nothing |

All the disks present 512-byte logical sectors (4 KiB physical on the spinning ones),
which is what PrismOS's block layer assumes.

Josh asked why about 6 TB sits outside the pool. Looking closer (read-only, the same day),
most of it does not need to exist:

| What | Size | What it is |
| --- | --- | --- |
| `skydrive` on the pool | 3.2 TB | **The data.** Every guest, the Samba share and the NFS exports use this tree (`faa` changed today, `nvr` last week) |
| The four ext4 volumes on the Toshiba and the NVMe drive (`/mnt/nvr`, `/mnt/photos`, `/mnt/backup`, `/mnt/faa`) | 1.5 TB | **Older copies of four of skydrive's folders.** Their newest entries are from November 2025 to January 2026; every top-level entry in each of them is also in the pool's folder of the same name, which is larger and newer (photos 737 GB against 726); no guest's configuration mounts them. They look like what was left behind when the data moved to the pool in January. Compared by top-level names and dates only, not file by file |
| The 1 TB volume `photos` in the pool (`zd0`) | 1 TB reserved | **Empty.** Created 2026-01-03, 56 KB written. It reserves a terabyte and holds nothing |

So there is one copy of the data, 3.2 TB, on a stripe of two USB enclosures: one cable,
one enclosure's power supply or one disk failing loses all of `skydrive`. The old ext4
volumes are, by accident, the only other copy of the photos and the backups, a year stale.
They are worth keeping until something better exists, and worth nothing as a plan.

**Without buying a disk** (Josh's rule), the pieces already in the machine are enough:

1. `sdb` becomes PrismOS's disk (Stage 6 step 4). 3.6 TB holds the system and a full
   copy of `skydrive`.
2. PrismOS, still a guest, copies `skydrive` into its store over the SMB share that
   exists (Proxmox reads ZFS; PrismOS never does). Now there are two copies, on two
   different buses, for the first time.
3. PrismOS moves to the metal (Stage 6). The pool's disks are still ZFS and still whole:
   Proxmox can be booted again and nothing has been lost.
4. Last, and only on Josh's typed go because it cannot be undone: the two 23.6 TB disks
   are given to PrismOS's store **as a mirror, not a stripe**, and filled from the copy
   on `sdb`. 3.2 TB mirrored on two 23.6 TB disks leaves 20 TB free and survives a disk.
   The Toshiba and the NVMe drive, freed of the stale copies, become PrismOS disks too
   (a fast tier and a spare).

This needs, from PrismOS: a store over several disks with mirroring within a node (it
has one data partition today, and replicas between nodes only), USB storage (below), and
an SMB server for Windows' `Z:`.

### 6.1 The pool stays on USB

Josh: the two 23.6 TB drives stay in their enclosures. So USB storage is a first-class
driver, not an install-media convenience:

| Layer | What | QEMU stand-in |
| --- | --- | --- |
| xHCI (Intel [8086:a36d]) | Controller bring-up, device slots, control and bulk transfers, the event ring, port status changes (a drive that drops and comes back) | `-device qemu-xhci` |
| Hubs | One of the three drives sits behind a hub today | `-device usb-hub` |
| Mass storage, bulk-only | SCSI commands in command/data/status wrappers. Linux drives one of the Seagates this way | `-device usb-storage` |
| UAS | SCSI over four pipes with several commands in flight; Linux drives the other Seagate and the Toshiba this way. Not required (a UAS drive also answers bulk-only) but it is the fast path | `-device usb-uas` |
| SCSI disk | READ(16)/WRITE(16) for disks over 2 TB, READ CAPACITY(16), SYNCHRONIZE CACHE, sense data | both of the above |
| The parts a store needs | A drive that resets or disconnects under load must be a recoverable error, not a hang or a silent short write; write-cache flush must really reach the disk (enclosure bridges differ); SMART through the bridge where it passes it | `device_del`/`device_add` in the QEMU monitor mid-transfer |

It plugs into `blkd` as a third kind of disk beside NVMe and AHCI, under the same rule:
only a disk that is PrismOS's or blank is ever written. A store on USB enclosures is as
dependable as their bridges and power supplies; the mirror of step 4 is what makes that
acceptable.

With Proxmox gone nobody serves ZFS. The options, judged against the format:

| Option | What PrismOS must gain | After the format | Risk |
| --- | --- | --- | --- |
| A. Host keeps ZFS and Samba; PrismOS is an SMB client | Signing, named users, reconnect under load (most exists) | **Not available**: the transition only | None to the data |
| B. PrismOS's own store on the disks, served over SMB to Windows | AHCI and USB storage (Stage 6, Section 6.1), a store sized for tens of terabytes over several disks with redundancy within a node (CasFS replicates between nodes, not within one; it uses one data partition today), an SMB2/3 server (`prism-smb` is a client codec), users mapped to PrismOS accounts | The end state | The data (3.2 TB) has to be copied onto disks PrismOS formats, and there is one copy today. `sdb` holds the second copy while the pool's disks change hands |
| C. The pool moves to a small NAS on its own hardware; PrismOS stays an SMB client | Nothing beyond A | Works, and keeps ZFS | Another machine to buy and own: ruled out by Josh (nothing is to be bought) |
| D. PrismOS reads and writes ZFS | A ZFS implementation | Would avoid the copy | Rejected in the cloud-store proposal; still right |

Decided by Josh's answers of 2026-11-20: A while Proxmox runs, then B by the four steps
above, on the disks already in the machine, with the pool's drives staying on USB. To be
built in QEMU first on small disks: a mirrored store over two USB disks, one pulled
mid-write (`device_del`), the store checked and resynchronised, the share served to a
Windows client.

### 6.2 Machine-local settings when there is no host (asked by the native ZFS thread, 2026-11-28)

As a guest, PrismOS gets everything that belongs to one machine and not to the cluster
from the hypervisor: init's `fw_cfg_file` reads names under `opt/prism/` that Proxmox or
a test passes with `-fw_cfg`. On the metal that function answers nothing (it returns
early when the CPU does not report a hypervisor, and the ports are not fw_cfg's there).
What is read through it today, and so has no source on the metal:

| Name | What it is | Secret | Needed before the store opens |
| --- | --- | --- | --- |
| `pool-key` | the cluster secret that unlocks the store | yes | yes: it is what opens it |
| `share-credentials` | user and password per SMB share | yes | no: shares are mounted for workloads, which start after the store |
| `zfs-writable` | the pools and datasets PrismOS may write (the native ZFS thread; nothing listed means everything is read-only) | no | yes: init decides what `sharefsd` is granted when it starts it |
| `install` | the machine's install manifest | no | no: pkgd applies it once its store is open, and the boot media's `etc/install.toml` is already the fallback |
| `linux-instance`, `linux-declared`, `shares-legacy`, `gpud-store-reader`, `detectd-store-scoped` | fallback switches, each off by default | no | yes: they decide how init starts services |
| `detectd-store-check` | a test hook | no | never on a machine |

They are three kinds of thing and want three homes, two of which exist already.

1. **Settings that are not secret and are read before the store opens** (`zfs-writable`,
   the switches, optionally `install`): a **host record on the ESP**, beside the unlock
   record. The unlock record (setup proposal S4) is the precedent: a fixed 64 KiB
   plaintext file on each node's ESP holding what the node must know before it has the
   cluster secret. The host record is a second fixed file of the same kind, lines of
   `name = value` with the names used under `opt/prism/` today. `fw_cfg_file` becomes
   `host_setting(name)`: fw_cfg under a hypervisor (unchanged for guests and for every
   test), the host record otherwise. A new name such as `zfs-writable` is one more line
   and no new code.
   - *Who may change it.* Only the console (`host set <name> <value>`, `host show`), as
     with the rest of the system's configuration (minimal base, Section 4): init writes
     the file through blkd; no workload and no admin over the network can. It takes
     effect at the next start, which is right for settings that decide what services
     are granted.
   - *What trusting the ESP means.* The ESP is not encrypted and not authenticated.
     Whoever can write it can also replace the kernel that sits on it, so the record
     adds nothing to what such a person already has; and nothing inside PrismOS but
     init and the installer writes it. Every setting kept there fails safe when the
     record is missing or unreadable: the write list is empty (every foreign pool
     read-only), the switches are off.
   - *Values that turn a security default off are not taken from it* (review 3, M5,
     2026-12-04). More than init writes the ESP (pkgd and authd hold it for packages and
     key slots), and `svc host set` is open to any badge-0 caller, so the record cannot
     be the only word on the fallbacks: `linux-instance = 0`, `linux-declared = 0`,
     `shares-legacy = 1`, `gpud-store-reader = 0` and `detectd-store-scoped = 0`
     (`prism_abi::host::WEAKENING`) are taken from the hypervisor's fw_cfg only. A host
     record holding one is ignored for it; init says so at boot (`init: the host
     record's <name> = <value> turns a security default off: ignored ...`), `svc host
     set` writes it with that warning and `svc host show` shows it as ignored.
     `zfs-writable` stays in the record: it is the owner's grant of writes to pools they
     name, from a default of none, and is what the record is for on the metal; it does not
     turn a protection off. *Consequence:* a machine on the metal (no fw_cfg) cannot turn
     those fallbacks on at all. The one with a build switch is `shares-legacy`
     (`PRISM_SHARES_LEGACY=1` at build time); for the others an owner who needs a
     fallback on the metal rebuilds with the default changed in init, or runs the node
     under a hypervisor for that time.
   - *A reinstall keeps it or not, deliberately.* The installer writes the ESP from its
     template, which has no host record: a freshly installed machine writes no foreign
     pool until someone at its console says which.
2. **The pool key**: no file at all. A node on the metal starts locked and is unlocked
   as the setup proposal built it: the unlock page (an admin's passkey slot, or the join
   key), or `store unlock` at the console. That works today when the host passes
   no key (`tools/test_keyless.py`, `tools/test_cluster_setup.py`, both in QEMU). What it does not give is a
   machine that comes back by itself after a power cut, which the VM has today because
   Proxmox hands it the key. See the decision below.
3. **Share credentials**: **in the host record, encrypted under the cluster secret**
   (built 2026-12-17, branch `share-credentials-store`; `user/init/src/credentials.rs`).
   The first plan here was a file of the store. Reading the store's rules changed it:
   system files are readable by everyone and everything else by the admins, so a share's
   password kept as a file would be readable by people it is not for, and a class of
   file only the machine reads would be a change to the store's access rules for one
   use. Instead the console gives them (`svc host credential <server/share> <user>
   <password>`; `svc host credentials` lists shares and users, never a password), init
   keeps them as one line of the host record sealed with ChaCha20-Poly1305 under a key
   derived from the cluster secret and a fresh salt, and hands them to the share service
   when it starts, as it does a hypervisor's. Whoever has only the disk reads nothing; a
   node whose store is unlocked has them. fw_cfg stays the source for a guest.
   `tools/test_share_credentials.py`.

`host show` lists every setting with where its value came from (the hypervisor, the host
record, the default), so that a machine moved from a VM to the metal shows at a glance
what it no longer gets.

Order of work: `host_setting` with the ESP record and the console command (it unblocks
the ZFS write list on the metal, and is small: the unlock record's reading and writing
are the model); then share credentials in the store; then the unattended unlock
(below).

**Decided (Josh, 2026-11-29): the machine unlocks itself, by the TPM by default, and the
way is a setting the user can change.** So:

- `unlock = tpm` is the default on a machine that has a TPM: when the store is first
  unlocked on the machine (setup, or a join), the cluster secret is sealed by the TPM
  into a new slot of the unlock record, released only to the same firmware and boot
  chain. At every later start init asks the TPM for it before anything else and the
  node comes up with nobody present. A firmware or boot change the TPM does not accept
  (and a PrismOS update that changes the measured boot chain, until the slot is sealed
  again while unlocked) leaves the node locked and at its unlock page, which is the
  failure wanted.
- `unlock = person`: no TPM slot; the unlock page with a passkey or the join key at
  every start. Choosing it removes the TPM slot.
- `unlock = file`: the key from a file on a removable disk, for a machine with no TPM.
- With no TPM and no file the node behaves as `person` and says so.

The setting is a line of the host record (`svc host set unlock tpm|person`), changed at
the console like the others; the unlock page and `store unlock` always work, whichever
is set, so a machine whose TPM refuses is never stranded. What a self-unlocking machine
gives up is stated where the setting is shown: someone who takes the whole machine can
start it and reach its services (not read its disks elsewhere). A TPM PIN would close
that and bring the person back; it is not planned.

**Built 2026-12-17** (branch `tpm-unlock`), and proven with a software TPM:

- `crates/prism-tpm`: the TPM 2.0 commands (the owner hierarchy's standard ECC storage
  key, a PCR policy, Create, Load, Unseal), checked against `swtpm` by
  `cargo run -p prism-tpm --example swtpm`.
- `user/init/src/tpm.rs`: the CRB interface (registers and buffer in memory at
  0xFED40000, which a firmware TPM and QEMU's `tpm-crb` are), and the flow above. The
  sealed secret is a line of the host record, not of the unlock record (`authd` rewrites
  that one from its own state and would drop a line it does not know): `tpm-slot`, kept
  by init and not settable from the console.
- The setting is `svc host set unlock tpm|person` (the console's, like every host
  setting). `unlock = file` is **not built**: a machine without a TPM waits for a person.
- The PCRs are 0 (firmware), 4 (boot loader) and 7 (secure boot state). The firmware does
  not measure PrismOS's kernel or ramdisk, so an update of PrismOS keeps the seal, and
  what the seal protects is the disks taken out of the machine or the machine started by
  another loader; it does not notice an edited boot partition.
- Proven end to end by `tools/fixtures/tpm-unlock.sh` (PrismOS in QEMU with `swtpm`
  behind `tpm-crb`, inside the Linux test VM, because QEMU for Windows has no software
  TPM): the secret is sealed after an unlock; the next start, given no key by anyone,
  opens its store from the TPM; with another TPM the node waits to be unlocked; with
  `unlock = person` it does not ask the TPM. **Not run on the real board**: its firmware
  TPM has to be switched on in the firmware setup (Intel PTT), and a TPM that speaks the
  older FIFO interface is recognised and not driven.

## 7. Memory

The host has 32 GiB; 27 were in use and it was swapping while VM 150 ran. VM 136 pins
12 GiB. Retiring the Docker Frigate VM 150 frees 12 GiB and is the first easy win.

A VM per service pays for a kernel, a page cache and a fixed allocation each. One PrismOS
node pays once. For that to become real numbers:

- every workload's manifest states a budget, and `ps` shows resident memory against it;
- the budget is enforced per linuxd instance (Stage 0), so "over budget" is that
  workload's ENOMEM;
- shared program images are counted once (forked-memory step 4 does this within a
  program; across programs it is the image-cache item parked in the per-program proposal).

### 7.1 The host's own memory (hypervisor side)

One large guest changes what the host must leave alone. Seen by the GPU thread on
2026-11-20 (a correlation, not a controlled test): hours after a start VM 136 slows down
(Frigate at 3 to 4 of 5 frames, 2.75 host cores) with only TrueNAS beside it. The host's
ZFS cache (ARC) grows toward its limit of 31 of 32 GiB, Proxmox's `ksmtuned` then turns on
KSM page merging, and `ksmd` burns about 17% of a CPU to merge 129 MB.

A plan for 32 GiB with one PrismOS VM, to be set by Josh on the host (nothing here was
changed):

| Consumer | Today | Proposed |
| --- | --- | --- |
| PrismOS VM | 12 GiB pinned (GPU passthrough pins all of it) | Grows as guests retire; pinned memory cannot be ballooned or merged, so it is a hard reservation |
| ZFS ARC | Limit 31 GiB | `zfs_arc_max` at a fixed figure (8 GiB while the host still serves the pool, less once it does not) |
| KSM | On when the host runs low | Off for the PrismOS VM (`qm set <id> --allow-ksm 0`) or `ksmtuned` stopped: one guest has nothing to merge with |
| Host and other guests | The rest | 2 to 3 GiB for Proxmox itself; every remaining guest's allocation counted against the total, no overcommit |

The rule: pinned VM memory + ARC limit + other guests + 3 GiB must stay under 32 GiB, or
the host swaps (as it did with VM 150 running). A PrismOS test for its side: the Frigate
serve check for an hour in QEMU with host memory pressure simulated is not meaningful;
this one is measured on the host, by the GPU thread, before and after the change.

Measured here: Redis with 450,000 small keys, 68 MiB of its own; a linuxd instance costs
about 5 MiB of stacks. A planning table per guest (configured memory in Proxmox, expected
budget on PrismOS) belongs here once each Stage 1 service has run; the full per-guest
inventory table is in the project files, not in this repository.

## 8. First trial: Redis (2026-11-20, QEMU only)

Unmodified Redis 7.2.9 from Alpine 3.20 (dynamic musl, OpenSSL), assembled by
`tools/build_redis_probe.py`, run by `linux/redis/redis.manifest.toml`, checked by
`tools/test_services.py`: strings, counters, lists, hashes, expiry, a 4 MiB value, a
pipelined load, 50 connections at once, SAVE, BGSAVE under writes, and a restart that reads
`dump.rdb` back from the store. It passes with the node-wide linuxd and with
`PRISM_LINUX_INSTANCE=1`, on 2 and 4 CPUs.

What it took:

| Found | Fix | Branch |
| --- | --- | --- |
| `dir /data` failed: `chdir` into a store mount was refused (EACCES) | The folder gets a placeholder in the private tree; relative paths resolve through the mount; `fchdir` on a store folder too | `linuxd-chdir-mount` |
| 50 clients connecting at once: all but the first 8 were reset. smoltcp has no SYN queue and linuxd capped the backlog at 8 sockets | netd looks at queued connection requests before smoltcp does: each claims a listening socket, more are made up to the listener's backlog (64 at most), requests beyond it are dropped so the peer retries; linuxd passes the program's real backlog | `netd-listen-backlog` |
| In-guest `redis-benchmark -c 50`: 1,000 to 1,400 requests/s, p50 16 to 25 ms. Every `epoll_wait`, and every wake-up of one, made a call to netd per connection (330,000 calls in 30 s carrying 4 bytes each) | `net::TCP_READY`: the readiness of a whole epoll or poll set in one call per network. 2,700 requests/s, p50 9.7 ms | `linuxd-epoll-ready` |
| The ramdisk outgrew its slot with Redis in it | Services are optional programs on a probe volume (`probe-boot --service`) | `service-trials` |

Figures (WHPX on the development PC, 2 vCPUs; comparisons within one machine only):
pipelined SET from the host 126,000 to 153,000/s; 50 host connections 5,000 to 7,000
commands/s through QEMU's user network; in-guest benchmark as above.

**Still slow, and the main performance item this trial leaves:** 2,700 requests/s for
small requests on 50 connections is one to two orders of magnitude below Linux on the same
hardware. A request still costs about six calls between linuxd and netd and two
notification wake-ups. Next steps, in order of expected gain: readiness kept in memory
shared between netd and linuxd so a wait makes no call at all; received bytes handed over
with the wake-up instead of fetched after it; netd's single lock (`STACK`) split per
network. Frigate's detect FFmpegs make about 85% of VM 136's Linux syscalls (GPU thread),
so the same work pays there. Measure on KVM before and after: WHPX makes cross-CPU
wake-ups look worse than they are.

Seen and left: `fadvise64` (syscall 221) unsupported, `/proc/self/smaps` missing (Redis
continues), `LASTSAVE`-style one-second clocks are fine.

### 8.1 Second round (2026-11-20): where a small request goes, and the update site

Profiled with the kernel's profiler (`PRISM_KERNEL_PROF=1`, `PRISM_TEST_PROF=1
tools/test_services.py --bench`). In the in-guest benchmark netd used 59% of the CPU:

| Found | Fix (branch `netd-request-cost`) |
| --- | --- |
| 26.8 million `Uptime` system calls in 25 s: the RTSP stall watch read the clock for every connection at every poll | The clock is read only for a watched connection |
| 6.5 notification signals per request: every send woke the poll thread (a signal, a wake-up on another CPU, its wait for the lock) | The serve thread polls itself after a send (`poll_here`); the poll thread is woken only for a sooner timer |
| A frame mapped and unmapped for every read (127,000 of each) | A read of up to 920 bytes comes back in the reply; no poll follows it unless the buffer was half full |

In-guest `redis-benchmark -c 50`: 2,700 requests/s before; 4,300 to 5,600 after on
2 CPUs (p50 3.9 to 4.9 ms), **9,100 on 1 CPU**, 3,700 on 4. The stress cases gained too
(`relay` 0.6 to 2.6 MiB/s, `loopsend` 1,652 to 2,312 responses, `notify` 406 to 2,264
tasks in the same time).

**More CPUs are slower than one.** What remains is calls and wake-ups that cross CPUs: a
Linux thread on one CPU calls netd's one serve thread on another, and each direction is an
inter-processor interrupt (5.8 per request). Under WHPX those are very expensive; on KVM
less so, but the shape is the kernel's: a caller visits the endpoint's CPU and goes home.
The fix is not in netd: either netd (and casd) serve on every CPU as linuxd does, or a call
to a waiting server runs it on the caller's CPU. That is a scheduler decision in the SMP
proposal's territory and I did not change the kernel unattended. It is the next
performance item, and it should be measured on KVM first.

**TCP_NODELAY** was accepted and ignored (every `setsockopt` was). It now reaches netd
(`net::TCP_NODELAY`, branch `tcp-nodelay`), for a connection and for the connections a
listener accepts. Redis, nginx and hiredis all set it. Its effect is not visible in these
tests (see the packet-rate note below); it is there because a server that writes header
and body apart otherwise waits for the client's delayed acknowledgement.

**The update site (guest 119, lostintime)** is nginx serving static files and large
downloads in front of a Python standard-library service with SQLite. `tools/
build_alpine_service.py site` assembles unmodified nginx 1.26 and Python 3.12 from 20
Alpine packages (dependencies resolved from Alpine's index, each file pinned by SHA-256
in a lock file): the profile-driven assembler of Stage 0, one profile so far. The
application is a stand-in of the same shape (`tools/fixtures/site-app.py`), started with
nginx by a Python first process. `tools/test_services.py --service site` checks static
files, gzip, a 404, the proxied service (rows in SQLite on the store mount, WAL), a 32 MiB
download whole and by range against its digest, 48 keep-alive clients on each kind of
request, and a restart. **It passed on master as it was**: no linuxd or netd change was
needed. 13 to 15 MiB/s for the download, 1,100 static requests/s, 500 to 600 proxied.

Those request rates are the test host's, not the guest's: QEMU's user network on this PC
moves about 12,000 packets a second whatever is on the other end (Redis from the host
tops out at the same packet rate). Rates through the host are good for "does it work under
load", not for comparing builds; the in-guest benchmark is the figure to compare.

Seen and left: nginx's `io_setup` (Linux AIO, syscall 206) is unsupported and nginx goes on
without it; `/proc/self/fd` is missing, so Python's `subprocess` closes descriptors one
by one; the guest's uploads arrive by `scp` (an sshd), which this trial does not cover:
PrismOS's own upload path or a share would replace it. The test also found that QEMU's
forwarded port resets connections made faster than it accepts them, on the host: the
check connects its clients one after the other.

## 9. What only Josh can decide

Answered on 2026-11-20: the end state is bare metal (Section 1); `sdb` may be used if it
is empty, which it is (Stage 6 step 4); nothing is to be bought, and the pool's drives
stay on USB (Sections 6 and 6.1); the GPU is to be shared between processes and a console
is not assumed (Section 5.1, Stage 6 step 5). Answered on 2026-11-29: the machine unlocks
itself after a restart, by the TPM by default, the way being a setting (Section 6.2).

Open, in the order they block work:

1. **Releasing `sdb`** (Stage 6 step 4): it has to leave the LVM group and be wiped before
   PrismOS can install on it, and it then has to be attached to a PrismOS VM as a raw
   disk. Each is a change on the host and needs Josh's typed go at the time; the commands
   are `vgreduce cloud-store /dev/sdb1`, `pvremove /dev/sdb1`, `wipefs -a /dev/sdb`, and
   a `qm set` on the VM chosen.
2. **CUDA** (blocker B3, Section 5): native replacements only, with immich/PhotoPrism ML on
   the CPU and ollama replaced by `llm`; or a long CUDA project. "A GPU VM kept" is no
   longer an end state.
3. **The appliances on `host`** (blocker B5, Stage 5), per guest: hassos, truenas,
   Windows 11, kali, mail, tailscale, netboot, code, the NAS. Move, replace, retire, or
   wait for a hypervisor in PrismOS. Windows 11 with the GPU is the one without an easy
   answer.
4. **The stale copies and the empty volume** (Section 6): the four ext4 volumes are a
   year-old duplicate and the 1 TB volume in the pool is empty. Nothing needs deciding
   until step 4 of the storage plan, but they should not be deleted before a current
   second copy exists: they are the only other copy of the photos.
5. **The first real cutover** (blocker B1): which guest, when, and how long the old one is
   kept. Every cutover stops a guest and so needs Josh's go each time.
6. **Host memory settings** (Section 7.1): the ARC limit, KSM off for the PrismOS VM.
   Host changes are Josh's. The host had 28 of 31 GiB in use when read.
7. **`piper`**: it stays Proxmox in this plan and keeps prod-prox, lostintime until it is
   cut over, and prism-pkg (the package host has to live somewhere that is not PrismOS, or
   PrismOS needs a way to build Linux programs). Is that right, or is `piper` next?
8. **Unattended boot**: after a power cut, may the machine unlock its store without a
   person (Stage 6 step 5)? Without it a power cut waits for a passkey from a browser.
9. **Converting the pool** (Section 6, step 4): the one step that cannot be undone.
10. **Housekeeping the inventory found** (not PrismOS work): the four stopped VMs pointing
    at the missing `frigate` storage, VM 150's retirement, container 127's disk at 99%.
11. **Addresses**: does a replaced service keep its guest's IP (clients unchanged, needs
    the guest off), or get a name through the gateway and clients are repointed?
