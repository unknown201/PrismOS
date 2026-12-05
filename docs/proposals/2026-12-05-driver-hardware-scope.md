# What a driver may touch: device memory, ports, interrupts, power

Date: 2026-12-05. Status: steps 1 and 2 on branches (`sec4-devmem-scope`, `sec4-power-cap`);
steps 3 and 4 proposed. Answers review 3, H4 (docs/audits/2026-12-04-security-review-3.md):
every driver holds machine-wide hardware power, so one memory-safety bug in a driver is a
kernel compromise.

## Today

Four services hold the same two hardware capabilities as init, granted by
`user/init/src/main.rs` (`hw`): `IRQ_CONTROL` (slot 3) and an `IoPort` capability for every
port, 0..0x10000 (slot 4).

| Capability | Allows | Kernel |
|---|---|---|
| `IRQ_CONTROL` | `IrqBind` (any legacy IRQ / GSI), `IrqBindMsi` (any free vector), `DevMemCreate` (map any physical range the frame allocator does not track as RAM), `Reboot` (restart, power off, read the power button) | `kernel/src/syscall.rs` (IrqBind, IrqBindMsi, DevMemCreate, Reboot) |
| `IO_PORTS` 0..0x10000 | every port: PCI configuration space (0xCF8/0xCFC: any device's BARs, bus mastering, MSI), fw_cfg, ACPI PM, PIC/PIT/CMOS, the keyboard controller's reset line | `kernel/src/root.rs` |

What `DevMemCreate` refused before step 1: only frames in the allocator's RAM bitmap
(`frame::is_ram`). Everything else was mappable read-write: the kernel image, the boot page
tables and the ramdisk (bootloader memory, not "usable" to the allocator), ACPI tables, the
local APIC and IOAPIC, the HPET, firmware areas, page 0, every device's BARs.

## Per driver: what it holds, what it uses, the target

Every driver reaches PCI configuration space through `crates/prism-virtio/src/pci.rs`
(0xCF8/0xCFC, bridges walked from bus 0) and maps registers through
`prism_virtio::transport::map_region` or its own copy of it (netd's virtio, gpud's `map_bar`),
both `DevMemCreate` of part of one BAR. One mapped past its BAR, found by step 1's test:
blkd mapped the AHCI registers for 32 ports (0x1100 bytes, two pages) whatever the
controller had. QEMU's ICH9 AHCI has 6 ports in a BAR5 of one page, and the page after it
was virtio-net's MSI-X BAR: blkd had virtio-net's interrupt table mapped read-write. Fixed
on the branch (blkd maps the ports the controller implements); with that, no driver maps
outside a BAR on QEMU (virtio-blk, virtio-net or e1000e, AHCI present).

| Service | Holds | Uses (devices, BARs) | Ports | Interrupts | Target (step 3) |
|---|---|---|---|---|---|
| console | IRQ_CONTROL, all ports, FRAMEBUFFER (a Frame the kernel made from the bootloader's framebuffer) | no PCI device; the framebuffer through its own capability, not `DevMemCreate` | COM1 0x3F8..0x3FF, PS/2 0x60, 0x64 | legacy IRQ 4 (COM1), IRQ 1 (keyboard) via `IrqBind` | ports 0x3F8..0x3FF, 0x60, 0x64; two `Interrupt` capabilities made by init; no IRQ_CONTROL |
| netd | IRQ_CONTROL, all ports | virtio-net (1af4:1000/1041): the BARs its virtio capabilities name (common, notify, ISR, device config) and the MSI-X table; e1000e family (8086:10d3 …): BAR0, 128 KiB | 0xCF8/0xCFC only | MSI-X/MSI via `IrqBindMsi`, one vector per card | per card: its BARs, its MSI vectors, its configuration space window |
| blkd | IRQ_CONTROL, all ports | virtio-blk: as virtio-net; NVMe (class 01:08:02): BAR0 (registers, doorbells 0x2000) and the MSI-X table's BAR; AHCI (01:06:01): BAR5 (ABAR); xHCI (0c:03:30): BAR0 (capability, operational, runtime, doorbell regions, extended capabilities for the BIOS hand-off), MSI-X table | 0xCF8/0xCFC only | MSI-X/MSI via `IrqBindMsi` | per controller, as netd |
| gpud | IRQ_CONTROL, all ports | the NVIDIA display controller (10de:…, class 03): BAR0 only (16 MiB of registers, `map_bar`), mapped once at probe; BAR1 and BAR3 are sized and reported, not mapped; sizes its BARs itself by writing all ones (`bar_probe`) | 0xCF8/0xCFC only | none (it polls) | its device's BARs and configuration space; no interrupts |
| init | everything (root) | no device memory | fw_cfg 0x510/0x511 (host settings), the ACPI PM1 event block (power button, from the FADT) | the SCI (power button) via `IrqBind`; `Reboot` | keeps IRQ_CONTROL for the SCI, the fw_cfg and PM1 ports, and the power capability (step 2) |
| kernel (not a capability holder) | — | LAPIC 0xFEE00000, IOAPIC (from MADT, usually 0xFEC00000), HPET (from ACPI, if used), ACPI tables, the framebuffer (until init's console takes it) | PIC, PIT, CMOS/RTC, ACPI PM1 control (power off), 0xCF9 / keyboard controller (reset) | all | unchanged |

Firmware tables or fixed ranges a driver needs: none today. The framebuffer comes from the
bootloader through the kernel's `FRAMEBUFFER` capability; NVIDIA's extra ranges (BAR1 for
the VRAM aperture, BAR3 for its RAMIN window) are inside its BARs and not mapped today. The
step 1 list of fixed ranges is therefore empty; a range is added only with a named driver
and reason.

## The four steps

### Step 1: `DevMemCreate` only inside an enumerated device (branch `sec4-devmem-scope`)

At boot, before the other CPUs start and before any program, the kernel walks PCI
configuration space (the same 0xCF8/0xCFC mechanism the drivers use, bridges followed from
bus 0) and sizes every memory BAR, with the function's memory and I/O decoding off while a
BAR holds all ones, then put back. One line per BAR is logged (`pci: bb:ss.f vvvv:dddd BARn
base+size`), then a summary (`devmem: N memory BAR(s) on M PCI function(s) are device
memory; …`).

`DevMemCreate` then accepts a range only if it lies inside one BAR (the BAR's pages: a BAR
smaller than a page brings the rest of its page). Otherwise:

- enforcement off (the default): mapped as before and logged, one line per request (the
  first 64, then a count at powers of two):
  `devmem: <process> mapped <start>..<end> (<n> page(s)) outside any enumerated device: would be refused`
- enforcement on: the same line ending `refused`, and the call fails with `NoRights`.

Switch: fw_cfg `opt/prism/devmem-scope` = `1` turns enforcement on, `0` off; without it the
build switch `PRISM_DEVMEM_SCOPE=1` (for the metal) decides, else off. Read by the kernel
itself at boot (`kernel/src/arch/x86_64/fw_cfg.rs`), since the check is the kernel's.

Closes, once on: a driver bug (or a compromised driver) mapping the kernel image, page
tables, the ramdisk, ACPI tables, the APICs, firmware or page 0. The BAR list is a
snapshot: moving a BAR later through configuration space does not move what can be mapped.

Stays open until later steps: a driver still maps any device's BARs, not only its own (step
3); it still writes any device's configuration space, so it can turn on bus mastering and
point a device's DMA anywhere in RAM (step 4); it can still bind any interrupt (step 3).

Cost: a walk of the BAR list (a few dozen entries) per `DevMemCreate`. Drivers call it when
they start (a handful of calls each); no driver calls it per packet, per block or per frame.
Nothing on Frigate's path.

### Step 2: power control is a capability of its own (branch `sec4-power-cap`)

`Reboot` (restart, power off, read the power button) takes a new `PowerControl` capability
instead of `IRQ_CONTROL`. The kernel gives it to init only (slot `POWER`); init keeps it.
`svc reboot`, `svc poweroff`, the power button and the shutdown path are init's own code, so
nothing else needs it. The four drivers keep `IRQ_CONTROL` for interrupts and device memory
and lose the power to restart or turn off the machine. Not behind a switch: no driver calls
`Reboot`.

Closes: a driver taking the machine down by restart or power off through the kernel's
call. Stays open: a driver with every I/O port can still reset the machine through the
ports themselves (0xCF9, the keyboard controller's 0xFE, ACPI PM1 control): closed when step
3 takes the general port capability away.

### Step 3: per-device capabilities (proposed)

Replace `IRQ_CONTROL` and the all-ports capability in the drivers with capabilities init
makes per device from the kernel's PCI list:

- a `PciDevice` capability for one function: its configuration space through kernel calls
  (read any register, write only the command register's memory/bus-master bits, the MSI/MSI-X
  capability and device-specific registers past 0x40; never the BARs or the bridge window
  registers), `DevMemCreate` limited to that function's BARs, `IrqBindMsi` limited to vectors
  bound for that function (the kernel writes the MSI address/data itself);
- an `Interrupt` capability per legacy line where one is needed (console's IRQ 1 and 4,
  init's SCI), made by init;
- `IoPort` capabilities for the exact ranges (console: 0x3F8..0x3FF, 0x60, 0x64).

What each driver changes:

- console: takes ports and two Interrupt capabilities at ARG slots instead of slots 3 and 4;
  `IrqBind` disappears from it. Small.
- netd and blkd: `prism_virtio::pci` reads and writes configuration space through the device
  capability instead of 0xCF8; `map_region` passes the device capability; init gives one
  capability per matching function (by class/vendor), so device discovery moves from the
  driver's bus walk to init's list. Moderate; all in the shared crate plus the probe loops.
- gpud: its `bar_probe` (writes all ones to the BAR) is replaced by the BAR sizes the kernel
  already has (a read call on the device capability); `map_bar` and `pci::enable` go through
  the device capability. Its NVIDIA code (falcon, channels, BAR0 register access) does not
  change.

Interaction with GPU sharing: the GPU thread's sharing work keeps gpud as the one holder of
the GPU, handing clients badged gpu capabilities; it does not hand out device memory.
Per-device capabilities change only how gpud gets its BAR0 mapping and configuration space
at start, not the sharing protocol. If a later design maps BAR1 (the VRAM aperture) into
clients, gpud would `FrameSub` its own BAR1 device frame for them, which step 3 allows
without giving clients any hardware capability. To be agreed with that thread before step 3
touches gpud.

Closes: one driver reaching another's device (registers, BARs, MSI), reprogramming BARs and
bridges, binding interrupts that are not its own, resetting the machine through ports.

Also a correctness fix: configuration mechanism #1 is one address register (0xCF8) shared
by every holder of the ports, and netd, blkd, gpud and init's probes use it from separate
processes without a common lock. A write of 0xCF8 by one between another's 0xCF8 write and
its 0xCFC access gives that one another device's register. Step 1's test hit it (its probe
sized the AHCI BAR while blkd scanned: blkd found no virtio disk); the probe now starts
after the drivers. Today the drivers mostly start one after another, so it is rare, not
impossible. Kernel calls on a device capability serialise configuration access.

### Step 4: DMA remapping (VT-d / AMD-Vi) (proposed)

Without an IOMMU a device does DMA to any physical address its driver writes into it: a
driver bug that writes a wrong address into a descriptor, or a compromised driver, reaches
all of RAM through its own device. The kernel would program the IOMMU (DMAR / IVRS tables)
so each device sees only frames its driver handed it (`DmaBuf` frames and client frames
passed for a transfer), mapped and unmapped with them. Needs the host to expose a virtual
IOMMU for the guest case (QEMU `intel-iommu`, Proxmox `viommu`), and, for the passed-through
NVIDIA card, nested translation under VFIO. Largest step; after 3.

## Before turning devmem-scope on in a deployment

Run the build with `sec4-devmem-scope` on VM 136 (GPU, Frigate) and VM 137 with the switch
off and collect from the serial log:

- every `pci: …` line and the `devmem: N memory BAR(s) …` summary (what the kernel found);
- every `devmem: … would be refused` line, and the `devmem: N requests outside …` count if
  there is one (expected: none);
- gpud's `gpud: NVIDIA device … BAR0 … BAR1 … BAR3 …` line, to compare its own BAR sizing
  with the kernel's;
- after Frigate has run for a while (detector loaded, recordings written), the same grep
  again: a driver that maps later than boot shows up then.

If there is no `would be refused` line, the switch can be turned on (`-fw_cfg
name=opt/prism/devmem-scope,string=1`). If there is one, the named process and range go in
this note with the reason before anything is refused.
