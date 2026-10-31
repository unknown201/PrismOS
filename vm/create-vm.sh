#!/usr/bin/env bash
# Create the PrismOS development VM on piper (Proxmox). Run ON piper as root:
#   bash create-vm.sh <vmid> </root/prismos.img> [memory_mib]
# Spec ADR-009: q35, OVMF 4M without pre-enrolled keys, cpu host, 2 cores, 2 GiB,
# VirtIO SCSI boot disk, VirtIO NIC on vmbr0, serial0 socket, std VGA.
set -euo pipefail
VMID="${1:?vmid}"
IMG="${2:?path to prismos.img}"
MEM="${3:-2048}"

qm create "$VMID" --name prismos --ostype other \
  --machine q35 --bios ovmf --cpu host --cores 2 --memory "$MEM" \
  --scsihw virtio-scsi-pci \
  --serial0 socket --vga std \
  --net0 virtio,bridge=vmbr0,firewall=1 \
  --onboot 0 --tags prismos \
  --description 'PrismOS development VM. Boot disk is flashed by `cargo xtask deploy`.'
qm set "$VMID" --efidisk0 local-lvm:1,efitype=4m,pre-enrolled-keys=0
qm disk import "$VMID" "$IMG" local-lvm --format raw
# virtio-blk (not SCSI): PrismOS's blkd drives virtio-blk, as the local QEMU does.
qm set "$VMID" --virtio0 local-lvm:vm-"$VMID"-disk-1 --boot order=virtio0
qm config "$VMID"
