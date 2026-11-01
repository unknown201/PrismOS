#!/usr/bin/env bash
# Write the head of a PrismOS image (protective MBR, GPT, ESP) over the start of the VM's boot
# disk and restart it. The store and data partitions beyond the head keep their contents, so
# packages and files survive a flash. Run ON the Proxmox host as root: bash flash.sh <vmid>
set -euo pipefail
VMID="${1:?vmid}"
IMG=/root/prismos.img
DISK="/dev/pve/vm-${VMID}-disk-1"
WANT=$((8 * 1024 * 1024 * 1024))
test -f "$IMG"
test -b "$DISK" || { echo "no disk $DISK; create the VM first (vm/create-vm.sh)"; exit 1; }
DISK_SIZE=$(blockdev --getsize64 "$DISK")
if qm status "$VMID" | grep -q running; then qm stop "$VMID" --timeout 10 || true; fi
if [ "$DISK_SIZE" -lt "$WANT" ]; then
  echo "disk is $DISK_SIZE bytes; growing to 8G (the store and data partitions live there)"
  qm disk resize "$VMID" virtio0 8G
fi
dd if="$IMG" of="$DISK" bs=4M conv=fsync,notrunc status=none
# Put the backup GPT at the end of the real disk (the image's sits at its own end).
command -v sgdisk >/dev/null 2>&1 && sgdisk -e "$DISK" >/dev/null 2>&1 || true
rm -f "$IMG"
qm start "$VMID"
echo "VM $VMID started"
