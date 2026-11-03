#!/usr/bin/env bash
# Write the head of a PrismOS image (protective MBR, GPT, ESP) over the start of the VM's boot
# disk and restart it. The store partitions beyond the head (prism-meta, prism-data: the CasFS
# pool) keep their contents, so packages and files survive a flash; with --format both are
# wiped and casd formats a new pool at boot (casd refuses a prism-data that still holds the old
# fsd file system). Run ON the Proxmox host as root: bash flash.sh <vmid> [--format]
set -euo pipefail
VMID="${1:?vmid}"
FORMAT="${2:-}"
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
# The backup GPT of the same build, where the primary header says it is (the image's last
# 33 sectors: an 8 GiB image on an 8 GiB disk puts it at the disk's end).
TAIL=/root/prismos-tail.img
if [ -f "$TAIL" ]; then
  IMG_SECTORS=$((8 * 1024 * 1024 * 1024 / 512))
  dd if="$TAIL" of="$DISK" bs=512 seek=$((IMG_SECTORS - 33)) conv=fsync,notrunc status=none
  rm -f "$TAIL"
fi
# A disk larger than the image: move the backup to its real end.
if command -v sgdisk >/dev/null 2>&1 && [ "$(blockdev --getsize64 "$DISK")" -gt "$WANT" ]; then
  sgdisk -e "$DISK" >/dev/null 2>&1 || true
fi
if [ "$FORMAT" = "--format" ]; then
  command -v sgdisk >/dev/null 2>&1 || { echo "--format needs sgdisk"; exit 1; }
  for part in 2 3; do
    first=$(sgdisk -i "$part" "$DISK" | awk '/^First sector:/ {print $3}')
    test -n "$first"
    # The superblocks, bitmaps and log heads (meta) and the pool header (data) live at the start.
    dd if=/dev/zero of="$DISK" bs=512 seek="$first" count=65536 conv=fsync,notrunc status=none
    echo "wiped the start of partition $part (sector $first)"
  done
fi
rm -f "$IMG"
qm start "$VMID"
echo "VM $VMID started"
