#!/usr/bin/env bash
# Replace the PrismOS VM's boot disk contents with /root/prismos.img and restart it.
# Run ON piper as root: bash flash.sh <vmid>
set -euo pipefail
VMID="${1:?vmid}"
IMG=/root/prismos.img
DISK="/dev/pve/vm-${VMID}-disk-1"
test -f "$IMG"
test -b "$DISK" || { echo "no disk $DISK; create the VM first (vm/create-vm.sh)"; exit 1; }
IMG_SIZE=$(stat -c %s "$IMG")
DISK_SIZE=$(blockdev --getsize64 "$DISK")
if [ "$IMG_SIZE" -gt "$DISK_SIZE" ]; then
  echo "image ($IMG_SIZE) larger than disk ($DISK_SIZE); resizing"
  qm disk resize "$VMID" virtio0 "+$(( (IMG_SIZE - DISK_SIZE + 1048575) / 1048576 ))M"
fi
if qm status "$VMID" | grep -q running; then qm stop "$VMID" --timeout 10 || true; fi
dd if="$IMG" of="$DISK" bs=4M conv=fsync status=none
rm -f "$IMG"
qm start "$VMID"
echo "VM $VMID started"
