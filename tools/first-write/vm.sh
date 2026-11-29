#!/bin/bash
# Start the throwaway PrismOS VM for a first write: vm.sh <vdev 0 device> <vdev 1 device> <pool GUID>
# The system disk is a snapshot (nothing of the VM is kept); the two pool devices are
# attached as USB storage, uncached (what the guest flushes is on the device); the pool
# GUID is the VM's write list. Serial console on 127.0.0.1:14990, log in serial.log.
set -eu
cd /root/prism-zfs-first
[ -b "$1" ] && [ -b "$2" ] || { echo "not block devices: $1 $2"; exit 1; }
[ -e vm.pid ] && kill -0 "$(cat vm.pid)" 2>/dev/null && { echo "the VM is already running"; exit 1; }
cp /usr/share/pve-edk2-firmware/OVMF_VARS_4M.fd vars.fd
/usr/bin/kvm -name prism-zfs-first -machine q35 -enable-kvm -cpu host -m 2048 -smp 2 \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/pve-edk2-firmware/OVMF_CODE_4M.fd \
  -drive if=pflash,format=raw,file=vars.fd \
  -drive format=raw,file=prismos.img,if=none,id=disk0,snapshot=on -device virtio-blk-pci,drive=disk0 \
  -netdev user,id=net0,restrict=on -device virtio-net-pci,netdev=net0 \
  -fw_cfg name=opt/prism/pool-key,file=pool.key \
  -fw_cfg name=opt/prism/zfs-writable,string="$3" \
  -chardev socket,id=ser,host=127.0.0.1,port=14990,server=on,wait=off,logfile=serial.log,logappend=on -serial chardev:ser \
  -monitor unix:mon.sock,server,nowait -display none -no-reboot -pidfile vm.pid -daemonize \
  -device qemu-xhci,id=xhci \
  -drive if=none,id=pool0,format=raw,cache=none,file="$1" -device usb-storage,drive=pool0,bus=xhci.0 \
  -drive if=none,id=pool1,format=raw,cache=none,file="$2" -device usb-storage,drive=pool1,bus=xhci.0
echo "started, pid $(cat vm.pid)"
