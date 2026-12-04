#!/bin/bash
# Copy-on-write snapshots of the two (exported) pool disks: what is written to
# /dev/mapper/prismsnap0 and 1 goes to a file here, never to the disks.  snap.sh make | remove
set -eu
cd /root/prism-zfs-first
D0=/dev/disk/by-partuuid/cd9df365-9983-44c5-a699-72bca93e7af6
D1=/dev/disk/by-partuuid/3fd6997b-cf59-4a75-a419-12d20a94da5c
case "$1" in
make)
  zpool list cloud-store >/dev/null 2>&1 && { echo "cloud-store is imported: not now"; exit 1; }
  n=0
  for d in $D0 $D1; do
    truncate -s 8G cow$n.img; l=$(losetup -f --show cow$n.img); echo $l > cow$n.loop
    dmsetup create prismsnap$n --table "0 $(blockdev --getsz $d) snapshot $(readlink -f $d) $l N 16"
    n=$((n+1))
  done
  dmsetup status prismsnap0 prismsnap1; ls -la /dev/mapper/prismsnap0 /dev/mapper/prismsnap1;;
remove)
  zpool list cloud-store >/dev/null 2>&1 && { echo "a pool named cloud-store is imported: export it first"; exit 1; }
  for n in 0 1; do dmsetup status prismsnap$n | sed "s/^/prismsnap$n at removal: /"; dmsetup remove prismsnap$n; losetup -d $(cat cow$n.loop); rm -f cow$n.img cow$n.loop; done
  echo removed;;
esac
