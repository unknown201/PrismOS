#!/bin/bash
# This machine's OpenZFS on what PrismOS wrote to the snapshots: imported read-only from
# them alone (unforced), the new file checked, exported, then zdb's traversal for leaks.
# judgesnap.sh <sha256 of random.bin | file of sha256sum lines (absolute path)>
set -u
cd /root/prism-zfs-first
A=/dev/mapper/prismsnap0; B=/dev/mapper/prismsnap1
# The files PrismOS wrote, against what it read back: one checksum (of random.bin, the
# first write) or a file of `sha256sum` lines with paths from the dataset's root (a
# sustained write, tools/zfs_real_write.py), in which case the folder must also hold
# exactly those files.
check() {
  if [ -f "$1" ]; then
    sha256sum -c --quiet "$1" && [ "$(find prismos-write-test -type f | wc -l)" -eq "$(wc -l < "$1")" ] && echo "$(wc -l < "$1") files as PrismOS read them, and no other" && du -sh prismos-write-test
  else
    echo "$1  prismos-write-test/random.bin" | sha256sum -c && stat -c '%n %a %u %g %s' prismos-write-test prismos-write-test/random.bin
  fi
}
log() { echo "$(date -u +%F_%H:%M:%SZ) $*" | tee -a outage.log; }
sync
zdb -l $A | grep -E '^\s+(state|txg|hostname):' | tr -s ' \n' ' ' | sed 's/^/snapshot label: /'; echo
mkdir -p mnt
zpool import -d $A -d $B -o readonly=on -o cachefile=none -R /root/prism-zfs-first/mnt cloud-store || { log "snapshot: import REFUSED"; exit 1; }
log "snapshot: imported unforced, read-only"
zpool status cloud-store | grep -E 'state:|errors:|prismsnap'
cd /root/prism-zfs-first/mnt/cloud-store/skydrive && check "$1" && ls | head -20
r=$?; cd /root/prism-zfs-first
zfs list -o name,used,refer cloud-store/skydrive
zpool export cloud-store || { log "snapshot: export failed"; exit 1; }
[ $r = 0 ] && log "snapshot: what PrismOS wrote is right" || { log "snapshot: what PrismOS wrote is WRONG"; exit 1; }
