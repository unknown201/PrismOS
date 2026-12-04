#!/bin/bash
# The outage ends: the pool is imported again (unforced unless "force" is given), the new
# file checked when a checksum is given, and what was stopped is started.  up.sh <sha256|file of sha256sum lines|-> [force]
set -u
cd /root/prism-zfs-first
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
ls /dev/mapper/prismsnap0 >/dev/null 2>&1 && { log "up: the snapshots still exist: remove them first"; exit 1; }
[ -e vm.pid ] && kill -0 "$(cat vm.pid)" 2>/dev/null && { log "up: the PrismOS VM is still running"; exit 1; }
sync
zpool import ${2:+-f} cloud-store || { log "up: import REFUSED"; exit 1; }
log "up: cloud-store imported${2:+ (forced)}"
zpool status cloud-store | grep -E 'state:|errors:'
if [ "$1" != "-" ]; then
  (cd /cloud-store/skydrive && check "$1") && log "up: what PrismOS wrote is right" || log "up: what PrismOS wrote is WRONG or missing"
fi
pvesm set skydrive --disable 0 && log "storage skydrive enabled"
systemctl start nfs-server smbd nmbd && exportfs -ra && log "nfs-server smbd nmbd started"
for ct in $(cat stopped.ct); do pct start $ct && log "container $ct started" || log "container $ct did NOT start"; done
for vm in $(cat stopped.vm 2>/dev/null); do qm start $vm && log "VM $vm started" || log "VM $vm did NOT start"; done
log "up: done"
