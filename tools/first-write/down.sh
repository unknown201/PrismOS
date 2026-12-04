#!/bin/bash
# The outage begins: nothing on this machine uses cloud-store any more, and the pool is
# exported. Never forces: if the export is refused, says what holds the pool and stops.
set -u
cd /root/prism-zfs-first
D0=/dev/disk/by-partuuid/cd9df365-9983-44c5-a699-72bca93e7af6
log() { echo "$(date -u +%F_%H:%M:%SZ) $*" | tee -a outage.log; }
log "down: starts"
pct list | awk 'NR>1 && $2=="running" {print $1}' > running.ct
for ct in 105 108 109 125; do grep -qx $ct running.ct && echo $ct; done > stopped.ct
systemctl is-active smbd nmbd nfs-server | tr '\n' ' ' > services.before
# Proxmox imports a pool of an enabled zfspool storage by itself: not during this.
pvesm set skydrive --disable 1 && log "storage skydrive disabled"
for ct in $(cat stopped.ct); do pct shutdown $ct --timeout 120 && log "container $ct stopped" || log "container $ct did NOT stop"; done
systemctl stop smbd nmbd nfs-server && log "smbd nmbd nfs-server stopped"
# VM 150 (docker) shares skydrive/nvr and skydrive/config by virtiofs (Josh's yes, 2026-11-29 17:45 UTC).
: > stopped.vm
if qm status 150 | grep -q running; then qm shutdown 150 --timeout 300 && { echo 150 > stopped.vm; log "VM 150 shut down"; } || log "VM 150 did NOT shut down"; fi
exportfs -ua 2>/dev/null
sync
if zpool export cloud-store 2>export.err; then
  log "cloud-store exported"
else
  log "export REFUSED: $(cat export.err)"
  log "holders: $(lsof +D /cloud-store 2>/dev/null | head -5 | tr '\n' ';') $(grep -l cloud-store /proc/*/mounts 2>/dev/null | head -5 | tr '\n' ' ')"
  exit 1
fi
zpool list cloud-store >/dev/null 2>&1 && { log "the pool is still imported"; exit 1; }
zdb -l $D0 | grep -E '^\s+(state|txg|hostname):' | tr -s ' \n' ' ' | sed 's/^/label now: /' | tee -a outage.log; echo
log "down: done"
