#!/bin/bash
# A throwaway pool on two sparse 3 TiB files (larger than 2 TiB: sector numbers past 32
# bits at the far labels), made and exported by this machine's OpenZFS.
# drypool.sh make | judge <sha256|file of sha256sum lines> | remove
set -eu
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
case "$1" in
make)
  truncate -s 3T dry0.img dry1.img
  a=$(losetup -f --show dry0.img); b=$(losetup -f --show dry1.img); echo "$a $b" > dry.loops
  mkdir -p mnt
  zpool create -o ashift=12 -o cachefile=none -O compression=lz4 -O mountpoint=/prismdry -R /root/prism-zfs-first/mnt prismdry "$a" "$b"
  zfs create prismdry/skydrive
  mkdir -p /root/prism-zfs-first/mnt/prismdry/skydrive/docs
  dd if=/dev/urandom of=/root/prism-zfs-first/mnt/prismdry/skydrive/docs/a.bin bs=1M count=20 status=none
  cp -r /etc/ssl/certs /root/prism-zfs-first/mnt/prismdry/skydrive/many
  (cd /root/prism-zfs-first/mnt/prismdry/skydrive && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum) > dry.before
  zpool get -H -o value guid prismdry > dry.guid
  zpool export prismdry
  echo "made: $a $b guid $(cat dry.guid)";;
judge)
  read a b < dry.loops; sync
  zpool import -d "$a" -d "$b" -o cachefile=none -R /root/prism-zfs-first/mnt prismdry
  cd /root/prism-zfs-first/mnt/prismdry/skydrive
  check "$2"
  [ "$(find . -type f -not -path './prismos-write-test/*' | LC_ALL=C sort | xargs sha256sum | sha256sum)" = "$(cat /root/prism-zfs-first/dry.before)" ] && echo "every other file as before"
  cd /root/prism-zfs-first
  zpool scrub -w prismdry; zpool status prismdry | grep -E 'scan:|errors:'
  zpool export prismdry
  zdb -e -p "$a" -p "$b" -b prismdry 2>&1 | grep -iE 'leak|mismatch|error' ;;
remove)
  read a b < dry.loops
  zpool list prismdry >/dev/null 2>&1 && zpool export prismdry
  losetup -d "$a" "$b"; rm -f dry0.img dry1.img dry.loops dry.before dry.guid; rmdir mnt 2>/dev/null || true
  echo removed;;
esac
