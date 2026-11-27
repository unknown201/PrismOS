# An aged test pool for prism-zfs's write path: the base pool's shape and files
# (tools/fixtures/zfs-base.sh, so the same scenarios run on it), then weeks of use
# compressed into a minute: files of every size made, overwritten in place, cut and
# removed over many transaction groups (fragmenting free space and touching many
# metaslabs), reflink copies whose originals are partly removed (cloned blocks, so the
# block reference table is in use, as on cloud-store), and folders of many names.
# Run by tools/zfs_vm.py with two blank 1 GiB image files, under the OpenZFS 2.3 VM:
#   PRISM_ZFS_VM=2.3 python tools/zfs_vm.py --disk out/zfs-vm/aged0.img --disk out/zfs-vm/aged1.img --script tools/fixtures/zfs-aged.sh
ip link set eth0 up; udhcpc -i eth0 -q -n >/dev/null 2>&1; apk add -q coreutils attr >/dev/null 2>&1; cp --version | head -1
F="async_destroy empty_bpobj lz4_compress multi_vdev_crash_dump spacemap_histogram enabled_txg hole_birth extensible_dataset embedded_data bookmarks filesystem_limits large_blocks large_dnode sha512 skein edonr userobj_accounting encryption project_quota device_removal obsolete_counts zpool_checkpoint spacemap_v2 allocation_classes resilver_defer bookmark_v2 redaction_bookmarks redacted_datasets bookmark_written log_spacemap livelist device_rebuild zstd_compress draid zilsaxattr head_errlog blake3 block_cloning vdev_zaps_v2 redaction_list_spill raidz_expansion fast_dedup longname large_microzap"; O=""; for f in $F; do O="$O -o feature@$f=enabled"; done; zpool create -f -d $O -o ashift=12 -O compression=lz4 -O acltype=posix -O xattr=on -O atime=off -O mountpoint=/tank tank /dev/loop0 /dev/loop1
zfs create tank/skydrive
zfs create tank/backup
mkdir -p /tank/skydrive/photos/2024 /tank/skydrive/code /tank/skydrive/many
echo hello from openzfs > /tank/skydrive/hello.txt
printf '' > /tank/skydrive/empty
dd if=/dev/urandom of=/tank/skydrive/photos/2024/random.bin bs=1k count=3000 status=none
yes 'a line of text that compresses very well indeed' | head -c 5000000 > /tank/skydrive/code/text.log
dd if=/dev/urandom of=/tank/skydrive/photos/small.bin bs=1 count=700 status=none
i=0; while [ $i -lt 3000 ]; do echo $i > /tank/skydrive/many/file-with-a-long-enough-name-$i.txt; i=$((i+1)); done
chown -R 1000:1000 /tank/skydrive/code
chmod 640 /tank/skydrive/hello.txt
ln -s hello.txt /tank/skydrive/link
zpool sync tank
# Use: rounds of files of mixed sizes, half of each round removed again, old files overwritten in the middle.
mkdir /tank/skydrive/aged; r=0; while [ $r -lt 40 ]; do d=/tank/skydrive/aged/r$r; mkdir $d; n=0; while [ $n -lt 24 ]; do dd if=/dev/urandom of=$d/f$n bs=1k count=$(( (n * 37 + r * 11) % 900 + 1 )) status=none; n=$((n+1)); done; yes "round $r" | head -c $(( r * 90000 + 5000 )) > $d/text; zpool sync tank; n=0; while [ $n -lt 24 ]; do rm $d/f$n; n=$((n+2)); done; if [ $r -gt 2 ]; then dd if=/dev/urandom of=/tank/skydrive/aged/r$((r-3))/f1 bs=1k seek=7 count=40 conv=notrunc status=none; truncate -s 3000 /tank/skydrive/aged/r$((r-2))/f3; fi; r=$((r+1)); done
zpool sync tank
# Reflink copies (cloned blocks); some originals go, some copies go, some of both stay.
mkdir /tank/skydrive/clones; r=0; while [ $r -lt 40 ]; do cp --reflink=always /tank/skydrive/aged/r$r/f5 /tank/skydrive/clones/c$r && cp --reflink=always /tank/skydrive/aged/r$r/text /tank/skydrive/clones/t$r; r=$((r+1)); done; zpool sync tank; r=0; while [ $r -lt 40 ]; do [ $((r % 3)) -eq 0 ] && rm /tank/skydrive/aged/r$r/f5; [ $((r % 3)) -eq 1 ] && rm /tank/skydrive/clones/c$r; r=$((r+1)); done; cp --reflink=always /tank/skydrive/photos/2024/random.bin /tank/skydrive/clones/random-clone.bin; cp --reflink=always /tank/skydrive/clones/t7 /tank/skydrive/clones/t7-again; cp --reflink=always /tank/skydrive/clones/t7 /tank/skydrive/clones/t7-third; cp --reflink=always /tank/skydrive/code/text.log /tank/skydrive/clones/text-clone.log
setfattr -n user.aged -v yes /tank/skydrive/aged/r1/text
zpool sync tank; sync
cd /tank/skydrive && find . -type f | wc -l
zfs list -o name,used,refer -r tank; zpool list -o name,size,alloc,frag,cap tank
zpool get -H -o property,value all tank | grep active | tr '\n' ' '
zpool export tank
zdb -e -p /dev/loop0 -p /dev/loop1 -m tank 2>/dev/null | grep -c 'spacemap  *[1-9]'
