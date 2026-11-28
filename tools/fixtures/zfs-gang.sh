# A pool whose larger blocks are gang blocks (OpenZFS is told to store every block over
# 16 KiB in pieces, as it does by itself only when free space is in shreds), for
# prism-zfs's reader. The pool is the base pool's shape. Run by tools/zfs_vm.py with two
# blank image files:
#   python tools/zfs_vm.py --disk out/zfs/gang/vdev0.img --disk out/zfs/gang/vdev1.img --script tools/fixtures/zfs-gang.sh
echo 16384 > /sys/module/zfs/parameters/metaslab_force_ganging
-echo 100 > /sys/module/zfs/parameters/metaslab_force_ganging_pct
F="async_destroy empty_bpobj lz4_compress multi_vdev_crash_dump spacemap_histogram enabled_txg hole_birth extensible_dataset embedded_data bookmarks filesystem_limits large_blocks large_dnode sha512 skein edonr userobj_accounting encryption project_quota device_removal obsolete_counts zpool_checkpoint spacemap_v2 allocation_classes resilver_defer bookmark_v2 redaction_bookmarks redacted_datasets bookmark_written log_spacemap livelist device_rebuild zstd_compress draid zilsaxattr head_errlog blake3 block_cloning vdev_zaps_v2 redaction_list_spill raidz_expansion fast_dedup longname large_microzap"; O=""; for f in $F; do O="$O -o feature@$f=enabled"; done; zpool create -f -d $O -o ashift=12 -O compression=lz4 -O acltype=posix -O xattr=on -O atime=off -O mountpoint=/tank tank /dev/loop0 /dev/loop1
zfs create tank/skydrive
mkdir -p /tank/skydrive/gang/deep
dd if=/dev/urandom of=/tank/skydrive/gang/random.bin bs=1k count=4000 status=none
yes 'a line of text that compresses very well indeed' | head -c 9000000 > /tank/skydrive/gang/text.log
dd if=/dev/urandom of=/tank/skydrive/gang/deep/small.bin bs=1 count=9000 status=none
i=0; while [ $i -lt 400 ]; do echo $i > /tank/skydrive/gang/deep/file-with-a-long-enough-name-$i.txt; i=$((i+1)); done
sync
zpool sync tank
-zdb -bb tank | grep -i -E "gang|bp count"
cd /tank/skydrive && find . -type f | sort | xargs sha256sum
cd /
zpool export tank
