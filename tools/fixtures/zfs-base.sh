# The base test pool for prism-zfs's write path, shaped like the host's cloud-store: two
# single-disk vdevs (a stripe), ashift 12, lz4, 128K records, posix ACLs, and exactly the
# features cloud-store has (the VM's OpenZFS is newer than the host's 2.3.4). Run by
# tools/zfs_vm.py with two blank image files (they are /dev/loop0 and /dev/loop1 there):
#   python tools/zfs_vm.py --disk out/zfs-vm/base0.img --disk out/zfs-vm/base1.img --script tools/fixtures/zfs-base.sh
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
sync
cd /tank/skydrive && find . -type f | sort | xargs sha256sum | sha256sum
zfs list -o name,used,refer -r tank
zpool get -H -o property,value all tank | grep feature@ | grep -c -v disabled; zpool get -H -o property,value all tank | grep active | tr '\n' ' '
zpool export tank
