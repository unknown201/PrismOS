# The judge: real OpenZFS checks a pool image that prism-zfs has written to.
#   python tools/zfs_vm.py --disk out/zfs-vm/w0.img --disk out/zfs-vm/w1.img --script tools/fixtures/zfs-verify.sh
# Before importing: every block reachable, every checksum, and space maps against blocks
# (leaked or doubly allocated space fails here).
zdb -e -p /dev/loop0 -p /dev/loop1 -bcc tank 2>&1 | grep -v '^$' | grep -v '^loading concrete' | tail -25
zdb -e -p /dev/loop0 -p /dev/loop1 -bcc tank > /tmp/zdb.txt 2>&1; grep -q 'No leaks' /tmp/zdb.txt && ! grep -i 'mismatch\|leaked space\|assert\|checksum error\|unreachable' /tmp/zdb.txt
zdb -e -p /dev/loop0 -p /dev/loop1 -m tank 2>&1 | grep -c -i 'error\|assert' | grep -x 0
zpool import -d /dev/loop0 -d /dev/loop1 tank 2>&1
zpool scrub -w tank && zpool status -v tank | grep -E 'state:|scan:|errors:'
zpool status tank | grep -q 'errors: No known data errors'
cd /tank/skydrive && find . -type f | sort | xargs sha256sum | sha256sum
zfs list -o name,used,refer -r tank
# OpenZFS writes on top of what we wrote (its space maps, directories and accounting
# continue ours), then everything is checked again.
dd if=/dev/urandom of=/tank/skydrive/after-us.bin bs=1k count=600 status=none && rm /tank/skydrive/many/file-with-a-long-enough-name-7.txt && sync
zpool sync tank && zpool scrub -w tank && zpool status tank | grep -q 'errors: No known data errors'
zpool export tank
zdb -e -p /dev/loop0 -p /dev/loop1 -bcc tank 2>&1 | grep -E -i 'leak|error|assert|mismatch'
zdb -e -p /dev/loop0 -p /dev/loop1 -bcc tank > /tmp/zdb.txt 2>&1; grep -q 'No leaks' /tmp/zdb.txt && ! grep -i 'mismatch\|leaked space\|assert\|checksum error\|unreachable' /tmp/zdb.txt
