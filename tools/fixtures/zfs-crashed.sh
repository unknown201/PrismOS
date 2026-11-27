# A pool as a power cut leaves it: imported, with synchronous changes that are only in the
# intent log. Starts from a copy of the base pool (tools/fixtures/zfs-base.sh); the pool
# is frozen (no transaction group reaches the disk any more), changes are made and
# fsync'ed (so they are written to the intent log), and the VM is then stopped dead:
#   cp out/zfs-vm/base0.img out/zfs-vm/crashed0.img; cp out/zfs-vm/base1.img out/zfs-vm/crashed1.img
#   python tools/zfs_vm.py --kill --disk out/zfs-vm/crashed0.img --disk out/zfs-vm/crashed1.img --script tools/fixtures/zfs-crashed.sh
ip link set eth0 up; udhcpc -i eth0 -q -n >/dev/null 2>&1; apk add -q coreutils >/dev/null 2>&1; truncate --version | head -1
zpool import -d /dev/loop0 -d /dev/loop1 tank
zpool sync tank
zpool freeze tank
cd /tank/skydrive && dd if=/dev/urandom of=log-small.bin bs=1k count=3 conv=fsync status=none
cd /tank/skydrive && yes 'logged text' | head -c 400000 > log-large.txt && sync log-large.txt
cd /tank/skydrive && echo appended >> hello.txt && sync hello.txt
cd /tank/skydrive && mkdir log-dir && echo inside > log-dir/inside.txt && sync log-dir/inside.txt
cd /tank/skydrive && rm empty && mv photos/small.bin log-dir/moved.bin && chown 123:456 many/file-with-a-long-enough-name-2.txt && sync many/file-with-a-long-enough-name-2.txt
cd /tank/skydrive && ln -s log-large.txt log-link && ln hello.txt log-hard && dd if=/dev/urandom of=photos/2024/random.bin bs=1k seek=100 count=50 conv=notrunc,fsync status=none
# Cut a file short and make one longer (both are "set the size"), change a mode, write large blocks at once.
cd /tank/skydrive && truncate -s 100000 code/text.log && sync code/text.log && truncate -s 9000 log-small.bin && sync log-small.bin && chmod 750 log-dir && sync log-dir && chmod 600 many/file-with-a-long-enough-name-3.txt && sync many/file-with-a-long-enough-name-3.txt
cd /tank/skydrive && dd if=/dev/urandom of=log-big-blocks.bin bs=1M count=3 oflag=sync status=none && dd if=/dev/urandom of=log-big-blocks.bin bs=128k seek=5 count=2 conv=notrunc oflag=sync status=none && touch -d '2020-02-02 02:02:02' log-large.txt && sync log-large.txt
# A folder made and removed again, a file renamed over another, a file made and removed.
cd /tank/skydrive && mkdir log-gone && rmdir log-gone && echo one > log-one && echo two > log-two && mv log-two log-one && echo temp > log-temp && rm log-temp && mkdir -p log-dir/deep && mv log-dir/inside.txt log-dir/deep/ && sync log-dir/deep/inside.txt
cd /tank/skydrive && sync . && find . -type f | sort | xargs sha256sum | sha256sum && ls -la . log-dir | head -30
