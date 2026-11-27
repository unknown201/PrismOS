# A pool as a power cut leaves it: imported, with synchronous changes that are only in the
# intent log. Starts from a copy of the base pool (tools/fixtures/zfs-base.sh); the pool
# is frozen (no transaction group reaches the disk any more), changes are made and
# fsync'ed (so they are written to the intent log), and the VM is then stopped dead:
#   cp out/zfs-vm/base0.img out/zfs-vm/crashed0.img; cp out/zfs-vm/base1.img out/zfs-vm/crashed1.img
#   python tools/zfs_vm.py --kill --disk out/zfs-vm/crashed0.img --disk out/zfs-vm/crashed1.img --script tools/fixtures/zfs-crashed.sh
zpool import -d /dev/loop0 -d /dev/loop1 tank
zpool sync tank
zpool freeze tank
cd /tank/skydrive && dd if=/dev/urandom of=log-small.bin bs=1k count=3 conv=fsync status=none
cd /tank/skydrive && yes 'logged text' | head -c 400000 > log-large.txt && sync log-large.txt
cd /tank/skydrive && echo appended >> hello.txt && sync hello.txt
cd /tank/skydrive && mkdir log-dir && echo inside > log-dir/inside.txt && sync log-dir/inside.txt
cd /tank/skydrive && rm empty && mv photos/small.bin log-dir/moved.bin && truncate -s 100000 code/text.log && chmod 600 link 2>/dev/null; chmod 755 many/file-with-a-long-enough-name-1.txt && chown 123:456 many/file-with-a-long-enough-name-2.txt && sync many/file-with-a-long-enough-name-2.txt
cd /tank/skydrive && ln -s log-large.txt log-link && ln hello.txt log-hard && rmdir photos/2024 2>/dev/null; dd if=/dev/urandom of=photos/2024/random.bin bs=1k seek=100 count=50 conv=notrunc,fsync status=none
cd /tank/skydrive && sync . && find . -type f | sort | xargs sha256sum | sha256sum && ls -la . log-dir | head -30
