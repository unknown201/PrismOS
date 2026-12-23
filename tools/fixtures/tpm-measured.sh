# The TPM unlock tied to the kernel (security review 4, M5 C;
# docs/proposals/2026-12-23-tpm-measured-unlock.md), in the same place and shape as
# tpm-unlock.sh: PrismOS in a QEMU with a software TPM, inside the Linux VM of
# tools/zfs_vm.py. WRITTEN BY THE SECURITY THREAD AND NEVER RUN: this PC's QEMU has no
# software TPM. The roadmap thread runs it; a line that does not do what its comment
# says is to be put right there.
#
# What it needs:
#   - /dev/vdb: an image built with PRISM_BOOT_STUB=1 (read-only; an overlay takes writes);
#   - /dev/vdc: out/tpm-measured-repo.tar (tools/tpm_measured_prepare.py writes it): a
#     package repository with one kernel package;
#   - @KEY@: the image's pool key; @KERNEL_LAST@ and @RAMDISK_LAST@: where the last byte
#     of the kernel's slot and of the ramdisk are in the image (the same tool prints them).
#     Both bytes are zero and nothing reads them: changed, the machine still starts, and
#     what the first stage measures is another.
#   - the firmware must offer the TCG2 protocol (an OVMF built with TPM support). If step
#     1 says "prism-boot: no TPM", it does not, and nothing below can pass.
#
#   1. Key from the host, kept (opt/prism/tpm-keep=1): the first stage measures, the slot
#      names PCRs 0, 4, 7 and 9 and the counter, the store remembers it, the unseal is
#      closed on PCR 9 and a second unseal is refused.
#   2. No key: the unchanged image unlocks by itself.
#   3. One byte of the kernel changed: no unlock; the "kernel or boot image" line; setup mode.
#   4. The kernel put right, one byte of the ramdisk changed: the same.
#   5. The ramdisk put right: unlocks by itself again. The boot partition is copied (the
#      "old boot partition"). Then a kernel package is installed: init seals ahead.
#   6. The restart: unlocks by itself from the slot sealed ahead, seals afresh, counter on.
#   7. Once more: unlocks from the one slot that is left.
#   8. The old boot partition put back: no unlock; the "older than the newest" line.
ip link set lo up; ip link set eth0 up; udhcpc -i eth0 -q -n >/dev/null 2>&1; echo nameserver 10.0.2.3 > /etc/resolv.conf
echo https://dl-cdn.alpinelinux.org/alpine/v3.24/community >> /etc/apk/repositories; apk update >/dev/null 2>&1; apk add swtpm qemu-system-x86_64 qemu-img ovmf busybox-extras 2>&1 | tail -1
qemu-img create -q -f qcow2 -F raw -b /dev/vdb /root/prism.qcow2 && cp /usr/share/OVMF/OVMF_VARS.fd /root/vars.fd && printf '%s' '@KEY@' > /root/pool.key && echo prepared
mkdir -p /root/repo && tar -xf /dev/vdc -C /root/repo && ls -l /root/repo && httpd -p 127.0.0.1:8000 -h /root/repo && echo repository-up
printf '%s\n' '#!/bin/sh' 'state=$1; log=$2; shift 2' 'mkdir -p $state; swtpm socket --tpm2 --tpmstate dir=$state --ctrl type=unixio,path=$state/sock --flags not-need-init,startup-clear --daemon' 'exec qemu-system-x86_64 -machine q35 -accel tcg,thread=multi -cpu max -m 2048 -smp 2 -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE.fd -drive if=pflash,format=raw,file=/root/vars.fd -drive file=/root/prism.qcow2,format=qcow2,if=none,id=disk0 -device virtio-blk-pci,drive=disk0 -netdev user,id=net0 -device virtio-net-pci,netdev=net0 -chardev socket,id=chrtpm,path=$state/sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0 -chardev pipe,id=con,path=/root/con -serial chardev:con -display none -no-reboot "$@" > $log.qemu 2>&1' > /root/start.sh; chmod +x /root/start.sh; echo written
printf '%s\n' '#!/bin/sh' '# await <log> <seconds> <pattern>: wait for a line of the console' 'n=0; while [ $n -lt $2 ]; do grep -a -q "$3" $1 && exit 0; sleep 2; n=$((n+2)); done; echo "NOT SEEN in $2 s: $3"; tail -c 1500 $1; exit 1' > /root/await.sh; chmod +x /root/await.sh; echo written
printf '%s\n' '#!/bin/sh' '# run <state> <log> <qemu args...>: start, with the console in <log> and typed through /root/con.in' 'rm -f /root/con.in /root/con.out; mkfifo /root/con.in /root/con.out; state=$1; log=$2; (cat /root/con.out > $log &) ; (sleep 100000 > /root/con.in &) ; /root/start.sh "$@" &' > /root/run.sh; chmod +x /root/run.sh; echo written
printf '%s\n' '#!/bin/sh' '# off: the machine and its TPM stopped' 'pkill qemu-system; pkill swtpm; sleep 2' > /root/off.sh; chmod +x /root/off.sh; echo written
printf '%s\n' '#!/bin/sh' '# byte <offset> <value>: one byte of the disk, the machine off' 'qemu-io -f qcow2 -c "write -P $2 $1 1" /root/prism.qcow2 > /dev/null && echo "byte at $1 is $2"' > /root/byte.sh; chmod +x /root/byte.sh; echo written
# 1
/root/run.sh /root/tpm-m /root/m1.log -fw_cfg name=opt/prism/pool-key,file=/root/pool.key -fw_cfg name=opt/prism/tpm-keep,string=1 -fw_cfg name=opt/prism/tpm-unseal-again,string=1; /root/await.sh /root/m1.log 2400 'prism> '; grep -a 'prism-boot:\|init: .*TPM\|init: .*measured\|hashed in' /root/m1.log
grep -a -q 'prism-boot: loader, kernel, ramdisk and settings measured into PCR 9' /root/m1.log && grep -a -q 'PCRs 0, 4, 7 and 9' /root/m1.log && grep -a -q 'seals its secret only to a measured kernel' /root/m1.log && grep -a -q 'PCR 9 extended' /root/m1.log && grep -a -q 'a second unseal in this start is refused by the TPM: policy failure' /root/m1.log && echo MEASURED-1-OK; /root/off.sh
# 2
/root/run.sh /root/tpm-m /root/m2.log; /root/await.sh /root/m2.log 2400 'prism> '; grep -a 'init: .*TPM\|setup mode' /root/m2.log
grep -a -q 'the TPM gave the store.s secret (firmware, boot loader, kernel and boot image unchanged)' /root/m2.log && ! grep -a -q 'setup mode' /root/m2.log && grep -a -q 'PCR 9 extended' /root/m2.log && echo MEASURED-2-OK; /root/off.sh
# 3
/root/byte.sh @KERNEL_LAST@ 0x5a; /root/run.sh /root/tpm-m /root/m3.log; /root/await.sh /root/m3.log 2400 'setup mode'; grep -a 'init: .*TPM' /root/m3.log
grep -a -q 'the kernel or boot image is not the one this machine sealed its secret to' /root/m3.log && grep -a -q 'waits to be unlocked' /root/m3.log && ! grep -a -q 'the TPM gave' /root/m3.log && echo MEASURED-3-OK; /root/off.sh
# 4
/root/byte.sh @KERNEL_LAST@ 0x00; /root/byte.sh @RAMDISK_LAST@ 0x5a; /root/run.sh /root/tpm-m /root/m4.log; /root/await.sh /root/m4.log 2400 'setup mode'; grep -a 'init: .*TPM' /root/m4.log
grep -a -q 'the kernel or boot image is not the one this machine sealed its secret to' /root/m4.log && ! grep -a -q 'the TPM gave' /root/m4.log && echo MEASURED-4-OK; /root/off.sh
# 5
/root/byte.sh @RAMDISK_LAST@ 0x00; qemu-img dd -f qcow2 -O raw bs=1M count=129 if=/root/prism.qcow2 of=/root/boot-old.raw && echo old-boot-partition-copied
/root/run.sh /root/tpm-m /root/m5.log; /root/await.sh /root/m5.log 2400 'prism> ' && sleep 20 && printf 'pkg repo 10.0.2.2:8000\r' > /root/con.in && sleep 5 && printf 'pkg install kernel\r' > /root/con.in; /root/await.sh /root/m5.log 900 'the kernel on the boot partition changed'; grep -a 'init: .*TPM\|pkgd: kernel\|boot partition changed\|hashed in' /root/m5.log
grep -a -q 'the TPM gave the store.s secret (firmware' /root/m5.log && grep -a -q 'pkgd: kernel 9.9.9 written to the ESP' /root/m5.log && grep -a -q 'sealed ahead to the new kernel.s measurement' /root/m5.log && echo MEASURED-5-OK; printf 'svc reboot\r' > /root/con.in; sleep 20; /root/off.sh
# 6
/root/run.sh /root/tpm-m /root/m6.log; /root/await.sh /root/m6.log 2400 'prism> '; grep -a 'init: .*TPM\|setup mode\|hashed in' /root/m6.log
grep -a -q 'from the slot sealed ahead for this kernel' /root/m6.log && ! grep -a -q 'setup mode' /root/m6.log && grep -a -q 'every older slot is dead' /root/m6.log && echo MEASURED-6-OK; /root/off.sh
# 7
/root/run.sh /root/tpm-m /root/m7.log; /root/await.sh /root/m7.log 2400 'prism> '; grep -a 'init: .*TPM\|setup mode' /root/m7.log
grep -a -q 'the TPM gave the store.s secret (firmware' /root/m7.log && ! grep -a -q 'setup mode' /root/m7.log && ! grep -a -q 'sealed ahead' /root/m7.log && echo MEASURED-7-OK; /root/off.sh
# 8
qemu-io -f qcow2 -c 'write -s /root/boot-old.raw 0 129M' /root/prism.qcow2 > /dev/null && echo old-boot-partition-put-back; /root/run.sh /root/tpm-m /root/m8.log; /root/await.sh /root/m8.log 2400 'setup mode'; grep -a 'init: .*TPM' /root/m8.log
grep -a -q 'older than the newest one this TPM was given' /root/m8.log && ! grep -a -q 'the TPM gave' /root/m8.log && echo MEASURED-8-OK; /root/off.sh
