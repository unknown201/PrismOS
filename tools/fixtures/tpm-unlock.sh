# The TPM unlock end to end (roadmap Section 6.2), inside the throwaway Linux VM of
# tools/zfs_vm.py: PrismOS in a QEMU there, with a software TPM (swtpm) behind QEMU's
# tpm-crb device. QEMU for Windows has no software TPM, hence the VM in a VM (the inner
# one without acceleration: KVM inside a WHPX guest takes the Linux kernel down).
#
# The PrismOS image is the VM's second disk (/dev/vdb, attached read-only; a qcow2 overlay
# takes the writes and carries them from one start to the next). @KEY@ is replaced by the
# pool key of the image (out/dev-pool.key) before the script is run.
#   1. A start with the key from the host and opt/prism/tpm-keep=1: the secret is sealed.
#   2. A start with no key from anyone: the TPM gives the secret and the store opens.
#      In starts 1 and 2 init is also told (opt/prism/tpm-unseal-again=1) to ask the TPM for
#      the secret a second time after it has closed the unseal: the TPM must refuse with a
#      policy failure.
#   3. A start with another TPM (fresh state): no secret; the node waits to be unlocked.
#   4. `svc host set unlock person` (set in a start on the first TPM): the next start
#      does not ask the TPM and waits for a person.
ip link set eth0 up; udhcpc -i eth0 -q -n >/dev/null 2>&1; echo nameserver 10.0.2.3 > /etc/resolv.conf
echo https://dl-cdn.alpinelinux.org/alpine/v3.24/community >> /etc/apk/repositories; apk update >/dev/null 2>&1; apk add swtpm qemu-system-x86_64 qemu-img ovmf 2>&1 | tail -1
ls /usr/share/OVMF/ /usr/share/ovmf/ 2>/dev/null | tr '\n' ' '
qemu-img create -q -f qcow2 -F raw -b /dev/vdb /root/prism.qcow2 && cp /usr/share/OVMF/OVMF_VARS.fd /root/vars.fd && printf '%s' '@KEY@' > /root/pool.key && echo prepared
printf '%s\n' '#!/bin/sh' 'state=$1; log=$2; shift 2' 'mkdir -p $state; swtpm socket --tpm2 --tpmstate dir=$state --ctrl type=unixio,path=$state/sock --flags not-need-init,startup-clear --daemon' 'exec qemu-system-x86_64 -machine q35 -accel tcg,thread=multi -cpu max -m 2048 -smp 2 -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE.fd -drive if=pflash,format=raw,file=/root/vars.fd -drive file=/root/prism.qcow2,format=qcow2,if=none,id=disk0 -device virtio-blk-pci,drive=disk0 -netdev user,id=net0 -device virtio-net-pci,netdev=net0 -chardev socket,id=chrtpm,path=$state/sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0 -chardev pipe,id=con,path=/root/con -serial chardev:con -display none -no-reboot "$@" > $log.qemu 2>&1' > /root/start.sh; chmod +x /root/start.sh; echo written
printf '%s\n' '#!/bin/sh' '# await <log> <seconds> <pattern>: wait for a line of the console' 'n=0; while [ $n -lt $2 ]; do grep -a -q "$3" $1 && exit 0; sleep 2; n=$((n+2)); done; echo "NOT SEEN in $2 s: $3"; tail -c 1500 $1; exit 1' > /root/await.sh; chmod +x /root/await.sh; echo written
printf '%s\n' '#!/bin/sh' '# run <state> <log> <qemu args...>: start, with the console in <log> and typed through /root/con.in' 'rm -f /root/con.in /root/con.out; mkfifo /root/con.in /root/con.out; state=$1; log=$2; (cat /root/con.out > $log &) ; (sleep 100000 > /root/con.in &) ; /root/start.sh "$@" &' > /root/run.sh; chmod +x /root/run.sh; echo written
/root/run.sh /root/tpm-a /root/1.log -fw_cfg name=opt/prism/pool-key,file=/root/pool.key -fw_cfg name=opt/prism/tpm-keep,string=1 -fw_cfg name=opt/prism/tpm-unseal-again,string=1; /root/await.sh /root/1.log 2400 'prism> ' && grep -a 'init: .*TPM' /root/1.log
/root/await.sh /root/1.log 30 'sealed to this machine' && grep -a -q 'PCR 0 extended' /root/1.log && grep -a -q 'a second unseal in this start is refused by the TPM: policy failure' /root/1.log && echo STEP-1-OK; sleep 5; pkill qemu-system; pkill swtpm; sleep 2
/root/run.sh /root/tpm-a /root/2.log -fw_cfg name=opt/prism/tpm-unseal-again,string=1; /root/await.sh /root/2.log 2400 'prism> ' && grep -a 'init: .*TPM\|setup mode' /root/2.log
/root/await.sh /root/2.log 10 'the TPM gave the store' && ! grep -a -q 'setup mode' /root/2.log && grep -a -q 'PCR 0 extended' /root/2.log && grep -a -q 'a second unseal in this start is refused by the TPM: policy failure' /root/2.log && echo STEP-2-OK; pkill qemu-system; pkill swtpm; sleep 2
/root/run.sh /root/tpm-b /root/3.log; /root/await.sh /root/3.log 2400 'setup mode' && grep -a 'init: .*TPM' /root/3.log; grep -a -q 'waits to be unlocked' /root/3.log && ! grep -a -q 'the TPM gave' /root/3.log && echo STEP-3-OK; pkill qemu-system; pkill swtpm; sleep 2
/root/run.sh /root/tpm-a /root/3b.log; /root/await.sh /root/3b.log 2400 'prism> ' && sleep 20 && printf 'svc host set unlock person\r' > /root/con.in && sleep 4 && printf 'svc host show\r' > /root/con.in && sleep 4; grep -a 'unlock = \|TPM slot\|sealed to' /root/3b.log | tail -4; pkill qemu-system; pkill swtpm; sleep 2
/root/run.sh /root/tpm-a /root/4.log; /root/await.sh /root/4.log 2400 'setup mode' && ! grep -a -q 'the TPM gave' /root/4.log && echo STEP-4-OK; grep -a 'init: .*TPM' /root/4.log; pkill qemu-system; pkill swtpm; sleep 1
