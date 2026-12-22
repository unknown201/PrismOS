#!/bin/sh
# Quick regression set after kernel, netd, procd or libc changes: the native checks on 2
# and 4 CPUs, the console cases, a native server, a Linux service. QEMU, ports 5500, WHPX.
cd "$(dirname "$0")/.."
export PRISM_TEST_PORTS=${PRISM_TEST_PORTS:-5500} PRISM_TEST_ACCEL=whpx
R=out/regress2
mkdir -p $R
NATIVE='--run "run c-hello" --run "run c-libc-check" --run "run c-libc-check threads 16 20000" --run "run posix-check" --run "run posix-check io" --run "run posix-check threads" --run "run posix-check faults" --run "run posix-jit" --run "run posix-jit-wx" --run "run c-spawn-check" --run "run c-spawn-wx" --run "run c-spawn-check loop 300" --run "run c-signal-check" --run "run c-signal-check stress 8 2000" --run "run c-posix-check" --run "run c-posix-solo solo" --run "run c-app-check" --run "run c-posix-check links" --run "run c-posix-check watch" --run "run sdk-cmake-check a b" --run "run sdk-pkg-check" --run "run sdk-rt-check" --run "run sdk-cxx-check" --run "run dyn-check" --run "run dyn-cxx-check" --run "run sdk-dyn-cmake-check"'
: > $R/summary.txt
# The boot volume of this tree (a run on whatever volume the last test left tests that tree).
cargo xtask build > $R/build.txt 2>&1; echo "== build: rc=$?" >> $R/summary.txt
cargo xtask probe-boot --service redis > $R/probe.txt 2>&1; echo "== probe-boot: rc=$?" >> $R/summary.txt
for smp in 2 4; do
  eval python tools/test_app_compat.py --smp $smp $NATIVE --expect '" OK"' --timeout 120 > $R/native-smp$smp.txt 2>&1
  echo "== native checks, $smp CPUs: rc=$?" >> $R/summary.txt
done
python tools/test_app_compat.py --run "c-signal-check int" --type "\x03" --expect "int OK" --timeout 60 > $R/console-int.txt 2>&1; echo "== c-signal-check int (Ctrl-C at the console): rc=$?" >> $R/summary.txt
python tools/test_app_compat.py --before "policy allow run program:c-sock-child to svc:c-sock-check" --before "run c-sock-peer" --run "run c-sock-check" --expect "sockets OK" --timeout 150 > $R/sockets.txt 2>&1; echo "== c-sock-check (TCP sockets across spawn): rc=$?" >> $R/summary.txt
python tools/test_app_compat.py --before "policy allow run program:c-sock-child to svc:c-fork-check" --run "run c-fork-check => fork OK" --run "run c-exec-check => exec OK" --run "run c-prefork-check => c-prefork-check: OK" --run "run dyn-fork-check => fork OK" --timeout 150 > $R/fork.txt 2>&1; echo "== fork, exec, a pre-fork server, fork in a dynamic program: rc=$?" >> $R/summary.txt
python tools/test_app_compat.py --run "run c-held-check => c-posix-check: held OK" --run "run c-held-person => c-posix-check: held-person OK" --run "run c-held-console held-console-a => c-posix-check: held-console-a OK" --run "run c-held-console held-console-b => c-posix-check: held-console-b OK" --timeout 300 > $R/held.txt 2>&1; echo "== open-file limits per workload and per person, and what an ended program held is released (c-held-check, c-held-person): rc=$?" >> $R/summary.txt
python tools/test_app_compat.py --run "run posix-hostile => hostile OK" --run "run posix-hostile-locks => stayed locked for 64 tries" --run "run posix-hostile-offer => none handed on" --run "run posix-hostile-fork => the snapshot's table is not in a frame" --run "run posix-hostile-fork => hostile fork OK" --run "run posix-hostile-handles => hostile handles OK" --run "run posix-hostile-handles => which nears its limit" --run "run posix-hostile-handles => hostile handles OK" --run "run bin-sh => not on its own" --run "run c-sh-check =>  OK" --run "run posix-jit-wx-svc => which needs a rule for who runs it" --run "policy allow use service:jit-wx to svc:posix-jit-wx-svc => prism> " --run "run posix-jit-wx-svc => jit-wx OK" --timeout 120 > $R/hostile.txt 2>&1; echo "== what a hostile program is refused (security review 4: semaphore sets, bounds, sockets on exec, store holders, tools on their own, the write-execute grant without and with its rule): rc=$?" >> $R/summary.txt
python tools/test_app_compat.py posix-serve > $R/posix-serve.txt 2>&1; echo "== posix-serve: rc=$?" >> $R/summary.txt
python tools/test_services.py --service redis > $R/redis.txt 2>&1; echo "== redis: rc=$?" >> $R/summary.txt
echo "== done" >> $R/summary.txt
