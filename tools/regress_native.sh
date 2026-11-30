#!/bin/sh
# Quick regression set after procd and libc changes (process spawn).
cd "$(dirname "$0")/.."
export PRISM_TEST_PORTS=5500 PRISM_TEST_ACCEL=whpx
R=out/regress2
mkdir -p $R
NATIVE='--run "run c-hello" --run "run c-libc-check" --run "run c-libc-check threads 16 20000" --run "run posix-check" --run "run posix-check io" --run "run posix-check threads" --run "run posix-check faults" --run "run posix-jit" --run "run c-spawn-check" --run "run c-spawn-check loop 300" --run "run sdk-cmake-check a b" --run "run sdk-pkg-check"'
: > $R/summary.txt
for smp in 2 4; do
  eval python tools/test_app_compat.py --smp $smp $NATIVE --expect '" OK"' --timeout 120 > $R/native-smp$smp.txt 2>&1
  echo "== native checks, $smp CPUs: rc=$?" >> $R/summary.txt
done
python tools/test_app_compat.py posix-serve > $R/posix-serve.txt 2>&1; echo "== posix-serve: rc=$?" >> $R/summary.txt
python tools/test_services.py --service redis > $R/redis.txt 2>&1; echo "== redis: rc=$?" >> $R/summary.txt
echo "== done" >> $R/summary.txt
