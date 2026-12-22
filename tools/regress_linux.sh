#!/bin/sh
# Linux-side regression after kernel, netd or procd changes: the loader with the CPython
# probe, its network stress cases, the isolation cases, the Linux services and the Node and bun probes. QEMU,
# ports 5500 (or PRISM_TEST_PORTS), WHPX. Needs out/linux and out/native-python (neither is built here).
cd "$(dirname "$0")/.."
export PRISM_TEST_PORTS=${PRISM_TEST_PORTS:-5500} PRISM_TEST_ACCEL=whpx
R=out/regress-linux
mkdir -p $R
: > $R/summary.txt
step() { name=$1; shift; "$@" > "$R/$name.txt" 2>&1; echo "== $name: rc=$?" >> $R/summary.txt; }
step build cargo xtask build
step probe-python cargo xtask probe-boot
step loader-python python tools/test_linux_loader.py --python
step stress python tools/test_linux_loader.py --stress
# A program that is not the first of its boot (its root file system is read from the store by
# then): the files it maps are still counted as cache (the case needs more than 0 KB).
step images env PRISM_TEST_STRESS=exitbusy,images python tools/test_linux_loader.py --stress
# The live-view case needs a forwarded address: a boot of its own.
step wssource env PRISM_TEST_STRESS=wssource python tools/test_linux_loader.py --stress
step isolation python tools/test_linux_loader.py --isolation
# The same two in a build with anonymous-object memory (PRISM_ANON_MEM=1, a build-time
# switch of linuxd; VM 136 runs that build): --python then has its out-of-memory part
# (oom-check) and --isolation expects that build's out-of-memory line. Then the build
# without it again, for the steps that follow.
step build-anon env PRISM_ANON_MEM=1 cargo xtask build
step probe-python-anon env PRISM_ANON_MEM=1 cargo xtask probe-boot
step loader-python-anon env PRISM_ANON_MEM=1 python tools/test_linux_loader.py --python
step isolation-anon env PRISM_ANON_MEM=1 python tools/test_linux_loader.py --isolation
step build-plain cargo xtask build
step probe-services cargo xtask probe-boot --service redis --service site
step redis python tools/test_services.py --service redis
step site python tools/test_services.py --service site
step probe-servers cargo xtask probe-boot --service ose --service bricktag --service cloudreve
step servers python tools/test_app_compat.py nginx ose bricktag cloudreve
step probe-node cargo xtask probe-boot --service node-probe --service bun-probe --service node-serve --service bun-serve
step node-bun python tools/test_app_compat.py node bun node-serve bun-serve
step probe-redis cargo xtask probe-boot --service redis
echo "== done" >> $R/summary.txt
