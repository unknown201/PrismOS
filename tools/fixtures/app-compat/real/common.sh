# Shared by the real-app start scripts (tools/build_real_apps.py puts it first in each).
# NAME is the workload; /data is its store folder. Nothing of an app's data is printed:
# counts and sizes only.
B=busybox
n=$($B cat /data/.starts 2>/dev/null); n=$(( ${n:-0} + 1 )); echo $n > /data/.starts
fail() { echo "$NAME: FAIL start $n: $*"; exit 1; }
size() { $B wc -c < "$1" | $B tr -d ' '; }
# get URL FILE: fetch into FILE, up to $3 tries a second apart.
get() { i=0; until $B wget -q -O "$2" "$1" 2>/dev/null; do i=$((i + 1)); [ $i -ge ${3:-1} ] && return 1; sleep 1; done; }
# Each minute, what the workload's processes hold: a count and the sum of their resident
# memory (pages two processes share are counted for both). Not a child of this script, so
# its `wait` is for the servers only.
use() { while :; do $B sleep 60; $B awk -v n="$NAME" '/^VmRSS/ { s += $2; p++ } END { printf "%s: use: %d processes, %d kB resident\n", n, p, s }' /proc/[0-9]*/status 2>/dev/null; done; }
( use & )
