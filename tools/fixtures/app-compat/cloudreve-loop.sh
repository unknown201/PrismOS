# Cloudreve's first start, over and over on a fresh data folder in the root file system:
# the reproducer for the Go heap corruption (docs/app-compat-status.md).
#   run cloudreve-loop sh /loop.sh <starts> [NAME=value ...]     (environment for each start)
# A start is good when it gets as far as its router ("Current running mode"); it needs no
# network for that. Prints one line a start and a total.
n=$1
shift
for assignment in "$@"; do export "$assignment"; done
i=0
bad=0
while [ $i -lt $n ]; do
    i=$((i + 1))
    busybox rm -rf /app/data
    /app/cloudreve server > /tmp/log 2>&1 &
    pid=$!
    s=0
    ok=0
    while [ $s -lt 40 ]; do
        busybox usleep 500000
        s=$((s + 1))
        if busybox grep -q "Current running mode" /tmp/log; then ok=1; break; fi
        busybox kill -0 $pid 2>/dev/null || break
    done
    if [ $ok = 1 ]; then
        echo "cloudreve-loop: start $i ok"
    else
        bad=$((bad + 1))
        echo "cloudreve-loop: start $i DIED: $(busybox grep -m1 -E 'fatal error|SIGSEGV|panic:|unexpected' /tmp/log)"
        busybox grep -m6 -E '^runtime\.|^modernc|^rsi|^rax|addr=' /tmp/log
    fi
    busybox kill -9 $pid 2>/dev/null
    wait $pid 2>/dev/null
done
echo "cloudreve-loop: done, $bad died of $n ($*)"
