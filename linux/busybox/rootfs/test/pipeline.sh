# Stage 4f shell test: pipes, forks, signals and process control under linuxd. Every
# applet in a pipeline is a forked busybox re-executing /proc/self/exe.
echo "busybox sh: pid $$ ppid $PPID"
echo "hello from a pipeline" | tr a-z A-Z
printf 'pear\napple\nfig\n' | sort | head -n 2 | tr '\n' ' '
echo
n=$(seq 1 200 | wc -l)
echo "seq | wc -l = $n (expect 200)"
echo "words: $(echo one two three | wc -w) (expect 3)"
(sleep 1; echo "background job done") &
echo "waiting for the background job"
wait
trap 'echo "trap: got USR1"' USR1
kill -USR1 $$
false
echo "false exit status $? (expect 1)"
(exit 7)
echo "subshell exit status $? (expect 7)"
echo "line one" > /tmp/f
echo "line two" >> /tmp/f
echo "lines in /tmp/f: $(cat /tmp/f | wc -l) (expect 2)"
ls /test
sleep 5 &
pid=$!
kill -TERM $pid
wait $pid
echo "killed sleep exit status $? (expect 143)"
echo "done"
