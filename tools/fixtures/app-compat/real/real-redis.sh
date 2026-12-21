NAME=real-redis
# The guest's redis-server with its modules and its configuration, on the dump copied
# from the guest. First start: the dump goes into the store folder. Later starts find it.
if [ ! -f /data/dump.rdb ]; then
	$B cp /seed/dump.rdb /data/dump.rdb || fail "copying the dump"
	echo "$NAME: the copied dump is in the store ($(size /data/dump.rdb) bytes)"
fi
# The guest's configuration with three lines changed for the trial: the data folder is the
# store folder, the log goes to the console, and no systemd is told.
$B sed -e 's|^dir .*|dir /data|' -e 's|^logfile .*|logfile ""|' -e 's|^supervised .*|supervised no|' /etc/redis/redis.conf > /tmp/redis.conf
/usr/bin/redis-server /tmp/redis.conf &
cli() { /usr/bin/redis-cli "$@" 2>&1; }
i=0
until [ "$(cli PING)" = PONG ]; do i=$((i + 1)); [ $i -gt 90 ] && fail "no PONG in 90 s: $(cli PING | $B head -c 200)"; sleep 1; done
keys=$(cli DBSIZE)
mods=$(cli MODULE LIST | $B grep -c '^name$')
space=$(cli INFO keyspace | $B grep '^db' | $B tr -d '\r' | $B tr '\n' ' ')
# The types of forty keys (their names are not printed).
types=$(cli --scan --count 100 | $B head -n 40 | while read -r k; do cli TYPE "$k"; done | $B sort | $B uniq -c | $B tr -s ' \n' ' ')
case "$keys" in ''|*[!0-9]*|0) fail "DBSIZE says '$keys'" ;; esac
if [ $n = 1 ]; then
	[ "$(cli SET prismos:probe start-1)" = OK ] || fail "SET"
	[ "$(cli SAVE)" = OK ] || fail "SAVE"
	echo "$NAME: wrote one key and saved ($(size /data/dump.rdb) bytes)"
else
	[ "$(cli GET prismos:probe)" = start-1 ] || fail "the key written at the first start is not there"
fi
echo "$NAME: start $n OK: $keys keys ($space), $mods modules loaded, types of 40 keys:$types"
wait
