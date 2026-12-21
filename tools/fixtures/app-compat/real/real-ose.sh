NAME=real-ose
# ose-server as its guest runs it, on the save and accounts files copied from the guest.
if [ ! -f /data/ose-save.json ]; then
	$B cp /seed/ose-save.json /seed/ose-accounts.json /data/ || fail "copying the save"
	$B mkdir -p /data/replays && $B cp /seed/replays/* /data/replays/ 2>/dev/null
	echo "$NAME: the copied save is in the store ($(size /data/ose-save.json) bytes)"
fi
before=$(size /data/ose-save.json)
cd /data
/bin/ose-server --listen 0.0.0.0:7777 --static-dir /web --assets-dir /assets --db /data/ose-accounts.json --save /data/ose-save.json > /tmp/ose.log 2>&1 &
get http://127.0.0.1:7777/ /tmp/index 60 || { $B tail -n 5 /tmp/ose.log; fail "no answer on port 7777 in 60 s"; }
[ "$(size /tmp/index)" = "$(size /web/index.html)" ] || fail "/ is not the client's index.html"
a=$($B find /assets -type f | $B head -n 1)
get "http://127.0.0.1:7777/assets/${a#/assets/}" /tmp/asset || fail "an asset file was not served"
[ "$(size /tmp/asset)" = "$(size "$a")" ] || fail "an asset came back with another size"
$B grep -qi "panic\|error: " /tmp/ose.log && { $B grep -i -m 3 "panic\|error: " /tmp/ose.log | $B cut -c1-200; fail "the server's log has errors"; }
echo "$NAME: start $n OK: index $(size /tmp/index) bytes, an asset of $(size /tmp/asset) bytes, save file $before bytes at start and $(size /data/ose-save.json) now, $($B wc -l < /tmp/ose.log) log lines, $($B grep -ci 'load\|save\|vessel\|universe' /tmp/ose.log) of them about loading or saving"
wait
