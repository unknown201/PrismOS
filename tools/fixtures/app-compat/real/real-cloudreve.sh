NAME=real-cloudreve
# Cloudreve on the data folder copied from the guest (its SQLite database and conf.ini).
if [ ! -f /app/data/cloudreve.db ]; then
	$B cp /seed/cloudreve.db /seed/conf.ini /app/data/ || fail "copying the data folder"
	echo "$NAME: the copied database is in the store ($(size /app/data/cloudreve.db) bytes)"
fi
port=$($B sed -n 's/^Listen *= *.*:\([0-9][0-9]*\).*/\1/p' /app/data/conf.ini | $B head -n 1)
port=${port:-5212}
cd /app
/app/cloudreve server > /tmp/cloudreve.log 2>&1 &
get http://127.0.0.1:$port/api/v4/site/ping /tmp/ping 90 || { $B tail -n 5 /tmp/cloudreve.log | $B cut -c1-200; fail "no answer on port $port in 90 s"; }
$B grep -q '"code":0' /tmp/ping || fail "ping did not say code 0"
get http://127.0.0.1:$port/ /tmp/index || fail "no page at /"
get http://127.0.0.1:$port/api/v4/site/config/basic /tmp/basic || fail "no site configuration"
$B grep -q '"code":0' /tmp/basic || fail "the site configuration did not say code 0"
$B grep -q "creating a new one\|Admin user" /tmp/cloudreve.log && fail "it made a new installation instead of using the copied one"
echo "$NAME: start $n OK: ping code 0, / $(size /tmp/index) bytes, site configuration $(size /tmp/basic) bytes, database $(size /app/data/cloudreve.db) bytes, $($B wc -l < /tmp/cloudreve.log) log lines"
wait
