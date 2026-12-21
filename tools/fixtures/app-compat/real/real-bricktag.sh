NAME=real-bricktag
# The guest's current release: the server on 127.0.0.1:9090 and nginx in front of it.
# It keeps no data.
export BRICKTAG_ROOM_LIMIT=16 BRICKTAG_TOTAL_LIMIT=32
/bin/bricktag-server &
get http://127.0.0.1:9090/healthz /tmp/healthz 30 || fail "the server never answered /healthz"
/bin/nginx -c /etc/nginx/nginx.conf &
get http://127.0.0.1:80/ /tmp/index 20 || fail "nginx did not answer /"
[ "$(size /tmp/index)" = "$(size /www/index.html)" ] || fail "/ is not index.html"
w=$($B find /www -name '*_bg.wasm' | $B head -n 1)
get "http://127.0.0.1:80/${w#/www/}" /tmp/wasm || fail "the client wasm was not served"
[ "$(size /tmp/wasm)" = "$(size "$w")" ] || fail "the wasm came back with another size"
get http://127.0.0.1:80/api/status /tmp/status || fail "/api/status through nginx"
echo "$NAME: start $n OK: /healthz, index $(size /tmp/index) bytes and the wasm ($(size /tmp/wasm) bytes) through nginx, /api/status $(size /tmp/status) bytes"
wait
