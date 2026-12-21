NAME=real-lostintime
# The guest's static site behind nginx, as the guest's site file serves it (without the
# /requests proxy: the feedback server is the native workload real-feedback).
/bin/nginx -c /etc/nginx/nginx.conf &
get http://127.0.0.1:80/latest.json /tmp/latest 20 || fail "nginx did not answer /latest.json"
[ "$(size /tmp/latest)" = "$(size /www/latest.json)" ] || fail "latest.json came back with another size"
get http://127.0.0.1:80/docs/ /tmp/docs || fail "/docs/"
[ "$(size /tmp/docs)" = "$(size /www/docs/index.html)" ] || fail "/docs/ is not its index.html"
# (The smallest build: /tmp is 64 MiB.)
z=$($B ls -Sr /www/builds/*.zip | $B head -n 1)
get "http://127.0.0.1:80/builds/${z##*/}" /tmp/zip || fail "a build was not served"
[ "$(size /tmp/zip)" = "$(size "$z")" ] || fail "a build came back with another size"
$B wget -q -O /tmp/none http://127.0.0.1:80/nothing-here 2>/dev/null && fail "an unknown path was served"
echo "$NAME: start $n OK: latest.json, /docs/ ($(size /tmp/docs) bytes), a build of $(size /tmp/zip) bytes, an unknown path refused; $($B find /www -type f | $B wc -l) files in the site"
wait
