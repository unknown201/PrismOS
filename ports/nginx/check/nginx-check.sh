#!/bin/sh
# The native nginx, checked: `run nginx-check`. This script sets the stage in the
# service's home (the configuration to run, the one a reload brings, the backend) and
# starts nginx; tools/test_nginx_native.py on the build PC asks the questions, through
# QEMU's forwarded ports.
H=${HOME:-/}
export PATH=/bin
cd "$H" || exit 1
fail() { echo "nginx-check: FAIL $*"; exit 1; }

cp /app/conf/check.conf nginx.conf || fail "copying the configuration"
sed 's/"generation one/"generation two/' /app/conf/check.conf > next.conf || fail "writing the next configuration"
rm -f nginx.pid

# The guests' own site files, when this archive carries them (tools/build_nginx.py puts
# them in from ..\app-compat-inputs, never from the repository): each must load as it
# is. Only its root folder is another one here, and each gets a port of its own.
port=8100
guests=
for site in /app/guest/*; do
	[ -f "$site" ] || continue
	name=${site##*/}
	sed -e "s|^\( *root  *\)/[^;]*;|\1/app/check/www;|" -e "s|listen \(\[::\]:\)\{0,1\}80|listen \1$port|" "$site" > "site-$name" || fail "copying $name"
	changed=$(grep -c "^ *root  */\|listen \(\[::\]:\)\{0,1\}80" "$site")
	printf 'daemon off;\nerror_log stderr notice;\npid guest-'"$name"'.pid;\nevents { worker_connections 64; }\nhttp {\n    include /app/conf/mime.types;\n    access_log off;\n    include %s/site-%s;\n}\n' "$H" "$name" > "guest-$name.conf"
	nginx -t -c "$H/guest-$name.conf" 2>&1 | sed "s/^/nginx-check: guest $name: /"
	nginx -t -q -c "$H/guest-$name.conf" 2>/dev/null || fail "the guest's file $name does not load"
	echo "nginx-check: guest file $name loads ($changed of its $(wc -l < "$site") lines changed: its root folder and port)"
	guests="$guests $name:$port"
	port=$((port + 1))
done

nginx-backend &
nginx -t -c "$H/nginx.conf" || fail "nginx -t"
echo "nginx-check: configuration OK"
nginx -c "$H/nginx.conf" &
for g in $guests; do
	nginx -c "$H/guest-${g%%:*}.conf" &
	echo "nginx-check: guest file ${g%%:*} serves on port ${g##*:}"
done
echo "nginx-check: started"
wait
