# The guest's two systemd units (bricktag.service, nginx) as one script.
export BRICKTAG_ROOM_LIMIT=16 BRICKTAG_TOTAL_LIMIT=32
/bin/bricktag-server &
i=0
until busybox wget -q -O /tmp/healthz http://127.0.0.1:9090/healthz; do
    i=$((i + 1))
    if [ $i -gt 30 ]; then echo "bricktag: the server never answered /healthz on 127.0.0.1:9090"; exit 1; fi
    sleep 1
done
echo "bricktag: server answered /healthz: $(busybox cat /tmp/healthz)"
echo "bricktag: starting nginx"
exec /bin/nginx -c /etc/nginx/nginx.conf
