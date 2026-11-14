#!/bin/sh
# Build the Linux programs PrismOS ships, as static musl binaries. Runs inside the
# `prism-pkg` container (Debian, musl-tools): `cargo xtask linux` pushes this directory
# there, runs it, and fetches out/* back into the repository's out/linux.
set -e
cd "$(dirname "$0")"
mkdir -p out
CC="${CC:-musl-gcc}"

echo "== hello-linux"
$CC -static -no-pie -O2 -o out/hello-linux hello-linux/hello.c
echo "== echo-linux"
$CC -static -no-pie -O2 -o out/echo-linux echo-linux/echo.c
echo "== fork-linux"
$CC -static -no-pie -O2 -pthread -o out/fork-linux fork-linux/fork.c
echo "== stress-linux"
$CC -static -no-pie -O2 -pthread -o out/stress-linux stress-linux/stress.c

# nginx: a static build without the modules that need PCRE/zlib/OpenSSL.
NGINX_VER="${NGINX_VER:-1.26.3}"
if [ ! -x "out/nginx" ] || [ "${REBUILD_NGINX:-0}" = 1 ]; then
    echo "== nginx $NGINX_VER"
    if [ ! -d "nginx-$NGINX_VER" ]; then
        curl -fsSL "https://nginx.org/download/nginx-$NGINX_VER.tar.gz" | tar xz
    fi
    cd "nginx-$NGINX_VER"
    ./configure --with-cc="$CC" --with-cc-opt="-O2 -static -no-pie -I$(pwd)/../musl-compat" --with-ld-opt="-static -no-pie" \
        --prefix=/etc/nginx --sbin-path=/bin/nginx --conf-path=/etc/nginx/nginx.conf \
        --pid-path=/var/run/nginx.pid --lock-path=/var/run/nginx.lock \
        --error-log-path=/dev/stdout --http-log-path=/dev/stdout \
        --http-client-body-temp-path=/var/tmp/client_body --http-proxy-temp-path=/var/tmp/proxy \
        --http-fastcgi-temp-path=/var/tmp/fastcgi --http-uwsgi-temp-path=/var/tmp/uwsgi \
        --http-scgi-temp-path=/var/tmp/scgi \
        --without-http_rewrite_module --without-http_gzip_module --without-pcre \
        --without-http_upstream_zone_module --without-stream_upstream_zone_module \
        --with-poll_module --without-select_module > configure.log 2>&1 || { tail -30 configure.log; exit 1; }
    make -j"$(nproc)" > make.log 2>&1 || { tail -30 make.log; exit 1; }
    cp objs/nginx ../out/nginx
    strip ../out/nginx
    cd ..
    cp "nginx-$NGINX_VER/conf/mime.types" nginx/rootfs/etc/nginx/mime.types 2>/dev/null || true
fi
# BusyBox: static, with the standalone shell (applets run by re-executing /proc/self/exe).
BUSYBOX_VER="${BUSYBOX_VER:-1.36.1}"
if [ ! -x "out/busybox" ] || [ "${REBUILD_BUSYBOX:-0}" = 1 ]; then
    echo "== busybox $BUSYBOX_VER"
    if [ ! -d "busybox-$BUSYBOX_VER" ]; then
        curl -fsSL "https://busybox.net/downloads/busybox-$BUSYBOX_VER.tar.bz2" | tar xj
    fi
    cd "busybox-$BUSYBOX_VER"
    make defconfig > /dev/null
    sed -i -e 's/^# CONFIG_STATIC is not set/CONFIG_STATIC=y/' \
        -e 's/^CONFIG_TC=y/# CONFIG_TC is not set/' \
        -e 's/^# CONFIG_FEATURE_SH_STANDALONE is not set/CONFIG_FEATURE_SH_STANDALONE=y/' \
        -e 's/^# CONFIG_FEATURE_PREFER_APPLETS is not set/CONFIG_FEATURE_PREFER_APPLETS=y/' \
        -e 's|^CONFIG_EXTRA_CFLAGS=.*|CONFIG_EXTRA_CFLAGS="-idirafter /usr/include/x86_64-linux-gnu -idirafter /usr/include"|' .config
    # musl-gcc does not see the kernel headers (linux/*.h, asm/*.h); the -idirafter above
    # finds them behind musl's own headers.
    make CC="$CC" -j"$(nproc)" > make.log 2>&1 || { tail -30 make.log; exit 1; }
    cp busybox ../out/busybox
    cd ..
fi
strip out/hello-linux out/echo-linux out/fork-linux
ls -l out/
