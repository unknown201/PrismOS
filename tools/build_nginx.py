"""nginx as a native PrismOS program, built with the SDK.

    python tools/build_nginx.py            # compile, link, stage with its manifests
    python tools/build_nginx.py clean      # forget the objects

nginx 1.30.9 (out/dl/nginx) with the rewrite module on PCRE2 10.50 (out/dl/pcre2, built
here, no JIT), gzip on Node's zlib and SSL on Node's OpenSSL (the libraries Node's build
for PrismOS made: tools/build_node.py). The sources are read where they were unpacked and
never run: nginx's `configure` is a shell script that tries programs on the build machine,
so what it would write (ngx_auto_config.h, ngx_auto_headers.h, ngx_modules.c) is written
here, from what the SDK's C library has. Objects and the program: out/nginx-work.

As built: master and worker processes (fork), epoll, sendfile, the default http modules
with ssl, realip, gzip_static and stub_status; no IPv6 on PrismOS (see PATCHES), no
thread pools, no dynamic modules, no mail or stream. It runs in its service's home (its
prefix is the folder it starts in): nginx.pid, access.log and the temp folders are there;
the error log is the console. Its configuration is /app/conf/nginx.conf.
"""
import concurrent.futures
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
NGINX = OUT / 'dl/nginx/src/nginx-1.30.9'
PCRE = OUT / 'dl/pcre2/src/pcre2-10.50'
NODE = OUT / 'node-work'
WORK = OUT / 'nginx-work'
GEN = WORK / 'gen'
OBJ = WORK / 'obj'
SRC = WORK / 'src'            # the few nginx files that are changed (PATCHES), copied
CC = OUT / 'sdk/bin/x86_64-prismos-cc.exe'
AR = OUT / 'sdk/bin/x86_64-prismos-ar.exe'
JOBS = int(os.environ.get('PRISM_BUILD_JOBS', '8'))
CFLAGS = ['-O2', '-g0', '-w', '-D_GNU_SOURCE']
LIBS = [NODE / 'out/Release/obj/deps' / l for l in ('openssl/libopenssl.a', 'zstd/libzstd.a', 'brotli/libbrotli.a', 'zlib/libzlib.a', 'zlib/libzlib_adler32_simd.a', 'zlib/libzlib_data_chunk_simd.a')]
OPENSSL = [f'-I{NODE / "deps/openssl/config"}', f'-I{NODE / "deps/openssl/openssl/include"}', '-DOPENSSL_NO_ASM']
ZLIB = [f'-I{NODE / "deps/zlib"}']

# What `configure` would have found out. 1: the SDK has it and nginx uses it.
CONFIG = {
    'NGX_HAVE_GCC_ATOMIC': 1, 'NGX_HAVE_C99_VARIADIC_MACROS': 1, 'NGX_HAVE_GCC_VARIADIC_MACROS': 1, 'NGX_HAVE_GCC_BSWAP64': 1,
    'NGX_HAVE_EPOLL': 1, 'NGX_HAVE_CLEAR_EVENT': 1, 'NGX_HAVE_EPOLLRDHUP': 1,     # (RDHUP is tried at start: ngx_epoll_test_rdhup)
    'NGX_HAVE_SENDFILE': 1, 'NGX_HAVE_SENDFILE64': 1, 'NGX_HAVE_PR_SET_DUMPABLE': 1, 'NGX_HAVE_GNU_CRYPT_R': 1,
    'NGX_HAVE_NONALIGNED': 1, 'NGX_CPU_CACHE_LINE': 64, 'NGX_HAVE_POSIX_FADVISE': 1, 'NGX_HAVE_STATFS': 1, 'NGX_HAVE_STATVFS': 1,
    'NGX_HAVE_SCHED_YIELD': 1, 'NGX_HAVE_ACCEPT4': 1, 'NGX_HAVE_UNIX_DOMAIN': 1, 'NGX_PTR_SIZE': 8, 'NGX_SIG_ATOMIC_T_SIZE': 4,
    'NGX_HAVE_LITTLE_ENDIAN': 1, 'NGX_MAX_SIZE_T_VALUE': '9223372036854775807L', 'NGX_SIZE_T_LEN': '(sizeof("-9223372036854775808") - 1)',
    'NGX_MAX_OFF_T_VALUE': '9223372036854775807L', 'NGX_OFF_T_LEN': '(sizeof("-9223372036854775808") - 1)', 'NGX_TIME_T_SIZE': 8,
    'NGX_TIME_T_LEN': '(sizeof("-9223372036854775808") - 1)', 'NGX_MAX_TIME_T_VALUE': '9223372036854775807L',
    'NGX_HAVE_INET6': 1, 'NGX_HAVE_PREAD': 1, 'NGX_HAVE_PWRITE': 1, 'NGX_SYS_NERR': 132, 'NGX_HAVE_LOCALTIME_R': 1,
    'NGX_HAVE_CLOCK_MONOTONIC': 1, 'NGX_HAVE_POSIX_MEMALIGN': 1, 'NGX_HAVE_MEMALIGN': 1, 'NGX_HAVE_MAP_ANON': 1, 'NGX_HAVE_SYSVSHM': 1,
    'NGX_HAVE_MSGHDR_MSG_CONTROL': 1, 'NGX_HAVE_GMTOFF': 1, 'NGX_HAVE_D_TYPE': 1, 'NGX_HAVE_SC_NPROCESSORS_ONLN': 1, 'NGX_HAVE_OPENAT': 1,
    'NGX_HAVE_GETADDRINFO': 1, 'NGX_SUPPRESS_WARN': 1,
    # Left out on purpose (0 is the same as not defined; said here so the choice is seen):
    # no ioctl(FIONBIO) (fcntl instead), no eventfd notify (only thread pools want it), no
    # semaphores in shared memory (the accept mutex spins and yields), no EPOLLEXCLUSIVE,
    # no SO_REUSEPORT, no deferred accept, no TCP_INFO, no dlopen, no file AIO.
    'NGX_HTTP_CACHE': 1, 'NGX_HTTP_GZIP': 1, 'NGX_HTTP_SSI': 1, 'NGX_CRYPT': 1, 'NGX_HTTP_X_FORWARDED_FOR': 1, 'NGX_HTTP_HEADERS': 1,
    'NGX_HTTP_UPSTREAM_ZONE': 1, 'NGX_HTTP_SSL': 1, 'NGX_OPENSSL': 1, 'NGX_SSL': 1, 'NGX_PCRE': 1, 'NGX_PCRE2': 1, 'NGX_ZLIB': 1,
    'NGX_HTTP_REALIP': 1, 'NGX_STAT_STUB': 1, 'NGX_HTTP_PROXY': 1,
}
PATHS = {
    'NGX_CONFIGURE': ' (PrismOS, native: tools/build_nginx.py)', 'NGX_COMPILER': 'clang (the PrismOS SDK)',
    'NGX_CONF_PATH': '/app/conf/nginx.conf', 'NGX_SBIN_PATH': '/bin/nginx', 'NGX_PID_PATH': 'nginx.pid', 'NGX_LOCK_PATH': 'nginx.lock',
    'NGX_ERROR_LOG_PATH': '', 'NGX_HTTP_LOG_PATH': 'access.log', 'NGX_HTTP_CLIENT_TEMP_PATH': 'client_body_temp',
    'NGX_HTTP_PROXY_TEMP_PATH': 'proxy_temp', 'NGX_HTTP_FASTCGI_TEMP_PATH': 'fastcgi_temp', 'NGX_HTTP_UWSGI_TEMP_PATH': 'uwsgi_temp',
    'NGX_HTTP_SCGI_TEMP_PATH': 'scgi_temp', 'NGX_USER': 'nobody', 'NGX_GROUP': 'nogroup',
}
HEADERS = ['NGX_HAVE_UNISTD_H', 'NGX_HAVE_INTTYPES_H', 'NGX_HAVE_LIMITS_H', 'NGX_HAVE_SYS_PARAM_H', 'NGX_HAVE_SYS_MOUNT_H',
           'NGX_HAVE_SYS_STATVFS_H', 'NGX_HAVE_CRYPT_H', 'NGX_HAVE_SYS_PRCTL_H', 'NGX_LINUX']

# In configure's order (auto/modules): the filters run from the last to the first.
MODULES = '''core errlog conf openssl openssl_cache regex events event_core epoll http http_core http_log http_upstream http_static http_gzip_static
http_autoindex http_index http_mirror http_try_files http_auth_basic http_access http_limit_conn http_limit_req http_realip http_geo
http_map http_split_clients http_referer http_rewrite http_ssl http_proxy http_fastcgi http_uwsgi http_scgi http_memcached
http_empty_gif http_browser http_upstream_hash http_upstream_ip_hash http_upstream_least_conn http_upstream_random
http_upstream_keepalive http_upstream_zone http_stub_status http_write_filter http_header_filter http_chunked_filter
http_range_header_filter http_gzip_filter http_postpone_filter http_ssi_filter http_charset_filter http_userid_filter
http_headers_filter http_copy_filter http_range_body_filter http_not_modified_filter'''.split()
HTTP_MODULE_FILES = '''log static gzip_static autoindex index mirror try_files auth_basic access limit_conn limit_req realip geo map
split_clients referer rewrite ssl proxy fastcgi uwsgi scgi memcached empty_gif browser upstream_hash upstream_ip_hash
upstream_least_conn upstream_random upstream_keepalive upstream_zone stub_status chunked_filter range_filter gzip_filter
ssi_filter charset_filter userid_filter headers_filter not_modified_filter'''.split()
UNIX = '''ngx_alloc ngx_channel ngx_daemon ngx_errno ngx_files ngx_linux_init ngx_linux_sendfile_chain ngx_posix_init ngx_process
ngx_process_cycle ngx_readv_chain ngx_recv ngx_send ngx_setproctitle ngx_shmem ngx_socket ngx_time ngx_udp_recv ngx_udp_send
ngx_udp_sendmsg_chain ngx_user ngx_writev_chain'''.split()
EVENT = ['ngx_event', 'ngx_event_accept', 'ngx_event_connect', 'ngx_event_pipe', 'ngx_event_posted', 'ngx_event_timer', 'ngx_event_udp',
         'ngx_event_openssl', 'ngx_event_openssl_cache', 'ngx_event_openssl_stapling', 'modules/ngx_epoll_module']
PCRE_FILES = '''auto_possess jit_compile chkdint compile compile_cgroup compile_class config context convert dfa_match error extuni find_bracket
maketables match match_data match_next newline ord2utf pattern_info script_run serialize string_utils study substitute substring
tables ucd valid_utf xclass'''.split()

# Changes to nginx's own source, each said here. (old, new) in a file under src/.
PATCHES = {
    # PrismOS has no IPv6. A site file written for Linux says `listen [::]:80;` beside
    # `listen 80;`: that listener is left out with a notice instead of ending the start,
    # so such a file loads as it is. (`ignore` is nginx's own mark for a listener it must
    # not use. Two loops do not look at it and are told to pass a listener with no
    # socket: a worker registering its listeners, and the close at a worker's end.)
    'core/ngx_connection.c': [('''            if (s == (ngx_socket_t) -1) {
                ngx_log_error(NGX_LOG_EMERG, log, ngx_socket_errno,
                              ngx_socket_n " %V failed", &ls[i].addr_text);
                return NGX_ERROR;
            }
''', '''            if (s == (ngx_socket_t) -1) {
#if (NGX_HAVE_INET6)
                if (ngx_socket_errno == EAFNOSUPPORT
                    && ls[i].sockaddr->sa_family == AF_INET6)
                {
                    ngx_log_error(NGX_LOG_NOTICE, log, 0,
                                  "no IPv6 here: the listener %V is left out",
                                  &ls[i].addr_text);
                    ls[i].ignore = 1;
                    continue;
                }
#endif
                ngx_log_error(NGX_LOG_EMERG, log, ngx_socket_errno,
                              ngx_socket_n " %V failed", &ls[i].addr_text);
                return NGX_ERROR;
            }
'''), ('''        c = ls[i].connection;

        if (c) {
            if (c->read->active) {
''', '''        if (ls[i].fd == (ngx_socket_t) -1) {
            continue;       /* PrismOS: a listener left out at the start (no IPv6) */
        }

        c = ls[i].connection;

        if (c) {
            if (c->read->active) {
''')],
    'event/ngx_event.c': [('''        c = ngx_get_connection(ls[i].fd, cycle->log);
''', '''        if (ls[i].fd == (ngx_socket_t) -1) {
            continue;       /* PrismOS: a listener left out at the start (no IPv6) */
        }

        c = ngx_get_connection(ls[i].fd, cycle->log);
''')],
    # The master asks for SIGIO on its end of each worker's channel (FIOASYNC, F_SETOWN).
    # nginx does nothing on SIGIO (its handler only notes the signal; the channel is read
    # through epoll), and PrismOS sends no SIGIO: the two calls are left out here rather
    # than answered with a success that would promise the signal.
    'os/unix/ngx_process.c': [('''        on = 1;
        if (ioctl(ngx_processes[s].channel[0], FIOASYNC, &on) == -1) {
            ngx_log_error(NGX_LOG_ALERT, cycle->log, ngx_errno,
                          "ioctl(FIOASYNC) failed while spawning \\"%s\\"", name);
            ngx_close_channel(ngx_processes[s].channel, cycle->log);
            return NGX_INVALID_PID;
        }

        if (fcntl(ngx_processes[s].channel[0], F_SETOWN, ngx_pid) == -1) {
            ngx_log_error(NGX_LOG_ALERT, cycle->log, ngx_errno,
                          "fcntl(F_SETOWN) failed while spawning \\"%s\\"", name);
            ngx_close_channel(ngx_processes[s].channel, cycle->log);
            return NGX_INVALID_PID;
        }
''', '''        (void) on;      /* PrismOS: no SIGIO is asked for (tools/build_nginx.py) */
''')],
}


def run(*args, cwd=ROOT):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, cwd=cwd)


def write_if_changed(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.is_file() or path.read_text(encoding='utf-8') != text:
        path.write_text(text, encoding='utf-8', newline='\n')


def generate():
    lines = ['/* Written by tools/build_nginx.py in place of nginx\'s configure. */']
    for name, value in PATHS.items(): lines.append(f'#define {name}  "{value}"')
    lines.append('#define NGX_ERROR_LOG_STDERR  1')
    for name, value in CONFIG.items(): lines += [f'#ifndef {name}', f'#define {name}  {value}', '#endif']
    write_if_changed(GEN / 'ngx_auto_config.h', '\n'.join(lines) + '\n')
    write_if_changed(GEN / 'ngx_auto_headers.h', ''.join(f'#ifndef {n}\n#define {n}  1\n#endif\n' for n in HEADERS))
    names = [f'ngx_{m}_module' for m in MODULES]
    text = '#include <ngx_config.h>\n#include <ngx_core.h>\n\n' + ''.join(f'extern ngx_module_t  {n};\n' for n in names)
    text += '\nngx_module_t *ngx_modules[] = {\n' + ''.join(f'    &{n},\n' for n in names) + '    NULL\n};\n'
    text += '\nchar *ngx_module_names[] = {\n' + ''.join(f'    "{n}",\n' for n in names) + '    NULL\n};\n'
    write_if_changed(GEN / 'ngx_modules.c', text)
    # PCRE2: its generic configuration, 8-bit code units, Unicode, no JIT.
    pcre = GEN / 'pcre2'
    write_if_changed(pcre / 'config.h', (PCRE / 'src/config.h.generic').read_text(encoding='utf-8'))
    write_if_changed(pcre / 'pcre2.h', (PCRE / 'src/pcre2.h.generic').read_text(encoding='utf-8'))
    write_if_changed(pcre / 'pcre2_chartables.c', (PCRE / 'src/pcre2_chartables.c.dist').read_text(encoding='utf-8'))
    for rel, changes in PATCHES.items():
        text = (NGINX / 'src' / rel).read_text(encoding='utf-8')
        for old, new in changes:
            if text.count(old) != 1: sys.exit(f'build_nginx: the patch of {rel} does not fit this source')
            text = text.replace(old, new)
        write_if_changed(SRC / rel, text)


def sources():
    """(source, object name, flags) for everything compiled."""
    src = NGINX / 'src'
    include = [f'-I{GEN}'] + [f'-I{src / d}' for d in ('core', 'event', 'event/modules', 'event/quic', 'os/unix', 'http', 'http/modules')]
    include += [f'-I{GEN / "pcre2"}', '-DPCRE2_STATIC', *OPENSSL, *ZLIB]
    files = [p for p in sorted((src / 'core').glob('*.c')) if p.name not in ('ngx_bpf.c', 'ngx_thread_pool.c')]
    files += [src / 'event' / f'{n}.c' for n in EVENT] + [src / 'os/unix' / f'{n}.c' for n in UNIX]
    files += [p for p in sorted((src / 'http').glob('*.c')) if 'huff' not in p.name]
    files += [src / 'http/modules' / f'ngx_http_{n}_module.c' for n in HTTP_MODULE_FILES] + [GEN / 'ngx_modules.c']
    out = []
    for p in files:
        rel = p.relative_to(src).as_posix() if p.is_relative_to(src) else p.name
        patched = SRC / rel
        out.append((patched if patched.is_file() else p, 'nginx/' + rel.replace('/', '_')[:-2] + '.o', include))
    pcre_flags = [f'-I{GEN / "pcre2"}', f'-I{PCRE / "src"}', '-DHAVE_CONFIG_H', '-DPCRE2_CODE_UNIT_WIDTH=8', '-DPCRE2_STATIC',
                  '-DSUPPORT_PCRE2_8', '-DSUPPORT_UNICODE', '-DHAVE_MEMMOVE', '-DHAVE_STDLIB_H', '-DHAVE_STRING_H', '-DHAVE_STDINT_H',
                  '-DHAVE_INTTYPES_H', '-DHAVE_LIMITS_H', '-DHAVE_ASSERT_H']
    for name in PCRE_FILES:
        out.append((PCRE / 'src' / f'pcre2_{name}.c', f'pcre2/{name}.o', pcre_flags))
    out.append((GEN / 'pcre2/pcre2_chartables.c', 'pcre2/chartables.o', pcre_flags))
    return out


def compile_all():
    todo = []
    stamp = hashlib.sha256(repr((CFLAGS, sorted(CONFIG.items()), sorted(PATHS.items()), HEADERS, MODULES)).encode()).hexdigest()[:16]
    for src, obj, flags in sources():
        if not src.is_file(): sys.exit(f'build_nginx: {src} is not there')
        obj = OBJ / stamp / obj
        if not obj.is_file() or obj.stat().st_mtime < src.stat().st_mtime: todo.append((src, obj, flags))
    for _, obj, _ in todo: obj.parent.mkdir(parents=True, exist_ok=True)
    # Every module a compiled file defines is in the list, and the other way round: one
    # left out has no configuration, and the first use of it is a null pointer.
    import re
    defined = set()
    for src, _, _ in sources():
        if 'nginx' in src.parts[-4:] or src.is_relative_to(NGINX) or src.is_relative_to(SRC):
            defined |= set(re.findall(r'^ngx_module_t\s+(ngx_\w+_module)\b', src.read_text(encoding='utf-8', errors='replace'), re.M))
    listed = {f'ngx_{m}_module' for m in MODULES}
    if defined != listed:
        sys.exit(f'build_nginx: modules compiled but not listed: {sorted(defined - listed)}; listed but not compiled: {sorted(listed - defined)}')

    def one(job):
        src, obj, flags = job
        r = run(CC, *CFLAGS, *flags, '-c', src, '-o', obj)
        return None if r.returncode == 0 else f'{src.name}:\n{r.stderr[-2500:]}'
    with concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
        failed = [f for f in pool.map(one, todo) if f]
    if failed:
        sys.exit(f'build_nginx: {len(failed)} of {len(todo)} files did not compile; the first:\n' + '\n'.join(failed[:3]))
    print(f'build_nginx: {len(todo)} files compiled', flush=True)
    return [OBJ / stamp / obj for _, obj, _ in sources()]


def link(objs):
    missing = [l for l in LIBS if not l.is_file()]
    if missing: sys.exit(f'build_nginx: {missing[0]} is missing: build Node first (tools/build_node.py)')
    (WORK / 'bin').mkdir(parents=True, exist_ok=True)
    rsp = WORK / 'nginx.rsp'
    rsp.write_text('\n'.join('"' + str(o).replace('\\', '/') + '"' for o in objs) + '\n')
    r = run(CC, '-static', f'@{rsp}', *LIBS, '-o', WORK / 'bin/nginx', '-lm', '-lpthread', '-lcrypt')
    if r.returncode: sys.exit('build_nginx: link:\n' + r.stderr[-5000:])
    print(f'build_nginx: out/nginx-work/bin/nginx: {(WORK / "bin/nginx").stat().st_size >> 10} KiB', flush=True)


def pack(name, files):
    """out/sdk-programs/<name>: an archive a manifest names with `app =`."""
    target = OUT / 'sdk-programs' / name
    with tarfile.open(target, 'w', format=tarfile.GNU_FORMAT) as archive:
        for rel, data in sorted(files.items()):
            info = tarfile.TarInfo(rel)
            info.size, info.mode = len(data), 0o755 if rel.endswith('.sh') else 0o644
            archive.addfile(info, io.BytesIO(data))
    print(f'build_nginx: {target.name}: {len(files)} files, {target.stat().st_size >> 10} KiB', flush=True)


def conf_files():
    """nginx's own conf folder, and html, as its `make install` would put them."""
    files = {'conf/' + p.name: p.read_bytes() for p in sorted((NGINX / 'conf').iterdir()) if p.is_file()}
    files.update({'html/' + p.name: p.read_bytes() for p in sorted((NGINX / 'html').iterdir()) if p.is_file()})
    return files


def check_files():
    """What `run nginx-check` serves: small pages, a text that compresses, a file of
    2 MiB that does not, and Node's test certificate for the TLS listener."""
    files = {}
    ports = ROOT / 'ports/nginx'
    for p in sorted(ports.rglob('*')):
        if p.is_file() and p.suffix != '.c': files[p.relative_to(ports).as_posix()] = p.read_bytes()
    www = 'check/www/'
    files[www + 'index.html'] = b'<!doctype html><title>nginx on PrismOS</title><p>the native nginx answers</p>\n'
    files[www + 'docs/index.html'] = b'<!doctype html><title>docs</title><p>the docs folder\'s index</p>\n'
    files[www + 'docs/page.html'] = b'<!doctype html><title>page</title><p>a page of the docs</p>\n'
    files[www + 'app.js'] = b''.join(b'export function f%d(x) { return x * %d + "%s"; }\n' % (i, i, hashlib.sha256(b'%d' % i).hexdigest().encode()) for i in range(2000))
    files[www + 'words.txt'] = b''.join(b'line %d of a text that says much the same thing again and again\n' % i for i in range(4000))
    blob, block = [], b'prismos'
    while sum(map(len, blob)) < 2 << 20:
        block = hashlib.sha512(block).digest()
        blob.append(block)
    files[www + 'files/blob.bin'] = b''.join(blob)[:2 << 20]
    for name in ('agent1-cert.pem', 'agent1-key.pem', 'ca1-cert.pem'):
        files['check/keys/' + name] = (NODE / 'test/fixtures/keys' / name).read_bytes()
    # The guests' own site files, from the copies beside the worktree: never from the
    # repository, and this archive stays under out/.
    real = Path(os.environ.get('APP_COMPAT_INPUTS', ROOT.parent / 'app-compat-inputs')) / 'real'
    guests = {'lostintime': real / 'lostintime/etc/nginx/sites-available/lostintime'}
    releases = real / 'bricktag/opt/bricktag/releases'
    if releases.is_dir(): guests['bricktag'] = next(releases.iterdir()) / 'nginx.conf'
    for name, path in guests.items():
        if path.is_file(): files['guest/' + name] = path.read_bytes()
    return files


def helper(name, source):
    r = run(CC, '-static', '-O2', '-o', WORK / 'bin' / name, source)
    if r.returncode: sys.exit(f'build_nginx: {name}:\n{r.stderr[-3000:]}')


def add(binary, text, also=()):
    """The program in out/sdk-programs with its manifest (named as the program, by
    `cargo xtask sdk-add`), and more manifests for the same program file."""
    manifest = WORK / f'{binary}.manifest.toml'
    manifest.write_text(text, newline='\n')
    r = run('cargo', 'xtask', 'sdk-add', WORK / 'bin' / binary, manifest)
    if r.returncode: sys.exit(f'build_nginx: sdk-add {binary}:\n{r.stdout}{r.stderr}')
    for name, more in also:
        (OUT / 'sdk-programs' / f'{name}.manifest.toml').write_text(more, newline='\n')


RIGHTS = 'services = ["net", "store", "spawn"]\n'


def stage():
    files = conf_files()
    files['conf/nginx.conf'] = (ROOT / 'ports/nginx/conf/nginx.conf').read_bytes()
    pack('nginx-app.tar', files)
    check = conf_files()
    check.update(check_files())
    pack('nginx-check-app.tar', check)
    helper('nginx-check', ROOT / 'ports/nginx/check/nginx-check.c')
    helper('nginx-backend', ROOT / 'ports/nginx/check/backend.c')
    # The program file is nginx-native (the Linux layer's package has the name nginx);
    # a program that starts it finds it as /bin/nginx.
    shutil.copyfile(WORK / 'bin/nginx', WORK / 'bin/nginx-native')
    add('nginx-native',
        '# `run nginx-native`: nginx built for PrismOS (tools/build_nginx.py), master and workers,\n'
        '# on the configuration in its archive (ports/nginx/conf/nginx.conf).\n'
        '[program]\nname = "nginx-native"\nkind = "service"\nsingleton = true\nautostart = false\nmemory = "256M"\nnetwork = "dhcp"\n\n'
        f'[[component]]\nname = "nginx-native"\nbinary = "nginx-native"\napp = "nginx-app.tar"\n{RIGHTS}',
        also=[('bin-nginx', '# `nginx` started by a program (/bin/nginx): its caller\'s app folder and rights.\n'
                            f'[program]\nname = "bin-nginx"\n\n[[component]]\nname = "bin-nginx"\nbinary = "nginx-native"\n{RIGHTS}')])
    add('nginx-backend',
        '# The backend of `run nginx-check` (ports/nginx/check/backend.c).\n'
        f'[program]\nname = "nginx-backend"\nmemory = "64M"\nnetwork = "dhcp"\n\n[[component]]\nname = "nginx-backend"\nbinary = "nginx-backend"\n{RIGHTS}',
        also=[('bin-nginx-backend', '# The backend of `run nginx-check` as /bin/nginx-backend: its caller\'s app folder and rights.\n'
                                    f'[program]\nname = "bin-nginx-backend"\n\n[[component]]\nname = "bin-nginx-backend"\nbinary = "nginx-backend"\n{RIGHTS}')])
    add('nginx-check',
        '# `run nginx-check`: the native nginx with a backend behind it (ports/nginx/check/nginx-check.sh),\n'
        '# asked from the build PC by tools/test_nginx_native.py.\n'
        '[program]\nname = "nginx-check"\nkind = "service"\nsingleton = true\nautostart = false\nmemory = "512M"\nnetwork = "dhcp"\n\n'
        f'[[component]]\nname = "nginx-check"\nbinary = "nginx-check"\napp = "nginx-check-app.tar"\n{RIGHTS}')
    # The package `cargo xtask publish` carries: the server, its archive, and /bin/nginx.
    sys.path.insert(0, str(ROOT / 'tools'))
    import native_pkg
    programs = OUT / 'sdk-programs'
    native_pkg.stage('nginx-native', [programs / n for n in ('nginx-native', 'nginx-native.manifest.toml', 'bin-nginx.manifest.toml', 'nginx-app.tar')])
    print('build_nginx: staged nginx (`run nginx-native`) and its check (`run nginx-check`)', flush=True)


def sites(backend):
    """`python tools/build_nginx.py sites [ADDRESS]`: the two guests' sites behind the
    native nginx, for the trial (tools/trial_real_apps.py --native-nginx). Each is the
    guest's own site file with its root folder set to the archive's /app/www, and for
    bricktag the address of the workload with the game server (the Linux binary,
    real-bricktag) in place of 127.0.0.1:9090. The server listens on its own loopback
    only, so it is reached through that workload's port 80, where the Linux-layer nginx
    passes /ws, /api/status and /healthz on to it. Workloads site-lostintime and site-bricktag; their archives
    hold the guests' files and stay under out/. After the trial:
    `python tools/build_nginx.py sites clean` (a boot volume carries all of
    out/sdk-programs into the guest's memory)."""
    real = Path(os.environ.get('APP_COMPAT_INPUTS', ROOT.parent / 'app-compat-inputs')) / 'real'
    release = next((real / 'bricktag/opt/bricktag/releases').iterdir())
    plan = {
        'site-lostintime': (real / 'lostintime/etc/nginx/sites-available/lostintime', real / 'lostintime/var/www/lostintime', None, '768M'),
        'site-bricktag': (release / 'nginx.conf', release / 'web', backend, '256M'),
    }
    for name, (site, www, address, memory) in plan.items():
        text, changed = [], 0
        for line in site.read_text(encoding='utf-8').splitlines():
            new = re.sub(r'^(\s*root\s+)/[^;]*;', r'\1/app/www;', line)
            if address: new = new.replace('http://127.0.0.1:9090', f'http://{address}:80')
            changed += new != line
            text.append(new)
        files = conf_files()
        files['conf/site'] = ('\n'.join(text) + '\n').encode()
        files['conf/nginx.conf'] = (b'# The guest\'s site file (conf/site) in the smallest main file around it.\n'
                                    b'daemon off;\nmaster_process on;\nworker_processes 2;\nerror_log stderr notice;\npid nginx.pid;\n'
                                    b'events { worker_connections 256; }\n'
                                    b'http {\n    include /app/conf/mime.types;\n    default_type application/octet-stream;\n    access_log off;\n    sendfile on;\n    include /app/conf/site;\n}\n')
        count = 0
        for f in sorted(www.rglob('*')):
            if f.is_file() and f.name != '.trunk-lock':
                files['www/' + f.relative_to(www).as_posix()] = f.read_bytes()
                count += 1
        pack(f'{name}-app.tar', files)
        shutil.copyfile(WORK / 'bin/nginx', WORK / 'bin' / name)
        add(name, f'# The guest\'s site behind the native nginx, for the trial (tools/build_nginx.py sites).\n'
                  f'[program]\nname = "{name}"\nkind = "service"\nsingleton = true\nautostart = false\nmemory = "{memory}"\nnetwork = "dhcp"\n\n'
                  f'[[component]]\nname = "{name}"\nbinary = "{name}"\napp = "{name}-app.tar"\n{RIGHTS}')
        print(f'build_nginx: {name}: the guest\'s site file with {changed} of {len(text)} lines changed, {count} files', flush=True)


def main():
    if sys.argv[1:] == ['sites', 'clean']:
        # Every probe boot volume carries all of out/sdk-programs, and the ramdisk is the
        # guest's memory: 400 MiB of site left there starves the other tests' guests.
        for f in sorted((OUT / 'sdk-programs').glob('site-*')):
            f.unlink()
            print(f'build_nginx: removed {f.name}', flush=True)
        return
    if sys.argv[1:2] == ['sites']:
        return sites(sys.argv[2] if len(sys.argv) > 2 else '10.0.2.20')
    if sys.argv[1:] == ['clean']:
        shutil.rmtree(OBJ, ignore_errors=True)
        return
    generate()
    link(compile_all())
    stage()


if __name__ == '__main__':
    main()
