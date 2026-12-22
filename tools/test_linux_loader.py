"""Local snapshot QEMU acceptance: static binaries plus ELF interpreter and execve.

Run build_linux_loader_probe.py and cargo xtask build first. Never deploys or uploads.
"""
import os
import argparse
import re
from pathlib import Path

import dev_volume
import secrets
import shutil
import socket
import struct
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import tarfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
# PRISM_TEST_PORTS=n moves every host port this test listens on by n, so two checkouts can
# run it at the same time. PRISM_TEST_ACCEL=whpx runs the guest at the host's speed.
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
ACCEL = os.environ.get('PRISM_TEST_ACCEL', 'tcg')
SERIAL = 14655 + PORTS


# The quick stress cases, how long each runs (seconds), and the limits (ms) on linuxd's
# own wake-up latency (its 30 s summary, `wake-up latency in 30 s`) the case must keep:
# the pass criterion where end-to-end timing under emulation would measure CPU share.
STRESS_CASES = [
    # The browser live view: a WebSocket through the real nginx from a go2rtc-like source.
    # Its workload must get 10.0.2.16 or .17 (the forwarded addresses): so it runs in a boot
    # of its own, only when named (PRISM_TEST_STRESS=wssource; tools/regress_linux.sh does): in
    # the sequence one of it and sendrate got an address that is not forwarded.
    ('wssource', 40, {}),
    ('framepipe', 40, {'waker': 200, 'mailbox': 200, 'event': 200}),
    ('timers', 40, {'deadlines': 200}),
    ('mixed', 40, {'deadlines': 200}),
    ('busytimers', 20, {}),
    ('netready', 30, {}),
    ('sockpipe', 30, {}),
    ('epollchurn', 30, {}),
    ('sigparked', 20, {}),
    ('exitbusy', 20, {}),
    ('images', 60, {}),
    ('memcache', 30, {}),
    ('shmframes', 20, {}),
    # Twice: the second run checks the first one's shared memory went with it.
    ('memlife', 5, {}),
    ('memlife', 5, {}),
    # Timed-wait lateness and GIL hand-off latency under 50 busy threads (a figure, not a gate).
    ('gilwait', 30, {}),
    # Large responses over localhost TCP, nginx in front of uvicorn (the slow Frigate page).
    ('loopsend', 20, {}),
    # nginx's thread-pool completions: a write to an already readable eventfd under EPOLLET.
    ('notify', 10, {}),
    ('relay', 20, {}),
    # A server's download to the host (nginx sending a recording): MiB/s, a figure.
    ('sendrate', 30, {}),
    ('steal', 12, {}),
    ('futexstorm', 20, {}),
]
LOCALHOST_CASES = {'loopsend', 'sendrate', 'relay'}
# Known failures: reported with their figures, not fatal to the sequence (they hid every case
# after them). `timers` after `framepipe` leaves linuxd's deadlines late past 200 ms: the S2
# weakness (docs/proposals/2026-11-13-linuxd-waiting-core.md), queued behind the I/O work.
KNOWN_FAILURES = {'timers': 'S2: deadlines wait for the event thread on busy CPUs',
                  # Judged by the same deadlines: 352-937 ms late before the steal backoff
                  # (docs/frigate.md), 189-309 ms in the runs that merged it.
                  'mixed': 'S2: deadlines wait for the event thread on busy CPUs'}
# The stress cases in C (linux/stress-linux): what Python's interpreter lock hides.
STRESS_C_CASES = [('busy', 20), ('slowstore', 30), ('storerace', 30), ('storecalls', 10), ('sigwrite', 20), ('vfork', 10), ('statload', 20), ('execnomem', 10), ('storeraces', 20), ('childend', 30)]
LATENCY_LINE = re.compile(rb'wake-up latency in 30 s: run by the waker up to (\d+) ms, from a busy task.s mailbox up to (\d+) ms, through the event thread up to (\d+) ms; deadlines late up to (\d+) ms')


def check_latency(case, data, limits):
    """The worst of linuxd's latency summaries printed during the case, against its limits."""
    if not limits:
        return
    seen = [dict(zip(('waker', 'mailbox', 'event', 'deadlines'), map(int, m))) for m in LATENCY_LINE.findall(data)]
    assert seen, f'stress {case}: no linuxd latency summary during the case (run it longer than 30 s)'
    worst = {k: max(s[k] for s in seen) for k in seen[0]}
    over = {k: worst[k] for k, limit in limits.items() if worst[k] > limit}
    print(f'stress {case}: linuxd wake-up latency {worst} ms')
    assert not over, f'stress {case}: wake-ups waited longer than allowed: {over} ms (limits {limits})'
# tools/fixtures over HTTP for `store fetch` (the pin-check archives), on this PC.
FIXTURE_PORT = 18080 + PORTS
PIN_A = '333a074a17c27083a8971cfcbc665506c91a091525c1b8152bb2a278e0b076e2'  # pin-check-a.tar, what linux/pin-check pins
PIN_B = 'b123b1163a63bb76c6bd21bcfb2be0ceb7a92efc9da0b366d5cf056e491d858a'  # pin-check-b.tar, a swapped archive


def serve_fixtures():
    import functools
    import http.server
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(ROOT / 'tools/fixtures'))
    handler.log_message = lambda *a: None
    server = http.server.ThreadingHTTPServer(('127.0.0.1', FIXTURE_PORT), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()


STREAM_PORT = 15999  # (plus PRISM_TEST_PORTS: two checkouts' runs at once each have their own)
STREAM_MIB = int(os.environ.get('PRISM_STREAM_MIB', '24'))


def serve_stream(port):
    """Offset-stamped 4 KiB blocks for /stream.py (python-stream.py): the first half as
    fast as the guest takes them, the rest paced like a camera (about 1 MiB/s)."""
    table = bytes(range(256)) * 32

    def block(n):
        r = n % 256
        return struct.pack('<Q', n * 4096) + (table[r:] + table[:r])[:4088]

    def one(conn):
        with conn:
            total = struct.unpack('<Q', conn.recv(8, socket.MSG_WAITALL))[0]
            if total >> 62 == 1:
                # A camera (stress case camlike): 1,400-byte pieces at a steady rate of so
                # many bytes a second, until the reader closes.
                rate, sent, start = total & 0xffff_ffff, 0, time.monotonic()
                try:
                    while True:
                        conn.sendall(b'c' * 1400)
                        sent += 1400
                        ahead = sent / rate - (time.monotonic() - start)
                        if ahead > 0:
                            time.sleep(ahead)
                except OSError:
                    pass
                return
            if total >> 63:
                # Paced messages (stress case netready): 64 bytes every 100 ms.
                try:
                    for _ in range(total & ((1 << 63) - 1)):
                        conn.sendall(b'p' * 64)
                        time.sleep(0.1)
                except OSError:
                    pass
                return
            # Keep-alives from the reader: drained and dropped, until the reader closes.
            drained = threading.Thread(target=lambda: [None for _ in iter(lambda: conn.recv(4096), b'')], daemon=True)
            drained.start()
            blocks = total // 4096
            for n in range(blocks):
                conn.sendall(block(n))
                if n >= blocks // 2 and n % 16 == 15:
                    time.sleep(0.06)
            # A FIN, then wait for the reader's: closing with keep-alives unread would
            # send a reset, which discards whatever is still on its way.
            conn.shutdown(socket.SHUT_WR)
            drained.join(120)

    def accept():
        with socket.create_server(('127.0.0.1', port)) as server:
            while True:
                conn, _ = server.accept()
                threading.Thread(target=one, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


SLOW_PORT = 18190 + PORTS
SLOW_BYTES = 4 << 20


def serve_slow_reader(port):
    """A reader that takes its first megabyte slowly, so the sender's buffer fills
    (sendfile's blocking and non-blocking cases). Answers `ok` when all SLOW_BYTES came
    and match the pattern the guest sends, `no` otherwise."""
    import hashlib
    want = hashlib.sha256(bytes(range(256)) * (SLOW_BYTES // 256)).digest()

    def one(conn):
        with conn:
            digest, got = hashlib.sha256(), 0
            while got < SLOW_BYTES:
                chunk = conn.recv(16384 if got < (1 << 20) else 1 << 20)
                if not chunk:
                    break
                digest.update(chunk)
                got += len(chunk)
                if got < (1 << 20):
                    time.sleep(0.01)
            conn.sendall(b'ok' if got == SLOW_BYTES and digest.digest() == want else b'no')

    def accept():
        with socket.create_server(('127.0.0.1', port)) as server:
            while True:
                conn, _ = server.accept()
                threading.Thread(target=one, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


def bench_script(name, lines):
    """Console commands that write a Python script to python-probe's /bench mount. The
    console drops backslashes and a command gets about 128 bytes of arguments, so the file
    is one line, exec('...') with `|` for a new line and `~` for a tab, written in pieces
    of 60 characters (`store append` adds exactly what follows it; the console trims spaces
    at both ends of a line, so no piece starts or ends with one). `lines` may hold neither single quotes, backslashes, `|` nor `~` of their own."""
    code = '|'.join(lines)
    assert "'" not in code and chr(92) not in code
    text = "exec('" + code + "'.replace('|',chr(10)).replace('~',chr(9)))"
    out, at = [], 0
    while at < len(text):
        cut = min(at + 60, len(text))
        while cut < len(text) and (text[cut] == ' ' or text[cut - 1] == ' '):
            cut += 1
        out.append((f"store {'put' if not out else 'append'} /var/python-probe/bench/{name} {text[at:cut]}", f' bytes to /var/python-probe/bench/{name}'.encode()))
        at = cut
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--python', action='store_true', help='also require the unmodified CPython probe')
    parser.add_argument('--native', action='store_true', help='also require Frigate native image/config dependencies')
    parser.add_argument('--inference', action='store_true', help='also require the upstream CPU detector and model')
    parser.add_argument('--frigate', action='store_true', help='require the complete upstream Frigate application')
    parser.add_argument('--serve', action='store_true', help='start the complete Frigate service and require its HTTP API')
    parser.add_argument('--live', action='store_true', help='start the seeded operator configuration against the LAN cameras and require frames, streams and recordings')
    parser.add_argument('--keep', type=int, default=0, help='keep QEMU running this many seconds after the cases (browser checks)')
    parser.add_argument('--smp', default='2')
    parser.add_argument('--sqlite', action='store_true', help='require SQLite WAL on a persistent service-account mount')
    parser.add_argument('--share', action='store_true', help='require the cloud store share (SMB2/3 over the LAN) to list, read and take scratch writes')
    parser.add_argument('--share-bench', action='store_true', help='benchmark share reads and writes through sharefsd against tools/smb_server.py on the host (port 14450)')
    parser.add_argument('--share-bench-lan', action='store_true', help='benchmark the cloud store share (PRISM_SHARE_CREDENTIALS names its user); writes only in prismos-scratch/')
    parser.add_argument('--share-media', action='store_true', help="Frigate's media layout on a share against tools/smb_server.py: folders, the spool->share copy, statfs, 5-writer throughput and a server outage (tools/fixtures/python-share-media.py)")
    parser.add_argument('--production', action='store_true', help='boot the production Frigate volume (cargo xtask probe-boot --frigate-production): no test programs or check workloads in it; prism-frigate is the launcher on its pinned archive')
    parser.add_argument('--shares-strict', action='store_true', help='declared shares only (the host turns legacy share:// mounts off): a legacy mount is refused, a declared one works, against tools/smb_server.py')
    parser.add_argument('--share-media-lan', action='store_true', help='the cloud store as Frigate uses it (PRISM_SHARE_CREDENTIALS): makes prismos-frigate/, writes, reads back and deletes a probe file, prints its statfs; lists the top level before and after')
    parser.add_argument('--share-no-credentials', action='store_true', help="Frigate's share layout on a node without the share's credentials: the test server takes only a named user and the node gets none")
    parser.add_argument('--share-user', action='store_true', help='with --share-bench: the server takes only a named user, whose password sharefsd gets from the host (fw_cfg)')
    parser.add_argument('--only', help='run only cases whose command contains this text (diagnostics)')
    parser.add_argument('--forkstorm', type=int, default=0, help='only the fork storm: 8 busybox shells each forking and exec\'ing `cat /proc/uptime` this many times at once, the console probed every 10 s (VM 126 hung within ~10 s at 30000)')
    parser.add_argument('--bench-io', dest='bench_io', help='only the I/O benchmark (tools/bench_io.py): SECONDS[:case,case]')
    parser.add_argument('--sqlite-bench', dest='sqlite_bench', help='only the SQLite benchmark, native (user/sqlite-bench) then POSIX (the same build under linuxd): SECONDS[:case,case]')
    parser.add_argument('--isolation', action='store_true', help='only the roadmap 4g isolation cases between Linux programs (one linuxd instance each)')
    parser.add_argument('--reply-race', dest='reply_race', action='store_true', help="only review 3's H1: a sibling thread rewrites a thread's IPC page while linuxd's register replies are applied; the node must not panic")
    parser.add_argument('--declared', action='store_true', help="only N12's cases: with the host's opt/prism/linux-declared = 1 a Linux program reaches the network and the store only as its manifest declares")
    parser.add_argument('--stress', action='store_true', help='only the quick stress cases (tools/fixtures/python-stress.py): what the Frigate soaks showed, in seconds each')
    options = parser.parse_args()
    options.python |= options.stress or options.isolation or options.declared or options.reply_race
    options.frigate |= options.serve or options.live
    options.native |= options.inference or options.frigate
    options.python |= options.native or options.sqlite or options.share_bench or options.share_bench_lan or options.share_media or options.shares_strict or options.share_media_lan or options.share_no_credentials or bool(options.sqlite_bench)
    share_server = None
    if options.share_bench or options.share_media or options.shares_strict or options.share_no_credentials:
        import sys
        sys.path.insert(0, str(ROOT / 'tools'))
        import smb_server
        bench_root = OUT / 'share-bench-root'
        shutil.rmtree(bench_root, ignore_errors=True)
        (bench_root / 'prismos-scratch').mkdir(parents=True)
        (bench_root / 'sample').mkdir()
        (bench_root / 'sample/hello.txt').write_bytes(b''.join(b'sample line %d of the share fixture' % i + bytes([10]) for i in range(100)))
        # With --share-user the server takes only a named user, whose password reaches
        # sharefsd from the host (fw_cfg), never from the manifest.
        user, password = ('prismos', secrets.token_urlsafe(18)) if options.share_user or options.share_no_credentials else ('', '')
        if options.share_no_credentials:
            os.environ.pop('PRISM_SHARE_CREDENTIALS', None)
        elif user:
            credentials = OUT / 'share-bench-credentials.txt'
            credentials.write_text(f'10.0.2.2:14450/bench {user} {password}\n')
            os.environ['PRISM_SHARE_CREDENTIALS'] = str(credentials)
        share_server = smb_server.Server(bench_root, 'bench', user, password)
        share_server.start('127.0.0.1', 14450)
        smb_server.serve_baseline('127.0.0.1', 14451)
    options.native |= options.production
    probe_directory = 'frigate-production' if options.production else 'frigate-probe' if options.frigate else 'native-probe'
    with tarfile.open(OUT / (probe_directory + '/initrd.tar' if options.native else 'linux-probe/initrd.tar' if dev_volume.args(OUT) else 'initrd.tar')) as archive:
        names = set(archive.getnames())
    if options.production:
        # Audit F5: nothing that tests or probes, and Frigate through its launcher.
        test_programs = {'gate-probe', 'vlan-probe', 'sqlite-bench', 'gpu-buffer-probe', 'python-probe', 'loader-linux', 'hello-linux', 'frigate-check'}
        assert not test_programs & names, f'test programs in the production volume: {sorted(test_programs & names)}'
        assert not [n for n in names if n.endswith('-check.manifest.toml')], 'check workloads in the production volume'
        with tarfile.open(OUT / probe_directory / 'initrd.tar') as archive:
            manifest = archive.extractfile('prism-frigate.manifest.toml').read().decode()
        assert 'args = "-B /prism-frigate.py"' in manifest and 'app-probe' not in manifest.split('[program]', 1)[1], manifest
        assert 'rootfs_digest = "' in manifest, 'prism-frigate is not pinned to its archive'
        print('production volume: no test programs or check workloads; prism-frigate runs the launcher, pinned OK', flush=True)
    else:
        assert 'loader-linux' in names and 'loader-linux-rootfs.tar' in names
    if options.python: assert 'python-probe' in names and 'python-probe-rootfs.tar' in names
    assert not {'frigate', 'frigate.manifest.toml', 'frigate-rootfs.tar'} & names, 'optional Frigate leaked into boot image'
    varsfile = OUT / 'ovmf-vars-loader.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '16384' if options.frigate else '4096' if options.native else '1024', '-smp', options.smp, *(['-accel', 'whpx'] if ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0' + (f',guestfwd=tcp:10.0.2.100:80-tcp:127.0.0.1:{17790 + PORTS}' if options.declared else '') + ''.join(f',hostfwd=tcp:127.0.0.1:{host}-{guest}:{port}' for guest, base in (('10.0.2.16', 15000 + PORTS), ('10.0.2.17', 16000 + PORTS)) for host, port in ((base, 5000), (base + 3971, 8971), (base + 1984, 1984))),
            '-device', os.environ.get('PRISM_TEST_NIC', 'virtio-net-pci') + ',netdev=net0', '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot']
    # PRISM_TEST_QEMU_ARGS: extra QEMU arguments (diagnostics: `-d cpu_reset,guest_errors -D
    # out/qemu-debug.log -no-shutdown` records the CPU state when the guest resets).
    args += os.environ.get('PRISM_TEST_QEMU_ARGS', '').split()
    # PRISM_SHARE_CREDENTIALS: a file of `server/share user password` lines handed to
    # sharefsd through fw_cfg (kept outside the repository, e.g. for --share against the
    # cloud store).
    # Every Linux program runs in a linuxd instance of its own (the default since the
    # 2026-11-21 design note); PRISM_LINUX_INSTANCE=0: the host's fallback, the node-wide
    # linuxd (fw_cfg opt/prism/linux-instance=0).
    if os.environ.get('PRISM_LINUX_INSTANCE') == '0':
        args += ['-fw_cfg', 'name=opt/prism/linux-instance,string=0']
    # N12: Linux programs get the network and the store only as declared (--declared, or
    # PRISM_LINUX_DECLARED=1 for any mode: what the other cases need declared).
    # (PRISM_LINUX_DECLARED=0 or 1 sets it either way; unset, the build's default.)
    # (Declared-only is the default; PRISM_LINUX_DECLARED=0 is the host's fallback, =1 says
    # the default explicitly.)
    declared_off = os.environ.get('PRISM_LINUX_DECLARED') == '0'
    if declared_off:
        args += ['-fw_cfg', 'name=opt/prism/linux-declared,string=0']
    elif os.environ.get('PRISM_LINUX_DECLARED') == '1':
        args += ['-fw_cfg', 'name=opt/prism/linux-declared,string=1']
    # What a declared program connects to (10.0.2.100:80 in the guest): connections counted.
    declared_hits = []
    if options.declared:
        import threading as _threading
        listener = socket.create_server(('127.0.0.1', 17790 + PORTS))
        def accept_declared():
            while True:
                c, _ = listener.accept()
                declared_hits.append(c.recv(64))
                c.close()
        _threading.Thread(target=accept_declared, daemon=True).start()
    # Legacy share:// mounts are off unless the host turns them on: the modes that test
    # them (their manifests mount share://server/share) do; --shares-strict says 0.
    if options.shares_strict:
        args += ['-fw_cfg', 'name=opt/prism/shares-legacy,string=0']
    elif options.share or options.share_media or options.share_bench or options.share_bench_lan or options.share_media_lan or options.share_no_credentials:
        args += ['-fw_cfg', 'name=opt/prism/shares-legacy,string=1']
    if os.environ.get('PRISM_SHARE_CREDENTIALS'):
        args += ['-fw_cfg', f'name=opt/prism/share-credentials,file={os.environ["PRISM_SHARE_CREDENTIALS"]}']
    if options.native:
        args += ['-drive', f'if=none,id=probe-boot,format=raw,snapshot=on,file={OUT / probe_directory / "boot.fat"}',
                 '-device', 'ide-hd,drive=probe-boot,bootindex=0']
    else:
        # The Python probe is in no ramdisk: the plain image boots from the volume that
        # holds it beside the ramdisk (dev_volume.py).
        args += dev_volume.args(OUT)
    with open(OUT / 'linux-loader-serial.log', 'wb') as log, open(OUT / 'linux-loader-qemu.log', 'wb') as errors:
        process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors,
                                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        serial = None
        try:
            deadline = time.monotonic() + 30
            while serial is None:
                try:
                    serial = socket.create_connection(('127.0.0.1', SERIAL), 1)
                    serial.settimeout(.2)
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline: raise
                    time.sleep(.1)

            def until(marker, timeout=30):
                data = b''
                failure_deadline = None
                failure_started = None
                deadline = time.monotonic() + timeout
                while marker not in data and time.monotonic() < deadline:
                    try:
                        chunk = serial.recv(65536)
                        if not chunk: raise RuntimeError('QEMU serial closed')
                        data += chunk
                        log.write(chunk); log.flush()
                        if failure_started is None and b'Traceback (most recent call last):' in data:
                            failure_started = time.monotonic()
                        if failure_started is not None:
                            # Multiple workers can interleave a slow traceback with logs.
                            # Drain until quiet, with a bound for a continuously noisy app.
                            failure_deadline = min(time.monotonic() + 2, failure_started + 20)
                    except socket.timeout:
                        pass
                    if failure_deadline is not None and time.monotonic() >= failure_deadline:
                        raise AssertionError(data.decode(errors='replace')[-5000:])
                if marker not in data and os.environ.get('PRISM_TEST_HANG_PROFILE'):
                    # A case that never finished: where the CPUs are (the kernel's profiler)
                    # and what runs, before QEMU goes (diagnostics for a hung linuxd).
                    for line, wait in ((b'top prof start', 10), (b'top prof stop', 15), (b'ps', 5)):
                        serial.sendall(line + bytes([13]))
                        end = time.monotonic() + wait
                        while time.monotonic() < end:
                            try:
                                chunk = serial.recv(65536)
                                if chunk:
                                    log.write(chunk); log.flush()
                            except socket.timeout:
                                pass
                assert marker in data, data.decode(errors='replace')[-5000:]
                return data

            boot = until(b'prism> ', 300 if options.frigate else 60)
            if os.environ.get('PRISM_LINUX_INSTANCE') == '0':
                # The fallback's node-wide linuxd holds no capability it could act as
                # another owner with (design note 2026-11-21-linuxd-instances-default).
                said = boot if b'linuxd: node-wide, ' in boot else until(b'linuxd: node-wide, ', 60)
                if not re.search(rb'linuxd: node-wide, [^\n]*\n', said):
                    said += until(b'\n', 5)
                assert b'linuxd: node-wide, with no store, fabric or sharefsd capability of its own' in said, said.decode(errors='replace')[-1000:]
                print('linuxd: the node-wide linuxd holds no store, fabric or sharefsd capability OK', flush=True)
            if options.production:
                # The volume boots; its test programs are not there; prism-frigate's manifest
                # is valid (procd places it, and refuses: no node here has the GPU it needs).
                cases_production = [
                    ('run gpu-buffer-probe', b'is in the dev-probes package, not installed on this node'),
                    ('run prism-frigate', b'procd: workload prism-frigate: '),
                    ('ps', b'prism> '),
                ]
            cases = [
                # Anonymous memory (kernel zero-fill at 4 KiB): one frame per page when
                # threads on several CPUs touch the same untouched pages at once.
                ('run hello --anon', b'anon: OK'),
                # Capability slots: an ordinary process's far destination slot is refused,
                # its table ends at the default (CAP_SLOTS_DEFAULT).
                ('run hello --capslots', b'capslots: OK'),
                # A supervisor's registers: non-canonical or kernel-half rip, rsp and FS base
                # end the thread (the kernel used to panic); good ones resume it.
                ('run hello --foreign-regs', b'foreign-regs: OK'),
                # One pending kernel timer per notification (earliest deadline, bits merged).
                ('run hello --timers', b'timers: OK'),
                # Kernel memory a process causes is its budget's (D4): each class charged and
                # given back; a workload creates no process (no SPAWN); a workload at its
                # budget fails alone and the node carries on.
                ('run hello --kernel-budget', b'kernel-budget: OK'),
                # Review 3, M7 and L14: sendfile to a slow TCP reader delivers everything, 64
                # KiB a call; a write-only descriptor is EBADF.
                ('run python-probe -S -B /sendfile.py', b'sendfile: 4194304 bytes to a slow reader, 4194304 arrived OK'),
                ('run spawn-thief', b'spawn: refused (NoRights)'),
                ('run ro-frames', b'ro-frames: OK'),
                # Review 4, M6: with a quota of 1 MiB, writes "at 0" through a handle opened
                # to append stop at the quota (the account is there once it has run).
                ('user limit ro-frames store 1', b'store 1 MiB'),
                ('run ro-frames', b'an append stopped at its quota'),
                ('user limit ro-frames store 0', b'store 0 MiB'),
                # Review 4, H3: the node's sockets are reached by the caller that made them.
                # (The other program is pkgd, asked to fetch from an address nothing answers on.)
                ('run net-owner', b'net-owner: watching'),
                ('pkg repo 10.0.2.99:9', b'prism> '),
                ('pkg install net-owner-nothing', b'net-owner: OK'),
                # W^X across two mappings of one frame (the cache of executable ranges, e193da6).
                ('run wx-cache', b'wx-cache: OK'),
                # The mapping-address cursor wraps before the heap and steps past what is
                # still mapped (netd ran into its heap after 5 days on VM 136).
                ('run hello --va-wrap', b'va-wrap: OK'),
                ('run hello --heap-partial', b'heap-partial: OK'),
                ('run watch-evict', b'watch-evict: OK'),
                ('stop watch-evict', b'prism> '),
                ('stop spawn-thief', b'prism> '),
                ('run exhaust-thief', b'then OutOfMemory'),
                ('stop exhaust-thief', b'prism> '),
                ('run hello after-exhaust', b'hello v2'),
                # Syscall buffers read while another thread unmaps them, and page counts
                # whose byte size wraps: errors, never a kernel fault (K2, K4).
                ('run hello --usercopy-race', b'usercopy-race: OK'),
                # ProcExport into and ProcImport from a program's buffer (a move's path).
                ('run hello --export-import', b'export-import: OK'),
                # Part of a frame as a capability of its own (procd hands linuxd a rootfs's
                # pages of the ramdisk this way, not the whole ramdisk): nothing outside maps.
                ('run hello --frame-sub', b'frame-sub: OK'),
                # Views of views and budgets of budgets do not chain without bound (K5).
                ('run hello --chains', b'chains: OK'),
                # Only the boot image's ui/ entries (`ramdisk = ["ui/"]`, as webd has them).
                ('run ramdisk-view', b'ramdisk-view: OK'),
                ('run gpu-buffer-probe', b'gpu: broker isolation OK (no GPU; hardware transfers untested)'),
                # A gpu-buffer permit (BIND only, for its own principal): naming others and
                # the device's requests get nothing.
                ('policy allow use service:gpu-buffer to svc:gpu-thief', b'rule added'),
                ('run gpu-thief', b'gpu-steal: OK'),
                ('stop gpu-thief', b'prism> '),
                # The console's input is its own: a program reaching it through the fabric
                # may write, not read what is typed.
                ('run console-thief', b'console-steal: OK'),
                # Only a login service runs a program as someone it names: a program
                # started at the console asking for the system gets the console.
                ('run run-as-thief', b'run-as: OK'),
                # The kernel's diagnostics: the console's programs have them, a workload not.
                ('run hello --diag', b'diag: OK diagnostics allowed'),
                ('run diag-thief', b'diag: OK diagnostics refused'),
                ('stop diag-thief', b'prism> '),
                # Two services given in one slot (pkgd and share at ARG4): refused.
                ('run slot-clash', b'in the same slot'),
                ('run hello-linux', b'hello from a static musl binary'),
                # `trace = true` from a workload's manifest: not traced (the console's).
                ('run trace-thief', b'not traced'),
                ('stop trace-thief', b'prism> '),
                ('run loader-linux', b'loader-linux: execve OK'),
            ]
            if not (options.share or options.share_media or options.share_bench or options.share_bench_lan or options.share_media_lan or options.share_no_credentials or options.shares_strict):
                # Legacy share:// mounts are off unless the host turns them on: a manifest
                # mounting share://server/share does not start.
                cases.append(('run share-check', b'legacy mount '))
            # Futex waits on unmapped memory (tools/build_linux_rust.py; the kernel must
            # answer EFAULT, never fault itself).
            if 'futex-fault' in names:
                cases.append(('run futex-fault', b'futex-fault: OK'))
            # madvise: DONTNEED zeroes private memory, unknown advice is EINVAL.
            if 'madvise-check' in names:
                cases.append(('run madvise-check', b'madvise-check: OK'))
            # A signal between any two instructions: flags and registers come back as they
            # were (Go's preemption signal; rflags once did not, and Go heaps went bad).
            if 'signal-async' in names:
                cases.append(('run signal-async', b'signal-async: OK'))
            if options.live:
                # The live cameras take minutes to connect and record under TCG.
                cases.append(('run frigate-live-check', b'frigate-app: live cameras, streams and recordings '))
            elif options.frigate:
                cases.append(('run frigate-serve-check', b'frigate-app: upstream service HTTP API OK') if options.serve else
                             ('run frigate-check', b'Your config file is valid.'))
            if options.share:
                cases.append(('run share-check', b'python-probe: SMB share list, read and scratch write OK'))
            if options.share_bench_lan:
                cases.append(('run share-bench-lan', b'python-probe: SMB share benchmark OK'))
            if options.share_media:
                cases.append(('run share-media-check', b'python-probe: share media check OK'))
                cases.append(('run share-media-write', b'python-probe: share media write OK'))
                cases.append(('run share-media-outage', b'python-probe: share media outage OK'))
                # Share handles are their principal's (sharefsd keys trees and handles by the
                # badge procd mints): another principal naming them gets EBADF.
                cases.append(('run share-holder', b'share-hold: '))
                cases.append(('run share-thief --share-steal {held} 10.0.2.2:14450/bench', b'share-steal: '))
                cases.append(('stop share-holder', b'share-holder: stopping'))
                # Declared shares (share define, [[component.share]], use share:<name>):
                # records on the test share, then a service refused without the policy rule,
                # allowed with it, held to its record's folder and mode; a write to a
                # read-only record refused at start, a mount outside the record's folders
                # too; Frigate's media layout through a declared share.
                cases += [
                    ('share define bench-ro //10.0.2.2:14450/bench folder sample', b'bench-ro: //'),
                    ('share define bench-rw //10.0.2.2:14450/bench folder prismos-scratch rw', b'bench-rw: //'),
                    ('share define bench-frigate //10.0.2.2:14450/bench folder prismos-frigate rw', b'bench-frigate: //'),
                    ('share shares', b'legacy share:// mounts: allowed'),
                    # A record's tags never include share:<name> (casd: "shared with <name>").
                    ('store stat /etc/shares/bench-ro', b'share-record:bench-ro'),
                    ('run share-probe-ro', b'workload share-probe-ro: not allowed'),
                    ('stop share-probe-ro', b'share-probe-ro: stopping'),
                    ('policy allow use share:bench-ro to svc:share-probe-ro', b'rule added'),
                    ('run share-probe-ro', b'share-probe: ro '),
                    ('stop share-probe-ro', b'share-probe-ro: stopping'),
                    ('run share-probe-rw', b'workload share-probe-rw: not allowed'),
                    ('stop share-probe-rw', b'share-probe-rw: stopping'),
                    ('policy allow use share:bench-rw to svc:share-probe-rw', b'rule added'),
                    ('run share-probe-rw', b'share-probe: rw '),
                    ('stop share-probe-rw', b'share-probe-rw: stopping'),
                    ('run share-probe-bad', b'which is read-only'),
                    ('stop share-probe-bad', b'share-probe-bad: stopping'),
                    ('run share-mount-outside', b'workload share-mount-outside: not allowed'),
                    ('stop share-mount-outside', b'share-mount-outside: stopping'),
                    ('policy allow use share:bench-rw to svc:share-mount-outside', b'rule added'),
                    ('run share-mount-outside', b"outside share bench-rw's folders"),
                    ('stop share-mount-outside', b'share-mount-outside: stopping'),
                    ('run share-media-declared', b'python-probe: share media check OK'),
                ]
            if options.shares_strict:
                # The host turned legacy share:// mounts off (opt/prism/shares-legacy=0).
                cases = [
                    ('share define bench-frigate //10.0.2.2:14450/bench folder prismos-frigate rw', b'bench-frigate: //'),
                    ('share shares', b'legacy share:// mounts: refused'),
                    ('run share-media-check', b'legacy mount /media/frigate/recordings=share://'),
                    ('run share-media-declared', b'python-probe: share media check OK'),
                ]
            if options.share_no_credentials:
                cases.append(('run share-media-nocreds', b'python-probe: share media no credentials OK'))
            if options.share_media_lan:
                cases.append(('run share-list-lan', b'python-probe: share media list OK'))
                cases.append(('run share-media-lan', b'python-probe: share media lan OK'))
                cases.append(('run share-list-lan', b'python-probe: share media list OK'))
            if options.share_bench:
                cases.append(('run share-local-check', b'python-probe: SMB share list, read and scratch write OK'))
                cases.append(('run share-bench', b'python-probe: SMB share benchmark OK'))
            if options.sqlite:
                cases.append(('run sqlite-check', b'python-probe: SQLite WAL connections, threads, fork and integrity OK'))
                cases.append(('stop sqlite-check', b'sqlite-check: stopping'))
            if options.bench_io:
                seconds, _, which = options.bench_io.partition(':')
                cases = [(f'run python-probe -S -B /bench-io.py /bench {seconds} {which}'.rstrip(), b'bench-io: done')]
            elif options.sqlite_bench:
                # The same SQLite and bench.c three ways: native on the store (exclusive
                # locking, which its VFS needs for WAL), then under linuxd with exclusive
                # locking (like for like) and with normal locking (what Frigate runs).
                seconds, _, which = options.sqlite_bench.partition(':')
                which = which or 'all'
                # A short POSIX run first: the store seeds the boot image's files (tens of
                # MB) just after boot, which would land in the first measured case.
                cases = [('run python-probe -S -B /sqlite-bench.py /bench 1 commit_wal exclusive', b'sqlite-bench: done'),
                         (f'run sqlite-bench /var/sqlite-bench {seconds} {which}', b'sqlite-bench: done'),
                         (f'run python-probe -S -B /sqlite-bench.py /bench {seconds} {which} exclusive', b'sqlite-bench: done'),
                         (f'run python-probe -S -B /sqlite-bench.py /bench {seconds} {which} normal', b'sqlite-bench: done'),
                         (f'run sqlite-bench /var/sqlite-bench {seconds} {which} nosync', b'sqlite-bench: done')]
            elif options.reply_race:
                # The program may die (its own registers made wrong); the node must answer
                # after it.
                cases = [('run python-probe -S -B /reply-race.py 15', b'reply-race: a sibling thread'),
                         ('sleep 18', b'prism> '),
                         ('ps', b'PROGRAM')]
            elif options.declared:
                # N12 (docs/proposals/2026-11-28-linux-declared-access.md), the host's
                # linux-declared = 1: no `net`, no connecting out; `net`, it connects; a store
                # mount, it reads and writes there. An instance without store use holds no
                # store capability (linuxd says so as it starts; the fallback has no instance).
                # With PRISM_LINUX_DECLARED=0 (the fallback) every program connects out and
                # holds the store, as before.
                cases = [('run declared-none', b'declared: connect OK' if declared_off else b'declared: connect refused'),
                         ('stop declared-none', b'declared-none: stopping'),
                         ('run declared-net', b'declared: connect OK'),
                         ('stop declared-net', b'declared-net: stopping'),
                         ('run declared-store', b'declared: store OK'),
                         ('stop declared-store', b'declared-store: stopping')]
            elif options.isolation:
                # Roadmap 4g (ADR-018): programs of different principals, one instance each.
                # The beat program must not notice the others: the outsider's kill(-1), a
                # program eating its budget, or a busy program's instance being stopped.
                # Second, what a program's own output costs it and the beat (eighty lines at
                # the console: 5.6 s when the console service scrolled the framebuffer in its
                # server loop, at the services' priority).
                # What linuxd says when a program's budget is used up: its own line where it
                # populates the memory itself, the fault's line (the program gets SIGBUS)
                # in a build with anonymous-object memory (PRISM_ANON_MEM=1, as line
                # "oom-check" of --python has it).
                oom = b'out of memory (anonymous page)' if os.environ.get('PRISM_ANON_MEM') == '1' else b'linuxd: out of memory populating'
                cases = [('run isolation-beat', b'python-probe: isolation beat started'),
                         ('run python-probe -S -B /isolation.py console', b'python-probe: console lines OK'),
                         ('run isolation-load', b'python-probe: isolation load up'),
                         ('run python-probe -S -B /isolation.py outsider', b'python-probe: isolation outsider OK'),
                         # Its instance runs out of its principal's budget, not the node's
                         # (linuxd then faults the program, as Linux's OOM killer would end it).
                         ('run isolation-hog', oom),
                         ('stop isolation-hog', b'isolation-hog: stopping'),
                         # A program holding its budget full: the console's `stop` loads from
                         # the node's memory, not that budget, in both modes.
                         ('run isolation-hold', b'python-probe: isolation hold full'),
                         ('stop isolation-hold', b'isolation-hold: stopping'),
                         # ADR-018 step 3: a budget the manifest declares (`memory = "192M"`)
                         # is the instance's: it runs out there alone. One no node can cover
                         # is refused at start, in the audit trail.
                         ('run isolation-budget', oom),
                         ('stop isolation-budget', b'isolation-budget: stopping'),
                         ('run isolation-toobig', b'memory budget refused'),
                         ('stop isolation-toobig', b'isolation-toobig: stopping'),
                         ('user audit 5 isolation-toobig', b'the node has'),
                         ('stop isolation-load', b'isolation-load: stopping'),
                         ('ps', b'python-probe: isolation beat OK'),
                         # ADR-018 step 1 under the node-wide linuxd (one pid space): a program
                         # of another principal (the shell's) may not signal or regroup a
                         # service's processes (EPERM; kill(-1) skips them), and the service
                         # still signals its own. `{target}` is the pid and group it printed.
                         ('run signal-target', b'signal-isolation: target pid '),
                         ('run signal-isolation attack {target}', b'signal-isolation: attack '),
                         ('#wait signal-target', b'signal-isolation: target '),
                         ('stop signal-target', b'signal-target: stopping'),
                         # Pinned to a node (`run <singleton> @node`, no workload): still its
                         # service principal, never the caller's (it was the caller's).
                         ('run signal-target @{node}', b'signal-isolation: target pid '),
                         ('run signal-isolation attack {target}', b'signal-isolation: attack '),
                         ('#wait signal-target', b'signal-isolation: target '),
                         # Stopped while it waits with a child: procd ends the tree (the
                         # kernel's ProcDestroy, not a Linux kill from the machine's principal).
                         ('run signal-target', b'signal-isolation: target pid '),
                         ('stop signal-target', b'signal-target killed'),
                         ('run signal-isolation gone {tree}', b'signal-isolation: gone ')]
            elif options.stress:
                # (The fixture is told the port: its last argument.)
                serve_stream(STREAM_PORT + PORTS)
                # The prompt can come before pkgd has put the ramdisk's programs in the store:
                # a first `run` then finds no python-probe ("run: TooShort"), as a lone
                # PRISM_TEST_STRESS=exitbusy,images did each time here.
                if b'pkgd: install manifest full: ' not in boot:
                    until(b'pkgd: install manifest full: ', 120)
                # PRISM_TEST_STRESS=a,b: only these cases, in the suite's order (a sequence's
                # effect on a later case, without the rest).
                chosen = [c for c in os.environ.get('PRISM_TEST_STRESS', '').split(',') if c]
                # Cases that listen on localhost run in a workload with a network of its own
                # (loopback-check-a: `run` takes the arguments for this run).
                cases = [(f'run {"loopback-check-a" if case in LOCALHOST_CASES else "python-probe"} -S -B /stress.py {case} {seconds} {STREAM_PORT + PORTS}', f'python-probe: stress {case} OK'.encode())
                         if case != 'wssource' else ('run ws-proxy-check', b'python-probe: stress wssource OK')
                         for case, seconds, _ in STRESS_CASES if (not chosen and case != 'wssource') or case in chosen]
                # camlike (a steady camera-like load, for CPU comparisons with
                # PRISM_TEST_PROF): only when asked for by name.
                if 'camlike' in chosen:
                    cases.append((f'run python-probe -S -B /stress.py camlike {os.environ.get("PRISM_CAMLIKE_SECONDS", "45")} {STREAM_PORT + PORTS}', b'python-probe: stress camlike OK'))
                # ws-proxy-check (nginx and the source) keeps nginx running: stop it after.
                for i in [i for i, (c, _) in enumerate(cases) if c == 'run ws-proxy-check'][::-1]:
                    cases.insert(i + 1, ('stop ws-proxy-check', b'ws-proxy-check: stopping'))
                # procd starts a workload again when it ends: stop it before the next case.
                for i in [i for i, (c, _) in enumerate(cases) if c.startswith('run loopback-check-a')][::-1]:
                    cases.insert(i + 1, ('stop loopback-check-a', b'loopback-check-a: stopping'))
                cases += [(f'run stress-linux {case} {seconds}', f'stress-linux: {case} OK'.encode())
                          for case, seconds in STRESS_C_CASES if not chosen or case in chosen]
            elif options.python:
                # Root file systems by digest (store fetch --blake3, rootfs_digest): no
                # `installed` without a digest; a wrong digest keeps and tags nothing; a
                # manifest pinned to one archive refuses another (in the audit trail), and
                # runs on its own.
                serve_fixtures()
                fetch = f'store fetch http://10.0.2.2:{FIXTURE_PORT}/pin-check-%s.tar /lib/linux/pin-check-rootfs.tar %s rootfs:pin-check-rootfs.tar installed'
                cases += [
                    (fetch % ('b', ''), b'needs its digest'),
                    (fetch % ('b', f'--blake3 {PIN_A}'), b'nothing kept or tagged'),
                    ('store find rootfs:pin-check-rootfs.tar', b' node(s)'),
                    (fetch % ('b', f'--blake3 {PIN_B}'), b'BLAKE3 verified'),
                    ('run pin-check', b'the manifest pins'),
                    ('user audit 5 pin-check', b'rootfs:pin-check-rootfs.tar'),
                    (fetch % ('a', f'--blake3 {PIN_A}'), b'BLAKE3 verified'),
                    ('run pin-check', b'hello from a static musl binary'),
                ]
                # /config seeded once from this PC into the store (tools/seed_config.py), never
                # through a boot image: each file by digest, tagged with the workload's name.
                import importlib.util
                spec = importlib.util.spec_from_file_location('seed_config', ROOT / 'tools/seed_config.py')
                seed_config = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(seed_config)
                seed = ROOT / 'tools/fixtures/seed-example'
                seeded = seed_config.commands(seed, f'http://10.0.2.2:{FIXTURE_PORT + 10}', 'seed-check')
                seed_config.serve(seed, '127.0.0.1', FIXTURE_PORT + 10, [rel for rel, _ in seeded])
                cases += [(command, b'BLAKE3 verified') for _, command in seeded]
                cases.append(('store stat /var/seed-check/config/config.yml', b'seed-check'))
                cases.append(('run python-probe -S -B /gpu-linux.py denied', b'gpu-linux: ungranted Linux process denied OK'))
                cases.append(('run gpu-linux-denied', b'needs the gpu-buffer service'))
                cases.append(('stop gpu-linux-denied', b'gpu-linux-denied: stopping'))
                cases.append(('policy allow use service:gpu-buffer to svc:gpu-linux-probe', b'rule added'))
                cases.append(('run gpu-linux-probe', b'gpu-linux: service principal, reset and exec lifetime OK'))
                cases.append(('stop gpu-linux-probe', b'gpu-linux-probe: stopping'))
                if options.native:
                    cases.append(('run python-probe -S -B /native.py', b'python-probe: GPU detector rejects missing NVIDIA runtime OK'))
                    if options.inference:
                        cases.append(('run python-probe -S -B /inference.py', b'python-probe: upstream Frigate CPU TFLite inference OK'))
                cases.append(('run python-probe', b'python-probe: glibc execve OK'))
                cases.append(('run python-probe -S -B /shm.py', b'python-probe: eventfd shared across fork OK'))
                cases.append(('run python-probe -S -B /forkchurn.py', b'python-probe: fork while threads churn memory OK'))
                # madvise: DONTNEED reads zero, after a fork it drops only the caller's side,
                # unsupported advice is EINVAL, and a fork/exit loop gives its memory back
                # (MemFree is linuxd's pool). The script goes to the program's /bench mount
                # through the store. The console drops backslashes and a command gets about
                # 128 bytes of arguments, so the file is one line,
                # exec('...') with `|` for a new line and `~` for a tab, written in pieces
                # (`store append` adds exactly what follows it; no piece starts with a space).
                madv = [
                    'import mmap,os,time',
                    'P=4096',
                    'def free():',
                    '~for l in open("/proc/meminfo"):',
                    '~~if l.startswith("MemFree"): return int(l.split()[1])',
                    'm=mmap.mmap(-1,16*P,flags=mmap.MAP_PRIVATE+mmap.MAP_ANONYMOUS)',
                    'm[0:P]=b"x"*P',
                    'm.madvise(mmap.MADV_DONTNEED,0,P)',
                    'assert m[0:P]==bytes(P),"DONTNEED did not zero the page"',
                    'm[P:2*P]=b"p"*P',
                    'pid=os.fork()',
                    'if pid==0: m.madvise(mmap.MADV_DONTNEED,P,P); os._exit(0 if m[P:2*P]==bytes(P) else 3)',
                    'st=os.waitpid(pid,0)[1]',
                    'assert st==0,"child after DONTNEED: status %d" % st',
                    'assert m[P:2*P]==b"p"*P,"the parent lost its page to the child DONTNEED"',
                    'bad=True',
                    'try: m.madvise(mmap.MADV_DONTFORK,0,P)',
                    'except OSError as e: bad=e.errno!=22',
                    'assert not bad,"MADV_DONTFORK was not EINVAL"',
                    # (A leak grows with every round. What one round keeps once, linuxd's
                    # serve thread of a CPU on its first forks, its allocator's cache of some
                    # 2.3 MiB, does not: a round for each of them, and one more.)
                    'for r in range(os.cpu_count()+2):',
                    '~b=free()',
                    '~for i in range(20):',
                    '~~pid=os.fork()',
                    '~~if pid==0: x=bytearray(4<<20); os._exit(0)',
                    '~~os.waitpid(pid,0)',
                    '~time.sleep(2)',
                    '~a=free()',
                    '~if a>=b-2048: break',
                    'print("python-probe: fork/exit loop round %d: MemFree %d -> %d kB" % (r+1,b,a))',
                    'assert a>=b-2048,"fork/exit loop kept memory: MemFree %d -> %d kB" % (b,a)',
                    'print("madvise" + "-check: OK (MemFree %d -> %d kB after 20 forks touching 4 MiB)" % (b,a))',
                ]
                cases += bench_script('madv.py', madv)
                cases.append(('run python-probe -S -B /bench/madv.py', b'madvise-check: OK'))
                # Out of memory in anonymous memory (PRISM_ANON_MEM=1 builds only): a program
                # exec'd under RLIMIT_DATA 48 MiB gets an object with a budget of its own;
                # touching 128 MiB must end it with SIGBUS at once (no fault loop) and give
                # the memory back: three runs, and MemFree after the third may not be below
                # the second (MemFree is a pool other services draw on too, early on). Then a
                # read() from /dev/zero into untouched memory (an anonymous mmap: bytearray(n)
                # would zero it in the program first) beyond the budget: linuxd fills
                # it, the budget runs out in linuxd's copy, the program gets EFAULT (and
                # linuxd and the node go on).
                if os.environ.get('PRISM_ANON_MEM') == '1':
                    oom = [
                        'import os,sys,signal,time',
                        'def free():',
                        '~for l in open("/proc/meminfo"):',
                        '~~if l.startswith("MemFree"): return int(l.split()[1])',
                        'code="b=bytearray(128<<20)"+chr(10)+"for i in range(0,len(b),4096): b[i]=1"+chr(10)+"print(7)"',
                        'exe=sys.executable or os.readlink("/proc/self/exe")',
                        'def once():',
                        '~pid=os.fork()',
                        '~if pid==0: import resource; resource.setrlimit(resource.RLIMIT_DATA,(48<<20,48<<20)); os.execv(exe,[exe,"-S","-B","-c",code])',
                        '~t0=time.time()',
                        '~st=os.waitpid(pid,0)[1]',
                        '~assert os.WIFSIGNALED(st) and os.WTERMSIG(st)==signal.SIGBUS,"child ended with status %d, not SIGBUS" % st',
                        '~time.sleep(1)',
                        '~return time.time()-t0-1,free()',
                        'runs=[once() for i in range(3)]',
                        'took=max(r[0] for r in runs)',
                        'f=[r[1] for r in runs]',
                        'assert f[2]>=f[1]-2048,"each SIGBUS keeps memory: MemFree after the runs %s kB" % f',
                        'Q=chr(34)',
                        'code2="import os,mmap"+chr(10)+"b=mmap.mmap(-1,128<<20,flags=mmap.MAP_PRIVATE+mmap.MAP_ANONYMOUS)"+chr(10)+"z=open("+Q+"/dev/zero"+Q+","+Q+"rb"+Q+",buffering=0)"+chr(10)+"m=memoryview(b)"+chr(10)+"try:"+chr(10)+chr(9)+"[z.readinto(m[i:i+(1<<20)]) for i in range(0,len(b),1<<20)]"+chr(10)+"except OSError as e: os._exit(42 if e.errno==14 else 43)"+chr(10)+"os._exit(0)"',
                        'pid=os.fork()',
                        'if pid==0: import resource; resource.setrlimit(resource.RLIMIT_DATA,(48<<20,48<<20)); os.execv(exe,[exe,"-S","-B","-c",code2])',
                        'st=os.waitpid(pid,0)[1]',
                        'assert os.WIFEXITED(st) and os.WEXITSTATUS(st)==42,"read() into memory beyond the budget: status %d (want exit 42: EFAULT)" % st',
                        'print("oom" + "-check: OK (3 x SIGBUS, each within %.1f s; MemFree after each %s kB; read() beyond the budget: EFAULT)" % (took,f))',
                    ]
                    cases += bench_script('oom.py', oom)
                    cases.append(('run python-probe -S -B /bench/oom.py', b'oom-check: OK'))
                cases.append(('run python-probe -S -B /wakeups.py', b'python-probe: targeted wake-ups OK'))
                # /stream.py takes the port, so it moves with PRISM_TEST_PORTS: two checkouts'
                # runs at once each reach their own server (as the stress fixture's does).
                serve_stream(STREAM_PORT + PORTS)
                cases.append((f'run python-probe -S -B /stream.py {STREAM_PORT + PORTS} {STREAM_MIB}', b'python-probe: external TCP stream OK'))
                # sendfile to a reader that is slow (the send buffer fills): a blocking socket
                # waits and never says EAGAIN (it did, once netd stopped trapping per frame
                # and the buffer could fill: master 9d7cdb7); a non-blocking one says EAGAIN
                # and goes on after select; all the bytes arrive either way.
                serve_slow_reader(SLOW_PORT)
                sendfile = [
                    'import os,socket,select',
                    'p="/bench/sendfile.bin"',
                    f'd=bytes(range(256))*{SLOW_BYTES // 256}',
                    'f=open(p,"wb");f.write(d);f.close()',
                    'def run(nb):',
                    f'~s=socket.create_connection(("10.0.2.2",{SLOW_PORT}))',
                    '~s.setblocking(not nb)',
                    '~fd=os.open(p,os.O_RDONLY)',
                    '~off=0;calls=0;again=0',
                    '~while off<len(d):',
                    '~~try:',
                    '~~~n=os.sendfile(s.fileno(),fd,off,len(d)-off)',
                    '~~~calls+=1;off+=n',
                    '~~except BlockingIOError:',
                    '~~~again+=1',
                    '~~~select.select([],[s],[])',
                    '~os.close(fd)',
                    '~s.setblocking(True)',
                    '~ack=s.recv(2)',
                    '~s.close()',
                    '~print("sendfile:","non-blocking" if nb else "blocking",off,"bytes in",calls,"calls,",again,"EAGAIN, reader says",ack,flush=True)',
                    '~return ack==b"ok",again',
                    'a=run(False)',
                    'b=run(True)',
                    'os.unlink(p)',
                    'assert a[0] and a[1]==0,"blocking sendfile: %r" % (a,)',
                    'assert b[0] and b[1]>0,"non-blocking sendfile: %r (no EAGAIN: the reader was not slow enough to fill the buffer)" % (b,)',
                    'print("sendfile" + "-check: OK")',
                ]
                cases += bench_script('sendfile.py', sendfile)
                cases.append(('run python-probe -S -B /bench/sendfile.py', b'sendfile-check: OK'))
                cases.append(('run python-probe -S -B /file-locks.py', b'python-probe: record lock contention, GETLK, blocking and close OK; flock and prctl OK'))
                cases.append(('run python-probe -S -B /procfs.py', b'python-probe: process discovery, fork lifetime and proc links OK'))
                # Frigate's restart button signals pid 1 (Docker's init): our first process.
                cases.append(('run python-probe -S -B /pid1.py', b'python-probe: kill(1) and /proc/1 reach the first process OK'))
                cases.append(('run python-probe -S -B /clock.py', b'python-probe: machine realtime and absolute waits OK '))
                cases.append(('run loopback-check-a', b'python-probe: localhost TCP exchange OK a'))
                cases.append(('run loopback-check-b', b'python-probe: localhost TCP exchange OK b'))
                cases.append(('run python-probe -S -B /loopback.py outsider', b'python-probe: localhost workload isolation OK'))
                cases.append(('stop loopback-check-a', b'loopback-check-a: stopping'))
                cases.append(('stop loopback-check-b', b'loopback-check-b: stopping'))
                cases.append(('run python-probe -S -B /unix.py', b'python-probe: abstract Unix addresses and backlog OK'))
                cases.append(('run python-probe -S -B /zmq.py', b'python-probe: ZeroMQ IPC multipart request/reply OK'))
                cases.append(('run python-probe -S -B /frigate-ipc.py', b'python-probe: upstream Frigate IPC dispatch and shutdown OK'))
                cases.append(('run shm-owner-a', b'python-probe: shared-memory owner a OK'))
                cases.append(('run shm-owner-b', b'python-probe: shared-memory owner b OK'))
                cases.append(('run python-probe -S -B /shm-isolation.py outsider', b'python-probe: shared-memory account isolation OK'))
                # Reuse the same IPC pathname and process-history slots without a reboot.
                for _ in range(3):
                    cases.append(('run python-probe -S -B /frigate-ipc.py', b'python-probe: upstream Frigate IPC dispatch and shutdown OK'))
            if options.production:
                cases = cases_production
            if options.only:
                cases = [(command, expect) for command, expect in cases if options.only in command]
                assert cases, 'no matching test cases'
            if options.forkstorm:
                # The script on the store (busybox has the store at /data), then eight shells
                # at once; the console must keep answering and every shell must finish.
                script = 'i=0\\nwhile [ $i -lt %d ]; do i=$((i+1)); cat /proc/uptime > /dev/null; done\\necho forkstorm-done' % options.forkstorm
                serial.sendall(f'store put /forkstorm.sh {script}'.encode() + b'\r')
                until(b'prism>', 20)
                for _ in range(8):
                    serial.sendall(b'run busybox sh /data/forkstorm.sh\r')
                    until(b'started busybox', 30)
                started = time.monotonic()
                done, probes, data = 0, 0, b''
                deadline = started + max(120, options.forkstorm // 20)
                while done < 8 and time.monotonic() < deadline:
                    probes += 1
                    marker = f'fs-alive-{probes}'.encode()
                    serial.sendall(b'echo ' + marker + b'\r')
                    chunk = until(b'\n' + marker, 30)
                    data += chunk
                    assert b'\n' + marker in chunk, f'forkstorm: the console did not answer within 30 s (probe {probes}, {time.monotonic() - started:.0f} s in, {data.count(b"forkstorm-done")} of 8 shells done)'
                    done = data.count(b'forkstorm-done')
                    if done < 8:
                        data += until(b'forkstorm-done', 10)
                        done = data.count(b'forkstorm-done')
                assert done == 8, f'forkstorm: {done} of 8 shells finished within {deadline - started:.0f} s'
                print(f'forkstorm OK: 8 shells x {options.forkstorm} fork+exec in {time.monotonic() - started:.0f} s, the console answered all {probes} probes', flush=True)
                cases = []
            if os.environ.get('PRISM_LINUX_INSTANCE') != '0':
                # Every Linux program in an instance of its own: the attacker's and the target's
                # pids are different spaces (ESRCH is as good as EPERM there), and `gone` (which
                # tells a live process by EPERM) has nothing to see across instances.
                cases = [(c.replace('signal-isolation attack ', 'signal-isolation attack-separate '), e) for c, e in cases if 'signal-isolation gone' not in c]
            share_lists = []
            target = node = tree = held = None
            for command, expect in cases:
                if '{target}' in command:
                    assert target, 'no signal target running'
                    command = command.replace('{target}', target)
                if '{held}' in command:
                    assert held, 'no share handle held'
                    command = command.replace('{held}', held)
                if '{tree}' in command:
                    assert tree, 'no signal target seen'
                    command = command.replace('{tree}', tree)
                if '{node}' in command:
                    assert node, 'no node name seen'
                    command = command.replace('{node}', node)
                if not command.startswith('#'):
                    serial.sendall(command.encode() + b'\r')
                outage_log = b''
                if command == 'run share-media-outage':
                    # Stall the server (requests unanswered) until the guest sees an error,
                    # then stop it (connections refused) for 30 s, then start it again.
                    outage_log += until(b'share-media: outage ready', 120)
                    share_server.pause()
                    print('share-media: server stalled', flush=True)
                    outage_log += until(b'share-media: outage error', 150)
                    share_server.stop()
                    print('share-media: server stopped', flush=True)
                    time.sleep(30)
                    share_server.start('127.0.0.1', 14450)
                    print('share-media: server started again', flush=True)
                if command.startswith('run ws-proxy-check'):
                    # The browser: upgrade through nginx (port 5000, forwarded) and read.
                    until(b'python-probe: wssource listening', 120)

                    def browse():
                        for i in range(100):
                            try:
                                with socket.create_connection(('127.0.0.1', (15000, 16000)[i % 2] + PORTS), 2) as c:
                                    c.sendall(b'GET /api/ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                                              b'Sec-WebSocket-Key: eA==\r\nSec-WebSocket-Version: 13\r\n\r\n')
                                    c.settimeout(120)
                                    got = 0
                                    while chunk := c.recv(1 << 16):
                                        got += len(chunk)
                                if got:
                                    print(f'ws-proxy-check: the browser read {got} B', flush=True)
                                    return
                            except OSError:
                                pass
                            time.sleep(0.3)
                    threading.Thread(target=browse, daemon=True).start()
                if '/stress.py sendrate' in command:
                    # Drain the guest's download through the port forward (loopback-check-a
                    # has a forwarded address, 10.0.2.16 or .17, port 5000).
                    until(b'python-probe: sendrate listening', 120)

                    def drain():
                        # Its address is 10.0.2.16 or .17 (whichever lease it got).
                        for i in range(100):
                            try:
                                # QEMU accepts on the host side whether or not the guest
                                # does: a connection that brings nothing was the other one.
                                with socket.create_connection(('127.0.0.1', (15000, 16000)[i % 2] + PORTS), 2) as c:
                                    c.settimeout(120)
                                    got = 0
                                    while chunk := c.recv(1 << 20):
                                        got += len(chunk)
                                if got:
                                    return
                                time.sleep(0.3)
                            except OSError:
                                time.sleep(0.3)
                    threading.Thread(target=drain, daemon=True).start()
                # The external stream takes about 3 s per MiB under QEMU.
                # PRISM_SURVEY=1 (with PRISM_LINUX_DECLARED=1): a case that fails is noted
                # and the next one runs (which programs need a line in their manifest, N12).
                # PRISM_TEST_PROF=warm:seconds: the kernel's profiler over a stretch of a
                # stress case (its report is in the serial log: `prof: ...`).
                if os.environ.get('PRISM_TEST_PROF') and '/stress.py' in command:
                    warm, length = (int(x) for x in os.environ['PRISM_TEST_PROF'].split(':'))
                    for line, wait in ((b'', warm), (b'top prof start', length), (b'top prof stop', 6)):
                        if line:
                            serial.sendall(line + bytes([13]))
                        end = time.monotonic() + wait
                        while time.monotonic() < end:
                            try:
                                chunk = serial.recv(65536)
                                if chunk:
                                    log.write(chunk); log.flush()
                            except socket.timeout:
                                pass
                try:
                    data = until(expect, 180 if command == 'run ws-proxy-check' else 150 if options.isolation and command == 'ps' else 120 if options.isolation else max(90, STREAM_MIB * 6) if '/stream.py' in command else 900 if '/bench-io.py' in command or 'sqlite-bench' in command else 3 * int(command.split()[-1]) + 60 if '/stress.py' in command or 'stress-linux' in command else 3600 if options.live else 1200 if options.frigate else 600 if 'share-bench' in command else 180 if 'share-media' in command or 'share-list' in command else 90 if options.native or options.sqlite or options.share or options.share_bench or options.share_bench_lan else 30)
                except AssertionError as survey_failure:
                    if os.environ.get('PRISM_SURVEY') != '1':
                        raise
                    print(f'SURVEY FAILED: {command}: {str(survey_failure)[-600:]!r}', flush=True)
                    serial.sendall(b'\r'); time.sleep(5)
                    continue
                if options.declared and command.startswith('run declared-'):
                    # What its linuxd instance holds (it says so as it starts; the fallback's
                    # node-wide linuxd has none), and what reached the host.
                    name = command.split()[1]
                    # (A store without the fabric: the root file system only, read as a guest.)
                    holds = {'declared-none': b'no fabric, no network', 'declared-net': b'no fabric, network', 'declared-store': b'store, fabric, no network'}[name]
                    if declared_off:
                        holds = b'store, fabric, network'
                    if os.environ.get('PRISM_LINUX_INSTANCE') != '0':
                        assert re.search(rb'linuxd: instance holds [a-z ,]*' + re.escape(holds), data), data.decode(errors='replace')[-3000:]
                    time.sleep(1)
                    # (QEMU's guestfwd carries one connection to this PC: with the fallback,
                    # declared-none takes it and declared-net's "connect OK" is the proof.)
                    if not (declared_off and name == 'declared-net'):
                        assert (len(declared_hits) > 0) == (name == 'declared-net' or (declared_off and name == 'declared-none')), (name, declared_hits)
                    declared_hits.clear()
                    # A refusal names the program and the line its manifest lacks.
                    if name == 'declared-none' and not declared_off:
                        assert b'outbound refused: its manifest declares no network (add "net" to its services)' in data, data.decode(errors='replace')[-3000:]
                        assert b'no network declared (no `net`, no [[network]]): it gets no outbound network' in data, data.decode(errors='replace')[-3000:]
                if '/stress.py' in command:
                    case = command.split('/stress.py ', 1)[1].split()[0]
                    try:
                        # (camlike is no case of the table: it has no limits to check.)
                        for limits in [l for c, _, l in STRESS_CASES if c == case]:
                            check_latency(case, data, limits)
                    except AssertionError as e:
                        if case not in KNOWN_FAILURES:
                            raise
                        print(f'stress {case}: KNOWN FAILURE ({KNOWN_FAILURES[case]}): {e}', flush=True)
                if command == 'run frigate-live-check':
                    if b'\n' not in data.rsplit(expect, 1)[1]:
                        data += until(b'\n')
                    assert b'live cameras, streams and recordings OK' in data, 'live check incomplete'
                assert b'shared file writeback failed' not in data, 'shared-file cleanup failed'
                assert b"memory is not what linuxd's record says" not in data, 'page tables and linuxd parted'
                assert b'the task lock let two in' not in data, 'two handlers inside one task'
                assert b'orphan cleanup failed' not in data, 'unlinked-file cleanup failed'
                if command in ('run share-holder', ) or command.startswith('run share-thief'):
                    if b'\n' not in data.rsplit(expect, 1)[1]:
                        data += until(b'\n')
                    found = re.search(rb'share-hold: tree (\d+) handle (\d+) open', data)
                    if command == 'run share-holder':
                        assert found, data.decode(errors='replace')[-2000:]
                        held = f'{int(found[1])} {int(found[2])}'
                    else:
                        assert b'share-steal: OK' in data, data.decode(errors='replace')[-2000:]
                if command == 'store stat /etc/shares/bench-ro':
                    assert b' share:bench-ro' not in data and b'\tshare:bench-ro' not in data, data.decode(errors='replace')[-1500:]
                if command == 'run madvise-check':
                    if b'\n' not in data.rsplit(expect, 1)[1]:
                        data += until(b'\n')
                    assert b'madvise-check: OK' in data, data.decode(errors='replace')[-2500:]
                if command.startswith('run share-probe-'):
                    if b'\n' not in data.rsplit(expect, 1)[1]:
                        data += until(b'\n')
                    if expect.startswith(b'share-probe: '):
                        assert re.search(rb'share-probe: r[ow] OK', data), data.decode(errors='replace')[-2000:]
                if command == 'store find rootfs:pin-check-rootfs.tar':
                    # Another program's output may run into the line (`...word in the hole0
                    # node(s)`): a 0 not after a digit.
                    assert re.search(rb'(?<![0-9])0 node\(s\)', data), data.decode(errors='replace')[-1500:]
                if command.startswith('run signal-target'):
                    # The rest of its line (one write, so it comes whole or nearly).
                    if not re.search(rb'sleeper \d+ waiting', data):
                        data += until(b'waiting')
                    started =re.search(rb'procd: (\S+):\d+ signal-target started', data)
                    node = node or (started and started[1].decode())
                    found = re.search(rb'signal-isolation: target pid (\d+) pgid (\d+) sleeper (\d+)', data)
                    assert found and b'same-principal signals OK' in data, 'signal target: ' + data.decode(errors='replace')[-2000:]
                    target = f'{int(found[1])} {int(found[2])}'
                    tree = f'{int(found[1])} {int(found[3])}'
                if command.startswith('run signal-isolation attack') or command == '#wait signal-target':
                    if b'\n' not in data.rsplit(expect, 1)[1]:
                        data += until(b'\n')
                    assert re.search(rb'signal-isolation: (attack|target) OK', data), data.decode(errors='replace')[-2000:]
                if command.startswith('run signal-isolation gone'):
                    if b'\n' not in data.rsplit(expect, 1)[1]:
                        data += until(b'\n')
                    assert b'signal-isolation: gone OK' in data, data.decode(errors='replace')[-2000:]
                if command == 'run loader-linux':
                    assert b'loader-linux: dynamic entry OK' in data
                    assert b'invalid auxiliary vector' not in data
                if command == 'run python-probe':
                    assert b'python-probe: CPython 3.11 interpreter and native extension OK' in data
                    assert b'python-probe: glibc fork/wait OK' in data
                if command.startswith('run share-bench'):
                    import json
                    line = data.rsplit(b'share-bench-json: ', 1)[1].split(b'\n', 1)[0]
                    results = json.loads(line.decode().strip())
                    (OUT / (command.split()[1] + '.json')).write_text(json.dumps(results, indent=1, sort_keys=True))
                    print(f'share-bench: {len(results)} measurements in out/share-bench.json', flush=True)
                if 'share-media' in command or 'share-list' in command:
                    if b'\n' not in data.rsplit(expect, 1)[1]:
                        data += until(b'\n')
                    data = outage_log + data
                    for line in data.split(b'\n'):
                        if b'share-media: ' in line or b'share-media-write: ' in line:
                            print('  ' + line.decode(errors='replace').strip(), flush=True)
                # (Not when the run was to be refused: --shares-strict's legacy mount.)
                if command in ('run share-media-check', 'run share-media-declared', 'run share-media-lan') and expect.startswith(b'python-probe'):
                    total, free = (int(v) for v in data.rsplit(b'share-media-statfs: ', 1)[1].split(b'\n', 1)[0].split()[:2])
                    print(f'share statfs in the guest: total {total} bytes ({total / 2**30:.1f} GiB), free {free} bytes ({free / 2**30:.1f} GiB)', flush=True)
                    if command != 'run share-media-lan':
                        du = shutil.disk_usage(OUT / 'share-bench-root')
                        assert total == du.total // 4096 * 4096, f'statfs total {total}, the server disk {du.total}'
                        assert abs(free - du.free) < 256 << 20, f'statfs free {free}, the server disk {du.free}'
                        print(f'share statfs matches the server disk ({du.total} total, {du.free} free)', flush=True)
                if command == 'run share-list-lan':
                    names = data.rsplit(b'share-media-list: ', 1)[1].split(b'\n', 1)[0].decode().strip().split('\t')
                    share_lists.append(names)
                    print(f'share top level ({len(share_lists)}): {len(names)} names: {", ".join(names)}', flush=True)
                    if len(share_lists) == 2:
                        before, after = set(share_lists[0]), set(share_lists[1])
                        assert before - after == set(), f'names gone from the share: {before - after}'
                        assert after - before <= {'prismos-frigate'}, f'unexpected new names: {after - before - {"prismos-frigate"}}'
                        print(f'share top level unchanged except {sorted(after - before) or "nothing"} added', flush=True)
                if command.endswith('/clock.py'):
                    # The RTC should match the host, rather than a hard-coded epoch.
                    # Read the remainder if the serial chunk ended at the marker.
                    if b'\n' not in data.rsplit(expect, 1)[1]:
                        data += until(b'\n')
                    stamp = int(data.rsplit(b'python-probe: machine realtime and absolute waits OK ', 1)[1].split()[0])
                    assert abs(time.time() - stamp) < 600, 'Linux realtime differs from the machine clock'
                print(command, 'OK', flush=True)
            # PRISM_TEST_THEN='ps;sleep 5;ps': shell commands typed after the cases, each
            # given a few seconds, their output in the serial log (diagnostics).
            for line in [c for c in os.environ.get('PRISM_TEST_THEN', '').split(';') if c]:
                if line.startswith('sleep '):
                    time.sleep(float(line.split()[1]))
                    continue
                serial.sendall(line.encode() + bytes([13]))
                end = time.monotonic() + 3
                while time.monotonic() < end:
                    try:
                        chunk = serial.recv(65536)
                        if chunk:
                            log.write(chunk); log.flush()
                    except socket.timeout:
                        pass
            if options.keep:
                print(f'keeping QEMU up for {options.keep}s (serial {SERIAL})', flush=True)
                time.sleep(options.keep)
        finally:
            if serial: serial.close()
            process.terminate()
            try: process.wait(timeout=10)
            except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=10)


if __name__ == '__main__':
    qemu_tmp.run('linux-loader', main, [OUT / 'linux-loader-serial.log', OUT / 'linux-loader-qemu.log'])
