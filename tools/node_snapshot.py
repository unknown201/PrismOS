"""V8's snapshot for the PrismOS build of Node: run `mksnapshot` in QEMU, fetch its two files.

    python tools/build_node.py ninja mksnapshot && python tools/build_node.py stage mksnapshot
    cargo xtask build && cargo xtask probe-boot --service redis
    python tools/node_snapshot.py            # out/node-work/out/Release/obj/tools/v8_gypfiles/v8_snapshot.gen/
    python tools/node_snapshot.py --jitless  # the same, mksnapshot itself run with --jitless
    python tools/node_snapshot.py --node     # Node's own snapshot: `node_mksnapshot` (tools/build_node.py snapshot)

mksnapshot is a PrismOS program (the build PC cannot run it): it is started at the test
VM's console with the flags Node's build gives it (its manifest has the write-execute
grant; docs/proposals/2026-11-29-native-node.md, "V8 on PrismOS: first run"), and writes
`snapshot.cc` and `embedded.S` into the store. They come back through the admin interface
behind the gate, read as an admin signed in with a software passkey, the way
tools/test_gate_upload.py reads back what it stored. QEMU only; nothing is deployed.

PRISM_TEST_PORTS=n moves every host port by n; PRISM_TEST_ACCEL=whpx runs at the host's speed.
"""
import http.client
import json
import re
import shutil
import socket
import ssl
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import sys
import time
from pathlib import Path
from urllib.parse import quote

import test_gate_upload as gate

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
GEN = OUT / 'node-work/out/Release/obj/tools/v8_gypfiles/v8_snapshot.gen'
# Node's own flags for the step (out/node-work/out/Release/host-actions.json), the two
# paths in the store.
FLAGS = ('--turbo_instruction_scheduling --turbo-always-optimize-spills --target_os=prismos --target_arch=x64 --startup_src /var/snapshot.cc '
         '--embedded_variant Default --embedded_src /var/embedded.S --concurrent-builtin-generation --concurrent-turbofan-max-threads=0 --no-native-code-counters')


def fetch(line, done, names, what, seconds=1500, least=100_000, tag='node-snapshot'):
    """Boot the test VM, run `line` at its console until `done` shows, and return the
    files `names` (paths in the store) as an admin reads them behind the gate."""
    varsfile = OUT / ('ovmf-vars-' + tag + f'-{gate.PORTS}.fd')
    shutil.copyfile(gate.QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(gate.QEMU), '-machine', 'q35', '-m', '4096', '-smp', '2', *(['-accel', 'whpx'] if gate.ACCEL == 'whpx' else ['-cpu', 'Nehalem']),
            '-drive', f'if=pflash,format=raw,readonly=on,file={gate.QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0',
            '-device', 'virtio-net-pci,netdev=net0', '-fw_cfg', f'name=opt/prism/pool-key,file={gate.dev_key()}',
            '-serial', f'tcp:127.0.0.1:{gate.SERIAL},server=on,wait=off',
            '-qmp', f'tcp:127.0.0.1:{gate.QMP},server=on,wait=off', '-display', 'none', '-no-reboot',
            '-drive', f'if=none,id=probe-boot,format=raw,snapshot=on,file={OUT / "service-probe/boot.fat"}',
            '-device', 'ide-hd,drive=probe-boot,bootindex=0']
    log = open(OUT / f'{tag}-serial.log', 'wb')
    errors = open(OUT / f'{tag}-qemu.log', 'wb')
    process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    serial = None
    try:
        serial = gate.connect(gate.SERIAL)

        def pump(seconds, until=None):
            end = time.monotonic() + seconds
            data = b''
            while time.monotonic() < end:
                try:
                    b = serial.recv(65536)
                    if not b:
                        raise RuntimeError('serial closed')
                    data += b
                    log.write(b)
                    log.flush()
                    if until and until in data:
                        break
                except socket.timeout:
                    pass
            return data.decode(errors='replace')

        def command(cmd, seconds=2, until=None):
            serial.sendall(cmd.encode() + b'\r')
            return pump(seconds, until)

        boot = pump(300 if gate.ACCEL == 'tcg' else 120, until=b'procd: workload webd at')
        boot += pump(5)
        assert 'prism>' in boot, boot[-3000:]
        started = time.monotonic()
        ran = command(line, seconds, done.encode())
        if done not in ran or 'ends by' in ran or 'Fatal error' in ran or 'page fault' in ran:
            sys.exit(f'{what}: did not run to its end:\n' + ran[-3000:])
        print(f'{what}: ran to its end in {time.monotonic() - started:.0f} s', flush=True)

        command('cluster name gateway.test')
        command('cluster local', 4)
        command('user add alice person role:admin')
        invite = re.search(r'invite for alice: ([A-Z2-9-]+)', command('user invite alice'))[1]
        gateway = re.search(r'gate\s+.*?(10\.0\.2\.\d+)', command('ps', 6))
        assert gateway, 'no address of the gate'
        qf = gate.connect(gate.QMP).makefile('rwb')
        json.loads(qf.readline())
        for execute, arguments in (('qmp_capabilities', {}), ('human-monitor-command', {'command-line': f'hostfwd_add net0 tcp:127.0.0.1:{gate.HTTPS}-{gateway[1]}:443'})):
            qf.write((json.dumps({'execute': execute, 'arguments': arguments}) + '\n').encode())
            qf.flush()
            while True:
                r = json.loads(qf.readline())
                if 'error' in r:
                    raise RuntimeError(r)
                if 'return' in r:
                    break
        context = ssl._create_unverified_context()

        def request(host, path='/', method='GET', body=b'', cookie='', origin=None, delay=None, patience=120):
            raw = socket.create_connection(('127.0.0.1', gate.HTTPS), 15)
            raw.settimeout(patience)
            sock = context.wrap_socket(raw, server_hostname=host)
            headers = (f'Cookie: {cookie}\r\n' if cookie else '') + (f'Origin: {origin}\r\n' if origin is not None else '')
            sock.sendall(f'{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n{headers}\r\n'.encode() + body)
            reply = http.client.HTTPResponse(sock, method=method)
            reply.begin()
            data = reply.read()
            sock.close()
            return reply.status, dict((k.lower(), v) for k, v in reversed(reply.getheaders())), data

        status, _, ca = request(gate.AUTH, '/ca.crt')
        assert status == 200, (status, ca)
        context = ssl.create_default_context(cadata=ca.decode())
        cookie = gate.sign_in(request, invite)
        got = {}
        for name in names:
            status, _, data = request(gate.ADMIN, '/file?path=' + quote(name), 'GET', b'', cookie)
            if status != 200 or len(data) < least:
                sys.exit(f'{what}: GET {name}: status {status}, {len(data)} bytes: {data[:200]!r}')
            got[name] = data
        return got
    finally:
        if serial:
            serial.close()
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        log.close()
        errors.close()


def main():
    node = '--node' in sys.argv[1:]
    line = 'run node_mksnapshot /var/node_snapshot.cc' if node else 'run mksnapshot ' + ('--jitless ' if '--jitless' in sys.argv[1:] else '') + FLAGS
    names = ('node_snapshot.cc',) if node else ('snapshot.cc', 'embedded.S')
    got = fetch(line, 'mksnapshot exited', [f'/var/{n}' for n in names], 'node_snapshot: mksnapshot')
    gen = OUT / 'node-work/out/Release/gen' if node else GEN
    gen.mkdir(parents=True, exist_ok=True)
    for name in names:
        (gen / name).write_bytes(got[f'/var/{name}'])
        print(f'node_snapshot: {name}: {len(got[f"/var/{name}"])} bytes in {gen}', flush=True)


if __name__ == '__main__':
    main()
