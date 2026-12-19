"""`cluster setup` and `cluster name` with the local CA, in an isolated QEMU snapshot (no VM
deployment). Run after `cargo xtask build`; needs Python's standard library, QEMU and
`openssl` on PATH.

Checks: on a blank node `cluster setup` refuses a one-word name and takes `yavos.lan`,
printing the CA's fingerprint, a trust code and admin's invite link; the gate's certificate
names admin. and auth. hosts; `cluster name` refuses `yavos`; a rename keeps the CA (the new
chain verifies against the first CA, strictly); on a named node `cluster setup` asks for
`yes`, changes nothing otherwise, and with it makes a new CA.
"""
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
# PRISM_TEST_PORTS=n moves every port by n (two checkouts at once), as the other tests.
PORTS = int(os.environ.get("PRISM_TEST_PORTS", "0"))
SERIAL, QMP, HTTPS = 14565 + PORTS, 14566 + PORTS, 18453 + PORTS


def connect(port):
    deadline = time.monotonic() + 60
    last_error = None
    while time.monotonic() < deadline:
        try:
            s = socket.create_connection(('127.0.0.1', port), 1)
            s.settimeout(.2)
            return s
        except OSError as e:
            last_error = e
            time.sleep(.1)
    raise RuntimeError(f'port {port} did not start: {last_error}')


def dev_key():
    p = OUT / 'dev-pool.key'
    if not p.is_file():
        p.write_text(os.urandom(32).hex() + '\n')
    return p


def chain(host):
    """The PEM certificates the gate serves for `host`."""
    r = subprocess.run(['openssl', 's_client', '-connect', f'127.0.0.1:{HTTPS}', '-servername', host, '-showcerts'],
                       input=b'', capture_output=True, timeout=20)
    return re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', r.stdout.decode(errors='replace'), re.S)


def openssl(*args, data=None):
    r = subprocess.run(['openssl', *args], input=data, capture_output=True, timeout=20)
    return (r.stdout + r.stderr).decode(errors='replace')


def main():
    varsfile = OUT / 'ovmf-vars-cluster-setup.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '1024', '-smp', '2', '-cpu', 'Nehalem',
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0',
            '-device', 'virtio-net-pci,netdev=net0', '-fw_cfg', f'name=opt/prism/pool-key,file={dev_key()}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off',
            '-qmp', f'tcp:127.0.0.1:{QMP},server=on,wait=off', '-display', 'none', '-no-reboot']
    log = open(OUT / 'cluster-setup-serial.log', 'wb')
    errors = open(OUT / 'cluster-setup-qemu.log', 'wb')
    process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    serial = None
    tmp = Path(tempfile.mkdtemp())
    try:
        serial = connect(SERIAL)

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
                    if until and until in data.decode(errors='replace'):
                        break
                except socket.timeout:
                    pass
            return data.decode(errors='replace')

        def send(text, seconds=3, until=None):
            serial.sendall(text.encode() + b'\r')
            data = pump(seconds, until)
            print('>', text, '\n', data[-1500:], flush=True)
            return data

        boot = pump(60, 'prism>')
        assert 'prism>' in boot, boot[-3000:]
        pump(5)

        # A blank node: the setup page's code, and the name here.
        out = send('cluster setup', 4, 'cluster name')
        assert 'no name yet' in out and 'setup code' in out, out
        out = send('yavos', 3, 'cluster name')
        assert 'two or more labels' in out, out
        out = send('yavos.lan', 10, 'prism>')
        assert 'the cluster is yavos.lan' in out, out
        fp1 = re.search(r'fingerprint.*?\r\n\s+([0-9A-F:]{95})', out, re.S)[1]
        assert re.search(r'trust code [A-Z2-9-]+', out), out
        assert re.search(r'https://auth\.yavos\.lan/#invite=[A-Z2-9-]+', out), out
        assert 'admin.yavos.lan auth.yavos.lan' in out, out
        print('PASS: cluster setup refuses yavos, takes yavos.lan, prints fingerprint, trust code and invite', flush=True)

        out = send('cluster name yavos')
        assert 'two or more labels' in out, out
        print('PASS: cluster name refuses a one-word name', flush=True)

        # The workloads (the gate) start a little after the prompt.
        deadline = time.monotonic() + 90
        while True:
            listing = send('ps', 4, 'prism>')
            gate = re.search(r'gate\s+.*?(10\.0\.2\.\d+)', listing)
            if gate or time.monotonic() > deadline:
                break
            pump(5)
        assert gate, listing
        qmp = connect(QMP)
        qmp.settimeout(10)
        qf = qmp.makefile('rwb')
        json.loads(qf.readline())

        def qcommand(execute, arguments=None):
            qf.write((json.dumps({'execute': execute, 'arguments': arguments or {}}) + '\n').encode())
            qf.flush()
            while True:
                r = json.loads(qf.readline())
                if 'return' in r:
                    return r['return']
                if 'error' in r:
                    raise RuntimeError(r)

        qcommand('qmp_capabilities')
        assert not qcommand('human-monitor-command', {'command-line': f'hostfwd_add net0 tcp:127.0.0.1:{HTTPS}-{gate[1]}:443'})

        def served(name):
            """The gate's chain once its leaf names admin.<name> (it reloads on a timer)."""
            deadline = time.monotonic() + 40
            while time.monotonic() < deadline:
                certs = chain(f'admin.{name}')
                if certs:
                    (tmp / 'leaf.pem').write_text(certs[0] + '\n')
                    if f'DNS:admin.{name}' in openssl('x509', '-in', str(tmp / 'leaf.pem'), '-noout', '-ext', 'subjectAltName'):
                        return certs
                pump(2)
            raise AssertionError(f'the gate never served a certificate for admin.{name}')

        certs = served('yavos.lan')
        sans = openssl('x509', '-in', str(tmp / 'leaf.pem'), '-noout', '-ext', 'subjectAltName')
        for n in ['DNS:yavos.lan', 'DNS:*.yavos.lan', 'DNS:admin.yavos.lan', 'DNS:auth.yavos.lan']:
            assert n in sans, sans
        ca1 = tmp / 'ca1.pem'
        ca1.write_text(certs[-1] + '\n')
        got = openssl('x509', '-in', str(ca1), '-noout', '-fingerprint', '-sha256')
        assert fp1 in got, (fp1, got)
        verify = openssl('verify', '-x509_strict', '-CAfile', str(ca1), str(tmp / 'leaf.pem'))
        assert ': OK' in verify, verify
        print('PASS: the gate serves yavos.lan with admin. and auth. names, verified against the CA', flush=True)

        # A rename keeps the CA.
        out = send('cluster name yavos2.lan', 6, 'prism>')
        assert 'a new CA' not in out, out
        served('yavos2.lan')
        verify = openssl('verify', '-x509_strict', '-CAfile', str(ca1), str(tmp / 'leaf.pem'))
        assert ': OK' in verify, verify
        print('PASS: cluster name yavos2.lan keeps the CA (the new certificate verifies against the first)', flush=True)

        # On a named node, setup asks first.
        out = send('cluster setup', 4, 'type yes')
        assert 'NEW CA' in out and 'it keeps' in out, out
        out = send('no', 3, 'prism>')
        assert 'nothing changed' in out, out
        trust = send('cluster trust', 4, 'prism>')
        assert fp1 in trust, trust
        out = send('cluster setup', 4, 'type yes')
        out = send('yes', 3, 'cluster name')
        out = send('yavos.lan', 10, 'prism>')
        fp2 = re.search(r'fingerprint.*?\r\n\s+([0-9A-F:]{95})', out, re.S)[1]
        assert fp2 != fp1, out
        assert 'removed' in out, out
        print('PASS: cluster setup on a named node asks for yes and then makes a new CA', flush=True)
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
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    main()
