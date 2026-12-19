"""A node without a cluster key takes part in no cluster (Josh, 2026-11-21: "a node
without a key can only join the network in setup mode; nothing else is valid until it is
set up with a key"). Isolated QEMU snapshot, booted with no `opt/prism/pool-key`; run after
`cargo xtask build`.

From this PC, through a forwarded UDP port to the node's fabric port (7700), datagrams in
the clear claiming badge 0: a HELLO (to become a peer) and REQUESTs to the node's console
(WRITE, whose text would appear on the serial line), procd, store and auth. The node is in
setup mode; fabricd must say it is not set up, run none of the requests, take no peer, and
count what it dropped. Then the setup flow itself is `tools/test_cluster_setup.py`.
"""
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS = int(os.environ.get('PRISM_TEST_PORTS', '0'))
SERIAL, FABRIC = 14930 + PORTS, 14931 + PORTS
MARK = b'FORGED-BY-THE-HOST'
# The node's own MAC, so its fabric id (the MAC as a number) tells its datagrams from
# those of any other QEMU on this PC: every guest's broadcast HELLO and every PING to a
# peer at 10.0.2.2:7700 lands on this PC's 127.0.0.1:7700, and QEMU's default MAC, hence
# the id, is the same in all of them.
MAC = '52:54:00:4b:59:4c'
NODE_ID = int(MAC.replace(':', ''), 16)
# (On master, in the clear, the forged HELLO made this PC a peer: the node sent it PINGs.)


def lstr(s):
    b = s.encode()
    return bytes([len(b)]) + b


def request(req, service, label, words, badge):
    # PRSM, REQUEST (4), sender id, req, service, label, len:u16, words, the caller's badge.
    body = b'PRSM' + bytes([4]) + struct.pack('<Q', 0x1234_5678_9abc_def0) + struct.pack('<Q', req) + lstr(service)
    body += struct.pack('<Q', label) + struct.pack('<H', len(words)) + b''.join(struct.pack('<Q', w) for w in words)
    return body + struct.pack('<Q', badge)


def text_words(b):
    # Message::bytes: a length word, then the bytes packed little-endian.
    words = [len(b)]
    for i in range(0, len(b), 8):
        words.append(int.from_bytes(b[i:i + 8].ljust(8, b'\0'), 'little'))
    return words


def hello():
    body = b'PRSM' + bytes([1]) + struct.pack('<Q', 0x1234_5678_9abc_def0) + struct.pack('<QQ', 77, 5000) + lstr('forger')
    body += bytes([3]) + lstr('store') + lstr('procd') + lstr('auth') + struct.pack('<Q', 4096) + bytes([8, 0, 0, 0])
    return body


def main():
    varsfile = OUT / 'ovmf-vars-keyless.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-accel', 'whpx', '-machine', 'q35', '-m', '2048', '-smp', '4',
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on', '-device', 'virtio-blk-pci,drive=disk0',
            '-netdev', f'user,id=net0,hostfwd=udp:127.0.0.1:{FABRIC}-:7700', '-device', f'virtio-net-pci,netdev=net0,mac={MAC}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot']
    log_path = OUT / 'keyless-serial.log'
    with open(log_path, 'wb') as log:
        p = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        data = b''
        try:
            end = time.monotonic() + 30
            while True:
                try:
                    s = socket.create_connection(('127.0.0.1', SERIAL), 1)
                    s.settimeout(.2)
                    break
                except OSError:
                    if time.monotonic() > end or p.poll() is not None:
                        raise
                    time.sleep(.1)

            def read_for(seconds):
                nonlocal data
                end = time.monotonic() + seconds
                while time.monotonic() < end:
                    try:
                        c = s.recv(65536)
                    except socket.timeout:
                        continue
                    if not c:
                        raise RuntimeError('serial closed')
                    data += c
                    log.write(c)
                    log.flush()

            def until(pattern, timeout):
                nonlocal data
                end = time.monotonic() + timeout
                while time.monotonic() < end:
                    m = re.search(pattern, data)
                    if m:
                        return m
                    read_for(0.3)
                raise AssertionError(f'no {pattern!r} in {timeout} s:\n' + data.decode(errors='replace')[-3000:])

            until(rb'setup code: ', 120)
            until(rb'fabric: no cluster key: this node is not set up', 10)
            print('keyless: setup mode, and fabricd says the node is not set up OK', flush=True)
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            # What the node sends to 10.0.2.2:7700 (a PING to a peer, a REPLY) reaches this
            # PC's 127.0.0.1:7700: nothing may.
            back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            back.bind(('127.0.0.1', 7700))
            back.settimeout(0.05)
            answers, others = [], 0

            def sender(d):
                # PRSM + type + sender:u64 in the clear; PRSE + sender:u64 sealed.
                if d[:4] == b'PRSM' and len(d) >= 13:
                    return int.from_bytes(d[5:13], 'little')
                if d[:4] == b'PRSE' and len(d) >= 12:
                    return int.from_bytes(d[4:12], 'little')
                return None

            udp.settimeout(0.05)
            forged = [hello()]
            forged += [request(1, 'console', 1, text_words(MARK + b'\r\n'), 0)]
            forged += [request(2 + i, svc, label, [0, 0, 0], 0) for i, (svc, label) in enumerate([('procd', 1), ('store', 1), ('auth', 1), ('procd', 2)])]
            for _ in range(20):
                for d in forged:
                    udp.sendto(d, ('127.0.0.1', FABRIC))
                read_for(0.25)
                # Replies to the forger come back through the forwarded port to `udp`:
                # only this node can send those.
                try:
                    while True:
                        answers.append(udp.recvfrom(4096))
                except OSError:
                    pass
                try:
                    while True:
                        d, a = back.recvfrom(4096)
                        if sender(d) in (NODE_ID, None):
                            answers.append((d, a))
                        else:
                            others += 1
                except OSError:
                    pass
            sent = 20 * len(forged)
            print(f'keyless: {sent} forged datagrams sent (HELLO, console WRITE, procd, store, auth requests with badge 0)', flush=True)
            if others:
                print(f'keyless: {others} datagram(s) from other QEMU guests on this PC (other node ids) not counted', flush=True)
            assert not answers, f'the node sent {len(answers)} datagram(s) to the forger (a peer, or replies): ' + ', '.join(f'{a[1]} {a[0][:24].hex()}' for a in answers[:6])
            # The report comes at most every 30 s.
            m = until(rb'fabric: (\d+) datagram\(s\) from other nodes ignored so far: this node is not set up', 45)
            dropped = int(m.group(1))
            assert dropped >= sent // 2, f'only {dropped} of {sent} counted'
            text = data.decode(errors='replace')
            assert MARK.decode() not in text, 'a forged console WRITE was run'
            assert 'forger' not in text, 'the forged HELLO made a peer'
            print(f'keyless: {dropped} datagrams ignored and counted; nothing run, no peer OK', flush=True)
            print('keyless: a node without a cluster key takes part in no cluster OK', flush=True)
        finally:
            p.kill()
            p.wait()


if __name__ == '__main__':
    sys.exit(main())
