"""Load on Frigate's live view (go2rtc behind Frigate's nginx), from this PC.

    python tools/go2rtc_load.py [--host 10.20.25.64] [--seconds 180] [--frames 10] [--streams 5]

`--frames` clients fetch the UI's snapshots (/api/<camera>/latest.jpg) in a loop, cycling
through the cameras; `--streams` clients each hold a live view as the browser does (go2rtc's
MSE over a WebSocket through Frigate's nginx, /live/mse/api/ws) and read it continuously,
reconnecting when it ends. At the end: per kind, requests, failures, latency
percentiles and bytes; stalls (a stream that delivered nothing for 5 s); and whether
go2rtc restarted (a new start line in its log). Exits 1 on
any failure rate over 2 % or any stall. Read-only: nothing on the node changes.
"""
import argparse
import json
import statistics
import sys
import threading
import time
import urllib.request

CAMERAS = ['garage', 'door', 'deck', 'doorbell', 'porch']


def frames(base, end, out):
    """The UI's snapshots (Frigate's latest.jpg, from its own frame store)."""
    i = 0
    while time.monotonic() < end:
        cam = CAMERAS[i % len(CAMERAS)]
        i += 1
        t = time.monotonic()
        try:
            with urllib.request.urlopen(f'{base}/api/{cam}/latest.jpg?h=360', timeout=15) as r:
                data = r.read()
            ok = r.status == 200 and data[:2] == bytes([0xFF, 0xD8])
            out.append(('frame', ok, time.monotonic() - t, len(data), '' if ok else f'status {r.status}'))
        except Exception as e:  # a failure is a result
            out.append(('frame', False, time.monotonic() - t, 0, repr(e)[:80]))


def ws_connect(host, port, path, timeout):
    """A WebSocket client connection (RFC 6455), as the browser's live view opens one."""
    import base64
    import os
    import socket
    CRLF = chr(13) + chr(10)
    s = socket.create_connection((host, port), timeout=timeout)
    key = base64.b64encode(os.urandom(16)).decode()
    request = CRLF.join([f'GET {path} HTTP/1.1', f'Host: {host}:{port}', 'Upgrade: websocket', 'Connection: Upgrade',
                         f'Sec-WebSocket-Key: {key}', 'Sec-WebSocket-Version: 13', '', ''])
    s.sendall(request.encode())
    end = (CRLF * 2).encode()
    head = b''
    while end not in head:
        chunk = s.recv(4096)
        if not chunk:
            raise ConnectionError('closed during the handshake')
        head += chunk
    status = head.split(CRLF.encode(), 1)[0]
    if b' 101 ' not in status:
        raise ConnectionError(status.decode(errors='replace'))
    return s, head.split(end, 1)[1]


def ws_send_text(s, text):
    import os
    data = text.encode()
    mask = os.urandom(4)
    header = bytes([0x81, 0x80 | len(data)]) if len(data) < 126 else bytes([0x81, 0xFE]) + len(data).to_bytes(2, 'big')
    s.sendall(header + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))


def stream(base, end, out, index):
    """A live view: go2rtc's MSE over a WebSocket through Frigate's nginx (/live/mse/api/ws)."""
    host = base.split('//', 1)[1].split(':')[0]
    cam = CAMERAS[index % len(CAMERAS)]
    while time.monotonic() < end:
        t = time.monotonic()
        got, first, stalled = 0, None, False
        try:
            s, pending = ws_connect(host, 5000, f'/live/mse/api/ws?src={cam}_live', 10)
            ws_send_text(s, '{"type":"mse","value":"avc1.640029,avc1.64002A,avc1.640033,hvc1.1.6.L153.B0,mp4a.40.2,mp4a.40.5,flac,opus"}')
            got += len(pending)
            last = time.monotonic()
            s.settimeout(1)
            while time.monotonic() < end:
                try:
                    chunk = s.recv(65536)
                except TimeoutError:
                    chunk = None
                now = time.monotonic()
                if chunk == b'':
                    break
                if chunk:
                    if first is None:
                        first = now - t
                    got += len(chunk)
                    last = now
                elif now - last > 5:
                    stalled = True
                    break
            s.close()
            ok = got > 4096 and not stalled
            out.append(('stream', ok, first or 0.0, got, '' if ok else ('stall' if stalled else f'only {got} bytes')))
            if stalled:
                out.append(('stall', False, 0, 0, cam))
        except Exception as e:
            out.append(('stream', False, time.monotonic() - t, got, repr(e)[:80]))
            time.sleep(1)


def go2rtc_started(base):
    """How many times go2rtc has started, by its log (one version line per start)."""
    try:
        with urllib.request.urlopen(f'{base}/api/logs/go2rtc?start=-50000', timeout=20) as r:
            lines = json.loads(r.read()).get('lines', [])
        return sum('INF go2rtc platform' in l for l in lines)
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--host', default='10.20.25.64')
    ap.add_argument('--seconds', type=int, default=180)
    ap.add_argument('--frames', type=int, default=10)
    ap.add_argument('--streams', type=int, default=5)
    a = ap.parse_args()
    base = f'http://{a.host}:5000'
    before = go2rtc_started(base)
    end = time.monotonic() + a.seconds
    out = []
    threads = [threading.Thread(target=frames, args=(base, end, out), daemon=True) for _ in range(a.frames)]
    threads += [threading.Thread(target=stream, args=(base, end, out, i), daemon=True) for i in range(a.streams)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(a.seconds + 30)
    after = go2rtc_started(base)
    bad = False
    for kind in ('frame', 'stream'):
        rows = [r for r in out if r[0] == kind]
        if not rows:
            continue
        fails = [r for r in rows if not r[1]]
        lat = sorted(r[2] for r in rows if r[1]) or [0]
        mib = sum(r[3] for r in rows) / 2**20
        rate = len(fails) / len(rows)
        bad |= rate > 0.02
        reasons = sorted({r[4] for r in fails})[:4]
        print(f'{kind}: {len(rows)} requests, {len(fails)} failed ({rate:.1%}), latency p50 {statistics.median(lat):.2f} s p95 {lat[int(len(lat) * 0.95) - 1 if len(lat) > 1 else 0]:.2f} s max {lat[-1]:.2f} s, {mib:.0f} MiB' + (f'; failures: {reasons}' if reasons else ''))
    stalls = [r for r in out if r[0] == 'stall']
    print(f'stalls (5 s without data on a stream): {len(stalls)}')
    print(f'go2rtc starts in its log before/after: {before} / {after}' + (' (RESTARTED)' if before is not None and after is not None and before != after else ''))
    bad |= bool(stalls) or (before is not None and after is not None and before != after) or after is None
    print('PASS' if not bad else 'FAIL')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
