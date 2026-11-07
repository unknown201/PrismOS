"""RTSP self-check: raw RTSP OPTIONS/DESCRIBE over TCP, then FFmpeg's RTSP client in debug.

Reads the camera password from the development seed's prism.env (never printed).
Run with the Frigate rootfs (`run rtsp-check [host [path]]`).
"""
import re
import socket
import subprocess
import sys

HOST = sys.argv[1] if len(sys.argv) > 1 else 'garagecam.gs'
PATH = sys.argv[2] if len(sys.argv) > 2 else '/cam/realmonitor?channel=1&subtype=0'
password = ''
try:
    for line in open('/opt/prism/seed/config/prism.env', encoding='utf-8'):
        if line.startswith('FRIGATE_RTSP_PASSWORD='):
            password = line.split('=', 1)[1].strip()
except OSError:
    pass


def raw_rtsp():
    s = socket.create_connection((HOST, 554), timeout=10)
    local = s.getsockname()
    s.sendall(f'OPTIONS rtsp://{HOST}:554{PATH} RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: prism-rtsp-check\r\n\r\n'.encode())
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    s.sendall(f'DESCRIBE rtsp://{HOST}:554{PATH} RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\n\r\n'.encode())
    reply = b''
    s.settimeout(10)
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            reply += chunk
            if b'\r\n\r\n' in reply and (b'Content-Length' not in reply or len(reply) > 200):
                break
    except socket.timeout:
        pass
    s.close()
    head = data.decode(errors='replace').split('\r\n')
    status = reply.decode(errors='replace').split('\r\n')[0]
    return f'local {local}; OPTIONS -> {head[0]!r} ({len(data)} bytes); DESCRIBE -> {status!r} ({len(reply)} bytes)'


def ffmpeg_probe(extra):
    url = f'rtsp://admin:{password}@{HOST}:554{PATH}'
    command = ['/usr/lib/ffmpeg/7.0/bin/ffmpeg', '-hide_banner', '-loglevel', 'debug', '-nostdin'] + extra + [
        '-rtsp_transport', 'tcp', '-timeout', '5000000', '-i', url, '-frames:v', '1', '-f', 'null', '-']
    result = subprocess.run(command, capture_output=True, text=True, timeout=120)
    text = result.stderr.replace(password, '***')
    lines = [l for l in text.splitlines() if not l.startswith('  ') and l.strip()]
    return f'exit {result.returncode}; ' + ' | '.join(lines[-25:])


for name, fn in [('raw rtsp', raw_rtsp), ('ffmpeg rtsp tcp', lambda: ffmpeg_probe([])),
                 ('ffmpeg rtsp tcp genpts', lambda: ffmpeg_probe(['-fflags', '+genpts+discardcorrupt', '-use_wallclock_as_timestamps', '1']))]:
    try:
        print(f'rtsp-check: {name}: {fn()}', flush=True)
    except Exception as error:  # noqa: BLE001
        print(f'rtsp-check: {name}: FAILED {error!r}', flush=True)
print('rtsp-check: done', flush=True)
